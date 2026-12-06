//! `reede-host`: the narrow control-plane agent that runs sandboxes under gVisor on one host.
//! Reede code only (no Tectic dependency). Isolation reuses Reede's `EgressProxy` allowlist
//! proxy and the `CommandRunner` seam; the HTTP server is a small hand-rolled HTTP/1.1 loop so
//! the feature adds no dependency beyond reqwest (the credential gateway's upstream client).

pub mod agent;
pub mod api;
pub mod cred;
pub mod sandbox;
pub mod store;

use api::{Api, Req};
use sandbox::{Config, Host, RealProxy};
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MAX_HEAD: usize = 16 * 1024;
/// Bodies of the two upload routes (`POST /v1/runs` with files, `PUT .../files`).
const MAX_BODY: usize = 24 * 1024 * 1024;
/// Bodies of every other route: JSON with argv, env and allowlists.
const MAX_SMALL_BODY: usize = 1024 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(60);
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
// Bodies are bounded by MAX_CONNS small ones plus BIG_BODIES big ones: ~448 MiB as read, under
// 1 GiB with the handlers' decoded copies (a run keeps its files until it ends).
const MAX_CONNS: usize = 256;
/// Upload bodies held at once, from read until the handler returns (for a run: until it ends).
/// When all are taken the next upload gets 503 at once, so the caller retries.
static BIG_BODIES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
/// Every sandbox, pool member and run needs its own /24 out of 254, and the host is shared:
/// stay well below the octet space.
const MAX_SANDBOXES_CEILING: usize = 200;

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

/// Everything the binary reads from the environment, validated. Refuses unsafe settings.
pub struct Settings {
    pub bind: SocketAddr,
    pub token: String,
    pub cfg: Config,
    pub dns_upstream: String,
    pub deny_cidrs: Vec<String>,
    /// Credential swap: the upstream origin every sandbox's credential gateway forwards to.
    pub cred_upstream: Option<String>,
}

pub fn settings_from_env() -> Result<Settings, String> {
    let bind: SocketAddr = std::env::var("REEDE_HOST_BIND")
        .map_err(|_| "REEDE_HOST_BIND is required".to_string())?
        .parse()
        .map_err(|e| format!("REEDE_HOST_BIND: {e}"))?;
    if bind.ip().is_unspecified()
        && std::env::var("REEDE_HOST_ALLOW_ANY_BIND").as_deref() != Ok("1")
    {
        return Err("refusing to bind 0.0.0.0; set REEDE_HOST_ALLOW_ANY_BIND=1 to override".into());
    }
    let token_file = std::env::var("REEDE_HOST_TOKEN_FILE")
        .map_err(|_| "REEDE_HOST_TOKEN_FILE is required".to_string())?;
    let token = read_token(&PathBuf::from(token_file))?;
    let subnet_prefix = env_or("REEDE_HOST_SUBNET_PREFIX", "172.31");
    if format!("{subnet_prefix}.1.1")
        .parse::<std::net::Ipv4Addr>()
        .is_err()
        || subnet_prefix.split('.').count() != 2
    {
        return Err("REEDE_HOST_SUBNET_PREFIX must be two IPv4 octets".into());
    }
    let max_sandboxes = env_or("REEDE_HOST_MAX_SANDBOXES", "20")
        .parse::<usize>()
        .map_err(|_| "REEDE_HOST_MAX_SANDBOXES must be a number".to_string())?;
    if max_sandboxes > MAX_SANDBOXES_CEILING {
        return Err(format!(
            "REEDE_HOST_MAX_SANDBOXES must be at most {MAX_SANDBOXES_CEILING} (pool included)"
        ));
    }
    let images: Vec<String> = std::env::var("REEDE_HOST_IMAGES")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let agent_bin = match std::env::var("REEDE_HOST_EXEC_AGENT").as_deref() {
        Ok("1") => Some(PathBuf::from(env_or(
            "REEDE_HOST_EXEC_AGENT_BIN",
            "/usr/local/lib/reede-byoa/reede-exec-agent",
        ))),
        Ok("0") | Err(_) => None,
        Ok(_) => return Err("REEDE_HOST_EXEC_AGENT must be 0 or 1".into()),
    };
    let warm_per_image = env_or("REEDE_HOST_WARM_PER_IMAGE", "4")
        .parse::<usize>()
        .map_err(|_| "REEDE_HOST_WARM_PER_IMAGE must be a number".to_string())?;
    let warm_images: Vec<String> = match std::env::var("REEDE_HOST_WARM_IMAGES") {
        Ok(list) => list
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Err(_) => images.clone(),
    };
    if let Some(i) = warm_images.iter().find(|i| !images.contains(i)) {
        return Err(format!(
            "REEDE_HOST_WARM_IMAGES: {i} is not in REEDE_HOST_IMAGES"
        ));
    }
    if agent_bin.is_some() && warm_per_image * warm_images.len() >= max_sandboxes {
        return Err("the warm pool must leave room below REEDE_HOST_MAX_SANDBOXES".into());
    }
    let proxy_port = env_or("REEDE_HOST_PROXY_PORT", "13128")
        .parse::<u16>()
        .map_err(|_| "REEDE_HOST_PROXY_PORT must be a port".to_string())?;
    let (cred, cred_upstream) = match std::env::var("REEDE_HOST_CRED_SWAP").as_deref() {
        Ok("1") => {
            let origin = std::env::var("REEDE_HOST_CRED_UPSTREAM").map_err(|_| {
                "REEDE_HOST_CRED_UPSTREAM is required with REEDE_HOST_CRED_SWAP=1".to_string()
            })?;
            let up = cred::Upstream::new(&origin, false)?;
            let port = env_or("REEDE_HOST_CRED_PORT", "13140")
                .parse::<u16>()
                .map_err(|_| "REEDE_HOST_CRED_PORT must be a port".to_string())?;
            if [
                proxy_port,
                crate::egress_proxy::DNS_PORT,
                agent::AGENT_PORT,
                0,
            ]
            .contains(&port)
            {
                return Err("REEDE_HOST_CRED_PORT clashes with another sandbox-facing port".into());
            }
            (
                Some(sandbox::CredConfig {
                    port,
                    upstream_host: up.host().to_string(),
                }),
                Some(origin),
            )
        }
        Ok("0") | Err(_) => (None, None),
        Ok(_) => return Err("REEDE_HOST_CRED_SWAP must be 0 or 1".into()),
    };
    Ok(Settings {
        cred_upstream,
        bind,
        token,
        dns_upstream: env_or("REEDE_HOST_DNS_UPSTREAM", "1.1.1.1:53"),
        deny_cidrs: env_or("REEDE_HOST_DENY_CIDRS", "")
            .split(',')
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty())
            .collect(),
        cfg: Config {
            state_dir: env_or("REEDE_HOST_STATE_DIR", "/var/lib/reede-byoa").into(),
            prefix: env_or("REEDE_HOST_PREFIX", "reede-byoa-"),
            subnet_prefix,
            cgroup_parent: env_or("REEDE_HOST_CGROUP_PARENT", "reede-byoa.slice"),
            max_sandboxes,
            images,
            engine_bin: env_or("DOCKER_BIN", "podman"),
            runtime: env_or("REEDE_RUNSC_RUNTIME", "runsc"),
            runsc_bin: env_or("RUNSC_BIN", "runsc"),
            proxy_port,
            volume_root: env_or("REEDE_HOST_VOLUME_ROOT", "/srv/reede-byoa-vol").into(),
            agent_bin,
            warm_per_image,
            warm_images,
            cred,
        },
    })
}

/// The token file must exist, be non-empty, be owned by root and carry no group/other bits.
pub fn read_token(path: &std::path::Path) -> Result<String, String> {
    read_token_owned_by(path, 0)
}

pub fn read_token_owned_by(path: &std::path::Path, owner_uid: u32) -> Result<String, String> {
    let meta =
        std::fs::metadata(path).map_err(|e| format!("token file {}: {e}", path.display()))?;
    if meta.permissions().mode() & 0o177 != 0 {
        return Err(format!("token file {} must be mode 0600", path.display()));
    }
    if meta.uid() != owner_uid {
        return Err(format!(
            "token file {} must be owned by uid {owner_uid}",
            path.display()
        ));
    }
    let t = std::fs::read_to_string(path).map_err(|e| format!("token file: {e}"))?;
    let t = t.trim().to_string();
    if t.is_empty() {
        return Err("token file is empty".into());
    }
    Ok(t)
}

pub async fn serve(s: Settings) -> Result<(), String> {
    if !s.cfg.volume_root.is_dir() {
        return Err(format!(
            "volume root {} is not a directory (is the capped filesystem mounted?)",
            s.cfg.volume_root.display()
        ));
    }
    if let Some(bin) = &s.cfg.agent_bin {
        let meta =
            std::fs::metadata(bin).map_err(|e| format!("exec agent {}: {e}", bin.display()))?;
        // Bind-mounted into every sandbox: it must not be writable by anyone but root.
        if !meta.is_file() || meta.uid() != 0 || meta.permissions().mode() & 0o022 != 0 {
            return Err(format!(
                "exec agent {} must be a root-owned file without group/other write",
                bin.display()
            ));
        }
    }
    let proxy = RealProxy {
        port: s.cfg.proxy_port,
        dns_upstream: s.dns_upstream.clone(),
        deny_cidrs: s.deny_cidrs.clone(),
        cred: match (&s.cfg.cred, &s.cred_upstream) {
            (Some(c), Some(origin)) => {
                Some((c.port, Arc::new(cred::Upstream::new(origin, false)?)))
            }
            _ => None,
        },
    };
    // Refuse to start on a bad deny-CIDR list instead of failing every later create.
    crate::egress_proxy::EgressProxy::for_task(
        Arc::new(crate::egress::AllowlistEgress::new(Vec::new())),
        Arc::new(crate::egress::LoggingFlagToHuman),
        proxy.dns_upstream.clone(),
        uuid::Uuid::new_v4(),
        &proxy.deny_cidrs,
    )
    .map_err(|e| format!("REEDE_HOST_DENY_CIDRS: {e}"))?;
    let store = store::Store::load(&s.cfg.state_dir)?;
    let host = Arc::new(Host::new(
        s.cfg.clone(),
        Arc::new(sandbox::TokioHostRunner),
        Arc::new(proxy),
        store,
    ));
    host.reconcile().await.map_err(|e| e.message())?;
    host.check_images_run_as_root().await?;
    let sweeper = host.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            sweeper.sweep_idle(sandbox::now_ms()).await;
        }
    });
    let pool = host.clone();
    tokio::spawn(async move {
        loop {
            pool.clone().fill_pool().await;
            tokio::select! {
                _ = pool.refill.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(30)) => {}
            }
        }
    });
    let orphans = host.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(300)).await;
            orphans.sweep_orphans().await;
        }
    });
    let disk = host.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            disk.sweep_disk().await;
        }
    });
    let api = Arc::new(Api::new(host, &s.token));
    let listener = TcpListener::bind(s.bind)
        .await
        .map_err(|e| format!("bind {}: {e}", s.bind))?;
    tracing::info!(addr = %s.bind, "reede-host listening");
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNS));
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(x) => x,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            drop(stream); // over the connection cap: shed, do not queue
            continue;
        };
        let api = api.clone();
        tokio::spawn(async move {
            connection(stream, api).await;
            drop(permit);
        });
    }
}

fn plain(status: u16, msg: &str) -> api::Resp {
    api::Resp {
        status,
        ctype: "application/json",
        body: serde_json::json!({ "error": msg }).to_string().into_bytes(),
        extra: Vec::new(),
    }
}

async fn connection(mut s: TcpStream, api: Arc<Api>) {
    let resp =
        match tokio::time::timeout(READ_TIMEOUT, read_request(&mut s, &api, &BIG_BODIES)).await {
            // `_big` holds an upload's slot until the handler returns (a run: until it ends).
            Ok(Ok((req, _big))) => api.handle(req).await,
            Ok(Err((code, msg))) => plain(code, msg),
            Err(_) => plain(408, "request timeout"),
        };
    let mut head = format!(
        "HTTP/1.1 {} X\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status,
        resp.ctype,
        resp.body.len()
    );
    for (k, v) in &resp.extra {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = tokio::time::timeout(WRITE_TIMEOUT, async {
        let _ = s.write_all(head.as_bytes()).await;
        let _ = s.write_all(&resp.body).await;
        let _ = s.shutdown().await;
    })
    .await;
}

/// One request per connection: Content-Length bodies only (no chunked), capped per route.
async fn read_request(
    s: &mut TcpStream,
    api: &Api,
    uploads: &'static tokio::sync::Semaphore,
) -> Result<(Req, Option<tokio::sync::SemaphorePermit<'static>>), (u16, &'static str)> {
    let mut buf: Vec<u8> = Vec::new();
    let end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > MAX_HEAD {
            return Err((431, "headers too large"));
        }
        let mut chunk = [0u8; 8192];
        let n = s.read(&mut chunk).await.map_err(|_| (400, "read failed"))?;
        if n == 0 {
            return Err((400, "connection closed"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8(buf[..end].to_vec()).map_err(|_| (400, "headers not UTF-8"))?;
    let mut rest = buf.split_off(end + 4);
    let mut lines = head.split("\r\n");
    let mut rl = lines.next().unwrap_or("").split(' ');
    let (method, target) = (rl.next().unwrap_or(""), rl.next().unwrap_or(""));
    let mut headers = Vec::new();
    for l in lines {
        let (k, v) = l.split_once(':').ok_or((400, "malformed header"))?;
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }
    // Authenticate on the headers alone: an unauthenticated peer never gets a body read.
    if !api.authorized(&headers) {
        return Err((401, "unauthorized"));
    }
    if headers.iter().any(|(k, _)| k == "transfer-encoding") {
        return Err((400, "chunked bodies are not supported"));
    }
    let len = match headers.iter().find(|(k, _)| k == "content-length") {
        Some((_, v)) => v
            .parse::<usize>()
            .map_err(|_| (400, "bad content-length"))?,
        None => 0,
    };
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    // Same segment split as the router, so the two cannot disagree on what is an upload.
    let segs: Vec<&str> = path.trim_matches('/').split('/').collect();
    let upload = matches!((method, segs.as_slice()), ("POST", ["v1", "runs"]))
        || matches!(
            (method, segs.as_slice()),
            ("PUT", ["v1", "sandboxes", _, "files"])
        );
    if len > if upload { MAX_BODY } else { MAX_SMALL_BODY } {
        return Err((413, "body too large"));
    }
    let big = if len > MAX_SMALL_BODY {
        Some(
            uploads
                .try_acquire()
                .map_err(|_| (503, "too many uploads in flight, retry"))?,
        )
    } else {
        None
    };
    rest.reserve_exact(len.saturating_sub(rest.len()));
    while rest.len() < len {
        let mut chunk = [0u8; 65536];
        let n = s.read(&mut chunk).await.map_err(|_| (400, "read failed"))?;
        if n == 0 {
            return Err((400, "body truncated"));
        }
        rest.extend_from_slice(&chunk[..n]);
    }
    rest.truncate(len);
    let req = Req {
        method: method.to_string(),
        path: path.to_string(),
        query: url::form_urlencoded::parse(query.as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect(),
        headers,
        body: rest,
    };
    Ok((req, big))
}

#[cfg(test)]
mod tests;
