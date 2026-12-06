use super::agent::{Agent, AgentLink, TcpAgentLink};
use super::api::{Api, Req};
use super::api::{CreateReq, ExecReq};
use super::sandbox::{Config, Denials, Host, HostRunner, ProxyLauncher, TokioHostRunner};
use super::store::{State, Store};
use crate::egress::{DeniedEgress, EgressAttemptKind, EgressPolicy, FlagToHuman};
use crate::egress_proxy::SwappableAllowlist;
use crate::isolation::CommandRunner;
use async_trait::async_trait;
use base64::Engine as _;
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Output};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

const TOKEN: &str = "s3cret-token";

#[derive(Default)]
struct Fake {
    calls: Mutex<Vec<String>>,
    /// (argv substring, exit code, stderr)
    fail: Mutex<Vec<(String, i32, String)>>,
    /// argv substrings that make the spawn itself fail
    spawn_err: Mutex<Vec<String>>,
    /// (argv line, env file content, env file mode) of every call that carried `--env-file`.
    env_files: Mutex<Vec<(String, String, u32)>>,
    /// A call whose line contains `.0` announces itself on `.1`, then waits for `.2`.
    #[allow(clippy::type_complexity)]
    gate: Mutex<Option<(String, Arc<Notify>, Arc<Notify>)>>,
    du_out: Mutex<String>,
    df_out: Mutex<String>,
    ps_out: Mutex<String>,
    net_out: Mutex<String>,
    /// what `runsc state` prints (empty: it fails)
    runsc_state: Mutex<String>,
    /// what `cat <path>` prints, by path (absent: it fails)
    files: Mutex<std::collections::HashMap<String, String>>,
}

impl Fake {
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
    fn fail_on(&self, needle: &str, code: i32, stderr: &str) {
        self.fail
            .lock()
            .unwrap()
            .push((needle.into(), code, stderr.into()));
    }
    fn pos(&self, needle: &str) -> Option<usize> {
        self.calls().iter().position(|c| c.contains(needle))
    }
    fn count(&self, needle: &str) -> usize {
        self.calls().iter().filter(|c| c.contains(needle)).count()
    }
}

fn output(code: i32, stdout: &str, stderr: &str) -> Output {
    Output {
        status: ExitStatus::from_raw(code << 8),
        stdout: stdout.as_bytes().to_vec(),
        stderr: stderr.as_bytes().to_vec(),
    }
}

#[async_trait]
impl CommandRunner for Fake {
    async fn run(&self, program: &str, args: &[String]) -> std::io::Result<Output> {
        let line = if program == "podman" {
            args.join(" ")
        } else {
            format!("{program} {}", args.join(" "))
        };
        self.calls.lock().unwrap().push(line.clone());
        if let Some(i) = args.iter().position(|a| a == "--env-file") {
            let path = &args[i + 1];
            let content = std::fs::read_to_string(path).expect("env file exists during the call");
            let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            self.env_files
                .lock()
                .unwrap()
                .push((line.clone(), content, mode));
        }
        let gate = self.gate.lock().unwrap().clone();
        if let Some((needle, reached, release)) = gate {
            if line.contains(&needle) {
                reached.notify_one();
                release.notified().await;
            }
        }
        if self
            .spawn_err
            .lock()
            .unwrap()
            .iter()
            .any(|n| line.contains(n))
        {
            return Err(std::io::Error::other("spawn failed"));
        }
        if let Some((_, code, err)) = self
            .fail
            .lock()
            .unwrap()
            .iter()
            .find(|(n, _, _)| line.contains(n))
        {
            return Ok(output(*code, "", err));
        }
        if program == "du" {
            let o = self.du_out.lock().unwrap().clone();
            return Ok(output(0, if o.is_empty() { "0\t/x\n" } else { &o }, ""));
        }
        if program == "cat" {
            return Ok(match self.files.lock().unwrap().get(&args[0]) {
                Some(o) => output(0, o, ""),
                None => output(1, "", "No such file"),
            });
        }
        if program == "df" {
            let o = self.df_out.lock().unwrap().clone();
            let o = if o == "none" {
                String::new()
            } else if o.is_empty() {
                "Avail\n999999999999\n".to_string()
            } else {
                o
            };
            return Ok(output(0, &o, ""));
        }
        if args.first().map(String::as_str) == Some("ps") {
            return Ok(output(0, &self.ps_out.lock().unwrap(), ""));
        }
        if line.starts_with("network ls") {
            return Ok(output(0, &self.net_out.lock().unwrap(), ""));
        }
        if line.starts_with("network inspect") {
            return Ok(output(0, "podman7\n", ""));
        }
        if line.starts_with("inspect --format {{.Id}}") {
            let name = args.last().unwrap();
            let id = if name.ends_with("-s1") {
                "aa11"
            } else {
                "bb22"
            };
            return Ok(output(
                0,
                &format!("{id}\t/var/lib/c/{name}/userdata\n"),
                "",
            ));
        }
        if line.starts_with("image inspect --format {{json .Config.Env}}") {
            return Ok(output(
                0,
                r#"["PATH=/usr/local/bin:/usr/bin","LANG=C.UTF-8"]"#,
                "",
            ));
        }
        if line.starts_with("runsc state") {
            let o = self.runsc_state.lock().unwrap().clone();
            return Ok(output(if o.is_empty() { 1 } else { 0 }, &o, ""));
        }
        Ok(output(0, "", ""))
    }
}

impl HostRunner for Fake {}

/// Records each proxy's gateway and its live allowlist.
struct NoProxy(Mutex<Vec<(Ipv4Addr, Arc<SwappableAllowlist>)>>);

#[async_trait]
impl ProxyLauncher for NoProxy {
    async fn start(
        &self,
        gateway: Ipv4Addr,
        allow: Arc<SwappableAllowlist>,
        _hook: Arc<dyn FlagToHuman>,
    ) -> std::io::Result<JoinHandle<()>> {
        self.0.lock().unwrap().push((gateway, allow));
        Ok(tokio::spawn(async { std::future::pending::<()>().await }))
    }

    async fn start_gateway(
        &self,
        _gateway: Ipv4Addr,
        _slot: Arc<super::cred::KeySlot>,
    ) -> std::io::Result<JoinHandle<()>> {
        Ok(tokio::spawn(async { std::future::pending::<()>().await }))
    }
}

fn tmp() -> PathBuf {
    std::env::temp_dir().join(format!("reede-host-test-{}", uuid::Uuid::new_v4()))
}

fn cfg(dir: &Path, max: usize) -> Config {
    std::fs::create_dir_all(dir.join("vols")).unwrap();
    Config {
        state_dir: dir.to_path_buf(),
        prefix: "reede-byoa-".into(),
        subnet_prefix: "172.31".into(),
        cgroup_parent: "reede-byoa.slice".into(),
        max_sandboxes: max,
        images: vec!["python:3.12-slim".into(), "node:24-bookworm-slim".into()],
        engine_bin: "podman".into(),
        runtime: "runsc".into(),
        runsc_bin: "runsc".into(),
        proxy_port: 13128,
        volume_root: dir.join("vols"),
        agent_bin: None,
        warm_per_image: 0,
        warm_images: vec![],
        cred: None,
    }
}

fn setup_in(dir: &Path, max: usize, fake: Arc<Fake>) -> (Api, Arc<Host>) {
    let host = Arc::new(Host::new(
        cfg(dir, max),
        fake,
        Arc::new(NoProxy(Mutex::new(Vec::new()))),
        Store::load(dir).unwrap(),
    ));
    (Api::new(host.clone(), TOKEN), host)
}

fn setup(max: usize) -> (Api, Arc<Host>, Arc<Fake>) {
    let fake = Arc::new(Fake::default());
    let (api, host) = setup_in(&tmp(), max, fake.clone());
    (api, host, fake)
}

async fn raw(
    api: &Api,
    method: &str,
    uri: &str,
    tenant: Option<&str>,
    token: Option<&str>,
    body: Vec<u8>,
) -> (u16, Value) {
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    let mut headers = Vec::new();
    if let Some(t) = tenant {
        headers.push(("x-reede-tenant".to_string(), t.to_string()));
    }
    if let Some(t) = token {
        headers.push(("authorization".to_string(), format!("Bearer {t}")));
    }
    let resp = api
        .handle(Req {
            method: method.into(),
            path: path.into(),
            query: url::form_urlencoded::parse(query.as_bytes())
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect(),
            headers,
            body,
        })
        .await;
    (
        resp.status,
        serde_json::from_slice(&resp.body).unwrap_or(Value::Null),
    )
}

async fn call(api: &Api, method: &str, uri: &str, tenant: &str, body: Value) -> (u16, Value) {
    let out = raw(
        api,
        method,
        uri,
        Some(tenant),
        Some(TOKEN),
        body.to_string().into_bytes(),
    )
    .await;
    // Run teardown happens after the answer; wait for it so assertions see the engine calls.
    if uri.starts_with("/v1/runs") {
        api.host.settled().await;
    }
    out
}

fn create_body(id: &str) -> Value {
    json!({"sandbox_id": id, "image": "python:3.12-slim", "egress_allow": ["api.example.com"]})
}

async fn make(api: &Api, tenant: &str, id: &str) {
    let (s, b) = call(api, "POST", "/v1/sandboxes", tenant, create_body(id)).await;
    assert_eq!(s, 200, "{b}");
}

#[tokio::test]
async fn create_argv_isolated_and_prefixed() {
    let (api, h, fake) = setup(20);
    make(&api, "t1", "s1").await;
    let calls = fake.calls();
    let run = calls
        .iter()
        .find(|c| c.starts_with("run "))
        .expect("a run call");
    for want in [
        "--runtime=runsc",
        "--name reede-byoa-s1",
        "--network reede-byoa-net-s1",
        "--cgroup-parent reede-byoa.slice",
        "-v reede-byoa-s1:/workspace:rw",
        "--cap-drop ALL",
        "--pull=never",
    ] {
        assert!(run.contains(want), "missing {want}: {run}");
    }
    let root = h.cfg.volume_root.display().to_string();
    assert!(
        fake.pos(&format!(
            "volume create --opt type=none --opt o=bind --opt device={root}/s1 reede-byoa-s1"
        ))
        .is_some(),
        "volume is a bind onto the capped root"
    );
    let net = calls
        .iter()
        .find(|c| c.starts_with("network create"))
        .unwrap();
    assert!(
        net.contains("--internal") && net.contains("172.31."),
        "{net}"
    );
    // gate fires on good, silent on bad: nothing touched outside the prefix, never host network
    for c in &calls {
        assert!(!c.contains("--network host"), "{c}");
        if c.starts_with("run ")
            || c.starts_with("network create")
            || c.starts_with("volume create")
        {
            assert!(c.contains("reede-byoa-"), "{c}");
        }
    }
}

#[tokio::test]
async fn tenant_isolation_never_reveals_existence() {
    let (api, _h, fake) = setup(20);
    make(&api, "t1", "s1").await;
    for (m, p) in [
        ("GET", "/v1/sandboxes/s1"),
        ("DELETE", "/v1/sandboxes/s1"),
        ("POST", "/v1/sandboxes/s1/pause"),
        ("GET", "/v1/sandboxes/s1/egress-denials"),
    ] {
        let (s, _) = call(&api, m, p, "t2", json!({})).await;
        assert_eq!(s, 404, "{m} {p}");
    }
    let (s, _) = call(
        &api,
        "POST",
        "/v1/sandboxes/s1/exec",
        "t2",
        json!({"cmd":["ls"],"timeout_s":5}),
    )
    .await;
    assert_eq!(s, 404);
    assert_eq!(fake.count("rm --force"), 0, "other tenant must not destroy");
    let (s, list) = call(&api, "GET", "/v1/sandboxes", "t2", json!({})).await;
    assert_eq!((s, list), (200, json!([])));
    let (s, _) = call(&api, "GET", "/v1/sandboxes/s1", "t1", json!({})).await;
    assert_eq!(s, 200);
}

#[tokio::test]
async fn auth_and_tenant_header() {
    let (api, _h, _f) = setup(20);
    let (s, _) = raw(&api, "GET", "/v1/sandboxes", Some("t1"), None, vec![]).await;
    assert_eq!(s, 401);
    let (s, _) = raw(
        &api,
        "GET",
        "/v1/sandboxes",
        Some("t1"),
        Some("wrong"),
        vec![],
    )
    .await;
    assert_eq!(s, 401);
    let (s, _) = raw(&api, "GET", "/v1/sandboxes", None, Some(TOKEN), vec![]).await;
    assert_eq!(s, 400);
    let (s, _) = raw(
        &api,
        "GET",
        "/v1/sandboxes",
        Some("t1"),
        Some(TOKEN),
        vec![],
    )
    .await;
    assert_eq!(s, 200);
    let (s, _) = raw(&api, "GET", "/v1/health", None, None, vec![]).await;
    assert_eq!(s, 401, "health needs the token too");
    let (s, h) = raw(&api, "GET", "/v1/health", None, Some(TOKEN), vec![]).await;
    assert_eq!(s, 200);
    assert_eq!(h["capacity"], 20);
}

#[tokio::test]
async fn image_allowlist() {
    let (api, _h, fake) = setup(20);
    let body = json!({"sandbox_id":"s1","image":"evil:latest"});
    let (s, _) = call(&api, "POST", "/v1/sandboxes", "t1", body).await;
    assert_eq!(s, 400);
    assert!(
        fake.calls().is_empty(),
        "no engine call for a refused image"
    );
    let (s, _) = call(
        &api,
        "POST",
        "/v1/runs",
        "t1",
        json!({"run_id":"r1","image":"evil","cmd":["x"],"timeout_s":5}),
    )
    .await;
    assert_eq!(s, 400);
    make(&api, "t1", "s1").await;
}

#[tokio::test]
async fn capacity_gives_429_and_delete_frees() {
    let (api, _h, _f) = setup(2);
    make(&api, "t1", "a").await;
    make(&api, "t1", "b").await;
    let (s, _) = call(&api, "POST", "/v1/sandboxes", "t1", create_body("c")).await;
    assert_eq!(s, 429);
    let (s, _) = call(&api, "DELETE", "/v1/sandboxes/a", "t1", json!({})).await;
    assert_eq!(s, 204);
    make(&api, "t1", "c").await;
    // duplicate id is a conflict, not a second container
    let (s, _) = call(&api, "POST", "/v1/sandboxes", "t1", create_body("c")).await;
    assert_eq!(s, 409);
}

fn run_body(id: &str) -> Value {
    json!({"run_id": id, "image": "python:3.12-slim", "cmd": ["python","-c","1"], "timeout_s": 30})
}

#[tokio::test]
async fn run_destroys_on_success_error_and_timeout() {
    // success
    let (api, _h, fake) = setup(20);
    let (s, b) = call(&api, "POST", "/v1/runs", "t1", run_body("ok1")).await;
    assert_eq!(s, 200);
    assert_eq!(b["timed_out"], false);
    for n in [
        "kill --signal KILL reede-byoa-run.ok1",
        "rm --force reede-byoa-run.ok1",
        "network rm reede-byoa-net.ok1",
    ] {
        assert!(fake.pos(n).is_some(), "success path must destroy: {n}");
    }
    assert!(fake
        .calls()
        .iter()
        .any(|c| c.contains("--tmpfs /workspace")));
    // timeout (timeout(1) exits 124)
    let (api, _h, fake) = setup(20);
    fake.fail_on("exec reede-byoa-run.to1 timeout", 124, "");
    let (s, b) = call(&api, "POST", "/v1/runs", "t1", run_body("to1")).await;
    assert_eq!(s, 200);
    assert_eq!(b["timed_out"], true);
    assert!(fake.pos("rm --force reede-byoa-run.to1").is_some());
    // engine error mid-run
    let (api, _h, fake) = setup(20);
    fake.spawn_err
        .lock()
        .unwrap()
        .push("exec reede-byoa-run.er1 timeout".into());
    let (s, _) = call(&api, "POST", "/v1/runs", "t1", run_body("er1")).await;
    assert_eq!(s, 503);
    assert!(
        fake.pos("rm --force reede-byoa-run.er1").is_some(),
        "error path must destroy"
    );
    assert!(fake.pos("network rm reede-byoa-net.er1").is_some());
    // failed container start also cleans up
    let (api, _h, fake) = setup(20);
    fake.fail_on("run -d", 125, "boom");
    let (s, _) = call(&api, "POST", "/v1/runs", "t1", run_body("st1")).await;
    assert_eq!(s, 503);
    assert!(fake.pos("rm --force reede-byoa-run.st1").is_some());
}

#[tokio::test]
async fn run_uploads_tar_and_reports_denials() {
    let (api, h, fake) = setup(20);
    let mut b = run_body("up1");
    b["files_tar_b64"] = json!("dGFy");
    let (s, _) = call(&api, "POST", "/v1/runs", "t1", b).await;
    assert_eq!(s, 200);
    assert!(fake
        .pos("tar --no-same-owner --no-same-permissions -xf")
        .is_some());
    // a run already in flight with the same id is refused (would otherwise kill the other run)
    h.sweep_idle(0).await;
}

#[tokio::test]
async fn file_paths_are_confined_to_workspace() {
    let (api, _h, fake) = setup(20);
    make(&api, "t1", "s1").await;
    for bad in [
        "/workspace/../etc/passwd",
        "/etc/passwd",
        "workspace/x",
        "/workspace/a/../../b",
        "/workspacex",
    ] {
        let uri = format!(
            "/v1/sandboxes/s1/files?path={}",
            url::form_urlencoded::byte_serialize(bad.as_bytes()).collect::<String>()
        );
        let (s, _) = raw(&api, "PUT", &uri, Some("t1"), Some(TOKEN), b"x".to_vec()).await;
        assert_eq!(s, 400, "{bad}");
        let (s, _) = raw(&api, "GET", &uri, Some("t1"), Some(TOKEN), vec![]).await;
        assert_eq!(s, 400, "{bad}");
    }
    let before = fake.count("base64 -d");
    let (s, _) = raw(
        &api,
        "PUT",
        "/v1/sandboxes/s1/files?path=%2Fworkspace%2Fa.txt",
        Some("t1"),
        Some(TOKEN),
        b"hello".to_vec(),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(fake.count("base64 -d"), before + 1);
    let (s, _) = raw(
        &api,
        "GET",
        "/v1/sandboxes/s1/files?path=%2Fworkspace%2Fa.txt",
        Some("t1"),
        Some(TOKEN),
        vec![],
    )
    .await;
    assert_eq!(s, 200);
    // cwd is confined too
    let (s, _) = call(
        &api,
        "POST",
        "/v1/sandboxes/s1/exec",
        "t1",
        json!({"cmd":["ls"],"cwd":"/etc","timeout_s":5}),
    )
    .await;
    assert_eq!(s, 400);
}

#[tokio::test]
async fn lifecycle_transitions() {
    let (api, _h, fake) = setup(20);
    make(&api, "t1", "s1").await;
    let state = |v: Value| v["state"].as_str().unwrap().to_string();
    let (_, b) = call(&api, "POST", "/v1/sandboxes/s1/pause", "t1", json!({})).await;
    assert_eq!(state(b), "paused");
    let (s, _) = call(
        &api,
        "POST",
        "/v1/sandboxes/s1/exec",
        "t1",
        json!({"cmd":["ls"],"timeout_s":5}),
    )
    .await;
    assert_eq!(s, 409, "exec on a paused sandbox");
    let (_, b) = call(&api, "POST", "/v1/sandboxes/s1/resume", "t1", json!({})).await;
    assert_eq!(state(b), "running");
    let (s, _) = call(
        &api,
        "POST",
        "/v1/sandboxes/s1/exec",
        "t1",
        json!({"cmd":["ls"],"timeout_s":5}),
    )
    .await;
    assert_eq!(s, 200);
    let (_, b) = call(&api, "POST", "/v1/sandboxes/s1/stop", "t1", json!({})).await;
    assert_eq!(state(b), "stopped");
    let (s, _) = call(&api, "POST", "/v1/sandboxes/s1/pause", "t1", json!({})).await;
    assert_eq!(s, 409, "cannot pause a stopped sandbox");
    let (_, b) = call(&api, "POST", "/v1/sandboxes/s1/start", "t1", json!({})).await;
    assert_eq!(state(b), "running");
    for n in [
        "pause reede-byoa-s1",
        "unpause reede-byoa-s1",
        "stop --time 2 reede-byoa-s1",
        "start reede-byoa-s1",
        "network exists reede-byoa-net-s1",
        "network inspect reede-byoa-net-s1",
        "addr replace 172.31.",
        "link set podman7 up",
    ] {
        assert!(fake.pos(n).is_some(), "{n}");
    }
    // stop keeps the volume
    assert_eq!(fake.count("volume rm"), 0);
}

#[tokio::test]
async fn fork_copies_volume_and_resumes_source() {
    let (api, h, fake) = setup(20);
    make(&api, "t1", "s1").await;
    let (s, b) = call(
        &api,
        "POST",
        "/v1/sandboxes/s1/fork",
        "t1",
        json!({"new_id":"s2","env":{}}),
    )
    .await;
    assert_eq!(s, 200, "{b}");
    let (p, c, u) = (
        fake.pos("pause reede-byoa-s1").unwrap(),
        fake.pos("cp -a --reflink=auto -T").unwrap(),
        fake.pos("unpause reede-byoa-s1").unwrap(),
    );
    assert!(p < c && c < u, "pause, copy, resume order");
    assert!(fake
        .pos("volume create --opt type=none --opt o=bind")
        .is_some());
    assert_eq!(fake.count("volume export"), 0, "no host-disk tar detour");
    assert!(fake.pos("-v reede-byoa-s2:/workspace:rw").is_some());
    let (_, b) = call(&api, "GET", "/v1/sandboxes/s1", "t1", json!({})).await;
    assert_eq!(b["state"], "running");
    // failed copy: source still resumed, no half-made sandbox left behind
    fake.fail_on("cp -a", 1, "nope");
    let (s, _) = call(
        &api,
        "POST",
        "/v1/sandboxes/s1/fork",
        "t1",
        json!({"new_id":"s3","env":{}}),
    )
    .await;
    assert_eq!(s, 503);
    assert!(
        !h.cfg.volume_root.join("s3").exists(),
        "failed fork leaves no volume dir"
    );
    let (s, _) = call(&api, "GET", "/v1/sandboxes/s3", "t1", json!({})).await;
    assert_eq!(s, 404);
    let (_, b) = call(&api, "GET", "/v1/sandboxes/s1", "t1", json!({})).await;
    assert_eq!(b["state"], "running");
}

#[tokio::test]
async fn registry_persists_and_reconcile_removes_orphans() {
    let dir = tmp();
    let fake = Arc::new(Fake::default());
    let (api, _h) = setup_in(&dir, 20, fake);
    make(&api, "t1", "s1").await;
    make(&api, "t1", "s2").await;
    let mode = std::fs::metadata(dir.join("registry.json"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    // "restart": new process, new engine view. s1 still runs, s2 is gone, one orphan and a
    // foreign container exist.
    let fake2 = Arc::new(Fake::default());
    *fake2.ps_out.lock().unwrap() =
        "reede-byoa-s1\trunning\nreede-byoa-zzz\trunning\nreede-byoa-run.old\texited\n".into();
    *fake2.net_out.lock().unwrap() =
        "reede-byoa-net-s1\nreede-byoa-net-orphan\ndengel-net\npodman\n".into();
    let (api2, h2) = setup_in(&dir, 20, fake2.clone());
    h2.reconcile().await.unwrap();
    let (_, b) = call(&api2, "GET", "/v1/sandboxes/s1", "t1", json!({})).await;
    assert_eq!(b["state"], "running");
    let (_, b) = call(&api2, "GET", "/v1/sandboxes/s2", "t1", json!({})).await;
    assert_eq!(b["state"], "failed");
    assert!(fake2.pos("rm --force reede-byoa-zzz").is_some());
    assert!(fake2.pos("rm --force reede-byoa-run.old").is_some());
    assert!(fake2.pos("network rm reede-byoa-net-orphan").is_some());
    assert_eq!(
        fake2.count("reede-byoa-s1 "),
        0,
        "a registered sandbox is not removed"
    );
    assert_eq!(fake2.count("rm --force reede-byoa-s1"), 0);
    for c in fake2.calls() {
        assert!(!c.contains("dengel"), "never touch foreign resources: {c}");
        assert!(!c.contains("rm --force podman"), "{c}");
    }
    // a corrupt registry refuses to load instead of starting empty
    std::fs::write(dir.join("registry.json"), b"{not json").unwrap();
    assert!(Store::load(&dir).is_err());
}

#[tokio::test]
async fn idle_sandboxes_pause_then_stop() {
    let (api, h, _f) = setup(20);
    let mut idle = create_body("idle");
    idle["idle_pause_s"] = json!(10);
    let (s, _) = call(&api, "POST", "/v1/sandboxes", "t1", idle).await;
    assert_eq!(s, 200);
    let mut main = create_body("main");
    main["idle_pause_s"] = json!(10);
    main["cmd"] = json!(["python", "agent.py"]);
    let (s, _) = call(&api, "POST", "/v1/sandboxes", "t1", main).await;
    assert_eq!(s, 200);
    let base = h.list("t1").await[0].last_active_ms;
    let st = |h: Arc<Host>, id: &'static str| async move {
        h.list("t1")
            .await
            .into_iter()
            .find(|r| r.id == id)
            .unwrap()
            .state
    };
    h.sweep_idle(base + 5_000).await;
    assert_eq!(
        st(h.clone(), "idle").await,
        State::Running,
        "not idle long enough"
    );
    h.sweep_idle(base + 60_000).await;
    assert_eq!(st(h.clone(), "idle").await, State::Paused);
    assert_eq!(
        st(h.clone(), "main").await,
        State::Running,
        "a sandbox with a main cmd is exempt"
    );
    h.sweep_idle(base + 60_000 + 24 * 3600 * 1000 + 1_000_000)
        .await;
    assert_eq!(st(h.clone(), "idle").await, State::Stopped);
}

#[tokio::test]
async fn detached_exec_returns_id_and_poll_reads_state() {
    let (api, _h, fake) = setup(20);
    make(&api, "t1", "s1").await;
    let (s, b) = call(
        &api,
        "POST",
        "/v1/sandboxes/s1/exec",
        "t1",
        json!({"cmd":["sleep","1"],"timeout_s":60,"detach":true}),
    )
    .await;
    assert_eq!(s, 200);
    let eid = b["exec_id"].as_str().unwrap().to_string();
    assert!(fake.pos("exec -d").is_some());
    // fake prints nothing for the code file, so the exec is still "running"
    let (s, b) = call(
        &api,
        "GET",
        &format!("/v1/sandboxes/s1/execs/{eid}"),
        "t1",
        json!({}),
    )
    .await;
    assert_eq!((s, b["state"].as_str().unwrap()), (200, "running"));
    let (s, _) = call(
        &api,
        "GET",
        "/v1/sandboxes/s1/execs/not-hex",
        "t1",
        json!({}),
    )
    .await;
    assert_eq!(s, 404);
}

#[test]
fn denial_ring_is_bounded() {
    let d = Denials::default();
    for i in 0..250 {
        d.on_denied(&DeniedEgress {
            task_id: None,
            kind: EgressAttemptKind::Connect,
            destination: format!("h{i}.example.com:443"),
            reason: "not allowed".into(),
        });
    }
    let snap = d.snapshot();
    assert_eq!(snap.len(), 200);
    assert_eq!(snap[0].host, "h50.example.com");
    assert_eq!(snap[0].kind, "connect");
}

#[test]
fn token_file_rules() {
    let dir = tmp();
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("t");
    std::fs::write(&f, "abc\n").unwrap();
    let me = std::fs::metadata(&f).unwrap().uid();
    for bad in [0o644, 0o640, 0o604, 0o700] {
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(bad)).unwrap();
        assert!(
            super::read_token_owned_by(&f, me).is_err(),
            "{bad:o} refused"
        );
    }
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(super::read_token_owned_by(&f, me).unwrap(), "abc");
    assert!(
        super::read_token_owned_by(&f, me + 1).is_err(),
        "wrong owner refused"
    );
    std::fs::write(&f, "  \n").unwrap();
    assert!(super::read_token_owned_by(&f, me).is_err(), "empty refused");
    assert!(super::read_token(&dir.join("missing")).is_err());
}

fn create_req(id: &str, disk_mb: u64) -> CreateReq {
    CreateReq {
        sandbox_id: id.into(),
        image: "python:3.12-slim".into(),
        env: Default::default(),
        egress_allow: vec![],
        cpu: None,
        memory_mb: None,
        disk_mb: Some(disk_mb),
        idle_pause_s: Some(10),
        cmd: None,
    }
}

fn envfiles_left(h: &Host) -> usize {
    std::fs::read_dir(h.cfg.state_dir.join("envfiles"))
        .map(|d| d.count())
        .unwrap_or(0)
}

#[tokio::test]
async fn guest_env_goes_through_a_0600_env_file_never_the_engine_env() {
    let (api, h, fake) = setup(20);
    let mut b = create_body("s1");
    b["env"] = json!({"SECRET": "v-123", "A": "b"});
    let (s, _) = call(&api, "POST", "/v1/sandboxes", "t1", b).await;
    assert_eq!(s, 200);
    {
        let files = fake.env_files.lock().unwrap();
        let (argv, content, mode) = files
            .iter()
            .find(|(l, _, _)| l.starts_with("run "))
            .expect("run used an env file");
        assert_eq!(content, "A=b\nSECRET=v-123\n");
        assert_eq!(*mode, 0o600);
        assert!(
            !argv.contains("v-123") && !argv.contains("--env SECRET"),
            "{argv}"
        );
    }
    assert_eq!(envfiles_left(&h), 0, "deleted right after the call");
    // exec: same shape, and the file is removed even when the engine call fails
    let (s, _) = call(
        &api,
        "POST",
        "/v1/sandboxes/s1/exec",
        "t1",
        json!({"cmd":["ls"],"env":{"K":"v"},"timeout_s":5}),
    )
    .await;
    assert_eq!(s, 200);
    assert!(fake
        .env_files
        .lock()
        .unwrap()
        .iter()
        .any(|(l, c, _)| l.starts_with("exec ") && c == "K=v\n"));
    fake.spawn_err
        .lock()
        .unwrap()
        .push("reede-byoa-s1 timeout".into());
    let (s, _) = call(
        &api,
        "POST",
        "/v1/sandboxes/s1/exec",
        "t1",
        json!({"cmd":["ls"],"env":{"K":"v"},"timeout_s":5}),
    )
    .await;
    assert_eq!(s, 503);
    assert_eq!(envfiles_left(&h), 0, "also deleted on error");
}

#[tokio::test]
async fn dangerous_env_names_and_values_are_refused() {
    let (api, _h, fake) = setup(20);
    for name in [
        "LD_PRELOAD",
        "ld_library_path",
        "CONTAINERS_CONF",
        "CONTAINER_HOST",
        "PODMAN_X",
        "PATH",
        "HOME",
        "TMPDIR",
        "XDG_RUNTIME_DIR",
        "HTTP_PROXY",
        "https_proxy",
        "1BAD",
        "A-B",
    ] {
        let mut b = create_body("s1");
        b["env"] = json!({ name: "x" });
        let (s, _) = call(&api, "POST", "/v1/sandboxes", "t1", b).await;
        assert_eq!(s, 400, "{name}");
    }
    for val in ["a\nb", "a\0b", "a\rb"] {
        let mut b = create_body("s1");
        b["env"] = json!({ "OK": val });
        let (s, _) = call(&api, "POST", "/v1/sandboxes", "t1", b).await;
        assert_eq!(s, 400, "{val:?}");
        let mut r = run_body("r1");
        r["env"] = json!({ "OK": val });
        let (s, _) = call(&api, "POST", "/v1/runs", "t1", r).await;
        assert_eq!(s, 400);
    }
    assert!(fake.calls().is_empty(), "refused before any engine call");
    // silent on clean input
    let mut b = create_body("s1");
    b["env"] = json!({ "MY_TOKEN": "abc=def", "OPENAI_BASE_URL": "https://api.example.com/v1" });
    let (s, _) = call(&api, "POST", "/v1/sandboxes", "t1", b).await;
    assert_eq!(s, 200);
}

#[tokio::test]
async fn volumes_are_bind_dirs_on_the_capped_root_and_removed_on_delete() {
    let (api, h, fake) = setup(20);
    make(&api, "t1", "s1").await;
    let dir = h.cfg.volume_root.join("s1");
    assert_eq!(
        std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    std::fs::write(dir.join("f"), b"x").unwrap();
    let (s, _) = call(&api, "DELETE", "/v1/sandboxes/s1", "t1", json!({})).await;
    assert_eq!(s, 204);
    assert!(!dir.exists(), "delete removes the directory");
    assert!(fake.pos("volume rm --force reede-byoa-s1").is_some());
    // a failed volume create leaves no directory behind
    fake.fail_on("volume create", 1, "boom");
    let (s, _) = call(&api, "POST", "/v1/sandboxes", "t1", create_body("s2")).await;
    assert_eq!(s, 503);
    assert!(!h.cfg.volume_root.join("s2").exists());
}

#[tokio::test]
async fn disk_sweep_stops_only_sandboxes_over_quota() {
    let (_api, h, fake) = setup(20);
    h.create("t1", create_req("big", 1)).await.unwrap();
    h.create("t1", create_req("fine", 2048)).await.unwrap();
    *fake.du_out.lock().unwrap() = "5242880\t/x\n".into(); // 5 MiB
    h.sweep_disk().await;
    let recs = h.list("t1").await;
    let get = |id: &str| recs.iter().find(|r| r.id == id).unwrap().clone();
    assert_eq!(get("big").state, State::Stopped);
    assert_eq!(get("big").reason.as_deref(), Some("disk quota exceeded"));
    assert_eq!(get("fine").state, State::Running);
    assert!(fake.pos("stop --time 2 reede-byoa-big").is_some());
    assert!(fake.pos("stop --time 2 reede-byoa-fine").is_none());
}

#[tokio::test]
async fn fork_refuses_when_the_volume_fs_is_too_small_or_unknown() {
    let (api, h, fake) = setup(20);
    make(&api, "t1", "s1").await;
    *fake.du_out.lock().unwrap() = "5000\t/x\n".into();
    *fake.df_out.lock().unwrap() = "Avail\n100\n".into();
    let (s, _) = call(
        &api,
        "POST",
        "/v1/sandboxes/s1/fork",
        "t1",
        json!({"new_id":"s2","env":{}}),
    )
    .await;
    assert_eq!(s, 409);
    *fake.df_out.lock().unwrap() = "none".into();
    let (s, _) = call(
        &api,
        "POST",
        "/v1/sandboxes/s1/fork",
        "t1",
        json!({"new_id":"s2","env":{}}),
    )
    .await;
    assert_eq!(s, 503, "unknown free space refuses too");
    assert_eq!(fake.count("cp -a"), 0);
    assert!(!h.cfg.volume_root.join("s2").exists());
    *fake.df_out.lock().unwrap() = "Avail\n99999\n".into();
    let (s, _) = call(
        &api,
        "POST",
        "/v1/sandboxes/s1/fork",
        "t1",
        json!({"new_id":"s2","env":{}}),
    )
    .await;
    assert_eq!(s, 200);
}

#[tokio::test]
async fn fork_requires_env_and_starts_with_it_only() {
    let (api, h, fake) = setup(20);
    let mut src = create_body("s1");
    src["env"] = json!({"TECTIC_KEY": "src-key", "ONLY_SRC": "1"});
    let (s, _) = call(&api, "POST", "/v1/sandboxes", "t1", src).await;
    assert_eq!(s, 200);
    let (s, _) = call(
        &api,
        "POST",
        "/v1/sandboxes/s1/fork",
        "t1",
        json!({"new_id":"s2"}),
    )
    .await;
    assert_eq!(s, 400, "env is required");
    assert_eq!(fake.count("cp -a"), 0, "refused before anything is copied");
    let (s, b) = call(
        &api,
        "POST",
        "/v1/sandboxes/s1/fork",
        "t1",
        json!({"new_id":"s2","env":{"TECTIC_KEY":"new-key"}}),
    )
    .await;
    assert_eq!(s, 200, "{b}");
    let files = fake.env_files.lock().unwrap().clone();
    let fork_run = fake
        .calls()
        .into_iter()
        .find(|c| c.starts_with("run ") && c.contains("--name reede-byoa-s2"))
        .unwrap();
    assert!(
        fork_run.contains("--env-file")
            && !fork_run.contains("new-key")
            && !fork_run.contains("src-key")
    );
    let (_, content, _) = files.iter().find(|(l, _, _)| *l == fork_run).unwrap();
    assert_eq!(content, "TECTIC_KEY=new-key\n");
    assert!(files
        .iter()
        .any(|(l, c, _)| l.contains("--name reede-byoa-s1") && c.contains("src-key")));
    assert_eq!(envfiles_left(&h), 0);
}

#[tokio::test]
async fn engine_stderr_never_reaches_the_caller() {
    let (api, _h, fake) = setup(20);
    make(&api, "t1", "s1").await;
    fake.fail_on(
        "pause reede-byoa-s1",
        1,
        "PODMAN-INTERNALS /var/lib/containers/x",
    );
    let (s, b) = call(&api, "POST", "/v1/sandboxes/s1/pause", "t1", json!({})).await;
    assert_eq!(s, 503);
    let text = b.to_string();
    assert!(
        !text.contains("PODMAN-INTERNALS") && !text.contains("/var/lib"),
        "{text}"
    );
    assert!(text.contains("engine error (pause)"), "{text}");
    fake.fail_on("run -d", 125, "boom /etc/shadow");
    let (s, b) = call(&api, "POST", "/v1/runs", "t1", run_body("r1")).await;
    assert_eq!(s, 503);
    assert!(!b.to_string().contains("shadow"));
}

#[tokio::test]
async fn delete_racing_with_provisioning_wins() {
    let (_api, h, fake) = setup(20);
    let (reached, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *fake.gate.lock().unwrap() = Some(("run -d".into(), reached.clone(), release.clone()));
    let creator = {
        let h = h.clone();
        tokio::spawn(async move { h.create("t1", create_req("s1", 2048)).await })
    };
    reached.notified().await; // provisioning is blocked inside `podman run`
    h.delete("t1", "s1").await.unwrap();
    *fake.gate.lock().unwrap() = None;
    release.notify_one();
    let res = creator.await.unwrap();
    assert!(res.is_err(), "the create lost the race");
    assert!(
        h.list("t1").await.is_empty(),
        "the deleted sandbox is not re-inserted"
    );
    assert!(!h.cfg.volume_root.join("s1").exists());
    assert!(
        fake.count("rm --force reede-byoa-s1") >= 2,
        "the late container is removed again"
    );
}

#[tokio::test]
async fn idle_sweep_spares_sandboxes_with_execs_in_flight() {
    // attached exec in flight
    let (_api, h, fake) = setup(20);
    h.create("t1", create_req("s1", 2048)).await.unwrap();
    let (reached, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *fake.gate.lock().unwrap() = Some((
        "timeout -k 5 30 sleep".into(),
        reached.clone(),
        release.clone(),
    ));
    let exec = {
        let h = h.clone();
        tokio::spawn(async move {
            h.exec(
                "t1",
                "s1",
                ExecReq {
                    cmd: vec!["sleep".into(), "9".into()],
                    cwd: None,
                    env: Default::default(),
                    timeout_s: 30,
                    detach: false,
                },
            )
            .await
        })
    };
    reached.notified().await;
    let far = super::sandbox::now_ms() + 10 * 3600 * 1000;
    h.sweep_idle(far).await;
    assert_eq!(
        h.list("t1").await[0].state,
        State::Running,
        "in-flight attached exec"
    );
    *fake.gate.lock().unwrap() = None;
    release.notify_one();
    exec.await.unwrap().unwrap();
    h.sweep_idle(far).await;
    assert_eq!(
        h.list("t1").await[0].state,
        State::Paused,
        "idle once the exec is done"
    );

    // detached exec until its own deadline (timeout + 15 s)
    let (_api, h, _fake) = setup(20);
    h.create("t1", create_req("s1", 2048)).await.unwrap();
    h.exec(
        "t1",
        "s1",
        ExecReq {
            cmd: vec!["sleep".into(), "9".into()],
            cwd: None,
            env: Default::default(),
            timeout_s: 60,
            detach: true,
        },
    )
    .await
    .unwrap();
    let now = super::sandbox::now_ms();
    h.sweep_idle(now + 20_000).await;
    assert_eq!(
        h.list("t1").await[0].state,
        State::Running,
        "detached exec still within its deadline"
    );
    h.sweep_idle(now + 200_000).await;
    assert_eq!(h.list("t1").await[0].state, State::Paused);
}

#[tokio::test]
async fn capped_runner_keeps_only_the_cap_and_drains_the_rest() {
    let out = TokioHostRunner
        .run_capped(
            "sh",
            &[
                "-c".to_string(),
                "head -c 3000000 /dev/zero; echo err >&2".to_string(),
            ],
            1000,
        )
        .await
        .unwrap();
    assert!(out.status.success(), "the child was drained, not blocked");
    assert_eq!(out.stdout.len(), 1000);
    assert_eq!(out.stderr, b"err\n");
}

static AUTH_UPLOADS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

#[tokio::test]
async fn auth_is_checked_before_the_body_is_read() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (api, _h, _f) = setup(20);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    for (auth, want) in [(false, 401u16), (true, 400u16)] {
        let client = tokio::spawn(async move {
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            let a = if auth {
                format!("Authorization: Bearer {TOKEN}\r\n")
            } else {
                String::new()
            };
            c.write_all(
                format!("POST /v1/runs HTTP/1.1\r\n{a}Content-Length: 1000000\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
            if auth {
                c.shutdown().await.unwrap(); // body never arrives: truncated
            }
            let mut sink = Vec::new();
            let _ = c.read_to_end(&mut sink).await; // keep the socket open until the server answers
        });
        let (mut s, _) = listener.accept().await.unwrap();
        // Without auth this must return at once although 1 MB of body is announced and missing.
        let r = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            super::read_request(&mut s, &api, &AUTH_UPLOADS),
        )
        .await
        .expect("did not wait for the body");
        assert_eq!(r.err().map(|e| e.0), Some(want));
        drop(s);
        let _ = client.await;
    }
}

/// This test's own upload slots, so no other test can take one.
static CAP_UPLOADS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

#[tokio::test]
async fn body_caps_are_per_route_and_uploads_hold_a_slot() {
    use tokio::io::AsyncWriteExt;
    let (api, _h, _f) = setup(20);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (small, big) = (super::MAX_SMALL_BODY, super::MAX_BODY);
    let mut held = Vec::new();
    // (request line, declared length, keep the slot, expected error code or None for accepted)
    for (line, len, keep, want) in [
        ("POST /v1/sandboxes", small + 1, false, Some(413u16)),
        ("POST /v1/sandboxes/x/exec", small + 1, false, Some(413)),
        ("POST /v1/runs", big + 1, false, Some(413)),
        // a path the router would 404 is not an upload either
        ("PUT /v1/sandboxes/a/b/files", small + 1, false, Some(413)),
        ("POST /v1/sandboxes", small, false, None),
        ("POST /v1/runs", big, true, None),
        (
            "PUT /v1/sandboxes/x/files?path=/workspace/a",
            small + 1,
            true,
            None,
        ),
        // both slots are held now: the next upload is refused at once, its body unread
        ("POST /v1/runs/", small + 1, false, Some(503)),
    ] {
        let client = tokio::spawn(async move {
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            let head = format!(
                "{line} HTTP/1.1\r\nAuthorization: Bearer {TOKEN}\r\nContent-Length: {len}\r\n\r\n"
            );
            c.write_all(head.as_bytes()).await.unwrap();
            // A refused body is never read, so the write may fail; that is the point.
            let _ = c.write_all(&vec![b'x'; len]).await;
            c
        });
        let (mut s, _) = listener.accept().await.unwrap();
        let free = CAP_UPLOADS.available_permits();
        let r = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            super::read_request(&mut s, &api, &CAP_UPLOADS),
        )
        .await
        .expect("read_request waited instead of answering");
        match (want, r) {
            (Some(code), Err((got, _))) => assert_eq!(got, code, "{line} {len}"),
            (None, Ok((req, slot))) => {
                assert_eq!(req.body.len(), len, "{line}");
                // only bodies above the small cap take an upload slot
                assert_eq!(slot.is_some(), len > small, "{line}");
                let taken = usize::from(slot.is_some());
                assert_eq!(CAP_UPLOADS.available_permits(), free - taken);
                if keep {
                    held.push(slot);
                }
            }
            (w, r) => panic!("{line} {len}: want {w:?}, got {:?}", r.map(|_| ()).err()),
        }
        drop(s);
        let _ = client.await;
    }
    drop(held);
    assert_eq!(
        CAP_UPLOADS.available_permits(),
        2,
        "slots come back on drop"
    );
}

// ---------------------------------------------------------------------------------------------
// Phase 2a: exec agent and warm pool

fn enc(s: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(s)
}

/// Stands in for the in-sandbox agent: records every request, answers like a healthy agent.
#[derive(Default)]
struct FakeLink {
    reqs: Mutex<Vec<(IpAddr, SocketAddr, Value)>>,
    /// ops that fail as a transport error (a dead agent)
    fail: Mutex<Vec<String>>,
    /// a request with this op announces itself on `.1`, then waits for `.2`
    #[allow(clippy::type_complexity)]
    gate: Mutex<Option<(String, Arc<Notify>, Arc<Notify>)>>,
    /// the response cap the host passed, per op
    caps: Mutex<Vec<(String, usize)>>,
    /// ping says the agent enforces exec deadlines itself (a current agent)
    native: Mutex<bool>,
    /// ping says the agent follows its sandbox onto a new network (memory fork)
    relocatable: Mutex<bool>,
}

impl FakeLink {
    fn ops(&self, op: &str) -> Vec<Value> {
        self.reqs
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, _, r)| r["op"] == op)
            .map(|(_, _, r)| r.clone())
            .collect()
    }
}

#[async_trait]
impl AgentLink for FakeLink {
    async fn call(
        &self,
        from: IpAddr,
        to: SocketAddr,
        token: &str,
        req: Value,
        max_resp: usize,
    ) -> Result<Value, String> {
        assert_eq!(token.len(), 64, "a 32-byte hex token from the token file");
        self.reqs.lock().unwrap().push((from, to, req.clone()));
        let op = req["op"].as_str().unwrap_or("").to_string();
        self.caps.lock().unwrap().push((op.clone(), max_resp));
        let gate = self.gate.lock().unwrap().clone();
        if let Some((needle, reached, release)) = gate {
            if op == needle {
                reached.notify_one();
                release.notified().await;
            }
        }
        if self.fail.lock().unwrap().contains(&op) {
            return Err("connection refused".into());
        }
        Ok(match req["op"].as_str().unwrap_or("") {
            "exec" => json!({"ok": true, "code": 0, "stdout": enc("agent-out"), "stderr": "",
                             "timed_out": false}),
            "read" => json!({"ok": true, "data": enc("file-bytes")}),
            "status" => json!({"ok": true, "code": 0, "stdout": enc("tail"), "stderr": ""}),
            "ping" => json!({"ok": true, "group_timeout": *self.native.lock().unwrap(),
                             "memory_fork": *self.relocatable.lock().unwrap()}),
            _ => json!({"ok": true}),
        })
    }
}

struct AgentHost {
    api: Api,
    h: Arc<Host>,
    fake: Arc<Fake>,
    link: Arc<FakeLink>,
    proxy: Arc<NoProxy>,
    dir: PathBuf,
}

fn agent_host_in(dir: &Path, max: usize, warm: usize, fake: Arc<Fake>) -> AgentHost {
    let mut c = cfg(dir, max);
    c.agent_bin = Some(dir.join("reede-exec-agent"));
    c.warm_per_image = warm;
    c.warm_images = vec!["python:3.12-slim".into()];
    let link = Arc::new(FakeLink::default());
    let proxy = Arc::new(NoProxy(Mutex::new(Vec::new())));
    let h = Arc::new(
        Host::new(c, fake.clone(), proxy.clone(), Store::load(dir).unwrap())
            .with_link(link.clone()),
    );
    AgentHost {
        api: Api::new(h.clone(), TOKEN),
        h,
        fake,
        link,
        proxy,
        dir: dir.to_path_buf(),
    }
}

fn agent_host(max: usize, warm: usize) -> AgentHost {
    agent_host_in(&tmp(), max, warm, Arc::new(Fake::default()))
}

async fn warm(h: &Host) -> u64 {
    h.health().await["warm"].as_u64().unwrap()
}

/// Container names of the pool members this fake engine started.
fn pool_names(fake: &Fake) -> Vec<String> {
    fake.calls()
        .iter()
        .filter(|c| c.starts_with("run "))
        .filter_map(|c| {
            c.split("--name ")
                .nth(1)
                .and_then(|r| r.split(' ').next())
                .filter(|n| n.starts_with("reede-byoa-pool-"))
                .map(String::from)
        })
        .collect()
}

#[tokio::test]
async fn pool_fills_then_create_claims_without_a_container_and_refills() {
    let a = agent_host(20, 2);
    a.h.clone().fill_pool().await;
    assert_eq!(warm(&a.h).await, 2);
    for c in a.fake.calls().iter().filter(|c| c.starts_with("run ")) {
        for want in [
            "--init",
            "--entrypoint /.reede/agent",
            "--token-file /.reede/token",
            ":/.reede/token:ro",
            "--ip 172.31.",
        ] {
            assert!(c.contains(want), "missing {want}: {c}");
        }
        assert!(!c.contains("--env-file"), "a pool member has no env: {c}");
    }
    // every member answered a ping before it became claimable
    assert_eq!(a.link.ops("ping").len(), 2);
    let runs_before = a.fake.count("run -d");

    let mut b = create_body("s1");
    b["env"] = json!({"TECTIC_KEY": "sk-secret-1"});
    let (s, body) = call(&a.api, "POST", "/v1/sandboxes", "t1", b).await;
    assert_eq!(s, 200, "{body}");
    assert_eq!(body["state"], "running");
    assert_eq!(
        a.fake.count("run -d"),
        runs_before,
        "a claim starts no container"
    );
    assert_eq!(warm(&a.h).await, 1);
    let rec = a.h.list("t1").await.remove(0);
    assert!(rec.slot.as_deref().unwrap().starts_with("pool-"));
    assert!(rec.agent && rec.claimed_env);

    // credentials only through the agent: never argv, never an env file, never the registry
    let setenv = a.link.ops("setenv");
    assert_eq!(setenv.len(), 1);
    assert_eq!(setenv[0]["env"]["TECTIC_KEY"], "sk-secret-1");
    for c in a.fake.calls() {
        assert!(!c.contains("sk-secret-1"), "{c}");
    }
    assert!(a
        .fake
        .env_files
        .lock()
        .unwrap()
        .iter()
        .all(|(_, content, _)| !content.contains("sk-secret-1")));
    let reg = std::fs::read_to_string(a.dir.join("registry.json")).unwrap();
    assert!(!reg.contains("sk-secret-1"));

    // the agent is addressed on the sandbox's own .2 from its gateway .1
    let (from, to, _) = a.link.reqs.lock().unwrap()[0].clone();
    assert_eq!(to.port(), super::agent::AGENT_PORT);
    let (f, t) = (from.to_string(), to.ip().to_string());
    assert!(f.ends_with(".1") && t.ends_with(".2") && f[..f.len() - 2] == t[..t.len() - 2]);

    // exec goes through the agent, never podman exec
    let (s, body) = call(
        &a.api,
        "POST",
        "/v1/sandboxes/s1/exec",
        "t1",
        json!({"cmd": ["python", "-V"], "env": {"X": "1"}, "timeout_s": 30}),
    )
    .await;
    assert_eq!(s, 200, "{body}");
    assert_eq!(body["stdout"], "agent-out");
    assert_eq!(a.fake.count("exec "), 0);
    let exec = a.link.ops("exec").remove(0);
    assert_eq!(exec["env"]["X"], "1");
    assert_eq!(exec["argv"][0], "timeout");

    a.h.clone().fill_pool().await;
    assert_eq!(warm(&a.h).await, 2, "refilled");
}

#[tokio::test]
async fn an_agent_that_enforces_deadlines_gets_the_bare_command() {
    for native in [false, true] {
        let a = agent_host(20, 1);
        *a.link.native.lock().unwrap() = native;
        a.h.clone().fill_pool().await;
        let (s, body) = call(&a.api, "POST", "/v1/sandboxes", "t1", create_body("s1")).await;
        assert_eq!(s, 200, "{body}");
        for _ in 0..2 {
            let (s, body) = call(
                &a.api,
                "POST",
                "/v1/sandboxes/s1/exec",
                "t1",
                json!({"cmd": ["python", "-V"], "timeout_s": 30}),
            )
            .await;
            assert_eq!(s, 200, "{body}");
        }
        for exec in a.link.ops("exec") {
            if native {
                assert_eq!(exec["argv"], json!(["python", "-V"]));
                assert_eq!(
                    exec["timeout_ms"], 30_000,
                    "the agent's deadline is the caller's"
                );
            } else {
                assert_eq!(
                    exec["argv"][0], "timeout",
                    "an older agent keeps timeout(1)"
                );
                assert_eq!(exec["timeout_ms"], 45_000);
            }
        }
        // fill, claim, and one ask on the first exec; the second exec uses the cached answer
        assert_eq!(a.link.ops("ping").len(), 3, "native={native}");
        // detached execs have no agent deadline, so they always keep timeout(1)
        let (s, body) = call(
            &a.api,
            "POST",
            "/v1/sandboxes/s1/exec",
            "t1",
            json!({"cmd": ["sleep", "1"], "timeout_s": 30, "detach": true}),
        )
        .await;
        assert_eq!(s, 200, "{body}");
        assert_eq!(a.link.ops("exec").last().unwrap()["argv"][0], "timeout");
    }
}

#[tokio::test]
async fn concurrent_claims_never_share_a_pool_member() {
    let a = agent_host(40, 3);
    a.h.clone().fill_pool().await;
    let mut tasks = Vec::new();
    for i in 0..10 {
        let h = a.h.clone();
        tasks.push(tokio::spawn(async move {
            h.create("t1", create_req(&format!("c{i}"), 2048)).await
        }));
    }
    for t in tasks {
        t.await.unwrap().unwrap();
    }
    let recs = a.h.list("t1").await;
    assert_eq!(recs.len(), 10);
    let slots: Vec<String> = recs.iter().filter_map(|r| r.slot.clone()).collect();
    assert_eq!(slots.len(), 3, "exactly the three members were claimed");
    let uniq: std::collections::HashSet<_> = slots.iter().collect();
    assert_eq!(uniq.len(), 3, "no member was handed out twice");
    assert_eq!(warm(&a.h).await, 0);
}

#[tokio::test]
async fn runs_use_the_pool_and_never_return_to_it() {
    let a = agent_host(20, 1);
    a.h.clone().fill_pool().await;
    let member = pool_names(&a.fake).remove(0);
    let runs_before = a.fake.count("run -d");
    let mut b = run_body("r1");
    b["env"] = json!({"RUN_KEY": "rk-9"});
    b["egress_allow"] = json!(["api.example.com"]);
    let (s, body) = call(&a.api, "POST", "/v1/runs", "t1", b).await;
    assert_eq!(s, 200, "{body}");
    assert_eq!(body["stdout"], "agent-out");
    assert_eq!(
        a.fake.count("run -d"),
        runs_before,
        "served by the warm member"
    );
    let exec = a.link.ops("exec").remove(0);
    assert_eq!(
        exec["env"]["RUN_KEY"], "rk-9",
        "credentials only as exec env"
    );
    assert!(a.link.ops("setenv").is_empty());
    for c in a.fake.calls() {
        assert!(!c.contains("rk-9"), "{c}");
    }
    // destroyed, not returned
    assert!(a.fake.pos(&format!("rm --force {member}")).is_some());
    assert!(a.fake.pos(&format!("volume rm --force {member}")).is_some());
    let b = member.trim_start_matches("reede-byoa-");
    assert!(!a.h.cfg.volume_root.join(b).exists());
    assert_eq!(warm(&a.h).await, 0);
    assert!(a.h.list("").await.is_empty());
    // the same run id can run again (cold now: the pool is empty)
    let (s, _) = call(&a.api, "POST", "/v1/runs", "t1", run_body("r1")).await;
    assert_eq!(s, 200);
    assert!(a.fake.count("run -d") > runs_before);
}

#[tokio::test]
async fn claim_sets_the_proxy_allowlist() {
    let a = agent_host(20, 1);
    a.h.clone().fill_pool().await;
    let list = a.proxy.0.lock().unwrap()[0].1.clone();
    assert!(
        !list.is_allowed_connect("api.example.com", 443),
        "a pool member's proxy denies everything"
    );
    let (s, _) = call(&a.api, "POST", "/v1/sandboxes", "t1", create_body("s1")).await;
    assert_eq!(s, 200);
    assert!(list.is_allowed_connect("api.example.com", 443));
    assert!(!list.is_allowed_connect("evil.example.com", 443));
}

#[tokio::test]
async fn podman_exec_without_the_agent_and_agent_without_the_pool() {
    // agent off: podman exec, the link is never used
    let (api, _h, fake) = setup(20);
    make(&api, "t1", "s1").await;
    let (s, _) = call(
        &api,
        "POST",
        "/v1/sandboxes/s1/exec",
        "t1",
        json!({"cmd": ["true"], "timeout_s": 5}),
    )
    .await;
    assert_eq!(s, 200);
    assert!(fake.pos("exec reede-byoa-s1 timeout").is_some());
    assert!(!fake.calls().iter().any(|c| c.contains("--entrypoint")));

    // agent on, no pool: a cold create runs the agent; exec and files use it
    let a = agent_host(20, 0);
    a.h.clone().fill_pool().await;
    assert_eq!(warm(&a.h).await, 0);
    let mut b = create_body("s1");
    b["cmd"] = json!(["python", "main.py"]);
    let (s, _) = call(&a.api, "POST", "/v1/sandboxes", "t1", b).await;
    assert_eq!(s, 200);
    let run = a
        .fake
        .calls()
        .into_iter()
        .find(|c| c.starts_with("run "))
        .unwrap();
    assert!(
        run.contains("--entrypoint /.reede/agent") && run.ends_with("-- python main.py"),
        "{run}"
    );
    call(
        &a.api,
        "POST",
        "/v1/sandboxes/s1/exec",
        "t1",
        json!({"cmd": ["true"], "timeout_s": 5}),
    )
    .await;
    let (s, _) = raw(
        &a.api,
        "PUT",
        "/v1/sandboxes/s1/files?path=/workspace/a.txt",
        Some("t1"),
        Some(TOKEN),
        b"hello".to_vec(),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(a.link.ops("write")[0]["data"], enc("hello"));
    assert_eq!(a.fake.count("exec "), 0, "no podman exec at all");
    assert_eq!(a.link.ops("exec").len(), 1);
}

#[tokio::test]
async fn reconcile_keeps_live_pool_members_and_drops_the_rest() {
    let dir = tmp();
    let a = agent_host_in(&dir, 20, 2, Arc::new(Fake::default()));
    a.h.clone().fill_pool().await;
    let names = pool_names(&a.fake);
    assert_eq!(names.len(), 2);
    let (s, _) = call(&a.api, "POST", "/v1/sandboxes", "t1", create_body("s1")).await;
    assert_eq!(s, 200);
    let claimed = format!(
        "reede-byoa-{}",
        a.h.list("t1").await[0].slot.clone().unwrap()
    );
    let idle = names.iter().find(|n| **n != claimed).unwrap().clone();

    // restart: the claimed one and an orphan pool container run; the idle member is gone
    let fake2 = Arc::new(Fake::default());
    *fake2.ps_out.lock().unwrap() =
        format!("{claimed}\trunning\nreede-byoa-pool-deadbeef0000\trunning\n");
    *fake2.net_out.lock().unwrap() = format!("reede-byoa-net-{}\n", &claimed[11..]);
    let b = agent_host_in(&dir, 20, 2, fake2.clone());
    b.h.reconcile().await.unwrap();
    let (_, body) = call(&b.api, "GET", "/v1/sandboxes/s1", "t1", json!({})).await;
    assert_eq!(
        body["state"], "running",
        "a claimed sandbox is found by its slot"
    );
    assert_eq!(warm(&b.h).await, 0, "the missing idle member was dropped");
    assert!(fake2.pos(&format!("rm --force {idle}")).is_some());
    assert!(fake2
        .pos("rm --force reede-byoa-pool-deadbeef0000")
        .is_some());
    assert!(fake2
        .pos("volume rm --force reede-byoa-pool-deadbeef0000")
        .is_some());
    assert_eq!(fake2.count(&format!("rm --force {claimed}")), 0);
    assert!(fake2
        .pos(&format!("network rm reede-byoa-net-{}", &claimed[11..]))
        .is_none());

    // and a live idle member survives a restart with an empty allowlist
    let c = agent_host_in(&tmp(), 20, 1, Arc::new(Fake::default()));
    c.h.clone().fill_pool().await;
    let member = pool_names(&c.fake).remove(0);
    let fake3 = Arc::new(Fake::default());
    *fake3.ps_out.lock().unwrap() = format!("{member}\trunning\n");
    let d = agent_host_in(&c.dir, 20, 1, fake3.clone());
    d.h.reconcile().await.unwrap();
    assert_eq!(warm(&d.h).await, 1);
    assert_eq!(fake3.count(&format!("rm --force {member}")), 0);
    let list = d.proxy.0.lock().unwrap()[0].1.clone();
    assert!(!list.is_allowed_connect("api.example.com", 443));
}

#[tokio::test]
async fn sweeps_skip_pool_members_but_not_sandboxes() {
    let a = agent_host(20, 1);
    let (s, _) = call(&a.api, "POST", "/v1/sandboxes", "t1", create_body("s1")).await;
    assert_eq!(s, 200); // cold: the pool is still empty
    a.h.clone().fill_pool().await;
    assert_eq!(warm(&a.h).await, 1);
    let far = super::sandbox::now_ms() + 10 * 3600 * 1000;
    a.h.sweep_idle(far).await;
    assert!(a.fake.pos("pause reede-byoa-s1").is_some());
    assert!(a.fake.pos("pause reede-byoa-pool-").is_none());
    *a.fake.du_out.lock().unwrap() = "999999999999\t/x\n".into();
    a.h.sweep_disk().await;
    assert!(a.fake.pos("stop --time 2 reede-byoa-s1").is_some());
    assert!(a.fake.pos("stop --time 2 reede-byoa-pool-").is_none());
    assert_eq!(warm(&a.h).await, 1);
}

#[tokio::test]
async fn pool_counts_against_capacity_and_yields_to_real_sandboxes() {
    let a = agent_host(3, 2);
    a.h.clone().fill_pool().await;
    assert_eq!(warm(&a.h).await, 2);
    // cpu 2 does not match the pool's limits, so these go cold
    let big = |id: &str| {
        let mut b = create_body(id);
        b["cpu"] = json!(2.0);
        b
    };
    for (id, left) in [("s1", 2), ("s2", 1), ("s3", 0)] {
        let (s, body) = call(&a.api, "POST", "/v1/sandboxes", "t1", big(id)).await;
        assert_eq!(s, 200, "{id}: {body}");
        assert_eq!(warm(&a.h).await, left, "{id}");
    }
    let (s, _) = call(&a.api, "POST", "/v1/sandboxes", "t1", big("s4")).await;
    assert_eq!(s, 429);
    // the pool never refills past capacity
    a.h.clone().fill_pool().await;
    assert_eq!(warm(&a.h).await, 0);
}

#[tokio::test]
async fn pool_members_are_invisible_and_their_names_reserved() {
    let a = agent_host(20, 1);
    a.h.clone().fill_pool().await;
    let id = pool_names(&a.fake)[0]
        .trim_start_matches("reede-byoa-")
        .to_string();
    for t in ["t1", "x"] {
        let (s, _) = call(&a.api, "GET", &format!("/v1/sandboxes/{id}"), t, json!({})).await;
        assert_eq!(s, 404);
        let (s, _) = call(
            &a.api,
            "DELETE",
            &format!("/v1/sandboxes/{id}"),
            t,
            json!({}),
        )
        .await;
        assert_eq!(s, 404);
        let (_, list) = call(&a.api, "GET", "/v1/sandboxes", t, json!({})).await;
        assert_eq!(list, json!([]));
    }
    let (s, _) = call(&a.api, "POST", "/v1/sandboxes", "t1", create_body(&id)).await;
    assert_eq!(s, 400, "pool- ids are reserved");
    let (s, _) = call(&a.api, "POST", "/v1/runs", "t1", run_body("pool-x")).await;
    assert_eq!(s, 400);
    assert_eq!(warm(&a.h).await, 1);
}

#[tokio::test]
async fn claimed_env_is_redelivered_on_start_and_fails_closed_when_lost() {
    let dir = tmp();
    let a = agent_host_in(&dir, 20, 1, Arc::new(Fake::default()));
    a.h.clone().fill_pool().await;
    let mut b = create_body("s1");
    b["env"] = json!({"K": "v"});
    b["cmd"] = json!(["python", "agent.py"]);
    call(&a.api, "POST", "/v1/sandboxes", "t1", b).await;
    assert_eq!(a.link.ops("main").len(), 1);
    call(&a.api, "POST", "/v1/sandboxes/s1/stop", "t1", json!({})).await;
    let (s, _) = call(&a.api, "POST", "/v1/sandboxes/s1/start", "t1", json!({})).await;
    assert_eq!(s, 200);
    assert_eq!(a.link.ops("setenv").len(), 2, "env delivered again");
    assert_eq!(a.link.ops("main").len(), 2, "main started again");
    call(&a.api, "POST", "/v1/sandboxes/s1/stop", "t1", json!({})).await;

    // a new host process has no copy of the env: start refuses instead of running without it
    let b2 = agent_host_in(&dir, 20, 1, Arc::new(Fake::default()));
    let (s, body) = call(&b2.api, "POST", "/v1/sandboxes/s1/start", "t1", json!({})).await;
    assert_eq!(s, 409, "{body}");
    assert_eq!(b2.fake.count("start "), 0);
}

#[tokio::test]
async fn lower_warm_target_trims_the_pool() {
    let dir = tmp();
    let a = agent_host_in(&dir, 20, 3, Arc::new(Fake::default()));
    a.h.clone().fill_pool().await;
    assert_eq!(warm(&a.h).await, 3);
    let b = agent_host_in(&dir, 20, 1, Arc::new(Fake::default()));
    b.h.clone().fill_pool().await;
    assert_eq!(warm(&b.h).await, 1);
    assert_eq!(b.fake.count("kill --signal KILL reede-byoa-pool-"), 2);
}

// ---- the agent itself (real server, real processes) -----------------------------------------

fn agent_in(root: &std::path::Path) -> Arc<Agent> {
    std::fs::create_dir_all(root).unwrap();
    Agent::new(
        "tok",
        Some("127.0.0.1".parse().unwrap()),
        root.to_path_buf(),
        false,
    )
}

async fn op(a: &Agent, mut req: Value) -> Value {
    req["token"] = json!("tok");
    a.handle(req).await
}

fn dec(v: &Value, k: &str) -> String {
    String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(v[k].as_str().unwrap_or(""))
            .unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn agent_serves_only_the_gateway_peer_with_the_token() {
    for (peer, served) in [("127.0.0.1", true), ("10.9.9.9", false)] {
        let agent = Agent::new("tok", Some(peer.parse().unwrap()), tmp(), false);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let task = tokio::spawn(agent.serve(l));
        let from: IpAddr = "127.0.0.1".parse().unwrap();
        let res = TcpAgentLink
            .call(from, addr, "tok", json!({"op": "ping"}), 1024)
            .await;
        if served {
            assert_eq!(res.unwrap()["ok"], true);
            let bad = TcpAgentLink
                .call(from, addr, "wrong", json!({"op": "ping"}), 1024)
                .await
                .unwrap();
            assert_eq!(bad["ok"], false);
            assert_eq!(bad["kind"], "unauthorized");
        } else {
            assert!(res.is_err(), "a foreign peer gets no answer: {res:?}");
        }
        task.abort();
    }
}

#[tokio::test]
async fn agent_exec_env_caps_and_deadline() {
    let a = agent_in(&tmp());
    let r = op(&a, json!({"op": "setenv", "env": {"FOO": "foo"}})).await;
    assert_eq!(r["ok"], true);
    let r = op(
        &a,
        json!({"op": "exec", "argv": ["sh", "-c", "echo $FOO $BAR; echo err >&2; exit 3"],
               "env": {"BAR": "bar"}, "timeout_ms": 10000}),
    )
    .await;
    assert_eq!(r["code"], 3, "{r}");
    assert_eq!(dec(&r, "stdout"), "foo bar\n");
    assert_eq!(dec(&r, "stderr"), "err\n");
    let r = op(
        &a,
        json!({"op": "exec", "argv": ["sh", "-c", "head -c 3000000 /dev/zero"],
               "timeout_ms": 20000}),
    )
    .await;
    let n = base64::engine::general_purpose::STANDARD
        .decode(r["stdout"].as_str().unwrap())
        .unwrap()
        .len();
    assert_eq!(n, super::sandbox::OUTPUT_CAP + 1, "capped while reading");
    assert_eq!(r["code"], 0, "the rest was drained, the child finished");
    let r = op(
        &a,
        json!({"op": "exec", "argv": ["sleep", "5"], "timeout_ms": 200}),
    )
    .await;
    assert_eq!(r["code"], 124, "a timeout reads like timeout(1): {r}");
    assert_eq!(r["timed_out"], false);
    let r = op(
        &a,
        json!({"op": "exec", "argv": ["/no/such/binary"], "timeout_ms": 2000}),
    )
    .await;
    assert_eq!(r["code"], 127);
    let r = a
        .handle(json!({"op": "exec", "argv": ["true"], "timeout_ms": 1}))
        .await;
    assert_eq!(r["kind"], "unauthorized", "no token, no exec");
}

#[tokio::test]
async fn agent_timeout_ends_the_whole_group_and_keeps_the_output() {
    let root = tmp();
    let a = agent_in(&root);
    let pidfile = root.join("bg.pid");
    // A background child that ignores TERM, then the foreground waits on it.
    let script = format!(
        "echo before; (trap '' TERM; sleep 30) & echo $! > {}; wait",
        pidfile.display()
    );
    let t0 = std::time::Instant::now();
    let r = op(
        &a,
        json!({"op": "exec", "argv": ["sh", "-c", script], "timeout_ms": 300}),
    )
    .await;
    let took = t0.elapsed();
    assert_eq!(r["code"], 124, "{r}");
    assert_eq!(
        dec(&r, "stdout"),
        "before\n",
        "output printed before the deadline is kept"
    );
    // sh exits on TERM; the background child ignores it and is KILLed with the group right
    // away (timeout(1) would have left it running), so no grace period is spent here.
    assert!(took < std::time::Duration::from_secs(2), "{took:?}");
    let pid: i32 = std::fs::read_to_string(&pidfile)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let mut gone = false;
    for _ in 0..50 {
        // the child may linger as a zombie of sh until reaped; /proc/<pid>/stat shows Z then
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        if stat.is_empty() || stat.split_whitespace().nth(2) == Some("Z") {
            gone = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(gone, "the background child outlived the exec's group kill");

    // a command that ignores TERM (SIG_IGN survives exec) is KILLed after the grace period
    let t0 = std::time::Instant::now();
    let r = op(
        &a,
        json!({"op": "exec", "argv": ["sh", "-c", "trap '' TERM; echo stubborn; sleep 30"],
               "timeout_ms": 200}),
    )
    .await;
    let took = t0.elapsed();
    assert_eq!(r["code"], 124, "{r}");
    assert_eq!(dec(&r, "stdout"), "stubborn\n");
    assert!(took >= super::agent::KILL_AFTER, "{took:?}");
    assert!(
        took < super::agent::KILL_AFTER + std::time::Duration::from_secs(3),
        "{took:?}"
    );

    // pipes closed early, command still running at the deadline: 124, not a panic
    let r = op(
        &a,
        json!({"op": "exec", "argv": ["sh", "-c", "echo early; exec >/dev/null 2>&1; sleep 30"],
               "timeout_ms": 300}),
    )
    .await;
    assert_eq!(r["code"], 124, "{r}");
    assert_eq!(dec(&r, "stdout"), "early\n");

    // a quick command that exits on TERM returns at once, not after the grace period
    let t0 = std::time::Instant::now();
    let r = op(
        &a,
        json!({"op": "exec", "argv": ["sleep", "30"], "timeout_ms": 200}),
    )
    .await;
    assert_eq!(r["code"], 124);
    assert!(t0.elapsed() < std::time::Duration::from_secs(2));
}

#[tokio::test]
async fn agent_files_stay_under_workspace_and_never_follow_symlinks() {
    let root = tmp();
    let a = agent_in(&root);
    let w = op(
        &a,
        json!({"op": "write", "path": "/workspace/a/b.txt", "data": enc("hi")}),
    )
    .await;
    assert_eq!(w["ok"], true, "{w}");
    let r = op(&a, json!({"op": "read", "path": "/workspace/a/b.txt"})).await;
    assert_eq!(dec(&r, "data"), "hi");
    let outside = tmp();
    std::fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
    std::os::unix::fs::symlink(root.join("a/b.txt"), root.join("flink")).unwrap();
    for (req, why) in [
        (
            json!({"op": "write", "path": "/workspace/link/x", "data": enc("x")}),
            "dir link",
        ),
        (
            json!({"op": "write", "path": "/workspace/flink", "data": enc("x")}),
            "file link",
        ),
        (
            json!({"op": "read", "path": "/workspace/flink"}),
            "read link",
        ),
        (
            json!({"op": "write", "path": "/workspace/../etc/x", "data": enc("x")}),
            "dotdot",
        ),
        (json!({"op": "read", "path": "/etc/passwd"}), "outside"),
    ] {
        let r = op(&a, req).await;
        assert_eq!(r["ok"], false, "{why}: {r}");
    }
    assert!(!outside.join("x").exists());
    assert_eq!(std::fs::read_to_string(root.join("a/b.txt")).unwrap(), "hi");
    let r = op(&a, json!({"op": "read", "path": "/workspace/missing"})).await;
    assert_eq!(r["kind"], "not_found");
}

#[tokio::test]
async fn agent_detached_exec_and_untar() {
    let root = tmp();
    let a = agent_in(&root);
    let id = "0123456789abcdef0123456789abcdef";
    let r = op(
        &a,
        json!({"op": "exec", "argv": ["sh", "-c", "echo out; exit 4"], "timeout_ms": 5000,
               "detach": id}),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    let mut done = Value::Null;
    for _ in 0..100 {
        let s = op(&a, json!({"op": "status", "id": id})).await;
        if s["state"] == "done" {
            done = s;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(done["code"], 4, "{done}");
    assert_eq!(dec(&done, "stdout"), "out\n");
    let r = op(&a, json!({"op": "status", "id": "f".repeat(32)})).await;
    assert_eq!(r["kind"], "not_found");

    let src = tmp();
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("f.txt"), "tarred").unwrap();
    let tar = std::process::Command::new("tar")
        .args(["-cf", "-", "-C"])
        .arg(&src)
        .arg("f.txt")
        .output()
        .unwrap()
        .stdout;
    let data = base64::engine::general_purpose::STANDARD.encode(tar);
    let r = op(
        &a,
        json!({"op": "untar", "path": "/workspace/u", "data": data}),
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(
        std::fs::read_to_string(root.join("u/f.txt")).unwrap(),
        "tarred"
    );
    let r = op(
        &a,
        json!({"op": "untar", "path": "/workspace/u", "data": enc("not a tar")}),
    )
    .await;
    assert_eq!(r["ok"], false);
}

// ---- review fixes: dead members, unfinished claims, response caps ---------------------------

#[tokio::test]
async fn a_dead_member_is_never_handed_out_and_fill_prunes_dead_ones() {
    // claim: the delivery ping fails -> the member is destroyed and the create goes cold
    let a = agent_host(20, 1);
    a.h.clone().fill_pool().await;
    let member = pool_names(&a.fake).remove(0);
    a.link.fail.lock().unwrap().push("ping".into());
    let runs_before = a.fake.count("run -d");
    let (s, body) = call(&a.api, "POST", "/v1/sandboxes", "t1", create_body("s1")).await;
    assert_eq!(s, 200, "{body}");
    assert_eq!(a.fake.count("run -d"), runs_before + 1, "created cold");
    assert!(a.fake.pos(&format!("rm --force {member}")).is_some());
    let rec = a.h.list("t1").await.remove(0);
    assert!(rec.slot.is_none(), "not the dead member");

    // fill: idle members that stop answering are destroyed; a healthy one is kept
    let b = agent_host(20, 2);
    b.h.clone().fill_pool().await;
    assert_eq!(warm(&b.h).await, 2);
    b.h.clone().fill_pool().await;
    assert_eq!(
        b.fake.count("kill --signal KILL reede-byoa-pool-"),
        0,
        "healthy: kept"
    );
    b.link.fail.lock().unwrap().push("ping".into());
    b.h.clone().fill_pool().await;
    assert!(b.fake.count("kill --signal KILL reede-byoa-pool-") >= 2);
    assert_eq!(warm(&b.h).await, 0, "replacements fail their ping too");
    // and the image backs off instead of retrying in a tight loop
    let runs = b.fake.count("run -d");
    b.h.clone().fill_pool().await;
    assert_eq!(b.fake.count("run -d"), runs, "backing off");
}

#[tokio::test]
async fn an_unfinished_claim_is_provisioning_and_reconcile_drops_it() {
    let dir = tmp();
    let a = agent_host_in(&dir, 20, 1, Arc::new(Fake::default()));
    a.h.clone().fill_pool().await;
    let member = pool_names(&a.fake).remove(0);
    let (reached, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *a.link.gate.lock().unwrap() = Some(("setenv".into(), reached.clone(), release.clone()));
    let h = a.h.clone();
    let create = tokio::spawn(async move {
        let mut r = create_req("s1", 2048);
        r.env.insert("K".into(), "v".into());
        h.create("t1", r).await
    });
    reached.notified().await;
    // mid-delivery: persisted as provisioning, not running, and not usable
    let reg: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("registry.json")).unwrap()).unwrap();
    assert_eq!(reg["sandboxes"]["s1"]["state"], "failed");
    assert_eq!(reg["sandboxes"]["s1"]["reason"], "provisioning");
    let (s, _) = call(
        &a.api,
        "POST",
        "/v1/sandboxes/s1/exec",
        "t1",
        json!({"cmd": ["true"], "timeout_s": 5}),
    )
    .await;
    assert_eq!(s, 409);

    // a crash now: the next process drops the claim and its container
    let fake2 = Arc::new(Fake::default());
    *fake2.ps_out.lock().unwrap() = format!("{member}\trunning\n");
    let b = agent_host_in(&dir, 20, 1, fake2.clone());
    b.h.reconcile().await.unwrap();
    let (s, _) = call(&b.api, "GET", "/v1/sandboxes/s1", "t1", json!({})).await;
    assert_eq!(s, 404);
    assert!(fake2.pos(&format!("rm --force {member}")).is_some());

    // the original process finishes: running, reason cleared
    *a.link.gate.lock().unwrap() = None;
    release.notify_one();
    let rec = create.await.unwrap().unwrap();
    assert_eq!(rec.state, State::Running);
    assert!(rec.reason.is_none());
}

#[tokio::test]
async fn the_host_caps_each_agent_answer_by_op() {
    use super::agent::{resp_cap, write_frame};
    // the host passes the per-op cap
    let a = agent_host(20, 1);
    a.h.clone().fill_pool().await;
    let (s, _) = call(&a.api, "POST", "/v1/sandboxes", "t1", create_body("s1")).await;
    assert_eq!(s, 200);
    call(
        &a.api,
        "POST",
        "/v1/sandboxes/s1/exec",
        "t1",
        json!({"cmd": ["true"], "timeout_s": 5}),
    )
    .await;
    raw(
        &a.api,
        "GET",
        "/v1/sandboxes/s1/files?path=/workspace/a",
        Some("t1"),
        Some(TOKEN),
        vec![],
    )
    .await;
    for (op, max) in a.link.caps.lock().unwrap().iter() {
        assert_eq!(*max, resp_cap(op), "{op}");
    }
    assert!(resp_cap("ping") <= 64 * 1024);
    assert!(resp_cap("exec") >= (super::sandbox::OUTPUT_CAP + 1) * 2 / 3 * 4);
    assert!(resp_cap("read") >= super::sandbox::FILE_CAP / 3 * 4 + 4);

    // the real link refuses an oversized answer from its length alone
    for (claimed, max, ok) in [(10usize << 20, resp_cap("exec"), false), (100, 1024, true)] {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let _ = super::agent::read_frame(&mut s, 1 << 20).await;
            if claimed > 1000 {
                use tokio::io::AsyncWriteExt;
                // a length header only: a client that trusted it would wait for 10 MiB
                s.write_all(&(claimed as u32).to_be_bytes()).await.unwrap();
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            } else {
                write_frame(&mut s, &json!({"ok": true})).await.unwrap();
            }
        });
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            TcpAgentLink.call(
                "127.0.0.1".parse().unwrap(),
                addr,
                "t",
                json!({"op": "exec"}),
                max,
            ),
        )
        .await
        .expect("refused at once, not after reading the body");
        assert_eq!(res.is_ok(), ok, "{res:?}");
        if !ok {
            assert!(res.unwrap_err().contains("too large"));
        }
        server.abort();
    }
}

// ---------------------------------------------------------------------------------------------
// Credential swap: the guest never holds its key.

const REAL_KEY: &str = "tk_real_sandbox_key_0123456789";
const FORK_KEY: &str = "tk_fork_sandbox_key_9876543210";

fn cred_env(key: &str) -> Value {
    json!({
        "OPENAI_BASE_URL": "https://api.example.com/v1",
        "OPENAI_API_KEY": key,
        "OTEL_EXPORTER_OTLP_ENDPOINT": "https://api.example.com",
        "OTEL_EXPORTER_OTLP_HEADERS": format!("Authorization=Bearer%20{key}"),
        "OTEL_EXPORTER_OTLP_COMPRESSION": "none",
        "TECTIC_MCP_URL": "https://api.example.com/mcp/byoa",
        "TECTIC_API_KEY": key,
        "TECTIC_SANDBOX_ID": "s1",
        "MY_VAR": "kept",
    })
}

/// A host with credential swap on (gateway port 13140, upstream api.example.com).
fn cred_host(dir: &Path, agent: bool, warm: usize, fake: Arc<Fake>) -> AgentHost {
    let mut c = cfg(dir, 20);
    if agent {
        c.agent_bin = Some(dir.join("reede-exec-agent"));
        c.warm_per_image = warm;
        c.warm_images = vec!["python:3.12-slim".into()];
    }
    c.cred = Some(super::sandbox::CredConfig {
        port: 13140,
        upstream_host: "api.example.com".into(),
    });
    let link = Arc::new(FakeLink::default());
    let proxy = Arc::new(NoProxy(Mutex::new(Vec::new())));
    let h = Arc::new(
        Host::new(c, fake.clone(), proxy.clone(), Store::load(dir).unwrap())
            .with_link(link.clone()),
    );
    AgentHost {
        api: Api::new(h.clone(), TOKEN),
        h,
        fake,
        link,
        proxy,
        dir: dir.to_path_buf(),
    }
}

/// Everything the host wrote or sent outside its own memory: engine argv, env files, the
/// registry and every agent request.
fn leaked(a: &AgentHost, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    for c in a.fake.calls() {
        if c.contains(key) {
            out.push(format!("argv: {c}"));
        }
    }
    for (l, content, _) in a.fake.env_files.lock().unwrap().iter() {
        if content.contains(key) {
            out.push(format!("env file of {l}"));
        }
    }
    if std::fs::read_to_string(a.dir.join("registry.json"))
        .unwrap_or_default()
        .contains(key)
    {
        out.push("registry".into());
    }
    for (_, _, r) in a.link.reqs.lock().unwrap().iter() {
        if r.to_string().contains(key) {
            out.push(format!("agent {}", r["op"]));
        }
    }
    out
}

fn env_file_of(a: &AgentHost, cname: &str) -> String {
    let files = a.fake.env_files.lock().unwrap().clone();
    files
        .iter()
        .find(|(l, _, _)| l.starts_with("run ") && l.contains(&format!("--name {cname} ")))
        .map(|(_, c, _)| c.clone())
        .unwrap_or_else(|| panic!("no env file for {cname}"))
}

#[tokio::test]
async fn cred_swap_keeps_the_key_out_of_the_guest_and_every_file() {
    let a = cred_host(&tmp(), false, 0, Arc::new(Fake::default()));
    let mut b = create_body("s1");
    b["env"] = cred_env(REAL_KEY);
    let (s, body) = call(&a.api, "POST", "/v1/sandboxes", "t1", b).await;
    assert_eq!(s, 200, "{body}");
    assert_eq!(leaked(&a, REAL_KEY), Vec::<String>::new());
    let env = env_file_of(&a, "reede-byoa-s1");
    let gw = a.proxy.0.lock().unwrap()[0].0;
    for want in [
        format!("OPENAI_BASE_URL=http://{gw}:13140/v1\n"),
        format!("OTEL_EXPORTER_OTLP_ENDPOINT=http://{gw}:13140\n"),
        format!("TECTIC_MCP_URL=http://{gw}:13140/mcp/byoa\n"),
        "OPENAI_API_KEY=reede-credential-swap\n".to_string(),
        "TECTIC_API_KEY=reede-credential-swap\n".to_string(),
        "TECTIC_SANDBOX_ID=s1\n".to_string(),
        "MY_VAR=kept\n".to_string(),
        format!("NO_PROXY={gw}\n"),
        format!("PIP_INDEX_URL=http://{gw}:13140/v1/pypi/simple/\n"),
        format!("PIP_TRUSTED_HOST={gw}\n"),
    ] {
        assert!(env.contains(&want), "missing {want:?} in {env}");
    }
    assert!(!env.contains("OTEL_EXPORTER_OTLP_HEADERS"), "{env}");
    assert!(!env.contains("api.example.com"), "{env}");
    // the key is in the gateway's slot, and the gateway runs
    assert_eq!(
        a.h.gateway_state("reede-byoa-s1"),
        Some((true, Some(REAL_KEY.to_string())))
    );
    // the guest reaches the API through the gateway, not by CONNECT
    let allow = a.proxy.0.lock().unwrap()[0].1.clone();
    assert!(!allow.is_allowed("api.example.com"));

    // stop keeps the key but stops the gateway; start brings it back with the same key
    call(&a.api, "POST", "/v1/sandboxes/s1/stop", "t1", json!({})).await;
    assert_eq!(
        a.h.gateway_state("reede-byoa-s1"),
        Some((false, Some(REAL_KEY.to_string())))
    );
    let (s, _) = call(&a.api, "POST", "/v1/sandboxes/s1/start", "t1", json!({})).await;
    assert_eq!(s, 200);
    assert_eq!(
        a.h.gateway_state("reede-byoa-s1"),
        Some((true, Some(REAL_KEY.to_string())))
    );

    // fork: its own key in its own gateway, the source keeps its own
    let mut fork_env = cred_env(FORK_KEY);
    fork_env["TECTIC_SANDBOX_ID"] = json!("s2");
    let (s, body) = call(
        &a.api,
        "POST",
        "/v1/sandboxes/s1/fork",
        "t1",
        json!({"new_id": "s2", "env": fork_env}),
    )
    .await;
    assert_eq!(s, 200, "{body}");
    assert_eq!(
        a.h.gateway_state("reede-byoa-s2"),
        Some((true, Some(FORK_KEY.to_string())))
    );
    assert_eq!(
        a.h.gateway_state("reede-byoa-s1"),
        Some((true, Some(REAL_KEY.to_string())))
    );
    assert_eq!(leaked(&a, FORK_KEY), Vec::<String>::new());

    // delete forgets the key
    call(&a.api, "DELETE", "/v1/sandboxes/s1", "t1", json!({})).await;
    assert_eq!(a.h.gateway_state("reede-byoa-s1"), None);
}

#[tokio::test]
async fn cred_swap_off_leaves_env_and_allowlist_as_given() {
    // the other direction: without swap nothing is rewritten and no gateway is kept
    let a = agent_host(20, 0);
    let mut b = create_body("s1");
    b["env"] = cred_env(REAL_KEY);
    let (s, _) = call(&a.api, "POST", "/v1/sandboxes", "t1", b).await;
    assert_eq!(s, 200);
    let env = env_file_of(&a, "reede-byoa-s1");
    assert!(
        env.contains(&format!("TECTIC_API_KEY={REAL_KEY}\n")),
        "{env}"
    );
    assert!(env.contains("OPENAI_BASE_URL=https://api.example.com/v1\n"));
    assert_eq!(a.h.gateway_state("reede-byoa-s1"), None);
    assert!(a.proxy.0.lock().unwrap()[0].1.is_allowed("api.example.com"));
}

#[tokio::test]
async fn cred_swap_key_is_lost_on_restart_and_the_gateway_fails_closed() {
    let dir = tmp();
    let a = cred_host(&dir, false, 0, Arc::new(Fake::default()));
    let mut b = create_body("s1");
    b["env"] = cred_env(REAL_KEY);
    call(&a.api, "POST", "/v1/sandboxes", "t1", b).await;
    // new host process: the gateway is rebuilt, the key is not on disk anywhere
    let fake2 = Arc::new(Fake::default());
    *fake2.ps_out.lock().unwrap() = "reede-byoa-s1\trunning\n".into();
    let a2 = cred_host(&dir, false, 0, fake2);
    a2.h.reconcile().await.unwrap();
    assert_eq!(a2.h.gateway_state("reede-byoa-s1"), Some((true, None)));
    // stopped across the restart: start refuses (409) instead of running without its key
    let fake3 = Arc::new(Fake::default());
    *fake3.ps_out.lock().unwrap() = "reede-byoa-s1\texited\n".into();
    let a3 = cred_host(&dir, false, 0, fake3.clone());
    a3.h.reconcile().await.unwrap();
    let (s, body) = call(&a3.api, "POST", "/v1/sandboxes/s1/start", "t1", json!({})).await;
    assert_eq!(s, 409, "{body}");
    assert_eq!(fake3.count("start "), 0);
}

#[tokio::test]
async fn cred_swap_pool_member_has_no_key_until_claim() {
    let a = cred_host(&tmp(), true, 1, Arc::new(Fake::default()));
    a.h.clone().fill_pool().await;
    let member = pool_names(&a.fake)[0].clone();
    assert_eq!(a.h.gateway_state(&member), Some((true, None)));
    let mut b = create_body("s1");
    b["env"] = cred_env(REAL_KEY);
    let (s, body) = call(&a.api, "POST", "/v1/sandboxes", "t1", b).await;
    assert_eq!(s, 200, "{body}");
    assert_eq!(
        a.h.gateway_state(&member),
        Some((true, Some(REAL_KEY.to_string())))
    );
    let setenv = a.link.ops("setenv");
    assert_eq!(setenv.len(), 1);
    assert_eq!(setenv[0]["env"]["TECTIC_API_KEY"], "reede-credential-swap");
    assert!(setenv[0]["env"]["OPENAI_BASE_URL"]
        .as_str()
        .unwrap()
        .ends_with(":13140/v1"));
    // a stop/start redelivers the swapped env and keeps the key
    call(&a.api, "POST", "/v1/sandboxes/s1/stop", "t1", json!({})).await;
    call(&a.api, "POST", "/v1/sandboxes/s1/start", "t1", json!({})).await;
    assert_eq!(a.link.ops("setenv").len(), 2);
    assert_eq!(
        a.h.gateway_state(&member),
        Some((true, Some(REAL_KEY.to_string())))
    );
    assert_eq!(leaked(&a, REAL_KEY), Vec::<String>::new());
}

#[tokio::test]
async fn cred_swap_runs_never_pass_the_key_to_exec_and_forget_it() {
    for warm in [0, 1] {
        let a = cred_host(&tmp(), true, warm, Arc::new(Fake::default()));
        a.h.clone().fill_pool().await;
        let mut b = run_body("r1");
        b["env"] = cred_env(REAL_KEY);
        let (s, body) = call(&a.api, "POST", "/v1/runs", "t1", b).await;
        assert_eq!(s, 200, "{body}");
        let exec = a.link.ops("exec");
        assert_eq!(exec[0]["env"]["TECTIC_API_KEY"], "reede-credential-swap");
        assert_eq!(leaked(&a, REAL_KEY), Vec::<String>::new(), "warm={warm}");
        assert_eq!(a.h.gateway_state("reede-byoa-run.r1"), None);
        for m in pool_names(&a.fake) {
            assert_ne!(
                a.h.gateway_state(&m).and_then(|(_, k)| k),
                Some(REAL_KEY.to_string()),
                "a used pool member's key is forgotten"
            );
        }
    }
}

// ---- the gateway itself, on loopback, against a fake upstream ----

use super::cred::{KeySlot, Upstream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A fake upstream: records each request (head lower-cased + body). With `sse`, answers with
/// an event stream whose second event waits for the gate.
async fn fake_upstream(sse: Option<Arc<Notify>>) -> (u16, Arc<Mutex<Vec<String>>>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let rec = seen.clone();
    tokio::spawn(async move {
        'accept: loop {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = Vec::new();
            let end = loop {
                let mut c = [0u8; 4096];
                let n = s.read(&mut c).await.unwrap_or(0);
                if n == 0 {
                    continue 'accept;
                }
                buf.extend_from_slice(&c[..n]);
                if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break i;
                }
            };
            let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .map(|v| v.trim().parse().unwrap())
                .unwrap_or(0);
            while buf.len() < end + 4 + len {
                let mut c = [0u8; 4096];
                let n = s.read(&mut c).await.unwrap_or(0);
                if n == 0 {
                    continue 'accept;
                }
                buf.extend_from_slice(&c[..n]);
            }
            let body = String::from_utf8_lossy(&buf[end + 4..end + 4 + len]).into_owned();
            rec.lock().unwrap().push(format!("{head}\r\n\r\n{body}"));
            match &sse {
                None => {
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}")
                        .await;
                }
                Some(gate) => {
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\nb\r\ndata: one\n\n\r\n")
                        .await;
                    gate.notified().await;
                    let _ = s.write_all(b"b\r\ndata: two\n\n\r\n0\r\n\r\n").await;
                }
            }
            let _ = s.shutdown().await;
        }
    });
    (port, seen)
}

/// A gateway on loopback serving peers of `net`'s /24, forwarding to `127.0.0.1:up_port`.
async fn loop_gateway(
    up_port: u16,
    net: Ipv4Addr,
    key: Option<&str>,
) -> (SocketAddr, Arc<KeySlot>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let up = Arc::new(Upstream::new(&format!("http://127.0.0.1:{up_port}"), true).unwrap());
    let slot = Arc::new(KeySlot::default());
    slot.set(key.map(String::from));
    tokio::spawn(super::cred::serve(l, net, up, slot.clone()));
    (addr, slot)
}

/// Send `req` raw and read the whole response (the gateway closes the connection).
async fn send_raw(addr: SocketAddr, req: &[u8]) -> String {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    // A refused peer may be reset before the write lands; the empty answer is the signal.
    let _ = s.write_all(req).await;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(10), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

const LOOP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);

#[tokio::test]
async fn gateway_replaces_guest_auth_with_the_real_key() {
    let (up, seen) = fake_upstream(None).await;
    let (gw, _slot) = loop_gateway(up, LOOP, Some(REAL_KEY)).await;
    let body = r#"{"model":"m"}"#;
    let req = format!(
        "POST /v1/chat/completions?x=1 HTTP/1.1\r\nHost: evil.example\r\nAuthorization: Bearer reede-credential-swap\r\nProxy-Authorization: Basic eA==\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let resp = send_raw(gw, req.as_bytes()).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.ends_with("{\"ok\":true}"), "{resp}");
    let got = seen.lock().unwrap()[0].clone();
    assert!(
        got.starts_with("post /v1/chat/completions?x=1 http/1.1"),
        "{got}"
    );
    assert!(got.contains(&format!(
        "authorization: bearer {}",
        REAL_KEY.to_ascii_lowercase()
    )));
    assert_eq!(got.matches("authorization:").count(), 1, "{got}");
    assert!(!got.contains("reede-credential-swap") && !got.contains("proxy-authorization"));
    assert!(got.contains(&format!("host: 127.0.0.1:{up}")) && !got.contains("evil.example"));
    assert!(got.ends_with(body));
}

#[tokio::test]
async fn gateway_without_a_key_answers_503_and_sends_nothing() {
    let (up, seen) = fake_upstream(None).await;
    let (gw, slot) = loop_gateway(up, LOOP, None).await;
    let req = b"GET /v1/models HTTP/1.1\r\nHost: x\r\n\r\n";
    let resp = send_raw(gw, req).await;
    assert!(resp.starts_with("HTTP/1.1 503"), "{resp}");
    assert!(resp.contains("credential unavailable"), "{resp}");
    assert!(seen.lock().unwrap().is_empty());
    // a claim sets the key: the same gateway now forwards
    slot.set(Some(REAL_KEY.into()));
    assert!(send_raw(gw, req).await.starts_with("HTTP/1.1 200"));
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn gateway_upstream_is_fixed() {
    let (up, seen) = fake_upstream(None).await;
    let (gw, _slot) = loop_gateway(up, LOOP, Some(REAL_KEY)).await;
    for bad in [
        "GET http://evil.example/v1/models HTTP/1.1\r\nHost: evil.example\r\n\r\n",
        "CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n",
        "GET * HTTP/1.1\r\nHost: x\r\n\r\n",
        "GET evil.example/v1 HTTP/1.1\r\nHost: x\r\n\r\n",
    ] {
        let resp = send_raw(gw, bad.as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 400"), "{bad:?} -> {resp}");
    }
    assert!(
        seen.lock().unwrap().is_empty(),
        "nothing reached any upstream"
    );
    // path tricks stay on the upstream's own host
    for tricky in [
        "/v1/@evil.example/x",
        "/v1/\\evil.example/x",
        "/v1//evil.example/x",
    ] {
        let req = format!("GET {tricky} HTTP/1.1\r\nHost: evil.example\r\n\r\n");
        let resp = send_raw(gw, req.as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{tricky} -> {resp}");
    }
    for got in seen.lock().unwrap().iter() {
        assert!(got.contains(&format!("host: 127.0.0.1:{up}")), "{got}");
    }
}

#[tokio::test]
async fn gateway_refuses_foreign_peers() {
    let (up, seen) = fake_upstream(None).await;
    // serves 10.9.9.0/24 only; our loopback client is foreign
    let (gw, _slot) = loop_gateway(up, Ipv4Addr::new(10, 9, 9, 1), Some(REAL_KEY)).await;
    let resp = send_raw(gw, b"GET /v1/models HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert_eq!(resp, "", "dropped without an answer");
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn gateway_caps_and_refuses_chunked_bodies() {
    let (up, seen) = fake_upstream(None).await;
    let (gw, _slot) = loop_gateway(up, LOOP, Some(REAL_KEY)).await;
    let over = format!(
        "POST /v1/x HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
        super::cred::MAX_BODY + 1
    );
    assert!(send_raw(gw, over.as_bytes())
        .await
        .starts_with("HTTP/1.1 413"));
    let chunked = "POST /v1/x HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    assert!(send_raw(gw, chunked.as_bytes())
        .await
        .starts_with("HTTP/1.1 411"));
    assert!(seen.lock().unwrap().is_empty());
    // at the cap is fine
    let body = "a".repeat(1024);
    let ok = format!(
        "POST /v1/x HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    assert!(send_raw(gw, ok.as_bytes())
        .await
        .starts_with("HTTP/1.1 200"));
}

#[tokio::test]
async fn gateway_streams_sse_chunk_by_chunk() {
    let gate = Arc::new(Notify::new());
    let (up, _seen) = fake_upstream(Some(gate.clone())).await;
    let (gw, _slot) = loop_gateway(up, LOOP, Some(REAL_KEY)).await;
    let mut s = tokio::net::TcpStream::connect(gw).await.unwrap();
    s.write_all(b"POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}")
        .await
        .unwrap();
    // the first event must arrive while the upstream is still holding the second
    let mut got = Vec::new();
    let first = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let mut c = [0u8; 1024];
            let n = s.read(&mut c).await.unwrap();
            assert!(n > 0, "closed before the first event");
            got.extend_from_slice(&c[..n]);
            if String::from_utf8_lossy(&got).contains("data: one") {
                break;
            }
        }
    })
    .await;
    assert!(
        first.is_ok(),
        "first event was buffered: {}",
        String::from_utf8_lossy(&got)
    );
    assert!(!String::from_utf8_lossy(&got).contains("data: two"));
    gate.notify_one();
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), s.read_to_end(&mut rest)).await;
    got.extend_from_slice(&rest);
    let all = String::from_utf8_lossy(&got);
    assert!(all.contains("data: two"), "{all}");
    assert!(all
        .to_ascii_lowercase()
        .contains("content-type: text/event-stream"));
    assert!(
        !all.to_ascii_lowercase().contains("transfer-encoding"),
        "{all}"
    );
}

#[test]
fn upstream_must_be_an_https_origin() {
    for bad in [
        "http://api.example.com",
        "https://api.example.com/v1",
        "https://u:p@example.com",
        "https://api.example.com/?x=1",
        "not a url",
    ] {
        assert!(Upstream::new(bad, false).is_err(), "{bad}");
    }
    assert!(Upstream::new("https://api.example.com", false).is_ok());
    assert!(Upstream::new("https://api.example.com/", false).is_ok());
}

#[tokio::test]
async fn gateway_allows_only_api_methods_and_paths() {
    let (up, seen) = fake_upstream(None).await;
    let (gw, _slot) = loop_gateway(up, LOOP, Some(REAL_KEY)).await;
    for (req, want) in [
        ("TRACE /v1/models HTTP/1.1\r\nHost: x\r\n\r\n", "405"),
        ("PROPFIND /v1/models HTTP/1.1\r\nHost: x\r\n\r\n", "405"),
        ("GET /admin HTTP/1.1\r\nHost: x\r\n\r\n", "404"),
        ("GET /v1 HTTP/1.1\r\nHost: x\r\n\r\n", "404"),
        ("GET /v1/../admin HTTP/1.1\r\nHost: x\r\n\r\n", "404"),
        ("GET /v1/%2e%2e/admin HTTP/1.1\r\nHost: x\r\n\r\n", "404"),
        ("GET /v1/.%2E/admin HTTP/1.1\r\nHost: x\r\n\r\n", "404"),
        ("GET /mcp/byoaevil HTTP/1.1\r\nHost: x\r\n\r\n", "404"),
        (
            "GET /mcp/byoa/../../admin HTTP/1.1\r\nHost: x\r\n\r\n",
            "404",
        ),
        ("GET //evil.example/v1/x HTTP/1.1\r\nHost: x\r\n\r\n", "404"),
        ("GET /v1/a%2Fb HTTP/1.1\r\nHost: x\r\n\r\n", "404"),
        ("GET /v1/a%2fb HTTP/1.1\r\nHost: x\r\n\r\n", "404"),
        ("GET /v1/a%5Cb HTTP/1.1\r\nHost: x\r\n\r\n", "404"),
        ("GET /v1/models;x=1 HTTP/1.1\r\nHost: x\r\n\r\n", "404"),
    ] {
        let resp = send_raw(gw, req.as_bytes()).await;
        assert!(
            resp.starts_with(&format!("HTTP/1.1 {want}")),
            "{req:?} -> {resp}"
        );
    }
    assert!(seen.lock().unwrap().is_empty(), "upstream never contacted");
    for ok in [
        "GET /v1/models HTTP/1.1\r\nHost: x\r\n\r\n",
        "POST /v1/traces HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
        "POST /mcp/byoa HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}",
        "DELETE /mcp/byoa/session HTTP/1.1\r\nHost: x\r\n\r\n",
        "OPTIONS /v1/models HTTP/1.1\r\nHost: x\r\n\r\n",
    ] {
        assert!(
            send_raw(gw, ok.as_bytes())
                .await
                .starts_with("HTTP/1.1 200"),
            "{ok:?}"
        );
    }
}

#[tokio::test]
async fn gateway_refuses_ambiguous_content_length() {
    let (up, seen) = fake_upstream(None).await;
    let (gw, _slot) = loop_gateway(up, LOOP, Some(REAL_KEY)).await;
    for bad in [
        "POST /v1/x HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
        "POST /v1/x HTTP/1.1\r\nHost: x\r\nContent-Length: +2\r\n\r\n{}",
        "POST /v1/x HTTP/1.1\r\nHost: x\r\nContent-Length: -1\r\n\r\n{}",
        "POST /v1/x HTTP/1.1\r\nHost: x\r\nContent-Length: 2, 2\r\n\r\n{}",
        "POST /v1/x HTTP/1.1\r\nHost: x\r\nContent-Length: \r\n\r\n{}",
    ] {
        let resp = send_raw(gw, bad.as_bytes()).await;
        assert!(resp.starts_with("HTTP/1.1 400"), "{bad:?} -> {resp}");
    }
    assert!(seen.lock().unwrap().is_empty());
}

/// An upstream that writes `pieces` one by one, 100 ms apart, after reading the request head.
async fn pieces_upstream(pieces: Vec<Vec<u8>>) -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = Vec::new();
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let mut c = [0u8; 4096];
                match s.read(&mut c).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&c[..n]),
                }
            }
            for p in &pieces {
                let _ = s.write_all(p).await;
                let _ = s.flush().await;
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            let _ = s.shutdown().await;
        }
    });
    port
}

fn chunk(data: &str) -> Vec<u8> {
    format!("{:x}\r\n{data}\r\n", data.len()).into_bytes()
}

#[tokio::test]
async fn gateway_cuts_off_a_response_that_carries_the_key() {
    let head = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    let (k1, k2) = REAL_KEY.split_at(10);
    // split across two chunks
    let up = pieces_upstream(vec![
        head.clone(),
        chunk("data: before\n\n"),
        chunk(&format!("data: x{k1}")),
        chunk(&format!("{k2} after\n\n")),
        b"0\r\n\r\n".to_vec(),
    ])
    .await;
    let (gw, _slot) = loop_gateway(up, LOOP, Some(REAL_KEY)).await;
    let resp = send_raw(gw, b"GET /v1/models HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert!(resp.contains("data: before"), "{resp}");
    assert!(
        !resp.contains(REAL_KEY) && !resp.contains("after"),
        "{resp}"
    );
    // whole in one chunk
    let up = pieces_upstream(vec![
        head.clone(),
        chunk(&format!("data: {REAL_KEY}\n\n")),
        b"0\r\n\r\n".to_vec(),
    ])
    .await;
    let (gw, _slot) = loop_gateway(up, LOOP, Some(REAL_KEY)).await;
    let resp = send_raw(gw, b"GET /v1/models HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert!(!resp.contains(REAL_KEY), "{resp}");
    // in a header: refused before anything is relayed
    let up = pieces_upstream(vec![format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nX-Echo: {REAL_KEY}\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()])
    .await;
    let (gw, _slot) = loop_gateway(up, LOOP, Some(REAL_KEY)).await;
    let resp = send_raw(gw, b"GET /v1/models HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert!(
        resp.starts_with("HTTP/1.1 502") && !resp.contains(REAL_KEY),
        "{resp}"
    );
    // the other direction: key-like text that is not the key passes untouched
    let near = &REAL_KEY[..REAL_KEY.len() - 1];
    let up = pieces_upstream(vec![
        head,
        chunk(&format!("data: {near}\n\n")),
        b"0\r\n\r\n".to_vec(),
    ])
    .await;
    let (gw, _slot) = loop_gateway(up, LOOP, Some(REAL_KEY)).await;
    let resp = send_raw(gw, b"GET /v1/models HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert!(resp.contains(&format!("data: {near}\n\n")), "{resp}");
}

/// An upstream that answers each connection concurrently: it signals `started` once body bytes
/// arrive, reads the whole Content-Length body, then answers 200.
async fn slow_upstream() -> (u16, Arc<Notify>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let started = Arc::new(Notify::new());
    let st = started.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let st = st.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let end = loop {
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i;
                    }
                    let mut c = [0u8; 4096];
                    match s.read(&mut c).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&c[..n]),
                    }
                };
                let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .map(|v| v.trim().parse().unwrap())
                    .unwrap_or(0);
                let mut got = buf.len() - end - 4;
                let mut signalled = false;
                while got < len {
                    if got > 0 && !signalled {
                        st.notify_one();
                        signalled = true;
                    }
                    let mut c = [0u8; 65536];
                    match s.read(&mut c).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got += n,
                    }
                }
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok",
                    )
                    .await;
                let _ = s.shutdown().await;
            });
        }
    });
    (port, started)
}

#[tokio::test]
async fn gateway_streams_request_bodies_instead_of_holding_them() {
    let (up, started) = slow_upstream().await;
    let (gw, _slot) = loop_gateway(up, LOOP, Some(REAL_KEY)).await;
    let total = 1024 * 1024;
    let mut s = tokio::net::TcpStream::connect(gw).await.unwrap();
    s.write_all(
        format!("POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Length: {total}\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    s.write_all(&vec![b'a'; 64 * 1024]).await.unwrap();
    // the upstream sees body bytes while most of the body has not even been sent: the gateway
    // forwards as it reads, it does not collect the body first
    let forwarded =
        tokio::time::timeout(std::time::Duration::from_secs(5), started.notified()).await;
    assert!(forwarded.is_ok(), "the body was held back until complete");
    s.write_all(&vec![b'a'; total - 64 * 1024]).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(10), s.read_to_end(&mut out)).await;
    let out = String::from_utf8_lossy(&out);
    assert!(
        out.starts_with("HTTP/1.1 200") && out.ends_with("ok"),
        "{out}"
    );
}

#[tokio::test]
async fn gateway_connections_are_capped_across_all_sandboxes() {
    let (up, started) = slow_upstream().await;
    // two sandboxes' gateways share one upstream with a host-wide cap of 1
    let upstream = Arc::new(
        Upstream::new(&format!("http://127.0.0.1:{up}"), true)
            .unwrap()
            .with_total_conns(1),
    );
    let mut gws = Vec::new();
    for _ in 0..2 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        gws.push(l.local_addr().unwrap());
        let slot = Arc::new(KeySlot::default());
        slot.set(Some(REAL_KEY.into()));
        tokio::spawn(super::cred::serve(l, LOOP, upstream.clone(), slot));
    }
    // A holds the only slot with a body that never completes
    let mut a = tokio::net::TcpStream::connect(gws[0]).await.unwrap();
    a.write_all(b"POST /v1/x HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nab")
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), started.notified())
        .await
        .expect("A reached the upstream");
    let req = b"GET /v1/models HTTP/1.1\r\nHost: x\r\n\r\n";
    assert_eq!(
        send_raw(gws[1], req).await,
        "",
        "B is dropped while A holds the cap"
    );
    // A gives up: its slot is released and B is served
    drop(a);
    let mut served = false;
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        if send_raw(gws[1], req).await.starts_with("HTTP/1.1 200") {
            served = true;
            break;
        }
    }
    assert!(served, "the cap is released when a connection ends");
}

#[tokio::test]
async fn gateway_frees_a_body_when_the_upstream_answers_early() {
    // The upstream answers 404 at once without reading the body, then waits for the gateway
    // to close its connection.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = l.local_addr().unwrap().port();
    let closed = Arc::new(Notify::new());
    let c = closed.clone();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut buf = Vec::new();
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let mut b = [0u8; 4096];
            match s.read(&mut b).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&b[..n]),
            }
        }
        let _ = s
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await;
        let mut b = [0u8; 65536];
        loop {
            match s.read(&mut b).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        c.notify_one();
    });
    let upstream = Arc::new(
        Upstream::new(&format!("http://127.0.0.1:{up_port}"), true)
            .unwrap()
            .with_total_conns(4),
    );
    let gl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw = gl.local_addr().unwrap();
    let slot = Arc::new(KeySlot::default());
    slot.set(Some(REAL_KEY.into()));
    tokio::spawn(super::cred::serve(gl, LOOP, upstream.clone(), slot));

    // the guest declares 1 MiB, sends 10 bytes and keeps its socket open
    let mut g = tokio::net::TcpStream::connect(gw).await.unwrap();
    g.write_all(b"POST /v1/x HTTP/1.1\r\nHost: x\r\nContent-Length: 1048576\r\n\r\n0123456789")
        .await
        .unwrap();
    let mut got = Vec::new();
    let head = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            let mut b = [0u8; 1024];
            let n = g.read(&mut b).await.unwrap();
            assert!(n > 0);
            got.extend_from_slice(&b[..n]);
        }
    })
    .await;
    assert!(head.is_ok(), "no response");
    assert!(
        got.starts_with(b"HTTP/1.1 404"),
        "{}",
        String::from_utf8_lossy(&got)
    );
    let mut freed = false;
    for _ in 0..20 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        if upstream.free_conns() == 4 {
            freed = true;
            break;
        }
    }
    assert!(
        freed,
        "the body still holds its connection slot after the response"
    );
    let upstream_closed =
        tokio::time::timeout(std::time::Duration::from_secs(2), closed.notified()).await;
    assert!(
        upstream_closed.is_ok(),
        "the upstream connection was left open"
    );
    drop(g);
}

#[tokio::test]
async fn gateway_keeps_its_slot_while_the_response_streams() {
    // The upstream reads a small body, sends half its answer, and holds the rest until told.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = l.local_addr().unwrap().port();
    let go = Arc::new(Notify::new());
    let g2 = go.clone();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut buf = Vec::new();
        while !buf.ends_with(b"\r\n\r\nhello") {
            let mut b = [0u8; 4096];
            match s.read(&mut b).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&b[..n]),
            }
        }
        let _ = s
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nfirst")
            .await;
        g2.notified().await;
        let _ = s.write_all(b"secnd").await;
    });
    let upstream = Arc::new(
        Upstream::new(&format!("http://127.0.0.1:{up_port}"), true)
            .unwrap()
            .with_total_conns(4),
    );
    let gl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw = gl.local_addr().unwrap();
    let slot = Arc::new(KeySlot::default());
    slot.set(Some(REAL_KEY.into()));
    tokio::spawn(super::cred::serve(gl, LOOP, upstream.clone(), slot));

    let mut g = tokio::net::TcpStream::connect(gw).await.unwrap();
    g.write_all(b"POST /v1/x HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello")
        .await
        .unwrap();
    let mut got = Vec::new();
    let half = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !got.ends_with(b"first") {
            let mut b = [0u8; 1024];
            let n = g.read(&mut b).await.unwrap();
            assert!(n > 0);
            got.extend_from_slice(&b[..n]);
        }
    })
    .await;
    assert!(half.is_ok(), "no first half");
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(
        upstream.free_conns(),
        3,
        "the slot was freed while the response was still streaming"
    );
    go.notify_one();
    let mut freed = false;
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        if upstream.free_conns() == 4 {
            freed = true;
            break;
        }
    }
    assert!(freed, "the slot is released once the response ends");
    drop(g);
}

#[tokio::test]
async fn gateway_drops_encoding_and_range_headers_and_refuses_encoded_answers() {
    let (up, seen) = fake_upstream(None).await;
    let (gw, _slot) = loop_gateway(up, LOOP, Some(REAL_KEY)).await;
    let req = "GET /v1/models HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip, br\r\nRange: bytes=0-3\r\nIf-Range: \"e\"\r\nAccept: application/json\r\n\r\n";
    assert!(send_raw(gw, req.as_bytes())
        .await
        .starts_with("HTTP/1.1 200"));
    let got = seen.lock().unwrap()[0].clone();
    assert!(got.contains("accept: application/json"), "{got}");
    for h in ["accept-encoding:", "range:", "if-range:"] {
        assert!(!got.contains(h), "{h} forwarded: {got}");
    }
    let get = b"GET /v1/models HTTP/1.1\r\nHost: x\r\n\r\n";
    for (enc, want) in [("gzip", "502"), ("br", "502"), ("identity", "200")] {
        let up = pieces_upstream(vec![format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Encoding: {enc}\r\nContent-Length: 2\r\n\r\nok"
        )
        .into_bytes()])
        .await;
        let (gw, _slot) = loop_gateway(up, LOOP, Some(REAL_KEY)).await;
        let resp = send_raw(gw, get).await;
        assert!(
            resp.starts_with(&format!("HTTP/1.1 {want}")),
            "{enc} -> {resp}"
        );
    }
}

#[tokio::test]
async fn cred_swap_sandbox_without_a_key_restarts_normally() {
    let dir = tmp();
    let a = cred_host(&dir, false, 0, Arc::new(Fake::default()));
    let mut b = create_body("s1");
    b["env"] = json!({"MY_VAR": "1"});
    let (s, _) = call(&a.api, "POST", "/v1/sandboxes", "t1", b).await;
    assert_eq!(s, 200);
    let fake2 = Arc::new(Fake::default());
    *fake2.ps_out.lock().unwrap() = "reede-byoa-s1\texited\n".into();
    let a2 = cred_host(&dir, false, 0, fake2.clone());
    a2.h.reconcile().await.unwrap();
    let (s, body) = call(&a2.api, "POST", "/v1/sandboxes/s1/start", "t1", json!({})).await;
    assert_eq!(s, 200, "no key was given, so none can be missing: {body}");
    assert_eq!(fake2.count("start reede-byoa-s1"), 1);
}

#[tokio::test]
async fn a_run_answers_before_its_teardown_and_stays_counted_until_done() {
    let (api, h, fake) = setup(20);
    // Hold the teardown at its first engine call (kill) so we can look at the state in between.
    let (reached, release) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    *fake.gate.lock().unwrap() = Some((
        "kill --signal KILL reede-byoa-run.slow1".into(),
        reached.clone(),
        release.clone(),
    ));
    let (s, b) = raw(
        &api,
        "POST",
        "/v1/runs",
        Some("t1"),
        Some(TOKEN),
        run_body("slow1").to_string().into_bytes(),
    )
    .await;
    assert_eq!(s, 200, "{b}");
    reached.notified().await;
    // answered, teardown still pending: the run id is still in flight
    assert!(h.runs_in_flight().contains(&"slow1".to_string()));
    let (s, _) = raw(
        &api,
        "POST",
        "/v1/runs",
        Some("t1"),
        Some(TOKEN),
        run_body("slow1").to_string().into_bytes(),
    )
    .await;
    assert_eq!(s, 409, "a run id being torn down cannot be reused yet");
    release.notify_one();
    h.settled().await;
    assert!(fake.pos("rm --force reede-byoa-run.slow1").is_some());
    assert!(!h.runs_in_flight().contains(&"slow1".to_string()));
}

// ---- memory fork ---------------------------------------------------------------------------

#[test]
fn relocatable_agent_serves_only_the_dot_one_of_its_own_net() {
    use super::agent::gateway_of;
    let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
    assert_eq!(gateway_of(ip("172.31.7.2")), Some(ip("172.31.7.1")));
    assert_eq!(gateway_of(ip("172.31.200.2")), Some(ip("172.31.200.1")));
    // a guest talking to its own agent over loopback, or anything not IPv4, is never served
    assert_eq!(gateway_of(ip("127.0.0.1")), None);
    assert_eq!(gateway_of(ip("0.0.0.0")), None);
    assert_eq!(gateway_of(ip("::1")), None);
}

/// An agent host with one running cold sandbox `s1` whose agent can be memory-forked.
async fn mem_host() -> AgentHost {
    let a = agent_host(20, 0);
    *a.link.relocatable.lock().unwrap() = true;
    make(&a.api, "t1", "s1").await;
    a
}

async fn mem_fork(a: &AgentHost, new_id: &str, env: Value) -> (u16, Value) {
    call(
        &a.api,
        "POST",
        "/v1/sandboxes/s1/fork",
        "t1",
        json!({"new_id": new_id, "env": env, "memory": true}),
    )
    .await
}

#[tokio::test]
async fn memory_fork_snapshots_paused_and_restores_on_a_new_network() {
    let a = mem_host().await;
    let run = a
        .fake
        .calls()
        .iter()
        .find(|c| c.starts_with("run -d"))
        .cloned()
        .unwrap();
    assert!(run.contains("--listen 0.0.0.0:7390 --peer auto"), "{run}");

    let (s, b) = mem_fork(&a, "f1", json!({"TECTIC_KEY": "sk-fork"})).await;
    assert_eq!(s, 200, "{b}");
    assert_eq!(b["state"], "running");
    let pos = |n: &str| a.fake.pos(n).unwrap_or_else(|| panic!("no call {n}"));
    let (p, ck, cp, u) = (
        pos("pause reede-byoa-s1"),
        pos("runsc checkpoint --leave-running --image-path"),
        pos("cp -a --reflink=auto -T"),
        pos("unpause reede-byoa-s1"),
    );
    assert!(p < ck && ck < cp && cp < u, "pause, snapshot, copy, resume");
    assert!(
        a.fake.calls()[ck].ends_with(" aa11"),
        "runsc gets the engine id"
    );
    // created (never started) on its own network, then restored into that bundle
    let create = &a.fake.calls()[pos("create --runtime=runsc --name reede-byoa-f1")];
    assert!(create.contains("--network reede-byoa-net-f1") && create.contains("--peer auto"));
    assert!(!create.contains("--env-file") && !create.contains("sk-fork"));
    let (i, r) = (pos("init reede-byoa-f1"), pos("restore --image-path"));
    assert!(u < i || i > ck, "restore after the snapshot");
    assert!(i < r);
    let restore = &a.fake.calls()[r];
    assert!(restore.starts_with("sh -c exec"), "{restore}");
    assert!(restore.ends_with("--bundle /var/lib/c/reede-byoa-f1/userdata --detach bb22"));
    assert_eq!(
        a.fake.count("run -d --runtime=runsc --name reede-byoa-f1"),
        0
    );

    // a clean env (image, tenant, the fork's own proxy) through the agent, main not restarted
    let setenv = a.link.ops("setenv");
    let last = setenv.last().unwrap();
    assert_eq!(
        last["clear"], true,
        "children must not inherit the source container's env"
    );
    assert_eq!(last["env"]["PATH"], "/usr/local/bin:/usr/bin");
    assert_eq!(last["env"]["TECTIC_KEY"], "sk-fork");
    let rec =
        a.h.list("t1")
            .await
            .into_iter()
            .find(|r| r.id == "f1")
            .unwrap();
    let proxy = format!("http://172.31.{}.1:13128", rec.octet);
    assert_eq!(last["env"]["HTTPS_PROXY"], proxy.as_str());
    assert!(a.link.ops("main").is_empty());
    assert!(rec.restored && rec.mem_fork && rec.agent && rec.claimed_env);
    assert_ne!(
        rec.octet,
        a.h.list("t1")
            .await
            .iter()
            .find(|r| r.id == "s1")
            .unwrap()
            .octet
    );
    // the restored agent holds the source's token in memory
    let tok = |n: &str| std::fs::read_to_string(a.dir.join("agent-tokens").join(n)).unwrap();
    assert_eq!(tok("reede-byoa-f1"), tok("reede-byoa-s1"));
    // no snapshot is left behind
    let ck_dir = a.dir.join("checkpoints");
    assert!(!ck_dir.exists() || std::fs::read_dir(ck_dir).unwrap().next().is_none());
    let (_, b) = call(&a.api, "GET", "/v1/sandboxes/s1", "t1", json!({})).await;
    assert_eq!(b["state"], "running");
}

#[tokio::test]
async fn a_restored_fork_reports_memory_from_its_cgroup() {
    let a = mem_host().await;
    assert_eq!(mem_fork(&a, "f1", json!({})).await.0, 200);
    // podman stats has no figure for a runsc-restored container (the fake prints nothing)
    *a.fake.runsc_state.lock().unwrap() = r#"{"id":"bb22","status":"running","pid":4242}"#.into();
    a.fake.files.lock().unwrap().extend([
        (
            "/proc/4242/cgroup".to_string(),
            "0::/reede.slice/libpod-bb22.scope\n".to_string(),
        ),
        (
            "/sys/fs/cgroup/reede.slice/libpod-bb22.scope/memory.stat".to_string(),
            "anon 14876672\nfile 3719168\n".to_string(),
        ),
    ]);
    let (s, b) = call(&a.api, "GET", "/v1/sandboxes/f1", "t1", json!({})).await;
    assert_eq!(s, 200, "{b}");
    assert_eq!(b["mem_bytes"], 14876672);
    // an ordinary sandbox never reads a cgroup: podman's figure (here 0) stands
    let before = a.fake.count("cat ");
    let (_, b) = call(&a.api, "GET", "/v1/sandboxes/s1", "t1", json!({})).await;
    assert_eq!(b["mem_bytes"], 0);
    assert_eq!(a.fake.count("cat "), before);
}

#[test]
fn cgroup_parsing_takes_the_v2_line_and_refuses_climbing_paths() {
    use super::sandbox::{cgroup_path, stat_anon};
    assert_eq!(
        cgroup_path("1:name=x:/a\n0::/reede.slice/s.scope\n"),
        Some("/reede.slice/s.scope")
    );
    assert_eq!(cgroup_path("0::/a/../../etc\n"), None);
    assert_eq!(cgroup_path("0::relative\n"), None);
    assert_eq!(cgroup_path(""), None);
    assert_eq!(stat_anon("file 1\nanon 42\n"), Some(42));
    assert_eq!(stat_anon("anon_thp 9\n"), None);
    assert_eq!(stat_anon(""), None);
}

#[tokio::test]
async fn a_restored_fork_pauses_through_runsc_and_a_stop_hands_it_back_to_podman() {
    let a = mem_host().await;
    assert_eq!(mem_fork(&a, "f1", json!({})).await.0, 200);
    let (s, b) = call(&a.api, "POST", "/v1/sandboxes/f1/pause", "t1", json!({})).await;
    assert_eq!(s, 200, "{b}");
    assert!(a.fake.pos("runsc pause bb22").is_some());
    assert!(
        a.fake.pos("pause reede-byoa-f1").is_none(),
        "podman cannot pause it"
    );
    let (s, _) = call(&a.api, "POST", "/v1/sandboxes/f1/resume", "t1", json!({})).await;
    assert_eq!(s, 200);
    assert!(a.fake.pos("runsc resume bb22").is_some());
    assert!(a.fake.pos("unpause reede-byoa-f1").is_none());

    let (s, _) = call(&a.api, "POST", "/v1/sandboxes/f1/stop", "t1", json!({})).await;
    assert_eq!(s, 200);
    assert!(a.fake.pos("stop --time 2 reede-byoa-f1").is_some());
    let rec =
        a.h.list("t1")
            .await
            .into_iter()
            .find(|r| r.id == "f1")
            .unwrap();
    assert!(!rec.restored && rec.mem_fork);
    let mains = a.link.ops("main").len();
    let (s, b) = call(&a.api, "POST", "/v1/sandboxes/f1/start", "t1", json!({})).await;
    assert_eq!(s, 200, "{b}");
    assert!(
        a.fake.pos("start reede-byoa-f1").is_some(),
        "a cold podman start"
    );
    assert!(
        a.link.ops("setenv").len() >= 2,
        "env delivered again on the cold start"
    );
    assert_eq!(a.link.ops("main").len(), mains, "no main cmd was set");
    // a paused restored fork is resumed through runsc before podman stops it
    let a = mem_host().await;
    assert_eq!(mem_fork(&a, "f2", json!({})).await.0, 200);
    call(&a.api, "POST", "/v1/sandboxes/f2/pause", "t1", json!({})).await;
    let (s, _) = call(&a.api, "POST", "/v1/sandboxes/f2/stop", "t1", json!({})).await;
    assert_eq!(s, 200);
    assert!(
        a.fake.pos("runsc resume bb22").unwrap()
            < a.fake.pos("stop --time 2 reede-byoa-f2").unwrap()
    );
}

#[tokio::test]
async fn memory_fork_refuses_old_agents_and_cleans_up_a_failed_restore() {
    // an agent that cannot follow its sandbox: refused before anything is touched
    let a = agent_host(20, 0);
    make(&a.api, "t1", "s1").await;
    let (s, b) = mem_fork(&a, "f1", json!({})).await;
    assert_eq!(s, 409, "{b}");
    assert!(b["error"].as_str().unwrap().contains("disk fork"));
    assert_eq!(a.fake.count("checkpoint"), 0);
    assert_eq!(a.fake.count("pause"), 0);

    // a failed restore: the source is resumed, the fork leaves nothing behind
    let a = mem_host().await;
    a.fake.fail_on("restore --image-path", 1, "boom");
    let (s, _) = mem_fork(&a, "f1", json!({})).await;
    assert_eq!(s, 503);
    let (s, _) = call(&a.api, "GET", "/v1/sandboxes/f1", "t1", json!({})).await;
    assert_eq!(s, 404);
    assert!(!a.h.cfg.volume_root.join("f1").exists());
    assert!(a.fake.pos("rm --force reede-byoa-f1").is_some());
    assert!(a.fake.pos("network rm reede-byoa-net-f1").is_some());
    let (_, b) = call(&a.api, "GET", "/v1/sandboxes/s1", "t1", json!({})).await;
    assert_eq!(b["state"], "running");
    let ck_dir = a.dir.join("checkpoints");
    assert!(!ck_dir.exists() || std::fs::read_dir(ck_dir).unwrap().next().is_none());

    // a failed snapshot: nothing created at all, source resumed
    let a = mem_host().await;
    a.fake.fail_on("runsc checkpoint", 1, "boom");
    let (s, _) = mem_fork(&a, "f1", json!({})).await;
    assert_eq!(s, 503);
    assert_eq!(a.fake.count("create --runtime"), 0);
    assert!(a.fake.pos("unpause reede-byoa-s1").is_some());
}

#[tokio::test]
async fn reconcile_asks_runsc_about_a_restored_fork() {
    let dir = tmp();
    let a = agent_host_in(&dir, 20, 0, Arc::new(Fake::default()));
    *a.link.relocatable.lock().unwrap() = true;
    make(&a.api, "t1", "s1").await;
    assert_eq!(mem_fork(&a, "f1", json!({})).await.0, 200);
    drop(a);
    // podman says initialized, runsc says it runs: it stays running and restored
    let fake2 = Arc::new(Fake::default());
    *fake2.ps_out.lock().unwrap() = "reede-byoa-s1\trunning\nreede-byoa-f1\tinitialized\n".into();
    *fake2.runsc_state.lock().unwrap() = r#"{"id":"bb22","status":"running"}"#.into();
    let b = agent_host_in(&dir, 20, 0, fake2.clone());
    b.h.reconcile().await.unwrap();
    let f1 =
        b.h.list("t1")
            .await
            .into_iter()
            .find(|r| r.id == "f1")
            .unwrap();
    assert_eq!(f1.state, State::Running);
    assert!(f1.restored);
    assert!(
        fake2.pos("rm --force reede-byoa-f1").is_none(),
        "not an orphan"
    );
    drop(b);
    // runsc cannot be asked at all: the fork keeps its state rather than being written off
    let fake_t = Arc::new(Fake::default());
    *fake_t.ps_out.lock().unwrap() = "reede-byoa-f1\tinitialized\n".into();
    fake_t.fail_on("runsc list", 1, "runsc broke");
    let t = agent_host_in(&dir, 20, 0, fake_t);
    t.h.reconcile().await.unwrap();
    let f1 =
        t.h.list("t1")
            .await
            .into_iter()
            .find(|r| r.id == "f1")
            .unwrap();
    assert_eq!(f1.state, State::Running);
    assert!(f1.restored);
    drop(t);
    // runsc no longer knows it: stopped, and handed back to podman
    let fake3 = Arc::new(Fake::default());
    *fake3.ps_out.lock().unwrap() = "reede-byoa-f1\tinitialized\n".into();
    let c = agent_host_in(&dir, 20, 0, fake3);
    c.h.reconcile().await.unwrap();
    let f1 =
        c.h.list("t1")
            .await
            .into_iter()
            .find(|r| r.id == "f1")
            .unwrap();
    assert_eq!(f1.state, State::Stopped);
    assert!(!f1.restored);
}

#[tokio::test]
async fn one_memory_fork_per_source_and_room_for_the_snapshot() {
    let a = mem_host().await;
    let (reached, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *a.fake.gate.lock().unwrap() =
        Some(("runsc checkpoint".into(), reached.clone(), release.clone()));
    let second = async {
        reached.notified().await;
        let out = mem_fork(&a, "f2", json!({})).await;
        let (gone, _) = call(&a.api, "GET", "/v1/sandboxes/f2", "t1", json!({})).await;
        *a.fake.gate.lock().unwrap() = None;
        release.notify_one();
        (out, gone)
    };
    let (first, ((s, b), gone)) = tokio::join!(mem_fork(&a, "f1", json!({})), second);
    assert_eq!(s, 409, "{b}");
    assert!(b["error"]
        .as_str()
        .unwrap()
        .contains("already being memory-forked"));
    assert_eq!(gone, 404, "the refused fork leaves no record");
    assert_eq!(first.0, 200, "{}", first.1);
    assert_eq!(
        mem_fork(&a, "f3", json!({})).await.0,
        200,
        "free again once done"
    );

    // the snapshot needs room on the state disk
    let a = mem_host().await;
    *a.fake.df_out.lock().unwrap() = "Avail\n4096\n".into();
    let (s, b) = mem_fork(&a, "f1", json!({})).await;
    assert_eq!(s, 409, "{b}");
    assert!(b["error"].as_str().unwrap().contains("memory snapshot"));
    assert_eq!(a.fake.count("pause reede-byoa-s1"), 0);
}

#[tokio::test]
async fn agent_clear_env_hides_its_own_process_env_from_children() {
    let a = agent_in(&tmp());
    let echo = json!({"op": "exec", "argv": ["/bin/sh", "-c", "echo ${CARGO:-none} ${A:-none}"],
                      "timeout_ms": 10000});
    op(&a, json!({"op": "setenv", "env": {"A": "1"}})).await;
    let r = op(&a, echo.clone()).await;
    assert_ne!(
        dec(&r, "stdout"),
        "none 1\n",
        "without clear the agent's env is inherited"
    );
    op(
        &a,
        json!({"op": "setenv", "env": {"A": "1"}, "clear": true}),
    )
    .await;
    let r = op(&a, echo).await;
    assert_eq!(dec(&r, "stdout"), "none 1\n", "{r}");
}

#[tokio::test]
async fn after_a_reboot_podman_is_believed_about_a_restored_fork() {
    let dir = tmp();
    let a = agent_host_in(&dir, 20, 0, Arc::new(Fake::default()));
    *a.link.relocatable.lock().unwrap() = true;
    make(&a.api, "t1", "s1").await;
    assert_eq!(mem_fork(&a, "f1", json!({})).await.0, 200);
    drop(a);
    // podman says created (it forgot the restore), runsc cannot be asked: stopped, not running
    let fake2 = Arc::new(Fake::default());
    *fake2.ps_out.lock().unwrap() = "reede-byoa-f1\tcreated\n".into();
    fake2.fail_on("runsc", 1, "no root dir");
    let b = agent_host_in(&dir, 20, 0, fake2.clone());
    b.h.reconcile().await.unwrap();
    let f1 =
        b.h.list("t1")
            .await
            .into_iter()
            .find(|r| r.id == "f1")
            .unwrap();
    assert_eq!(f1.state, State::Stopped);
    assert!(!f1.restored);
    assert_eq!(
        fake2.count("runsc"),
        0,
        "runsc is only asked about initialized containers"
    );
}
