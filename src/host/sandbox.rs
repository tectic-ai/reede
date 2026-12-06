//! Engine operations: every container, volume and network this agent touches is named
//! `<prefix>...` and nothing else is ever listed, stopped or removed. All engine calls go through
//! the injectable `CommandRunner`, so tests record argv and never need podman.

use super::agent::{
    resp_cap, AgentLink, TcpAgentLink, AGENT_PATH, AGENT_PORT, DRAIN_AFTER_KILL, KILL_AFTER,
    TOKEN_PATH,
};
use super::api::{CreateReq, ExecReq, ExecResp, RunReq, RunResp};
use super::cred::{KeySlot, Upstream, DUMMY_KEY};
use super::store::{Record, State, Store};
use crate::egress::{DeniedEgress, EgressAttemptKind, FlagToHuman};
use crate::egress_proxy::{EgressProxy, SwappableAllowlist};
use crate::isolation::CommandRunner;
use async_trait::async_trait;
use base64::Engine as _;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

pub const OUTPUT_CAP: usize = 1024 * 1024;
pub const FILE_CAP: usize = 16 * 1024 * 1024;
pub const MAX_TIMEOUT_S: u64 = 3600;
const DENIAL_RING: usize = 200;
const UPLOAD_CHUNK: usize = 90_000; // base64 chars per exec; argv limit is 128 KiB per argument
const AUTO_STOP_MS: u64 = 24 * 3600 * 1000;
const ENGINE_LIMIT: Duration = Duration::from_secs(120);
/// Disk a pool-served run may use in its volume before the disk sweep kills it (a cold run
/// gets a 1024 MiB tmpfs instead).
const RUN_DISK_MB: u64 = 1024;
/// Pool members created at once by one refill, so a drained pool does not become a podman storm.
const POOL_PARALLEL: usize = 4;
/// Pool members and claims are made with these limits; a request for other limits goes cold.
const POOL_CPU: f64 = 1.0;
const POOL_MEMORY_MB: u64 = 512;
/// Concurrent lifecycle engine calls (podman run/rm/network/volume, ip, du, df, cp). Attached
/// and file `podman exec` calls are not counted: one may legitimately run for an hour, and they
/// only exist for sandboxes without the agent.
const ENGINE_SLOTS: usize = 16;
/// Concurrent agent file transfers (each holds up to ~22 MiB of base64 in this process).
const FILE_SLOTS: usize = 4;
/// A ping that does not answer in this time marks a pool member dead.
const PING_LIMIT: Duration = Duration::from_secs(3);
/// Marker in `reason` for a claimed pool sandbox whose delivery has not finished.
const PROVISIONING: &str = "provisioning";
/// With credential swap on, these never reach a guest as given: the host points the URL ones at
/// the sandbox's credential gateway (pip too) and puts a dummy in the key ones. NO_PROXY keeps clients
/// that honour HTTP_PROXY from sending gateway calls to the CONNECT-only egress proxy.
const SWAPPED_ENV: [&str; 10] = [
    "NO_PROXY",
    "no_proxy",
    "PIP_INDEX_URL",
    "PIP_TRUSTED_HOST",
    "OPENAI_BASE_URL",
    "OPENAI_API_KEY",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OTEL_EXPORTER_OTLP_HEADERS",
    "TECTIC_MCP_URL",
    "TECTIC_API_KEY",
];
/// The env name core puts the sandbox's own key in; with swap on it is the gateway's key.
const CRED_ENV: &str = "TECTIC_API_KEY";

/// The env carries a real key (not empty, not the dummy) for the credential gateway.
fn key_given(env: &[(String, String)]) -> bool {
    env.iter()
        .any(|(k, val)| k == CRED_ENV && !val.is_empty() && val != DUMMY_KEY)
}
const RESERVED_ENV: [&str; 6] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "http_proxy",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
];

#[derive(Clone, Debug)]
pub struct Config {
    pub state_dir: PathBuf,
    pub prefix: String,
    pub subnet_prefix: String,
    pub cgroup_parent: String,
    pub max_sandboxes: usize,
    pub images: Vec<String>,
    pub engine_bin: String,
    pub runtime: String,
    pub runsc_bin: String,
    pub proxy_port: u16,
    /// Root of the capped filesystem every sandbox volume lives under (`<root>/<id>`).
    pub volume_root: PathBuf,
    /// Host path of the static exec agent, bind-mounted read-only into every new sandbox.
    /// `Some` turns the agent on (`REEDE_HOST_EXEC_AGENT=1`); `None` keeps `podman exec`.
    pub agent_bin: Option<PathBuf>,
    /// Idle warm sandboxes kept per image in `warm_images`. Needs the agent; 0 = no pool.
    pub warm_per_image: usize,
    pub warm_images: Vec<String>,
    /// Credential swap (`REEDE_HOST_CRED_SWAP=1`): a per-sandbox gateway holds the key.
    pub cred: Option<CredConfig>,
}

#[derive(Clone, Debug)]
pub struct CredConfig {
    /// Gateway port on every sandbox gateway address.
    pub port: u16,
    /// Host of the upstream origin: dropped from egress allowlists, the gateway reaches it.
    pub upstream_host: String,
}

#[derive(Debug)]
pub enum HostErr {
    Bad(String),
    NotFound,
    Conflict(String),
    Full,
    Unavailable(String),
}

impl HostErr {
    /// An engine/host failure. The detail (podman stderr, paths, io errors) is logged, never
    /// returned: the caller gets a generic message with a short code.
    pub fn engine(code: &str, detail: impl std::fmt::Display) -> HostErr {
        let code = code.replace(' ', "_");
        tracing::error!(code = %code, detail = %detail, "engine failure");
        HostErr::Unavailable(format!("engine error ({code})"))
    }

    pub fn status(&self) -> u16 {
        match self {
            HostErr::Bad(_) => 400,
            HostErr::NotFound => 404,
            HostErr::Conflict(_) => 409,
            HostErr::Full => 429,
            HostErr::Unavailable(_) => 503,
        }
    }
    pub fn message(&self) -> String {
        match self {
            HostErr::Bad(m) | HostErr::Conflict(m) | HostErr::Unavailable(m) => m.clone(),
            HostErr::NotFound => "not found".to_string(),
            HostErr::Full => "sandbox capacity reached".to_string(),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Engine

pub struct Out {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: String,
}

impl Out {
    fn ok(&self) -> bool {
        self.code == 0
    }
    fn missing(&self) -> bool {
        let e = self.stderr.to_ascii_lowercase();
        e.contains("no such") || e.contains("not found") || e.contains("does not exist")
    }
}

pub enum EngErr {
    Spawn(String),
    Timeout,
    Fail(HostErr),
}

impl EngErr {
    fn into_host(self) -> HostErr {
        match self {
            EngErr::Spawn(e) => HostErr::engine("spawn", e),
            EngErr::Timeout => HostErr::engine("timeout", "engine call timed out"),
            EngErr::Fail(e) => e,
        }
    }
}

pub struct Engine {
    bin: String,
    runner: Arc<dyn HostRunner>,
    /// Caps concurrent lifecycle calls so a burst cannot fork hundreds of podman CLIs at once.
    slots: tokio::sync::Semaphore,
}

/// A `CommandRunner` that can also keep only the first `cap` bytes of stdout and stderr.
#[async_trait]
pub trait HostRunner: CommandRunner {
    /// Like `run`, but each stream keeps at most `cap` bytes; the rest is discarded.
    async fn run_capped(
        &self,
        program: &str,
        args: &[String],
        cap: usize,
    ) -> std::io::Result<Output> {
        let mut o = self.run(program, args).await?;
        o.stdout.truncate(cap);
        o.stderr.truncate(cap);
        Ok(o)
    }
}

/// Production runner: children are killed if the call is dropped, and capped calls stream their
/// output instead of buffering it.
pub struct TokioHostRunner;

#[async_trait]
impl CommandRunner for TokioHostRunner {
    async fn run(&self, program: &str, args: &[String]) -> std::io::Result<Output> {
        tokio::process::Command::new(program)
            .args(args)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output()
            .await
    }
}

pub(super) async fn capped_read<R: tokio::io::AsyncRead + Unpin>(
    mut r: R,
    cap: usize,
) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            return Ok(out);
        }
        let room = cap.saturating_sub(out.len());
        out.extend_from_slice(&buf[..n.min(room)]); // the rest is read and dropped
    }
}

#[async_trait]
impl HostRunner for TokioHostRunner {
    async fn run_capped(
        &self,
        program: &str,
        args: &[String],
        cap: usize,
    ) -> std::io::Result<Output> {
        let mut child = tokio::process::Command::new(program)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let out = child.stdout.take().expect("piped");
        let err = child.stderr.take().expect("piped");
        let (o, e) = tokio::join!(capped_read(out, cap), capped_read(err, cap));
        let status = child.wait().await?;
        Ok(Output {
            status,
            stdout: o?,
            stderr: e?,
        })
    }
}

fn v(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

impl Engine {
    /// A lifecycle call: waits for one of ENGINE_SLOTS first.
    pub async fn call(&self, args: Vec<String>, limit: Duration) -> Result<Out, EngErr> {
        let _slot = self
            .slots
            .acquire()
            .await
            .expect("engine slots never close");
        self.call_capped(args, limit, usize::MAX).await
    }

    /// Guest-controlled values never enter the engine's own environment (it runs as root).
    pub async fn call_capped(
        &self,
        args: Vec<String>,
        limit: Duration,
        cap: usize,
    ) -> Result<Out, EngErr> {
        let fut = async {
            if cap == usize::MAX {
                self.runner.run(&self.bin, &args).await
            } else {
                self.runner.run_capped(&self.bin, &args, cap).await
            }
        };
        match tokio::time::timeout(limit, fut).await {
            Err(_) => Err(EngErr::Timeout),
            Ok(Err(e)) => Err(EngErr::Spawn(e.to_string())),
            Ok(Ok(o)) => Ok(Out {
                code: o.status.code().unwrap_or(-1),
                stdout: o.stdout,
                stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
            }),
        }
    }

    async fn run(&self, args: &[&str]) -> Result<Out, HostErr> {
        self.call(v(args), ENGINE_LIMIT)
            .await
            .map_err(EngErr::into_host)
    }

    /// `ip` on the host, for the bridge podman tears down when a network's last container stops.
    async fn ip(&self, args: &[&str]) -> Result<Out, HostErr> {
        let bin = std::env::var("IP_BIN").unwrap_or_else(|_| "ip".to_string());
        let _slot = self
            .slots
            .acquire()
            .await
            .expect("engine slots never close");
        match tokio::time::timeout(ENGINE_LIMIT, self.runner.run(&bin, &v(args))).await {
            Err(_) => Err(EngErr::Timeout.into_host()),
            Ok(Err(e)) => Err(EngErr::Spawn(e.to_string()).into_host()),
            Ok(Ok(o)) => Ok(Out {
                code: o.status.code().unwrap_or(-1),
                stdout: o.stdout,
                stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
            }),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Egress denials and the proxy seam

#[derive(Debug, Clone, Serialize)]
pub struct Denial {
    pub at: u64,
    pub host: String,
    pub kind: String,
}

#[derive(Default)]
pub struct Denials(StdMutex<VecDeque<Denial>>);

impl Denials {
    pub fn snapshot(&self) -> Vec<Denial> {
        self.0.lock().expect("denials").iter().cloned().collect()
    }
    fn clear(&self) {
        self.0.lock().expect("denials").clear();
    }
}

/// The host part of a denial destination (a host, `host:port` or a request line).
fn denial_host(destination: &str) -> String {
    let c = destination
        .split_whitespace()
        .find(|p| p.contains('.') || p.contains(':'))
        .unwrap_or(destination);
    let c = c
        .trim_start_matches("http://")
        .trim_start_matches("https://");
    let c = c.split('/').next().unwrap_or(c);
    c.rsplit_once(':').map(|(h, _)| h).unwrap_or(c).to_string()
}

impl FlagToHuman for Denials {
    fn on_denied(&self, e: &DeniedEgress) {
        tracing::warn!(destination = %e.destination, reason = %e.reason, "egress denied");
        let kind = if e.reason == "foreign-peer" {
            "foreign-peer"
        } else {
            match e.kind {
                EgressAttemptKind::Connect => "connect",
                EgressAttemptKind::Dns => "dns",
                EgressAttemptKind::RawSocket => "raw_socket",
            }
        };
        let mut ring = self.0.lock().expect("denials");
        if ring.len() >= DENIAL_RING {
            ring.pop_front();
        }
        ring.push_back(Denial {
            at: now_ms(),
            host: denial_host(&e.destination),
            kind: kind.to_string(),
        });
    }
}

#[async_trait]
pub trait ProxyLauncher: Send + Sync {
    /// `allow` stays shared with the host, which replaces its entries on a pool claim.
    async fn start(
        &self,
        gateway: Ipv4Addr,
        allow: Arc<SwappableAllowlist>,
        hook: Arc<dyn FlagToHuman>,
    ) -> std::io::Result<JoinHandle<()>>;

    /// The credential gateway on `gateway` (only with credential swap on). `slot` stays shared
    /// with the host, which sets the key.
    async fn start_gateway(
        &self,
        gateway: Ipv4Addr,
        slot: Arc<KeySlot>,
    ) -> std::io::Result<JoinHandle<()>>;
}

/// Production launcher: Reede's own `EgressProxy` bound on the network gateway.
pub struct RealProxy {
    pub port: u16,
    pub dns_upstream: String,
    /// Extra ranges CONNECT must never reach (the host's own public addresses, dengel's subnet,
    /// the WireGuard mesh), on top of Reede's built-in special-use ranges.
    pub deny_cidrs: Vec<String>,
    /// Credential swap: the gateway port and the one upstream it forwards to.
    pub cred: Option<(u16, Arc<Upstream>)>,
}

#[async_trait]
impl ProxyLauncher for RealProxy {
    async fn start(
        &self,
        gateway: Ipv4Addr,
        allow: Arc<SwappableAllowlist>,
        hook: Arc<dyn FlagToHuman>,
    ) -> std::io::Result<JoinHandle<()>> {
        // An empty allowlist denies everything (AllowlistEgress fails closed).
        let proxy = Arc::new(
            EgressProxy::for_task(
                allow,
                hook,
                self.dns_upstream.clone(),
                uuid::Uuid::new_v4(),
                &self.deny_cidrs,
            )
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?,
        );
        proxy.start_on_gateway(IpAddr::V4(gateway), self.port).await
    }

    async fn start_gateway(
        &self,
        gateway: Ipv4Addr,
        slot: Arc<KeySlot>,
    ) -> std::io::Result<JoinHandle<()>> {
        let Some((port, up)) = &self.cred else {
            return Err(std::io::Error::other("credential swap is off"));
        };
        super::cred::start(gateway, *port, up.clone(), slot).await
    }
}

// ---------------------------------------------------------------------------------------------
// Helpers

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A caller-chosen sandbox or run id. `pool-` is reserved for warm-pool names, so a caller id
/// can never collide with the name base of a claimed pool sandbox.
fn valid_id(s: &str) -> bool {
    valid_ident(s) && !s.starts_with("pool-")
}

/// The name base of a record's container, network, volume and token.
pub fn base(r: &Record) -> &str {
    r.slot.as_deref().unwrap_or(&r.id)
}

/// A sandbox whose container config carries no env or main cmd, so both go through the agent:
/// one that came out of the warm pool, or a memory fork.
fn claimed(r: &Record) -> bool {
    !r.pool && (r.mem_fork || r.slot.as_deref().is_some_and(|s| s.starts_with("pool-")))
}

fn b64(v: &Value, k: &str) -> Vec<u8> {
    v.get(k)
        .and_then(Value::as_str)
        .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
        .unwrap_or_default()
}

fn valid_env_name(n: &str) -> bool {
    let mut c = n.chars();
    matches!(c.next(), Some('A'..='Z' | 'a'..='z' | '_'))
        && c.all(|c| matches!(c, 'A'..='Z' | 'a'..='z' | '0'..='9' | '_'))
}

/// Names a guest must not set: the proxy variables, and anything that steers a dynamic loader,
/// the container tooling or the path/home/tmp of whatever the engine spawns.
fn env_name_refused(k: &str) -> bool {
    let u = k.to_ascii_uppercase();
    RESERVED_ENV.contains(&k)
        || ["LD_", "CONTAINERS_", "CONTAINER_", "PODMAN_", "XDG_"]
            .iter()
            .any(|p| u.starts_with(p))
        || ["PATH", "HOME", "TMPDIR"].contains(&u.as_str())
}

fn check_env(env: &BTreeMap<String, String>) -> Result<Vec<(String, String)>, HostErr> {
    for (k, val) in env {
        if !valid_env_name(k) || env_name_refused(k) {
            return Err(HostErr::Bad(format!("env name not allowed: {k}")));
        }
        // The values travel in an env file, one `NAME=value` per line.
        if val.contains('\n') || val.contains('\0') || val.contains('\r') {
            return Err(HostErr::Bad(format!(
                "env value for {k} has a forbidden character"
            )));
        }
    }
    Ok(env.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
}

/// A sandbox path: absolute, under `/workspace`, no `..`, no NUL or newline.
pub fn check_path(p: &str) -> Result<String, HostErr> {
    let ok = (p == "/workspace" || p.starts_with("/workspace/"))
        && !p.bytes().any(|b| b == 0 || b == b'\n')
        && !p.split('/').any(|c| c == "..");
    if ok {
        Ok(p.to_string())
    } else {
        Err(HostErr::Bad(
            "path must be under /workspace without ..".into(),
        ))
    }
}

fn check_allow(allow: &[String]) -> Result<(), HostErr> {
    for a in allow {
        if a.is_empty() || a.len() > 253 || a.bytes().any(|b| b.is_ascii_whitespace() || b == b',')
        {
            return Err(HostErr::Bad("invalid egress_allow entry".into()));
        }
    }
    Ok(())
}

fn check_cmd(cmd: &[String]) -> Result<(), HostErr> {
    if cmd.is_empty() || cmd.iter().any(|a| a.contains('\0')) {
        return Err(HostErr::Bad("cmd must be a non-empty argv".into()));
    }
    Ok(())
}

fn limits(cpu: Option<f64>, mem: Option<u64>) -> Result<(f64, u64), HostErr> {
    let cpu = cpu.unwrap_or(1.0);
    let mem = mem.unwrap_or(512);
    if !cpu.is_finite() || !(0.1..=4.0).contains(&cpu) || !(64..=8192).contains(&mem) {
        return Err(HostErr::Bad(
            "cpu must be 0.1..4 and memory_mb 64..8192".into(),
        ));
    }
    Ok((cpu, mem))
}

fn cap(bytes: &[u8]) -> (String, bool) {
    let cut = bytes.len() > OUTPUT_CAP;
    (
        String::from_utf8_lossy(&bytes[..bytes.len().min(OUTPUT_CAP)]).into_owned(),
        cut,
    )
}

fn base_octet(key: &str) -> u8 {
    let mut h: u32 = 2166136261;
    for b in key.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    (h % 254) as u8
}

/// A 0600 env file for one engine call, removed on drop (also on error or cancellation).
struct EnvFile(Option<PathBuf>);

impl EnvFile {
    fn path(&self) -> Option<&Path> {
        self.0.as_deref()
    }
}

impl Drop for EnvFile {
    fn drop(&mut self) {
        if let Some(p) = &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

enum Workspace {
    Volume(String),
    Tmpfs(u64),
}

/// Marks an attached exec as in flight for the idle sweeper; drop clears it.
/// Marks a source as being memory-forked until dropped.
struct OneFork<'a>(&'a StdMutex<HashSet<String>>, String);

impl<'a> OneFork<'a> {
    fn take(set: &'a StdMutex<HashSet<String>>, id: &str) -> Option<OneFork<'a>> {
        set.lock()
            .expect("forking")
            .insert(id.to_string())
            .then(|| OneFork(set, id.to_string()))
    }
}

impl Drop for OneFork<'_> {
    fn drop(&mut self) {
        self.0.lock().expect("forking").remove(&self.1);
    }
}

struct AttachGuard<'a>(&'a StdMutex<HashMap<String, usize>>, String);
impl<'a> AttachGuard<'a> {
    fn new(m: &'a StdMutex<HashMap<String, usize>>, id: &str) -> Self {
        *m.lock()
            .expect("attached")
            .entry(id.to_string())
            .or_insert(0) += 1;
        AttachGuard(m, id.to_string())
    }
}
impl Drop for AttachGuard<'_> {
    fn drop(&mut self) {
        let mut m = self.0.lock().expect("attached");
        if let Some(n) = m.get_mut(&self.1) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.1);
            }
        }
    }
}

struct Inflight<'a>(&'a StdMutex<HashSet<String>>, String);
impl Drop for Inflight<'_> {
    fn drop(&mut self) {
        self.0.lock().expect("runs").remove(&self.1);
    }
}

// ---------------------------------------------------------------------------------------------
// Host

pub struct Host {
    pub cfg: Config,
    engine: Engine,
    launcher: Arc<dyn ProxyLauncher>,
    store: Mutex<Store>,
    /// Live egress proxies, their allowlists and denial rings, keyed by container name.
    proxies: StdMutex<HashMap<String, Proxy>>,
    runs: StdMutex<HashSet<String>>,
    /// Attached execs in flight, per sandbox id.
    attached: StdMutex<HashMap<String, usize>>,
    /// Deadlines (ms) of detached execs, per sandbox id.
    detached: StdMutex<HashMap<String, Vec<u64>>>,
    link: Arc<dyn AgentLink>,
    /// Env delivered through the agent to claimed pool sandboxes, by sandbox id. Memory only,
    /// never on disk: kept so a `start` after `stop` can deliver it again.
    session_env: StdMutex<HashMap<String, Vec<(String, String)>>>,
    /// Pool-served runs in flight (run id -> name base), for the disk sweep.
    pool_runs: StdMutex<HashMap<String, String>>,
    /// Wakes the pool refill loop (after a claim).
    pub refill: tokio::sync::Notify,
    filling: Mutex<()>,
    /// Per warm image: consecutive provisioning failures and the time (ms) to try again.
    backoff: StdMutex<HashMap<String, (u32, u64)>>,
    files: tokio::sync::Semaphore,
    /// Credential swap: per container name, the key slot (memory only; survives stop/start,
    /// not a host restart) and the running gateway, if any.
    #[allow(clippy::type_complexity)]
    keys: StdMutex<HashMap<String, (Arc<KeySlot>, Option<JoinHandle<()>>)>>,
    /// Per container (name and creation time): what its agent said to `ping` (whether it
    /// enforces exec deadlines itself, whether it can be memory-forked). Memory only.
    agent_caps: StdMutex<HashMap<String, Value>>,
    /// Sources with a memory fork in flight (`OneFork`).
    forking: StdMutex<HashSet<String>>,
}

type Proxy = (Arc<Denials>, Arc<SwappableAllowlist>, JoinHandle<()>);

impl Host {
    /// Run ids in flight or being torn down.
    pub fn runs_in_flight(&self) -> Vec<String> {
        self.runs.lock().expect("runs").iter().cloned().collect()
    }

    /// Wait until no run is in flight or being torn down (tests, graceful shutdown).
    pub async fn settled(&self) {
        while !self.runs.lock().expect("runs").is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    pub fn new(
        cfg: Config,
        runner: Arc<dyn HostRunner>,
        launcher: Arc<dyn ProxyLauncher>,
        store: Store,
    ) -> Host {
        Host {
            engine: Engine {
                bin: cfg.engine_bin.clone(),
                runner,
                slots: tokio::sync::Semaphore::new(ENGINE_SLOTS),
            },
            cfg,
            launcher,
            store: Mutex::new(store),
            proxies: StdMutex::new(HashMap::new()),
            runs: StdMutex::new(HashSet::new()),
            attached: StdMutex::new(HashMap::new()),
            detached: StdMutex::new(HashMap::new()),
            link: Arc::new(TcpAgentLink),
            session_env: StdMutex::new(HashMap::new()),
            pool_runs: StdMutex::new(HashMap::new()),
            refill: tokio::sync::Notify::new(),
            filling: Mutex::new(()),
            backoff: StdMutex::new(HashMap::new()),
            files: tokio::sync::Semaphore::new(FILE_SLOTS),
            keys: StdMutex::new(HashMap::new()),
            agent_caps: StdMutex::new(HashMap::new()),
            forking: StdMutex::new(HashSet::new()),
        }
    }

    /// Replace the agent transport (tests).
    pub fn with_link(mut self, link: Arc<dyn AgentLink>) -> Host {
        self.link = link;
        self
    }

    /// Names take a name base (`base(&record)`), never a raw sandbox id.
    fn cname(&self, base: &str) -> String {
        format!("{}{}", self.cfg.prefix, base)
    }
    fn nname(&self, base: &str) -> String {
        format!("{}net-{}", self.cfg.prefix, base)
    }
    fn pool_on(&self) -> bool {
        self.cfg.agent_bin.is_some() && self.cfg.warm_per_image > 0
    }
    /// The sandbox's own address on its /24 (pinned with `--ip`), where the agent listens.
    fn sandbox_ip(&self, octet: u8) -> Ipv4Addr {
        format!("{}.{}.2", self.cfg.subnet_prefix, octet)
            .parse()
            .expect("subnet prefix validated at startup")
    }
    fn token_path(&self, cname: &str) -> PathBuf {
        self.cfg.state_dir.join("agent-tokens").join(cname)
    }
    fn gateway(&self, octet: u8) -> Ipv4Addr {
        format!("{}.{}.1", self.cfg.subnet_prefix, octet)
            .parse()
            .expect("subnet prefix validated at startup")
    }

    async fn owned(&self, tenant: &str, id: &str) -> Result<Record, HostErr> {
        let st = self.store.lock().await;
        match st.sandboxes.get(id) {
            Some(r) if r.tenant == tenant && !r.pool => Ok(r.clone()),
            _ => Err(HostErr::NotFound),
        }
    }

    async fn update<F: FnOnce(&mut Record)>(&self, id: &str, f: F) -> Result<(), HostErr> {
        let mut st = self.store.lock().await;
        if let Some(r) = st.sandboxes.get_mut(id) {
            f(r);
        }
        st.save().map_err(|e| HostErr::engine("registry", e))
    }

    fn require_running(r: &Record) -> Result<(), HostErr> {
        if r.state == State::Running {
            Ok(())
        } else {
            Err(HostErr::Conflict(
                format!("sandbox is {:?}", r.state).to_lowercase(),
            ))
        }
    }

    fn check_image(&self, image: &str) -> Result<(), HostErr> {
        if self.cfg.images.iter().any(|i| i == image) {
            Ok(())
        } else {
            Err(HostErr::Bad("image is not allowed".into()))
        }
    }

    // ---- egress network + proxy -------------------------------------------------------------

    async fn net_create(&self, net: &str, octet: u8) -> Result<Out, HostErr> {
        let subnet = format!("{}.{}.0/24", self.cfg.subnet_prefix, octet);
        let gw = self.gateway(octet).to_string();
        self.engine
            .run(&[
                "network",
                "create",
                "--driver",
                "bridge",
                "--internal",
                "--subnet",
                &subnet,
                "--gateway",
                &gw,
                net,
            ])
            .await
    }

    async fn ensure_bridge(&self, net: &str, octet: u8) -> Result<(), HostErr> {
        let out = self
            .engine
            .run(&[
                "network",
                "inspect",
                net,
                "--format",
                "{{.NetworkInterface}}",
            ])
            .await?;
        let iface = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !out.ok()
            || iface.is_empty()
            || !iface
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        {
            return Err(HostErr::engine("network inspect", &out.stderr));
        }
        if !self.engine.ip(&["link", "show", &iface]).await?.ok() {
            let o = self
                .engine
                .ip(&["link", "add", "name", &iface, "type", "bridge"])
                .await?;
            if !o.ok() {
                return Err(HostErr::engine("bridge add", &o.stderr));
            }
        }
        let gw = format!("{}/24", self.gateway(octet));
        for args in [
            vec!["addr", "replace", gw.as_str(), "dev", iface.as_str()],
            vec!["link", "set", iface.as_str(), "up"],
        ] {
            let o = self.engine.ip(&args).await?;
            if !o.ok() {
                return Err(HostErr::engine("bridge setup", &o.stderr));
            }
        }
        Ok(())
    }

    /// Ensure the internal network exists and the allowlist proxy listens on its gateway.
    /// `fixed` re-uses a recorded octet (restart); otherwise one is picked, retrying on overlap.
    async fn bring_up(
        &self,
        cname: &str,
        net: &str,
        octet_key: &str,
        fixed: Option<u8>,
        allow: &[String],
    ) -> Result<u8, HostErr> {
        let mut created = false;
        let octet = if let Some(o) = fixed {
            if !self.engine.run(&["network", "exists", net]).await?.ok() {
                let out = self.net_create(net, o).await?;
                if !out.ok() {
                    return Err(HostErr::engine("network create", &out.stderr));
                }
                created = true;
            } else {
                // Podman (netavark) deletes the bridge when the network's last container stops, so
                // a restart must put it back before the proxy can bind its gateway (D1-F2 again).
                self.ensure_bridge(net, o).await?;
            }
            o
        } else {
            let base = base_octet(octet_key) as u16;
            let mut chosen = None;
            // Probe every octet: on a busy host the hashed start can sit in a run of used ones.
            for attempt in 0..254u16 {
                let o = ((base + attempt) % 254 + 1) as u8;
                let out = self.net_create(net, o).await?;
                if out.ok() {
                    chosen = Some(o);
                    created = true;
                    break;
                }
                let e = out.stderr.to_ascii_lowercase();
                if !(e.contains("overlap") || e.contains("already used")) {
                    return Err(HostErr::engine("network create", &out.stderr));
                }
            }
            chosen.ok_or_else(|| HostErr::Unavailable("no egress subnet available".into()))?
        };
        let denials = Arc::new(Denials::default());
        let list = Arc::new(SwappableAllowlist::new(self.egress_list(allow)));
        let started = match self
            .launcher
            .start(self.gateway(octet), list.clone(), denials.clone())
            .await
        {
            Ok(handle) => match self.gateway_up(cname, octet).await {
                Ok(()) => Ok(handle),
                Err(e) => {
                    handle.abort();
                    Err(e)
                }
            },
            Err(e) => Err(e),
        };
        match started {
            Ok(handle) => {
                let old = self
                    .proxies
                    .lock()
                    .expect("proxies")
                    .insert(cname.to_string(), (denials, list, handle));
                if let Some((_, _, h)) = old {
                    h.abort();
                }
                Ok(octet)
            }
            Err(e) => {
                if created {
                    let _ = self.engine.run(&["network", "rm", net]).await;
                }
                Err(HostErr::engine("egress proxy", e))
            }
        }
    }

    /// Stops the proxy and the credential gateway. The gateway's key is kept (a stopped sandbox
    /// gets it back on start); `teardown` forgets it.
    fn drop_proxy(&self, cname: &str) {
        if let Some((_, _, h)) = self.proxies.lock().expect("proxies").remove(cname) {
            h.abort();
        }
        if let Some((_, h)) = self.keys.lock().expect("keys").get_mut(cname) {
            if let Some(h) = h.take() {
                h.abort();
            }
        }
    }

    // ---- credential swap ----------------------------------------------------------------------

    /// Start this sandbox's credential gateway on its key slot (a new, empty slot if the host
    /// holds none: after a restart the key is gone and the gateway answers 503).
    async fn gateway_up(&self, cname: &str, octet: u8) -> std::io::Result<()> {
        if self.cfg.cred.is_none() {
            return Ok(());
        }
        let slot = self
            .keys
            .lock()
            .expect("keys")
            .entry(cname.to_string())
            .or_insert_with(|| (Arc::new(KeySlot::default()), None))
            .0
            .clone();
        let h = self
            .launcher
            .start_gateway(self.gateway(octet), slot)
            .await?;
        // Race: a teardown can run while start_gateway is awaited. It removes the entry, so
        // when the entry is gone the new listener is aborted here rather than left running
        // untracked; a later bring_up for the same name starts from an empty slot.
        if let Some((_, old)) = self.keys.lock().expect("keys").get_mut(cname) {
            if let Some(o) = old.replace(h) {
                o.abort();
            }
        } else {
            h.abort();
        }
        Ok(())
    }

    /// The host holds a key for this container's gateway.
    fn holds_key(&self, cname: &str) -> bool {
        self.keys
            .lock()
            .expect("keys")
            .get(cname)
            .is_some_and(|(slot, _)| slot.get().is_some())
    }

    /// Tests: `None` when the host holds no slot for `cname`, else (gateway running, key).
    #[cfg(test)]
    pub(super) fn gateway_state(&self, cname: &str) -> Option<(bool, Option<String>)> {
        self.keys
            .lock()
            .expect("keys")
            .get(cname)
            .map(|(slot, h)| (h.is_some(), slot.get()))
    }

    /// The egress allowlist without the credential upstream: with swap on, the guest reaches it
    /// only through its gateway, never by CONNECT with a key of its own.
    fn egress_list(&self, allow: &[String]) -> Vec<String> {
        match &self.cfg.cred {
            Some(c) => allow
                .iter()
                .filter(|a| !a.eq_ignore_ascii_case(&c.upstream_host))
                .cloned()
                .collect(),
            None => allow.to_vec(),
        }
    }

    /// Guest env for the sandbox named `cname` on `octet`. With swap off it is `env` as given.
    /// With swap on, the key in `TECTIC_API_KEY` goes into the gateway's slot and nowhere else:
    /// the key names get a dummy, the URL names point at the gateway, the OTLP headers go, and
    /// any other value carrying the key is dropped. Empty env stays empty (an unclaimed pool
    /// member). Idempotent: a swapped env passes through unchanged and keeps the slot's key.
    fn swap_env(&self, cname: &str, octet: u8, env: &[(String, String)]) -> Vec<(String, String)> {
        let Some(c) = &self.cfg.cred else {
            return env.to_vec();
        };
        // guardrail-allow:SILENT_MOCK -- the dummy is the swap itself, not a stand-in for a
        // missing key: with no key the gateway's slot stays empty and every call gets 503.
        if env.is_empty() {
            return Vec::new();
        }
        let key = env
            .iter()
            .find(|(k, val)| k == CRED_ENV && !val.is_empty() && val != DUMMY_KEY)
            .map(|(_, val)| val.clone());
        if let Some(k) = &key {
            let slot = self
                .keys
                .lock()
                .expect("keys")
                .entry(cname.to_string())
                .or_insert_with(|| (Arc::new(KeySlot::default()), None))
                .0
                .clone();
            slot.set(Some(k.clone()));
        }
        let gw = format!("http://{}:{}", self.gateway(octet), c.port);
        let mut out: Vec<(String, String)> = env
            .iter()
            .filter(|(k, val)| {
                !SWAPPED_ENV.contains(&k.as_str())
                    && key.as_deref().is_none_or(|key| !val.contains(key))
            })
            .cloned()
            .collect();
        for (k, val) in [
            ("OPENAI_BASE_URL", format!("{gw}/v1")),
            ("OPENAI_API_KEY", DUMMY_KEY.to_string()),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", gw.clone()),
            ("TECTIC_MCP_URL", format!("{gw}/mcp/byoa")),
            ("TECTIC_API_KEY", DUMMY_KEY.to_string()),
            ("NO_PROXY", self.gateway(octet).to_string()),
            ("no_proxy", self.gateway(octet).to_string()),
            // core's read-only PyPI (the guest has no internet); the gateway is plain HTTP on
            // the sandbox's own /24, so pip must be told to trust it.
            ("PIP_INDEX_URL", format!("{gw}/v1/pypi/simple/")),
            ("PIP_TRUSTED_HOST", self.gateway(octet).to_string()),
        ] {
            out.push((k.to_string(), val));
        }
        out
    }

    fn denials_of(&self, cname: &str) -> Vec<Denial> {
        self.proxies
            .lock()
            .expect("proxies")
            .get(cname)
            .map(|(d, _, _)| d.snapshot())
            .unwrap_or_default()
    }

    /// Replace the live allowlist of a sandbox's proxy. False when it has no proxy.
    fn set_allow(&self, cname: &str, allow: &[String]) -> bool {
        match self.proxies.lock().expect("proxies").get(cname) {
            Some((denials, list, _)) => {
                list.set(self.egress_list(allow));
                denials.clear(); // a claim starts with an empty denial log
                true
            }
            None => false,
        }
    }

    // ---- container lifecycle ----------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn run_args(
        &self,
        cname: &str,
        net: &str,
        octet: u8,
        image: &str,
        cpu: f64,
        mem: u64,
        ws: &Workspace,
        env_file: Option<&Path>,
        cmd: Option<&[String]>,
        agent_token: Option<&Path>,
    ) -> Vec<String> {
        let gw = self.gateway(octet);
        let proxy = format!("http://{gw}:{}", self.cfg.proxy_port);
        let mut a = v(&[
            "run",
            "-d",
            &format!("--runtime={}", self.cfg.runtime),
            "--name",
            cname,
            "--network",
            net,
            "--dns",
            &gw.to_string(),
        ]);
        for n in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            a.push("--env".into());
            a.push(format!("{n}={proxy}"));
        }
        a.extend(v(&[
            "--memory",
            &format!("{mem}m"),
            "--cpus",
            &cpu.to_string(),
            "--pids-limit",
            "512",
            "--cgroup-parent",
            &self.cfg.cgroup_parent,
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pull=never",
            "--workdir",
            "/workspace",
            "--tmpfs",
            "/tmp:rw,size=256m",
        ]));
        match ws {
            Workspace::Volume(vol) => {
                a.push("-v".into());
                a.push(format!("{vol}:/workspace:rw"));
            }
            Workspace::Tmpfs(mb) => {
                a.push("--tmpfs".into());
                a.push(format!("/workspace:rw,size={mb}m"));
            }
        }
        if let Some(f) = env_file {
            a.push("--env-file".into());
            a.push(f.to_string_lossy().into_owned());
        }
        if let (Some(token), Some(bin)) = (agent_token, &self.cfg.agent_bin) {
            // The agent is the entrypoint, under podman's init (which reaps orphans); it
            // supervises the optional main cmd. Its address is pinned so the host can reach it.
            let ip = self.sandbox_ip(octet);
            a.extend(v(&[
                "--ip",
                &ip.to_string(),
                "--init",
                "-v",
                &format!("{}:{AGENT_PATH}:ro", bin.display()),
                "-v",
                &format!("{}:{TOKEN_PATH}:ro", token.display()),
                "--entrypoint",
                AGENT_PATH,
                image,
                // Any address, and the peer is whatever `.1` the connection arrives from: the
                // agent must stay reachable when a memory fork wakes it on another network.
                "--listen",
                &format!("0.0.0.0:{AGENT_PORT}"),
                "--peer",
                "auto",
                "--token-file",
                TOKEN_PATH,
            ]));
            if let Some(c) = cmd {
                a.push("--".into());
                a.extend(c.iter().cloned());
            }
            return a;
        }
        a.push(image.to_string());
        match cmd {
            Some(c) => a.extend(c.iter().cloned()),
            None => a.extend(v(&["sleep", "infinity"])),
        }
        a
    }

    /// A fresh 32-byte agent token in `<state_dir>/agent-tokens/<cname>` (0600, dir 0700). It is
    /// bind-mounted read-only into the sandbox and read by the host per agent call.
    fn write_token(&self, cname: &str) -> Result<PathBuf, HostErr> {
        use rand::RngCore;
        let path = self.token_path(cname);
        if let Some(dir) = path.parent() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| HostErr::engine("token dir", e))?;
        }
        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| HostErr::engine("token", e))?;
        use std::io::Write;
        f.write_all(hex::encode(raw).as_bytes())
            .map_err(|e| HostErr::engine("token", e))?;
        Ok(path)
    }

    /// Write guest env to `<state_dir>/envfiles/<random>` (0600) for `--env-file`. Empty env needs
    /// no file. The returned guard deletes it.
    fn write_envfile(&self, env: &[(String, String)]) -> Result<EnvFile, HostErr> {
        if env.is_empty() {
            return Ok(EnvFile(None));
        }
        let dir = self.cfg.state_dir.join("envfiles");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(|e| HostErr::engine("envfile dir", e))?;
        let path = dir.join(uuid::Uuid::new_v4().simple().to_string());
        let mut body = String::new();
        for (k, val) in env {
            body.push_str(&format!("{k}={val}\n"));
        }
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| HostErr::engine("envfile", e))?;
        use std::io::Write;
        let guard = EnvFile(Some(path));
        f.write_all(body.as_bytes())
            .map_err(|e| HostErr::engine("envfile", e))?;
        Ok(guard)
    }

    /// Network + proxy + `podman run -d`. On any failure everything it made is torn down.
    #[allow(clippy::too_many_arguments)]
    async fn launch(
        &self,
        cname: &str,
        net: &str,
        octet_key: &str,
        rec: &Record,
        ws: Workspace,
        env: &[(String, String)],
    ) -> Result<u8, HostErr> {
        let octet = self
            .bring_up(cname, net, octet_key, None, &rec.egress_allow)
            .await?;
        let env = self.swap_env(cname, octet, env);
        let envfile = self.write_envfile(&env);
        let token = match self.cfg.agent_bin {
            Some(_) => self.write_token(cname).map(Some),
            None => Ok(None),
        };
        let (envfile, token) = match (envfile, token) {
            (Ok(f), Ok(t)) => (f, t),
            (Err(e), _) | (_, Err(e)) => {
                let _ = self.teardown(cname, net, None).await;
                return Err(e);
            }
        };
        let args = self.run_args(
            cname,
            net,
            octet,
            &rec.image,
            rec.cpu,
            rec.memory_mb,
            &ws,
            envfile.path(),
            rec.cmd.as_deref(),
            token.as_deref(),
        );
        let res = self.engine.call(args, ENGINE_LIMIT).await;
        drop(envfile);
        let fail = match res {
            Ok(o) if o.ok() => return Ok(octet),
            Ok(o) => HostErr::engine("run", &o.stderr),
            Err(e) => e.into_host(),
        };
        let _ = self.teardown(cname, net, None).await;
        Err(fail)
    }

    /// kill (PID 1 ignores SIGTERM, so `rm -f` alone waits 10 s), then rm, volume, network, proxy.
    /// Every step runs; the first real failure is returned. "Already gone" is success.
    async fn teardown(&self, cname: &str, net: &str, volume: Option<&str>) -> Result<(), HostErr> {
        let mut steps = vec![
            v(&["kill", "--signal", "KILL", cname]),
            v(&["rm", "--force", cname]),
        ];
        if let Some(vol) = volume {
            steps.push(v(&["volume", "rm", "--force", vol]));
        }
        steps.push(v(&["network", "rm", net]));
        let mut err: Option<String> = None;
        for (i, s) in steps.into_iter().enumerate() {
            match self.engine.call(s, ENGINE_LIMIT).await {
                Ok(o) if o.ok() || o.missing() => {}
                Ok(_) if i == 0 => {} // kill of a stopped container fails; that is fine
                Ok(o) => {
                    err.get_or_insert(o.stderr.trim().to_string());
                }
                Err(e) => {
                    err.get_or_insert(e.into_host().message());
                }
            }
        }
        self.drop_proxy(cname);
        self.keys.lock().expect("keys").remove(cname);
        let _ = std::fs::remove_file(self.token_path(cname));
        match err {
            None => Ok(()),
            Some(e) => Err(HostErr::engine("teardown", e)),
        }
    }

    // ---- runsc, for restored containers ---------------------------------------------------------

    /// The engine id (what runsc calls the container) and bundle directory of a container.
    async fn cid_bundle(&self, cname: &str) -> Result<(String, String), HostErr> {
        let o = self
            .engine
            .run(&["inspect", "--format", "{{.Id}}\t{{.StaticDir}}", cname])
            .await?;
        let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
        match out.split_once('\t') {
            Some((id, dir))
                if o.ok()
                    && !id.is_empty()
                    && id.chars().all(|c| c.is_ascii_hexdigit())
                    && dir.starts_with('/') =>
            {
                Ok((id.to_string(), dir.to_string()))
            }
            _ => Err(HostErr::engine("inspect", &o.stderr)),
        }
    }

    /// `runsc <op> <id>` (pause / resume) on a container podman does not know is running.
    async fn runsc_on(&self, cname: &str, op: &str) -> Result<(), HostErr> {
        let (id, _) = self.cid_bundle(cname).await?;
        self.engine_aux(&self.cfg.runsc_bin, &[op, &id])
            .await
            .map(|_| ())
            .ok_or_else(|| HostErr::engine(op, "runsc failed"))
    }

    /// What runsc says a restored container is doing: `None` when it cannot be asked, so a
    /// transient failure does not turn a live fork into a stopped one.
    async fn runsc_state(&self, cname: &str) -> Option<State> {
        let (id, _) = self.cid_bundle(cname).await.ok()?;
        let status = self
            .engine_aux(&self.cfg.runsc_bin, &["state", &id])
            .await
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|v| v.get("status").and_then(Value::as_str).map(str::to_string));
        Some(match status.as_deref() {
            Some("running") => State::Running,
            Some("paused") => State::Paused,
            Some(_) => State::Stopped,
            // `runsc state` fails for a container it no longer has, while `runsc list` works.
            None if self
                .engine_aux(&self.cfg.runsc_bin, &["list"])
                .await
                .is_some() =>
            {
                State::Stopped
            }
            None => return None,
        })
    }

    // ---- exec agent ---------------------------------------------------------------------------

    /// One agent request for the sandbox named `cname` on `octet`. Agent answers are untrusted:
    /// its error text is logged, never returned.
    async fn agent_call(
        &self,
        cname: &str,
        octet: u8,
        req: Value,
        limit: Duration,
    ) -> Result<Value, EngErr> {
        let token = std::fs::read_to_string(self.token_path(cname))
            .map_err(|e| EngErr::Fail(HostErr::engine("agent token", e)))?;
        let to = SocketAddr::new(IpAddr::V4(self.sandbox_ip(octet)), AGENT_PORT);
        let from = IpAddr::V4(self.gateway(octet));
        let max = resp_cap(req.get("op").and_then(Value::as_str).unwrap_or(""));
        let v = match tokio::time::timeout(limit, self.link.call(from, to, token.trim(), req, max))
            .await
        {
            Err(_) => return Err(EngErr::Timeout),
            Ok(Err(e)) => return Err(EngErr::Fail(HostErr::engine("agent", e))),
            Ok(Ok(v)) => v,
        };
        if v.get("ok") == Some(&Value::Bool(true)) {
            return Ok(v);
        }
        let kind = v.get("kind").and_then(Value::as_str).unwrap_or("");
        Err(EngErr::Fail(match kind {
            "not_found" => HostErr::NotFound,
            "bad" => {
                let detail = v.get("error").cloned().unwrap_or(Value::Null);
                tracing::warn!(detail = %detail, "agent refused");
                HostErr::Bad("the sandbox refused the request".into())
            }
            _ => HostErr::engine(
                "agent",
                v.get("error").and_then(Value::as_str).unwrap_or(kind),
            ),
        }))
    }

    /// Exec through the agent; same result shape as `exec_in`. Guest env travels in the request
    /// and is set by the agent on the child only, never on any engine process.
    #[allow(clippy::too_many_arguments)]
    async fn agent_exec(
        &self,
        cname: &str,
        octet: u8,
        cwd: Option<&str>,
        env: &[(String, String)],
        argv: Vec<String>,
        detach: Option<&str>,
        limit: Duration,
    ) -> Result<Out, EngErr> {
        let env: BTreeMap<&str, &str> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let req = json!({
            "op": "exec", "argv": argv, "cwd": cwd, "env": env,
            "timeout_ms": limit.as_millis() as u64, "detach": detach,
        });
        // The agent enforces `limit` itself (plus its TERM-to-KILL grace and output drain); the
        // rest of the margin covers transport.
        let v = self
            .agent_call(
                cname,
                octet,
                req,
                limit + KILL_AFTER + DRAIN_AFTER_KILL + Duration::from_secs(5),
            )
            .await?;
        if v.get("timed_out") == Some(&Value::Bool(true)) {
            return Err(EngErr::Timeout);
        }
        let mut stdout = b64(&v, "stdout");
        let mut stderr = b64(&v, "stderr");
        stdout.truncate(OUTPUT_CAP + 1);
        stderr.truncate(OUTPUT_CAP + 1);
        Ok(Out {
            code: v.get("code").and_then(Value::as_i64).unwrap_or(-1) as i32,
            stdout,
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }

    /// argv and engine deadline for an attached command with a `t` second timeout. An agent that
    /// enforces deadlines itself (TERM the group, KILL 5 s later, exit 124) gets the bare
    /// command: spawning timeout(1) as well costs ~4x the CPU of a short command under gVisor.
    /// Anything else gets `timeout -k 5`, with the engine deadline as the backstop.
    async fn timed_argv(&self, r: &Record, t: u64, cmd: &[String]) -> (Vec<String>, Duration) {
        if self.native_timeout(r).await {
            return (cmd.to_vec(), Duration::from_secs(t));
        }
        let mut argv = v(&["timeout", "-k", "5", &t.to_string()]);
        argv.extend(cmd.iter().cloned());
        (argv, Duration::from_secs(t + 15))
    }

    async fn native_timeout(&self, r: &Record) -> bool {
        self.agent_cap(r, "group_timeout").await
    }

    /// One boolean from the agent's `ping` answer, cached per container. An agent that does not
    /// answer, or predates the field, says no.
    async fn agent_cap(&self, r: &Record, cap: &str) -> bool {
        if !r.agent {
            return false;
        }
        let cname = self.cname(base(r));
        let key = format!("{cname}@{}", r.created_ms);
        if let Some(v) = self.agent_caps.lock().expect("caps").get(&key) {
            return v.get(cap) == Some(&Value::Bool(true));
        }
        // Not cached on failure: a transient error must not pin a sandbox to the slow path.
        let Ok(v) = self
            .agent_call(&cname, r.octet, json!({ "op": "ping" }), PING_LIMIT)
            .await
        else {
            return false;
        };
        let yes = v.get(cap) == Some(&Value::Bool(true));
        let mut m = self.agent_caps.lock().expect("caps");
        if m.len() >= 4096 {
            m.clear(); // stale entries of gone containers; the live ones ping again
        }
        m.insert(key, v);
        yes
    }

    /// Attached exec in a sandbox, through the agent when it runs one, else `podman exec`.
    #[allow(clippy::too_many_arguments)]
    async fn rec_exec(
        &self,
        r: &Record,
        cwd: Option<&str>,
        env: &[(String, String)],
        argv: Vec<String>,
        limit: Duration,
        cap: usize,
    ) -> Result<Out, EngErr> {
        let cname = self.cname(base(r));
        if r.agent {
            self.agent_exec(&cname, r.octet, cwd, env, argv, None, limit)
                .await
        } else {
            self.exec_in(&cname, cwd, env, argv, false, limit, cap)
                .await
        }
    }

    async fn rec_tar(&self, r: &Record, dir: &str, tar: &[u8]) -> Result<(), HostErr> {
        let _slot = self.files.acquire().await.expect("file slots never close");
        let cname = self.cname(base(r));
        if !r.agent {
            return self.extract_tar(&cname, dir, tar).await;
        }
        let req = json!({ "op": "untar", "path": dir,
            "data": base64::engine::general_purpose::STANDARD.encode(tar) });
        match self.agent_call(&cname, r.octet, req, ENGINE_LIMIT).await {
            Ok(_) => Ok(()),
            Err(EngErr::Fail(HostErr::Bad(_))) => Err(HostErr::Bad("tar extract failed".into())),
            Err(e) => Err(e.into_host()),
        }
    }

    async fn rec_write(&self, r: &Record, path: &str, data: &[u8]) -> Result<(), HostErr> {
        let _slot = self.files.acquire().await.expect("file slots never close");
        let cname = self.cname(base(r));
        if !r.agent {
            return self.upload(&cname, path, data).await;
        }
        let req = json!({ "op": "write", "path": path,
            "data": base64::engine::general_purpose::STANDARD.encode(data) });
        self.agent_call(&cname, r.octet, req, ENGINE_LIMIT)
            .await
            .map(|_| ())
            .map_err(EngErr::into_host)
    }

    async fn rec_read(&self, r: &Record, path: &str) -> Result<Vec<u8>, HostErr> {
        let _slot = self.files.acquire().await.expect("file slots never close");
        let cname = self.cname(base(r));
        if r.agent {
            let req = json!({ "op": "read", "path": path });
            let v = self
                .agent_call(&cname, r.octet, req, ENGINE_LIMIT)
                .await
                .map_err(EngErr::into_host)?;
            let mut data = b64(&v, "data");
            data.truncate(FILE_CAP);
            return Ok(data);
        }
        let argv = v(&["head", "-c", &FILE_CAP.to_string(), "--", path]);
        let o = self
            .exec_in(&cname, None, &[], argv, false, ENGINE_LIMIT, FILE_CAP + 1)
            .await
            .map_err(EngErr::into_host)?;
        if o.ok() {
            Ok(o.stdout)
        } else {
            Err(HostErr::NotFound)
        }
    }

    // ---- in-container exec and file transfer -------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    async fn exec_in(
        &self,
        cname: &str,
        cwd: Option<&str>,
        env: &[(String, String)],
        argv: Vec<String>,
        detach: bool,
        limit: Duration,
        cap: usize,
    ) -> Result<Out, EngErr> {
        // Guest env goes through a 0600 env file, never through the engine's own environment.
        let envfile = self.write_envfile(env).map_err(EngErr::Fail)?;
        let mut a = v(&["exec"]);
        if detach {
            a.push("-d".into());
        }
        if let Some(d) = cwd {
            a.push("--workdir".into());
            a.push(d.to_string());
        }
        if let Some(f) = envfile.path() {
            a.push("--env-file".into());
            a.push(f.to_string_lossy().into_owned());
        }
        a.push(cname.to_string());
        a.extend(argv);
        let res = self.engine.call_capped(a, limit, cap).await;
        drop(envfile);
        res
    }

    async fn sh(&self, cname: &str, script: &str, args: &[&str]) -> Result<Out, HostErr> {
        let mut argv = v(&["sh", "-c", script]);
        argv.extend(v(args));
        self.exec_in(cname, None, &[], argv, false, ENGINE_LIMIT, OUTPUT_CAP + 1)
            .await
            .map_err(EngErr::into_host)
    }

    /// Write `data` to `dest` inside the sandbox. All file I/O goes through exec, never through
    /// the host side of the volume: a guest-planted symlink must not redirect a host write.
    async fn upload(&self, cname: &str, dest: &str, data: &[u8]) -> Result<(), HostErr> {
        let init = self
            .sh(
                cname,
                "mkdir -p \"$(dirname \"$1\")\" && : > \"$1\"",
                &["sh", dest],
            )
            .await?;
        if !init.ok() {
            return Err(HostErr::engine("upload", &init.stderr));
        }
        let b64 = base64::engine::general_purpose::STANDARD.encode(data);
        for chunk in b64.as_bytes().chunks(UPLOAD_CHUNK) {
            let chunk = std::str::from_utf8(chunk).expect("base64 is ascii");
            let o = self
                .sh(
                    cname,
                    "printf %s \"$1\" | base64 -d >> \"$2\"",
                    &["sh", chunk, dest],
                )
                .await?;
            if !o.ok() {
                return Err(HostErr::engine("upload", &o.stderr));
            }
        }
        Ok(())
    }

    async fn extract_tar(&self, cname: &str, dir: &str, tar: &[u8]) -> Result<(), HostErr> {
        let tmp = format!("/tmp/.rx-up-{}.tar", uuid::Uuid::new_v4().simple());
        self.upload(cname, &tmp, tar).await?;
        let o = self
            .sh(
                cname,
                "tar --no-same-owner --no-same-permissions -xf \"$1\" -C \"$2\"; rc=$?; rm -f \"$1\"; exit $rc",
                &["sh", &tmp, dir],
            )
            .await?;
        if o.ok() {
            Ok(())
        } else {
            Err({
                tracing::warn!(detail = %o.stderr.trim(), "tar extract failed");
                HostErr::Bad("tar extract failed".into())
            })
        }
    }

    // ---- /v1/runs -----------------------------------------------------------------------------

    pub async fn run_once(self: &Arc<Self>, tenant: &str, r: RunReq) -> Result<RunResp, HostErr> {
        if !valid_id(&r.run_id) {
            return Err(HostErr::Bad("invalid run_id".into()));
        }
        self.check_image(&r.image)?;
        check_cmd(&r.cmd)?;
        check_allow(&r.egress_allow)?;
        let env = check_env(&r.env)?;
        let (cpu, mem) = limits(r.cpu, r.memory_mb)?;
        if r.timeout_s == 0 || r.timeout_s > MAX_TIMEOUT_S {
            return Err(HostErr::Bad("timeout_s must be 1..3600".into()));
        }
        let tar = match &r.files_tar_b64 {
            Some(b) => {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(b.trim())
                    .map_err(|_| HostErr::Bad("files_tar_b64 is not base64".into()))?;
                if bytes.len() > FILE_CAP {
                    return Err(HostErr::Bad("files tar exceeds 16 MiB".into()));
                }
                Some(bytes)
            }
            None => None,
        };
        let _ = tenant; // runs are not registered; core owns the run -> tenant mapping

        if let Some(member) = self.claim_for_run(&r.run_id, &r.image, cpu, mem).await? {
            let _guard = Inflight(&self.runs, r.run_id.clone());
            self.refill.notify_one();
            let cname = self.cname(&member.id);
            let result = if self.set_allow(&cname, &r.egress_allow) {
                self.run_in(&member, &r, &env, tar).await
            } else {
                Err(HostErr::engine("egress proxy", "pool sandbox has no proxy"))
            };
            let denials = self.denials_of(&cname);
            // Never back into the pool: a used sandbox is always destroyed, after the answer is
            // sent. The run stays counted (runs, pool_runs) until the teardown has finished.
            std::mem::forget(_guard);
            let (host, run_id) = (Arc::clone(self), r.run_id.clone());
            tokio::spawn(async move {
                host.destroy(&member).await;
                host.pool_runs.lock().expect("pool runs").remove(&run_id);
                host.runs.lock().expect("runs").remove(&run_id);
            });
            return result.map(|mut resp| {
                resp.egress_denials = denials;
                resp
            });
        }

        let victim = {
            let mut st = self.store.lock().await;
            let mut runs = self.runs.lock().expect("runs");
            if runs.contains(&r.run_id) {
                return Err(HostErr::Conflict("run_id already in flight".into()));
            }
            let victim = self.make_room(&mut st, runs.len(), true)?;
            runs.insert(r.run_id.clone());
            if victim.is_some() {
                let _ = st.save();
            }
            victim
        };
        let _guard = Inflight(&self.runs, r.run_id.clone());
        if let Some(v) = victim {
            self.destroy(&v).await;
        }
        let cname = format!("{}run.{}", self.cfg.prefix, r.run_id);
        let net = format!("{}net.{}", self.cfg.prefix, r.run_id);

        let result = self.run_inner(&cname, &net, &r, &env, cpu, mem, tar).await;
        let denials = self.denials_of(&cname);
        // Always destroy, whatever happened above, but after the answer is sent: teardown takes
        // seconds (kill, rm, network rm) and the caller does not need to wait for it. The run id
        // stays in `runs`, so it still counts against capacity until the teardown is done; the
        // orphan sweep catches anything a crash leaves behind.
        std::mem::forget(_guard);
        let (host, run_id) = (Arc::clone(self), r.run_id.clone());
        tokio::spawn(async move {
            let _ = host.teardown(&cname, &net, None).await;
            host.runs.lock().expect("runs").remove(&run_id);
        });
        result.map(|mut resp| {
            resp.egress_denials = denials;
            resp
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_inner(
        &self,
        cname: &str,
        net: &str,
        r: &RunReq,
        env: &[(String, String)],
        cpu: f64,
        mem: u64,
        tar: Option<Vec<u8>>,
    ) -> Result<RunResp, HostErr> {
        let mut rec = Record {
            id: r.run_id.clone(),
            tenant: String::new(),
            image: r.image.clone(),
            state: State::Running,
            created_ms: now_ms(),
            last_active_ms: now_ms(),
            paused_ms: None,
            idle_pause_s: 0,
            egress_allow: r.egress_allow.clone(),
            cpu,
            memory_mb: mem,
            disk_mb: 1024,
            cmd: None,
            octet: 0,
            reason: None,
            // `<prefix>run.<id>`: base() then names this run's container.
            slot: Some(format!("run.{}", r.run_id)),
            pool: false,
            agent: false,
            claimed_env: false,
            cred_swap: self.cfg.cred.is_some(),
            cred_key_given: false,
            mem_fork: false,
            restored: false,
        };
        rec.octet = self
            .launch(cname, net, &r.run_id, &rec, Workspace::Tmpfs(1024), env)
            .await?;
        rec.agent = self.cfg.agent_bin.is_some();
        self.run_in(&rec, r, env, tar).await
    }

    /// Upload the files, run the command with `env` (as exec env only) and collect the result.
    async fn run_in(
        &self,
        rec: &Record,
        r: &RunReq,
        env: &[(String, String)],
        tar: Option<Vec<u8>>,
    ) -> Result<RunResp, HostErr> {
        let env = &self.swap_env(&self.cname(base(rec)), rec.octet, env);
        if let Some(t) = tar {
            self.rec_tar(rec, "/workspace", &t).await?;
        }
        let started = Instant::now();
        let (argv, limit) = self.timed_argv(rec, r.timeout_s, &r.cmd).await;
        let out = self
            .rec_exec(rec, None, env, argv, limit, OUTPUT_CAP + 1)
            .await;
        let duration_ms = started.elapsed().as_millis() as u64;
        match out {
            Ok(o) => {
                let (stdout, t1) = cap(&o.stdout);
                let (stderr, t2) = cap(o.stderr.as_bytes());
                Ok(RunResp {
                    exit_code: o.code,
                    stdout,
                    stderr,
                    truncated: t1 || t2,
                    duration_ms,
                    egress_denials: Vec::new(),
                    timed_out: o.code == 124,
                })
            }
            Err(EngErr::Timeout) => Ok(RunResp {
                exit_code: -1,
                stdout: String::new(),
                stderr: String::new(),
                truncated: false,
                duration_ms,
                egress_denials: Vec::new(),
                timed_out: true,
            }),
            Err(e) => Err(e.into_host()),
        }
    }

    // ---- warm pool ----------------------------------------------------------------------------

    /// An idle, ready pool member for these limits (provisioning members are `Failed`).
    fn idle_member(st: &Store, image: &str, cpu: f64, mem: u64) -> Option<String> {
        st.sandboxes
            .values()
            .find(|r| {
                r.pool
                    && r.state == State::Running
                    && r.image == image
                    && r.cpu == cpu
                    && r.memory_mb == mem
            })
            .map(|r| r.id.clone())
    }

    /// Room for one more sandbox or run. When full and `evict`, an idle pool member gives up
    /// its place: it is removed from the registry here and the caller destroys it.
    fn make_room(
        &self,
        st: &mut Store,
        nruns: usize,
        evict: bool,
    ) -> Result<Option<Record>, HostErr> {
        if st.sandboxes.len() + nruns < self.cfg.max_sandboxes {
            return Ok(None);
        }
        if !evict {
            return Err(HostErr::Full);
        }
        let key = st
            .sandboxes
            .values()
            .find(|r| r.pool && r.state == State::Running)
            .map(|r| r.id.clone())
            .ok_or(HostErr::Full)?;
        Ok(st.sandboxes.remove(&key))
    }

    /// Take a pool member for a run. Under the registry lock, so no member is handed out twice;
    /// it leaves the registry and becomes a run (same capacity count).
    async fn claim_for_run(
        &self,
        run_id: &str,
        image: &str,
        cpu: f64,
        mem: u64,
    ) -> Result<Option<Record>, HostErr> {
        if !self.pool_on() {
            return Ok(None);
        }
        let mut st = self.store.lock().await;
        let Some(key) = Self::idle_member(&st, image, cpu, mem) else {
            return Ok(None);
        };
        {
            let mut runs = self.runs.lock().expect("runs");
            if runs.contains(run_id) {
                return Err(HostErr::Conflict("run_id already in flight".into()));
            }
            runs.insert(run_id.to_string());
        }
        let member = st.sandboxes.remove(&key).expect("idle member is present");
        if let Err(e) = st.save() {
            st.sandboxes.insert(key, member);
            self.runs.lock().expect("runs").remove(run_id);
            return Err(HostErr::engine("registry", e));
        }
        // Recorded under the same lock, so the orphan sweep never sees it unaccounted for.
        self.pool_runs
            .lock()
            .expect("pool runs")
            .insert(run_id.to_string(), member.id.clone());
        Ok(Some(member))
    }

    /// Take a pool member for a new sandbox: re-key it to `rec` (id, tenant, settings; the
    /// names stay the pool's, through `slot`), then set its allowlist and deliver env and main
    /// cmd through the agent. `None`: no member, or delivery failed (then the member is
    /// destroyed and the caller creates cold).
    async fn claim_for_create(
        &self,
        rec: &Record,
        env: &[(String, String)],
    ) -> Result<Option<Record>, HostErr> {
        if !self.pool_on() {
            return Ok(None);
        }
        let mine = {
            let mut st = self.store.lock().await;
            if st.sandboxes.contains_key(&rec.id) {
                return Err(HostErr::Conflict("sandbox_id already exists".into()));
            }
            let Some(key) = Self::idle_member(&st, &rec.image, rec.cpu, rec.memory_mb) else {
                return Ok(None);
            };
            let member = st.sandboxes.remove(&key).expect("idle member is present");
            let mine = Record {
                slot: Some(member.id.clone()),
                octet: member.octet,
                agent: true,
                pool: false,
                // Not running until delivery succeeds; reconcile drops it if we crash first.
                state: State::Failed,
                reason: Some(PROVISIONING.into()),
                claimed_env: !env.is_empty(),
                ..rec.clone()
            };
            st.sandboxes.insert(mine.id.clone(), mine.clone());
            if let Err(e) = st.save() {
                st.sandboxes.remove(&mine.id);
                st.sandboxes.insert(key, member);
                return Err(HostErr::engine("registry", e));
            }
            mine
        };
        self.refill.notify_one();
        let delivered = self.deliver(&mine, env, false).await;
        let mut st = self.store.lock().await;
        let ours = st
            .sandboxes
            .get(&mine.id)
            .is_some_and(|r| r.created_ms == mine.created_ms && r.state == State::Failed);
        if !ours {
            // Deleted while we delivered: the delete tore it down. Never resurrect it cold.
            drop(st);
            self.destroy(&mine).await;
            return Err(HostErr::Conflict(
                "sandbox was deleted while provisioning".into(),
            ));
        }
        match delivered {
            Ok(()) => {
                let r = st.sandboxes.get_mut(&mine.id).expect("checked above");
                r.state = State::Running;
                r.reason = None;
                let done = r.clone();
                st.save().map_err(|e| HostErr::engine("registry", e))?;
                Ok(Some(done))
            }
            Err(e) => {
                st.sandboxes.remove(&mine.id);
                let _ = st.save();
                drop(st);
                tracing::warn!(sandbox = %mine.id, error = %e.message(), "pool claim failed, creating cold");
                self.destroy(&mine).await;
                Ok(None)
            }
        }
    }

    /// Allowlist, env and main cmd of a claimed pool sandbox. Env goes to the agent's memory
    /// (and this process's), never into the container config or the registry.
    /// `clear`: the guest's children get exactly `env`, not the agent's process env (a memory
    /// fork, whose agent still carries the source container's env).
    async fn deliver(
        &self,
        r: &Record,
        env: &[(String, String)],
        clear: bool,
    ) -> Result<(), HostErr> {
        let cname = self.cname(base(r));
        // A member can die while idle; find out before handing it to a tenant.
        self.agent_call(&cname, r.octet, json!({ "op": "ping" }), PING_LIMIT)
            .await
            .map_err(EngErr::into_host)?;
        if !self.set_allow(&cname, &r.egress_allow) {
            return Err(HostErr::engine("egress proxy", "pool sandbox has no proxy"));
        }
        let env = &self.swap_env(&cname, r.octet, env);
        if !env.is_empty() || clear {
            let map: BTreeMap<&str, &str> =
                env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            self.agent_call(
                &cname,
                r.octet,
                json!({ "op": "setenv", "env": map, "clear": clear }),
                ENGINE_LIMIT,
            )
            .await
            .map_err(EngErr::into_host)?;
            self.session_env
                .lock()
                .expect("session env")
                .insert(r.id.clone(), env.to_vec());
        }
        if let Some(cmd) = &r.cmd {
            self.agent_call(
                &cname,
                r.octet,
                json!({ "op": "main", "argv": cmd }),
                ENGINE_LIMIT,
            )
            .await
            .map_err(EngErr::into_host)?;
        }
        Ok(())
    }

    /// Remove a sandbox's engine objects, volume directory, token and in-memory env. The
    /// registry entry is the caller's business.
    async fn destroy(&self, r: &Record) {
        let b = base(r).to_string();
        let cname = self.cname(&b);
        if let Err(e) = self.teardown(&cname, &self.nname(&b), Some(&cname)).await {
            tracing::warn!(sandbox = %r.id, error = %e.message(), "destroy incomplete");
        }
        let _ = std::fs::remove_dir_all(self.vol_dir(&b));
        self.session_env.lock().expect("session env").remove(&r.id);
    }

    /// Ping every idle member; destroy the ones that do not answer (only if still idle: a claim
    /// may have taken one meanwhile).
    async fn prune_dead(&self) {
        if !self.pool_on() {
            return;
        }
        let idle: Vec<Record> = self
            .store
            .lock()
            .await
            .sandboxes
            .values()
            .filter(|r| r.pool && r.state == State::Running)
            .cloned()
            .collect();
        for r in idle {
            let cname = self.cname(&r.id);
            let ping = json!({ "op": "ping" });
            if self
                .agent_call(&cname, r.octet, ping, PING_LIMIT)
                .await
                .is_ok()
            {
                continue;
            }
            let gone = {
                let mut st = self.store.lock().await;
                let idle = st
                    .sandboxes
                    .get(&r.id)
                    .is_some_and(|x| x.pool && x.state == State::Running);
                if idle {
                    st.sandboxes.remove(&r.id);
                    let _ = st.save();
                }
                idle
            };
            if gone {
                tracing::warn!(member = %r.id, "pool member does not answer, destroying");
                self.destroy(&r).await;
            }
        }
    }

    /// Refuse agent mode for an image that runs as non-root: the agent must read its 0600
    /// root-owned token. Images without a USER (or USER root/0) pass.
    pub async fn check_images_run_as_root(&self) -> Result<(), String> {
        if self.cfg.agent_bin.is_none() {
            return Ok(());
        }
        for img in &self.cfg.images {
            let o = self
                .engine
                .run(&["image", "inspect", "--format", "{{.Config.User}}", img])
                .await
                .map_err(|e| e.message())?;
            if !o.ok() {
                return Err(format!("image {img} cannot be inspected (is it pulled?)"));
            }
            let user = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let name = user.split(':').next().unwrap_or("");
            if !(name.is_empty() || name == "root" || name == "0") {
                return Err(format!(
                    "image {img} runs as {user}; the exec agent needs root (0600 token)"
                ));
            }
        }
        Ok(())
    }

    /// Remove prefixed containers that are neither registered nor an in-flight run (a crash
    /// mid-provision, a raced delete). The engine list is read before the registry, so anything
    /// it shows was registered first.
    pub async fn sweep_orphans(&self) {
        let p = self.cfg.prefix.clone();
        let ps = match self
            .engine
            .run(&[
                "ps",
                "-a",
                "--filter",
                &format!("name={p}"),
                "--format",
                "{{.Names}}",
            ])
            .await
        {
            Ok(o) if o.ok() => String::from_utf8_lossy(&o.stdout).into_owned(),
            _ => return,
        };
        let known: HashSet<String> = {
            let st = self.store.lock().await;
            let mut k: HashSet<String> =
                st.sandboxes.values().map(|r| self.cname(base(r))).collect();
            k.extend(
                self.runs
                    .lock()
                    .expect("runs")
                    .iter()
                    .map(|id| self.cname(&format!("run.{id}"))),
            );
            k.extend(
                self.pool_runs
                    .lock()
                    .expect("pool runs")
                    .values()
                    .map(|b| self.cname(b)),
            );
            k
        };
        for name in ps.lines().map(str::trim) {
            if name.starts_with(&p) && !known.contains(name) {
                self.remove_orphan(name).await;
            }
        }
    }

    async fn remove_orphan(&self, name: &str) {
        tracing::warn!(container = %name, "removing orphan container");
        let _ = self.engine.run(&["kill", "--signal", "KILL", name]).await;
        let _ = self.engine.run(&["rm", "--force", name]).await;
        if let Some(b) = name
            .strip_prefix(&self.cfg.prefix)
            .filter(|b| b.starts_with("pool-"))
        {
            self.remove_volume(b).await;
        }
        let _ = std::fs::remove_file(self.token_path(name));
    }

    /// One idle pool member: volume, network, proxy with an EMPTY allowlist, the agent as
    /// entrypoint, no env, no tenant. Ready (agent answering) before it is claimable.
    async fn make_member(&self, image: &str) -> Result<(), HostErr> {
        let id = format!("pool-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let rec = Record {
            id,
            tenant: String::new(),
            image: image.to_string(),
            state: State::Failed, // provisioning
            created_ms: now_ms(),
            last_active_ms: now_ms(),
            paused_ms: None,
            idle_pause_s: 0,
            egress_allow: Vec::new(),
            cpu: POOL_CPU,
            memory_mb: POOL_MEMORY_MB,
            disk_mb: RUN_DISK_MB,
            cmd: None,
            octet: 0,
            reason: None,
            slot: None,
            pool: true,
            agent: true,
            claimed_env: false,
            cred_swap: self.cfg.cred.is_some(),
            cred_key_given: false,
            mem_fork: false,
            restored: false,
        };
        self.reserve(&rec, false).await?;
        match self.provision(rec.clone(), &[], false).await {
            Ok(_) => Ok(()),
            Err(e) => {
                self.forget(&rec.id).await;
                Err(e)
            }
        }
    }

    /// Bring the idle pool to `warm_per_image` per warm image: destroy the excess, create the
    /// missing (at most POOL_PARALLEL at a time, never past capacity). One fill at a time.
    pub async fn fill_pool(self: Arc<Self>) {
        let Ok(_one) = self.filling.try_lock() else {
            return;
        };
        let target = if self.pool_on() {
            self.cfg.warm_per_image
        } else {
            0
        };
        let excess: Vec<Record> = {
            let mut st = self.store.lock().await;
            let mut kept: HashMap<String, usize> = HashMap::new();
            let mut drop_ids = Vec::new();
            for r in st
                .sandboxes
                .values()
                .filter(|r| r.pool && r.state == State::Running)
            {
                let n = kept.entry(r.image.clone()).or_insert(0);
                if self.cfg.warm_images.contains(&r.image) && *n < target {
                    *n += 1;
                } else {
                    drop_ids.push(r.id.clone());
                }
            }
            let out: Vec<Record> = drop_ids
                .iter()
                .filter_map(|id| st.sandboxes.remove(id))
                .collect();
            if !out.is_empty() {
                let _ = st.save();
            }
            out
        };
        for r in excess {
            self.destroy(&r).await;
        }
        self.prune_dead().await;
        loop {
            let now = now_ms();
            let need: Vec<String> = {
                let st = self.store.lock().await;
                let backoff = self.backoff.lock().expect("backoff");
                let mut need = Vec::new();
                for img in &self.cfg.warm_images {
                    if backoff.get(img).is_some_and(|(_, until)| *until > now) {
                        continue;
                    }
                    // Provisioning members (`Failed` while pool) count too.
                    let have = st
                        .sandboxes
                        .values()
                        .filter(|r| r.pool && &r.image == img)
                        .count();
                    need.extend(std::iter::repeat_n(
                        img.clone(),
                        target.saturating_sub(have),
                    ));
                }
                need
            };
            if need.is_empty() {
                return;
            }
            let mut set = tokio::task::JoinSet::new();
            for img in need.into_iter().take(POOL_PARALLEL) {
                let h = self.clone();
                set.spawn(async move {
                    let r = h.make_member(&img).await;
                    (img, r)
                });
            }
            let mut made = 0;
            while let Some(res) = set.join_next().await {
                let Ok((img, r)) = res else { continue };
                match r {
                    Ok(()) => {
                        made += 1;
                        self.backoff.lock().expect("backoff").remove(&img);
                    }
                    Err(HostErr::Full) => {}
                    Err(e) => {
                        tracing::warn!(image = %img, error = %e.message(), "pool member failed");
                        let mut b = self.backoff.lock().expect("backoff");
                        let n = b.get(&img).map_or(0, |(n, _)| *n).saturating_add(1);
                        // 5 s, 10 s, 20 s ... capped at 10 min.
                        let wait = (5_000u64 << n.min(7)).min(600_000);
                        b.insert(img, (n, now_ms() + wait));
                    }
                }
            }
            if made == 0 {
                return; // full or failing: the next tick tries again
            }
        }
    }

    // ---- sandboxes ----------------------------------------------------------------------------

    pub async fn create(&self, tenant: &str, r: CreateReq) -> Result<Record, HostErr> {
        if !valid_id(&r.sandbox_id) {
            return Err(HostErr::Bad("invalid sandbox_id".into()));
        }
        self.check_image(&r.image)?;
        check_allow(&r.egress_allow)?;
        if let Some(c) = &r.cmd {
            check_cmd(c)?;
        }
        let env = check_env(&r.env)?;
        let (cpu, mem) = limits(r.cpu, r.memory_mb)?;
        let rec = Record {
            id: r.sandbox_id.clone(),
            tenant: tenant.to_string(),
            image: r.image,
            state: State::Failed, // provisioning; flipped to running on success
            created_ms: now_ms(),
            last_active_ms: now_ms(),
            paused_ms: None,
            idle_pause_s: r.idle_pause_s.unwrap_or(900),
            egress_allow: r.egress_allow,
            cpu,
            memory_mb: mem,
            disk_mb: r.disk_mb.unwrap_or(2048),
            cmd: r.cmd,
            octet: 0,
            reason: None,
            slot: None,
            pool: false,
            agent: false,
            claimed_env: false,
            cred_swap: self.cfg.cred.is_some(),
            cred_key_given: self.cfg.cred.is_some() && key_given(&env),
            mem_fork: false,
            restored: false,
        };
        if let Some(done) = self.claim_for_create(&rec, &env).await? {
            return Ok(done);
        }
        self.reserve(&rec, true).await?;
        match self.provision(rec.clone(), &env, false).await {
            Ok(done) => Ok(done),
            Err(e) => {
                self.forget(&rec.id).await;
                Err(e)
            }
        }
    }

    /// Register `rec` if there is room. With `evict`, a full host gives up an idle pool member
    /// for it (pool members count against capacity; a real sandbox outranks them).
    async fn reserve(&self, rec: &Record, evict: bool) -> Result<(), HostErr> {
        let (victim, res) = {
            let mut st = self.store.lock().await;
            if st.sandboxes.contains_key(&rec.id) {
                return Err(HostErr::Conflict("sandbox_id already exists".into()));
            }
            let nruns = self.runs.lock().expect("runs").len();
            let victim = self.make_room(&mut st, nruns, evict)?;
            st.sandboxes.insert(rec.id.clone(), rec.clone());
            (
                victim,
                st.save().map_err(|e| HostErr::engine("registry", e)),
            )
        };
        if let Some(v) = victim {
            self.destroy(&v).await;
        }
        res
    }

    async fn forget(&self, id: &str) {
        let mut st = self.store.lock().await;
        st.sandboxes.remove(id);
        let _ = st.save();
    }

    /// Volume (unless `volume_ready`), network, proxy, container; then mark running. A pool
    /// member is only marked running once its agent answers.
    async fn provision(
        &self,
        mut rec: Record,
        env: &[(String, String)],
        volume_ready: bool,
    ) -> Result<Record, HostErr> {
        let b = base(&rec).to_string();
        let (cname, net) = (self.cname(&b), self.nname(&b));
        if !volume_ready {
            self.make_volume(&b).await?;
        }
        let launched = self
            .launch(
                &cname,
                &net,
                &rec.id,
                &rec,
                Workspace::Volume(cname.clone()),
                env,
            )
            .await;
        let launched = match launched {
            Ok(octet) if rec.pool => {
                let ping = self
                    .agent_call(
                        &cname,
                        octet,
                        json!({ "op": "ping" }),
                        Duration::from_secs(20),
                    )
                    .await;
                match ping {
                    Ok(_) => Ok(octet),
                    Err(e) => {
                        let _ = self.teardown(&cname, &net, None).await;
                        Err(e.into_host())
                    }
                }
            }
            other => other,
        };
        match launched {
            Ok(octet) => {
                rec.octet = octet;
                rec.agent = self.cfg.agent_bin.is_some();
                rec.state = State::Running;
                rec.last_active_ms = now_ms();
                let mut st = self.store.lock().await;
                // A delete that raced with provisioning wins: the reservation is gone (or was
                // replaced by a newer one), so undo everything this call made.
                let still_ours = st
                    .sandboxes
                    .get(&rec.id)
                    .is_some_and(|r| r.created_ms == rec.created_ms && r.state == State::Failed);
                if !still_ours {
                    drop(st);
                    let _ = self.teardown(&cname, &net, None).await;
                    self.remove_volume(&b).await;
                    return Err(HostErr::Conflict(
                        "sandbox was deleted while provisioning".into(),
                    ));
                }
                st.sandboxes.insert(rec.id.clone(), rec.clone());
                st.save().map_err(|e| HostErr::engine("registry", e))?;
                Ok(rec)
            }
            Err(e) => {
                self.remove_volume(&b).await;
                Err(e)
            }
        }
    }

    /// Volume directory of a name base.
    fn vol_dir(&self, base: &str) -> PathBuf {
        self.cfg.volume_root.join(base)
    }

    /// A bind volume onto `<volume_root>/<base>` (a 0700 directory on the capped filesystem).
    async fn make_volume(&self, base: &str) -> Result<(), HostErr> {
        let dir = self.vol_dir(base);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|e| HostErr::engine("volume dir", e))?;
        let name = self.cname(base);
        let dev = format!("device={}", dir.display());
        let o = self
            .engine
            .run(&[
                "volume",
                "create",
                "--opt",
                "type=none",
                "--opt",
                "o=bind",
                "--opt",
                &dev,
                &name,
            ])
            .await;
        match o {
            Ok(o) if o.ok() => Ok(()),
            other => {
                let _ = std::fs::remove_dir_all(&dir);
                Err(match other {
                    Ok(o) => HostErr::engine("volume create", &o.stderr),
                    Err(e) => e,
                })
            }
        }
    }

    /// Remove the podman volume and its directory. remove_dir_all does not follow symlinks.
    async fn remove_volume(&self, base: &str) {
        let _ = self
            .engine
            .run(&["volume", "rm", "--force", &self.cname(base)])
            .await;
        let _ = std::fs::remove_dir_all(self.vol_dir(base));
    }

    async fn dir_bytes(&self, base: &str) -> Option<u64> {
        let dir = self.vol_dir(base);
        let out = self
            .engine_aux("du", &["-sb", &dir.to_string_lossy()])
            .await?;
        out.split_whitespace().next()?.parse().ok()
    }

    async fn free_bytes(&self) -> Option<u64> {
        self.free_bytes_at(&self.cfg.volume_root).await
    }

    async fn free_bytes_at(&self, path: &Path) -> Option<u64> {
        let out = self
            .engine_aux("df", &["-B1", "--output=avail", &path.to_string_lossy()])
            .await?;
        out.lines().nth(1)?.trim().parse().ok()
    }

    /// The image's own `ENV` (`K=V` pairs). An image the engine cannot describe is an error.
    async fn image_env(&self, image: &str) -> Result<Vec<(String, String)>, HostErr> {
        let o = self
            .engine
            .run(&[
                "image",
                "inspect",
                "--format",
                "{{json .Config.Env}}",
                image,
            ])
            .await?;
        // An image without ENV prints `null`.
        let list: Option<Vec<String>> =
            serde_json::from_slice(&o.stdout)
                .ok()
                .filter(|_| o.ok())
                .ok_or_else(|| HostErr::engine("image inspect", &o.stderr))?;
        Ok(list
            .unwrap_or_default()
            .iter()
            .filter_map(|kv| kv.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect())
    }

    pub async fn list(&self, tenant: &str) -> Vec<Record> {
        let st = self.store.lock().await;
        st.sandboxes
            .values()
            .filter(|r| r.tenant == tenant && !r.pool)
            .cloned()
            .collect()
    }

    /// Record plus best-effort memory and disk usage (0 when the engine cannot say).
    pub async fn detail(&self, tenant: &str, id: &str) -> Result<(Record, u64, u64), HostErr> {
        let r = self.owned(tenant, id).await?;
        let cname = self.cname(base(&r));
        let mem = match self
            .engine
            .run(&["stats", "--no-stream", "--format", "{{.MemUsage}}", &cname])
            .await
        {
            Ok(o) if o.ok() => parse_size(String::from_utf8_lossy(&o.stdout).trim()),
            _ => 0,
        };
        let mem = match mem {
            0 if r.restored => self.restored_mem(&cname).await.unwrap_or(0),
            m => m,
        };
        // du does not follow symlinks, so a guest-planted link cannot widen the walk.
        let disk = self.dir_bytes(base(&r)).await.unwrap_or(0);
        Ok((r, mem, disk))
    }

    /// `podman stats` reads 0 for a container runsc restored, but its cgroup still counts the
    /// memory. `anon` is the figure podman's MemUsage shows for an ordinary container.
    async fn restored_mem(&self, cname: &str) -> Option<u64> {
        let (id, _) = self.cid_bundle(cname).await.ok()?;
        let state = self
            .engine_aux(&self.cfg.runsc_bin, &["state", &id])
            .await?;
        let pid = serde_json::from_str::<Value>(&state)
            .ok()?
            .get("pid")?
            .as_u64()
            .filter(|p| *p > 0)?;
        let cg = self
            .engine_aux("cat", &[&format!("/proc/{pid}/cgroup")])
            .await?;
        let path = cgroup_path(&cg)?;
        let stat = self
            .engine_aux("cat", &[&format!("/sys/fs/cgroup{path}/memory.stat")])
            .await?;
        stat_anon(&stat)
    }

    async fn engine_aux(&self, program: &str, args: &[&str]) -> Option<String> {
        let args = v(args);
        let _slot = self
            .engine
            .slots
            .acquire()
            .await
            .expect("engine slots never close");
        let out = tokio::time::timeout(ENGINE_LIMIT, self.engine.runner.run(program, &args))
            .await
            .ok()?
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }

    pub async fn exec(&self, tenant: &str, id: &str, r: ExecReq) -> Result<ExecOutcome, HostErr> {
        let rec = self.owned(tenant, id).await?;
        Self::require_running(&rec)?;
        check_cmd(&r.cmd)?;
        let env = check_env(&r.env)?;
        let cwd = match &r.cwd {
            Some(c) => Some(check_path(c)?),
            None => None,
        };
        if r.timeout_s == 0 || r.timeout_s > MAX_TIMEOUT_S {
            return Err(HostErr::Bad("timeout_s must be 1..3600".into()));
        }
        let cname = self.cname(base(&rec));
        let t = r.timeout_s;
        // Detached execs have no agent deadline: they always run under timeout(1).
        let mut argv = v(&["timeout", "-k", "5", &t.to_string()]);
        argv.extend(r.cmd.iter().cloned());
        self.touch(id).await;
        let _busy = (!r.detach).then(|| AttachGuard::new(&self.attached, id));
        if r.detach {
            let eid = uuid::Uuid::new_v4().simple().to_string();
            if rec.agent {
                self.agent_exec(
                    &cname,
                    rec.octet,
                    cwd.as_deref(),
                    &env,
                    argv,
                    Some(eid.as_str()),
                    ENGINE_LIMIT,
                )
                .await
                .map_err(EngErr::into_host)?;
            } else {
                let mut wrapped = v(&[
                    "sh",
                    "-c",
                    "o=/tmp/.rx-$0; \"$@\" >\"$o.out\" 2>\"$o.err\"; echo $? >\"$o.code\"",
                    &eid,
                ]);
                wrapped.extend(argv);
                let o = self
                    .exec_in(
                        &cname,
                        cwd.as_deref(),
                        &env,
                        wrapped,
                        true,
                        ENGINE_LIMIT,
                        OUTPUT_CAP + 1,
                    )
                    .await
                    .map_err(EngErr::into_host)?;
                if !o.ok() {
                    return Err(HostErr::engine("exec", &o.stderr));
                }
            }
            // In flight until its own deadline passes: the idle sweeper must not pause it.
            self.detached
                .lock()
                .expect("detached")
                .entry(id.to_string())
                .or_default()
                .push(now_ms() + (t + 15) * 1000);
            return Ok(ExecOutcome::Detached(eid));
        }
        let (argv, limit) = self.timed_argv(&rec, t, &r.cmd).await;
        let started = Instant::now();
        let res = self
            .rec_exec(&rec, cwd.as_deref(), &env, argv, limit, OUTPUT_CAP + 1)
            .await;
        self.touch(id).await;
        let duration_ms = started.elapsed().as_millis() as u64;
        match res {
            Ok(o) => {
                let (stdout, t1) = cap(&o.stdout);
                let (stderr, t2) = cap(o.stderr.as_bytes());
                Ok(ExecOutcome::Done(ExecResp {
                    exit_code: o.code,
                    stdout,
                    stderr,
                    truncated: t1 || t2,
                    duration_ms,
                    timed_out: o.code == 124,
                }))
            }
            Err(EngErr::Timeout) => Ok(ExecOutcome::Done(ExecResp {
                exit_code: -1,
                stdout: String::new(),
                stderr: String::new(),
                truncated: false,
                duration_ms,
                timed_out: true,
            })),
            Err(e) => Err(e.into_host()),
        }
    }

    /// In memory only (no registry write per exec): last activity only drives the idle pause,
    /// and losing it on a crash at worst pauses a sandbox a little early.
    async fn touch(&self, id: &str) {
        if let Some(r) = self.store.lock().await.sandboxes.get_mut(id) {
            r.last_active_ms = now_ms();
        }
    }

    /// `(state, exit_code, stdout_tail, stderr_tail)` of a detached exec.
    pub async fn exec_status(
        &self,
        tenant: &str,
        id: &str,
        eid: &str,
    ) -> Result<(String, Option<i32>, String, String), HostErr> {
        let rec = self.owned(tenant, id).await?;
        Self::require_running(&rec)?;
        if eid.len() != 32 || !eid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(HostErr::NotFound);
        }
        let cname = self.cname(base(&rec));
        self.touch(id).await;
        if rec.agent {
            let v = self
                .agent_call(
                    &cname,
                    rec.octet,
                    json!({ "op": "status", "id": eid }),
                    ENGINE_LIMIT,
                )
                .await
                .map_err(EngErr::into_host)?;
            let code = v.get("code").and_then(Value::as_i64).map(|c| c as i32);
            let tail = |k: &str| {
                let mut b = b64(&v, k);
                let cut = b.len().saturating_sub(16384);
                String::from_utf8_lossy(&b.split_off(cut)).into_owned()
            };
            let state = if code.is_some() { "done" } else { "running" };
            return Ok((state.into(), code, tail("stdout"), tail("stderr")));
        }
        let code = self
            .sh(&cname, "cat \"/tmp/.rx-$0.code\" 2>/dev/null", &[eid])
            .await?;
        let code_s = String::from_utf8_lossy(&code.stdout).trim().to_string();
        let tail = |ext: &'static str| {
            let cname = cname.clone();
            let eid = eid.to_string();
            async move {
                let script = format!("tail -c 16384 \"/tmp/.rx-$0.{ext}\" 2>/dev/null; true");
                self.sh(&cname, &script, &[&eid])
                    .await
                    .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            }
        };
        let (out, err) = (tail("out").await?, tail("err").await?);
        match code_s.parse::<i32>() {
            Ok(c) => Ok(("done".into(), Some(c), out, err)),
            Err(_) => Ok(("running".into(), None, out, err)),
        }
    }

    pub async fn put_file(
        &self,
        tenant: &str,
        id: &str,
        path: &str,
        tar: bool,
        body: &[u8],
    ) -> Result<(), HostErr> {
        let rec = self.owned(tenant, id).await?;
        let path = check_path(path)?;
        Self::require_running(&rec)?;
        if body.len() > FILE_CAP {
            return Err(HostErr::Bad("body exceeds 16 MiB".into()));
        }
        self.touch(id).await;
        if tar {
            self.rec_tar(&rec, &path, body).await
        } else {
            self.rec_write(&rec, &path, body).await
        }
    }

    pub async fn get_file(&self, tenant: &str, id: &str, path: &str) -> Result<Vec<u8>, HostErr> {
        let rec = self.owned(tenant, id).await?;
        let path = check_path(path)?;
        Self::require_running(&rec)?;
        self.rec_read(&rec, &path).await
    }

    pub async fn denials(&self, tenant: &str, id: &str) -> Result<Vec<Denial>, HostErr> {
        let r = self.owned(tenant, id).await?;
        Ok(self.denials_of(&self.cname(base(&r))))
    }

    pub async fn pause(&self, tenant: &str, id: &str) -> Result<State, HostErr> {
        let r = self.owned(tenant, id).await?;
        self.do_pause(&r).await
    }

    async fn do_pause(&self, r: &Record) -> Result<State, HostErr> {
        match r.state {
            State::Paused => return Ok(State::Paused),
            State::Running => {}
            s => {
                return Err(HostErr::Conflict(
                    format!("sandbox is {s:?}").to_lowercase(),
                ))
            }
        }
        let cname = self.cname(base(r));
        if r.restored {
            self.runsc_on(&cname, "pause").await?;
        } else {
            let o = self.engine.run(&["pause", &cname]).await?;
            if !o.ok() {
                return Err(HostErr::engine("pause", &o.stderr));
            }
        }
        self.update(&r.id, |r| {
            r.state = State::Paused;
            r.paused_ms = Some(now_ms());
        })
        .await?;
        Ok(State::Paused)
    }

    pub async fn resume(&self, tenant: &str, id: &str) -> Result<State, HostErr> {
        let r = self.owned(tenant, id).await?;
        match r.state {
            State::Running => return Ok(State::Running),
            State::Paused => {}
            s => {
                return Err(HostErr::Conflict(
                    format!("sandbox is {s:?}").to_lowercase(),
                ))
            }
        }
        let cname = self.cname(base(&r));
        if r.restored {
            self.runsc_on(&cname, "resume").await?;
        } else {
            let o = self.engine.run(&["unpause", &cname]).await?;
            if !o.ok() {
                return Err(HostErr::engine("unpause", &o.stderr));
            }
        }
        self.update(id, |r| {
            r.state = State::Running;
            r.paused_ms = None;
            r.last_active_ms = now_ms();
        })
        .await?;
        Ok(State::Running)
    }

    pub async fn stop(&self, tenant: &str, id: &str) -> Result<State, HostErr> {
        let r = self.owned(tenant, id).await?;
        self.do_stop(&r).await
    }

    async fn do_stop(&self, r: &Record) -> Result<State, HostErr> {
        let cname = self.cname(base(r));
        match r.state {
            State::Stopped => return Ok(State::Stopped),
            State::Paused if r.restored => {
                let _ = self.runsc_on(&cname, "resume").await;
            }
            State::Paused => {
                let _ = self.engine.run(&["unpause", &cname]).await;
            }
            State::Running => {}
            s => {
                return Err(HostErr::Conflict(
                    format!("sandbox is {s:?}").to_lowercase(),
                ))
            }
        }
        let o = self.engine.run(&["stop", "--time", "2", &cname]).await?;
        if !o.ok() {
            return Err(HostErr::engine("stop", &o.stderr));
        }
        self.drop_proxy(&cname); // the volume and network stay; the proxy is rebuilt on start
        self.update(&r.id, |r| {
            r.state = State::Stopped;
            r.paused_ms = None;
            r.restored = false; // podman stopped it; the next start is a plain podman start
        })
        .await?;
        Ok(State::Stopped)
    }

    pub async fn start(&self, tenant: &str, id: &str) -> Result<State, HostErr> {
        let r = self.owned(tenant, id).await?;
        match r.state {
            State::Running => return Ok(State::Running),
            State::Stopped => {}
            s => {
                return Err(HostErr::Conflict(
                    format!("sandbox is {s:?}").to_lowercase(),
                ))
            }
        }
        // A claimed pool sandbox's env lives only in memory; after a host restart it is gone,
        // and starting without it would run the guest with no credentials. Fail closed.
        let env = self
            .session_env
            .lock()
            .expect("session env")
            .get(id)
            .cloned();
        if claimed(&r) && r.claimed_env && env.is_none() {
            return Err(HostErr::Conflict(
                "sandbox env is not held by this host process; fork it with fresh env".into(),
            ));
        }
        // The same rule under credential swap: the key lived only in this process's memory.
        if self.cfg.cred.is_some()
            && r.cred_swap
            && r.cred_key_given
            && !self.holds_key(&self.cname(base(&r)))
        {
            return Err(HostErr::Conflict(
                "sandbox env is not held by this host process; fork it with fresh env".into(),
            ));
        }
        let b = base(&r).to_string();
        let (cname, net) = (self.cname(&b), self.nname(&b));
        self.bring_up(&cname, &net, id, Some(r.octet), &r.egress_allow)
            .await?;
        let o = self.engine.run(&["start", &cname]).await?;
        if !o.ok() {
            self.drop_proxy(&cname);
            return Err(HostErr::engine("start", &o.stderr));
        }
        if claimed(&r) {
            if let Err(e) = self.deliver(&r, &env.unwrap_or_default(), false).await {
                let _ = self.engine.run(&["stop", "--time", "2", &cname]).await;
                self.drop_proxy(&cname);
                return Err(e);
            }
        }
        self.update(id, |r| {
            r.state = State::Running;
            r.reason = None;
            r.last_active_ms = now_ms();
        })
        .await?;
        Ok(State::Running)
    }

    /// Fork: copy the source `/workspace` volume into a new sandbox. The source is paused for
    /// the copy and always resumed after. The fork is never taken from the pool and gets exactly
    /// `env`. A disk fork boots cold; a memory fork (`memory`) also continues from a snapshot of
    /// the source's memory, see `memory_fork`.
    pub async fn fork(
        &self,
        tenant: &str,
        id: &str,
        new_id: &str,
        env: BTreeMap<String, String>,
        memory: bool,
    ) -> Result<Record, HostErr> {
        let src = self.owned(tenant, id).await?;
        if !valid_id(new_id) {
            return Err(HostErr::Bad("invalid new_id".into()));
        }
        if src.state == State::Failed {
            return Err(HostErr::Conflict("sandbox is failed".into()));
        }
        let env = check_env(&env)?;
        if memory {
            if !matches!(src.state, State::Running | State::Paused) {
                return Err(HostErr::Conflict(
                    "a memory fork needs a running or paused sandbox".into(),
                ));
            }
            if !self.agent_cap(&src, "memory_fork").await {
                return Err(HostErr::Conflict(
                    "this sandbox's agent cannot be memory-forked; use a disk fork".into(),
                ));
            }
            // The snapshot (up to the whole guest memory) lands on the state disk.
            match self.free_bytes_at(&self.cfg.state_dir).await {
                Some(free) if free > src.memory_mb.saturating_mul(1024 * 1024) => {}
                Some(_) => {
                    return Err(HostErr::Conflict(
                        "not enough free disk for a memory snapshot".into(),
                    ))
                }
                None => return Err(HostErr::engine("fork size check", "df unavailable")),
            }
        }
        // Refuse a copy the capped filesystem cannot hold. Unknown sizes refuse too (fail closed).
        match (self.dir_bytes(base(&src)).await, self.free_bytes().await) {
            (Some(used), Some(free)) if used <= free => {}
            (Some(_), Some(_)) => {
                return Err(HostErr::Conflict("not enough free disk to fork".into()))
            }
            _ => return Err(HostErr::engine("fork size check", "du or df unavailable")),
        }
        let rec = Record {
            id: new_id.to_string(),
            state: State::Failed,
            created_ms: now_ms(),
            last_active_ms: now_ms(),
            paused_ms: None,
            octet: 0,
            slot: None,
            pool: false,
            agent: memory,
            claimed_env: memory && !env.is_empty(),
            cred_swap: self.cfg.cred.is_some(),
            cred_key_given: self.cfg.cred.is_some() && key_given(&env),
            mem_fork: memory,
            restored: memory,
            // A crash before the fork is running leaves it to reconcile, which drops it.
            reason: memory.then(|| PROVISIONING.to_string()),
            ..src.clone()
        };
        self.reserve(&rec, true).await?;
        if memory {
            // One memory fork of a source at a time: another one's resume would land in the
            // middle of this one's snapshot and copy.
            let Some(_one) = OneFork::take(&self.forking, &src.id) else {
                self.forget(new_id).await;
                return Err(HostErr::Conflict(
                    "this sandbox is already being memory-forked".into(),
                ));
            };
            let result = self.memory_fork(&src, rec.clone(), &env).await;
            if result.is_err() {
                self.remove_volume(new_id).await;
                self.session_env.lock().expect("session env").remove(new_id);
                self.forget(new_id).await;
            }
            return result;
        }
        let paused_here = src.state == State::Running && self.do_pause(&src).await.is_ok();
        let copied = self.copy_volume(base(&src), new_id).await;
        if paused_here {
            let _ = self.resume(tenant, id).await;
        }
        let result = match copied {
            Ok(()) => self.provision(rec.clone(), &env, true).await,
            Err(e) => Err(e),
        };
        if result.is_err() {
            self.remove_volume(new_id).await;
            self.forget(new_id).await;
        }
        result
    }

    /// Copy the source directory into a fresh volume with `cp -a --reflink=auto -T`. `-a` implies
    /// `--no-dereference`: guest-planted symlinks are copied as links, never followed, so a link
    /// to a host path cannot pull host files into the fork. It stays inside the capped
    /// filesystem and is a cheap clone where the fs supports reflinks. The source is paused, so
    /// the tree is not changing underneath it.
    async fn copy_volume(&self, from: &str, to: &str) -> Result<(), HostErr> {
        self.make_volume(to).await?;
        let (src, dst) = (self.vol_dir(from), self.vol_dir(to));
        let ok = self
            .engine_aux(
                "cp",
                &[
                    "-a",
                    "--reflink=auto",
                    "-T",
                    "--",
                    &src.to_string_lossy(),
                    &dst.to_string_lossy(),
                ],
            )
            .await;
        if ok.is_none() {
            return Err(HostErr::engine("fork copy", "cp failed"));
        }
        Ok(())
    }

    /// Memory fork. The source is paused, runsc checkpoints its memory (leaving it running),
    /// its volume is copied while it is still paused, so memory and disk agree, and it is
    /// resumed. The snapshot is then restored into a fresh container on the fork's own network:
    /// every process, the agent included, continues where the source was.
    ///
    /// The fork keeps the source's agent token (the agent holds it in memory; the guest could
    /// read it anyway) and gets exactly `env`, plus its own proxy, through the agent. Processes
    /// that were already running keep the source's environment, so their new connections to the
    /// source's proxy or credential gateway fail closed; open connections do not survive.
    async fn memory_fork(
        &self,
        src: &Record,
        rec: Record,
        env: &[(String, String)],
    ) -> Result<Record, HostErr> {
        let sb = base(src).to_string();
        let scname = self.cname(&sb);
        let img = self
            .cfg
            .state_dir
            .join("checkpoints")
            .join(uuid::Uuid::new_v4().simple().to_string());
        let paused_here = src.state == State::Running;
        if paused_here {
            self.do_pause(src).await?;
        }
        let snap = self.checkpoint(&scname, &img).await;
        let copied = match snap {
            Ok(()) => self.copy_volume(&sb, &rec.id).await,
            Err(e) => Err(e),
        };
        if paused_here {
            if let Err(e) = self.resume(&src.tenant, &src.id).await {
                tracing::warn!(sandbox = %src.id, error = %e.message(), "resume after fork failed");
            }
        }
        let restored = match copied {
            Ok(()) => self.restore_into(rec, &scname, &img, env).await,
            Err(e) => Err(e),
        };
        let _ = std::fs::remove_dir_all(&img);
        restored
    }

    async fn checkpoint(&self, cname: &str, img: &Path) -> Result<(), HostErr> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(img)
            .map_err(|e| HostErr::engine("checkpoint dir", e))?;
        let (id, _) = self.cid_bundle(cname).await?;
        let img = img.to_string_lossy();
        self.engine_aux(
            &self.cfg.runsc_bin,
            &["checkpoint", "--leave-running", "--image-path", &img, &id],
        )
        .await
        .map(|_| ())
        .ok_or_else(|| HostErr::engine("checkpoint", "runsc checkpoint failed"))
    }

    /// Network, proxy and a created (never started) container for `rec`, then `runsc restore`
    /// of `img` into it, then env through the agent. On failure everything it made is torn down.
    async fn restore_into(
        &self,
        mut rec: Record,
        src_cname: &str,
        img: &Path,
        env: &[(String, String)],
    ) -> Result<Record, HostErr> {
        let (cname, net) = (self.cname(&rec.id), self.nname(&rec.id));
        let octet = self
            .bring_up(&cname, &net, &rec.id, None, &rec.egress_allow)
            .await?;
        rec.octet = octet;
        let done = async {
            let token = self.token_path(&cname);
            std::fs::copy(self.token_path(src_cname), &token)
                .map_err(|e| HostErr::engine("agent token", e))?;
            // No env file and no main cmd: env arrives through the agent, and the main cmd is
            // already running in the restored memory (a later cold start delivers it).
            let mut args = self.run_args(
                &cname,
                &net,
                octet,
                &rec.image,
                rec.cpu,
                rec.memory_mb,
                &Workspace::Volume(cname.clone()),
                None,
                None,
                Some(&token),
            );
            args.splice(0..2, ["create".to_string()]);
            for (op, argv) in [("create", args), ("init", v(&["init", &cname]))] {
                match self.engine.call(argv, ENGINE_LIMIT).await {
                    Ok(o) if o.ok() => {}
                    Ok(o) => return Err(HostErr::engine(op, &o.stderr)),
                    Err(e) => return Err(e.into_host()),
                }
            }
            let (id, bundle) = self.cid_bundle(&cname).await?;
            let img = img.to_string_lossy();
            // A detached restore keeps the caller's stdout open for the sandbox's lifetime, so a
            // captured stdout never ends: send it nowhere.
            self.engine_aux(
                "sh",
                &[
                    "-c",
                    "exec \"$0\" \"$@\" </dev/null >/dev/null 2>&1",
                    &self.cfg.runsc_bin,
                    "restore",
                    "--image-path",
                    &img,
                    "--bundle",
                    &bundle,
                    "--detach",
                    &id,
                ],
            )
            .await
            .ok_or_else(|| HostErr::engine("restore", "runsc restore failed"))?;
            // The restored agent needs a moment to notice its new address; deliver pings first.
            let mut ready = false;
            for _ in 0..25 {
                if self
                    .agent_call(&cname, octet, json!({ "op": "ping" }), PING_LIMIT)
                    .await
                    .is_ok()
                {
                    ready = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            if !ready {
                return Err(HostErr::engine(
                    "restore",
                    "the restored agent does not answer",
                ));
            }
            // The agent's own env is still the source container's (tenant secrets included), so
            // children get a clean env: the image's, then the tenant's, then the fork's proxy
            // (last, so it cannot be overridden).
            let mut full = self.image_env(&rec.image).await?;
            full.extend(env.iter().cloned());
            let proxy = format!("http://{}:{}", self.gateway(octet), self.cfg.proxy_port);
            for n in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
                full.push((n.to_string(), proxy.clone()));
            }
            self.deliver(
                &Record {
                    cmd: None,
                    ..rec.clone()
                },
                &full,
                true,
            )
            .await
        }
        .await;
        if let Err(e) = done {
            let _ = self.teardown(&cname, &net, None).await;
            return Err(e);
        }
        let mut st = self.store.lock().await;
        let still_ours = st
            .sandboxes
            .get(&rec.id)
            .is_some_and(|r| r.created_ms == rec.created_ms && r.state == State::Failed);
        if !still_ours {
            drop(st);
            let _ = self.teardown(&cname, &net, None).await;
            return Err(HostErr::Conflict(
                "sandbox was deleted while provisioning".into(),
            ));
        }
        rec.state = State::Running;
        rec.reason = None;
        rec.last_active_ms = now_ms();
        st.sandboxes.insert(rec.id.clone(), rec.clone());
        st.save().map_err(|e| HostErr::engine("registry", e))?;
        Ok(rec)
    }

    pub async fn delete(&self, tenant: &str, id: &str) -> Result<(), HostErr> {
        let r = self.owned(tenant, id).await?;
        let b = base(&r).to_string();
        let cname = self.cname(&b);
        self.teardown(&cname, &self.nname(&b), Some(&cname)).await?;
        let _ = std::fs::remove_dir_all(self.vol_dir(&b));
        self.detached.lock().expect("detached").remove(id);
        self.session_env.lock().expect("session env").remove(id);
        self.forget(id).await;
        Ok(())
    }

    // ---- health, idle sweep, reconcile --------------------------------------------------------

    pub async fn health(&self) -> serde_json::Value {
        let version = self
            .engine_aux(&self.cfg.runsc_bin, &["--version"])
            .await
            .and_then(|s| s.lines().next().map(|l| l.trim().to_string()))
            .unwrap_or_default();
        let (live, warm) = {
            let st = self.store.lock().await;
            let warm = st.sandboxes.values().filter(|r| r.pool).count();
            (st.sandboxes.len() - warm, warm)
        };
        serde_json::json!({
            "runsc_version": version,
            "sandboxes": live,
            "warm": warm,
            "capacity": self.cfg.max_sandboxes,
            "cred_swap": self.cfg.cred.is_some(),
            "images": self.cfg.images,
        })
    }

    /// Pause idle sandboxes (no exec for `idle_pause_s`; sandboxes with a main `cmd` are exempt,
    /// they are busy by definition) and stop ones paused for 24 h. Pool members are never
    /// touched: they are idle by design.
    pub async fn sweep_idle(&self, now: u64) {
        let recs: Vec<Record> = self
            .store
            .lock()
            .await
            .sandboxes
            .values()
            .filter(|r| !r.pool)
            .cloned()
            .collect();
        for r in recs {
            let due = match r.state {
                State::Running => {
                    r.cmd.is_none()
                        && !self.is_busy(&r.id, now)
                        && r.idle_pause_s > 0
                        && now.saturating_sub(r.last_active_ms) >= r.idle_pause_s * 1000
                }
                State::Paused => r
                    .paused_ms
                    .is_some_and(|p| now.saturating_sub(p) >= AUTO_STOP_MS),
                _ => false,
            };
            if !due {
                continue;
            }
            let res = if r.state == State::Running {
                self.do_pause(&r).await.map(|_| ())
            } else {
                self.do_stop(&r).await.map(|_| ())
            };
            if let Err(e) = res {
                tracing::warn!(sandbox = %r.id, error = %e.message(), "idle sweep failed");
            }
        }
    }

    /// An attached exec is running, or a detached one has not reached its deadline.
    fn is_busy(&self, id: &str, now: u64) -> bool {
        if self
            .attached
            .lock()
            .expect("attached")
            .get(id)
            .is_some_and(|n| *n > 0)
        {
            return true;
        }
        let mut d = self.detached.lock().expect("detached");
        if let Some(list) = d.get_mut(id) {
            list.retain(|deadline| *deadline > now);
            return !list.is_empty();
        }
        false
    }

    /// Stop every running or paused sandbox whose volume directory exceeds its `disk_mb`.
    /// The state becomes `stopped` with a `reason`; the data is kept. Pool members are skipped
    /// (no guest has run in them); pool-served runs over RUN_DISK_MB are killed, which ends the
    /// run.
    pub async fn sweep_disk(&self) {
        let recs: Vec<Record> = self
            .store
            .lock()
            .await
            .sandboxes
            .values()
            .filter(|r| !r.pool)
            .cloned()
            .collect();
        for r in recs {
            if !matches!(r.state, State::Running | State::Paused) {
                continue;
            }
            let Some(used) = self.dir_bytes(base(&r)).await else {
                continue;
            };
            if used <= r.disk_mb.saturating_mul(1024 * 1024) {
                continue;
            }
            tracing::warn!(sandbox = %r.id, used, limit_mb = r.disk_mb, "disk quota exceeded, stopping");
            match self.do_stop(&r).await {
                Ok(_) => {
                    let _ = self
                        .update(&r.id, |x| {
                            x.reason = Some("disk quota exceeded".to_string())
                        })
                        .await;
                }
                Err(e) => tracing::warn!(sandbox = %r.id, error = %e.message(), "disk stop failed"),
            }
        }
        let runs: Vec<(String, String)> = self
            .pool_runs
            .lock()
            .expect("pool runs")
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (run, b) in runs {
            if self
                .dir_bytes(&b)
                .await
                .is_some_and(|used| used > RUN_DISK_MB * 1024 * 1024)
            {
                tracing::warn!(run = %run, "run disk quota exceeded, killing");
                let _ = self
                    .engine
                    .run(&["kill", "--signal", "KILL", &self.cname(&b)])
                    .await;
            }
        }
    }

    /// Reconcile the registry with the engine at startup: sync states, mark missing sandboxes
    /// `failed`, rebuild proxies for live ones, keep running pool members (empty allowlist) and
    /// drop the rest, remove prefixed orphans not in the registry.
    pub async fn reconcile(&self) -> Result<(), HostErr> {
        // Snapshots exist only while a memory fork is in flight; any left are from a crash.
        let _ = std::fs::remove_dir_all(self.cfg.state_dir.join("checkpoints"));
        let p = self.cfg.prefix.clone();
        let ps = self
            .engine
            .run(&[
                "ps",
                "-a",
                "--filter",
                &format!("name={p}"),
                "--format",
                "{{.Names}}\t{{.State}}",
            ])
            .await?;
        if !ps.ok() {
            return Err(HostErr::engine("ps", &ps.stderr));
        }
        let mut present: HashMap<String, String> = HashMap::new();
        for line in String::from_utf8_lossy(&ps.stdout).lines() {
            if let Some((name, state)) = line.split_once('\t') {
                if name.starts_with(&p) {
                    present.insert(name.to_string(), state.trim().to_ascii_lowercase());
                }
            }
        }
        let recs: Vec<Record> = self
            .store
            .lock()
            .await
            .sandboxes
            .values()
            .cloned()
            .collect();
        if self.cfg.cred.is_some() {
            let raw: Vec<&str> = recs
                .iter()
                .filter(|r| !r.pool && !r.cred_swap)
                .map(|r| r.id.as_str())
                .collect();
            if !raw.is_empty() {
                tracing::warn!(
                    sandboxes = ?raw,
                    "credential swap is on, but these sandboxes were created before it and keep \
                     their raw key in the container config: drain or re-create them"
                );
            }
        }
        let mut known: HashSet<String> = HashSet::new();
        for r in recs {
            let b = base(&r).to_string();
            let cname = self.cname(&b);
            let mut new_state = match present.get(&cname).map(String::as_str) {
                None => State::Failed,
                Some("running") => State::Running,
                Some("paused") => State::Paused,
                Some(_) => State::Stopped,
            };
            // podman calls a restored container `initialized` while runsc runs it; any other
            // podman state (after a reboot: created or exited) is the truth.
            if r.restored && present.get(&cname).map(String::as_str) == Some("initialized") {
                new_state = self.runsc_state(&cname).await.unwrap_or(r.state);
            }
            if r.pool {
                let kept = new_state == State::Running
                    && self
                        .bring_up(&cname, &self.nname(&b), &b, Some(r.octet), &[])
                        .await
                        .is_ok();
                if kept {
                    known.insert(cname);
                    let _ = self.update(&r.id, |x| x.state = State::Running).await;
                } else {
                    tracing::warn!(member = %r.id, "dropping pool member");
                    self.destroy(&r).await;
                    self.forget(&r.id).await;
                }
                continue;
            }
            // A claim that crashed before delivery finished: no tenant ever got it running, and
            // its env may be half-delivered. Drop it (the volume holds no tenant data yet).
            if claimed(&r) && r.state == State::Failed && r.reason.as_deref() == Some(PROVISIONING)
            {
                tracing::warn!(sandbox = %r.id, "dropping an unfinished pool claim");
                self.destroy(&r).await;
                self.forget(&r.id).await;
                continue;
            }
            known.insert(cname.clone());
            if matches!(new_state, State::Running | State::Paused) {
                if let Err(e) = self
                    .bring_up(
                        &cname,
                        &self.nname(&b),
                        &r.id,
                        Some(r.octet),
                        &r.egress_allow,
                    )
                    .await
                {
                    tracing::error!(sandbox = %r.id, error = %e.message(), "proxy rebuild failed");
                }
            }
            if new_state != r.state {
                let _ = self
                    .update(&r.id, |x| {
                        x.state = new_state;
                        x.restored &= matches!(new_state, State::Running | State::Paused);
                        if new_state != State::Paused {
                            x.paused_ms = None;
                        } else if x.paused_ms.is_none() {
                            x.paused_ms = Some(now_ms());
                        }
                    })
                    .await;
            }
        }
        // Orphans: prefixed, but not in the registry. Containers first, then networks. A pool
        // name also has a volume (an in-flight pool run at the crash, or a dropped member).
        for name in present.keys().filter(|n| !known.contains(*n)) {
            self.remove_orphan(name).await;
        }
        let expected_nets: HashSet<String> = known
            .iter()
            .filter_map(|c| c.strip_prefix(&p))
            .map(|b| self.nname(b))
            .collect();
        let nets = self
            .engine
            .run(&["network", "ls", "--format", "{{.Name}}"])
            .await?;
        let net_prefix = format!("{p}net");
        for name in String::from_utf8_lossy(&nets.stdout).lines().map(str::trim) {
            if name.starts_with(&net_prefix) && !expected_nets.contains(name) {
                tracing::warn!(network = %name, "removing orphan network");
                let _ = self.engine.run(&["network", "rm", name]).await;
            }
        }
        Ok(())
    }
}

pub enum ExecOutcome {
    Done(ExecResp),
    Detached(String),
}

/// The cgroup v2 path in a `/proc/<pid>/cgroup` listing ("0::/reede.slice/x.scope").
pub(super) fn cgroup_path(s: &str) -> Option<&str> {
    s.lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(str::trim)
        .filter(|p| p.starts_with('/') && !p.split('/').any(|c| c == ".."))
}

/// The `anon` line of a cgroup v2 memory.stat, in bytes.
pub(super) fn stat_anon(s: &str) -> Option<u64> {
    s.lines()
        .find_map(|l| l.strip_prefix("anon ")?.trim().parse().ok())
}

/// "12.3MB / 4GB" -> bytes of the first figure. Unknown shapes give 0.
fn parse_size(s: &str) -> u64 {
    let first = s.split('/').next().unwrap_or("").trim();
    let split = first
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(first.len());
    let n: f64 = first[..split].parse().unwrap_or(0.0);
    let mult = match first[split..].trim().to_ascii_lowercase().as_str() {
        "b" | "" => 1.0,
        "kb" | "kib" => 1e3,
        "mb" | "mib" => 1e6,
        "gb" | "gib" => 1e9,
        _ => 0.0,
    };
    (n * mult) as u64
}
