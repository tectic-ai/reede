//! The in-sandbox exec agent and the host's client for it.
//!
//! Why it exists: under parallel load the cost of a sandbox command is `podman exec` plus a
//! conmon per call, not gVisor (VER-r01-0005: p50 9.1 s at 100 parallel execs into warm
//! sandboxes). The agent runs inside the sandbox as the child of podman's init (`--init`) and
//! serves exec and file operations over TCP on the sandbox's own address, so a command needs no
//! engine call at all.
//!
//! Protocol: one request per connection. Each side sends exactly one frame: a 4-byte big-endian
//! length, then that many bytes of JSON. Binary payloads (file data, stdout, stderr) are base64.
//! Chosen over HTTP/1.1 because the agent then needs no parser beyond serde_json, the length is
//! checked before anything is allocated, and there is no chunking, keep-alive or header grammar
//! to get wrong.
//!
//! Requests: `{token, op, ...}`, ops `ping`, `exec`, `status`, `write`, `read`, `untar`,
//! `setenv`, `main`. Responses: `{ok:true, ...}` or `{ok:false, kind, error}` with `kind` one of
//! `bad`, `not_found`, `conflict`, `busy`, `internal`.
//!
//! Security: the agent drops every connection whose peer is not the gateway (the host side of
//! this sandbox's own bridge), before reading a byte, and every request must carry the
//! per-sandbox token. The token reaches the agent as a read-only bind-mounted 0600 file, never
//! argv and never env. The agent has no more privilege than the guest it serves (both run as the
//! same user in the same gVisor sandbox), so it is not a boundary against that guest: once a
//! tenant's code runs in a sandbox, the tenant can replace this agent, and the host treats
//! every answer as untrusted (sizes capped, messages never relayed).

use super::sandbox::{capped_read, check_path, FILE_CAP, OUTPUT_CAP};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

/// The agent's port on the sandbox address.
pub const AGENT_PORT: u16 = 7390;
/// Where the binary and the token are mounted inside the sandbox.
pub const AGENT_PATH: &str = "/.reede/agent";
pub const TOKEN_PATH: &str = "/.reede/token";
/// Largest frame either side accepts: a 16 MiB file is about 22.4 MiB as base64.
pub const MAX_FRAME: usize = 32 * 1024 * 1024;
const TAIL: usize = 16 * 1024;
const MAX_DETACHED: usize = 256;
const MAX_CONNS: usize = 64;
const REQUEST_READ: Duration = Duration::from_secs(30);
const UNTAR_LIMIT: Duration = Duration::from_secs(120);
/// File reads and writes run on the blocking pool under this deadline.
const FILE_LIMIT: Duration = Duration::from_secs(60);
/// After an exec's deadline its process group gets SIGTERM, then SIGKILL this much later.
pub const KILL_AFTER: Duration = Duration::from_secs(5);
/// Once the group is killed, how long its output may still take to close (a process that left
/// the group can hold the pipes; its output is then cut off).
pub const DRAIN_AFTER_KILL: Duration = Duration::from_secs(1);
/// Exit code of a timed-out exec, as timeout(1) reports it.
pub const TIMED_OUT_CODE: i32 = 124;

/// Signal a process group (the command and everything it started).
fn signal_group(pid: Option<u32>, sig: libc::c_int) {
    if let Some(p) = pid.and_then(|p| i32::try_from(p).ok()) {
        // SAFETY: kill(2) with a negative pid signals that process group; no memory involved.
        unsafe {
            libc::kill(-p, sig);
        }
    }
}
/// How long the client keeps retrying a refused connect: a container is up before its agent
/// listens.
const CONNECT_WINDOW: Duration = Duration::from_secs(10);

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0o100000;
#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x100;
// Elsewhere the per-component lstat walk below is the only check.
#[cfg(not(any(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    target_os = "macos"
)))]
const O_NOFOLLOW: i32 = 0;

// ---------------------------------------------------------------------------------------------
// Framing

pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, v: &Value) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(v)?;
    if bytes.len() > MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    w.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    w.write_all(&bytes).await?;
    w.flush().await
}

/// Read one frame of at most `max` bytes. The length is checked before anything is allocated.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> std::io::Result<Value> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let n = u32::from_be_bytes(len) as usize;
    if n > max.min(MAX_FRAME) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

/// The largest answer the host accepts for `op`: a well-behaved agent never exceeds it, and a
/// replaced one cannot make the host allocate more. exec/status carry two streams of at most
/// 1 MiB + 1 each as base64; read carries one 16 MiB file as base64.
pub fn resp_cap(op: &str) -> usize {
    match op {
        "exec" | "status" => 3 * 1024 * 1024,
        "read" => FILE_CAP / 3 * 4 + 4 * 1024 + 4,
        _ => 64 * 1024,
    }
}

fn digest(s: &str) -> [u8; 32] {
    Sha256::digest(s.as_bytes()).into()
}

/// Compare digests so neither content nor length of the token leaks through timing.
fn same(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        d |= x ^ y;
    }
    d == 0
}

// ---------------------------------------------------------------------------------------------
// Client (host side)

/// The host's way to reach an agent. `Err` is a transport failure (refused, reset, bad or
/// oversized frame); an error the agent reports comes back as `Ok({"ok":false,...})`. An answer
/// longer than `max_resp` is refused before it is read. The caller applies the deadline.
#[async_trait]
pub trait AgentLink: Send + Sync {
    async fn call(
        &self,
        from: IpAddr,
        to: SocketAddr,
        token: &str,
        req: Value,
        max_resp: usize,
    ) -> Result<Value, String>;
}

/// Production link: TCP from the gateway address straight to the sandbox address over its
/// bridge. The host owns the gateway address, so this is local delivery on the bridge, not a
/// forwarded path (ufw's deny-routed does not apply, and other sandboxes have no route to it).
pub struct TcpAgentLink;

#[async_trait]
impl AgentLink for TcpAgentLink {
    async fn call(
        &self,
        from: IpAddr,
        to: SocketAddr,
        token: &str,
        mut req: Value,
        max_resp: usize,
    ) -> Result<Value, String> {
        req["token"] = json!(token);
        let mut s = connect(from, to).await.map_err(|e| e.to_string())?;
        write_frame(&mut s, &req).await.map_err(|e| e.to_string())?;
        read_frame(&mut s, max_resp)
            .await
            .map_err(|e| e.to_string())
    }
}

/// Bind the source to the gateway (the one peer the agent accepts) and retry while refused.
async fn connect(from: IpAddr, to: SocketAddr) -> std::io::Result<TcpStream> {
    let deadline = tokio::time::Instant::now() + CONNECT_WINDOW;
    loop {
        let sock = if to.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        sock.bind(SocketAddr::new(from, 0))?;
        match sock.connect(to).await {
            Ok(s) => return Ok(s),
            Err(_) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Server (inside the sandbox)

/// Only regular files are read or written: a FIFO or device would block the open forever.
fn regular_or_missing(path: &std::path::Path) -> Result<(), OpErr> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if !m.file_type().is_file() => Err(bad("not a regular file")),
        _ => Ok(()),
    }
}

/// Run blocking file I/O off the async workers, under FILE_LIMIT. On the deadline the caller
/// gets an error; the blocking thread finishes on its own.
async fn blocking<F>(f: F) -> Result<Value, OpErr>
where
    F: FnOnce() -> Result<Value, OpErr> + Send + 'static,
{
    match tokio::time::timeout(FILE_LIMIT, tokio::task::spawn_blocking(f)).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => Err(("internal", e.to_string())),
        Err(_) => Err(("internal", "file operation timed out".into())),
    }
}

/// `(kind, message)` of a refused request.
pub type OpErr = (&'static str, String);

fn bad(m: &str) -> OpErr {
    ("bad", m.to_string())
}

fn parse<T: DeserializeOwned>(v: &Value) -> Result<T, OpErr> {
    serde_json::from_value(v.clone()).map_err(|e| ("bad", e.to_string()))
}

#[derive(Deserialize)]
struct ExecOp {
    argv: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    timeout_ms: u64,
    /// Set: run detached under this id (32 hex chars) and return at once.
    #[serde(default)]
    detach: Option<String>,
}

#[derive(Deserialize)]
struct PathOp {
    path: String,
    #[serde(default)]
    data: Option<String>,
}

#[derive(Deserialize)]
struct EnvOp {
    env: BTreeMap<String, String>,
    /// Children get only this env (plus HOME, HOSTNAME, TERM), not the agent's own: after a
    /// memory fork the agent's process env is still the source container's.
    #[serde(default)]
    clear: bool,
}

#[derive(Deserialize)]
struct MainOp {
    argv: Vec<String>,
}

#[derive(Deserialize)]
struct StatusOp {
    id: String,
}

#[derive(Default)]
struct Detached {
    code: Mutex<Option<i32>>,
    out: Mutex<Vec<u8>>,
    err: Mutex<Vec<u8>>,
}

async fn tail_into<R: AsyncRead + Unpin>(mut r: R, into: &Mutex<Vec<u8>>) {
    let mut buf = [0u8; 8192];
    while let Ok(n) = r.read(&mut buf).await {
        if n == 0 {
            return;
        }
        let mut t = into.lock().expect("tail");
        t.extend_from_slice(&buf[..n]);
        if t.len() > TAIL {
            let cut = t.len() - TAIL;
            t.drain(..cut);
        }
    }
}

/// The host side (`.1`) of the IPv4 /24 a connection arrived on; `None` for loopback or IPv6.
pub fn gateway_of(local: IpAddr) -> Option<IpAddr> {
    match local {
        IpAddr::V4(v) if !v.is_loopback() && !v.is_unspecified() => {
            let [a, b, c, _] = v.octets();
            Some(IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, 1)))
        }
        _ => None,
    }
}

pub struct Agent {
    token: [u8; 32],
    /// The one peer served. `None` (`--peer auto`): the `.1` of the /24 the connection arrived
    /// on, never loopback, so the agent stays reachable when a memory fork wakes it up on a new
    /// network.
    peer: Option<IpAddr>,
    /// The local directory guest paths under `/workspace` map to (`/workspace` itself in a
    /// sandbox; a temp dir in tests).
    root: PathBuf,
    /// Env set once by the host for a claimed pool sandbox; applies to every later child.
    session_env: Mutex<BTreeMap<String, String>>,
    detached: Mutex<HashMap<String, Arc<Detached>>>,
    main_started: AtomicBool,
    /// Set by `setenv` with `clear`: children do not inherit the agent's process env.
    clear_env: AtomicBool,
    /// When the main command exits, exit with its code (so the container stops, as before the
    /// agent). Off in tests.
    exit_with_main: bool,
}

impl Agent {
    pub fn new(
        token: &str,
        peer: Option<IpAddr>,
        root: PathBuf,
        exit_with_main: bool,
    ) -> Arc<Agent> {
        Arc::new(Agent {
            token: digest(token),
            peer,
            root,
            session_env: Mutex::new(BTreeMap::new()),
            detached: Mutex::new(HashMap::new()),
            main_started: AtomicBool::new(false),
            clear_env: AtomicBool::new(false),
            exit_with_main,
        })
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener) {
        let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNS));
        loop {
            let (mut s, peer) = match listener.accept().await {
                Ok(x) => x,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            // Only the host, from this bridge's gateway. Anyone else gets nothing, not even an
            // error frame.
            let served = match self.peer {
                Some(p) => peer.ip() == p,
                None => s
                    .local_addr()
                    .is_ok_and(|l| gateway_of(l.ip()) == Some(peer.ip())),
            };
            if !served {
                continue;
            }
            let Ok(permit) = slots.clone().try_acquire_owned() else {
                continue;
            };
            let me = self.clone();
            tokio::spawn(async move {
                if let Ok(Ok(req)) =
                    tokio::time::timeout(REQUEST_READ, read_frame(&mut s, MAX_FRAME)).await
                {
                    let resp = me.handle(req).await;
                    let _ = write_frame(&mut s, &resp).await;
                    let _ = s.shutdown().await;
                }
                drop(permit);
            });
        }
    }

    pub async fn handle(&self, req: Value) -> Value {
        let given = req.get("token").and_then(Value::as_str).unwrap_or("");
        if given.is_empty() || !same(&digest(given), &self.token) {
            return json!({ "ok": false, "kind": "unauthorized", "error": "unauthorized" });
        }
        let res = match req.get("op").and_then(Value::as_str).unwrap_or("") {
            // `group_timeout`: exec enforces its deadline like `timeout -k 5` (see `exec`), so
            // the host may send the bare command instead of wrapping it in timeout(1).
            // `memory_fork`: the agent follows its sandbox onto a new network (`--peer auto`) and
            // honours `setenv` `clear`, so the sandbox can be memory-forked.
            "ping" => Ok(json!({ "group_timeout": true, "memory_fork": self.peer.is_none() })),
            "exec" => self.exec(&req).await,
            "status" => self.status(&req),
            "write" => self.write(&req).await,
            "read" => self.read(&req).await,
            "untar" => self.untar(&req).await,
            "setenv" => self.setenv(&req),
            "main" => parse::<MainOp>(&req).and_then(|m| self.start_main(m.argv)),
            _ => Err(bad("unknown op")),
        };
        match res {
            Ok(mut v) => {
                v["ok"] = json!(true);
                v
            }
            Err((kind, error)) => json!({ "ok": false, "kind": kind, "error": error }),
        }
    }

    fn command(
        &self,
        argv: &[String],
        cwd: Option<&str>,
        env: &BTreeMap<String, String>,
    ) -> Result<tokio::process::Command, OpErr> {
        let (prog, args) = argv.split_first().ok_or_else(|| bad("empty argv"))?;
        let dir = match cwd {
            Some(d) => self.resolve(d, false)?,
            None => self.root.clone(),
        };
        let mut c = tokio::process::Command::new(prog);
        c.args(args)
            .current_dir(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if self.clear_env.load(Ordering::SeqCst) {
            c.env_clear();
            for k in ["HOME", "HOSTNAME", "TERM"] {
                if let Some(v) = std::env::var_os(k) {
                    c.env(k, v);
                }
            }
        }
        c.envs(self.session_env.lock().expect("env").iter());
        c.envs(env.iter());
        Ok(c)
    }

    async fn exec(&self, req: &Value) -> Result<Value, OpErr> {
        let op: ExecOp = parse(req)?;
        let mut cmd = self.command(&op.argv, op.cwd.as_deref(), &op.env)?;
        if let Some(id) = op.detach {
            return self.detach(id, cmd);
        }
        // Its own process group, so a timeout ends everything the command started.
        cmd.process_group(0);
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            // What a shell would say: the caller sees exit 127, not an agent failure.
            Err(e) => {
                return Ok(json!({
                    "code": 127, "stdout": "", "stderr": B64.encode(format!("{e}\n")),
                    "timed_out": false,
                }))
            }
        };
        let pid = child.id();
        let (o, e) = (
            child.stdout.take().expect("piped"),
            child.stderr.take().expect("piped"),
        );
        let mut reads = tokio::spawn(async move {
            tokio::join!(
                capped_read(o, OUTPUT_CAP + 1),
                capped_read(e, OUTPUT_CAP + 1)
            )
        });
        // Done when both pipes are closed and the child has exited, within the deadline. The
        // read result lives outside the timed future: the pipes may close (`exec >log`) while
        // the command runs on, and a finished JoinHandle must not be awaited again.
        let mut out = None;
        let done = tokio::time::timeout(Duration::from_millis(op.timeout_ms), async {
            out = Some((&mut reads).await);
            child.wait().await
        })
        .await;
        let code = match done {
            Ok(status) => status.ok().and_then(|s| s.code()).unwrap_or(-1),
            // Like `timeout -k 5`: TERM the group, KILL it if it lingers, keep what was printed
            // (unless a process left the group holding the pipes: then the output is cut off).
            Err(_) => {
                signal_group(pid, libc::SIGTERM);
                if tokio::time::timeout(KILL_AFTER, child.wait())
                    .await
                    .is_err()
                {
                    signal_group(pid, libc::SIGKILL);
                    let _ = child.wait().await;
                }
                signal_group(pid, libc::SIGKILL); // what the command left behind in its group
                if out.is_none() {
                    out = match tokio::time::timeout(DRAIN_AFTER_KILL, &mut reads).await {
                        Ok(r) => Some(r),
                        Err(_) => {
                            reads.abort();
                            None
                        }
                    };
                }
                // 124 also when KILL was needed (timeout(1) says 137 then): the host reads 124
                // as "timed out".
                TIMED_OUT_CODE
            }
        };
        let (o, e) = match out {
            Some(Ok(pair)) => pair,
            _ => (Ok(Vec::new()), Ok(Vec::new())),
        };
        // `timed_out` is the transport's hard stop (an old agent); a command timeout is code 124.
        Ok(json!({
            "code": code,
            "stdout": B64.encode(o.unwrap_or_default()),
            "stderr": B64.encode(e.unwrap_or_default()),
            "timed_out": false,
        }))
    }

    fn detach(&self, id: String, mut cmd: tokio::process::Command) -> Result<Value, OpErr> {
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad("bad exec id"));
        }
        let d = Arc::new(Detached::default());
        {
            let mut map = self.detached.lock().expect("detached");
            if map.contains_key(&id) {
                return Err(("conflict", "exec id in use".into()));
            }
            if map.len() >= MAX_DETACHED {
                map.retain(|_, d| d.code.lock().expect("code").is_none());
                if map.len() >= MAX_DETACHED {
                    return Err(("busy", "too many detached execs".into()));
                }
            }
            map.insert(id, d.clone());
        }
        cmd.kill_on_drop(false);
        match cmd.spawn() {
            Ok(mut child) => {
                let (o, e) = (
                    child.stdout.take().expect("piped"),
                    child.stderr.take().expect("piped"),
                );
                tokio::spawn(async move {
                    let (_, _, st) =
                        tokio::join!(tail_into(o, &d.out), tail_into(e, &d.err), child.wait());
                    *d.code.lock().expect("code") =
                        Some(st.ok().and_then(|s| s.code()).unwrap_or(-1));
                });
            }
            Err(e) => {
                d.err
                    .lock()
                    .expect("tail")
                    .extend_from_slice(format!("{e}\n").as_bytes());
                *d.code.lock().expect("code") = Some(127);
            }
        }
        Ok(json!({}))
    }

    fn status(&self, req: &Value) -> Result<Value, OpErr> {
        let op: StatusOp = parse(req)?;
        let d = self
            .detached
            .lock()
            .expect("detached")
            .get(&op.id)
            .cloned()
            .ok_or(("not_found", "no such exec".to_string()))?;
        let code = *d.code.lock().expect("code");
        let out = B64.encode(&*d.out.lock().expect("tail"));
        let err = B64.encode(&*d.err.lock().expect("tail"));
        Ok(json!({
            "state": if code.is_some() { "done" } else { "running" },
            "code": code, "stdout": out, "stderr": err,
        }))
    }

    /// Guest path under `/workspace` -> local path, refusing a symlink at every component that
    /// exists (the last one included). `mkdirs` creates missing parent directories. The walk is
    /// check-then-use; that is acceptable only because the agent runs with the guest's own
    /// privilege inside the sandbox, so a raced symlink can at worst redirect the guest's own
    /// write within its own sandbox. The final open also uses O_NOFOLLOW.
    fn resolve(&self, guest: &str, mkdirs: bool) -> Result<PathBuf, OpErr> {
        let p = check_path(guest).map_err(|_| bad("path must be under /workspace without .."))?;
        let rest = p.strip_prefix("/workspace").unwrap_or("");
        let comps: Vec<&str> = rest
            .split('/')
            .filter(|c| !c.is_empty() && *c != ".")
            .collect();
        let mut cur = self.root.clone();
        for (i, c) in comps.iter().enumerate() {
            cur.push(c);
            let last = i + 1 == comps.len();
            match std::fs::symlink_metadata(&cur) {
                Ok(m) if m.file_type().is_symlink() => {
                    return Err(bad("symlinks are not followed"))
                }
                Ok(m) if !last && !m.is_dir() => return Err(bad("not a directory")),
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && !last => {
                    if !mkdirs {
                        return Err(("not_found", "no such file".into()));
                    }
                    std::fs::create_dir(&cur).map_err(|e| ("internal", e.to_string()))?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(("internal", e.to_string())),
            }
        }
        Ok(cur)
    }

    async fn write(&self, req: &Value) -> Result<Value, OpErr> {
        let op: PathOp = parse(req)?;
        let data = B64
            .decode(op.data.unwrap_or_default())
            .map_err(|_| bad("data is not base64"))?;
        if data.len() > FILE_CAP {
            return Err(bad("file exceeds 16 MiB"));
        }
        let path = self.resolve(&op.path, true)?;
        regular_or_missing(&path)?;
        blocking(move || {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .custom_flags(O_NOFOLLOW)
                .open(&path)
                .map_err(|e| ("internal", e.to_string()))?;
            f.write_all(&data)
                .map_err(|e| ("internal", e.to_string()))?;
            Ok(json!({}))
        })
        .await
    }

    async fn read(&self, req: &Value) -> Result<Value, OpErr> {
        let op: PathOp = parse(req)?;
        let path = self.resolve(&op.path, false)?;
        regular_or_missing(&path)?;
        blocking(move || {
            let f = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(O_NOFOLLOW)
                .open(&path)
                .map_err(|_| ("not_found", "no such file".to_string()))?;
            let mut data = Vec::new();
            f.take(FILE_CAP as u64)
                .read_to_end(&mut data)
                .map_err(|_| ("not_found", "not a readable file".to_string()))?;
            Ok(json!({ "data": B64.encode(data) }))
        })
        .await
    }

    async fn untar(&self, req: &Value) -> Result<Value, OpErr> {
        let op: PathOp = parse(req)?;
        let data = B64
            .decode(op.data.unwrap_or_default())
            .map_err(|_| bad("data is not base64"))?;
        if data.len() > FILE_CAP {
            return Err(bad("tar exceeds 16 MiB"));
        }
        let dir = self.resolve(&op.path, true)?;
        if !dir.exists() {
            std::fs::create_dir(&dir).map_err(|e| ("internal", e.to_string()))?;
        }
        let mut child = tokio::process::Command::new("tar")
            .args(["--no-same-owner", "--no-same-permissions", "-xf", "-", "-C"])
            .arg(&dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| ("internal", e.to_string()))?;
        let mut stdin = child.stdin.take().expect("piped");
        let err = child.stderr.take().expect("piped");
        let feed = async move {
            let r = stdin.write_all(&data).await;
            drop(stdin);
            r
        };
        let all = async { tokio::join!(feed, capped_read(err, 4096), child.wait()) };
        match tokio::time::timeout(UNTAR_LIMIT, all).await {
            Ok((_, _, Ok(st))) if st.success() => Ok(json!({})),
            _ => Err(bad("tar extract failed")),
        }
    }

    fn setenv(&self, req: &Value) -> Result<Value, OpErr> {
        let op: EnvOp = parse(req)?;
        *self.session_env.lock().expect("env") = op.env;
        self.clear_env.store(op.clear, Ordering::SeqCst);
        Ok(json!({}))
    }

    /// Start the sandbox's long-running main command (at most once per agent). Its output goes
    /// to the container log; when it exits, so does the agent (with `exit_with_main`).
    pub fn start_main(&self, argv: Vec<String>) -> Result<Value, OpErr> {
        if self.main_started.swap(true, Ordering::SeqCst) {
            return Err(("conflict", "main already started".into()));
        }
        let mut cmd = self.command(&argv, None, &BTreeMap::new())?;
        cmd.stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .kill_on_drop(false);
        let mut child = cmd.spawn().map_err(|e| {
            self.main_started.store(false, Ordering::SeqCst);
            ("bad", format!("main did not start: {e}"))
        })?;
        let exit = self.exit_with_main;
        tokio::spawn(async move {
            let code = child.wait().await.ok().and_then(|s| s.code()).unwrap_or(1);
            if exit {
                std::process::exit(code);
            }
        });
        Ok(json!({}))
    }
}
