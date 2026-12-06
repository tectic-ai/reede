//! The managed-BYOA verbs of the `reede` CLI: `run`, `sandbox ...` and `deploy <dir>`.
//!
//! They speak to the public sandbox API (`/api/v1/reede/byoa/sandboxes[/...]` and
//! `/api/v1/reede/byoa/runs`). Configuration: `TECTIC_API_URL` (default `https://api.tectic.ai`)
//! and `TECTIC_API_KEY` (required). The key is sent only as a bearer header and is never printed;
//! an error shows only the server's `error` field, redacted, never a raw response body.
//!
//! Exit codes: a remote command's own exit code for `run` and an attached `exec` (a timeout is
//! 124, anything the CLI itself fails at is 125, as with `docker run`). Every other verb uses
//! the `cli::EXIT_*` codes (1 refused, 2 usage/config/credential, 3 server or unreachable).
//!
//! Uploads are tar archives written here (uid/gid 0, mode kept, relative names only, symlinks
//! refused); downloads are unpacked by the reader here, which refuses absolute names, `..` and
//! anything but plain files and directories.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use base64::Engine;
use reqwest::{Client, Method};
use serde_json::{json, Value};

use crate::cli::{exit_code_for_status, redact, EXIT_CONFIG, EXIT_OK, EXIT_SERVER};

pub const ENV_API_URL: &str = "TECTIC_API_URL";
pub const ENV_API_KEY: &str = "TECTIC_API_KEY";
pub const DEFAULT_API_URL: &str = "https://api.tectic.ai";

/// The code for a failure of the CLI itself while running a remote command (as `docker run`).
pub const EXIT_CLI_FAILED: i32 = 125;
/// The code when the remote command hit its timeout (as `timeout(1)`).
pub const EXIT_TIMED_OUT: i32 = 124;

/// Core's BYOA body limit is 8 MiB; base64 adds a third, so keep the archive under this.
const MAX_UPLOAD: usize = 6 * 1024 * 1024;
/// `run` carries the archive as base64 inside JSON, which must stay under core's 8 MiB.
const RUN_TAR_CAP: usize = 5632 * 1024;
const MAX_ERROR_BODY: usize = 64 * 1024;
const MAX_JSON: usize = 8 * 1024 * 1024;
/// Client timeouts: core's own plus at least 15 s.
const T_READ: u64 = 45;
const T_LIFECYCLE: u64 = 75;
const T_FILES: u64 = 135;
const T_CREATE: u64 = 150;
const T_DELETE: u64 = 150;
const T_FORK: u64 = 330;
const MAX_TIMEOUT_S: u64 = 3600;
/// Core's cap on one env value; `deploy` carries the command in one.
const MAX_ENV_VALUE: usize = 8192;
/// Runs as the sandbox's main command (no timeout, exempt from idle pause) once `deploy` has
/// uploaded the directory and written the marker.
const DEPLOY_WRAPPER: &str = "while [ ! -f /workspace/.reede-ready ]; do sleep 0.2; done; cd /workspace && exec sh -c \"$REEDE_DEPLOY_CMD\"";
const MAX_DOWNLOAD: usize = 64 * 1024 * 1024;
const BASE: &str = "/api/v1/reede/byoa/sandboxes";
const RUNS: &str = "/api/v1/reede/byoa/runs";

pub const SANDBOX_USAGE: &str = "\
Managed BYOA (needs --features cli; reads TECTIC_API_KEY, and TECTIC_API_URL, default https://api.tectic.ai):
  (--env values are visible in the process list of this machine; keep secrets out of them)
  reede run <image> [--env K=V]... [--file PATH]... [--timeout S] -- <cmd...>
                                              one call: run, print output, exit with the command's code
  reede sandbox create <image> [--env K=V]...  create a long-running sandbox, print its id
  reede sandbox exec <id> [--detach] [--timeout S] [--cwd DIR] -- <cmd...>
                                              attached: print output, exit with its code; --detach: print the exec id
  reede sandbox status <id> <exec_id>          state and output tail of a detached exec
  reede sandbox cp <local> <id>:/workspace/..  upload a file or a directory
  reede sandbox cp [-r] <id>:/workspace/.. <local>
                                              download a file (-r: a directory, as a tar)
  reede sandbox ls | show <id> | denials <id>
  reede sandbox pause|resume|stop|start|rm|fork <id>
  reede deploy <dir> --image I --cmd \"...\" [--env K=V]...
                                              upload <dir> to /workspace, run --cmd as the sandbox's main
                                              process (no timeout, no idle pause), print the sandbox id";

type Fail = (i32, String);
type Res<T> = Result<T, Fail>;

fn usage<T>(msg: impl Into<String>) -> Res<T> {
    Err((EXIT_CONFIG, msg.into()))
}

/// True for `run`, `sandbox`, and `deploy <dir>` (not the older `deploy --manifest <file>`).
pub fn handles(args: &[String]) -> bool {
    match args.get(1).map(String::as_str) {
        Some("run" | "sandbox") => true,
        Some("deploy") => !args[2..].iter().any(|a| a == "--manifest" || a == "-m"),
        _ => false,
    }
}

// ------------------------------------------------------------------ tar

fn safe_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.starts_with('/')
        || name.contains('\0')
        || name.contains('\\')
        || name.split('/').any(|c| c == ".." || c.is_empty())
    {
        return Err(format!(
            "refusing path {name:?}: must be relative, with no `..`"
        ));
    }
    Ok(())
}

fn put_oct(field: &mut [u8], v: u64) -> Result<(), String> {
    let w = field.len() - 1;
    let s = format!("{v:0w$o}");
    if s.len() > w {
        return Err("file too large for a tar header".into());
    }
    field[..w].copy_from_slice(s.as_bytes());
    Ok(())
}

fn header(name: &str, size: u64, mode: u32, dir: bool) -> Result<[u8; 512], String> {
    let full = if dir {
        format!("{name}/")
    } else {
        name.to_string()
    };
    let (prefix, nm) = if full.len() <= 100 {
        ("", full.as_str())
    } else {
        let cut = full[..full.len() - 1]
            .match_indices('/')
            .map(|(i, _)| i)
            .find(|&i| i <= 155 && full.len() - i - 1 <= 100)
            .ok_or_else(|| format!("path too long for a tar header: {name:?}"))?;
        (&full[..cut], &full[cut + 1..])
    };
    let mut h = [0u8; 512];
    h[..nm.len()].copy_from_slice(nm.as_bytes());
    put_oct(&mut h[100..108], u64::from(mode & 0o777))?;
    put_oct(&mut h[108..116], 0)?; // uid 0
    put_oct(&mut h[116..124], 0)?; // gid 0
    put_oct(&mut h[124..136], size)?;
    put_oct(&mut h[136..148], 0)?; // mtime: reproducible
    h[148..156].fill(b' ');
    h[156] = if dir { b'5' } else { b'0' };
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    let s = format!("{sum:06o}\0 ");
    h[148..156].copy_from_slice(s.as_bytes());
    Ok(h)
}

#[cfg(unix)]
fn mode_of(m: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    m.permissions().mode()
}
#[cfg(not(unix))]
fn mode_of(m: &fs::Metadata) -> u32 {
    if m.is_dir() {
        0o755
    } else {
        0o644
    }
}

/// Add `disk` under the archive name `name`; symlinks and special files are refused.
fn add_tree(out: &mut Vec<u8>, disk: &Path, name: &str, cap: usize) -> Result<(), String> {
    safe_name(name)?;
    let meta = fs::symlink_metadata(disk).map_err(|e| format!("{}: {e}", disk.display()))?;
    let ty = meta.file_type();
    if ty.is_symlink() {
        return Err(format!("refusing symlink {}", disk.display()));
    }
    if ty.is_dir() {
        out.extend_from_slice(&header(name, 0, mode_of(&meta), true)?);
        let mut kids: Vec<_> = fs::read_dir(disk)
            .map_err(|e| format!("{}: {e}", disk.display()))?
            .collect::<Result<_, _>>()
            .map_err(|e| format!("{}: {e}", disk.display()))?;
        kids.sort_by_key(|k| k.file_name());
        for k in kids {
            let n = k.file_name();
            let n = n
                .to_str()
                .ok_or_else(|| format!("non-UTF-8 file name under {}", disk.display()))?;
            add_tree(out, &k.path(), &format!("{name}/{n}"), cap)?;
        }
    } else if ty.is_file() {
        // Check the size BEFORE reading: header + padded data + the closing blocks must fit.
        let need = out.len() as u64 + 512 + meta.len().div_ceil(512) * 512 + 1024;
        if need > cap as u64 {
            return Err(too_big(cap));
        }
        let data = fs::read(disk).map_err(|e| format!("{}: {e}", disk.display()))?;
        out.extend_from_slice(&header(name, data.len() as u64, mode_of(&meta), false)?);
        out.extend_from_slice(&data);
        out.resize(out.len().div_ceil(512) * 512, 0);
    } else {
        return Err(format!("refusing special file {}", disk.display()));
    }
    if out.len() + 1024 > cap {
        return Err(too_big(cap));
    }
    Ok(())
}

fn too_big(cap: usize) -> String {
    format!("upload exceeds {:.1} MiB", cap as f64 / 1048576.0)
}

fn finish_tar(mut out: Vec<u8>) -> Vec<u8> {
    out.extend_from_slice(&[0u8; 1024]);
    out
}

/// A tar of the given user-supplied paths, each stored under its own (relative) name.
pub fn pack_paths(paths: &[String], cap: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for p in paths {
        let name = p.strip_prefix("./").unwrap_or(p).trim_end_matches('/');
        add_tree(&mut out, Path::new(p), name, cap)?;
    }
    Ok(finish_tar(out))
}

/// A tar of the entries of `dir`, named relative to it.
pub fn pack_dir(dir: &Path, cap: usize) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !meta.is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    let mut kids: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    kids.sort_by_key(|k| k.file_name());
    let mut out = Vec::new();
    for k in kids {
        let n = k.file_name();
        let n = n
            .to_str()
            .ok_or_else(|| format!("non-UTF-8 file name under {}", dir.display()))?;
        add_tree(&mut out, &k.path(), n, cap)?;
    }
    Ok(finish_tar(out))
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

fn parse_oct(b: &[u8]) -> Result<usize, String> {
    let s = cstr(b);
    usize::from_str_radix(s.trim(), 8).map_err(|_| "corrupt tar header".to_string())
}

/// Unpack plain files and directories into `dest`; anything else, or any name that is absolute,
/// has `..`, or would go through a symlink, fails the whole unpack.
pub fn unpack(tar: &[u8], dest: &Path) -> Result<usize, String> {
    fs::create_dir_all(dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    let (mut off, mut n) = (0usize, 0usize);
    while off + 512 <= tar.len() {
        let h = &tar[off..off + 512];
        if h.iter().all(|&b| b == 0) {
            break;
        }
        let mut probe = [0u8; 512];
        probe.copy_from_slice(h);
        probe[148..156].fill(b' ');
        let sum: u32 = probe.iter().map(|&b| u32::from(b)).sum();
        if parse_oct(&h[148..156])? as u32 != sum {
            return Err("corrupt tar (bad checksum)".into());
        }
        let size = parse_oct(&h[124..136])?;
        let kind = h[156];
        let body = off + 512;
        let end = body
            .checked_add(size)
            .filter(|&e| e <= tar.len())
            .ok_or("truncated tar")?;
        off = body + size.div_ceil(512) * 512;
        if kind == b'x' || kind == b'g' {
            continue;
        }
        let mut name = cstr(&h[0..100]);
        if &h[257..262] == b"ustar" {
            let p = cstr(&h[345..500]);
            if !p.is_empty() {
                name = format!("{p}/{name}");
            }
        }
        let name = name
            .strip_prefix("./")
            .unwrap_or(&name)
            .trim_end_matches('/');
        if name.is_empty() || name == "." {
            continue;
        }
        safe_name(name)?;
        let target = dest.join(name);
        // Never write through a symlink that is already there.
        let mut cur = dest.to_path_buf();
        for c in Path::new(name).components() {
            let Component::Normal(c) = c else {
                return Err(format!("refusing path {name:?}"));
            };
            cur.push(c);
            if fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err(format!(
                    "refusing to write through symlink {}",
                    cur.display()
                ));
            }
        }
        match kind {
            b'5' => fs::create_dir_all(&target).map_err(|e| format!("{name}: {e}"))?,
            0 | b'0' => {
                if let Some(p) = target.parent() {
                    fs::create_dir_all(p).map_err(|e| format!("{name}: {e}"))?;
                }
                fs::write(&target, &tar[body..end]).map_err(|e| format!("{name}: {e}"))?;
            }
            other => {
                return Err(format!(
                    "refusing tar entry {name:?} of type {:?} (only files and directories)",
                    other as char
                ))
            }
        }
        n += 1;
    }
    Ok(n)
}

// ------------------------------------------------------------------ args

#[derive(Default, Debug)]
struct Parsed {
    opts: Vec<(String, String)>,
    flags: Vec<String>,
    pos: Vec<String>,
    cmd: Vec<String>,
}

impl Parsed {
    fn all(&self, k: &str) -> Vec<&str> {
        self.opts
            .iter()
            .filter(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
            .collect()
    }
    fn one(&self, k: &str) -> Option<&str> {
        self.all(k).last().copied()
    }
    fn flag(&self, k: &str) -> bool {
        self.flags.iter().any(|f| f == k)
    }
}

/// Split `args` at the first `--` (the command), then sort the rest into valued options,
/// flags and positionals. Unknown `-x` options are errors.
fn parse(args: &[String], valued: &[&str], flags: &[&str]) -> Res<Parsed> {
    let mut p = Parsed::default();
    let (head, tail) = match args.iter().position(|a| a == "--") {
        Some(i) => (&args[..i], &args[i + 1..]),
        None => (args, &args[..0]),
    };
    p.cmd = tail.to_vec();
    let mut it = head.iter();
    while let Some(a) = it.next() {
        if valued.contains(&a.as_str()) {
            let Some(v) = it.next() else {
                return usage(format!("{a} needs a value"));
            };
            p.opts.push((a.clone(), v.clone()));
        } else if flags.contains(&a.as_str()) {
            p.flags.push(a.clone());
        } else if a.starts_with('-') && a.len() > 1 {
            return usage(format!("unknown option {a}"));
        } else {
            p.pos.push(a.clone());
        }
    }
    Ok(p)
}

fn env_map(p: &Parsed) -> Res<BTreeMap<String, String>> {
    let mut m = BTreeMap::new();
    for kv in p.all("--env") {
        match kv.split_once('=') {
            Some((k, v)) if !k.is_empty() => m.insert(k.to_string(), v.to_string()),
            _ => return usage(format!("--env wants K=V, got {kv:?}")),
        };
    }
    Ok(m)
}

fn timeout_of(p: &Parsed, default: u64) -> Res<u64> {
    match p.one("--timeout") {
        None => Ok(default),
        Some(s) => match s.parse::<u64>() {
            Ok(n) if (1..=MAX_TIMEOUT_S).contains(&n) => Ok(n),
            _ => usage(format!("--timeout wants seconds (1-3600), got {s:?}")),
        },
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn id_of(p: &Parsed, i: usize) -> Res<String> {
    match p.pos.get(i) {
        Some(id) if valid_id(id) => Ok(id.clone()),
        Some(id) => usage(format!("not a sandbox id: {id:?}")),
        None => usage("missing <id>"),
    }
}

fn no_extra(p: &Parsed, n: usize) -> Res<()> {
    if p.pos.len() > n || (!p.cmd.is_empty()) {
        return usage("unexpected extra arguments");
    }
    Ok(())
}

// ------------------------------------------------------------------ http

struct Api {
    client: Client,
    base: String,
    key: String,
}

impl Api {
    fn new(url: Option<String>, key: Option<String>) -> Res<Api> {
        let key = key.filter(|k| !k.trim().is_empty());
        let Some(key) = key else {
            return usage(format!(
                "{ENV_API_KEY} is not set: refusing to run without a key"
            ));
        };
        let base = url
            .filter(|u| !u.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_API_URL.to_string());
        let parsed = url::Url::parse(&base)
            .map_err(|_| (EXIT_CONFIG, format!("{ENV_API_URL} is not a URL")))?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return usage(format!("{ENV_API_URL} must be an http(s) URL"));
        }
        let loopback = matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if parsed.scheme() == "http" && !loopback {
            eprintln!("reede: warning: {ENV_API_URL} is plain http to a non-loopback host; the API key travels unencrypted");
        }
        let client = Client::builder()
            .user_agent(concat!("reede-cli/", env!("CARGO_PKG_VERSION")))
            // A redirect would carry the key to a place the operator did not name.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| (EXIT_SERVER, format!("cannot build the HTTP client: {e}")))?;
        Ok(Api {
            client,
            base: base.trim_end_matches('/').to_string(),
            key,
        })
    }

    /// One request; `Ok` only for 2xx, else the failure with its exit code.
    #[allow(clippy::too_many_arguments)]
    async fn send(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<Vec<u8>>,
        json_body: bool,
        timeout: u64,
        max: usize,
    ) -> Res<Vec<u8>> {
        let mut rb = self
            .client
            .request(method, format!("{}{path}", self.base))
            .query(query)
            .bearer_auth(&self.key)
            .timeout(Duration::from_secs(timeout));
        if let Some(b) = body {
            rb = rb
                .header(
                    "content-type",
                    if json_body {
                        "application/json"
                    } else {
                        "application/octet-stream"
                    },
                )
                .body(b);
        }
        let mut resp = rb.send().await.map_err(|e| {
            (
                EXIT_SERVER,
                redact(&format!("cannot reach the API: {e}"), &self.key),
            )
        })?;
        let status = resp.status().as_u16();
        let ok = (200..=299).contains(&status);
        let max = if ok { max } else { MAX_ERROR_BODY };
        if resp.content_length().is_some_and(|n| n > max as u64) {
            return Err((EXIT_SERVER, "the server's answer is too large".into()));
        }
        // Chunked, so a body without a (true) content length cannot grow past the cap.
        let mut bytes = Vec::new();
        while let Some(c) = resp.chunk().await.map_err(|e| {
            (
                EXIT_SERVER,
                redact(&format!("cannot read the answer: {e}"), &self.key),
            )
        })? {
            if bytes.len() + c.len() > max {
                return Err((EXIT_SERVER, "the server's answer is too large".into()));
            }
            bytes.extend_from_slice(&c);
        }
        if (200..=299).contains(&status) {
            return Ok(bytes);
        }
        let why = match status {
            401 => "the API key was refused (401): check TECTIC_API_KEY",
            403 => "not allowed (403)",
            404 => "not found for this tenant (404)",
            409 => "conflict (409)",
            429 => "quota or rate limit reached (429)",
            400..=499 => "the request was refused",
            500..=599 => "the server failed",
            _ => "unexpected answer",
        };
        // Only the `error` field, never the raw body.
        let detail = serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|v| {
                v["error"].as_str().map(|s| {
                    s.chars()
                        .filter(|c| !c.is_control())
                        .take(300)
                        .collect::<String>()
                })
            })
            .map(|s| redact(&s, &self.key));
        let msg = match detail {
            Some(d) => format!("{why} [HTTP {status}]: {d}"),
            None => format!("{why} [HTTP {status}]"),
        };
        Err((exit_code_for_status(status), msg))
    }

    async fn json(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        timeout: u64,
    ) -> Res<Value> {
        let raw = body.map(|b| b.to_string().into_bytes());
        let bytes = self
            .send(method, path, &[], raw, true, timeout, MAX_JSON)
            .await?;
        if bytes.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&bytes)
            .map_err(|_| (EXIT_SERVER, "the server's answer was not JSON".to_string()))
    }
}

// ------------------------------------------------------------------ output

fn print_denials(v: &Value) {
    for d in v.as_array().into_iter().flatten() {
        match d {
            Value::String(s) => eprintln!("egress denied: {s}"),
            _ => eprintln!(
                "egress denied: {} ({})",
                d["host"].as_str().unwrap_or("?"),
                d["kind"].as_str().unwrap_or("?")
            ),
        }
    }
}

/// Print an attached result (run or exec) and turn it into the exit code.
fn finish_output(v: &Value) -> i32 {
    print!("{}", v["stdout"].as_str().unwrap_or(""));
    eprint!("{}", v["stderr"].as_str().unwrap_or(""));
    print_denials(&v["egress_denials"]);
    if v["truncated"].as_bool() == Some(true) {
        eprintln!("reede: output was truncated by the host");
    }
    if v["timed_out"].as_bool() == Some(true) {
        eprintln!("reede: the command hit its timeout");
        return EXIT_TIMED_OUT;
    }
    match v["exit_code"].as_i64() {
        Some(c) if (0..=255).contains(&c) => c as i32,
        Some(_) => 1,
        None => EXIT_CLI_FAILED,
    }
}

/// Server text for the terminal: no control characters.
fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

/// A timestamp from the host: epoch milliseconds as RFC3339 UTC, or a string as is.
fn when(v: &Value) -> String {
    match v {
        Value::Number(n) => n
            .as_i64()
            .and_then(chrono::DateTime::from_timestamp_millis)
            .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
            .unwrap_or_else(|| "?".into()),
        Value::String(s) => clean(s),
        _ => "-".into(),
    }
}

fn pretty(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

fn str_of<'a>(v: &'a Value, k: &str) -> Res<&'a str> {
    v[k].as_str()
        .ok_or_else(|| (EXIT_SERVER, format!("the server's answer has no {k:?}")))
}

// ------------------------------------------------------------------ verbs

fn split_remote(s: &str) -> Option<(&str, &str)> {
    let (id, path) = s.split_once(':')?;
    (valid_id(id) && (path == "/workspace" || path.starts_with("/workspace/")))
        .then_some((id, path))
}

async fn run_once(api: &Api, args: &[String]) -> Res<i32> {
    let p = parse(&args[2..], &["--env", "--file", "--timeout"], &[])?;
    let [image] = p.pos.as_slice() else {
        return usage(
            "usage: reede run <image> [--env K=V]... [--file PATH]... [--timeout S] -- <cmd...>",
        );
    };
    if p.cmd.is_empty() {
        return usage("missing command: reede run <image> ... -- <cmd...>");
    }
    let t = timeout_of(&p, 300)?;
    let mut body = json!({"image": image, "cmd": p.cmd, "env": env_map(&p)?, "timeout_s": t});
    let files: Vec<String> = p.all("--file").iter().map(|s| s.to_string()).collect();
    if !files.is_empty() {
        let tar = pack_paths(&files, RUN_TAR_CAP).map_err(|e| (EXIT_CONFIG, e))?;
        body["files_tar_b64"] = json!(base64::engine::general_purpose::STANDARD.encode(tar));
    }
    let v = api.json(Method::POST, RUNS, Some(body), t + 45).await?;
    Ok(finish_output(&v))
}

async fn sandbox(api: &Api, args: &[String]) -> Res<i32> {
    let verb = args.get(2).map(String::as_str).unwrap_or_default();
    let rest = &args[args.len().min(3)..];
    match verb {
        "create" => {
            let p = parse(rest, &["--env"], &[])?;
            let [image] = p.pos.as_slice() else {
                return usage("usage: reede sandbox create <image> [--env K=V]...");
            };
            no_extra(&p, 1)?;
            let v = api
                .json(
                    Method::POST,
                    BASE,
                    Some(json!({"image": image, "env": env_map(&p)?})),
                    T_CREATE,
                )
                .await?;
            println!("{}", str_of(&v, "id")?);
        }
        "exec" => {
            let p = parse(rest, &["--timeout", "--cwd"], &["--detach"])?;
            let id = id_of(&p, 0)?;
            if p.cmd.is_empty() {
                return usage("missing command: reede sandbox exec <id> -- <cmd...>");
            }
            let t = timeout_of(&p, 60)?;
            let detach = p.flag("--detach");
            let mut body = json!({"cmd": p.cmd, "timeout_s": t, "detach": detach});
            if let Some(c) = p.one("--cwd") {
                body["cwd"] = json!(c);
            }
            let wait = if detach { 45 } else { t + 45 };
            let v = api
                .json(Method::POST, &format!("{BASE}/{id}/exec"), Some(body), wait)
                .await
                .map_err(|(c, m)| if detach { (c, m) } else { (EXIT_CLI_FAILED, m) })?;
            if detach {
                println!("{}", str_of(&v, "exec_id")?);
            } else {
                return Ok(finish_output(&v));
            }
        }
        "status" => {
            let p = parse(rest, &[], &[])?;
            let id = id_of(&p, 0)?;
            let ex = id_of(&p, 1)?;
            no_extra(&p, 2)?;
            pretty(
                &api.json(
                    Method::GET,
                    &format!("{BASE}/{id}/execs/{ex}"),
                    None,
                    T_READ,
                )
                .await?,
            );
        }
        "cp" => return cp(api, rest).await,
        "ls" => {
            no_extra(&parse(rest, &[], &[])?, 0)?;
            let v = api.json(Method::GET, BASE, None, T_READ).await?;
            for s in v.as_array().into_iter().flatten() {
                let mut line = format!(
                    "{}  {}  {}  created {}  active {}",
                    clean(s["id"].as_str().unwrap_or("?")),
                    clean(s["state"].as_str().unwrap_or("?")),
                    clean(s["image"].as_str().unwrap_or("?")),
                    when(&s["created_at"]),
                    when(&s["last_active_at"])
                );
                if let Some(r) = s["reason"].as_str().filter(|r| !r.is_empty()) {
                    line.push_str(&format!("  reason: {}", clean(r)));
                }
                println!("{line}");
            }
        }
        "show" | "denials" | "pause" | "resume" | "stop" | "start" | "rm" | "fork" => {
            let p = parse(rest, &[], &[])?;
            let id = id_of(&p, 0)?;
            no_extra(&p, 1)?;
            let (m, path, t) = match verb {
                "show" => (Method::GET, format!("{BASE}/{id}"), T_READ),
                "denials" => (Method::GET, format!("{BASE}/{id}/egress-denials"), T_READ),
                "rm" => (Method::DELETE, format!("{BASE}/{id}"), T_DELETE),
                "fork" => (Method::POST, format!("{BASE}/{id}/fork"), T_FORK),
                v => (Method::POST, format!("{BASE}/{id}/{v}"), T_LIFECYCLE),
            };
            let body = matches!(verb, "pause" | "resume" | "stop" | "start").then(|| json!({}));
            let v = api.json(m, &path, body, t).await?;
            match verb {
                "show" => pretty(&v),
                "denials" => {
                    if v.as_array().is_some_and(|a| a.is_empty()) {
                        eprintln!("no egress denials");
                    }
                    print_denials(&v);
                }
                "rm" => println!("removed {id}"),
                "fork" => println!("{}", str_of(&v, "id")?),
                _ => println!("{}  {}", id, v["state"].as_str().unwrap_or("?")),
            }
        }
        _ => return usage(SANDBOX_USAGE),
    }
    Ok(EXIT_OK)
}

async fn cp(api: &Api, rest: &[String]) -> Res<i32> {
    let p = parse(rest, &[], &["-r"])?;
    no_extra(&p, 2)?;
    let [a, b] = p.pos.as_slice() else {
        return usage("usage: reede sandbox cp <local> <id>:/workspace/..  |  [-r] <id>:/workspace/.. <local>");
    };
    match (split_remote(a), split_remote(b)) {
        (None, Some((id, remote))) => {
            let local = Path::new(a);
            let meta =
                fs::symlink_metadata(local).map_err(|e| (EXIT_CONFIG, format!("{a}: {e}")))?;
            let mut remote = remote.to_string();
            let (body, tar) = if meta.is_dir() {
                (
                    pack_dir(local, MAX_UPLOAD).map_err(|e| (EXIT_CONFIG, e))?,
                    true,
                )
            } else if meta.is_file() {
                if meta.len() as usize > MAX_UPLOAD {
                    return usage(too_big(MAX_UPLOAD));
                }
                // `cp f ID:/workspace` and `cp f ID:/workspace/dir/` keep the file's name.
                if remote == "/workspace" || remote.ends_with('/') {
                    let base = local.file_name().and_then(|n| n.to_str()).unwrap_or("file");
                    remote = format!("{}/{base}", remote.trim_end_matches('/'));
                }
                (
                    fs::read(local).map_err(|e| (EXIT_CONFIG, format!("{a}: {e}")))?,
                    false,
                )
            } else {
                return usage(format!("refusing {a}: not a regular file or directory"));
            };
            let mut q = vec![("path", remote.as_str())];
            if tar {
                q.push(("tar", "1"));
            }
            api.send(
                Method::PUT,
                &format!("{BASE}/{id}/files"),
                &q,
                Some(body),
                false,
                T_FILES,
                MAX_JSON,
            )
            .await?;
            println!("uploaded {a} -> {id}:{remote}");
        }
        (Some((id, remote)), None) => {
            let tar = p.flag("-r");
            let mut q = vec![("path", remote)];
            if tar {
                q.push(("tar", "1"));
            }
            let bytes = api
                .send(
                    Method::GET,
                    &format!("{BASE}/{id}/files"),
                    &q,
                    None,
                    false,
                    T_FILES,
                    MAX_DOWNLOAD,
                )
                .await?;
            if tar {
                let n = unpack(&bytes, Path::new(b)).map_err(|e| (EXIT_CONFIG, e))?;
                println!("downloaded {n} entries -> {b}");
            } else {
                let mut dest = PathBuf::from(b);
                if dest.is_dir() {
                    dest.push(remote.rsplit('/').next().unwrap_or("file"));
                }
                fs::write(&dest, &bytes)
                    .map_err(|e| (EXIT_CONFIG, format!("{}: {e}", dest.display())))?;
                println!("downloaded {id}:{remote} -> {}", dest.display());
            }
        }
        _ => return usage("cp needs exactly one side of the form <id>:/workspace/.."),
    }
    Ok(EXIT_OK)
}

async fn deploy(api: &Api, args: &[String]) -> Res<i32> {
    let p = parse(&args[2..], &["--image", "--cmd", "--env"], &[])?;
    let [dir] = p.pos.as_slice() else {
        return usage("usage: reede deploy <dir> --image I --cmd \"...\" [--env K=V]...");
    };
    let (Some(image), Some(cmd)) = (p.one("--image"), p.one("--cmd")) else {
        return usage("deploy needs --image and --cmd");
    };
    if cmd.len() > MAX_ENV_VALUE || cmd.contains(['\n', '\0']) {
        return usage(format!(
            "--cmd must be one line of at most {MAX_ENV_VALUE} bytes (put longer scripts in <dir>)"
        ));
    }
    let mut env = env_map(&p)?;
    if env.insert("REEDE_DEPLOY_CMD".into(), cmd.into()).is_some() {
        return usage("REEDE_DEPLOY_CMD is reserved by deploy");
    }
    let tar = pack_dir(Path::new(dir), MAX_UPLOAD).map_err(|e| (EXIT_CONFIG, e))?;
    // The command is the sandbox's MAIN process: no exec timeout, exempt from idle pause. It
    // waits for the marker so it starts only after the directory is in place.
    let v = api
        .json(
            Method::POST,
            BASE,
            Some(json!({"image": image, "env": env, "cmd": ["sh", "-c", DEPLOY_WRAPPER]})),
            T_CREATE,
        )
        .await?;
    let id = str_of(&v, "id")?.to_string();
    let started = async {
        let files = format!("{BASE}/{id}/files");
        api.send(
            Method::PUT,
            &files,
            &[("path", "/workspace"), ("tar", "1")],
            Some(tar),
            false,
            T_FILES,
            MAX_JSON,
        )
        .await?;
        api.send(
            Method::PUT,
            &files,
            &[("path", "/workspace/.reede-ready")],
            Some(b"ready\n".to_vec()),
            false,
            T_FILES,
            MAX_JSON,
        )
        .await
    }
    .await;
    match started {
        Ok(_) => {
            println!("{id}");
            eprintln!(
                "reede: running as the sandbox's main process; see `reede sandbox show {id}`"
            );
            Ok(EXIT_OK)
        }
        Err((c, m)) => {
            // Do not leave a half-deployed sandbox holding quota.
            let gone = api
                .json(Method::DELETE, &format!("{BASE}/{id}"), None, T_DELETE)
                .await
                .is_ok();
            let note = if gone {
                "the new sandbox was removed"
            } else {
                "the new sandbox could not be removed: reede sandbox rm <id>"
            };
            Err((c, format!("{m} ({note}; id {id})")))
        }
    }
}

/// Entry point: `args[1]` is `run`, `sandbox` or `deploy`. Returns the process exit code.
pub async fn main(args: &[String]) -> i32 {
    // Only what precedes the first `--` is ours: `-h` after it belongs to the remote command.
    let head: Vec<&str> = args[2..]
        .iter()
        .take_while(|a| *a != "--")
        .map(String::as_str)
        .collect();
    // `run` and an attached `exec` exit with the command's code, so every failure of the CLI
    // itself is 125 and cannot pass for it.
    let attached = args[1] == "run"
        || (args[1] == "sandbox"
            && args.get(2).map(String::as_str) == Some("exec")
            && !head.contains(&"--detach"));
    let go = async {
        let bare = args[1] == "sandbox" && head.is_empty();
        if bare || head.iter().any(|a| *a == "-h" || *a == "--help") {
            println!("{SANDBOX_USAGE}");
            return Ok(EXIT_OK);
        }
        let api = Api::new(
            std::env::var(ENV_API_URL).ok(),
            std::env::var(ENV_API_KEY).ok(),
        )?;
        match args[1].as_str() {
            "run" => run_once(&api, args).await,
            "sandbox" => sandbox(&api, args).await,
            _ => deploy(&api, args).await,
        }
    };
    match go.await {
        Ok(code) => code,
        Err((code, msg)) => {
            eprintln!("reede: {msg}");
            if attached {
                EXIT_CLI_FAILED
            } else {
                code
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("reede-sbx-{tag}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn pack_then_unpack_round_trips_with_root_owner() {
        let src = tmp("src");
        fs::create_dir_all(src.join("a/b")).unwrap();
        fs::write(src.join("a/b/f.txt"), b"hello").unwrap();
        fs::write(src.join("top"), b"x").unwrap();
        let tar = pack_dir(&src, MAX_UPLOAD).unwrap();
        // uid and gid fields of the first header are zero.
        assert_eq!(&tar[108..115], b"0000000");
        assert_eq!(&tar[116..123], b"0000000");
        let dst = tmp("dst");
        assert_eq!(unpack(&tar, &dst).unwrap(), 4);
        assert_eq!(fs::read(dst.join("a/b/f.txt")).unwrap(), b"hello");
    }

    #[test]
    fn long_names_use_the_prefix_field() {
        let name = format!("{}/{}", "d".repeat(90), "f".repeat(60));
        let h = header(&name, 0, 0o644, false).unwrap();
        assert!(h[345] != 0);
        let mut tar = h.to_vec();
        tar.extend_from_slice(&[0u8; 1024]);
        let dst = tmp("long");
        assert_eq!(unpack(&tar, &dst).unwrap(), 1);
        assert!(dst.join(&name).is_file());
    }

    #[test]
    fn names_that_escape_are_refused_both_ways() {
        for bad in ["../x", "/abs", "a/../b", "a//b", ""] {
            assert!(safe_name(bad).is_err(), "{bad:?}");
        }
        assert!(safe_name("a/b.txt").is_ok());
        // A hostile archive with `..` is refused on unpack, and nothing is written.
        let mut h = header("ok", 0, 0o644, false).unwrap();
        h[..2].fill(0);
        h[..5].copy_from_slice(b"../up");
        h[148..156].fill(b' ');
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        let mut tar = h.to_vec();
        tar.extend_from_slice(&[0u8; 1024]);
        let dst = tmp("evil");
        assert!(unpack(&tar, &dst).is_err());
    }

    #[test]
    fn size_is_checked_before_a_file_is_read() {
        let src = tmp("cap");
        fs::write(src.join("big"), vec![0u8; 3 * 1024 * 1024]).unwrap();
        let e = pack_dir(&src, 1024 * 1024).unwrap_err();
        assert!(e.contains("exceeds"), "{e}");
        // Both directions: the same tree fits under a larger cap.
        assert!(pack_dir(&src, 4 * 1024 * 1024).is_ok());
        // A tree that just fits the cap exactly is accepted, one byte under is not.
        let exact = 512 + 3 * 1024 * 1024 + 1024;
        assert!(pack_dir(&src, exact).is_ok());
        assert!(pack_dir(&src, exact - 1).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_refused_when_packing() {
        let src = tmp("sym");
        std::os::unix::fs::symlink("/etc/passwd", src.join("l")).unwrap();
        assert!(pack_dir(&src, MAX_UPLOAD).unwrap_err().contains("symlink"));
    }

    #[test]
    fn parse_splits_the_command_at_double_dash() {
        let a: Vec<String> = ["img", "--env", "A=b", "--", "echo", "--env", "x"]
            .map(String::from)
            .to_vec();
        let p = parse(&a, &["--env"], &[]).unwrap();
        assert_eq!(p.pos, ["img"]);
        assert_eq!(p.cmd, ["echo", "--env", "x"]);
        assert_eq!(env_map(&p).unwrap()["A"], "b");
        assert!(parse(&["--bogus".to_string()], &[], &[]).is_err());
    }
}
