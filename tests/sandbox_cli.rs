//! The managed-BYOA verbs of the real `reede` binary against a stub API on 127.0.0.1.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use serde_json::Value;

const KEY: &str = "stub-sandbox-key-0003";

#[derive(Debug, Clone)]
struct Req {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct Stub {
    url: String,
    got: Arc<Mutex<Vec<Req>>>,
    stop: Arc<AtomicBool>,
}

impl Drop for Stub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// Answers requests in order with `(status, content_type, body)`; extra requests get 500.
fn stub(script: Vec<(u16, &'static str, Vec<u8>)>) -> Stub {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    let got = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let (g, s) = (got.clone(), stop.clone());
    std::thread::spawn(move || {
        let mut script = script.into_iter();
        while !s.load(Ordering::SeqCst) {
            let Ok((stream, _)) = l.accept() else {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut r = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            let mut it = line.split_whitespace();
            let (method, target) = (it.next().unwrap().to_owned(), it.next().unwrap().to_owned());
            let mut headers = HashMap::new();
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                let h = h.trim_end();
                if h.is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    headers.insert(k.to_ascii_lowercase(), v.trim().to_owned());
                }
            }
            let n: usize = headers
                .get("content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let mut body = vec![0; n];
            r.read_exact(&mut body).unwrap();
            g.lock().unwrap().push(Req {
                method,
                target,
                headers,
                body,
            });
            let (st, ct, b) = script
                .next()
                .unwrap_or((500, "text/plain", b"unscripted".to_vec()));
            let mut out = stream;
            let head = format!(
                "HTTP/1.1 {st} X\r\ncontent-type: {ct}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                b.len()
            );
            out.write_all(head.as_bytes()).ok();
            out.write_all(&b).ok();
        }
    });
    Stub { url, got, stop }
}

fn js(s: &str) -> (u16, &'static str, Vec<u8>) {
    (200, "application/json", s.as_bytes().to_vec())
}

fn reede(url: Option<&str>, key: Option<&str>, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_reede"));
    c.args(args)
        .env_remove("TECTIC_API_URL")
        .env_remove("TECTIC_API_KEY");
    for p in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        c.env_remove(p);
    }
    c.env("NO_PROXY", "*");
    if let Some(u) = url {
        c.env("TECTIC_API_URL", u);
    }
    if let Some(k) = key {
        c.env("TECTIC_API_KEY", k);
    }
    c.output().unwrap()
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}
fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("reede-sbxit-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn field(tar: &[u8], a: usize, b: usize) -> String {
    String::from_utf8_lossy(&tar[a..b])
        .trim_end_matches('\0')
        .to_owned()
}

#[test]
fn missing_key_refuses_before_any_request() {
    let s = stub(vec![]);
    let o = reede(Some(&s.url), None, &["sandbox", "ls"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(err(&o).contains("TECTIC_API_KEY"));
    assert!(s.got.lock().unwrap().is_empty());
    // run and attached exec: a missing key is 125, never 2 (the command's code space).
    assert_eq!(
        reede(Some(&s.url), None, &["run", "img", "--", "x"])
            .status
            .code(),
        Some(125)
    );
    let o = reede(Some(&s.url), None, &["sandbox", "exec", "abc", "--", "x"]);
    assert_eq!(o.status.code(), Some(125));
    assert!(s.got.lock().unwrap().is_empty());
}

#[test]
fn run_sends_tar_and_maps_exit_code_and_denials() {
    let d = scratch("run");
    let f = d.join("job.sh");
    std::fs::write(&f, "echo hi").unwrap();
    let s = stub(vec![js(
        r#"{"exit_code":7,"stdout":"OUT","stderr":"ERR","egress_denials":[{"host":"evil.test","kind":"connect"}],"timed_out":false}"#,
    )]);
    let f = f.to_str().unwrap();
    // Relative path so the archive name is relative: run from the scratch dir.
    let mut c = Command::new(env!("CARGO_BIN_EXE_reede"));
    c.current_dir(&d)
        .env("NO_PROXY", "*")
        .env("TECTIC_API_URL", &s.url)
        .env("TECTIC_API_KEY", KEY)
        .args([
            "run",
            "alpine:3",
            "--env",
            "A=b",
            "--file",
            "job.sh",
            "--timeout",
            "30",
            "--",
            "sh",
            "job.sh",
        ]);
    let o = c.output().unwrap();
    let _ = f;
    assert_eq!(o.status.code(), Some(7), "{}", err(&o));
    assert_eq!(out(&o), "OUT");
    assert!(err(&o).contains("ERR") && err(&o).contains("evil.test"));
    let got = s.got.lock().unwrap();
    let r = &got[0];
    assert_eq!(
        (r.method.as_str(), r.target.as_str()),
        ("POST", "/api/v1/reede/byoa/runs")
    );
    assert_eq!(r.headers["authorization"], format!("Bearer {KEY}"));
    assert!(r.headers["user-agent"].starts_with("reede-cli/"));
    let b: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(b["image"], "alpine:3");
    assert_eq!(b["cmd"], serde_json::json!(["sh", "job.sh"]));
    assert_eq!(b["env"]["A"], "b");
    assert_eq!(b["timeout_s"], 30);
    let tar = base64::engine::general_purpose::STANDARD
        .decode(b["files_tar_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(field(&tar, 0, 100), "job.sh");
    assert_eq!(field(&tar, 108, 115), "0000000"); // uid 0
    assert_eq!(field(&tar, 116, 123), "0000000"); // gid 0
    assert_eq!(&tar[512..519], b"echo hi");
}

#[test]
fn run_refuses_escaping_and_absolute_file_names_without_a_request() {
    let s = stub(vec![]);
    for bad in ["../x", "/etc/passwd"] {
        let o = reede(
            Some(&s.url),
            Some(KEY),
            &["run", "img", "--file", bad, "--", "true"],
        );
        assert_eq!(o.status.code(), Some(125), "{bad}");
    }
    assert!(s.got.lock().unwrap().is_empty());
}

#[test]
fn run_timeout_is_124_and_clean_run_is_zero() {
    let s = stub(vec![
        js(r#"{"exit_code":0,"stdout":"","stderr":"","timed_out":true}"#),
        js(r#"{"exit_code":0,"stdout":"ok","stderr":"","timed_out":false}"#),
    ]);
    let o = reede(Some(&s.url), Some(KEY), &["run", "img", "--", "x"]);
    assert_eq!(o.status.code(), Some(124));
    let o = reede(Some(&s.url), Some(KEY), &["run", "img", "--", "x"]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(out(&o), "ok");
}

#[test]
fn http_errors_map_to_codes_and_never_echo_bodies() {
    let s = stub(vec![
        (
            500,
            "application/json",
            br#"{"error":"boom","stack":"LEAKED-STACK"}"#.to_vec(),
        ),
        (500, "text/plain", b"internal trace LEAKED-TRACE".to_vec()),
        (401, "application/json", br#"{"error":"no"}"#.to_vec()),
        (404, "application/json", br#"{"error":"gone"}"#.to_vec()),
        (
            503,
            "application/json",
            format!(r#"{{"error":"echo {KEY}"}}"#).into_bytes(),
        ),
    ]);
    let o = reede(Some(&s.url), Some(KEY), &["sandbox", "ls"]);
    assert_eq!(o.status.code(), Some(3));
    assert!(err(&o).contains("boom") && !err(&o).contains("LEAKED"));
    let o = reede(Some(&s.url), Some(KEY), &["sandbox", "ls"]);
    assert_eq!(o.status.code(), Some(3));
    assert!(!err(&o).contains("LEAKED"));
    assert_eq!(
        reede(Some(&s.url), Some(KEY), &["sandbox", "ls"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        reede(Some(&s.url), Some(KEY), &["sandbox", "show", "abc"])
            .status
            .code(),
        Some(1)
    );
    let o = reede(Some(&s.url), Some(KEY), &["sandbox", "ls"]);
    assert!(!err(&o).contains(KEY));
}

#[test]
fn sandbox_lifecycle_verbs_hit_the_right_routes() {
    let s = stub(vec![
        js(r#"{"id":"abc123","state":"running"}"#),
        js(r#"{"exit_code":3,"stdout":"o","stderr":"","truncated":false}"#),
        js(r#"{"exec_id":"ex9"}"#),
        js(r#"{"state":"running"}"#),
        js(r#"{"id":"abc123","state":"paused"}"#),
        js(r#"{"id":"new77","state":"running"}"#),
        js(r#"[{"at":"t","host":"h.test","kind":"connect"}]"#),
        (204, "text/plain", vec![]),
    ]);
    let (u, k) = (Some(s.url.as_str()), Some(KEY));
    let o = reede(u, k, &["sandbox", "create", "img", "--env", "X=1"]);
    assert_eq!(out(&o).trim(), "abc123");
    let o = reede(
        u,
        k,
        &[
            "sandbox",
            "exec",
            "abc123",
            "--timeout",
            "5",
            "--",
            "ls",
            "-l",
        ],
    );
    assert_eq!(o.status.code(), Some(3));
    let o = reede(
        u,
        k,
        &["sandbox", "exec", "abc123", "--detach", "--", "sleep", "9"],
    );
    assert_eq!(out(&o).trim(), "ex9");
    assert_eq!(
        reede(u, k, &["sandbox", "status", "abc123", "ex9"])
            .status
            .code(),
        Some(0)
    );
    assert!(out(&reede(u, k, &["sandbox", "pause", "abc123"])).contains("paused"));
    assert_eq!(
        out(&reede(u, k, &["sandbox", "fork", "abc123"])).trim(),
        "new77"
    );
    assert!(err(&reede(u, k, &["sandbox", "denials", "abc123"])).contains("h.test"));
    assert!(out(&reede(u, k, &["sandbox", "rm", "abc123"])).contains("removed"));
    let got = s.got.lock().unwrap();
    let routes: Vec<_> = got
        .iter()
        .map(|r| format!("{} {}", r.method, r.target))
        .collect();
    let b = "/api/v1/reede/byoa/sandboxes";
    assert_eq!(
        routes,
        [
            format!("POST {b}"),
            format!("POST {b}/abc123/exec"),
            format!("POST {b}/abc123/exec"),
            format!("GET {b}/abc123/execs/ex9"),
            format!("POST {b}/abc123/pause"),
            format!("POST {b}/abc123/fork"),
            format!("GET {b}/abc123/egress-denials"),
            format!("DELETE {b}/abc123"),
        ]
    );
    let e1: Value = serde_json::from_slice(&got[1].body).unwrap();
    assert_eq!(
        (e1["detach"].clone(), e1["timeout_s"].clone()),
        (false.into(), 5.into())
    );
    let e2: Value = serde_json::from_slice(&got[2].body).unwrap();
    assert_eq!(e2["detach"], true);
}

#[test]
fn bad_ids_never_reach_the_network() {
    let s = stub(vec![]);
    let o = reede(Some(&s.url), Some(KEY), &["sandbox", "rm", "../x"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(s.got.lock().unwrap().is_empty());
}

#[test]
fn cp_uploads_files_and_directories_and_downloads() {
    let d = scratch("cp");
    std::fs::write(d.join("f.txt"), "data").unwrap();
    std::fs::create_dir_all(d.join("dir")).unwrap();
    std::fs::write(d.join("dir/g"), "g").unwrap();
    let s = stub(vec![
        (204, "text/plain", vec![]),
        (204, "text/plain", vec![]),
        (200, "application/octet-stream", b"remote bytes".to_vec()),
    ]);
    let (u, k) = (Some(s.url.as_str()), Some(KEY));
    let f = d.join("f.txt");
    let o = reede(
        u,
        k,
        &[
            "sandbox",
            "cp",
            f.to_str().unwrap(),
            "abc123:/workspace/f.txt",
        ],
    );
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    let dir = d.join("dir");
    let o = reede(
        u,
        k,
        &[
            "sandbox",
            "cp",
            dir.to_str().unwrap(),
            "abc123:/workspace/d",
        ],
    );
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    let dl = d.join("down.bin");
    let o = reede(
        u,
        k,
        &["sandbox", "cp", "abc123:/workspace/x", dl.to_str().unwrap()],
    );
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    assert_eq!(std::fs::read(&dl).unwrap(), b"remote bytes");
    let got = s.got.lock().unwrap();
    assert_eq!(got[0].method, "PUT");
    assert!(
        got[0].target.contains("path=%2Fworkspace%2Ff.txt") && !got[0].target.contains("tar=1")
    );
    assert_eq!(got[0].body, b"data");
    assert!(got[1].target.contains("tar=1"));
    assert_eq!(field(&got[1].body, 0, 100), "g");
    assert_eq!(got[2].method, "GET");
}

#[test]
fn deploy_runs_the_command_as_the_main_process_then_writes_the_marker() {
    let d = scratch("deploy");
    std::fs::write(d.join("app.py"), "print(1)").unwrap();
    let s = stub(vec![
        js(r#"{"id":"sb1","state":"running"}"#),
        (204, "text/plain", vec![]),
        (204, "text/plain", vec![]),
    ]);
    let o = reede(
        Some(&s.url),
        Some(KEY),
        &[
            "deploy",
            d.to_str().unwrap(),
            "--image",
            "py:3",
            "--cmd",
            "python app.py",
            "--env",
            "Q=1",
        ],
    );
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    assert_eq!(out(&o).trim(), "sb1");
    let got = s.got.lock().unwrap();
    let b = "/api/v1/reede/byoa/sandboxes";
    // create: main cmd + env, no exec (an exec would die at core's 3600 s clamp).
    assert_eq!(
        (got[0].method.as_str(), got[0].target.as_str()),
        ("POST", b)
    );
    let c: Value = serde_json::from_slice(&got[0].body).unwrap();
    assert_eq!(c["env"]["REEDE_DEPLOY_CMD"], "python app.py");
    assert_eq!(c["env"]["Q"], "1");
    assert_eq!(c["cmd"][0], "sh");
    let script = c["cmd"][2].as_str().unwrap();
    assert!(script.contains(".reede-ready") && script.contains("exec sh -c \"$REEDE_DEPLOY_CMD\""));
    // upload, THEN the marker.
    assert!(got[1].target.contains("path=%2Fworkspace") && got[1].target.contains("tar=1"));
    assert_eq!(field(&got[1].body, 0, 100), "app.py");
    assert!(got[2].target.contains("reede-ready") && !got[2].target.contains("tar=1"));
    assert_eq!(got.len(), 3);
    assert!(got.iter().all(|r| !r.target.ends_with("/exec")));
}

#[test]
fn deploy_refuses_a_command_core_would_reject_and_a_reserved_env() {
    let d = scratch("deploybad");
    std::fs::write(d.join("a"), "a").unwrap();
    let s = stub(vec![]);
    let dir = d.to_str().unwrap();
    for args in [
        vec!["deploy", dir, "--image", "i", "--cmd", "a\nb"],
        vec![
            "deploy",
            dir,
            "--image",
            "i",
            "--cmd",
            "c",
            "--env",
            "REEDE_DEPLOY_CMD=x",
        ],
    ] {
        assert_eq!(reede(Some(&s.url), Some(KEY), &args).status.code(), Some(2));
    }
    assert!(s.got.lock().unwrap().is_empty());
}

#[test]
fn deploy_removes_the_sandbox_when_the_upload_fails() {
    let d = scratch("deployfail");
    std::fs::write(d.join("a"), "a").unwrap();
    let s = stub(vec![
        js(r#"{"id":"sb2"}"#),
        (400, "application/json", br#"{"error":"bad tar"}"#.to_vec()),
        (204, "text/plain", vec![]),
    ]);
    let o = reede(
        Some(&s.url),
        Some(KEY),
        &["deploy", d.to_str().unwrap(), "--image", "i", "--cmd", "c"],
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("bad tar"));
    assert_eq!(s.got.lock().unwrap()[2].method, "DELETE");
}

#[test]
fn help_is_recognised_only_before_the_double_dash() {
    let s = stub(vec![js(r#"{"exit_code":0,"stdout":"x","stderr":""}"#)]);
    // `-h` after `--` is the remote command's argument: a request is made, no help printed.
    let o = reede(Some(&s.url), Some(KEY), &["run", "img", "--", "ls", "-h"]);
    assert_eq!(o.status.code(), Some(0), "{}", err(&o));
    assert!(!out(&o).contains("reede sandbox create"));
    let got = s.got.lock().unwrap();
    let b: Value = serde_json::from_slice(&got[0].body).unwrap();
    assert_eq!(b["cmd"], serde_json::json!(["ls", "-h"]));
    drop(got);
    // Before `--` it is help, with no key needed.
    let o = reede(None, None, &["run", "--help"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(out(&o).contains("reede sandbox create"));
}

#[test]
fn cli_failures_of_run_and_attached_exec_are_125_never_2() {
    let s = stub(vec![(
        401,
        "application/json",
        br#"{"error":"no"}"#.to_vec(),
    )]);
    let (u, k) = (Some(s.url.as_str()), Some(KEY));
    assert_eq!(reede(u, k, &["run", "img"]).status.code(), Some(125)); // usage
    assert_eq!(
        reede(u, k, &["run", "img", "--timeout", "9999", "--", "x"])
            .status
            .code(),
        Some(125)
    );
    assert_eq!(
        reede(Some("ftp://x"), k, &["run", "img", "--", "x"])
            .status
            .code(),
        Some(125)
    );
    assert_eq!(
        reede(
            u,
            k,
            &["sandbox", "exec", "abc", "--timeout", "3601", "--", "x"]
        )
        .status
        .code(),
        Some(125)
    );
    assert_eq!(
        reede(Some("http://127.0.0.1:1"), k, &["run", "img", "--", "x"])
            .status
            .code(),
        Some(125)
    ); // transport
    assert_eq!(
        reede(u, k, &["run", "img", "--", "x"]).status.code(),
        Some(125)
    ); // 401
       // A detached exec is not the command's code space: usage stays 2.
    assert_eq!(
        reede(u, k, &["sandbox", "exec", "abc", "--detach"])
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn run_refuses_an_archive_over_the_cap_before_any_request() {
    let d = scratch("bigrun");
    std::fs::write(d.join("big.bin"), vec![1u8; 6 * 1024 * 1024]).unwrap();
    let s = stub(vec![]);
    let o = Command::new(env!("CARGO_BIN_EXE_reede"))
        .current_dir(&d)
        .env("NO_PROXY", "*")
        .env("TECTIC_API_URL", &s.url)
        .env("TECTIC_API_KEY", KEY)
        .args(["run", "img", "--file", "big.bin", "--", "x"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(125));
    assert!(err(&o).contains("exceeds"));
    assert!(s.got.lock().unwrap().is_empty());
}

#[test]
fn oversized_downloads_are_refused_by_content_length() {
    let d = scratch("bigdl");
    let s = stub(vec![(
        200,
        "application/octet-stream",
        vec![0u8; 65 * 1024 * 1024],
    )]);
    let dl = d.join("x");
    let o = reede(
        Some(&s.url),
        Some(KEY),
        &["sandbox", "cp", "abc:/workspace/x", dl.to_str().unwrap()],
    );
    assert_eq!(o.status.code(), Some(3));
    assert!(err(&o).contains("too large"));
    assert!(!dl.exists());
}

#[test]
fn ls_formats_epoch_ms_and_shows_reason_and_error_strings_lose_control_chars() {
    let s = stub(vec![
        js(
            r#"[{"id":"a1","state":"stopped","image":"i","created_at":1000,"last_active_at":2000,"reason":"idle"}]"#,
        ),
        (
            400,
            "application/json",
            "{\"error\":\"\\u001b[31mred\\u0007\"}".as_bytes().to_vec(),
        ),
    ]);
    let o = reede(Some(&s.url), Some(KEY), &["sandbox", "ls"]);
    let t = out(&o);
    assert!(
        t.contains("1970-01-01T00:00:01Z") && t.contains("1970-01-01T00:00:02Z"),
        "{t}"
    );
    assert!(t.contains("reason: idle"));
    let o = reede(Some(&s.url), Some(KEY), &["sandbox", "ls"]);
    assert!(!err(&o).contains('\x1b') && !err(&o).contains('\x07'));
    assert!(err(&o).contains("red"));
}

#[test]
fn cp_to_a_directory_target_keeps_the_basename() {
    let d = scratch("cpbase");
    std::fs::write(d.join("f.txt"), "d").unwrap();
    let s = stub(vec![
        (204, "text/plain", vec![]),
        (204, "text/plain", vec![]),
    ]);
    let f = d.join("f.txt");
    let f = f.to_str().unwrap();
    assert_eq!(
        reede(
            Some(&s.url),
            Some(KEY),
            &["sandbox", "cp", f, "abc:/workspace"]
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        reede(
            Some(&s.url),
            Some(KEY),
            &["sandbox", "cp", f, "abc:/workspace/sub/"]
        )
        .status
        .code(),
        Some(0)
    );
    let got = s.got.lock().unwrap();
    assert!(
        got[0].target.contains("path=%2Fworkspace%2Ff.txt"),
        "{}",
        got[0].target
    );
    assert!(
        got[1].target.contains("path=%2Fworkspace%2Fsub%2Ff.txt"),
        "{}",
        got[1].target
    );
}

#[test]
fn plain_http_to_a_remote_host_warns_but_loopback_does_not() {
    let s = stub(vec![js("[]")]);
    let o = reede(Some(&s.url), Some(KEY), &["sandbox", "ls"]);
    assert!(!err(&o).contains("warning"));
    // The name does not resolve, so only the warning is asserted, not the exit code.
    let o = reede(
        Some("http://example.invalid"),
        Some(KEY),
        &["sandbox", "ls"],
    );
    assert!(err(&o).contains("plain http"));
}

#[test]
fn old_manifest_deploy_still_routes_to_the_validator() {
    let o = reede(None, None, &["deploy", "--manifest", "/nonexistent.toml"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("Error reading manifest"));
}
