//! The sandbox: run commands in a gVisor container that reaches the network only through Reede's
//! egress proxy, and check that this host really enforces it.
//!
//! Needs a host prepared as in docs/sandbox.md, and root (the proxy answers DNS on port 53):
//!
//! ```text
//! docker pull alpine:3.20
//! cargo build --example sandbox && sudo target/debug/examples/sandbox
//! ```
//!
//! Exits 1 when a check has another outcome than it should. It connects to example.com, or to the
//! host named as the first argument. With `--local` it leaves out the two checks that try to reach
//! the internet.

use reede::isolation::{
    isolation_backend_from_config, IsolationBackend, SandboxCommand, SandboxId,
};
use reede::{DerivedPolicy, Task};
use std::process::exit;
use uuid::Uuid;

/// Ask the proxy for a tunnel, the way an HTTPS client does, and print its answer.
const CONNECT: &str = r#"
proxy=${HTTPS_PROXY#http://}
printf "CONNECT $1:443 HTTP/1.1\r\nHost: $1:443\r\n\r\n" | nc -w 10 "${proxy%:*}" "${proxy#*:}" | head -n 1
"#;

/// How the root filesystem is mounted: `ro` or `rw`.
const ROOT_MOUNT: &str = "awk '$2 == \"/\" { split($4, o, \",\"); print o[1] }' /proc/mounts";

/// Try a connection that does not go through the proxy.
const DIRECT: &str = "nc -w 5 1.1.1.1 443 </dev/null && echo connected || echo blocked";

/// Run a shell script in the sandbox and return everything it printed.
async fn sh(backend: &dyn IsolationBackend, id: SandboxId, script: &str, arg: &str) -> String {
    let args = ["-c", script, "sh", arg].map(String::from).to_vec();
    let command = SandboxCommand::new("sh").with_args(args);
    match backend.exec_in_sandbox(id, command).await {
        Ok(out) => format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        ),
        Err(error) => error.to_string(),
    }
}

#[tokio::main]
async fn main() {
    let arg = std::env::args().nth(1).unwrap_or("example.com".into());
    let local = arg == "--local";
    let policy = DerivedPolicy::default().with_egress_allowlist(vec![arg.clone()]);
    // Production settings: nothing but gVisor is accepted.
    let backend = isolation_backend_from_config("production", "gvisor").expect("a valid setup");
    let task = Task::new(Uuid::new_v4(), "tenant-example", "example-agent", 10.0);
    let id = match backend.create_sandbox(&task, &policy).await {
        Ok(id) => id,
        Err(error) => {
            eprintln!("FAIL: no sandbox: {error}\nIs the host prepared as in docs/sandbox.md?");
            exit(1);
        }
    };

    let mut checks = vec![
        (
            "runs on the gVisor kernel",
            "cat /proc/version",
            "",
            "gvisor",
        ),
        ("runs without root", "id -u", "", "65534"),
        ("has a read-only image", ROOT_MOUNT, "", "ro"),
        (
            "is refused other hosts",
            CONNECT,
            "attacker.example.org",
            " 403 ",
        ),
    ];
    if !local {
        checks.push(("reaches an allowed host", CONNECT, &arg, " 200 "));
        checks.push(("has no way around the proxy", DIRECT, "", "blocked"));
    }
    let mut failed = 0;
    for (label, script, arg, expected) in checks {
        let output = sh(&*backend, id, script, arg).await;
        let ok = output.contains(expected);
        failed += u32::from(!ok);
        println!("  {}  {label}: {output}", if ok { "OK  " } else { "FAIL" });
    }

    if let Err(error) = backend.destroy_sandbox(id).await {
        eprintln!("  FAIL  clean up: {error}");
        failed += 1;
    }
    if failed > 0 {
        eprintln!("\nFAIL: this host does not enforce the sandbox ({failed} checks)");
        exit(1);
    }
    println!("\nOK: the sandbox holds on this host.");
}
