//! `reede-exec-agent`: runs inside a BYOA sandbox as the child of podman's init and serves the
//! host's exec and file requests (see `reede::host::agent`). Started by reede-host as the
//! container entrypoint:
//!
//!   reede-exec-agent --listen <ip>:<port> --peer <gateway-ip>|auto --token-file <path> [-- cmd...]
//!
//! `--peer auto` serves only the `.1` of the /24 a connection arrives on (see `Agent`), so the
//! agent keeps working after a memory fork moves its sandbox to a new network.
//!
//! The token is read from the file (a read-only bind mount); it is never taken from argv or env.

use std::net::{IpAddr, SocketAddr};

fn die(msg: &str) -> ! {
    eprintln!("reede-exec-agent: {msg}");
    std::process::exit(2);
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let mut args = std::env::args().skip(1);
    let (mut listen, mut peer, mut token_file, mut main_cmd) = (None, None, None, Vec::new());
    while let Some(a) = args.next() {
        match a.as_str() {
            "--listen" => listen = args.next(),
            "--peer" => peer = args.next(),
            "--token-file" => token_file = args.next(),
            "--" => {
                main_cmd = args.by_ref().collect();
                break;
            }
            other => die(&format!("unknown argument {other}")),
        }
    }
    let listen: SocketAddr = listen
        .and_then(|l| l.parse().ok())
        .unwrap_or_else(|| die("--listen <ip:port> is required"));
    let peer: Option<IpAddr> = match peer.as_deref() {
        Some("auto") => None,
        p => Some(
            p.and_then(|p| p.parse().ok())
                .unwrap_or_else(|| die("--peer <ip>|auto is required")),
        ),
    };
    let token = token_file
        .and_then(|f| std::fs::read_to_string(f).ok())
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| die("--token-file must name a readable, non-empty file"));
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .unwrap_or_else(|e| die(&format!("bind {listen}: {e}")));
    let agent = reede::host::agent::Agent::new(&token, peer, "/workspace".into(), true);
    drop(token);
    if !main_cmd.is_empty() {
        if let Err((_, e)) = agent.start_main(main_cmd) {
            die(&e);
        }
    }
    agent.serve(listener).await;
}
