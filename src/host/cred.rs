//! Credential gateway (credential swap): the guest never holds its API key.
//!
//! With `REEDE_HOST_CRED_SWAP=1` every sandbox gets a plain HTTP/1.1 listener on its own gateway
//! address (next to the egress proxy). The guest's SDKs point at it (`OPENAI_BASE_URL`,
//! `OTEL_EXPORTER_OTLP_ENDPOINT`, `TECTIC_MCP_URL`) with a dummy key; the gateway forwards each
//! request over TLS to ONE fixed upstream origin and adds `Authorization: Bearer <real key>`.
//! The real key lives only in this process's memory (`KeySlot`), never in the registry, the
//! container config, an env file or the agent's session env, so a memory fork of the guest or a
//! leak of its env carries no credential.
//!
//! Rules:
//! - only peers in the sandbox's own /24 (same foreign-peer rule as the egress proxy);
//! - origin-form targets only (`/path?query`): no absolute URI, no CONNECT, and the `Host`
//!   header is dropped, so the guest cannot choose the destination; the built URL is checked
//!   against the upstream's scheme, host and port before anything is sent;
//! - methods GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS only (else 405), and only the paths
//!   the guest needs, `/v1/...` and `/mcp/byoa[/...]`, checked after `..` resolution (else 404,
//!   upstream never contacted);
//! - the guest's `Authorization` and `Proxy-Authorization` are dropped and replaced;
//! - request bodies need a Content-Length and are capped at `MAX_BODY`; both directions stream
//!   (at most one `BODY_CHUNK` of a request body in memory per connection; SSE responses pass
//!   chunk by chunk), so a slow guest cannot make this process hold its bodies;
//! - 16 connections per sandbox and `TOTAL_CONNS` across all gateways; more are dropped;
//! - a response that carries the real key (headers or body, also split across chunks) is cut
//!   off, never relayed;
//! - no key in the slot (a host restart lost it, or an unclaimed pool member): 503, fail closed;
//! - redirects are returned to the guest, never followed.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::OwnedReadHalf;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;

/// The non-secret value the guest sees in place of its key (SDKs require a non-empty one).
pub const DUMMY_KEY: &str = "reede-credential-swap";
pub const MAX_BODY: usize = 8 * 1024 * 1024;
const MAX_HEAD: usize = 16 * 1024;
/// Per sandbox gateway.
const MAX_CONNS: usize = 16;
/// Across every gateway of this host: each connection holds a few small buffers.
pub const TOTAL_CONNS: usize = 256;
/// The most of a request body held in memory per connection at once.
const BODY_CHUNK: usize = 16 * 1024;
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
/// A request body that sends nothing for this long is ended.
const BODY_IDLE: Duration = Duration::from_secs(30);
/// Request headers never forwarded on top of `DROP_HEADERS`: compressed answers would hide the
/// key from the response scan, and ranges would let the guest pick which bytes are scanned.
const DROP_REQUEST: [&str; 3] = ["accept-encoding", "range", "if-range"];
const METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
const WARN_EVERY: Duration = Duration::from_secs(60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest wait for upstream headers (the guest's body streams within it), for one response
/// chunk, or for the guest to take one.
/// Reasoning models answer non-streaming calls slowly.
const IDLE: Duration = Duration::from_secs(600);
const UNAVAILABLE: &str = "credential unavailable; re-create or fork with fresh credentials";
/// Never forwarded either way (hop-by-hop, or the gateway's own business).
const DROP_HEADERS: [&str; 12] = [
    "host",
    "authorization",
    "proxy-authorization",
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "expect",
    "content-length",
];

/// The key one sandbox's gateway adds. Empty means every request gets 503.
#[derive(Default)]
pub struct KeySlot(Mutex<Option<String>>);

impl KeySlot {
    pub fn set(&self, key: Option<String>) {
        *self.0.lock().expect("key slot") = key;
    }
    pub fn get(&self) -> Option<String> {
        self.0.lock().expect("key slot").clone()
    }
}

/// The one origin every gateway forwards to, with its client.
pub struct Upstream {
    origin: url::Url,
    client: reqwest::Client,
    /// Host-wide connection cap, shared by every gateway that forwards here.
    total: Arc<Semaphore>,
}

impl Upstream {
    /// `origin` is `scheme://host[:port]` with no path, query or userinfo. `https` only unless
    /// `allow_http` (tests).
    pub fn new(origin: &str, allow_http: bool) -> Result<Upstream, String> {
        let u = url::Url::parse(origin).map_err(|e| format!("credential upstream: {e}"))?;
        let scheme_ok = u.scheme() == "https" || (allow_http && u.scheme() == "http");
        if !scheme_ok
            || u.host_str().is_none()
            || !u.username().is_empty()
            || u.password().is_some()
            || u.path() != "/"
            || u.query().is_some()
            || u.fragment().is_some()
        {
            return Err("credential upstream must be an https origin (no path or query)".into());
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(CONNECT_TIMEOUT)
            .build()
            .map_err(|e| format!("credential upstream client: {e}"))?;
        Ok(Upstream {
            origin: u,
            client,
            total: Arc::new(Semaphore::new(TOTAL_CONNS)),
        })
    }

    /// Tests: a smaller host-wide connection cap.
    #[cfg(test)]
    pub(super) fn with_total_conns(mut self, n: usize) -> Upstream {
        self.total = Arc::new(Semaphore::new(n));
        self
    }

    pub fn host(&self) -> &str {
        self.origin.host_str().unwrap_or("")
    }

    /// The upstream URL for an origin-form `target`, or None if it would leave the origin.
    /// The path is normalized here (`..`, `%2e%2e`), so `allowed_path` sees what is sent.
    fn url(&self, target: &str) -> Option<url::Url> {
        if !target.starts_with('/') || target.bytes().any(|b| b <= b' ' || b == 0x7f) {
            return None;
        }
        let base = self.origin.as_str().trim_end_matches('/');
        let u = url::Url::parse(&format!("{base}{target}")).ok()?;
        let same = u.scheme() == self.origin.scheme()
            && u.host_str() == self.origin.host_str()
            && u.port_or_known_default() == self.origin.port_or_known_default()
            && u.username().is_empty()
            && u.password().is_none();
        same.then_some(u)
    }
}

/// The paths a guest needs: the OpenAI-compatible API and OTLP under `/v1/`, and its MCP.
/// Encoded slashes and backslashes and `;` parameters are refused: the upstream could decode
/// them into a path this check never saw.
fn allowed_path(p: &str) -> bool {
    let l = p.to_ascii_lowercase();
    !(l.contains("%2f") || l.contains("%5c") || l.contains(';'))
        && (p.starts_with("/v1/") || p == "/mcp/byoa" || p.starts_with("/mcp/byoa/"))
}

/// Tests: free connection slots across all gateways.
#[cfg(test)]
impl Upstream {
    pub(super) fn free_conns(&self) -> usize {
        self.total.available_permits()
    }
}

/// Bind `addr:port` and serve peers of `addr`'s /24.
pub async fn start(
    addr: Ipv4Addr,
    port: u16,
    upstream: Arc<Upstream>,
    slot: Arc<KeySlot>,
) -> std::io::Result<JoinHandle<()>> {
    let listener = TcpListener::bind((addr, port)).await?;
    Ok(tokio::spawn(serve(listener, addr, upstream, slot)))
}

fn same_24(net: Ipv4Addr, peer: IpAddr) -> bool {
    match peer {
        IpAddr::V4(p) => u32::from(p) >> 8 == u32::from(net) >> 8,
        IpAddr::V6(_) => false,
    }
}

/// Accept loop. Aborting the task drops the listener and every connection it owns.
pub async fn serve(
    listener: TcpListener,
    net: Ipv4Addr,
    upstream: Arc<Upstream>,
    slot: Arc<KeySlot>,
) {
    let mut conns = tokio::task::JoinSet::new();
    let cap = Arc::new(Semaphore::new(MAX_CONNS));
    // Foreign peers are logged once a minute each, so a probing sandbox cannot flood the log.
    let mut warned: HashMap<IpAddr, Instant> = HashMap::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    if !same_24(net, peer.ip()) {
                        if warned.len() > 1024 {
                            warned.retain(|_, t| t.elapsed() < WARN_EVERY);
                            if warned.len() > 1024 {
                                warned.clear(); // many peers in one minute: forget, stay bounded
                            }
                        }
                        if warned.get(&peer.ip()).is_none_or(|t| t.elapsed() >= WARN_EVERY) {
                            tracing::warn!(peer = %peer.ip(), "credential gateway: foreign peer refused");
                            warned.insert(peer.ip(), Instant::now());
                        }
                        continue;
                    }
                    let Ok(mine) = cap.clone().try_acquire_owned() else { continue };
                    let Ok(all) = upstream.total.clone().try_acquire_owned() else { continue };
                    let (up, slot) = (upstream.clone(), slot.clone());
                    // Shared with the request body, which hyper may keep a moment longer.
                    let permits = Arc::new((mine, all));
                    conns.spawn(async move {
                        handle(stream, &up, &slot, permits).await;
                    });
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            },
            _ = conns.join_next(), if !conns.is_empty() => {}
        }
    }
}

async fn reply<W: AsyncWrite + Unpin>(s: &mut W, status: u16, msg: &str) {
    let body = serde_json::json!({ "error": msg }).to_string();
    let head = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = tokio::time::timeout(IDLE, async {
        let _ = s.write_all(head.as_bytes()).await;
        let _ = s.write_all(body.as_bytes()).await;
        let _ = s.shutdown().await;
    })
    .await;
}

struct Head {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    rest: Vec<u8>,
}

async fn read_head(s: &mut TcpStream) -> Result<Head, (u16, &'static str)> {
    let mut buf = Vec::new();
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
    let head = std::str::from_utf8(&buf[..end]).map_err(|_| (400, "headers not UTF-8"))?;
    let mut lines = head.split("\r\n");
    let mut rl = lines.next().unwrap_or("").split(' ');
    let (method, target) = (rl.next().unwrap_or(""), rl.next().unwrap_or(""));
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err((400, "bad method"));
    }
    if method == "CONNECT" || !target.starts_with('/') {
        return Err((400, "origin-form request target required"));
    }
    let mut headers = Vec::new();
    for l in lines {
        let (k, v) = l.split_once(':').ok_or((400, "malformed header"))?;
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }
    Ok(Head {
        method: method.to_string(),
        target: target.to_string(),
        headers,
        rest: buf[end + 4..].to_vec(),
    })
}

/// The guest's request body, read from its socket only as the upstream takes it: at most one
/// `BODY_CHUNK` of it is in memory per connection, never the whole body.
///
/// hyper keeps polling a request body after the response has come back (an upstream that
/// answers early, or the 504 path), so the body must end on its own: when the request handler
/// returns (`done` fires), and after `BODY_IDLE` without a read. Until it is dropped it holds the
/// connection permits.
struct GuestBody {
    /// Body bytes that arrived with the head.
    first: Vec<u8>,
    rd: OwnedReadHalf,
    /// Bytes still to send, `first` included.
    left: u64,
    buf: Vec<u8>,
    /// Fires when `handle` returns (its sender is dropped). `None` once seen.
    done: Option<oneshot::Receiver<()>>,
    idle: Pin<Box<tokio::time::Sleep>>,
    _permits: Arc<(OwnedSemaphorePermit, OwnedSemaphorePermit)>,
}

impl http_body::Body for GuestBody {
    type Data = bytes::Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<bytes::Bytes>, std::io::Error>>> {
        let this = self.get_mut();
        let ended = match this.done.as_mut() {
            Some(rx) => Pin::new(rx).poll(cx).is_ready(),
            None => true,
        };
        if ended {
            this.done = None;
            return Poll::Ready(Some(Err(std::io::Error::other("request ended"))));
        }
        if !this.first.is_empty() {
            let d = std::mem::take(&mut this.first);
            this.left -= d.len() as u64;
            return Poll::Ready(Some(Ok(http_body::Frame::data(bytes::Bytes::from(d)))));
        }
        if this.left == 0 {
            return Poll::Ready(None);
        }
        let want = this.buf.len().min(this.left as usize);
        let mut rb = tokio::io::ReadBuf::new(&mut this.buf[..want]);
        match Pin::new(&mut this.rd).poll_read(cx, &mut rb) {
            Poll::Pending => match this.idle.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(Some(Err(std::io::ErrorKind::TimedOut.into()))),
                Poll::Pending => Poll::Pending,
            },
            Poll::Ready(Err(e)) => Poll::Ready(Some(Err(e))),
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                if n == 0 {
                    return Poll::Ready(Some(Err(std::io::ErrorKind::UnexpectedEof.into())));
                }
                this.left -= n as u64;
                this.idle
                    .as_mut()
                    .reset(tokio::time::Instant::now() + BODY_IDLE);
                Poll::Ready(Some(Ok(http_body::Frame::data(
                    bytes::Bytes::copy_from_slice(&this.buf[..n]),
                ))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.left == 0
    }

    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(self.left)
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

async fn handle(
    mut s: TcpStream,
    up: &Upstream,
    slot: &KeySlot,
    permits: Arc<(OwnedSemaphorePermit, OwnedSemaphorePermit)>,
) {
    // Dropped on every return: ends a request body hyper is still polling.
    let (_alive, done) = oneshot::channel::<()>();
    let head = match tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut s)).await {
        Ok(Ok(h)) => h,
        Ok(Err((code, msg))) => return reply(&mut s, code, msg).await,
        Err(_) => return reply(&mut s, 408, "request timeout").await,
    };
    if !METHODS.contains(&head.method.as_str()) {
        return reply(&mut s, 405, "method not allowed").await;
    }
    let Some(url) = up.url(&head.target) else {
        return reply(&mut s, 400, "bad request target").await;
    };
    if !allowed_path(url.path()) {
        return reply(&mut s, 404, "not found").await;
    }
    let hdr = |k: &str| head.headers.iter().find(|(n, _)| n == k).map(|(_, v)| v);
    // shortcut: chunked request bodies are refused; the SDKs in use send Content-Length.
    if hdr("transfer-encoding").is_some() {
        return reply(&mut s, 411, "Content-Length required").await;
    }
    let lens: Vec<&String> = head
        .headers
        .iter()
        .filter(|(n, _)| n == "content-length")
        .map(|(_, v)| v)
        .collect();
    // One plain decimal only: a duplicate or a signed value could be read two ways.
    let len = match lens.as_slice() {
        [] => 0,
        [v] if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => match v.parse::<u64>() {
            Ok(n) => n,
            Err(_) => return reply(&mut s, 400, "bad content-length").await,
        },
        _ => return reply(&mut s, 400, "bad content-length").await,
    };
    if len > MAX_BODY as u64 {
        return reply(&mut s, 413, "body too large").await;
    }
    let Some(key) = slot.get() else {
        return reply(&mut s, 503, UNAVAILABLE).await;
    };
    let Ok(method) = reqwest::Method::from_bytes(head.method.as_bytes()) else {
        return reply(&mut s, 400, "bad method").await;
    };
    let mut headers = reqwest::header::HeaderMap::new();
    for (k, v) in &head.headers {
        if DROP_HEADERS.contains(&k.as_str()) || DROP_REQUEST.contains(&k.as_str()) {
            continue;
        }
        if let (Ok(n), Ok(v)) = (
            reqwest::header::HeaderName::from_bytes(k.as_bytes()),
            reqwest::header::HeaderValue::from_str(v),
        ) {
            headers.append(n, v);
        }
    }
    let Ok(mut auth) = reqwest::header::HeaderValue::from_str(&format!("Bearer {key}")) else {
        return reply(&mut s, 503, UNAVAILABLE).await;
    };
    auth.set_sensitive(true);
    headers.insert(reqwest::header::AUTHORIZATION, auth);
    if !headers.contains_key(reqwest::header::USER_AGENT) {
        // Cloudflare in front of the API refuses requests without a usable user agent.
        headers.insert(
            reqwest::header::USER_AGENT,
            reqwest::header::HeaderValue::from_static("reede-credential-gateway"),
        );
    }
    if hdr("expect").is_some_and(|v| v.eq_ignore_ascii_case("100-continue")) {
        let _ = s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
    }
    let mut first = head.rest;
    first.truncate(len as usize);
    let (rd, mut wr) = s.into_split();
    let mut req = up.client.request(method, url).headers(headers);
    if len > 0 {
        req = req
            .header(reqwest::header::CONTENT_LENGTH, len.to_string())
            .body(reqwest::Body::wrap(GuestBody {
                first,
                rd,
                left: len,
                buf: vec![0u8; BODY_CHUNK],
                done: Some(done),
                idle: Box::pin(tokio::time::sleep(BODY_IDLE)),
                // handle keeps its own clone: the response phase stays counted too.
                _permits: permits.clone(),
            }));
    }
    let mut resp = match tokio::time::timeout(IDLE, req.send()).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            // reqwest errors carry the URL, never the headers.
            tracing::warn!(error = %e, "credential gateway: upstream failed");
            return reply(&mut wr, 502, "upstream unreachable").await;
        }
        Err(_) => return reply(&mut wr, 504, "upstream timeout").await,
    };
    // The key scan below reads raw bytes; it cannot see through compression.
    if resp
        .headers()
        .get_all(reqwest::header::CONTENT_ENCODING)
        .iter()
        .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return reply(&mut wr, 502, "upstream response is encoded").await;
    }
    let st = resp.status();
    let mut out = format!(
        "HTTP/1.1 {} {}\r\n",
        st.as_u16(),
        st.canonical_reason().unwrap_or("X")
    );
    for (k, v) in resp.headers() {
        let k = k.as_str();
        if DROP_HEADERS.contains(&k) && k != "content-length" {
            continue;
        }
        if let Ok(v) = v.to_str() {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    out.push_str("Connection: close\r\n\r\n");
    let kb = key.as_bytes();
    if contains(out.as_bytes(), kb) {
        tracing::error!("credential gateway: upstream response headers carried the key; refused");
        return reply(&mut wr, 502, "upstream response refused").await;
    }
    if !matches!(
        tokio::time::timeout(IDLE, wr.write_all(out.as_bytes())).await,
        Ok(Ok(()))
    ) {
        return;
    }
    // Chunk by chunk: an SSE stream reaches the guest as the upstream sends it. The last
    // key-length-1 bytes are carried into the next check, so a key split across two chunks is
    // still caught (its first part may already be out; the whole key never is).
    let mut carry: Vec<u8> = Vec::new();
    loop {
        let chunk = match tokio::time::timeout(IDLE, resp.chunk()).await {
            Ok(Ok(Some(c))) => c,
            _ => break,
        };
        let mut probe = std::mem::take(&mut carry);
        probe.extend_from_slice(&chunk);
        if contains(&probe, kb) {
            tracing::error!("credential gateway: upstream response body carried the key; cut off");
            // An RST, not a FIN: the guest must not read the cut-off as a complete response.
            let _ = wr.as_ref().set_zero_linger();
            wr.forget();
            return;
        }
        let keep = probe.len().min(kb.len().saturating_sub(1));
        carry = probe.split_off(probe.len() - keep);
        if !matches!(
            tokio::time::timeout(IDLE, wr.write_all(&chunk)).await,
            Ok(Ok(()))
        ) {
            return;
        }
    }
    let _ = wr.shutdown().await;
}
