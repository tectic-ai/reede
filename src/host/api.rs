//! HTTP/JSON surface: auth, tenant header, routing and the request/response bodies.

use super::sandbox::{ExecOutcome, Host, HostErr};
use super::store::Record;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Deserialize)]
pub struct RunReq {
    pub run_id: String,
    pub image: String,
    pub cmd: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub egress_allow: Vec<String>,
    pub timeout_s: u64,
    #[serde(default)]
    pub files_tar_b64: Option<String>,
    #[serde(default)]
    pub cpu: Option<f64>,
    #[serde(default)]
    pub memory_mb: Option<u64>,
}

#[derive(Serialize)]
pub struct RunResp {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub duration_ms: u64,
    pub egress_denials: Vec<super::sandbox::Denial>,
    pub timed_out: bool,
}

#[derive(Deserialize)]
pub struct CreateReq {
    pub sandbox_id: String,
    pub image: String,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub egress_allow: Vec<String>,
    #[serde(default)]
    pub cpu: Option<f64>,
    #[serde(default)]
    pub memory_mb: Option<u64>,
    #[serde(default)]
    pub disk_mb: Option<u64>,
    #[serde(default)]
    pub idle_pause_s: Option<u64>,
    #[serde(default)]
    pub cmd: Option<Vec<String>>,
}

#[derive(Deserialize)]
pub struct ExecReq {
    pub cmd: Vec<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub timeout_s: u64,
    #[serde(default)]
    pub detach: bool,
}

#[derive(Serialize)]
pub struct ExecResp {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub duration_ms: u64,
    pub timed_out: bool,
}

#[derive(Deserialize)]
struct ForkReq {
    new_id: String,
    /// Required: the fork gets exactly this env (fresh credentials from core) and never
    /// inherits the source container's. A missing field is a 400 (body parse error).
    env: BTreeMap<String, String>,
    /// Also continue from a snapshot of the source's memory (`Host::fork`).
    #[serde(default)]
    memory: bool,
}

pub struct Req {
    pub method: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    /// Header names lower-cased.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub struct Resp {
    pub status: u16,
    pub ctype: &'static str,
    pub body: Vec<u8>,
    pub extra: Vec<(String, String)>,
}

fn json_resp(status: u16, v: serde_json::Value) -> Resp {
    Resp {
        status,
        ctype: "application/json",
        body: v.to_string().into_bytes(),
        extra: Vec::new(),
    }
}

fn err_resp(e: HostErr) -> Resp {
    json_resp(e.status(), json!({ "error": e.message() }))
}

fn record_json(r: &Record) -> serde_json::Value {
    json!({
        "id": r.id, "state": r.state, "image": r.image,
        "created_at": r.created_ms, "last_active_at": r.last_active_ms, "reason": r.reason,
    })
}

fn body<T: serde::de::DeserializeOwned>(req: &Req) -> Result<T, HostErr> {
    serde_json::from_slice(&req.body).map_err(|e| HostErr::Bad(format!("bad body: {e}")))
}

pub struct Api {
    pub host: Arc<Host>,
    token_digest: [u8; 32],
}

fn digest(s: &str) -> [u8; 32] {
    Sha256::digest(s.as_bytes()).into()
}

impl Api {
    pub fn new(host: Arc<Host>, token: &str) -> Api {
        Api {
            host,
            token_digest: digest(token),
        }
    }

    /// Bearer check on the header list alone, so the server can refuse before reading a body.
    pub fn authorized(&self, headers: &[(String, String)]) -> bool {
        let given = headers
            .iter()
            .find(|(k, _)| k == "authorization")
            .and_then(|(_, v)| v.strip_prefix("Bearer "))
            .unwrap_or("");
        // Compare digests so neither content nor length of the token leaks through timing.
        let d = digest(given);
        let mut diff = 0u8;
        for (a, b) in d.iter().zip(self.token_digest.iter()) {
            diff |= a ^ b;
        }
        diff == 0 && !given.is_empty()
    }

    pub async fn handle(&self, req: Req) -> Resp {
        let segs: Vec<&str> = req.path.trim_matches('/').split('/').collect();
        if !self.authorized(&req.headers) {
            return json_resp(401, json!({ "error": "unauthorized" }));
        }
        if req.method == "GET" && segs == ["v1", "health"] {
            return json_resp(200, self.host.health().await);
        }
        let tenant = match req.headers.iter().find(|(k, _)| k == "x-reede-tenant") {
            Some((_, t)) if !t.is_empty() && t.len() <= 128 => t.clone(),
            _ => return json_resp(400, json!({ "error": "X-Reede-Tenant required" })),
        };
        match self.route(&tenant, &segs, &req).await {
            Ok(r) => r,
            Err(e) => err_resp(e),
        }
    }

    async fn route(&self, t: &str, segs: &[&str], req: &Req) -> Result<Resp, HostErr> {
        let h = &self.host;
        let m = req.method.as_str();
        let q = |k: &str| {
            req.query
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.clone())
        };
        match (m, segs) {
            ("POST", ["v1", "runs"]) => {
                let r: RunReq = body(req)?;
                Ok(json_resp(200, json!(h.run_once(t, r).await?)))
            }
            ("POST", ["v1", "sandboxes"]) => {
                let r: CreateReq = body(req)?;
                let rec = h.create(t, r).await?;
                Ok(json_resp(
                    200,
                    json!({ "id": rec.id, "state": rec.state, "created_ms": rec.created_ms }),
                ))
            }
            ("GET", ["v1", "sandboxes"]) => {
                let list: Vec<_> = h.list(t).await.iter().map(record_json).collect();
                Ok(json_resp(200, json!(list)))
            }
            ("GET", ["v1", "sandboxes", id]) => {
                let (r, mem, disk) = h.detail(t, id).await?;
                let mut v = record_json(&r);
                v["mem_bytes"] = json!(mem);
                v["disk_bytes"] = json!(disk);
                Ok(json_resp(200, v))
            }
            ("DELETE", ["v1", "sandboxes", id]) => {
                h.delete(t, id).await?;
                Ok(Resp {
                    status: 204,
                    ctype: "application/json",
                    body: Vec::new(),
                    extra: Vec::new(),
                })
            }
            ("POST", ["v1", "sandboxes", id, "exec"]) => {
                let r: ExecReq = body(req)?;
                Ok(match h.exec(t, id, r).await? {
                    ExecOutcome::Done(d) => json_resp(200, json!(d)),
                    ExecOutcome::Detached(eid) => json_resp(200, json!({ "exec_id": eid })),
                })
            }
            ("GET", ["v1", "sandboxes", id, "execs", eid]) => {
                let (state, code, so, se) = h.exec_status(t, id, eid).await?;
                Ok(json_resp(
                    200,
                    json!({ "state": state, "exit_code": code, "stdout_tail": so, "stderr_tail": se }),
                ))
            }
            ("PUT", ["v1", "sandboxes", id, "files"]) => {
                let path = q("path").ok_or_else(|| HostErr::Bad("path required".into()))?;
                h.put_file(t, id, &path, q("tar").as_deref() == Some("1"), &req.body)
                    .await?;
                Ok(json_resp(200, json!({ "ok": true })))
            }
            ("GET", ["v1", "sandboxes", id, "files"]) => {
                let path = q("path").ok_or_else(|| HostErr::Bad("path required".into()))?;
                Ok(Resp {
                    status: 200,
                    ctype: "application/octet-stream",
                    body: h.get_file(t, id, &path).await?,
                    extra: Vec::new(),
                })
            }
            ("GET", ["v1", "sandboxes", id, "egress-denials"]) => {
                let d = h.denials(t, id).await?;
                Ok(json_resp(200, json!(d)))
            }
            ("POST", ["v1", "sandboxes", id, "fork"]) => {
                let r: ForkReq = body(req)?;
                let rec = h.fork(t, id, &r.new_id, r.env, r.memory).await?;
                Ok(json_resp(200, json!({ "id": rec.id, "state": rec.state })))
            }
            ("POST", ["v1", "sandboxes", id, action @ ("pause" | "resume" | "stop" | "start")]) => {
                let state = match *action {
                    "pause" => h.pause(t, id).await?,
                    "resume" => h.resume(t, id).await?,
                    "stop" => h.stop(t, id).await?,
                    _ => h.start(t, id).await?,
                };
                Ok(json_resp(200, json!({ "id": id, "state": state })))
            }
            _ => Err(HostErr::NotFound),
        }
    }
}
