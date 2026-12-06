//! The sandbox registry: one JSON file, rewritten atomically (tmp + rename), mode 0600.
//! Secrets (sandbox env) are never stored here: a stopped container keeps its own env, and a
//! claimed pool sandbox's env lives only in memory (see `Record::claimed_env`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Running,
    Paused,
    Stopped,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub id: String,
    pub tenant: String,
    pub image: String,
    pub state: State,
    pub created_ms: u64,
    pub last_active_ms: u64,
    /// When the sandbox entered `paused`; drives the 24 h auto-stop.
    pub paused_ms: Option<u64>,
    pub idle_pause_s: u64,
    pub egress_allow: Vec<String>,
    pub cpu: f64,
    pub memory_mb: u64,
    pub disk_mb: u64,
    pub cmd: Option<Vec<String>>,
    /// Third octet of the sandbox's /24 (`<prefix>.<octet>.0/24`).
    pub octet: u8,
    /// Why the host changed the state on its own (for example a disk quota stop).
    #[serde(default)]
    pub reason: Option<String>,
    /// The name base for the container, network, volume and token (`<prefix><slot>`) when it
    /// differs from `id`: a claimed pool sandbox keeps its pool name. Always go through
    /// `sandbox::base`, never build names from `id`.
    #[serde(default)]
    pub slot: Option<String>,
    /// An idle warm-pool member: no tenant, never listed, never visible through the API.
    #[serde(default)]
    pub pool: bool,
    /// The container runs the exec agent; execs and files go through it, not `podman exec`.
    #[serde(default)]
    pub agent: bool,
    /// Env was delivered through the agent (claimed pool sandbox), so it lives only in the
    /// agent's memory and this host process's memory, never in the container config or here.
    #[serde(default)]
    pub claimed_env: bool,
    /// Created with credential swap on, so its container config and env hold no key. A record
    /// without it (made before swap was turned on) still has the raw key in its container
    /// config: drain or re-create it (reconcile warns).
    #[serde(default)]
    pub cred_swap: bool,
    /// Under credential swap, a key came with the sandbox's env. Only then does a lost key (a
    /// host restart) block `start`.
    #[serde(default)]
    pub cred_key_given: bool,
    /// Made by a memory fork: its container config carries no env and no main cmd, so a cold
    /// start delivers both through the agent, like a claimed pool sandbox.
    #[serde(default)]
    pub mem_fork: bool,
    /// Running from a runsc restore that podman does not know about (podman says
    /// `initialized`): pause, resume and reconcile go to runsc. Cleared by a stop; the next
    /// start is an ordinary podman start.
    #[serde(default)]
    pub restored: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Store {
    #[serde(skip)]
    path: PathBuf,
    pub sandboxes: BTreeMap<String, Record>,
}

impl Store {
    /// Load `<dir>/registry.json`; a missing file is an empty registry, a corrupt one is an error
    /// (never silently start empty: that would orphan every volume).
    pub fn load(dir: &Path) -> Result<Store, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        let path = dir.join("registry.json");
        let mut store = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice::<Store>(&bytes)
                .map_err(|e| format!("corrupt registry {}: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Store::default(),
            Err(e) => return Err(format!("read {}: {e}", path.display())),
        };
        store.path = path;
        Ok(store)
    }

    pub fn save(&self) -> Result<(), String> {
        let tmp = self.path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("open {}: {e}", tmp.display()))?;
        f.write_all(&bytes).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &self.path).map_err(|e| format!("rename registry: {e}"))
    }
}
