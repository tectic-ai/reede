//! `reede serve`: a local OTLP/HTTP trace ingest that seals each span into a signed reede-v2
//! receipt. The "reported" tier: the receipt proves what the agent reported and when this
//! machine sealed it, not that the report is true. No trusted timestamp (no TSA) is attached.
//!
//! Layout under the output directory: `chain.json` (what `reede verify --chain` reads),
//! `spans/<seq>.json` (the sealed span, so a third party can recompute the summary),
//! `pubkey.hex`, `signing.key` (hex Ed25519 seed, mode 0600).
//!
//! Span summary (documented in docs/ingest.md): `payload_summary` = lowercase hex SHA-256 of the
//! canonical JSON of the span file: UTF-8, object keys sorted bytewise, no whitespace. Same
//! bytes as Python `json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`
//! for integer-free-of-exponent values (doubles with exponent forms may differ across languages;
//! the check recomputes from the stored file, so it is self-consistent).

mod http;
pub mod otlp;
pub mod runs;
mod seal;

pub use http::{CheckState, Server, CHECK_PATH};
pub use seal::{decode_protobuf, seal_batch, seal_span, subject_id as reported_subject_id};

use crate::es256::InMemoryEs256Signer;
use crate::keys::ReceiptKey;
use crate::receipt::{
    emit_execution_receipt, ExecutionReceipt, InMemoryReceiptSigner, InMemoryReceiptStore,
    ReceiptSigner, ReceiptStore,
};
use crate::verification::{verify_export_with_key, VerificationPolicy};
use ed25519_dalek::SigningKey;
use otlp::SealedSpan;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Canonical JSON text: sorted keys, compact.
pub fn canonical_json(v: &Value) -> String {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|k| format!("{}:{}", Value::String(k.clone()), canonical_json(&map[k])))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        other => other.to_string(),
    }
}

/// The receipt `payload_summary` for a stored span value.
pub fn span_summary(v: &Value) -> String {
    hex::encode(Sha256::digest(canonical_json(v).as_bytes()))
}

use seal::subject_id;

/// Create a file readable only by the owner (mode 0600 on unix), failing if it exists.
fn create_private(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    opts.open(path)
}

/// Temp file (0600), fsync, rename: a reader never sees a half-written file, and a crash after
/// the rename cannot leave an empty one.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let mut f = create_private(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("rename to {}: {e}", path.display()))
}

/// Create `dir` (and parents) with mode 0700 on unix. An existing directory is left as is.
fn create_private_dir(dir: &Path) -> Result<(), String> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(dir)
        .map_err(|e| format!("create {}: {e}", dir.display()))
}

/// Every stored span under `<dir>/spans`, as `(file name, JSON)` in sequence order. A file that
/// is not JSON is returned as a JSON string of its error so `runs::map_runs` reports it.
pub fn read_span_values(dir: &Path) -> Result<Vec<(String, Value)>, String> {
    let entries = fs::read_dir(dir.join("spans")).map_err(|e| format!("spans dir: {e}"))?;
    let mut files: Vec<(usize, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let n = e
                .file_name()
                .to_string_lossy()
                .strip_suffix(".json")?
                .parse()
                .ok()?;
            Some((n, e.path()))
        })
        .collect();
    files.sort();
    Ok(files
        .into_iter()
        .map(|(n, p)| {
            let v = fs::read_to_string(&p)
                .map_err(|e| e.to_string())
                .and_then(|t| serde_json::from_str(&t).map_err(|e| e.to_string()))
                .unwrap_or_else(Value::String);
            (format!("spans/{n}.json"), v)
        })
        .collect())
}

/// The highest `spans/<n>.json` sequence number present (0 when none).
fn max_span_seq(dir: &Path) -> Result<usize, String> {
    let entries = fs::read_dir(dir.join("spans")).map_err(|e| format!("spans dir: {e}"))?;
    Ok(entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            name.strip_suffix(".json")?.parse::<usize>().ok()
        })
        .max()
        .unwrap_or(0))
}

fn read_chain(dir: &Path) -> Result<Vec<ExecutionReceipt>, String> {
    let text =
        fs::read_to_string(dir.join("chain.json")).map_err(|e| format!("chain.json: {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("chain.json is not a receipt array: {e}"))
}

fn read_pubkey(dir: &Path) -> Result<ReceiptKey, String> {
    let text =
        fs::read_to_string(dir.join("pubkey.hex")).map_err(|e| format!("pubkey.hex: {e}"))?;
    ReceiptKey::parse(text.trim()).map_err(|e| format!("pubkey.hex: {e}"))
}

/// The open output directory: signer, and the chain so far. Appends go through `seal`, which
/// callers serialize behind one lock so sequence numbers stay contiguous.
pub struct Ingest {
    dir: PathBuf,
    tenant: String,
    signer: Box<dyn ReceiptSigner>,
    key: ReceiptKey,
    store: InMemoryReceiptStore,
}

/// Which signature algorithm a new `reede serve` directory signs with. An existing directory
/// keeps the algorithm of its `signing.key`/`pubkey.hex`; asking for the other one is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SigAlg {
    #[default]
    Ed25519,
    Es256,
}

impl Ingest {
    /// Open (creating on first run) `dir`. An existing chain must verify, else this refuses.
    pub async fn open(dir: &Path, tenant: &str) -> Result<Ingest, String> {
        Self::open_with(dir, tenant, SigAlg::Ed25519).await
    }

    /// [`Ingest::open`] choosing the signature algorithm of a new directory.
    pub async fn open_with(dir: &Path, tenant: &str, alg: SigAlg) -> Result<Ingest, String> {
        create_private_dir(&dir.join("spans"))?;
        let key_path = dir.join("signing.key");
        let seed: [u8; 32] = if key_path.exists() {
            let text = fs::read_to_string(&key_path).map_err(|e| format!("signing.key: {e}"))?;
            hex::decode(text.trim())
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or("signing.key is not a 32-byte hex seed")?
        } else {
            let mut seed = [0u8; 32];
            // A P-256 scalar must be below the group order: redraw on the (negligible) miss.
            loop {
                rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut seed);
                if alg == SigAlg::Ed25519 || InMemoryEs256Signer::from_seed(&seed).is_ok() {
                    break;
                }
            }
            write_key(&key_path, &hex::encode(seed))?;
            seed
        };
        let (signer, key): (Box<dyn ReceiptSigner>, ReceiptKey) = match alg {
            SigAlg::Ed25519 => {
                let s = InMemoryReceiptSigner::new(SigningKey::from_bytes(&seed));
                let key = ReceiptKey::Ed25519(s.verifying_key());
                (Box::new(s), key)
            }
            SigAlg::Es256 => {
                let s = InMemoryEs256Signer::from_seed(&seed)?;
                let key = s.public_key();
                (Box::new(s), key)
            }
        };
        let pubkey_hex = key.to_arg();
        let pubkey_path = dir.join("pubkey.hex");
        match fs::read_to_string(&pubkey_path) {
            Ok(old) if old.trim() != pubkey_hex => {
                return Err("pubkey.hex does not match signing.key; refusing to continue".into())
            }
            Ok(_) => {}
            Err(_) => write_atomic(&pubkey_path, pubkey_hex.as_bytes())?,
        }

        let store = InMemoryReceiptStore::new();
        if dir.join("chain.json").exists() {
            let chain = read_chain(dir)?;
            if !chain.is_empty() {
                let policy = VerificationPolicy {
                    expected_tenant: Some(tenant),
                    require_genesis: true,
                    ..Default::default()
                };
                verify_export_with_key(&chain, &key, &policy).map_err(|e| {
                    format!("existing chain failed verification, refusing to append: {e}")
                })?;
                for r in chain {
                    store
                        .append(r)
                        .await
                        .map_err(|e| format!("existing chain: {e}"))?;
                }
            }
        }
        // Receipts missing while their span files exist (chain.json deleted, truncated or
        // behind): appending would restart at genesis and overwrite spans/1.json. Refuse.
        let sealed = store
            .latest_sequence(tenant)
            .await
            .map_err(|e| e.to_string())? as usize;
        let on_disk = max_span_seq(dir)?;
        if on_disk > sealed {
            return Err(format!(
                "spans/ holds span {on_disk} but the chain holds {sealed} receipt(s): chain.json is missing or behind; refusing to start (restore it, or move spans/ aside to start a new chain)"
            ));
        }
        Ok(Ingest {
            dir: dir.to_path_buf(),
            tenant: tenant.to_string(),
            signer,
            key,
            store,
        })
    }

    /// The public key as `--pubkey` takes it: bare hex for Ed25519, `es256:<hex>` for ES256.
    pub fn pubkey_hex(&self) -> String {
        self.key.to_arg()
    }

    /// Seal each span into one receipt; returns the sequence range. chain.json is rewritten
    /// (temp file + rename) once per call, also when a span fails part way.
    pub async fn seal(&self, spans: Vec<SealedSpan>) -> Result<Option<(u64, u64)>, String> {
        let mut range: Option<(u64, u64)> = None;
        let mut failure = None;
        for sealed in spans {
            match self.seal_one(&sealed).await {
                Ok(seq) => range = Some((range.map_or(seq, |r| r.0), seq)),
                Err(e) => {
                    failure = Some(e);
                    break;
                }
            }
        }
        if range.is_some() {
            self.write_chain().await?;
        }
        match failure {
            Some(e) => Err(e),
            None => Ok(range),
        }
    }

    async fn write_chain(&self) -> Result<(), String> {
        let chain = self
            .store
            .chain(&self.tenant)
            .await
            .map_err(|e| e.to_string())?;
        let json = serde_json::to_vec_pretty(&chain).map_err(|e| e.to_string())?;
        write_atomic(&self.dir.join("chain.json"), &json)
    }

    /// Seal one pre-call check decision (see [`crate::check`]) into the same chain: the record is
    /// stored as `spans/<seq>.json` like a span, so `ingest check` recomputes its summary too.
    /// Returns the sequence number.
    pub async fn seal_check(&self, id: Uuid, record: &Value) -> Result<u64, String> {
        let seq = self
            .store
            .latest_sequence(&self.tenant)
            .await
            .map_err(|e| e.to_string())?
            + 1;
        let pretty = serde_json::to_vec_pretty(record).map_err(|e| e.to_string())?;
        write_atomic(&self.dir.join("spans").join(format!("{seq}.json")), &pretty)?;
        emit_execution_receipt(
            self.signer.as_ref(),
            &self.store,
            id,
            &self.tenant,
            span_summary(record),
            0,
            0,
            0,
            Some(crate::check::subject_id(&self.tenant, &id.to_string())),
        )
        .await
        .map_err(|e| e.to_string())?;
        self.write_chain().await?;
        Ok(seq)
    }

    async fn seal_one(&self, sealed: &SealedSpan) -> Result<u64, String> {
        let span = &sealed.span;
        let seq = self
            .store
            .latest_sequence(&self.tenant)
            .await
            .map_err(|e| e.to_string())?
            + 1;
        let value = serde_json::to_value(sealed).map_err(|e| e.to_string())?;
        let pretty = serde_json::to_vec_pretty(&value).map_err(|e| e.to_string())?;
        write_atomic(&self.dir.join("spans").join(format!("{seq}.json")), &pretty)?;
        seal_span(
            self.signer.as_ref(),
            &self.store,
            &self.tenant,
            span,
            &value,
        )
        .await
    }
}

fn write_key(path: &Path, seed_hex: &str) -> Result<(), String> {
    use std::io::Write;
    let mut f = create_private(path).map_err(|e| format!("create signing.key: {e}"))?;
    f.write_all(seed_hex.as_bytes())
        .map_err(|e| format!("write signing.key: {e}"))
}

/// `reede ingest check`: the chain verifies against `pubkey.hex` from genesis, and every
/// receipt's summary equals the hash recomputed from its span file. Returns the receipt count.
///
/// `pubkey_hex` pins the key you were told to expect; without it `pubkey.hex` from the same
/// directory is trusted, which only proves the directory is self-consistent.
pub fn check(dir: &Path, pubkey_hex: Option<&str>) -> Result<usize, String> {
    let chain = read_chain(dir)?;
    let key = match pubkey_hex {
        Some(h) => ReceiptKey::parse(h).map_err(|e| {
            format!("--pubkey is not a valid public key (Ed25519 hex or es256:<hex>): {e}")
        })?,
        None => read_pubkey(dir)?,
    };
    verify_export_with_key(
        &chain,
        &key,
        &VerificationPolicy {
            require_genesis: true,
            ..Default::default()
        },
    )
    .map_err(|e| format!("chain does not verify: {e}"))?;
    for r in &chain {
        let seq = r.sequence_no;
        let path = dir.join("spans").join(format!("{seq}.json"));
        let text = fs::read_to_string(&path).map_err(|e| format!("seq {seq}: span file: {e}"))?;
        let value: Value =
            serde_json::from_str(&text).map_err(|e| format!("seq {seq}: span file: {e}"))?;
        if span_summary(&value) != r.payload_summary {
            return Err(format!(
                "seq {seq}: span file does not match the receipt summary"
            ));
        }
        if let Some(rest) = r
            .subject_id
            .as_deref()
            .and_then(|s| s.strip_prefix("check:"))
        {
            // A pre-call check decision: its record carries the id its subject and task name.
            let id = value["id"].as_str().unwrap_or("");
            if rest != format!("{}/{id}", r.tenant_id)
                || Uuid::parse_str(id).ok() != Some(r.task_id)
            {
                return Err(format!(
                    "seq {seq}: check record does not match its receipt"
                ));
            }
            continue;
        }
        let id = |k: &str| value["span"][k].as_str().unwrap_or("").to_string();
        let (trace, span) = (id("traceId"), id("spanId"));
        if r.subject_id.as_deref() != Some(subject_id(&trace, &span).as_str()) {
            return Err(format!(
                "seq {seq}: subject_id does not match the span file ids"
            ));
        }
        if Uuid::parse_str(&trace).ok() != Some(r.task_id) {
            return Err(format!(
                "seq {seq}: task_id does not match the span trace id"
            ));
        }
    }
    // A span file past the chain head means a receipt was dropped (or a crash left an orphan).
    let top = max_span_seq(dir)?;
    if top > chain.len() {
        return Err(format!(
            "span file {top}.json has no receipt (chain holds {})",
            chain.len()
        ));
    }
    Ok(chain.len())
}
