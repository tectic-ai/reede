//! Trusted verification keys for receipts: Ed25519 and ES256, a set of them for rotated chains,
//! and the published key document with its signed change log. See docs/design/es256-signatures.md.
//!
//! The algorithm of a receipt's signature always comes from the TRUSTED key, never from the
//! receipt: Ed25519 and raw ES256 signatures are both 64 bytes, so length cannot tell them
//! apart. reede-v2 hashes `signer_key_id`, and an ES256 key id carries the `es256:` prefix,
//! so the algorithm a writer claimed cannot be changed after signing either.
use crate::error::ReedeError;
use crate::receipt::{
    encode_fields_injective, recompute_content_hash, verify_receipt_signature_with,
    ExecutionReceipt, REEDE_V2_FORMAT,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Prefix of an ES256 `signer_key_id` and of an ES256 `--pubkey` argument.
pub const ES256_ID_PREFIX: &str = "es256:";

/// The `signer_key_id` of an Ed25519 key: first 16 hex of SHA-256 over the 32-byte public key.
pub fn ed25519_key_id(public: &[u8; 32]) -> String {
    hex::encode(Sha256::digest(public))[..16].to_string()
}

/// A trusted public key and, with it, the signature algorithm it verifies.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ReceiptKey {
    /// An Ed25519 key.
    Ed25519(VerifyingKey),
    /// An ECDSA P-256 key.
    Es256(p256::ecdsa::VerifyingKey),
}

impl ReceiptKey {
    /// Name of the signature algorithm.
    pub fn alg(&self) -> &'static str {
        match self {
            ReceiptKey::Ed25519(_) => "ed25519",
            ReceiptKey::Es256(_) => "es256",
        }
    }

    /// Ed25519: the 32-byte key. ES256: the 65-byte uncompressed SEC1 point.
    pub fn public_bytes(&self) -> Vec<u8> {
        match self {
            ReceiptKey::Ed25519(k) => k.to_bytes().to_vec(),
            ReceiptKey::Es256(k) => k.to_encoded_point(false).as_bytes().to_vec(),
        }
    }

    /// What a writer stamps as `signer_key_id`.
    pub fn key_id(&self) -> String {
        let digest = hex::encode(Sha256::digest(self.public_bytes()))[..16].to_string();
        match self {
            ReceiptKey::Ed25519(_) => digest,
            ReceiptKey::Es256(_) => format!("{ES256_ID_PREFIX}{digest}"),
        }
    }

    /// Parse a `--pubkey` value: 32-byte hex is Ed25519; `es256:<hex SEC1 point>` is ES256.
    pub fn parse(arg: &str) -> Result<Self, String> {
        let arg = arg.trim();
        if let Some(rest) = arg.strip_prefix(ES256_ID_PREFIX) {
            let bytes = hex::decode(rest).map_err(|_| "es256 public key is not valid hex")?;
            let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&bytes)
                .map_err(|_| "not a valid P-256 SEC1 public key")?;
            return Ok(ReceiptKey::Es256(key));
        }
        let bytes = hex::decode(arg).map_err(|_| "public key is not valid hex")?;
        VerifyingKey::try_from(bytes.as_slice())
            .map(ReceiptKey::Ed25519)
            .map_err(|_| "not a valid Ed25519 public key".to_string())
    }

    /// The inverse of [`ReceiptKey::parse`].
    pub fn to_arg(&self) -> String {
        match self {
            ReceiptKey::Ed25519(_) => hex::encode(self.public_bytes()),
            ReceiptKey::Es256(_) => {
                format!("{ES256_ID_PREFIX}{}", hex::encode(self.public_bytes()))
            }
        }
    }

    /// The key as a JSON Web Key.
    pub fn to_jwk(&self) -> Value {
        let b64 = |b: &[u8]| URL_SAFE_NO_PAD.encode(b);
        let bytes = self.public_bytes();
        match self {
            ReceiptKey::Ed25519(_) => json!({"kty":"OKP","crv":"Ed25519","x":b64(&bytes)}),
            ReceiptKey::Es256(_) => {
                json!({"kty":"EC","crv":"P-256","x":b64(&bytes[1..33]),"y":b64(&bytes[33..65])})
            }
        }
    }

    /// Read a key from a JSON Web Key.
    pub fn from_jwk(jwk: &Value) -> Result<Self, String> {
        let field = |name: &str| -> Result<Vec<u8>, String> {
            let text = jwk[name].as_str().ok_or(format!("jwk has no {name}"))?;
            URL_SAFE_NO_PAD
                .decode(text)
                .map_err(|_| format!("jwk {name} is not base64url"))
        };
        match (jwk["kty"].as_str(), jwk["crv"].as_str()) {
            (Some("OKP"), Some("Ed25519")) => VerifyingKey::try_from(field("x")?.as_slice())
                .map(ReceiptKey::Ed25519)
                .map_err(|_| "jwk is not a valid Ed25519 key".to_string()),
            (Some("EC"), Some("P-256")) => {
                let (x, y) = (field("x")?, field("y")?);
                if x.len() != 32 || y.len() != 32 {
                    return Err("jwk P-256 coordinates must be 32 bytes".into());
                }
                let point = [&[4u8][..], &x, &y].concat();
                p256::ecdsa::VerifyingKey::from_sec1_bytes(&point)
                    .map(ReceiptKey::Es256)
                    .map_err(|_| "jwk is not a point on P-256".to_string())
            }
            _ => Err("unsupported jwk (want OKP/Ed25519 or EC/P-256)".into()),
        }
    }
}

/// Whether a key may still be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyStatus {
    /// In use.
    Active,
    /// Signs nothing new; receipts it signed still verify.
    Retired,
    /// Withdrawn; nothing it signed is trusted.
    Revoked,
}

/// One trusted key and the time it is valid for.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct KeyEntry {
    /// The key.
    pub key: ReceiptKey,
    /// Its status.
    pub status: KeyStatus,
    /// Start of its validity; `None` means no start.
    pub not_before: Option<DateTime<Utc>>,
    /// End of its validity; `None` means no end.
    pub not_after: Option<DateTime<Utc>>,
}

impl KeyEntry {
    /// A key without a validity window.
    pub fn new(key: ReceiptKey, status: KeyStatus) -> Self {
        Self {
            key,
            status,
            not_before: Default::default(),
            not_after: Default::default(),
        }
    }

    /// Set the start of its validity.
    #[must_use]
    pub fn with_not_before(mut self, not_before: impl Into<Option<DateTime<Utc>>>) -> Self {
        self.not_before = not_before.into();
        self
    }

    /// Set the end of its validity.
    #[must_use]
    pub fn with_not_after(mut self, not_after: impl Into<Option<DateTime<Utc>>>) -> Self {
        self.not_after = not_after.into();
        self
    }
}

/// The keys a verifier trusts. A receipt is checked against the key whose id its (signed)
/// `signer_key_id` names; a receipt without one (reede-v1) may only use an Ed25519 key.
#[derive(Debug, Clone, Default)]
pub struct KeySet {
    entries: Vec<KeyEntry>,
}

fn refused(reason: impl Into<String>) -> ReedeError {
    ReedeError::ReceiptVerificationFailed {
        reason: reason.into(),
    }
}

impl KeySet {
    /// An empty set, which trusts nothing.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a key with no validity window and status active (a pinned `--pubkey`).
    pub fn push_key(&mut self, key: ReceiptKey) {
        self.push(KeyEntry {
            key,
            status: KeyStatus::Active,
            not_before: None,
            not_after: None,
        });
    }

    /// Add a key together with its status and validity.
    pub fn push(&mut self, entry: KeyEntry) {
        self.entries.push(entry);
    }

    /// The keys in the set.
    pub fn entries(&self) -> &[KeyEntry] {
        &self.entries
    }

    /// True when the set holds no key.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Verify the signature of `r` and return the algorithm that verified it. The content hash
    /// is not recomputed here (see [`verify_receipt_in`]).
    pub fn verify_signature(&self, r: &ExecutionReceipt) -> Result<&'static str, ReedeError> {
        self.verifying_key(r).map(ReceiptKey::alg)
    }

    /// [`KeySet::verify_signature`], returning the trusted key that verified it.
    pub(crate) fn verifying_key(&self, r: &ExecutionReceipt) -> Result<&ReceiptKey, ReedeError> {
        let candidates: Vec<&KeyEntry> = match r.signer_key_id.as_deref() {
            Some(id) => self
                .entries
                .iter()
                .filter(|e| e.key.key_id() == id)
                .collect(),
            None => self
                .entries
                .iter()
                .filter(|e| matches!(e.key, ReceiptKey::Ed25519(_)))
                .collect(),
        };
        if candidates.is_empty() {
            return Err(refused(match &r.signer_key_id {
                Some(id) => format!("no trusted key for signer_key_id {id:?}"),
                None => "receipt has no signer_key_id: ES256 requires reede-v2, so only an Ed25519 key can verify it".to_string(),
            }));
        }
        // The signature first: only then is it known which of the candidates signed. A key can be in
        // the set twice (pinned, and in a key document); then every entry must accept the receipt.
        let mut signer: Option<&ReceiptKey> = None;
        let mut last = None;
        for entry in candidates {
            if let Err(e) = verify_receipt_signature_with(r, &entry.key) {
                last = Some(e);
                continue;
            }
            if entry.status == KeyStatus::Revoked {
                return Err(refused("receipt was signed by a revoked key"));
            }
            // Only reede-v2 signs the timestamp; a window is meaningless on unsigned fields.
            if r.format.as_deref() == Some(REEDE_V2_FORMAT) {
                let before = entry.not_before.is_some_and(|t| r.timestamp < t);
                let after = entry.not_after.is_some_and(|t| r.timestamp > t);
                if before || after {
                    return Err(refused(
                        "receipt timestamp is outside the key's validity window",
                    ));
                }
            }
            signer = Some(&entry.key);
        }
        signer.ok_or_else(|| last.expect("at least one candidate"))
    }
}

/// Recompute the content hash and verify the signature against the key the receipt names.
pub fn verify_receipt_in(r: &ExecutionReceipt, keys: &KeySet) -> Result<&'static str, ReedeError> {
    match recompute_content_hash(r) {
        None => {
            return Err(refused(format!(
                "unverifiable receipt format {:?}",
                r.format
            )));
        }
        Some(h) if h != r.content_hash => {
            return Err(refused(format!(
                "content_hash mismatch: stored {} != recomputed {}",
                r.content_hash, h
            )));
        }
        Some(_) => {}
    }
    keys.verify_signature(r)
}

// ---------------------------------------------------------------------------------------------
// The published key document and its signed change log.
// ---------------------------------------------------------------------------------------------

/// One key of a [`KeyDocument`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyDocEntry {
    /// Id that receipts name the key by.
    pub id: String,
    /// Name of the signature algorithm.
    pub alg: String,
    /// The public key as a JSON Web Key.
    pub jwk: Value,
    /// Status of the key.
    pub status: KeyStatus,
    /// Start of its validity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<DateTime<Utc>>,
    /// End of its validity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<DateTime<Utc>>,
}

/// One append-only entry of the key-change log, signed by the offline root Ed25519 key over the
/// ASCII bytes of [`KeyLogEntry::entry_hash`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyLogEntry {
    /// Position in the log, starting at 1.
    pub seq: u64,
    /// RFC 3339 text, hashed verbatim.
    pub at: String,
    /// `add`, `retire` or `revoke`.
    pub action: String,
    /// Id of the key the entry is about.
    pub key_id: String,
    /// Name of that key's algorithm.
    pub alg: String,
    /// That public key as a JSON Web Key.
    pub jwk: Value,
    /// Hash of the previous entry; empty for seq 1.
    pub prev_entry_hash: String,
    /// Root Ed25519 signature, lowercase hex.
    #[serde(default)]
    pub sig: String,
}

impl KeyLogEntry {
    /// SHA-256 over the injective encoding of: seq, at, action, key_id, alg, the key's public
    /// bytes in hex, prev_entry_hash.
    pub fn entry_hash(&self) -> Result<String, String> {
        let public = hex::encode(ReceiptKey::from_jwk(&self.jwk)?.public_bytes());
        let seq = self.seq.to_string();
        let fields = [
            seq.as_str(),
            self.at.as_str(),
            self.action.as_str(),
            self.key_id.as_str(),
            self.alg.as_str(),
            public.as_str(),
            self.prev_entry_hash.as_str(),
        ];
        Ok(hex::encode(Sha256::digest(encode_fields_injective(
            &fields,
        ))))
    }
}

/// The published list of signing keys and the log of changes to it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyDocument {
    /// Version of the document format.
    pub version: u32,
    /// The keys.
    pub keys: Vec<KeyDocEntry>,
    /// The changes that led to this list, oldest first.
    #[serde(default)]
    pub log: Vec<KeyLogEntry>,
}

impl KeyDocument {
    /// Parse a document from JSON.
    pub fn parse(text: &str) -> Result<Self, String> {
        let doc: KeyDocument =
            serde_json::from_str(text).map_err(|e| format!("not a key document: {e}"))?;
        if doc.version != 1 {
            return Err(format!("unsupported key document version {}", doc.version));
        }
        Ok(doc)
    }

    /// The trusted set the document lists. Each entry's declared id and algorithm must match
    /// what its key computes to.
    pub fn key_set(&self) -> Result<KeySet, String> {
        let mut set = KeySet::new();
        for e in &self.keys {
            let key = ReceiptKey::from_jwk(&e.jwk)?;
            if key.key_id() != e.id || key.alg() != e.alg {
                return Err(format!(
                    "key {:?}: declared id/alg do not match its jwk",
                    e.id
                ));
            }
            set.push(KeyEntry {
                key,
                status: e.status,
                not_before: e.not_before,
                not_after: e.not_after,
            });
        }
        Ok(set)
    }

    /// Check the change log against the root key: contiguous seq, each `prev_entry_hash` the
    /// hash of its predecessor, every entry signed by `root`, actions in a legal order, and the
    /// statuses it implies equal to the document's. The log does not cover `not_before` and
    /// `not_after`, so a document that sets either is refused. Without this check a document is only
    /// as trustworthy as wherever it was fetched from. An older copy of a document still passes.
    pub fn verify_log(&self, root: &VerifyingKey) -> Result<(), String> {
        use std::collections::HashMap;
        let mut prev = String::new();
        let mut status: HashMap<&str, KeyStatus> = HashMap::new();
        for (i, entry) in self.log.iter().enumerate() {
            if entry.seq != i as u64 + 1 {
                return Err(format!("log entry {} has seq {}", i + 1, entry.seq));
            }
            if entry.prev_entry_hash != prev {
                return Err(format!(
                    "log entry {} does not chain to its predecessor",
                    entry.seq
                ));
            }
            let hash = entry.entry_hash()?;
            let sig = hex::decode(&entry.sig)
                .ok()
                .and_then(|b| <[u8; 64]>::try_from(b).ok())
                .ok_or(format!(
                    "log entry {} signature is not 64 bytes of hex",
                    entry.seq
                ))?;
            root.verify(hash.as_bytes(), &Signature::from_bytes(&sig))
                .map_err(|_| format!("log entry {} is not signed by the root key", entry.seq))?;
            let key = ReceiptKey::from_jwk(&entry.jwk)?;
            if key.key_id() != entry.key_id || key.alg() != entry.alg {
                return Err(format!(
                    "log entry {}: id/alg do not match its jwk",
                    entry.seq
                ));
            }
            let current = status.get(entry.key_id.as_str()).copied();
            let next = match (entry.action.as_str(), current) {
                ("add", None) => KeyStatus::Active,
                ("retire", Some(KeyStatus::Active)) => KeyStatus::Retired,
                ("revoke", Some(KeyStatus::Active | KeyStatus::Retired)) => KeyStatus::Revoked,
                (a, _) => {
                    return Err(format!(
                        "log entry {}: illegal action {a:?} for key {}",
                        entry.seq, entry.key_id
                    ))
                }
            };
            status.insert(entry.key_id.as_str(), next);
            prev = hash;
        }
        for e in &self.keys {
            if e.not_before.is_some() || e.not_after.is_some() {
                return Err(format!(
                    "key {} has a validity window, which the root key does not sign",
                    e.id
                ));
            }
            if status.get(e.id.as_str()) != Some(&e.status) {
                return Err(format!("key {} status does not follow from the log", e.id));
            }
        }
        if status.len() != self.keys.len() {
            return Err("the log names keys the document does not list".into());
        }
        Ok(())
    }
}
