//! Hybrid-signed checkpoints over ranges of a receipt chain. See docs/checkpoint.md.
//!
//! **Experimental.** This module and its format may change in any release, also a minor one.
//!
//! A checkpoint is a new record: the receipts and anchors it covers never change. It proves that
//! a receipt's classical signature already existed when the checkpoint was made, so a signature
//! forged later, once Ed25519 or P-256 is broken, is not covered.
//!
//! ```text
//! leaf = SHA-256(0x00 || lp(content_hash) || lp(signature) || lp(signer public key)
//!                || lp(SHA-256(tsa_token) or empty))
//! M    = "reede-checkpoint-v1" || 0x00 || lp(chain_key) || from_seq || to_seq || leaf_count
//!        || merkle_root || previous_checkpoint_hash || lp(signed_at)
//! ```
//!
//! `lp` is an 8-byte big-endian length and the bytes; counters are 8-byte big-endian. Nodes
//! follow [`crate::anchor`]. `M` is signed as [`crate::hybrid`] with domain [`CHECKPOINT_DOMAIN`].

use std::collections::HashMap;

use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::anchor::{self, decode_hash, Hash};
use crate::error::ReedeError;
use crate::hybrid::{HybridPublicKey, HybridSigner, HYBRID_ALG};
use crate::keys::{KeySet, ReceiptKey};
use crate::receipt::ExecutionReceipt;
use crate::verification::{verify_export_keys, VerificationPolicy, VerificationReport};

/// Name of the checkpoint format; the domain its signature is separated by.
pub const CHECKPOINT_DOMAIN: &str = "reede.checkpoint.v1";
const MESSAGE_TAG: &[u8] = b"reede-checkpoint-v1";

/// A signed Merkle root over receipts `from_seq..=to_seq` of one chain. The bytes of
/// `M` and of the leaves are accepted (2026-12-19); the JSON field names are still provisional.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    /// The receipts' `tenant_id`.
    pub chain_key: String,
    /// First sequence number covered.
    pub from_seq: u64,
    /// Last sequence number covered, inclusive.
    pub to_seq: u64,
    /// Number of receipts covered.
    pub leaf_count: u64,
    /// Hex.
    pub merkle_root: String,
    /// Hex [`Checkpoint::hash`] of the checkpoint before; 64 zeros for the first one.
    pub previous_checkpoint_hash: String,
    /// RFC 3339 text, signed verbatim.
    pub signed_at: String,
    /// Must equal the trusted key's algorithm; never selects one.
    pub algorithm: String,
    /// Only a lookup: the signature itself binds the whole public key.
    pub key_id: String,
    /// Hex.
    pub signature: String,
}

/// The token a receipt had when it was checkpointed. The leaf is rebuilt from this, not from the
/// token the receipt has now, because tokens may be attached later. A wrong value gives another
/// leaf, so the path breaks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenAtCheckpoint {
    /// The receipt had no token.
    None,
    /// Lowercase hex SHA-256 of the decoded token.
    Sha256(String),
}

/// Inclusion of one receipt in a checkpoint's tree. The operator keeps these for the whole range:
/// without every `token` the tree cannot be rebuilt once a token was attached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointInclusion {
    /// The receipt's `sequence_no`.
    pub sequence_no: u64,
    /// Zero-based position in the checkpoint's range.
    pub index: usize,
    /// Hex sibling hashes, leaf to root.
    pub siblings: Vec<String>,
    /// The token the receipt had at that time.
    pub token: TokenAtCheckpoint,
}

/// A checkpoint and the inclusion paths of the receipts being shown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointProof {
    /// The signed checkpoint.
    pub checkpoint: Checkpoint,
    /// Inclusion paths of the receipts being shown.
    pub inclusion: Vec<CheckpointInclusion>,
}

/// When a classical receipt needs a checkpoint. The receipt's own date is never used, because a
/// forger chooses it.
#[derive(Debug, Clone, Copy)]
pub struct CheckpointPolicy {
    /// `None` (nothing sets a date yet): missing coverage is reported, not refused.
    pub classical_requires_checkpoint_from: Option<DateTime<Utc>>,
    /// The verifier's clock.
    pub now: DateTime<Utc>,
}

/// The receipt's token now, against the one at the checkpoint. Only [`TokenCoverage::Covered`]
/// means the checkpoint vouches for it; any other token stands on its own validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenCoverage {
    /// No token then, none now.
    None,
    /// The same token as then.
    Covered,
    /// No token then, one now. Not covered.
    AddedLater,
    /// Another token than then. Not covered.
    Replaced,
    /// A token then, none now.
    Missing,
}

/// One checkpoint that covers a receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct CoveredBy {
    /// [`Checkpoint::hash`], hex.
    pub checkpoint: String,
    /// How the receipt's token compares with the one at the checkpoint.
    pub token: TokenCoverage,
}

/// Whether a receipt is covered by a checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    /// Covered by these checkpoints, in the order supplied; never empty.
    Checkpointed(Vec<CoveredBy>),
    /// Authentic, but protected by its classical signature only.
    NotYetCheckpointed,
}

/// A verified export together with its checkpoint coverage.
#[derive(Debug, Serialize)]
#[non_exhaustive]
pub struct CheckpointedReport {
    /// The result of verifying the receipts themselves.
    pub export: VerificationReport,
    /// One entry per receipt, in chain order.
    pub coverage: Vec<(u64, Coverage)>,
}

fn refused(reason: impl Into<String>) -> ReedeError {
    ReedeError::ReceiptVerificationFailed {
        reason: reason.into(),
    }
}

fn lp(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&(field.len() as u64).to_be_bytes());
    out.extend_from_slice(field);
}

fn malformed(r: &ExecutionReceipt, field: &str) -> ReedeError {
    refused(format!("{field} of seq {} is malformed", r.sequence_no))
}

/// The state of the receipt's token now. An empty or non-canonical token is an error, not "none".
fn token_state(r: &ExecutionReceipt) -> Result<TokenAtCheckpoint, ReedeError> {
    let Some(text) = &r.tsa_token else {
        return Ok(TokenAtCheckpoint::None);
    };
    // This engine refuses whitespace, missing padding and stray trailing bits.
    match STANDARD.decode(text) {
        Ok(der) if !der.is_empty() => {
            Ok(TokenAtCheckpoint::Sha256(hex::encode(Sha256::digest(der))))
        }
        _ => Err(malformed(r, "tsa_token")),
    }
}

/// The leaf of one receipt, verified by `key`: `content_hash` as its hex text (what is signed),
/// signature, key and token hash as bytes. Only the canonical text of each field is accepted,
/// never normalised, so a receipt and a token state have exactly one leaf.
fn leaf(
    r: &ExecutionReceipt,
    key: &ReceiptKey,
    token: &TokenAtCheckpoint,
) -> Result<Hash, ReedeError> {
    lower_hex(&r.content_hash, 32).ok_or_else(|| malformed(r, "content_hash"))?;
    let signature = lower_hex(&r.signature, 64).ok_or_else(|| malformed(r, "signature"))?;
    let token = match token {
        TokenAtCheckpoint::None => Vec::new(),
        TokenAtCheckpoint::Sha256(h) => {
            lower_hex(h, 32).ok_or_else(|| malformed(r, "token hash"))?
        }
    };
    let mut bytes = vec![0x00];
    lp(&mut bytes, r.content_hash.as_bytes());
    lp(&mut bytes, &signature);
    lp(&mut bytes, &key.public_bytes());
    lp(&mut bytes, &token);
    Ok(Sha256::digest(bytes).into())
}

fn lower_hex(text: &str, len: usize) -> Option<Vec<u8>> {
    let bytes = hex::decode(text).ok()?;
    (bytes.len() == len && hex::encode(&bytes) == text).then_some(bytes)
}

impl Checkpoint {
    /// Checkpoint a contiguous run of receipts. They are verified first, so a checkpoint never
    /// vouches for a receipt that does not verify today. Each receipt is covered with the token it
    /// carries here, so attach tokens that already exist first. Store every returned inclusion.
    pub fn create(
        signer: &HybridSigner,
        chain: &[ExecutionReceipt],
        receipt_keys: &KeySet,
        previous: Option<&Checkpoint>,
        signed_at: DateTime<Utc>,
    ) -> Result<(Self, Vec<CheckpointInclusion>), ReedeError> {
        refuse_shared_half(std::slice::from_ref(signer.public_key()), receipt_keys)?;
        verify_export_keys(chain, receipt_keys, &VerificationPolicy::default())?;
        let (first, last) = (&chain[0], &chain[chain.len() - 1]);
        // reede-v1 does not sign sequence_no, so the export check leaves gaps to us.
        let contiguous =
            |w: &[ExecutionReceipt]| w[0].sequence_no.checked_add(1) == Some(w[1].sequence_no);
        if !chain.windows(2).all(contiguous) {
            return Err(refused("sequence_no is not contiguous"));
        }
        if previous.is_some_and(|p| p.chain_key != first.tenant_id) {
            return Err(refused("previous checkpoint belongs to another chain"));
        }
        let tokens = chain
            .iter()
            .map(token_state)
            .collect::<Result<Vec<_>, _>>()?;
        let leaves = chain
            .iter()
            .zip(&tokens)
            .map(|(r, token)| leaf(r, receipt_keys.verifying_key(r)?, token))
            .collect::<Result<Vec<_>, _>>()?;
        let root = anchor::root_of(leaves.clone()).expect("chain is not empty");
        let mut checkpoint = Checkpoint {
            chain_key: first.tenant_id.clone(),
            from_seq: first.sequence_no,
            to_seq: last.sequence_no,
            leaf_count: leaves.len() as u64,
            merkle_root: hex::encode(root),
            previous_checkpoint_hash: match previous {
                Some(p) => p.hash()?,
                None => hex::encode([0; 32]),
            },
            signed_at: signed_at.to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
            algorithm: HYBRID_ALG.into(),
            key_id: signer.public_key().key_id(),
            signature: String::new(),
        };
        let signature = signer
            .sign(CHECKPOINT_DOMAIN, &checkpoint.message()?)
            .map_err(|e| ReedeError::ReceiptSigningFailed {
                reason: e.to_string(),
            })?;
        checkpoint.signature = hex::encode(signature);
        let inclusion = chain
            .iter()
            .zip(tokens)
            .enumerate()
            .map(|(index, (r, token))| CheckpointInclusion {
                token,
                sequence_no: r.sequence_no,
                index,
                siblings: anchor::proof_of(leaves.clone(), index)
                    .expect("index is in range")
                    .iter()
                    .map(hex::encode)
                    .collect(),
            })
            .collect();
        Ok((checkpoint, inclusion))
    }

    /// `M`, the signed bytes. Refuses a range that does not match `leaf_count`.
    pub fn message(&self) -> Result<Vec<u8>, ReedeError> {
        let count = self
            .to_seq
            .checked_sub(self.from_seq)
            .and_then(|n| n.checked_add(1));
        if count != Some(self.leaf_count) {
            return Err(refused("checkpoint range does not match its leaf count"));
        }
        if DateTime::parse_from_rfc3339(&self.signed_at).is_err() {
            return Err(refused("checkpoint signed_at is not RFC 3339"));
        }
        let hash = |s: &str| decode_hash(s).ok_or_else(|| refused("checkpoint hash is malformed"));
        let mut m = [MESSAGE_TAG, &[0]].concat();
        lp(&mut m, self.chain_key.as_bytes());
        for n in [self.from_seq, self.to_seq, self.leaf_count] {
            m.extend_from_slice(&n.to_be_bytes());
        }
        m.extend_from_slice(&hash(&self.merkle_root)?);
        m.extend_from_slice(&hash(&self.previous_checkpoint_hash)?);
        lp(&mut m, self.signed_at.as_bytes());
        Ok(m)
    }

    /// Hex SHA-256 over `M` and the signature: what the next checkpoint links to.
    pub fn hash(&self) -> Result<String, ReedeError> {
        let mut bytes = self.message()?;
        bytes.extend(self.signature_bytes()?);
        Ok(hex::encode(Sha256::digest(bytes)))
    }

    fn signature_bytes(&self) -> Result<Vec<u8>, ReedeError> {
        hex::decode(&self.signature).map_err(|_| refused("checkpoint signature is not hex"))
    }

    /// Verify the hybrid signature against the trusted key that `key_id` names.
    pub fn verify(&self, trusted: &[HybridPublicKey]) -> Result<(), ReedeError> {
        let key = trusted
            .iter()
            .find(|k| k.key_id() == self.key_id)
            .ok_or_else(|| refused(format!("no trusted hybrid key for {:?}", self.key_id)))?;
        if self.algorithm != HYBRID_ALG {
            return Err(refused("checkpoint algorithm is not the trusted key's"));
        }
        key.verify(
            CHECKPOINT_DOMAIN,
            &self.message()?,
            &self.signature_bytes()?,
        )
        .map_err(|e| refused(e.to_string()))
    }
}

/// An Ed25519 key that is trusted by itself and is also half of a hybrid key would let a
/// classical signature stand in for the hybrid one.
fn refuse_shared_half(hybrid: &[HybridPublicKey], classical: &KeySet) -> Result<(), ReedeError> {
    let shared = classical.entries().iter().any(|e| match &e.key {
        ReceiptKey::Ed25519(k) => hybrid.iter().any(|h| h.has_ed25519_half(k)),
        ReceiptKey::Es256(_) => false,
    });
    if shared {
        return Err(refused(
            "the Ed25519 half of a hybrid key is also trusted as a key by itself",
        ));
    }
    Ok(())
}

/// [`verify_export_keys`], then the checkpoints in chain order (each linking to the one before)
/// and the coverage of every receipt. A path that does not lead to its root, or a receipt inside
/// a checkpoint's range without a path, is refused; a receipt outside every range is reported as
/// [`Coverage::NotYetCheckpointed`], or refused once the policy's date has passed.
pub fn verify_export_checkpointed(
    chain: &[ExecutionReceipt],
    receipt_keys: &KeySet,
    export_policy: &VerificationPolicy<'_>,
    proofs: &[CheckpointProof],
    hybrid_keys: &[HybridPublicKey],
    policy: &CheckpointPolicy,
) -> Result<CheckpointedReport, ReedeError> {
    refuse_shared_half(hybrid_keys, receipt_keys)?;
    let export = verify_export_keys(chain, receipt_keys, export_policy)?;

    let mut checked: Vec<(&Checkpoint, String, HashMap<u64, &CheckpointInclusion>)> = Vec::new();
    for proof in proofs {
        let c = &proof.checkpoint;
        c.verify(hybrid_keys)?;
        if c.chain_key != export.tenant_id {
            return Err(refused("checkpoint belongs to another chain"));
        }
        if let Some((_, previous, _)) = checked.last() {
            if &c.previous_checkpoint_hash != previous {
                return Err(refused("checkpoint does not link to the one before it"));
            }
        }
        let paths = proof.inclusion.iter().map(|i| (i.sequence_no, i)).collect();
        checked.push((c, c.hash()?, paths));
    }

    let required = policy
        .classical_requires_checkpoint_from
        .is_some_and(|from| policy.now >= from);
    let mut coverage = Vec::with_capacity(chain.len());
    for r in chain {
        let seq = r.sequence_no;
        let mut covered = Vec::new();
        for (c, hash, paths) in &checked {
            if !(c.from_seq..=c.to_seq).contains(&seq) {
                continue;
            }
            let path = paths
                .get(&seq)
                .ok_or_else(|| refused(format!("no inclusion path for seq {seq}")))?;
            if !included(c, r, path, receipt_keys.verifying_key(r)?)? {
                return Err(refused(format!("seq {seq} is not in its checkpoint")));
            }
            covered.push(CoveredBy {
                checkpoint: hash.clone(),
                token: token_coverage(&path.token, &token_state(r)?),
            });
        }
        if required && covered.is_empty() {
            return Err(refused(format!(
                "seq {seq} has a classical signature and is not checkpointed"
            )));
        }
        let state = if covered.is_empty() {
            Coverage::NotYetCheckpointed
        } else {
            Coverage::Checkpointed(covered)
        };
        coverage.push((seq, state));
    }
    Ok(CheckpointedReport { export, coverage })
}

fn token_coverage(then: &TokenAtCheckpoint, now: &TokenAtCheckpoint) -> TokenCoverage {
    use TokenAtCheckpoint::{None, Sha256};
    match (then, now) {
        (None, None) => TokenCoverage::None,
        (None, Sha256(_)) => TokenCoverage::AddedLater,
        (Sha256(_), None) => TokenCoverage::Missing,
        (Sha256(a), Sha256(b)) if a == b => TokenCoverage::Covered,
        (Sha256(_), Sha256(_)) => TokenCoverage::Replaced,
    }
}

/// Whether `r`, with the token state the path claims for the checkpoint, is leaf `path.index`.
fn included(
    c: &Checkpoint,
    r: &ExecutionReceipt,
    path: &CheckpointInclusion,
    key: &ReceiptKey,
) -> Result<bool, ReedeError> {
    let siblings: Option<Vec<Hash>> = path.siblings.iter().map(|s| decode_hash(s)).collect();
    let (Some(siblings), Some(root), Ok(count)) = (
        siblings,
        decode_hash(&c.merkle_root),
        usize::try_from(c.leaf_count),
    ) else {
        return Ok(false);
    };
    Ok(path.index as u64 == r.sequence_no - c.from_seq
        && anchor::verify_path(
            leaf(r, key, &path.token)?,
            path.index,
            count,
            &siblings,
            &root,
        ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Leaves and M computed by Node (scripts/gen_checkpoint_vector.mjs): Ed25519 and ES256, each
    /// without and with a token.
    #[test]
    fn leaf_and_message_vectors() {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/reede-checkpoint-v1-vector.json"
        ))
        .unwrap();
        let cases = v["single_receipt_cases"].as_array().unwrap();
        let kinds: Vec<_> = cases.iter().map(|c| (&c["alg"], &c["token"])).collect();
        assert_eq!(
            serde_json::to_value(kinds).unwrap(),
            serde_json::json!([
                ["ed25519", false],
                ["ed25519", true],
                ["es256", false],
                ["es256", true]
            ])
        );
        for (i, case) in cases.iter().enumerate() {
            let r: ExecutionReceipt = serde_json::from_value(v["chain"][i].clone()).unwrap();
            let key = ReceiptKey::parse(case["pubkey"].as_str().unwrap()).unwrap();
            assert_eq!(key.alg(), case["alg"]);
            assert_eq!(r.tsa_token.is_some(), case["token"]);
            let root = hex::encode(leaf(&r, &key, &token_state(&r).unwrap()).unwrap());
            assert_eq!(root, case["leaf_hex"], "case {i}");
            let mut c: Checkpoint =
                serde_json::from_value(v["proof"]["checkpoint"].clone()).unwrap();
            (c.from_seq, c.to_seq, c.leaf_count) = (r.sequence_no, r.sequence_no, 1);
            c.merkle_root = root;
            assert_eq!(hex::encode(c.message().unwrap()), case["message_hex"]);
        }
    }

    #[test]
    fn only_canonical_fields_have_a_leaf() {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/reede-checkpoint-v1-vector.json"
        ))
        .unwrap();
        let good: ExecutionReceipt = serde_json::from_value(v["chain"][1].clone()).unwrap();
        let key = ReceiptKey::parse(v["receipt_keys"][0].as_str().unwrap()).unwrap();
        let make = |r: &ExecutionReceipt| leaf(r, &key, &token_state(r)?);
        make(&good).unwrap();
        let refuse = |name: &str, edit: &dyn Fn(&mut ExecutionReceipt)| {
            let mut r = good.clone();
            edit(&mut r);
            let err = make(&r).unwrap_err().to_string();
            assert!(err.contains(name) && err.contains("malformed"), "{err}");
        };
        refuse("content_hash", &|r| r.content_hash.make_ascii_uppercase());
        refuse("content_hash", &|r| r.content_hash.truncate(62));
        refuse("content_hash", &|r| r.content_hash = "zz".repeat(32));
        refuse("signature", &|r| r.signature.make_ascii_uppercase());
        refuse("signature", &|r| r.signature.truncate(126));
        refuse("signature", &|r| r.signature.push_str("00"));
        // Empty, unpadded, stray trailing bits, whitespace, URL-safe alphabet.
        for t in ["", "AA", "AB==", "AAAA\n", " AAAA", "__8="] {
            refuse("tsa_token", &|r| r.tsa_token = Some(t.into()));
        }
    }
}
