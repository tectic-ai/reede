//! Strict, offline receipt verification for automation and SDK bindings.
//!
//! This proves the signed content and links of the supplied export. A trusted
//! expected head/count is required to establish export completeness. reede-v2
//! signs `sequence_no` and `timestamp`, so a chain of v2 receipts is also held to
//! the structural chain rules (`verify_chain`). reede-v1 does not sign them: its
//! sequence_no and timestamp are unauthenticated metadata, and `sequence_authenticated`
//! in the report says so.
use crate::keys::{verify_receipt_in, KeySet, ReceiptKey};
use crate::receipt::{verify_chain, verify_receipt, ExecutionReceipt, REEDE_V2_FORMAT};
use crate::ReedeError;
use ed25519_dalek::VerifyingKey;
use serde::Serialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};

/// What an export must satisfy besides being authentic. The default asks for nothing more.
#[derive(Debug, Default)]
pub struct VerificationPolicy<'a> {
    /// The tenant every receipt must belong to.
    pub expected_tenant: Option<&'a str>,
    /// The `content_hash` the last receipt must have, from a trusted source.
    pub expected_head: Option<&'a str>,
    /// The number of receipts expected, from a trusted source.
    pub expected_count: Option<usize>,
    /// Whether the first receipt must be the start of the chain.
    pub require_genesis: bool,
}

/// The result of verifying an export.
#[derive(Debug, Serialize)]
#[non_exhaustive]
pub struct VerificationReport {
    /// Schema marker of the report.
    pub schema: &'static str,
    /// True when every signature and content hash is valid.
    pub authentic: bool,
    /// True when every receipt links to the one before.
    pub chain_verified: bool,
    /// True only when every receipt is reede-v2, so `sequence_no` is covered by the signature.
    pub sequence_authenticated: bool,
    /// Number of receipts checked.
    pub receipt_count: usize,
    /// The tenant they belong to.
    pub tenant_id: String,
    /// `content_hash` of the last one.
    pub head: String,
    /// Whether the export was shown to be complete, given the expected head or count.
    pub completeness: &'static str,
    /// `absent`, `present_not_validated`, or (after `apply_timestamp_validation`) `validated`,
    /// `partial` or `invalid`.
    pub timestamp: &'static str,
    /// Why the timestamp tier is `invalid` or `partial`; never affects `authentic`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp_detail: Option<String>,
    /// `null`, or `asserted_by_caller` when `--tsa-qualified` was passed. Never proven here.
    pub legally_qualified: Option<&'static str>,
    /// Signature algorithms that verified, in order of first use. Only set by
    /// [`verify_export_keys`]; absent from the single-key report.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub signature_algs: Vec<&'static str>,
}

/// Tier 2 (fail-open): validate every receipt's `tsa_token` over its `content_hash` against the
/// PEM CA bundle. Authenticity is untouched; a bad token only sets `timestamp` to `invalid`.
#[cfg(feature = "rfc3161")]
pub fn apply_timestamp_validation(
    report: &mut VerificationReport,
    chain: &[ExecutionReceipt],
    ca_pem: &[u8],
) {
    let mut valid = 0;
    for r in chain.iter().filter(|r| r.tsa_token.is_some()) {
        let token = r.tsa_token.as_deref().unwrap_or_default();
        let imprint = hex::decode(&r.content_hash).unwrap_or_default();
        if let Err(e) = crate::timestamp::validate_token(token, &imprint, ca_pem) {
            report.timestamp = "invalid";
            report.timestamp_detail = Some(format!("receipt {}: {e}", r.sequence_no));
            return;
        }
        valid += 1;
    }
    (report.timestamp, report.timestamp_detail) = match valid {
        0 => ("absent", None),
        n if n == chain.len() => ("validated", None),
        n => (
            "partial",
            Some(format!(
                "{n} of {} receipts carry a validated token",
                chain.len()
            )),
        ),
    };
}

fn refused(reason: &str) -> ReedeError {
    ReedeError::ReceiptVerificationFailed {
        reason: reason.into(),
    }
}

/// Verify an export signed with one Ed25519 key.
pub fn verify_export(
    chain: &[ExecutionReceipt],
    key: &VerifyingKey,
    policy: &VerificationPolicy<'_>,
) -> Result<VerificationReport, ReedeError> {
    verify_export_with(chain, policy, &mut |r| {
        verify_receipt(r, key).map(|()| "ed25519")
    })
}

/// [`verify_export`] against one key of either algorithm.
pub fn verify_export_with_key(
    chain: &[ExecutionReceipt],
    key: &ReceiptKey,
    policy: &VerificationPolicy<'_>,
) -> Result<VerificationReport, ReedeError> {
    match key {
        ReceiptKey::Ed25519(k) => verify_export(chain, k, policy),
        ReceiptKey::Es256(_) => {
            let mut set = KeySet::new();
            set.push_key(key.clone());
            verify_export_keys(chain, &set, policy)
        }
    }
}

/// [`verify_export`] against a set of trusted keys: each receipt is checked with the key its
/// signed `signer_key_id` names, so a chain that rotated from Ed25519 to ES256 verifies as one.
pub fn verify_export_keys(
    chain: &[ExecutionReceipt],
    keys: &KeySet,
    policy: &VerificationPolicy<'_>,
) -> Result<VerificationReport, ReedeError> {
    let mut algs: Vec<&'static str> = Vec::new();
    let mut report = verify_export_with(chain, policy, &mut |r| {
        let alg = verify_receipt_in(r, keys)?;
        if !algs.contains(&alg) {
            algs.push(alg);
        }
        Ok(alg)
    })?;
    report.signature_algs = algs;
    Ok(report)
}

/// The parent and child links of delegated runs, as the signed payload summaries record them.
/// Only the JSON is read; a chain without delegated runs has none and passes unchanged.
///
/// Every child receipt a parent names by hash must be in the export, be that child run's, and name
/// the parent and step back. A child that names a parent whose receipt is in the export must be
/// listed by it. A link without a hash is a child whose end the parent never saw; a success is
/// never one of them.
///
/// Call it only after every receipt's signature and content hash were checked: it trusts the
/// summaries it reads.
pub fn verify_run_links(chain: &[ExecutionReceipt]) -> Result<(), ReedeError> {
    let summaries: Vec<Value> = chain
        .iter()
        .map(|r| {
            serde_json::from_str::<Value>(&r.payload_summary)
                .ok()
                .filter(|summary| summary["version"] == 3)
                .unwrap_or(Value::Null)
        })
        .collect();
    let runs: HashMap<String, usize> = chain
        .iter()
        .enumerate()
        .map(|(index, r)| (r.task_id.to_string(), index))
        .collect();
    let hashes: HashMap<&str, usize> = chain
        .iter()
        .enumerate()
        .map(|(index, r)| (r.content_hash.as_str(), index))
        .collect();
    let mut listed: HashSet<&str> = HashSet::new();
    for (index, summary) in summaries.iter().enumerate() {
        let parent_run = chain[index].task_id.to_string();
        let children = match summary.get("children") {
            None => continue,
            Some(children) => children
                .as_array()
                .ok_or_else(|| refused("malformed child run links"))?,
        };
        for link in children {
            let (Some(run_id), Some(step), Some(agent_id), Some(status)) = (
                link["run_id"].as_str(),
                link["step"].as_str(),
                link["agent_id"].as_str(),
                link["status"].as_str(),
            ) else {
                return Err(refused("malformed child run link"));
            };
            if !listed.insert(run_id) {
                return Err(refused("a child run is linked twice"));
            }
            let child = match link.get("receipt_hash") {
                Some(hash) => {
                    let hash = hash
                        .as_str()
                        .ok_or_else(|| refused("malformed child run link"))?;
                    let child = *hashes
                        .get(hash)
                        .ok_or_else(|| refused("a linked child receipt is missing"))?;
                    if chain[child].task_id.to_string() != run_id {
                        return Err(refused("a linked child receipt belongs to another run"));
                    }
                    child
                }
                None if status == "succeeded" => {
                    return Err(refused("a succeeded child run has no linked receipt"))
                }
                None => match runs.get(run_id) {
                    Some(child) => *child,
                    None => continue,
                },
            };
            let back = &summaries[child]["parent"];
            if summaries[child]["agent_id"] != agent_id
                || back["run_id"] != parent_run.as_str()
                || back["step"] != step
                || back["agent_id"] != summary["agent_id"]
            {
                return Err(refused("a child receipt does not name its parent run"));
            }
        }
    }
    for (index, summary) in summaries.iter().enumerate() {
        let Some(parent) = summary.get("parent") else {
            continue;
        };
        let parent_run = parent["run_id"]
            .as_str()
            .ok_or_else(|| refused("malformed parent run link"))?;
        // A parent with no receipt here (still running, or in reconciliation) cannot list it.
        if runs.contains_key(parent_run)
            && !listed.contains(chain[index].task_id.to_string().as_str())
        {
            return Err(refused("a parent run does not list its child run"));
        }
    }
    Ok(())
}

fn verify_export_with(
    chain: &[ExecutionReceipt],
    policy: &VerificationPolicy<'_>,
    verify_one: &mut dyn FnMut(&ExecutionReceipt) -> Result<&'static str, ReedeError>,
) -> Result<VerificationReport, ReedeError> {
    let first = chain
        .first()
        .ok_or_else(|| refused("empty receipt export"))?;
    if let Some(tenant) = policy.expected_tenant {
        if first.tenant_id != tenant {
            return Err(refused("unexpected tenant"));
        }
    }
    let all_v2 = chain
        .iter()
        .all(|r| r.format.as_deref() == Some(REEDE_V2_FORMAT));
    // Genesis means no predecessor; under reede-v2 it also means a signed sequence_no of 1.
    if policy.require_genesis && (first.prev_hash.is_some() || (all_v2 && first.sequence_no != 1)) {
        return Err(refused("export does not start at genesis"));
    }
    for (index, receipt) in chain.iter().enumerate() {
        if receipt.tenant_id != first.tenant_id {
            return Err(refused("mixed-tenant receipt export"));
        }
        // Reuse the canonical cryptographic implementation. No SDK-specific hash
        // or signature encoding is introduced here.
        verify_one(receipt)?;
        if index > 0 && receipt.prev_hash.as_deref() != Some(&chain[index - 1].content_hash) {
            return Err(refused("missing or mismatched predecessor"));
        }
    }
    verify_run_links(chain)?;
    // sequence_no is only meaningful once signed: contiguity and repeated-hash rules
    // reuse verify_chain for reede-v2; reede-v1 keeps the predecessor-link rule above.
    if all_v2 {
        verify_chain(chain, None)?;
    }
    let head = &chain[chain.len() - 1].content_hash;
    if policy
        .expected_head
        .is_some_and(|expected| expected != head)
    {
        return Err(refused("unexpected receipt head"));
    }
    if policy
        .expected_count
        .is_some_and(|expected| expected != chain.len())
    {
        return Err(refused("unexpected receipt count"));
    }
    Ok(VerificationReport {
        schema: "reede-verification-v1",
        authentic: true,
        chain_verified: true,
        sequence_authenticated: all_v2,
        receipt_count: chain.len(),
        tenant_id: first.tenant_id.clone(),
        head: head.clone(),
        completeness: if policy.expected_head.is_some()
            && policy.expected_count.is_some()
            && policy.require_genesis
        {
            "verified_against_trusted_boundary"
        } else {
            "supplied_segment_only"
        },
        timestamp: if chain.iter().any(|r| r.tsa_token.is_some()) {
            "present_not_validated"
        } else {
            "absent"
        },
        timestamp_detail: None,
        legally_qualified: None,
        signature_algs: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receipt::{recompute_content_hash_reede_v1, InMemoryReceiptSigner, ReceiptSigner};
    use ed25519_dalek::SigningKey;

    fn receipts() -> (Vec<ExecutionReceipt>, VerifyingKey) {
        let doc: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/reede-v1-vector.json")).unwrap();
        let mut first: ExecutionReceipt = serde_json::from_value(doc["receipt"].clone()).unwrap();
        let signer = InMemoryReceiptSigner::new(SigningKey::from_bytes(&[7; 32]));
        first.signature = hex::encode(signer.sign(first.content_hash.as_bytes()).unwrap());
        let mut second = first.clone();
        second.prev_hash = Some(first.content_hash.clone());
        second.payload_summary = "second".into();
        second.content_hash = recompute_content_hash_reede_v1(&second);
        second.signature = hex::encode(signer.sign(second.content_hash.as_bytes()).unwrap());
        (vec![first, second], signer.verifying_key())
    }

    #[test]
    fn strict_export_checks_authenticity_and_trusted_boundaries() {
        let (chain, key) = receipts();
        let policy = VerificationPolicy {
            expected_tenant: Some(&chain[0].tenant_id),
            expected_head: Some(&chain[1].content_hash),
            expected_count: Some(2),
            require_genesis: true,
        };
        assert_eq!(
            verify_export(&chain, &key, &policy).unwrap().completeness,
            "verified_against_trusted_boundary"
        );
        assert!(verify_export(&chain[..1], &key, &policy).is_err());
        assert!(verify_export(&[], &key, &policy).is_err());
        assert!(verify_export(&chain[1..], &key, &policy).is_err());
        for field in ["prev_hash", "tenant_id", "format", "signature"] {
            let mut broken = serde_json::to_value(&chain).unwrap();
            broken[1][field] = if field == "prev_hash" {
                serde_json::Value::Null
            } else {
                serde_json::json!("invalid")
            };
            let broken: Vec<ExecutionReceipt> = serde_json::from_value(broken).unwrap();
            assert!(verify_export(&broken, &key, &VerificationPolicy::default()).is_err());
        }
    }
    #[test]
    fn security_property_signed_fields_and_rehashed_tampering_always_fail() {
        let (chain, key) = receipts();
        let original = &chain[0];
        for field in [
            "tenant_id",
            "task_id",
            "payload_summary",
            "credits_spent",
            "tokens_used",
            "reservation_credits",
            "prev_hash",
        ] {
            for variant in 0..16u128 {
                let mut value = serde_json::to_value(original).unwrap();
                value[field] = match field {
                    "task_id" => serde_json::json!(uuid::Uuid::from_u128(variant + 1000)),
                    "credits_spent" | "tokens_used" | "reservation_credits" => {
                        serde_json::json!(variant + 10000)
                    }
                    _ => serde_json::json!(format!("mutated-{field}-{variant}")),
                };
                let mut tampered: ExecutionReceipt = serde_json::from_value(value).unwrap();
                assert!(
                    verify_export(&[tampered.clone()], &key, &VerificationPolicy::default())
                        .is_err(),
                    "{field}/{variant}"
                );
                // Updating the hash is not authority to produce a matching signature.
                tampered.content_hash = recompute_content_hash_reede_v1(&tampered);
                assert!(
                    verify_export(&[tampered], &key, &VerificationPolicy::default()).is_err(),
                    "rehashed {field}/{variant}"
                );
            }
        }
        for offset in 0..64 {
            let mut tampered = original.clone();
            let mut signature = hex::decode(&tampered.signature).unwrap();
            signature[offset] ^= 1;
            tampered.signature = hex::encode(signature);
            assert!(verify_export(&[tampered], &key, &VerificationPolicy::default()).is_err());
        }
    }

    #[test]
    fn security_property_valid_signatures_do_not_hide_chain_truncation_or_reordering() {
        let (mut chain, key) = receipts();
        let signer = InMemoryReceiptSigner::new(SigningKey::from_bytes(&[7; 32]));
        for index in 2..8 {
            let mut next = chain[0].clone();
            next.prev_hash = Some(chain.last().unwrap().content_hash.clone());
            next.payload_summary = format!("property receipt {index}");
            next.content_hash = recompute_content_hash_reede_v1(&next);
            next.signature = hex::encode(signer.sign(next.content_hash.as_bytes()).unwrap());
            chain.push(next);
        }
        let policy = VerificationPolicy {
            expected_head: Some(&chain.last().unwrap().content_hash),
            expected_count: Some(chain.len()),
            require_genesis: true,
            ..Default::default()
        };
        assert!(verify_export(&chain, &key, &policy).is_ok());
        for position in 0..chain.len() {
            let mut removed = chain.clone();
            removed.remove(position);
            assert!(verify_export(&removed, &key, &policy).is_err());
            if position > 0 {
                assert!(verify_export(&chain[..position], &key, &policy).is_err());
                assert!(verify_export(&chain[position..], &key, &policy).is_err());
            }
            let mut reordered = chain.clone();
            reordered.swap(position, (position + 1) % chain.len());
            assert!(verify_export(&reordered, &key, &VerificationPolicy::default()).is_err());
        }
    }

    #[test]
    fn security_property_outer_metadata_never_becomes_a_signed_or_qualified_claim() {
        let (mut chain, key) = receipts();
        for receipt in &mut chain {
            receipt.sequence_no = u64::MAX;
            receipt.timestamp = "2099-01-01T00:00:00Z".parse().unwrap();
            receipt.subject_id = Some("metadata-only-subject".into());
            receipt.tsa_token = Some("unvalidated-token".into());
        }
        let report = verify_export(&chain, &key, &VerificationPolicy::default()).unwrap();
        assert!(report.authentic);
        assert_eq!(report.completeness, "supplied_segment_only");
        assert_eq!(report.timestamp, "present_not_validated");
        assert_eq!(report.legally_qualified, None);
    }

    /// Genuine reede-v2 chain of `n` receipts from seq 1, signed with the test key.
    fn v2_chain(n: u64) -> (Vec<ExecutionReceipt>, VerifyingKey) {
        let signer = InMemoryReceiptSigner::new(SigningKey::from_bytes(&[7; 32]));
        let (base, _) = receipts();
        let mut chain: Vec<ExecutionReceipt> = Vec::new();
        for seq in 1..=n {
            let mut r = base[0].clone();
            r.format = Some(REEDE_V2_FORMAT.into());
            r.sequence_no = seq;
            r.prev_hash = chain.last().map(|p| p.content_hash.clone());
            r.payload_summary = format!("run {seq}");
            r.timestamp = chrono::SubsecRound::trunc_subsecs(r.timestamp, 6);
            seal(&mut r, &signer);
            chain.push(r);
        }
        (chain, signer.verifying_key())
    }

    fn seal(r: &mut ExecutionReceipt, signer: &InMemoryReceiptSigner) {
        r.content_hash = crate::receipt::recompute_content_hash_reede_v2(r);
        r.signature = hex::encode(signer.sign(r.content_hash.as_bytes()).unwrap());
    }

    #[test]
    fn strict_v2_enforces_sequence_rules_and_genesis() {
        let signer = InMemoryReceiptSigner::new(SigningKey::from_bytes(&[7; 32]));
        let (chain, key) = v2_chain(4);
        let genesis = VerificationPolicy {
            expected_head: Some(&chain[3].content_hash),
            expected_count: Some(4),
            require_genesis: true,
            ..Default::default()
        };
        let ok = verify_export(&chain, &key, &genesis).unwrap();
        assert!(ok.sequence_authenticated);
        assert_eq!(ok.completeness, "verified_against_trusted_boundary");

        // Gap: seq 3 renumbered to 4 and re-signed, links intact.
        let mut gap = chain.clone();
        gap[2].sequence_no = 4;
        seal(&mut gap[2], &signer);
        gap[3].prev_hash = Some(gap[2].content_hash.clone());
        seal(&mut gap[3], &signer);
        let err = verify_export(&gap, &key, &VerificationPolicy::default()).unwrap_err();
        assert!(err.to_string().contains("contiguous"), "{err}");

        // Duplicate: a receipt repeated after itself breaks links/sequence.
        let mut dup = chain.clone();
        dup.insert(2, dup[1].clone());
        assert!(verify_export(&dup, &key, &VerificationPolicy::default()).is_err());

        // Non-1 genesis: a head with null prev_hash but signed seq 2.
        let mut head = chain[0].clone();
        head.sequence_no = 2;
        seal(&mut head, &signer);
        let err = verify_export(&[head], &key, &genesis).unwrap_err();
        assert!(err.to_string().contains("genesis"), "{err}");

        // A tail segment verifies as a segment, never as a whole history.
        let seg = verify_export(&chain[2..], &key, &VerificationPolicy::default()).unwrap();
        assert_eq!(seg.completeness, "supplied_segment_only");
        assert!(verify_export(&chain[2..], &key, &genesis).is_err());
    }

    #[test]
    fn strict_v1_reports_sequence_unauthenticated() {
        let (chain, key) = receipts();
        let report = verify_export(&chain, &key, &VerificationPolicy::default()).unwrap();
        assert!(!report.sequence_authenticated);
    }

    const PARENT: &str = "00000000-0000-4000-8000-0000000000aa";
    const FIRST: &str = "00000000-0000-4000-8000-0000000000b1";
    const SECOND: &str = "00000000-0000-4000-8000-0000000000b2";

    /// Children first (they end first), then the parent, sealed as one reede-v2 chain.
    fn linked(
        edit: impl Fn(&mut [(String, serde_json::Value)], &[String]),
    ) -> Vec<ExecutionReceipt> {
        let signer = InMemoryReceiptSigner::new(SigningKey::from_bytes(&[7; 32]));
        let (base, _) = receipts();
        let mut chain: Vec<ExecutionReceipt> = Vec::new();
        let child = |step: &str| {
            serde_json::json!({"version": 3, "agent_id": "child",
                "parent": {"run_id": PARENT, "agent_id": "parent", "step": step}})
        };
        let mut runs = vec![
            (FIRST.to_string(), child("one")),
            (SECOND.to_string(), child("two")),
            (PARENT.to_string(), serde_json::Value::Null),
        ];
        let push = |chain: &mut Vec<ExecutionReceipt>, run: &str, summary: &Value| {
            let mut r = base[0].clone();
            r.format = Some(REEDE_V2_FORMAT.into());
            r.sequence_no = chain.len() as u64 + 1;
            r.task_id = run.parse().unwrap();
            r.prev_hash = chain.last().map(|p| p.content_hash.clone());
            r.payload_summary = summary.to_string();
            r.timestamp = chrono::SubsecRound::trunc_subsecs(r.timestamp, 6);
            seal(&mut r, &signer);
            chain.push(r);
        };
        for (run, summary) in &runs[..2] {
            push(&mut chain, run, summary);
        }
        let hashes: Vec<String> = chain.iter().map(|r| r.content_hash.clone()).collect();
        let link = |step: &str, run: &str, hash: &str| {
            serde_json::json!({"step": step, "agent_id": "child", "run_id": run,
                "receipt_hash": hash, "status": "succeeded", "tokens": 1})
        };
        runs[2].1 = serde_json::json!({"version": 3, "agent_id": "parent",
            "children": [link("one", FIRST, &hashes[0]), link("two", SECOND, &hashes[1])]});
        edit(&mut runs, &hashes);
        // Re-seal everything after the edit: the signer is honest, the links are not.
        chain.clear();
        for (index, (run, summary)) in runs.iter().enumerate() {
            // A re-sealed child has a new hash; the parent's link follows it.
            let mut text = summary.to_string();
            if index == 2 {
                for (old, new) in hashes.iter().zip(&chain) {
                    text = text.replace(old, &new.content_hash);
                }
            }
            push(&mut chain, run, &serde_json::from_str(&text).unwrap());
        }
        chain
    }

    fn check(chain: &[ExecutionReceipt]) -> Result<VerificationReport, ReedeError> {
        let signer = InMemoryReceiptSigner::new(SigningKey::from_bytes(&[7; 32]));
        verify_export(
            chain,
            &signer.verifying_key(),
            &VerificationPolicy::default(),
        )
    }

    fn reason(chain: &[ExecutionReceipt]) -> String {
        check(chain).unwrap_err().to_string()
    }

    #[test]
    fn a_parent_with_two_children_verifies_as_one_chain() {
        assert_eq!(check(&linked(|_, _| {})).unwrap().receipt_count, 3);
    }

    #[test]
    fn a_child_receipt_swapped_for_another_runs_is_rejected() {
        let chain = linked(|runs, hashes| {
            runs[2].1["children"][0]["receipt_hash"] = hashes[1].clone().into();
        });
        assert!(reason(&chain).contains("belongs to another run"));
    }

    #[test]
    fn a_tampered_link_is_rejected() {
        for (field, value) in [
            ("step", "three"),
            ("agent_id", "other"),
            ("run_id", "00000000-0000-4000-8000-0000000000ff"),
        ] {
            let chain = linked(|runs, _| runs[2].1["children"][0][field] = value.into());
            assert!(check(&chain).is_err(), "{field}");
        }
        // The child names another parent, and one the parent does not list.
        let chain = linked(|runs, _| runs[0].1["parent"]["agent_id"] = "other".into());
        assert!(reason(&chain).contains("does not name its parent"));
        let chain = linked(|runs, _| {
            runs[2].1["children"].as_array_mut().unwrap().remove(0);
        });
        assert!(reason(&chain).contains("does not list its child"));
        // Editing the signed summary after signing fails before any link is read.
        let mut chain = linked(|_, _| {});
        chain[2].payload_summary = chain[2].payload_summary.replace("\"one\"", "\"1\"");
        assert!(check(&chain).is_err());
    }

    #[test]
    fn a_missing_child_is_rejected() {
        let chain = linked(|runs, _| {
            runs[2].1["children"][1]["receipt_hash"] = "0".repeat(64).into();
        });
        assert!(reason(&chain).contains("child receipt is missing"));
        let chain = linked(|runs, _| {
            runs[2].1["children"][1]
                .as_object_mut()
                .unwrap()
                .remove("receipt_hash");
        });
        assert!(reason(&chain).contains("no linked receipt"));
        // A child the parent did not see end need not have a receipt here.
        let chain = linked(|runs, _| {
            runs[2].1["children"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!({
                "step": "three", "agent_id": "child",
                "run_id": "00000000-0000-4000-8000-0000000000b3",
                "status": "unfinished", "tokens": 0}));
        });
        assert!(check(&chain).is_ok());
    }
}
