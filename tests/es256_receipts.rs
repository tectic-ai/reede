//! ES256 receipts through the public API: both directions for every gate (docs/design/es256-signatures.md).
use chrono::{TimeZone, Utc};
use ed25519_dalek::{Signer, SigningKey};
use p256::ecdsa::Signature as P256Signature;
use reede::keys::{KeyDocEntry, KeyDocument, KeyEntry, KeyLogEntry, KeyStatus, ReceiptKey};
use reede::receipt::{
    emit_execution_receipt, recompute_content_hash_reede_v1, recompute_content_hash_reede_v2,
    verify_receipt_with, ExecutionReceipt, InMemoryReceiptSigner, InMemoryReceiptStore,
    ReceiptSigner, ReceiptStore, REEDE_V1_FORMAT,
};
use reede::verification::{verify_export_keys, verify_export_with_key, VerificationPolicy};
use reede::{InMemoryEs256Signer, KeySet};
use uuid::Uuid;

fn es() -> InMemoryEs256Signer {
    InMemoryEs256Signer::from_seed(&[7u8; 32]).unwrap()
}

fn ed() -> InMemoryReceiptSigner {
    InMemoryReceiptSigner::new(SigningKey::from_bytes(&[7u8; 32]))
}

async fn emit(signer: &dyn ReceiptSigner, store: &InMemoryReceiptStore, n: &str) {
    emit_execution_receipt(signer, store, Uuid::new_v4(), "t1", n, 1, 2, 3, None)
        .await
        .unwrap();
}

async fn chain_of(signers: &[&dyn ReceiptSigner]) -> Vec<ExecutionReceipt> {
    let store = InMemoryReceiptStore::new();
    for (i, s) in signers.iter().enumerate() {
        emit(*s, &store, &format!("step {i}")).await;
    }
    store.chain("t1").await.unwrap()
}

/// Re-hash and re-sign `r` with `signer` after `edit`, so only the property under test differs.
fn resign(
    r: &ExecutionReceipt,
    signer: &dyn ReceiptSigner,
    edit: impl FnOnce(&mut ExecutionReceipt),
) -> ExecutionReceipt {
    let mut out = r.clone();
    edit(&mut out);
    out.content_hash = match out.format.as_deref() {
        Some(REEDE_V1_FORMAT) => recompute_content_hash_reede_v1(&out),
        _ => recompute_content_hash_reede_v2(&out),
    };
    out.signature = hex::encode(signer.sign(out.content_hash.as_bytes()).unwrap());
    out
}

fn es_key() -> ReceiptKey {
    es().public_key()
}

fn ed_key() -> ReceiptKey {
    ReceiptKey::Ed25519(ed().verifying_key())
}

#[tokio::test]
async fn es256_receipt_verifies_and_carries_prefixed_key_id() {
    let chain = chain_of(&[&es()]).await;
    let r = &chain[0];
    assert!(r.signer_key_id.as_deref().unwrap().starts_with("es256:"));
    assert_eq!(r.signature.len(), 128);
    verify_receipt_with(r, &es_key()).unwrap();
}

#[tokio::test]
async fn es256_gates_fire_on_bad_input() {
    let chain = chain_of(&[&es()]).await;
    let r = &chain[0];

    // tampered content
    let mut t = r.clone();
    t.payload_summary = "other".into();
    assert!(verify_receipt_with(&t, &es_key()).is_err());

    // a different ES256 key
    let other = InMemoryEs256Signer::from_seed(&[8u8; 32])
        .unwrap()
        .public_key();
    assert!(verify_receipt_with(r, &other).is_err());

    // an Ed25519 key never verifies an ES256 receipt, even the one with the same seed bytes
    assert!(verify_receipt_with(r, &ed_key()).is_err());

    // key-id prefix mismatch: well-formed, validly signed by the ES256 key, but names another id
    let wrong_id = resign(r, &es(), |x| {
        x.signer_key_id = Some("es256:0000000000000000".into())
    });
    let err = verify_receipt_with(&wrong_id, &es_key())
        .unwrap_err()
        .to_string();
    assert!(err.contains("signer_key_id"), "{err}");
    // and a bare (Ed25519-style) id under an ES256 key is also refused
    let bare = resign(r, &es(), |x| {
        x.signer_key_id = Some(r.signer_key_id.clone().unwrap().replace("es256:", ""))
    });
    assert!(verify_receipt_with(&bare, &es_key()).is_err());

    // high-S twin of a valid signature
    let low = P256Signature::from_slice(&hex::decode(&r.signature).unwrap()).unwrap();
    let (rs, ss) = low.split_scalars();
    let high = P256Signature::from_scalars(rs, -ss).unwrap();
    let mut h = r.clone();
    h.signature = hex::encode(high.to_bytes());
    let err = verify_receipt_with(&h, &es_key()).unwrap_err().to_string();
    assert!(err.contains("high S"), "{err}");

    // 63 and 65 byte signatures
    for len in [63usize, 65] {
        let mut s = r.clone();
        s.signature = hex::encode(vec![1u8; len]);
        assert!(verify_receipt_with(&s, &es_key()).is_err());
    }
}

#[tokio::test]
async fn ed25519_receipt_is_not_accepted_by_an_es256_key() {
    let chain = chain_of(&[&ed()]).await;
    verify_receipt_with(&chain[0], &ed_key()).unwrap();
    assert!(verify_receipt_with(&chain[0], &es_key()).is_err());
}

#[tokio::test]
async fn es256_on_reede_v1_is_refused() {
    let chain = chain_of(&[&es()]).await;
    // A v1 receipt has no signer_key_id in its hash, so nothing binds the algorithm: refuse.
    let v1 = resign(&chain[0], &es(), |x| {
        x.format = Some(REEDE_V1_FORMAT.into());
        x.signer_key_id = None;
    });
    let err = verify_receipt_with(&v1, &es_key()).unwrap_err().to_string();
    assert!(err.contains("requires reede-v2"), "{err}");
}

#[tokio::test]
async fn es256_prefix_under_an_ed25519_key_is_refused() {
    // Signed with the Ed25519 key but labelled ES256: a relabelled signature.
    let chain = chain_of(&[&ed()]).await;
    let relabelled = resign(&chain[0], &ed(), |x| {
        x.signer_key_id = Some("es256:0000000000000000".into())
    });
    let err = verify_receipt_with(&relabelled, &ed_key())
        .unwrap_err()
        .to_string();
    assert!(err.contains("ES256 key"), "{err}");
}

fn all_keys() -> KeySet {
    let mut set = KeySet::new();
    set.push_key(ed_key());
    set.push_key(es_key());
    set
}

#[tokio::test]
async fn mixed_chain_verifies_only_with_both_keys() {
    // Ed25519, Ed25519, then ES256 after a rotation.
    let chain = chain_of(&[&ed(), &ed(), &es(), &es()]).await;
    let policy = VerificationPolicy {
        require_genesis: true,
        ..Default::default()
    };
    let report = verify_export_keys(&chain, &all_keys(), &policy).unwrap();
    assert_eq!(report.signature_algs, vec!["ed25519", "es256"]);
    assert_eq!(report.receipt_count, 4);

    let mut only_ed = KeySet::new();
    only_ed.push_key(ed_key());
    assert!(verify_export_keys(&chain, &only_ed, &policy).is_err());
    let mut only_es = KeySet::new();
    only_es.push_key(es_key());
    assert!(verify_export_keys(&chain, &only_es, &policy).is_err());
    // a single ES256 key against a pure ES256 chain
    let es_chain = chain_of(&[&es(), &es()]).await;
    verify_export_with_key(&es_chain, &es_key(), &policy).unwrap();
    // a single Ed25519 key against the mixed chain stops at the ES256 link
    assert!(verify_export_with_key(&chain, &ed_key(), &policy).is_err());
}

#[tokio::test]
async fn key_status_and_window_gate_the_set() {
    let chain = chain_of(&[&ed(), &es()]).await;
    let policy = VerificationPolicy::default();
    let entry = |key: ReceiptKey, status, nb, na| {
        KeyEntry::new(key, status)
            .with_not_before(nb)
            .with_not_after(na)
    };
    let past = Utc.with_ymd_and_hms(2020, 1, 1, 0, 0, 0).single();
    // revoked ES256 key
    let mut set = KeySet::new();
    set.push_key(ed_key());
    set.push(entry(es_key(), KeyStatus::Revoked, None, None));
    assert!(verify_export_keys(&chain, &set, &policy).is_err());
    // retired is fine
    let mut set = KeySet::new();
    set.push_key(ed_key());
    set.push(entry(es_key(), KeyStatus::Retired, None, None));
    verify_export_keys(&chain, &set, &policy).unwrap();
    // receipts are newer than a not_after in the past
    let mut set = KeySet::new();
    set.push_key(ed_key());
    set.push(entry(es_key(), KeyStatus::Active, None, past));
    assert!(verify_export_keys(&chain, &set, &policy).is_err());
}

#[test]
fn pubkey_args_round_trip_and_reject_garbage() {
    for key in [ed_key(), es_key()] {
        let again = ReceiptKey::parse(&key.to_arg()).unwrap();
        assert_eq!(again.key_id(), key.key_id());
        let again = ReceiptKey::from_jwk(&key.to_jwk()).unwrap();
        assert_eq!(again.key_id(), key.key_id());
    }
    assert!(ReceiptKey::parse("es256:zz").is_err());
    assert!(ReceiptKey::parse("es256:04aa").is_err());
    assert!(ReceiptKey::parse("abcd").is_err());
}

// ---- key document and change log -------------------------------------------------------------

fn root() -> SigningKey {
    SigningKey::from_bytes(&[0x11u8; 32])
}

fn log_entry(seq: u64, prev: &str, action: &str, key: &ReceiptKey) -> KeyLogEntry {
    let mut e = KeyLogEntry {
        seq,
        at: format!("2026-11-2{seq}T10:00:00Z"),
        action: action.into(),
        key_id: key.key_id(),
        alg: key.alg().into(),
        jwk: key.to_jwk(),
        prev_entry_hash: prev.into(),
        sig: String::new(),
    };
    e.sig = hex::encode(root().sign(e.entry_hash().unwrap().as_bytes()).to_bytes());
    e
}

fn doc_entry(key: &ReceiptKey, status: KeyStatus) -> KeyDocEntry {
    KeyDocEntry {
        id: key.key_id(),
        alg: key.alg().into(),
        jwk: key.to_jwk(),
        status,
        not_before: None,
        not_after: None,
    }
}

fn rotated_doc() -> KeyDocument {
    let (a, b) = (ed_key(), es_key());
    let e1 = log_entry(1, "", "add", &a);
    let e2 = log_entry(2, &e1.entry_hash().unwrap(), "add", &b);
    let e3 = log_entry(3, &e2.entry_hash().unwrap(), "retire", &a);
    KeyDocument {
        version: 1,
        keys: vec![
            doc_entry(&a, KeyStatus::Retired),
            doc_entry(&b, KeyStatus::Active),
        ],
        log: vec![e1, e2, e3],
    }
}

#[test]
fn key_document_log_verifies_and_every_tamper_fails() {
    let root_pub = root().verifying_key();
    let doc = rotated_doc();
    doc.verify_log(&root_pub).unwrap();
    assert_eq!(doc.key_set().unwrap().entries().len(), 2);

    // wrong root
    let other = SigningKey::from_bytes(&[0x12u8; 32]).verifying_key();
    assert!(doc.verify_log(&other).is_err());
    // status in the document that the log does not imply
    let mut d = doc.clone();
    d.keys[0].status = KeyStatus::Active;
    assert!(d.verify_log(&root_pub).is_err());
    // dropped middle entry
    let mut d = doc.clone();
    d.log.remove(1);
    assert!(d.verify_log(&root_pub).is_err());
    // edited entry body without re-signing
    let mut d = doc.clone();
    d.log[0].at = "2030-01-01T00:00:00Z".into();
    assert!(d.verify_log(&root_pub).is_err());
    // retiring a key that was never added
    let mut d = doc.clone();
    d.log.insert(0, log_entry(1, "", "retire", &es_key()));
    assert!(d.verify_log(&root_pub).is_err());
    // declared id that does not match the jwk
    let mut d = doc.clone();
    d.keys[1].id = "es256:0000000000000000".into();
    assert!(d.key_set().is_err());
    // round trip through JSON text
    let text = serde_json::to_string(&doc).unwrap();
    KeyDocument::parse(&text)
        .unwrap()
        .verify_log(&root_pub)
        .unwrap();
    assert!(KeyDocument::parse(&text.replace("\"version\":1", "\"version\":2")).is_err());
}

#[tokio::test]
async fn rotated_chain_verifies_against_the_document_set() {
    let chain = chain_of(&[&ed(), &es()]).await;
    let set = rotated_doc().key_set().unwrap();
    let report = verify_export_keys(&chain, &set, &VerificationPolicy::default()).unwrap();
    assert_eq!(report.signature_algs, vec!["ed25519", "es256"]);
}
