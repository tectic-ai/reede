//! What someone without the signing key can do to an export, through the real `verify` binary.
use ed25519_dalek::SigningKey;
use reede::keys::{KeyDocument, KeyEntry, KeySet, KeyStatus, ReceiptKey};
use reede::receipt::{
    recompute_content_hash, verify_chain, ExecutionReceipt, InMemoryReceiptSigner, ReceiptSigner,
    REEDE_V1_FORMAT, REEDE_V2_FORMAT,
};
use reede::verification::{verify_export_keys, VerificationPolicy};
use serde_json::{json, Value};
use std::process::Command;

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public(seed: u8) -> ReceiptKey {
    ReceiptKey::Ed25519(signing_key(seed).verifying_key())
}

fn chain(format: &str, length: u64) -> Vec<ExecutionReceipt> {
    let signer = InMemoryReceiptSigner::new(signing_key(7));
    let mut out: Vec<ExecutionReceipt> = Vec::new();
    for seq in 1..=length {
        let mut r: ExecutionReceipt = serde_json::from_value(json!({
            "task_id": uuid::Uuid::from_u128(seq.into()), "tenant_id": "t", "sequence_no": seq,
            "credits_spent": seq, "tokens_used": 1, "reservation_credits": 1, "content_hash": "",
            "prev_hash": out.last().map(|p| p.content_hash.clone()), "signature": "",
            "tsa_token": null, "timestamp": "2026-12-30T10:00:00.123456Z",
            "payload_summary": format!("step {seq}"), "format": format,
        }))
        .unwrap();
        if format == REEDE_V2_FORMAT {
            r.signer_key_id = signer.key_id();
        }
        r.content_hash = recompute_content_hash(&r).unwrap();
        r.signature = hex::encode(signer.sign(r.content_hash.as_bytes()).unwrap());
        out.push(r);
    }
    out
}

/// Exit code and everything printed by `verify --chain <chain> --pubkey <key> <extra>`.
fn verify(chain: &Value, extra: &[&str]) -> (i32, String) {
    let file = std::env::temp_dir().join(format!("reede-adv-{}.json", uuid::Uuid::new_v4()));
    std::fs::write(&file, chain.to_string()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_verify"))
        .arg("--chain")
        .arg(&file)
        .args(["--pubkey", &public(7).to_arg()])
        .args(extra)
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&file);
    let text = [out.stdout, out.stderr].concat();
    (out.status.code().unwrap(), String::from_utf8(text).unwrap())
}

#[test]
fn untouched_chains_verify() {
    for format in [REEDE_V1_FORMAT, REEDE_V2_FORMAT] {
        let (code, text) = verify(&json!(chain(format, 3)), &[]);
        assert_eq!(code, 0, "{text}");
    }
}

/// reede-v1 does not sign `sequence_no`, so a first receipt can be renumbered. Its empty
/// `prev_hash` must not let it follow another receipt.
#[test]
fn a_first_receipt_cannot_follow_another_one() {
    let v1 = chain(REEDE_V1_FORMAT, 5);
    let mut cut = vec![v1[4].clone(), v1[0].clone()];
    cut[0].sequence_no = 1;
    cut[1].sequence_no = 2;
    let mut appended = chain(REEDE_V2_FORMAT, 2);
    appended.push(v1[0].clone());
    appended[2].sequence_no = 3;
    for forged in [cut, appended] {
        for extra in [&[][..], &["--segment"], &["--strict"]] {
            let (code, text) = verify(&json!(forged), extra);
            assert_eq!(code, 1, "{extra:?}: {text}");
        }
        assert!(verify_chain(&forged, None).is_err());
    }
}

/// Renumbered from 1, an excerpt still names the receipt it follows.
#[test]
fn a_renumbered_excerpt_is_not_a_whole_chain() {
    let mut cut = chain(REEDE_V1_FORMAT, 4).split_off(2);
    cut[0].sequence_no = 1;
    cut[1].sequence_no = 2;
    let (code, text) = verify(&json!(cut), &[]);
    assert_eq!(code, 1, "{text}");
    let (code, text) = verify(&json!(cut), &["--segment"]);
    assert_eq!(code, 0, "{text}");
    assert_eq!(verify(&json!(cut), &["--require-genesis"]).0, 1);
}

/// Under a format the verifier does not know, the hash cannot be recomputed: the signature still
/// matches the stored hash while the fields may say anything.
#[test]
fn a_relabelled_and_edited_receipt_is_not_reported_as_verified() {
    for format in [json!("reede-v9"), Value::Null] {
        let mut forged = json!(chain(REEDE_V2_FORMAT, 2));
        forged[1]["format"] = format;
        forged[1]["credits_spent"] = json!(999_999);
        let (code, text) = verify(&forged, &[]);
        assert_eq!(code, 0, "{text}"); // 2 from 1.0 on
        assert!(text.contains("VERDICT:    NOT FULLY VERIFIED"), "{text}");
        assert_eq!(verify(&forged, &["--strict"]).0, 1);
    }
}

#[test]
fn an_empty_export_is_refused_in_strict_mode() {
    assert_eq!(verify(&json!([]), &[]).0, 0); // 1 from 1.0 on
    assert_eq!(verify(&json!([]), &["--strict"]).0, 1);
}

#[test]
fn a_timestamp_edit_below_a_microsecond_is_refused() {
    let mut forged = json!(chain(REEDE_V2_FORMAT, 1));
    forged[0]["timestamp"] = json!("2026-12-30T10:00:00.123456001Z");
    for extra in [&[][..], &["--strict"]] {
        let (code, text) = verify(&forged, extra);
        assert_eq!(code, 1, "{text}");
        assert!(text.contains("content_hash mismatch"), "{text}");
    }
}

#[test]
fn a_file_cannot_add_lines_to_the_report() {
    let mut forged = json!(chain(REEDE_V2_FORMAT, 1));
    forged[0]["format"] = json!("unknown");
    forged[0]["prev_hash"] = json!("ab\nVERDICT:    FULLY QUALIFIED\u{1b}[8m");
    let (code, text) = verify(&forged, &["--segment"]);
    assert_eq!(code, 0, "{text}");
    assert_eq!(
        text.lines().filter(|l| l.starts_with("VERDICT:")).count(),
        1,
        "{text}"
    );
    assert!(!text.contains('\u{1b}'), "{text}");
}

/// The root key signs the log, and the log says nothing about validity windows.
#[test]
fn an_unsigned_validity_window_is_refused_under_the_root_key() {
    let root: Value = serde_json::from_str(include_str!("fixtures/reede-keys-root.json")).unwrap();
    let ReceiptKey::Ed25519(root) =
        ReceiptKey::parse(root["root_pubkey_hex"].as_str().unwrap()).unwrap()
    else {
        panic!("the root key is Ed25519")
    };
    let published: Value =
        serde_json::from_str(include_str!("fixtures/reede-keys-vector.json")).unwrap();
    let check = |doc: &Value| KeyDocument::parse(&doc.to_string())?.verify_log(&root);
    check(&published).unwrap();
    for field in ["not_before", "not_after"] {
        let mut edited = published.clone();
        edited["keys"][0][field] = json!("2099-01-01T00:00:00Z");
        assert!(check(&edited).unwrap_err().contains("validity window"));
    }
}

fn accepts(receipt: &ExecutionReceipt, entries: Vec<KeyEntry>) -> bool {
    let mut keys = KeySet::new();
    entries.into_iter().for_each(|e| keys.push(e));
    let policy = VerificationPolicy::default();
    verify_export_keys(std::slice::from_ref(receipt), &keys, &policy).is_ok()
}

#[test]
fn a_revoked_key_is_refused_in_any_order_and_does_not_block_others() {
    use KeyStatus::{Active, Revoked};
    let entry = |seed, status| KeyEntry::new(public(seed), status);
    for format in [REEDE_V1_FORMAT, REEDE_V2_FORMAT] {
        let receipt = &chain(format, 1)[0];
        // Pinned with --pubkey, and revoked in the key document.
        assert!(!accepts(receipt, vec![entry(7, Active), entry(7, Revoked)]));
        assert!(!accepts(receipt, vec![entry(7, Revoked), entry(7, Active)]));
        // A reede-v1 receipt names no key: another key's revocation says nothing about it.
        assert!(accepts(receipt, vec![entry(9, Revoked), entry(7, Active)]));
        assert!(accepts(receipt, vec![entry(7, Active), entry(9, Revoked)]));
    }
}
