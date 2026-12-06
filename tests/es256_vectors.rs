//! The independently generated ES256, mixed-chain and key-document fixtures
//! (scripts/gen_es256_vectors.py), checked through the library and the shipping `verify` binary.
use reede::keys::ReceiptKey;
use reede::receipt::{recompute_content_hash, verify_receipt_with, ExecutionReceipt};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn fixture(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn receipt(v: &Value) -> ExecutionReceipt {
    serde_json::from_value(v.clone()).unwrap()
}

fn chain_file(dir: &Path, name: &str, chain: &[Value]) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, serde_json::to_vec(chain).unwrap()).unwrap();
    path
}

fn verify(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_verify"))
        .args(args)
        .output()
        .unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("reede-es256-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn es256_vector_hash_matches_the_independent_generator_and_verifies() {
    let v = fixture("reede-v2-es256-vector.json");
    let r = receipt(&v["receipt"]);
    assert_eq!(
        recompute_content_hash(&r).unwrap(),
        v["expected_content_hash"]
    );
    let key = ReceiptKey::parse(v["pubkey_hex"].as_str().unwrap()).unwrap();
    assert!(r.signer_key_id.as_deref() == Some(key.key_id().as_str()));
    verify_receipt_with(&r, &key).unwrap();

    // through the binary: strict (a segment, seq 2), and plain with --segment
    let dir = tmp("single");
    let file = chain_file(&dir, "c.json", &[v["receipt"].clone()]);
    let pk = v["pubkey_hex"].as_str().unwrap();
    let head = r.content_hash.as_str();
    let out = verify(&[
        "--chain",
        file.to_str().unwrap(),
        "--pubkey",
        pk,
        "--expected-head",
        head,
        "--expected-count",
        "1",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["signature_algs"], serde_json::json!(["es256"]));
    let out = verify(&[
        "--chain",
        file.to_str().unwrap(),
        "--pubkey",
        pk,
        "--segment",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(
        text(&out).contains("SIGNATURES: VERIFIED (es256, 1 links)"),
        "{}",
        text(&out)
    );

    // tampering any signed field breaks it
    let mut bad = v["receipt"].clone();
    bad["credits_spent"] = Value::from(1);
    let file = chain_file(&dir, "bad.json", &[bad]);
    assert_eq!(
        verify(&[
            "--chain",
            file.to_str().unwrap(),
            "--pubkey",
            pk,
            "--segment"
        ])
        .status
        .code(),
        Some(1)
    );
}

#[test]
fn negative_vectors_are_each_rejected_with_the_expected_reason() {
    let dir = tmp("neg");
    for case in fixture("reede-v2-es256-negative-vectors.json")["cases"]
        .as_array()
        .unwrap()
    {
        let name = case["name"].as_str().unwrap();
        let key = ReceiptKey::parse(case["pubkey_hex"].as_str().unwrap()).unwrap();
        let err = verify_receipt_with(&receipt(&case["receipt"]), &key)
            .expect_err(name)
            .to_string();
        let want = case["error_contains"].as_str().unwrap();
        assert!(err.contains(want), "{name}: {err}");

        // and the binary agrees, strict and plain
        let file = chain_file(&dir, &format!("{name}.json"), &[case["receipt"].clone()]);
        let pk = case["pubkey_hex"].as_str().unwrap();
        let out = verify(&["--chain", file.to_str().unwrap(), "--pubkey", pk, "--json"]);
        assert_eq!(out.status.code(), Some(1), "{name}: {}", text(&out));
        assert!(text(&out).contains(want), "{name}: {}", text(&out));
        let out = verify(&[
            "--chain",
            file.to_str().unwrap(),
            "--pubkey",
            pk,
            "--segment",
        ]);
        assert_eq!(out.status.code(), Some(1), "{name}: {}", text(&out));
    }
}

#[test]
fn mixed_chain_verifies_with_both_keys_and_only_both() {
    let v = fixture("reede-v2-mixed-chain-vector.json");
    let chain = v["chain"].as_array().unwrap();
    let keys = [
        v["ed25519_pubkey_hex"].as_str().unwrap(),
        v["pubkey_hex"].as_str().unwrap(),
    ];
    let dir = tmp("mixed");
    let file = chain_file(&dir, "chain.json", chain);
    let f = file.to_str().unwrap();
    let head = v["expected_head"].as_str().unwrap();

    let out = verify(&[
        "--chain",
        f,
        "--pubkey",
        keys[0],
        "--pubkey",
        keys[1],
        "--require-genesis",
        "--expected-head",
        head,
        "--expected-count",
        "4",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        report["signature_algs"],
        serde_json::json!(["ed25519", "es256"])
    );
    assert_eq!(report["completeness"], "verified_against_trusted_boundary");

    let out = verify(&["--chain", f, "--pubkey", keys[1], "--pubkey", keys[0]]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(
        text(&out).contains("SIGNATURES: VERIFIED (ed25519+es256, 4 links)"),
        "{}",
        text(&out)
    );

    // either key alone stops at the other algorithm's first link
    for only in keys {
        let out = verify(&["--chain", f, "--pubkey", only, "--json"]);
        assert_eq!(out.status.code(), Some(1), "{only}: {}", text(&out));
    }
}

#[test]
fn key_document_with_a_signed_log_drives_the_mixed_chain() {
    let dir = tmp("doc");
    let chain = fixture("reede-v2-mixed-chain-vector.json")["chain"].clone();
    let file = chain_file(&dir, "chain.json", chain.as_array().unwrap());
    let f = file.to_str().unwrap();
    let doc = fixture_path("reede-keys-vector.json");
    let d = doc.to_str().unwrap();
    let root = fixture("reede-keys-root.json")["root_pubkey_hex"]
        .as_str()
        .unwrap()
        .to_string();

    // keys document alone (log unchecked) and with the right root
    let out = verify(&["--chain", f, "--keys", d, "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let out = verify(&["--chain", f, "--keys", d, "--keys-root", &root, "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));

    // a different root, and a root without a document
    let wrong = "22".repeat(32);
    let out = verify(&["--chain", f, "--keys", d, "--keys-root", &wrong, "--json"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert_eq!(
        verify(&["--chain", f, "--keys-root", &root]).status.code(),
        Some(1)
    );

    // a tampered log entry (the retire is rewritten to happen earlier) fails the root check
    let mut tampered = fixture("reede-keys-vector.json");
    tampered["log"][2]["at"] = Value::from("2020-01-01T00:00:00Z");
    let t = dir.join("tampered-keys.json");
    fs::write(&t, serde_json::to_vec(&tampered).unwrap()).unwrap();
    let out = verify(&[
        "--chain",
        f,
        "--keys",
        t.to_str().unwrap(),
        "--keys-root",
        &root,
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));

    // a revoked key in the document refuses its receipts
    let mut revoked = fixture("reede-keys-vector.json");
    revoked["keys"][1]["status"] = Value::from("revoked");
    let r = dir.join("revoked-keys.json");
    fs::write(&r, serde_json::to_vec(&revoked).unwrap()).unwrap();
    let out = verify(&["--chain", f, "--keys", r.to_str().unwrap(), "--json"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("revoked"), "{}", text(&out));
}

#[test]
fn single_ed25519_pubkey_keeps_its_original_output() {
    // The default path must not change: the existing v2 vector, bare hex, original wording.
    let v = fixture("reede-v2-vector.json");
    let dir = tmp("ed");
    let file = chain_file(&dir, "c.json", &[v["receipt"].clone()]);
    let out = verify(&[
        "--chain",
        file.to_str().unwrap(),
        "--pubkey",
        v["pubkey_hex"].as_str().unwrap(),
        "--segment",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(
        text(&out).contains("SIGNATURES: VERIFIED (ed25519, 1 links)"),
        "{}",
        text(&out)
    );
    let out = verify(&[
        "--chain",
        file.to_str().unwrap(),
        "--pubkey",
        v["pubkey_hex"].as_str().unwrap(),
        "--json",
        "--expected-count",
        "1",
        "--expected-head",
        v["receipt"]["content_hash"].as_str().unwrap(),
    ]);
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        report.get("signature_algs").is_none(),
        "single-key report is unchanged"
    );
}

/// RFC 3161 validation and the ES256 key set work together: the report carries the timestamp
/// tier AND the algorithms, and a bad token leaves authenticity intact (exit 2, not 1).
#[cfg(feature = "rfc3161")]
#[test]
fn timestamp_tier_and_signature_algs_share_one_report() {
    let v = fixture("reede-v2-mixed-chain-vector.json");
    let mut chain = v["chain"].as_array().unwrap().clone();
    let keys = [
        v["ed25519_pubkey_hex"].as_str().unwrap(),
        v["pubkey_hex"].as_str().unwrap(),
    ];
    let dir = tmp("tsa");
    let rfc = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rfc3161");
    let ca = rfc.join("cacert.crt");
    let run = |chain: &[Value]| {
        let file = chain_file(&dir, "c.json", chain);
        let out = verify(&[
            "--chain",
            file.to_str().unwrap(),
            "--pubkey",
            keys[0],
            "--pubkey",
            keys[1],
            "--tsa-ca",
            ca.to_str().unwrap(),
            "--json",
        ]);
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        (out.status.code(), report)
    };

    let (code, report) = run(&chain);
    assert_eq!(code, Some(0), "{report}");
    assert_eq!(report["timestamp"], "absent");
    assert_eq!(
        report["signature_algs"],
        serde_json::json!(["ed25519", "es256"])
    );

    // a genuine token over other data on an ES256-signed receipt: invalid tier, still authentic
    let token = fs::read_to_string(rfc.join("token.tsr.b64")).unwrap();
    chain[3]["tsa_token"] = Value::from(token.trim());
    let (code, report) = run(&chain);
    assert_eq!(code, Some(2), "{report}");
    assert_eq!(report["authentic"], true);
    assert_eq!(report["timestamp"], "invalid");
    assert_eq!(
        report["signature_algs"],
        serde_json::json!(["ed25519", "es256"])
    );
}
