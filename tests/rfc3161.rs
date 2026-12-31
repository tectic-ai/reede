//! RFC 3161 validation against a real FreeTSA token (see tests/fixtures/rfc3161/README.md).
use base64::{engine::general_purpose::STANDARD, Engine};
use reede::receipt::ExecutionReceipt;
use reede::timestamp::validate_token;
use reede::verification::{apply_timestamp_validation, verify_export, VerificationPolicy};
use sha2::{Digest, Sha256};
use std::process::Command;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/rfc3161/");
const GEN_TIME: &str = "2026-11-21T15:43:30Z";

fn read(name: &str) -> Vec<u8> {
    std::fs::read(format!("{DIR}{name}")).unwrap()
}
fn token() -> String {
    String::from_utf8(read("token.tsr.b64")).unwrap()
}
fn imprint() -> Vec<u8> {
    Sha256::digest(read("data.txt")).to_vec()
}

#[test]
fn real_freetsa_token_validates() {
    let v = validate_token(&token(), &imprint(), &read("cacert.crt")).unwrap();
    assert_eq!(v.gen_time_rfc3339(), GEN_TIME);
}

#[test]
fn tampered_imprint_is_invalid() {
    let mut bad = imprint();
    bad[0] ^= 1;
    let e = validate_token(&token(), &bad, &read("cacert.crt")).unwrap_err();
    assert!(e.contains("imprint"), "{e}");
}

#[test]
fn wrong_ca_is_invalid() {
    let e = validate_token(&token(), &imprint(), &read("other-ca.crt")).unwrap_err();
    assert!(e.contains("does not chain"), "{e}");
}

#[test]
fn tampered_token_body_is_invalid() {
    let raw = STANDARD.decode(token()).unwrap();
    // One flipped byte at every 7th offset: parse, imprint, digest or signature must reject each.
    for i in (0..raw.len()).step_by(7) {
        let mut t = raw.clone();
        t[i] ^= 1;
        // A flip in an unsigned, unused field (e.g. the outer digestAlgorithms set) may still
        // validate, but never to a different attested time.
        if let Ok(v) = validate_token(&STANDARD.encode(t), &imprint(), &read("cacert.crt")) {
            assert_eq!(v.gen_time_rfc3339(), GEN_TIME, "byte {i} flipped");
        }
    }
}

#[test]
fn truncated_and_garbage_tokens_are_invalid_without_panic() {
    let ca = read("cacert.crt");
    let raw = STANDARD.decode(token()).unwrap();
    for n in (0..raw.len()).step_by(13) {
        assert!(validate_token(&STANDARD.encode(&raw[..n]), &imprint(), &ca).is_err());
    }
    for junk in ["", "!!!", "AAAA", &STANDARD.encode([0x30, 0x80, 0xff])] {
        assert!(validate_token(junk, &imprint(), &ca).is_err());
    }
    assert!(validate_token(&token(), &imprint(), b"not pem").is_err());
    for empty in [&b""[..], b"\n", b"\r\n\r\n", b" \n"] {
        let e = validate_token(&token(), &imprint(), empty).unwrap_err();
        assert_eq!(e, "CA bundle is empty");
    }
}

fn vector() -> (Vec<ExecutionReceipt>, String) {
    let doc: serde_json::Value = serde_json::from_slice(&read("../reede-v1-vector.json")).unwrap();
    let r: ExecutionReceipt = serde_json::from_value(doc["receipt"].clone()).unwrap();
    (vec![r], doc["pubkey_hex"].as_str().unwrap().into())
}

#[test]
fn report_tiers_are_independent_of_authenticity() {
    let (mut chain, pk) = vector();
    let key = ed25519_dalek::VerifyingKey::try_from(hex::decode(pk).unwrap().as_slice()).unwrap();
    let ca = read("cacert.crt");
    let policy = VerificationPolicy::default();

    let mut r = verify_export(&chain, &key, &policy).unwrap();
    assert_eq!(r.timestamp, "absent");
    apply_timestamp_validation(&mut r, &chain, &ca);
    assert_eq!(r.timestamp, "absent");

    // A genuine token that covers other data: present, invalid, receipt still authentic.
    chain[0].tsa_token = Some(token());
    let mut r = verify_export(&chain, &key, &policy).unwrap();
    assert_eq!(r.timestamp, "present_not_validated");
    apply_timestamp_validation(&mut r, &chain, &ca);
    assert_eq!(r.timestamp, "invalid");
    assert!(r.timestamp_detail.is_some() && r.authentic);
    assert_eq!(r.legally_qualified, None);
}

#[test]
fn cli_exits_2_on_invalid_token_and_keeps_authenticity() {
    let (mut chain, pk) = vector();
    chain[0].tsa_token = Some(token());
    let dir = std::env::temp_dir().join(format!("reede-rfc3161-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("chain.json");
    std::fs::write(&path, serde_json::to_vec(&chain).unwrap()).unwrap();
    let run = |extra: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_verify"))
            .args(["--chain", path.to_str().unwrap(), "--pubkey", &pk, "--json"])
            .args(extra)
            .output()
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        (out.status.code(), v)
    };
    let (code, v) = run(&[]);
    assert_eq!(code, Some(0));
    assert_eq!(v["timestamp"], "present_not_validated");
    assert!(v["legally_qualified"].is_null());
    let ca = format!("{DIR}cacert.crt");
    let (code, v) = run(&["--tsa-ca", &ca, "--tsa-qualified"]);
    assert_eq!(code, Some(2));
    assert_eq!(v["authentic"], true);
    assert_eq!(v["timestamp"], "invalid");
    assert_eq!(v["legally_qualified"], "asserted_by_caller");
    std::fs::remove_dir_all(dir).ok();
}
