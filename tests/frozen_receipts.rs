//! The frozen receipts of `tests/fixtures/frozen` (docs/receipt-compatibility.md) through the real
//! binaries. A failure here means that evidence somebody already holds would stop verifying: fix
//! the code, never the files.
//!
//! `REEDE_FROZEN_BIN_DIR=<dir>` runs the `verify` and `reede` found there instead, which is how CI
//! checks the files against the last release (build that one with `--features rfc3161`).
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const PUBKEY: &str = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";
const ROOT: &str = "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737";

/// Export, trusted head, receipt count. The head pins every signed field of the chain.
const CHAINS: [(&str, &str, usize); 4] = [
    (
        "v1.json",
        "b8f44772459de789058f904f51d1a6d52133c687c19f56c808d2b3c8f1482d3d",
        3,
    ),
    (
        "v2.json",
        "6c378847fd005ec0d63ea3208e002f6c1ed4841c16ab1a419dca5c56cbeb9f6b",
        3,
    ),
    (
        "upgraded.json",
        "d3b9f42f226cf957dfe4c93c56d5a7ea2498cecec93d20fef9917796dfc8ffe9",
        4,
    ),
    (
        "delegated-runs.json",
        "09781dd9f5f2eaa81766a6317ad2e9f78bf515d4f291253e0d4cbd162c317d63",
        2,
    ),
];

fn frozen(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/frozen/1")
        .join(name)
}

fn json(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(frozen(name)).unwrap()).unwrap()
}

/// The timestamp tokens: one for each receipt of `v2.json`, then those of the two anchor proofs.
fn tokens() -> Vec<Value> {
    let text = std::fs::read_to_string(frozen("timestamps.b64")).unwrap();
    text.lines().map(Value::from).collect()
}

/// A file with this content that is removed again.
struct Temp(PathBuf);

impl Temp {
    fn new(content: &Value) -> Self {
        let name = format!("reede-frozen-{}.json", uuid::Uuid::new_v4());
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, serde_json::to_vec(content).unwrap()).unwrap();
        Self(path)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn other_binaries() -> Option<PathBuf> {
    std::env::var_os("REEDE_FROZEN_BIN_DIR").map(PathBuf::from)
}

fn run(program: &str, args: &[&str]) -> Output {
    let path = match other_binaries() {
        Some(dir) => dir.join(program),
        None if program == "verify" => env!("CARGO_BIN_EXE_verify").into(),
        None => env!("CARGO_BIN_EXE_reede").into(),
    };
    Command::new(&path)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Strict verification of `file` with the keys that belong to the frozen chain `name`.
fn strict(name: &str, file: &Path, extra: &[&str]) -> (Option<i32>, Value) {
    let keys = frozen("keys.json");
    let mut args = vec!["--chain", file.to_str().unwrap(), "--json"];
    if name == "upgraded.json" {
        args.extend(["--keys", keys.to_str().unwrap(), "--keys-root", ROOT]);
    } else {
        args.extend(["--pubkey", PUBKEY]);
    }
    args.extend(extra);
    let out = run("verify", &args);
    let report = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{name}: {e}: {}", String::from_utf8_lossy(&out.stderr)));
    (out.status.code(), report)
}

#[test]
fn every_frozen_chain_verifies() {
    for (name, head, count) in CHAINS {
        let count = count.to_string();
        let boundary = [
            "--expected-head",
            head,
            "--expected-count",
            &count,
            "--require-genesis",
        ];
        let (code, report) = strict(name, &frozen(name), &boundary);
        assert_eq!(code, Some(0), "{name}: {report}");
        assert_eq!(report["schema"], "reede-verification-v1", "{name}");
        assert_eq!(report["authentic"], true, "{name}");
        assert_eq!(report["head"], head, "{name}");
        assert_eq!(
            report["completeness"], "verified_against_trusted_boundary",
            "{name}"
        );
    }
}

#[test]
fn an_edited_frozen_chain_is_refused() {
    for (name, ..) in CHAINS {
        let chain = json(name);
        for index in 0..chain.as_array().unwrap().len() {
            let mut fields = vec!["credits_spent", "tokens_used", "reservation_credits"];
            if chain[index]["format"] == "reede-v2" {
                fields.push("sequence_no");
            }
            for field in fields {
                let mut edited = chain.clone();
                edited[index][field] = Value::from(chain[index][field].as_u64().unwrap() + 1);
                let (code, report) = strict(name, &Temp::new(&edited).0, &[]);
                assert_eq!(code, Some(1), "{name} {index} {field}: {report}");
                assert_eq!(report["authentic"], false, "{name} {index} {field}");
            }
        }
    }
}

#[test]
fn frozen_timestamps_validate() {
    if !cfg!(feature = "rfc3161") && other_binaries().is_none() {
        eprintln!("SKIPPED: token validation needs the rfc3161 feature");
        return;
    }
    let ca = frozen("tsa-ca.crt");
    let mut chain = json("v2.json");
    for (receipt, token) in chain.as_array_mut().unwrap().iter_mut().zip(tokens()) {
        receipt["tsa_token"] = token;
    }
    let file = Temp::new(&chain);
    let (code, report) = strict("v2.json", &file.0, &["--tsa-ca", ca.to_str().unwrap()]);
    assert_eq!(code, Some(0), "{report}");
    assert_eq!(report["timestamp"], "validated", "{report}");
}

#[test]
fn frozen_anchor_proofs_verify() {
    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("SKIPPED: `reede anchor verify --cafile` needs openssl");
        return;
    }
    let ca = frozen("tsa-ca.crt");
    let verify = |proof: &Value| {
        let file = Temp::new(proof);
        let mut args = vec!["anchor", "verify", "--proof", file.0.to_str().unwrap()];
        args.extend(["--pubkey", PUBKEY, "--expected-chain-key", "frozen-tenant"]);
        args.extend(["--cafile", ca.to_str().unwrap()]);
        let out = run("reede", &args);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.code(), text)
    };
    for (name, token) in ["anchor-proof-v1.json", "anchor-proof-v2.json"]
        .iter()
        .zip(tokens().split_off(3))
    {
        let mut proof = json(name);
        proof["anchors"][0]["tsa_token"] = token;
        let (code, text) = verify(&proof);
        assert_eq!(code, Some(0), "{name}: {text}");

        proof["anchors"][0]["merkle_root"] = Value::from("00".repeat(32));
        let (code, text) = verify(&proof);
        assert_eq!(code, Some(1), "{name}, edited: {text}");
    }
}
