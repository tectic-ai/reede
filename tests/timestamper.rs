//! `Rfc3161Timestamper` against a real authority: a local one that `openssl ts` plays.
use reede::receipt::{
    emit_execution_receipt_timestamped, InMemoryReceiptSigner, InMemoryReceiptStore,
};
use reede::timestamp::{validate_token, Rfc3161Timestamper, TimestampTransport};
use reede::ExecutionReceipt;
use std::path::{Path, PathBuf};
use std::process::Command;
use uuid::Uuid;

const CONFIG: &str = "[tsa]\ndefault_tsa = c\n[c]\nserial = serial\nsigner_cert = tsa.crt\n\
    signer_key = tsa.pem\ncerts = ca.crt\nsigner_digest = sha256\ndefault_policy = 1.2.3\n\
    digests = sha256\ness_cert_id_alg = sha256\n[ca_ext]\nbasicConstraints = critical,CA:true\n\
    [tsa_ext]\nextendedKeyUsage = critical,timeStamping\n[req]\ndistinguished_name = dn\n[dn]\n";

struct Authority(PathBuf);

fn openssl(dir: &Path, args: &str) -> Result<(), String> {
    let out = Command::new("openssl")
        .current_dir(dir)
        .args(args.split(' '))
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        return Ok(());
    }
    Err(String::from_utf8_lossy(&out.stderr).into_owned())
}

impl Authority {
    fn start() -> Self {
        let dir = std::env::temp_dir().join(format!("reede-tsa-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("tsa.cnf"), CONFIG).unwrap();
        std::fs::write(dir.join("serial"), "01\n").unwrap();
        for args in [
            "req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=ca -keyout ca.pem -out ca.crt \
             -extensions ca_ext -config tsa.cnf",
            "req -newkey rsa:2048 -nodes -subj /CN=tsa -keyout tsa.pem -out tsa.csr -config tsa.cnf",
            "x509 -req -in tsa.csr -CA ca.crt -CAkey ca.pem -set_serial 2 -days 2 \
             -extfile tsa.cnf -extensions tsa_ext -out tsa.crt",
        ] {
            openssl(&dir, args).unwrap();
        }
        Self(dir)
    }
    fn ca(&self) -> Vec<u8> {
        std::fs::read(self.0.join("ca.crt")).unwrap()
    }
}

impl Drop for Authority {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[async_trait::async_trait]
impl TimestampTransport for &Authority {
    async fn exchange(&self, request: Vec<u8>) -> Result<Vec<u8>, String> {
        std::fs::write(self.0.join("q"), request).map_err(|e| e.to_string())?;
        openssl(&self.0, "ts -reply -config tsa.cnf -queryfile q -out r")?;
        std::fs::read(self.0.join("r")).map_err(|e| e.to_string())
    }
}

/// An authority that answers every request with this.
struct Answers(Result<Vec<u8>, String>);

#[async_trait::async_trait]
impl TimestampTransport for Answers {
    async fn exchange(&self, _: Vec<u8>) -> Result<Vec<u8>, String> {
        self.0.clone()
    }
}

async fn emit<T: TimestampTransport>(timestamper: &Rfc3161Timestamper<T>) -> ExecutionReceipt {
    let signer = InMemoryReceiptSigner::generate_random();
    let store = InMemoryReceiptStore::new();
    let id = Uuid::new_v4();
    emit_execution_receipt_timestamped(
        &signer,
        &store,
        timestamper,
        id,
        "acme",
        "run",
        1,
        1,
        1,
        None,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn a_receipt_gets_a_token_that_validates() {
    let authority = Authority::start();
    let receipt = emit(&Rfc3161Timestamper::new(&authority, authority.ca())).await;
    let token = receipt.tsa_token.expect("a token");
    let imprint = hex::decode(&receipt.content_hash).unwrap();
    validate_token(&token, &imprint, &authority.ca()).unwrap();
}

/// No answer, an answer that is not a token, a refusal, a token over something else and a token of
/// another authority: the receipt is written, without a token.
#[tokio::test]
async fn a_bad_answer_leaves_the_receipt_without_a_token() {
    let authority = Authority::start();
    let other = Authority::start();
    let over_something_else = (&authority)
        .exchange(reede::timestamp::timestamp_request(&[7; 32]))
        .await
        .unwrap();
    let refusal = vec![0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x02];
    for answer in [
        Err("unreachable".to_string()),
        Ok(vec![]),
        Ok(b"<html>".to_vec()),
        Ok(refusal),
        Ok(over_something_else),
    ] {
        let timestamper = Rfc3161Timestamper::new(Answers(answer.clone()), authority.ca());
        assert_eq!(emit(&timestamper).await.tsa_token, None, "{answer:?}");
    }
    let wrong_ca = Rfc3161Timestamper::new(&authority, other.ca());
    assert_eq!(emit(&wrong_ca).await.tsa_token, None);
}
