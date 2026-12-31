//! Pure-Rust RFC 3161 TimeStampToken validation (feature `rfc3161`), no shelling out.
//!
//! [`validate_token`] checks, in order: the token parses (bare CMS `ContentInfo` or a full
//! `TimeStampResp`); its TSTInfo message imprint is SHA-256 and equals the caller's digest; the
//! CMS signature over the signed attributes verifies under the signer certificate, with the
//! `messageDigest` attribute matching the TSTInfo bytes; the signer certificate chains to a
//! caller-supplied CA bundle; and `genTime` lies inside every chain certificate's validity window.
//!
//! Supported: RSA PKCS#1 v1.5 and ECDSA (P-256, P-384) with SHA-256/384/512; signer identified by
//! issuer and serial. Anything else is refused, never assumed good. This establishes that a
//! timestamp authority signed the digest at `genTime`. It does not establish that the authority is
//! legally qualified, and checks no revocation.
//!
//! To get tokens onto receipts, choose a timestamp authority and give [`Rfc3161Timestamper`] a
//! [`TimestampTransport`] that posts to it. Reede ships neither an authority nor an HTTP client for
//! one. Pass the timestamper to
//! [`emit_execution_receipt_timestamped`](crate::receipt::emit_execution_receipt_timestamped).
//!
//! ```
//! use reede::timestamp::{Rfc3161Timestamper, TimestampTransport};
//!
//! struct MyAuthority; // for example an HTTP client and the authority's URL
//!
//! #[async_trait::async_trait]
//! impl TimestampTransport for MyAuthority {
//!     async fn exchange(&self, request: Vec<u8>) -> Result<Vec<u8>, String> {
//!         // POST `request` with `Content-Type: application/timestamp-query`, return the body.
//!         # let _ = request;
//!         Err("not connected".into())
//!     }
//! }
//!
//! # let authority_ca_pem = Vec::new();
//! let timestamper = Rfc3161Timestamper::new(MyAuthority, authority_ca_pem);
//! # let _ = timestamper;
//! ```
use crate::receipt::ReceiptTimestamper;
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use cms::{
    cert::CertificateChoices,
    content_info::ContentInfo,
    signed_data::{SignedData, SignerIdentifier, SignerInfo},
};
use const_oid::{
    db::{rfc5280, rfc5911, rfc5912},
    ObjectIdentifier as Oid,
};
use der::{
    asn1::{GeneralizedTime, OctetString},
    Any, Decode, Encode, Reader, SliceReader,
};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::time::Duration;
use x509_cert::{spki::SubjectPublicKeyInfoOwned, Certificate};

const MAX_DEPTH: usize = 6;
const ID_CT_TST_INFO: Oid = Oid::new_unwrap("1.2.840.113549.1.9.16.1.4");

/// A validated token's attested time, as Unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Validated {
    /// Time stated in the token, in seconds since 1970 (UTC).
    pub gen_time_unix: u64,
}

impl Validated {
    /// The same time as RFC 3339 text.
    pub fn gen_time_rfc3339(&self) -> String {
        i64::try_from(self.gen_time_unix)
            .ok()
            .and_then(|s| chrono::DateTime::from_timestamp(s, 0))
            .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
            .unwrap_or_default()
    }
}

/// Validate a base64 RFC 3161 token (or response) over the 32-byte SHA-256 `imprint`
/// against the PEM CA bundle `ca_pem`. `Err` is the human-readable reason; never panics.
pub fn validate_token(token_b64: &str, imprint: &[u8], ca_pem: &[u8]) -> Result<Validated, String> {
    let raw = STANDARD
        .decode(token_b64.trim())
        .map_err(|_| "token is not base64")?;
    // x509-cert 0.2 underflows on input that holds nothing but line ends.
    if ca_pem.trim_ascii().is_empty() {
        return Err("CA bundle is empty".into());
    }
    let anchors = Certificate::load_pem_chain(ca_pem).map_err(|e| format!("bad CA bundle: {e}"))?;
    if anchors.is_empty() {
        return Err("CA bundle holds no certificate".into());
    }
    let sd = signed_data(&raw)?;
    if sd.encap_content_info.econtent_type != ID_CT_TST_INFO {
        return Err("signed content is not TSTInfo".into());
    }
    let tst = sd
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or("token has no TSTInfo")?
        .decode_as::<OctetString>()
        .map_err(|_| "malformed TSTInfo wrapper")?;
    let tst = tst.as_bytes();
    let gen_time = check_tst_info(tst, imprint)?;

    let signers: Vec<&SignerInfo> = sd.signer_infos.0.iter().collect();
    let [signer] = signers[..] else {
        return Err("token must carry exactly one signer".into());
    };
    let certs: Vec<Certificate> = sd
        .certificates
        .iter()
        .flat_map(|set| set.0.iter())
        .filter_map(|c| match c {
            CertificateChoices::Certificate(c) => Some(c.clone()),
            _ => None,
        })
        .collect();
    let leaf = find_signer(signer, &certs)?;
    check_signature(signer, leaf, tst)?;
    check_timestamping_eku(leaf)?;
    check_chain(leaf, &certs, &anchors, gen_time)?;
    Ok(Validated {
        gen_time_unix: gen_time.as_secs(),
    })
}

/// The DER `TimeStampReq` for a SHA-256 `imprint`. It asks the authority to include its certificate,
/// which the offline verifier needs. It carries no nonce: the imprint is unique to one receipt.
pub fn timestamp_request(imprint: &[u8; 32]) -> Vec<u8> {
    // SEQUENCE { version 1, MessageImprint { sha-256, imprint }, certReq TRUE }
    const HEAD: [u8; 24] = [
        0x30, 0x39, 0x02, 0x01, 0x01, 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
    ];
    [&HEAD[..], imprint, &[0x01, 0x01, 0xff]].concat()
}

/// The bare base64 token inside a DER `TimeStampResp`, as `tsa_token` holds it.
pub fn token_from_response(response: &[u8]) -> Result<String, String> {
    let mut r = SliceReader::new(response).map_err(|_| "response is not DER")?;
    let token = r
        .sequence(|r| {
            r.tlv_bytes()?; // PKIStatusInfo
            r.tlv_bytes() // timeStampToken, absent when the request was refused
        })
        .map_err(|_| "response carries no token")?;
    Ok(STANDARD.encode(token))
}

/// How a request reaches the timestamp authority you chose.
#[async_trait]
pub trait TimestampTransport: Send + Sync {
    /// Send the DER `TimeStampReq` and return the DER `TimeStampResp`. Set a timeout: the receipt
    /// waits for this call.
    async fn exchange(&self, request: Vec<u8>) -> Result<Vec<u8>, String>;
}

/// Attaches tokens of one RFC 3161 authority to receipts.
///
/// Every token is validated before it is attached. When the authority cannot be reached or its
/// token does not validate, the receipt is written without one and a warning is logged.
pub struct Rfc3161Timestamper<T> {
    transport: T,
    ca_pem: Vec<u8>,
}

impl<T: TimestampTransport> Rfc3161Timestamper<T> {
    /// Use the authority behind `transport`, whose certificates chain to the PEM bundle `ca_pem`.
    pub fn new(transport: T, ca_pem: impl Into<Vec<u8>>) -> Self {
        Self {
            transport,
            ca_pem: ca_pem.into(),
        }
    }

    async fn token(&self, content_hash: &str) -> Result<String, String> {
        let mut imprint = [0; 32];
        hex::decode_to_slice(content_hash, &mut imprint)
            .map_err(|_| "content hash is not SHA-256 hex")?;
        let response = self.transport.exchange(timestamp_request(&imprint)).await?;
        let token = token_from_response(&response)?;
        validate_token(&token, &imprint, &self.ca_pem)?;
        Ok(token)
    }
}

#[async_trait]
impl<T: TimestampTransport> ReceiptTimestamper for Rfc3161Timestamper<T> {
    async fn stamp(&self, content_hash: &str) -> Option<String> {
        self.token(content_hash)
            .await
            .inspect_err(|error| tracing::warn!(%error, "receipt written without a timestamp"))
            .ok()
    }
}

/// SignedData from a bare token, or from the `timeStampToken` of a granted `TimeStampResp`.
fn signed_data(raw: &[u8]) -> Result<SignedData, String> {
    let info = match ContentInfo::from_der(raw) {
        Ok(i) if i.content_type == rfc5911::ID_SIGNED_DATA => i,
        _ => {
            // TimeStampResp ::= SEQUENCE { status PKIStatusInfo, timeStampToken ContentInfo OPTIONAL }
            let mut r = SliceReader::new(raw).map_err(|_| "token is not DER")?;
            let token: Result<ContentInfo, der::Error> = r.sequence(|r| {
                let status = Any::decode(r)?;
                let mut s = SliceReader::new(status.value())?;
                let code = Any::decode(&mut s)?;
                if !matches!(code.value(), [0] | [1]) {
                    return Err(der::ErrorKind::Failed.into());
                }
                let t = ContentInfo::decode(r)?;
                r.read_slice(r.remaining_len())?;
                Ok(t)
            });
            token.map_err(|_| "not a granted TimeStampResp or TimeStampToken")?
        }
    };
    if info.content_type != rfc5911::ID_SIGNED_DATA {
        return Err("token is not CMS SignedData".into());
    }
    info.content
        .decode_as::<SignedData>()
        .map_err(|_| "malformed CMS SignedData".into())
}

/// Parse the head of TSTInfo (version, policy, imprint, serial, genTime) and check the imprint.
fn check_tst_info(bytes: &[u8], imprint: &[u8]) -> Result<Duration, String> {
    let bad = |_| "malformed TSTInfo".to_string();
    let mut r = SliceReader::new(bytes).map_err(bad)?;
    let (alg, hashed, gen_time) = r
        .sequence(|r| {
            Any::decode(r)?; // version
            Any::decode(r)?; // policy
            let (alg, hashed) = r.sequence(|r| {
                let alg = x509_cert::spki::AlgorithmIdentifierOwned::decode(r)?;
                Ok((alg, OctetString::decode(r)?))
            })?;
            Any::decode(r)?; // serialNumber
            let t = GeneralizedTime::decode(r)?;
            r.read_slice(r.remaining_len())?; // accuracy, ordering, nonce, tsa, extensions
            Ok((alg, hashed, t))
        })
        .map_err(bad)?;
    if alg.oid != rfc5912::ID_SHA_256 {
        return Err("message imprint is not SHA-256".into());
    }
    if hashed.as_bytes() != imprint {
        return Err("message imprint does not match the digest".into());
    }
    Ok(gen_time.to_unix_duration())
}

fn find_signer<'a>(
    signer: &SignerInfo,
    certs: &'a [Certificate],
) -> Result<&'a Certificate, String> {
    let SignerIdentifier::IssuerAndSerialNumber(id) = &signer.sid else {
        // shortcut: SubjectKeyIdentifier signer ids are refused; add if a TSA needs it.
        return Err("signer identified by key id is not supported".into());
    };
    certs
        .iter()
        .find(|c| {
            c.tbs_certificate.issuer == id.issuer
                && c.tbs_certificate.serial_number == id.serial_number
        })
        .ok_or_else(|| "signer certificate is not in the token".into())
}

fn hash(alg: &Oid, data: &[u8]) -> Result<Vec<u8>, String> {
    Ok(if *alg == rfc5912::ID_SHA_256 {
        Sha256::digest(data).to_vec()
    } else if *alg == rfc5912::ID_SHA_384 {
        Sha384::digest(data).to_vec()
    } else if *alg == rfc5912::ID_SHA_512 {
        Sha512::digest(data).to_vec()
    } else {
        return Err(format!("unsupported digest algorithm {alg}"));
    })
}

/// CMS signature over the DER signed attributes, and the attributes' bindings to TSTInfo.
fn check_signature(signer: &SignerInfo, leaf: &Certificate, tst: &[u8]) -> Result<(), String> {
    let attrs = signer
        .signed_attrs
        .as_ref()
        .ok_or("signer has no signed attributes")?;
    let attr = |oid: Oid| {
        attrs
            .iter()
            .find(|a| a.oid == oid)
            .and_then(|a| a.values.get(0))
    };
    let ct = attr(rfc5911::ID_CONTENT_TYPE).ok_or("missing contentType attribute")?;
    if ct.decode_as::<Oid>().ok() != Some(ID_CT_TST_INFO) {
        return Err("contentType attribute is not TSTInfo".into());
    }
    let md = attr(rfc5911::ID_MESSAGE_DIGEST).ok_or("missing messageDigest attribute")?;
    let md = md
        .decode_as::<OctetString>()
        .map_err(|_| "bad messageDigest")?;
    if md.as_bytes() != hash(&signer.digest_alg.oid, tst)? {
        return Err("messageDigest does not match TSTInfo".into());
    }
    // shortcut: attributes are re-encoded as DER; a token that signed another ordering fails closed.
    let signed = attrs
        .to_der()
        .map_err(|_| "cannot encode signed attributes")?;
    verify_sig(
        &leaf.tbs_certificate.subject_public_key_info,
        &signer.signature_algorithm.oid,
        Some(&signer.digest_alg.oid),
        &signed,
        signer.signature.as_bytes(),
    )
    .map_err(|e| format!("token signature invalid: {e}"))
}

fn check_timestamping_eku(leaf: &Certificate) -> Result<(), String> {
    let ok = leaf
        .tbs_certificate
        .extensions
        .iter()
        .flatten()
        .filter(|e| e.extn_id == rfc5280::ID_CE_EXT_KEY_USAGE)
        .filter_map(|e| {
            x509_cert::ext::pkix::ExtendedKeyUsage::from_der(e.extn_value.as_bytes()).ok()
        })
        .any(|eku| eku.0.contains(&rfc5280::ID_KP_TIME_STAMPING));
    ok.then_some(())
        .ok_or_else(|| "signer certificate lacks the timeStamping key usage".into())
}

fn within(c: &Certificate, t: Duration) -> bool {
    let v = &c.tbs_certificate.validity;
    v.not_before.to_unix_duration() <= t && t <= v.not_after.to_unix_duration()
}

fn is_ca(c: &Certificate) -> bool {
    c.tbs_certificate
        .extensions
        .iter()
        .flatten()
        .filter(|e| e.extn_id == rfc5280::ID_CE_BASIC_CONSTRAINTS)
        .filter_map(|e| {
            x509_cert::ext::pkix::BasicConstraints::from_der(e.extn_value.as_bytes()).ok()
        })
        .any(|b| b.ca)
}

/// Walk leaf -> token intermediates -> a supplied anchor; every certificate valid at `t`.
fn check_chain(
    leaf: &Certificate,
    pool: &[Certificate],
    anchors: &[Certificate],
    t: Duration,
) -> Result<(), String> {
    let mut cur = leaf;
    if !within(cur, t) {
        return Err("genTime is outside the signer certificate's validity".into());
    }
    for _ in 0..MAX_DEPTH {
        let tbs = &cur.tbs_certificate;
        let signed_by = |issuer: &Certificate| {
            issuer.tbs_certificate.subject == tbs.issuer
                && tbs.to_der().is_ok_and(|msg| {
                    verify_sig(
                        &issuer.tbs_certificate.subject_public_key_info,
                        &cur.signature_algorithm.oid,
                        None,
                        &msg,
                        cur.signature.raw_bytes(),
                    )
                    .is_ok()
                })
        };
        if anchors.iter().any(|a| a == cur) {
            return Ok(());
        }
        if let Some(a) = anchors.iter().find(|a| signed_by(a)) {
            return if within(a, t) {
                Ok(())
            } else {
                Err("genTime is outside the CA certificate's validity".into())
            };
        }
        match pool.iter().find(|c| *c != cur && is_ca(c) && signed_by(c)) {
            Some(next) if within(next, t) => cur = next,
            Some(_) => {
                return Err("genTime is outside an intermediate certificate's validity".into())
            }
            None => break,
        }
    }
    Err("signer certificate does not chain to the supplied CA".into())
}

/// Verify `sig` over `msg` under `spki`. `alg` is a signature-algorithm OID; for bare
/// `rsaEncryption` the digest comes from `digest` (CMS style).
fn verify_sig(
    spki: &SubjectPublicKeyInfoOwned,
    alg: &Oid,
    digest: Option<&Oid>,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), String> {
    use rfc5912 as o;
    let (is_rsa, h) = match *alg {
        a if a == o::SHA_256_WITH_RSA_ENCRYPTION => (true, o::ID_SHA_256),
        a if a == o::SHA_384_WITH_RSA_ENCRYPTION => (true, o::ID_SHA_384),
        a if a == o::SHA_512_WITH_RSA_ENCRYPTION => (true, o::ID_SHA_512),
        a if a == o::RSA_ENCRYPTION => (true, *digest.ok_or("no digest for rsaEncryption")?),
        a if a == o::ECDSA_WITH_SHA_256 => (false, o::ID_SHA_256),
        a if a == o::ECDSA_WITH_SHA_384 => (false, o::ID_SHA_384),
        a if a == o::ECDSA_WITH_SHA_512 => (false, o::ID_SHA_512),
        a => return Err(format!("unsupported signature algorithm {a}")),
    };
    let key_der = spki.to_der().map_err(|_| "bad public key")?;
    let prehash = hash(&h, msg)?;
    const FAIL: &str = "signature does not verify";
    if is_rsa {
        use rsa::{pkcs8::DecodePublicKey, Pkcs1v15Sign};
        let key = rsa::RsaPublicKey::from_public_key_der(&key_der).map_err(|_| "not an RSA key")?;
        let scheme = match h {
            x if x == o::ID_SHA_256 => Pkcs1v15Sign::new::<Sha256>(),
            x if x == o::ID_SHA_384 => Pkcs1v15Sign::new::<Sha384>(),
            _ => Pkcs1v15Sign::new::<Sha512>(),
        };
        return key
            .verify(scheme, &prehash, sig)
            .map_err(|_| FAIL.to_string());
    }
    macro_rules! ec {
        ($curve:ident) => {{
            use $curve::ecdsa::signature::hazmat::PrehashVerifier;
            use $curve::{
                ecdsa::{Signature, VerifyingKey},
                pkcs8::DecodePublicKey,
            };
            let key = VerifyingKey::from_public_key_der(&key_der)
                .map_err(|_| "not a key on the expected curve")?;
            let sig = Signature::from_der(sig).map_err(|_| "malformed ECDSA signature")?;
            key.verify_prehash(&prehash, &sig)
                .map_err(|_| FAIL.to_string())
        }};
    }
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<Oid>().ok());
    match curve {
        Some(c) if c == o::SECP_384_R_1 => ec!(p384),
        Some(c) if c == o::SECP_256_R_1 => ec!(p256),
        _ => Err("unsupported EC curve".into()),
    }
}
