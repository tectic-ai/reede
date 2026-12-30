//! ES256 (ECDSA P-256 + SHA-256) receipt signatures. See docs/design/es256-signatures.md.
//!
//! Wire form: fixed 64-byte `r||s` (RFC 7518), low-S only, lowercase hex in the receipt's
//! `signature` field. The signed message is the 64 ASCII bytes of `content_hash`, exactly as
//! for Ed25519. A key-holder that is not in this process (a KMS) returns DER or raw bytes;
//! [`normalize_signature`] turns either into the wire form.
use crate::error::ReedeError;
use crate::keys::ReceiptKey;
use crate::receipt::ReceiptSigner;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};

/// Verify a wire-form ES256 signature: exactly 64 bytes, low-S, valid for `message`.
pub fn verify(key: &VerifyingKey, message: &[u8], signature: &[u8]) -> Result<(), String> {
    if signature.len() != 64 {
        return Err(format!(
            "ES256 signature is {} bytes, expected 64",
            signature.len()
        ));
    }
    let sig = Signature::from_slice(signature).map_err(|_| "ES256 signature is malformed")?;
    if sig.normalize_s().is_some() {
        return Err("ES256 signature has a high S value (only low-S is accepted)".into());
    }
    key.verify(message, &sig)
        .map_err(|_| "ES256 signature does not verify against the provided key".to_string())
}

/// Turn what a signer returned (64-byte raw `r||s`, or an ASN.1 DER `ECDSA-Sig-Value`) into the
/// wire form: 64 bytes, low-S. Anything else is rejected.
pub fn normalize_signature(bytes: &[u8]) -> Result<[u8; 64], String> {
    let sig = if bytes.len() == 64 {
        Signature::from_slice(bytes).map_err(|_| "raw ES256 signature is malformed")?
    } else {
        Signature::from_der(bytes).map_err(|_| {
            format!(
                "ES256 signature is neither 64 raw bytes nor DER ({} bytes)",
                bytes.len()
            )
        })?
    };
    let sig = sig.normalize_s().unwrap_or(sig);
    Ok(sig.to_bytes().into())
}

/// An in-process ES256 signer: the local-key counterpart of `InMemoryReceiptSigner`, used by
/// `reede serve --sig es256` and tests. A hosted deployment keeps the key in a KMS instead.
pub struct InMemoryEs256Signer {
    key: SigningKey,
}

impl InMemoryEs256Signer {
    /// Sign with an existing P-256 key.
    pub fn new(key: SigningKey) -> Self {
        Self { key }
    }

    /// From a 32-byte big-endian scalar; fails if it is zero or not below the group order.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, String> {
        SigningKey::from_slice(seed)
            .map(Self::new)
            .map_err(|_| "not a valid P-256 scalar".to_string())
    }

    /// Sign with a new random key.
    pub fn generate_random() -> Self {
        Self::new(SigningKey::random(&mut rand::thread_rng()))
    }

    /// The public key to hand to a verifier.
    pub fn public_key(&self) -> ReceiptKey {
        ReceiptKey::Es256(*self.key.verifying_key())
    }
}

impl ReceiptSigner for InMemoryEs256Signer {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, ReedeError> {
        // RFC 6979 deterministic nonce; normalised to low-S.
        let sig: Signature = self.key.sign(payload);
        Ok(sig.normalize_s().unwrap_or(sig).to_bytes().to_vec())
    }

    fn verify(&self, payload: &[u8], signature: &[u8]) -> Result<bool, ReedeError> {
        Ok(verify(self.key.verifying_key(), payload, signature).is_ok())
    }

    fn receipt_key(&self) -> Option<ReceiptKey> {
        Some(ReceiptKey::Es256(*self.key.verifying_key()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer() -> InMemoryEs256Signer {
        InMemoryEs256Signer::from_seed(&[7u8; 32]).unwrap()
    }

    #[test]
    fn sign_verify_roundtrip_and_tamper() {
        let s = signer();
        let sig = s.sign(b"hello").unwrap();
        assert_eq!(sig.len(), 64);
        assert!(s.verify(b"hello", &sig).unwrap());
        assert!(!s.verify(b"hellp", &sig).unwrap());
        assert!(!s.verify(b"hello", &sig[..63]).unwrap());
    }

    #[test]
    fn high_s_is_rejected_and_normalised() {
        let s = signer();
        let low = Signature::from_slice(&s.sign(b"m").unwrap()).unwrap();
        // flip to the high-S twin: (r, n - s)
        let (r, sv) = low.split_scalars();
        let high = Signature::from_scalars(r, -sv).unwrap();
        assert!(high.normalize_s().is_some(), "twin must be high-S");
        let vk = s.key.verifying_key();
        assert!(verify(vk, b"m", &low.to_bytes()).is_ok());
        let err = verify(vk, b"m", &high.to_bytes()).unwrap_err();
        assert!(err.contains("high S"), "{err}");
        // normalisation maps the twin back to the canonical low-S bytes
        assert_eq!(
            normalize_signature(&high.to_bytes()).unwrap(),
            <[u8; 64]>::from(low.to_bytes())
        );
    }

    #[test]
    fn normalize_accepts_der_and_raw_only() {
        let s = signer();
        let raw = s.sign(b"m").unwrap();
        let sig = Signature::from_slice(&raw).unwrap();
        let der = sig.to_der();
        assert_eq!(normalize_signature(der.as_bytes()).unwrap().to_vec(), raw);
        assert_eq!(normalize_signature(&raw).unwrap().to_vec(), raw);
        assert!(normalize_signature(&raw[..63]).is_err());
        assert!(
            normalize_signature(&[0u8; 64]).is_err(),
            "r = s = 0 is invalid"
        );
    }
}
