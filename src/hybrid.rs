//! The `ed25519+ml-dsa-65` composite signature: RFC 10073 `id-MLDSA65-Ed25519-SHA512` over raw
//! keys. Both halves cover the same bytes and both must verify.
//!
//! **Experimental.** This module and its format may change in any release, also a minor one.
//!
//! ```text
//! ctx = domain || 0x00 || SHA-256(composite public key)
//! M'  = "CompositeAlgorithmSignatures2025" || LABEL || len(ctx) as one byte || ctx || SHA-512(M)
//! public key = ML-DSA-65 key (1952) || Ed25519 key (32)
//! signature  = ML-DSA-65.Sign(M', context = LABEL) (3309) || Ed25519.Sign(M') (64)
//! ```
//!
//! A [`HybridPublicKey`] is its own type: the algorithm comes from the trusted key, never from
//! what is being verified, and a hybrid key cannot be used as a [`crate::keys::ReceiptKey`].
//! Signing and verifying need the `hybrid` feature; without it both return
//! [`HybridError::UnsupportedAlgorithm`] and no half is checked.

use ed25519_dalek::VerifyingKey;
#[cfg(feature = "hybrid")]
use ed25519_dalek::{Signature, Signer, SigningKey};
use sha2::{Digest, Sha256, Sha512};

/// Name of the algorithm.
pub const HYBRID_ALG: &str = "ed25519+ml-dsa-65";
/// Prefix of a hybrid key id; the full hex SHA-256 of the composite public key follows.
pub const HYBRID_ID_PREFIX: &str = "ed25519+ml-dsa-65:";

const MLDSA_PUBLIC_LEN: usize = 1952;
const MLDSA_SIG_LEN: usize = 3309;
/// Length of a public key in bytes.
pub const HYBRID_PUBLIC_LEN: usize = MLDSA_PUBLIC_LEN + 32;
/// Length of a signature in bytes.
pub const HYBRID_SIG_LEN: usize = MLDSA_SIG_LEN + 64;

const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";

/// Why a hybrid key or signature was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum HybridError {
    /// This build cannot use the algorithm; it needs the `hybrid` feature.
    #[error("unsupported algorithm ed25519+ml-dsa-65: this build lacks the `hybrid` feature")]
    UnsupportedAlgorithm,
    /// The key bytes are malformed.
    #[error("not a valid ed25519+ml-dsa-65 key")]
    InvalidKey,
    /// Any verification failure. Which half failed is deliberately not reported.
    #[error("invalid ed25519+ml-dsa-65 signature")]
    InvalidSignature,
    /// Signing failed.
    #[error("ed25519+ml-dsa-65 signing failed")]
    SigningFailed,
}

/// A trusted composite public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridPublicKey {
    bytes: Vec<u8>,
    ed25519: VerifyingKey,
}

impl HybridPublicKey {
    /// Parse a public key from its bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HybridError> {
        if bytes.len() != HYBRID_PUBLIC_LEN {
            return Err(HybridError::InvalidKey);
        }
        let ed25519 = VerifyingKey::try_from(&bytes[MLDSA_PUBLIC_LEN..])
            .map_err(|_| HybridError::InvalidKey)?;
        Ok(Self {
            bytes: bytes.to_vec(),
            ed25519,
        })
    }

    /// The key's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The id that receipts and checkpoints name this key by.
    pub fn key_id(&self) -> String {
        format!("{HYBRID_ID_PREFIX}{}", hex::encode(self.fingerprint()))
    }

    /// Whether `key` is this key's Ed25519 half. Such a key must never be trusted by itself.
    pub fn has_ed25519_half(&self, key: &VerifyingKey) -> bool {
        self.ed25519.as_bytes() == key.as_bytes()
    }

    /// Verify `signature` over `message` for one record type (`domain`).
    pub fn verify(
        &self,
        domain: &str,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), HybridError> {
        self.verify_ctx(&self.context(domain), message, signature)
    }

    fn fingerprint(&self) -> [u8; 32] {
        Sha256::digest(&self.bytes).into()
    }

    fn context(&self, domain: &str) -> Vec<u8> {
        [domain.as_bytes(), &[0], &self.fingerprint()].concat()
    }

    #[cfg(feature = "hybrid")]
    fn verify_ctx(&self, ctx: &[u8], message: &[u8], signature: &[u8]) -> Result<(), HybridError> {
        if signature.len() != HYBRID_SIG_LEN {
            return Err(HybridError::InvalidSignature);
        }
        let bound = representative(ctx, message).ok_or(HybridError::InvalidSignature)?;
        let (mldsa, ed25519) = signature.split_at(MLDSA_SIG_LEN);
        let ed25519 = Signature::from_slice(ed25519).map_err(|_| HybridError::InvalidSignature)?;
        self.ed25519
            .verify_strict(&bound, &ed25519)
            .map_err(|_| HybridError::InvalidSignature)?;
        mldsa65(MlDsa::Verify {
            public: &self.bytes[..MLDSA_PUBLIC_LEN],
            message: &bound,
            signature: mldsa,
        })
        .map(|_| ())
        .ok_or(HybridError::InvalidSignature)
    }

    #[cfg(not(feature = "hybrid"))]
    fn verify_ctx(&self, _: &[u8], _: &[u8], _: &[u8]) -> Result<(), HybridError> {
        Err(HybridError::UnsupportedAlgorithm)
    }
}

/// M' of RFC 10073 section 3.2; `None` if `ctx` is over 255 bytes.
#[cfg_attr(not(feature = "hybrid"), allow(dead_code))]
fn representative(ctx: &[u8], message: &[u8]) -> Option<Vec<u8>> {
    let len = u8::try_from(ctx.len()).ok()?;
    Some([PREFIX, LABEL, &[len], ctx, &Sha512::digest(message)].concat())
}

#[cfg(feature = "hybrid")]
enum MlDsa<'a> {
    Sign {
        key: &'a aws_lc_rs::signature::PqdsaKeyPair,
        message: &'a [u8],
    },
    Verify {
        public: &'a [u8],
        message: &'a [u8],
        signature: &'a [u8],
    },
}

/// The only place that calls aws-lc-rs' `unstable` context-string API. `Sign` returns the
/// signature, `Verify` an empty vector; `None` is any failure.
#[cfg(feature = "hybrid")]
fn mldsa65(op: MlDsa<'_>) -> Option<Vec<u8>> {
    use aws_lc_rs::signature::{ParsedPublicKey, PqdsaVerifier, ML_DSA_65};
    match op {
        MlDsa::Sign { key, message } => {
            let mut out = vec![0; MLDSA_SIG_LEN];
            let len = key.sign_with_context(message, LABEL, &mut out).ok()?;
            (len == MLDSA_SIG_LEN).then_some(out)
        }
        MlDsa::Verify {
            public,
            message,
            signature,
        } => {
            let key = ParsedPublicKey::new(&ML_DSA_65, public).ok()?;
            PqdsaVerifier::new(&key)
                .ok()?
                .verify_with_context(message, LABEL, signature)
                .ok()?;
            Some(Vec::new())
        }
    }
}

/// An in-process composite signer. Both seeds must be fresh: a component key is never reused
/// from, or used as, another key (RFC 10073 section 9.3).
pub struct HybridSigner {
    public: HybridPublicKey,
    #[cfg(feature = "hybrid")]
    ed25519: SigningKey,
    #[cfg(feature = "hybrid")]
    mldsa: aws_lc_rs::signature::PqdsaKeyPair,
}

impl HybridSigner {
    /// Build a signer from the secret seeds of both keys.
    #[cfg(feature = "hybrid")]
    pub fn from_seeds(mldsa_seed: &[u8; 32], ed25519_seed: &[u8; 32]) -> Result<Self, HybridError> {
        use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
        let mldsa = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, mldsa_seed)
            .map_err(|_| HybridError::InvalidKey)?;
        let ed25519 = SigningKey::from_bytes(ed25519_seed);
        let public = [
            mldsa.public_key().as_ref(),
            ed25519.verifying_key().as_bytes(),
        ]
        .concat();
        Ok(Self {
            public: HybridPublicKey::from_bytes(&public)?,
            ed25519,
            mldsa,
        })
    }

    /// Always fails: this build lacks the `hybrid` feature.
    #[cfg(not(feature = "hybrid"))]
    pub fn from_seeds(_: &[u8; 32], _: &[u8; 32]) -> Result<Self, HybridError> {
        Err(HybridError::UnsupportedAlgorithm)
    }

    /// The public key that verifies this signer's signatures.
    pub fn public_key(&self) -> &HybridPublicKey {
        &self.public
    }

    /// Sign `message` for one record type (`domain`). Both halves or an error, never one.
    pub fn sign(&self, domain: &str, message: &[u8]) -> Result<Vec<u8>, HybridError> {
        self.sign_ctx(&self.public.context(domain), message)
    }

    #[cfg(feature = "hybrid")]
    fn sign_ctx(&self, ctx: &[u8], message: &[u8]) -> Result<Vec<u8>, HybridError> {
        let bound = representative(ctx, message).ok_or(HybridError::SigningFailed)?;
        let mut out = mldsa65(MlDsa::Sign {
            key: &self.mldsa,
            message: &bound,
        })
        .ok_or(HybridError::SigningFailed)?;
        out.extend_from_slice(&self.ed25519.sign(&bound).to_bytes());
        Ok(out)
    }

    #[cfg(not(feature = "hybrid"))]
    fn sign_ctx(&self, _: &[u8], _: &[u8]) -> Result<Vec<u8>, HybridError> {
        Err(HybridError::UnsupportedAlgorithm)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};

    struct Rfc {
        m: Vec<u8>,
        ctx: Vec<u8>,
        pk: HybridPublicKey,
        sk: Vec<u8>,
        s: Vec<u8>,
        s_ctx: Vec<u8>,
    }

    fn rfc() -> Rfc {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/rfc10073-mldsa65-ed25519-sha512.json"
        ))
        .unwrap();
        let b = |k: &str| STANDARD.decode(v[k].as_str().unwrap()).unwrap();
        Rfc {
            m: b("m"),
            ctx: b("ctx"),
            pk: HybridPublicKey::from_bytes(&b("pk")).unwrap(),
            sk: b("sk"),
            s: b("s"),
            s_ctx: b("sWithContext"),
        }
    }

    #[test]
    fn key_lengths_and_id() {
        let v = rfc();
        let digest = hex::encode(Sha256::digest(v.pk.as_bytes()));
        assert_eq!(v.pk.key_id(), format!("ed25519+ml-dsa-65:{digest}"));
        for bad in [&v.pk.as_bytes()[1..], &v.pk.as_bytes()[..32], &[]] {
            assert_eq!(
                HybridPublicKey::from_bytes(bad),
                Err(HybridError::InvalidKey)
            );
        }
    }

    #[cfg(not(feature = "hybrid"))]
    #[test]
    fn a_build_without_the_feature_fails_closed_on_a_valid_signature() {
        let v = rfc();
        assert_eq!(v.sk.len(), 64);
        for (ctx, sig) in [(&b""[..], &v.s), (&v.ctx, &v.s_ctx)] {
            assert_eq!(
                v.pk.verify_ctx(ctx, &v.m, sig),
                Err(HybridError::UnsupportedAlgorithm)
            );
        }
        assert_eq!(
            HybridSigner::from_seeds(&[1; 32], &[2; 32]).err(),
            Some(HybridError::UnsupportedAlgorithm)
        );
    }

    #[cfg(feature = "hybrid")]
    mod with_feature {
        use super::*;
        use ml_dsa::signature::Keypair;
        use ml_dsa::{EncodedSignature, MlDsa65};

        const D: &str = "reede.checkpoint.v1";

        fn signer(v: &Rfc) -> HybridSigner {
            let (ml, ed) = v.sk.split_at(32);
            HybridSigner::from_seeds(ml.try_into().unwrap(), ed.try_into().unwrap()).unwrap()
        }

        #[test]
        fn rfc_10073_vectors_verify_and_the_private_key_signs() {
            let v = rfc();
            v.pk.verify_ctx(b"", &v.m, &v.s).unwrap();
            v.pk.verify_ctx(&v.ctx, &v.m, &v.s_ctx).unwrap();
            assert!(v.pk.verify_ctx(&v.ctx, &v.m, &v.s).is_err());
            assert!(v.pk.verify_ctx(b"", &v.m, &v.s_ctx).is_err());
            assert!(v.pk.verify_ctx(b"", b"other", &v.s).is_err());
            let s = signer(&v);
            assert_eq!(s.public_key(), &v.pk);
            let sig = s.sign_ctx(&v.ctx, &v.m).unwrap();
            v.pk.verify_ctx(&v.ctx, &v.m, &sig).unwrap();
            // Ed25519 is deterministic, so that half must equal the RFC's byte for byte.
            assert_eq!(sig[MLDSA_SIG_LEN..], v.s_ctx[MLDSA_SIG_LEN..]);
        }

        #[test]
        fn either_half_alone_wrong_domain_key_message_or_length_is_invalid() {
            let s = HybridSigner::from_seeds(&[1; 32], &[2; 32]).unwrap();
            let pk = s.public_key();
            let sig = s.sign(D, b"m").unwrap();
            pk.verify(D, b"m", &sig).unwrap();
            let invalid = Err(HybridError::InvalidSignature);
            assert_eq!(pk.verify("reede.key-log.v1", b"m", &sig), invalid);
            assert_eq!(pk.verify(D, b"n", &sig), invalid);
            for at in [0, MLDSA_SIG_LEN - 1, MLDSA_SIG_LEN, HYBRID_SIG_LEN - 1] {
                let mut bad = sig.clone();
                bad[at] ^= 1;
                assert_eq!(pk.verify(D, b"m", &bad), invalid, "byte {at}");
            }
            // Stripped: a half alone, or the other half blanked.
            let (ml, ed) = sig.split_at(MLDSA_SIG_LEN);
            let no_ml = [&vec![0; MLDSA_SIG_LEN][..], ed].concat();
            let no_ed = [ml, &[0; 64]].concat();
            let long = [&sig[..], &[0]].concat();
            let short = &sig[..HYBRID_SIG_LEN - 1];
            for bad in [ml, ed, &no_ml, &no_ed, &long, short, &[]] {
                assert_eq!(pk.verify(D, b"m", bad), invalid, "len {}", bad.len());
            }
            // Same Ed25519 half, other ML-DSA half, and the reverse: the pair is bound.
            for (a, b) in [([3; 32], [2; 32]), ([1; 32], [3; 32])] {
                let other = HybridSigner::from_seeds(&a, &b).unwrap();
                assert_eq!(other.public_key().verify(D, b"m", &sig), invalid);
                let o = other.sign(D, b"m").unwrap();
                let spliced = [&o[..MLDSA_SIG_LEN], ed].concat();
                assert_eq!(pk.verify(D, b"m", &spliced), invalid);
            }
            assert_eq!(
                s.sign(&"x".repeat(223), b"m"),
                Err(HybridError::SigningFailed)
            );
            s.sign(&"x".repeat(222), b"m").unwrap();
        }

        /// aws-lc-rs and RustCrypto `ml-dsa` derive the same key and accept each other.
        #[test]
        fn ml_dsa_crate_cross_check() {
            for i in 0..16u8 {
                let s = HybridSigner::from_seeds(&[i; 32], &[i + 100; 32]).unwrap();
                let other = ml_dsa::SigningKey::<MlDsa65>::from_seed(&[i; 32].into());
                let vk = other.verifying_key();
                assert_eq!(vk.encode()[..], s.public.bytes[..MLDSA_PUBLIC_LEN]);

                let bound = representative(b"ctx", &[i]).unwrap();
                let ours = s.sign_ctx(b"ctx", &[i]).unwrap();
                let enc = EncodedSignature::<MlDsa65>::try_from(&ours[..MLDSA_SIG_LEN]).unwrap();
                let ours_ml = ml_dsa::Signature::decode(&enc).unwrap();
                assert!(vk.verify_with_context(&bound, LABEL, &ours_ml));
                assert!(!vk.verify_with_context(&bound, b"", &ours_ml));

                let theirs = other
                    .expanded_key()
                    .sign_deterministic(&bound, LABEL)
                    .unwrap();
                let mixed = [&theirs.encode()[..], &ours[MLDSA_SIG_LEN..]].concat();
                s.public.verify_ctx(b"ctx", &[i], &mixed).unwrap();
            }
        }
    }
}
