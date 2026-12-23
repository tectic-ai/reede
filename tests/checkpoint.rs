//! Checkpoints over receipts (docs/checkpoint.md), against a vector signed by Node
//! (scripts/gen_checkpoint_vector.mjs) and receipts that predate checkpoints.
use chrono::{DateTime, TimeZone, Utc};
use reede::checkpoint::{verify_export_checkpointed, CheckpointPolicy, CheckpointProof};
use reede::hybrid::HybridPublicKey;
use reede::keys::{KeySet, ReceiptKey};
use reede::receipt::ExecutionReceipt;
use reede::verification::VerificationPolicy;
use serde_json::Value;

struct Vector {
    doc: Value,
    chain: Vec<ExecutionReceipt>,
    keys: KeySet,
    hybrid: HybridPublicKey,
    proof: CheckpointProof,
}

fn fixture(name: &str) -> Value {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/");
    serde_json::from_str(&std::fs::read_to_string(format!("{dir}{name}")).unwrap()).unwrap()
}

fn vector() -> Vector {
    let doc = fixture("reede-checkpoint-v1-vector.json");
    let mut keys = KeySet::new();
    for k in doc["receipt_keys"].as_array().unwrap() {
        keys.push_key(ReceiptKey::parse(k.as_str().unwrap()).unwrap());
    }
    let hybrid = hex::decode(doc["hybrid_pubkey_hex"].as_str().unwrap()).unwrap();
    Vector {
        chain: serde_json::from_value(doc["chain"].clone()).unwrap(),
        keys,
        hybrid: HybridPublicKey::from_bytes(&hybrid).unwrap(),
        proof: serde_json::from_value(doc["proof"].clone()).unwrap(),
        doc,
    }
}

fn day(d: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, d, 0, 0, 0).unwrap()
}

/// Reports missing coverage; nothing sets the date today.
fn reporting() -> CheckpointPolicy {
    CheckpointPolicy {
        classical_requires_checkpoint_from: None,
        now: day(19),
    }
}

fn check(
    v: &Vector,
    proofs: &[CheckpointProof],
    policy: &CheckpointPolicy,
) -> Result<Vec<String>, String> {
    let hybrid = std::slice::from_ref(&v.hybrid);
    let export = VerificationPolicy::default();
    verify_export_checkpointed(&v.chain, &v.keys, &export, proofs, hybrid, policy)
        .map(|r| {
            assert!(r.export.authentic);
            let state = |c| serde_json::to_string(c).unwrap();
            r.coverage.iter().map(|(_, c)| state(c)).collect()
        })
        .map_err(|e| e.to_string())
}

/// The bytes of M do not depend on the feature.
#[test]
fn message_matches_the_independent_vector() {
    let v = vector();
    let c = &v.proof.checkpoint;
    assert_eq!(hex::encode(c.message().unwrap()), v.doc["message_hex"]);
    assert_eq!(c.hash().unwrap(), v.doc["checkpoint_hash"]);
    assert_eq!(c.key_id, v.hybrid.key_id());
}

/// Without checkpoints, existing receipts verify as before and say so.
#[test]
fn an_uncheckpointed_receipt_is_reported_then_refused_from_the_date() {
    let v = vector();
    let not_yet = vec![r#""not_yet_checkpointed""#.to_string(); 4];
    assert_eq!(check(&v, &[], &reporting()).unwrap(), not_yet);
    let from = |d| CheckpointPolicy {
        classical_requires_checkpoint_from: Some(day(d)),
        now: day(19),
    };
    assert_eq!(check(&v, &[], &from(20)).unwrap(), not_yet);
    let err = check(&v, &[], &from(19)).unwrap_err();
    assert!(err.contains("not checkpointed"), "{err}");
}

#[cfg(not(feature = "hybrid"))]
#[test]
fn a_build_without_the_feature_refuses_a_valid_checkpoint() {
    let v = vector();
    let err = check(&v, std::slice::from_ref(&v.proof), &reporting()).unwrap_err();
    assert!(err.contains("unsupported algorithm"), "{err}");
}

/// A receipt that claims a hybrid signer but carries a plain Ed25519 signature.
#[test]
fn a_classical_signature_under_a_hybrid_key_is_refused() {
    use ed25519_dalek::{Signer, SigningKey};
    use reede::receipt::{recompute_content_hash, verify_receipt_with};
    // The vector's Ed25519 half: what a forger who broke Ed25519 would hold.
    let half = SigningKey::from_bytes(&[0x22; 32]);
    let v = vector();
    assert!(v.hybrid.has_ed25519_half(&half.verifying_key()));
    let mut r = v.chain[0].clone();
    r.signer_key_id = Some(v.hybrid.key_id());
    r.content_hash = recompute_content_hash(&r).unwrap();
    r.signature = hex::encode(half.sign(r.content_hash.as_bytes()).to_bytes());
    let bare = ReceiptKey::Ed25519(half.verifying_key());
    let err = verify_receipt_with(&r, &bare).unwrap_err().to_string();
    assert!(err.contains("hybrid key"), "{err}");

    // Nor is the bare half ever trusted next to the hybrid key.
    let mut v = v;
    v.keys.push_key(bare);
    let err = check(&v, &[], &reporting()).unwrap_err();
    assert!(err.contains("half"), "{err}");
}

#[cfg(feature = "hybrid")]
mod with_feature {
    use super::*;
    use reede::checkpoint::{Checkpoint, TokenAtCheckpoint};
    use reede::hybrid::{HybridSigner, HYBRID_SIG_LEN};

    const INVALID: &str = "invalid ed25519+ml-dsa-65 signature";

    fn signer() -> HybridSigner {
        HybridSigner::from_seeds(&[0x21; 32], &[0x22; 32]).unwrap()
    }

    fn proof(
        s: &HybridSigner,
        v: &Vector,
        range: std::ops::Range<usize>,
        previous: Option<&Checkpoint>,
    ) -> CheckpointProof {
        let (checkpoint, inclusion) =
            Checkpoint::create(s, &v.chain[range], &v.keys, previous, day(19)).unwrap();
        CheckpointProof {
            checkpoint,
            inclusion,
        }
    }

    /// The report for a receipt whose token state against each checkpoint is `by`.
    fn covered(by: &[(&CheckpointProof, &str)]) -> String {
        let one = |(p, token): &(&CheckpointProof, &str)| {
            let hash = p.checkpoint.hash().unwrap();
            format!(r#"{{"checkpoint":"{hash}","token":"{token}"}}"#)
        };
        let all: Vec<_> = by.iter().map(one).collect();
        format!(r#"{{"checkpointed":[{}]}}"#, all.join(","))
    }

    #[test]
    fn old_receipts_under_the_independent_checkpoint_are_accepted() {
        let v = vector();
        let required = CheckpointPolicy {
            classical_requires_checkpoint_from: Some(day(1)),
            now: day(19),
        };
        let got = check(&v, std::slice::from_ref(&v.proof), &required).unwrap();
        let state = |token| covered(&[(&v.proof, token)]);
        let want = ["none", "covered", "none", "covered"].map(state);
        assert_eq!(got, want);
        // The Rust writer builds the same root and paths.
        let ours = proof(&signer(), &v, 0..4, None);
        assert_eq!(ours.checkpoint.merkle_root, v.proof.checkpoint.merkle_root);
        assert_eq!(ours.inclusion, v.proof.inclusion);
    }

    /// reede-v1 and a receipt written by the runtime, both older than this format.
    #[test]
    fn existing_reede_v1_and_v2_fixtures_can_be_checkpointed_unchanged() {
        for name in ["reede-v1-vector.json", "reede-v2-vector.json"] {
            let doc = fixture(name);
            let mut v = vector();
            v.chain = vec![serde_json::from_value(doc["receipt"].clone()).unwrap()];
            v.keys = KeySet::new();
            v.keys
                .push_key(ReceiptKey::parse(doc["pubkey_hex"].as_str().unwrap()).unwrap());
            let before = v.chain.clone();
            let p = proof(&signer(), &v, 0..1, None);
            assert_eq!(v.chain, before);
            let got = check(&v, std::slice::from_ref(&p), &reporting()).unwrap();
            assert_eq!(got, [covered(&[(&p, "none")])], "{name}");
        }
    }

    #[test]
    fn stripped_swapped_wrong_domain_and_wrong_length_are_refused() {
        let mut v = vector();
        let good = v.proof.clone();
        let sig = hex::decode(&good.checkpoint.signature).unwrap();
        let wrong_domain = signer()
            .sign("reede.key-log.v1", &good.checkpoint.message().unwrap())
            .unwrap();
        let no_mldsa = [&[0; HYBRID_SIG_LEN - 64][..], &sig[HYBRID_SIG_LEN - 64..]].concat();
        let no_ed = [&sig[..HYBRID_SIG_LEN - 64], &[0; 64][..]].concat();
        let cases: [(&str, &[u8]); 7] = [
            ("ed25519 half only", &sig[HYBRID_SIG_LEN - 64..]),
            ("ml-dsa half only", &sig[..HYBRID_SIG_LEN - 64]),
            ("ml-dsa half blanked", &no_mldsa),
            ("ed25519 half blanked", &no_ed),
            ("one byte short", &sig[1..]),
            ("empty", &[]),
            ("wrong domain", &wrong_domain),
        ];
        for (name, bytes) in cases {
            let mut p = good.clone();
            p.checkpoint.signature = hex::encode(bytes);
            let err = check(&v, &[p], &reporting()).unwrap_err();
            assert!(err.contains(INVALID), "{name}: {err}");
        }

        let other = HybridSigner::from_seeds(&[0x31; 32], &[0x32; 32]).unwrap();
        let hybrid = [v.hybrid.clone(), other.public_key().clone()];
        // Swapped: the id names another trusted key.
        let mut p = good.clone();
        p.checkpoint.key_id = other.public_key().key_id();
        let err = p.checkpoint.verify(&hybrid).unwrap_err().to_string();
        assert!(err.contains(INVALID), "{err}");
        good.checkpoint.verify(&hybrid).unwrap();
        // Untrusted, and a relabelled algorithm.
        let err = good.checkpoint.verify(&hybrid[1..]).unwrap_err();
        assert!(err.to_string().contains("no trusted hybrid key"));
        p = good.clone();
        p.checkpoint.algorithm = "ed25519".into();
        assert!(p.checkpoint.verify(&hybrid).is_err());
        v.proof = good;
        check(&v, std::slice::from_ref(&v.proof), &reporting()).unwrap();
    }

    #[test]
    fn every_signed_field_is_bound() {
        let v = vector();
        let edits: [fn(&mut Checkpoint); 6] = [
            |c| c.chain_key.push('x'),
            |c| (c.from_seq, c.to_seq) = (2, 5),
            |c| (c.to_seq, c.leaf_count) = (5, 5),
            |c| c.merkle_root = "11".repeat(32),
            |c| c.previous_checkpoint_hash = "11".repeat(32),
            |c| c.signed_at = "2026-12-19T12:00:00Z".into(),
        ];
        for (i, edit) in edits.iter().enumerate() {
            let mut c = v.proof.checkpoint.clone();
            edit(&mut c);
            let err = c.verify(std::slice::from_ref(&v.hybrid)).unwrap_err();
            assert!(err.to_string().contains(INVALID), "edit {i}: {err}");
        }
        let mut c = v.proof.checkpoint.clone();
        c.leaf_count = 3;
        assert!(c.verify(std::slice::from_ref(&v.hybrid)).is_err());
    }

    /// The reason for the checkpoint: a forger who holds the Ed25519 key re-signs history.
    #[test]
    fn a_backdated_forgery_or_changed_leaf_is_not_covered() {
        use ed25519_dalek::{Signer, SigningKey};
        use reede::receipt::recompute_content_hash;
        let proofs = [vector().proof];
        let mut v = vector();
        v.chain.truncate(1);
        check(&v, &proofs, &reporting()).unwrap();
        let stolen = SigningKey::from_bytes(&[7; 32]);
        v.chain[0].payload_summary = "never happened".into();
        v.chain[0].content_hash = recompute_content_hash(&v.chain[0]).unwrap();
        v.chain[0].signature =
            hex::encode(stolen.sign(v.chain[0].content_hash.as_bytes()).to_bytes());
        assert!(check(&v, &[], &reporting()).is_ok(), "authentic on its own");
        let err = check(&v, &proofs, &reporting()).unwrap_err();
        assert!(err.contains("not in its checkpoint"), "{err}");

        // A path for another position, and a withheld one.
        let v = vector();
        let mut p = v.proof.clone();
        p.inclusion[0].siblings = p.inclusion[2].siblings.clone();
        assert!(check(&v, &[p], &reporting()).is_err());
        let mut p = v.proof.clone();
        p.inclusion.remove(2);
        let err = check(&v, &[p], &reporting()).unwrap_err();
        assert!(err.contains("no inclusion path for seq 3"), "{err}");
    }

    #[test]
    fn linked_checkpoints_cover_a_chain_and_the_tail_is_reported() {
        let v = vector();
        let s = signer();
        let a = proof(&s, &v, 0..2, None);
        let b = proof(&s, &v, 2..3, Some(&a.checkpoint));
        let got = check(&v, &[a.clone(), b.clone()], &reporting()).unwrap();
        let tail = r#""not_yet_checkpointed""#.to_string();
        let want = [
            covered(&[(&a, "none")]),
            covered(&[(&a, "covered")]),
            covered(&[(&b, "none")]),
            tail,
        ];
        assert_eq!(got, want);
        let unlinked = proof(&s, &v, 2..3, None);
        for wrong in [[a.clone(), unlinked], [b, a]] {
            let err = check(&v, &wrong, &reporting()).unwrap_err();
            assert!(err.contains("does not link"), "{err}");
        }
    }

    #[test]
    fn a_checkpoint_is_never_made_over_bad_receipts() {
        let s = signer();
        let v = vector();
        let make = |chain: &[ExecutionReceipt], keys: &KeySet, prev: Option<&Checkpoint>| {
            Checkpoint::create(&s, chain, keys, prev, day(19)).is_ok()
        };
        assert!(make(&v.chain, &v.keys, None));
        assert!(!make(&[], &v.keys, None));
        assert!(!make(&v.chain, &KeySet::new(), None));
        assert!(!make(
            &[v.chain[0].clone(), v.chain[2].clone()],
            &v.keys,
            None
        ));
        let mut bad = v.chain.clone();
        bad[3].credits_spent += 1;
        assert!(!make(&bad, &v.keys, None));
        let mut foreign = v.proof.checkpoint.clone();
        foreign.chain_key = "other".into();
        assert!(!make(&v.chain, &v.keys, Some(&foreign)));
    }

    /// Validly signed, but by its own words about another chain.
    #[test]
    fn a_checkpoint_of_another_chain_is_refused() {
        let v = vector();
        let mut p = v.proof.clone();
        p.checkpoint.chain_key = "other".into();
        let m = p.checkpoint.message().unwrap();
        let sig = signer().sign(reede::checkpoint::CHECKPOINT_DOMAIN, &m);
        p.checkpoint.signature = hex::encode(sig.unwrap());
        p.checkpoint
            .verify(std::slice::from_ref(&v.hybrid))
            .unwrap();
        let err = check(&v, &[p], &reporting()).unwrap_err();
        assert!(err.contains("another chain"), "{err}");
    }

    /// reede-v1 does not sign sequence_no; the checkpoint fixes the position instead.
    #[test]
    fn a_renumbered_reede_v1_receipt_is_refused() {
        use ed25519_dalek::{Signer, SigningKey};
        use reede::receipt::recompute_content_hash;
        let mut v = vector();
        let doc = fixture("reede-v1-vector.json");
        let first: ExecutionReceipt = serde_json::from_value(doc["receipt"].clone()).unwrap();
        let mut second = first.clone();
        second.sequence_no = 2;
        second.prev_hash = Some(first.content_hash.clone());
        second.content_hash = recompute_content_hash(&second).unwrap();
        let key = SigningKey::from_bytes(&[7; 32]);
        second.signature = hex::encode(key.sign(second.content_hash.as_bytes()).to_bytes());
        v.chain = vec![first, second];
        let mut p = proof(&signer(), &v, 0..2, None);
        v.chain.remove(0);
        check(&v, std::slice::from_ref(&p), &reporting()).unwrap();
        v.chain[0].sequence_no = 1;
        p.inclusion.remove(0);
        p.inclusion[0].sequence_no = 1;
        let err = check(&v, &[p], &reporting()).unwrap_err();
        assert!(err.contains("not in its checkpoint"), "{err}");
    }

    /// A receipt shown with another token than it had at the checkpoint stays valid, and only the
    /// same token is reported as covered.
    #[test]
    fn token_states_match_the_independent_vector() {
        let cases = vector().doc["token_cases"].as_array().unwrap().clone();
        assert_eq!(cases.len(), 10);
        for case in cases {
            let mut v = vector();
            let i = case["sequence_no"].as_u64().unwrap() as usize - 1;
            v.chain[i].tsa_token = case["token_now"].as_str().map(str::to_string);
            let got = check(&v, std::slice::from_ref(&v.proof), &reporting()).unwrap();
            let expected = case["expected"].as_str().unwrap();
            assert_eq!(got[i], covered(&[(&v.proof, expected)]), "{case}");
        }
    }

    /// Lying about the token state: every claim but the true one breaks the path, whatever token
    /// the receipt is shown with.
    #[test]
    fn a_false_token_state_breaks_the_path() {
        let v = vector();
        let sha = |t: &str| {
            use base64::{engine::general_purpose::STANDARD, Engine};
            use sha2::{Digest, Sha256};
            TokenAtCheckpoint::Sha256(hex::encode(Sha256::digest(STANDARD.decode(t).unwrap())))
        };
        let genuine = v.chain[1].tsa_token.clone().unwrap();
        let claims = [
            TokenAtCheckpoint::None,
            sha(&genuine),
            sha("AAAA"),
            TokenAtCheckpoint::Sha256("00".repeat(32)),
        ];
        for i in 0..4 {
            for now in [None, Some(genuine.as_str()), Some("AAAA")] {
                for claim in &claims {
                    let mut v = vector();
                    v.chain[i].tsa_token = now.map(str::to_string);
                    let truth = v.proof.inclusion[i].token == *claim;
                    v.proof.inclusion[i].token = claim.clone();
                    match check(&v, std::slice::from_ref(&v.proof), &reporting()) {
                        Ok(_) => assert!(truth, "seq {} now {now:?} {claim:?}", i + 1),
                        Err(e) => {
                            assert!(!truth, "{e}");
                            assert!(e.contains("not in its checkpoint"), "{e}");
                        }
                    }
                }
            }
        }
        // Not a hash, or one written another way.
        let TokenAtCheckpoint::Sha256(hash) = sha(&genuine) else {
            unreachable!()
        };
        for bad in ["", "00", &hash.to_uppercase()] {
            let mut p = v.proof.clone();
            p.inclusion[1].token = TokenAtCheckpoint::Sha256(bad.into());
            let err = check(&v, &[p], &reporting()).unwrap_err();
            assert!(err.contains("malformed"), "{err}");
        }
    }

    #[test]
    fn a_proof_must_state_the_token_and_a_shown_token_must_be_well_formed() {
        let mut doc = vector().doc["proof"].clone();
        doc["inclusion"][0].as_object_mut().unwrap().remove("token");
        let err = serde_json::from_value::<CheckpointProof>(doc).unwrap_err();
        assert!(err.to_string().contains("missing field `token`"), "{err}");
        for bad in ["", "pending", "AA"] {
            let mut v = vector();
            v.chain[0].tsa_token = Some(bad.into());
            let err = check(&v, std::slice::from_ref(&v.proof), &reporting()).unwrap_err();
            assert!(err.contains("tsa_token of seq 1 is malformed"), "{err}");
        }
    }

    /// A late token can be covered by checkpointing the same receipts again.
    #[test]
    fn a_second_checkpoint_covers_a_late_token() {
        let mut v = vector();
        let s = signer();
        let first = proof(&s, &v, 0..4, None);
        v.chain[0].tsa_token = Some("AAAA".into());
        let second = proof(&s, &v, 0..4, Some(&first.checkpoint));
        let got = check(&v, &[first.clone(), second.clone()], &reporting()).unwrap();
        let want = covered(&[(&first, "added_later"), (&second, "covered")]);
        assert_eq!(got[0], want);
    }

    /// A late token is validated by itself: a real FreeTSA token over something else is reported
    /// as invalid, and the receipt stays authentic and checkpointed.
    #[cfg(feature = "rfc3161")]
    #[test]
    fn a_late_token_is_validated_separately() {
        use reede::verification::apply_timestamp_validation;
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/rfc3161/");
        let token = std::fs::read_to_string(format!("{dir}token.tsr.b64")).unwrap();
        let ca = std::fs::read(format!("{dir}cacert.crt")).unwrap();
        let mut v = vector();
        v.chain.truncate(1);
        v.chain[0].tsa_token = Some(token.trim().to_string());
        let mut report = verify_export_checkpointed(
            &v.chain,
            &v.keys,
            &VerificationPolicy::default(),
            std::slice::from_ref(&v.proof),
            std::slice::from_ref(&v.hybrid),
            &reporting(),
        )
        .unwrap();
        let coverage = serde_json::to_string(&report.coverage[0].1).unwrap();
        assert_eq!(coverage, covered(&[(&v.proof, "added_later")]));
        apply_timestamp_validation(&mut report.export, &v.chain, &ca);
        assert_eq!(report.export.timestamp, "invalid");
        assert!(report.export.authentic);
    }
}
