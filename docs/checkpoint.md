# Checkpoints: hybrid signatures over ranges of a receipt chain

Status: experimental and not covered by the [compatibility promise](receipt-compatibility.md).
Library only. No signer uses it, no hybrid key exists outside the tests, and
nothing writes checkpoints. Do not describe Reede as "quantum-safe" on the strength of it.

Receipts are signed with Ed25519 or ES256. If those are broken, a forger can sign a receipt and give
it an old date. A checkpoint made before that proves which signatures already existed. Receipts and
anchors are never changed, and they verify as before without one.

## Signature: `ed25519+ml-dsa-65` (`reede::hybrid`)

RFC 10073 `id-MLDSA65-Ed25519-SHA512` over raw keys. This uses the RFC's construction, not its
certificate profile.

```
ctx = domain || 0x00 || SHA-256(composite public key)
M'  = "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA65-Ed25519-SHA512"
      || len(ctx) as one byte || ctx || SHA-512(M)

public key = ML-DSA-65 key (1952) || Ed25519 key (32)
signature  = ML-DSA-65.Sign(M', context = label) (3309) || Ed25519.Sign(M') (64)
key id     = "ed25519+ml-dsa-65:" || hex SHA-256(public key)
```

- Both halves must verify. Any failure is one "invalid"; which half failed is not reported.
- The algorithm comes from the trusted key. The `algorithm` and `key_id` fields select nothing.
- The Ed25519 half is never trusted as a key by itself: verification refuses a key set that holds it.
- Without the cargo feature `hybrid` the result is "unsupported algorithm", never a partial check.

The feature builds aws-lc-rs (C and assembly). It is optional.
The release feature list does not enable it yet, because no released command uses it.

## Checkpoint (`reede::checkpoint`, domain `reede.checkpoint.v1`)

```
leaf = SHA-256(0x00 || lp(content_hash) || lp(signature) || lp(signer public key)
               || lp(SHA-256(tsa_token) or empty))

M    = "reede-checkpoint-v1" || 0x00 || lp(chain_key) || from_seq || to_seq || leaf_count
       || merkle_root (32) || previous_checkpoint_hash (32, zero if first) || lp(signed_at)
```

`lp` is an 8-byte big-endian length, then the bytes. Counters are 8-byte big-endian. Nodes and
inclusion paths follow [anchor.md](anchor.md). `previous_checkpoint_hash` is SHA-256 over the previous
`M` and its signature.

Field encodings:

| field | bytes |
|---|---|
| `content_hash` | the text: exactly 64 lowercase hex characters, as signed and as in anchors |
| `signature` | decoded from lowercase hex, exactly 64 bytes |
| signer public key | Ed25519: 32 bytes. ES256: 65-byte uncompressed SEC1 point |
| `tsa_token` | decoded from canonical base64, then SHA-256; zero length when there was none |
| `signed_at` | the RFC 3339 text, verbatim |

Any other spelling of a field is refused, never normalised, so a receipt has exactly one leaf. An
absent token is the zero-length field; a token that is present but empty is an error. For records of
another product whose `content_hash` is a digest of its signable bytes, the same lowercase hex text
applies.

The JSON field names of `Checkpoint` and `CheckpointProof` are still provisional. There is no proof file
schema and no CLI verb yet.

## What verification reports

`verify_export_checkpointed` first verifies the export exactly as `verify_export_keys` does.

| case | result |
|---|---|
| receipt in a valid checkpoint | `checkpointed`, with the checkpoint's hash |
| receipt outside every checkpoint | `not_yet_checkpointed`; refused once `classical_requires_checkpoint_from` has passed |
| receipt in a checkpoint's range, but no path or a path that does not lead to the root | refused |
| checkpoint signature, key, algorithm, chain or link wrong | refused |

Nothing sets `classical_requires_checkpoint_from`. It is compared with the verifier's clock, never with
the receipt's date, which a forger chooses.

## Tokens attached after the checkpoint

A token is not signed by its receipt and may be attached later. Each inclusion in a proof therefore
states the token as of the checkpoint: `"none"`, or `{"sha256": <lowercase hex of the decoded
token>}`. The field is required. The verifier rebuilds the leaf from that statement, not from the
token the receipt has now. A false statement gives another leaf and the path breaks, so it is refused.
The two are then compared:

| at the checkpoint | now | reported `token` | covered by the checkpoint |
|---|---|---|---|
| none | none | `none` | - |
| A | A | `covered` | yes |
| none | A | `added_later` | no |
| A | B | `replaced` | no |
| A | none | `missing` | A was, but it is not shown |

In every row the receipt stays authentic and checkpointed. Whether a token is valid is a separate
check (`apply_timestamp_validation`), for covered tokens too: coverage proves that the token existed,
not that it is good. A token that is empty or not canonical base64 is refused.

A token that is not covered is only as strong as its authority's signature. Once that algorithm is
broken, a forger can make such a token with any date. Checkpointing the receipt again covers it; the
report then lists both checkpoints.

Whoever makes checkpoints must attach existing tokens first, and store every inclusion of the range.
Without the token states the tree cannot be rebuilt after a token was attached.

Why the token stays in the leaf: leaving it out needs no token state, but a token obtained before the
checkpoint would then lose its protection when RSA or P-256 falls, and with it the only third-party
proof of a time earlier than the checkpoint. It cannot be added back afterwards.

Vector: `tests/fixtures/reede-checkpoint-v1-vector.json`, generated with Node by
`scripts/gen_checkpoint_vector.mjs`.
