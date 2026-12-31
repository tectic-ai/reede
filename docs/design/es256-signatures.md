# ES256 receipt signatures, key held in OVHcloud KMS (design)

Status: DESIGN (2026-11-21), approved; implemented as described in section 8, which
also lists where the code departs from this text. Code is the source of truth; line numbers in
sections 1-7 are at origin/main `2d4646ad8e`. Items marked UNVERIFIED are not confirmed by code
or OVH docs, and stay so until the spike in section 9.

## 1. Current state

- Signing: trait `ReceiptSigner` (`reede/src/receipt.rs:140`) is sync `sign`/`verify`, plus
  `verifying_key_bytes() -> Option<[u8;32]>` (Ed25519-only). `InMemoryReceiptSigner` at `:153`.
  The writer signs the ASCII bytes of `content_hash` (`:391`) and stamps
  `signer_key_id` = first 16 hex of SHA-256(pubkey) (`:124`, `:388`).
- Tectic signers: `AgentKeySigner` (`crates/tectic-agent-receipt/src/signer.rs`) over
  `tectic_timestamp::agent_signing_key_from_env` (`crates/tectic-timestamp/src/lib.rs:56`,
  `AGENT_SIGNING_KEY`, 32-byte hex). Used by `host/run.rs:2736`, `host/patti.rs:548`.
  Hosted BYOA: `tectic-core/src/routes/byoa_ingest.rs:97-99` wraps the same env key in
  `InMemoryReceiptSigner`; no key means a 503 (`:410`). `reede serve` / `ingest` seal
  spans with `InMemoryReceiptSigner` (`reede/src/ingest/mod.rs:152-172`).
- Verification: `verify_receipt(r, &VerifyingKey)` (`receipt.rs:501`) recomputes the hash by
  `format`, then checks Ed25519 over `content_hash` bytes, 64-byte hex. `verify_receipt_two_tier`
  (`:625`) wraps it. Strict mode: `verify_export(.., &VerifyingKey, ..)`
  (`reede/src/verification.rs:43,69`). Plain mode and `ingest check` parse the key with
  `VerifyingKey::try_from` (`bin/verification/mod.rs:156,249`; `ingest/mod.rs:140-144,289`).
  `--pubkey` is one 32-byte hex key.
- SDKs (`reede/sdk/typescript/src/index.js:157`, `python/reede_client/__init__.py:357`) do no
  crypto: `verifyFile`/`verify_file` shell out to the Rust `verify` binary and pass `public_key`
  through. Conformance (`reede/tests/sdk_conformance.rs`, `docs/sdk-conformance.md`) runs them
  against that binary.
- `signer_key_id` is carried in the receipt (`receipt.rs:58`) and hashed as field 11 of reede-v2
  (`:107`). The public key is NOT in the receipt; it comes from `--pubkey` or `pubkey.hex`.
  Shared vector: `tests/fixtures/reede-v2-vector.json`.

## 2. Wire change

**No `reede-v3`, no new field.** reede-v2 already binds `signer_key_id` into `content_hash`, so the
algorithm rides inside it: an ES256 key id is `es256:<16 hex>` (first 16 hex of SHA-256 over the
65-byte uncompressed SEC1 point). Existing ids are bare 16 hex, meaning Ed25519. The signature
covers the hash, so a signer cannot relabel a receipt's algorithm afterwards.

Substitution defence (Ed25519 and raw ES256 are both 64 bytes, so length cannot tell them apart):
the verifier takes the algorithm from the TRUSTED key, never from the receipt. A key is
`ReceiptKey::Ed25519(..)` or `::Es256(..)`; `verify_receipt_with(r, &ReceiptKey)` requires
(a) format reede-v2 (reede-v1 has no key id; ES256 on v1 is refused), (b) the receipt's
`signer_key_id` equals that key's computed id, prefix included, (c) the signature verifies under
that key's algorithm only. A wrong-algorithm key fails at (b) or (c).

ES256 signature bytes (decision):
- Signed message: the 64 ASCII bytes of `content_hash`, same rule as Ed25519, sent to KMS as
  `message` with `isdigest=false`, `alg=ES256` (ECDSA P-256, SHA-256 inside KMS). Not
  `isdigest=true`: OVH does not document expected digest lengths, and message mode keeps one rule.
- Wire: fixed 64-byte `r||s`, 128 lowercase hex chars (RFC 7518 form), same `signature` field.
  The verifier requires exactly 64 bytes and rejects high-S (s > n/2) to remove malleability.
- The OVH page (docs.ovhcloud.com/en/guides/manage-and-operate/kms/kms-usage.md) does NOT say
  whether the returned `signature` is DER or raw, nor base64 vs base64url (UNVERIFIED). It cites
  RFC 7518, which implies raw. The Tectic adapter accepts both: decode, then 64 bytes raw or DER
  parse, normalised to raw low-S. One spike call against a real key settles it before step 6.
- Public key delivery: CLI/SDK `--pubkey` accepts `es256:<hex SEC1>`; bare hex stays Ed25519. A
  published key document (section 5) maps `signer_key_id` to `{alg, jwk}`. OVH documents no
  public-key fetch endpoint (UNVERIFIED whether `GET /servicekey/{keyId}` returns a JWK); the
  operator exports it once and pins it, so the app never fetches it at runtime.

## 3. Compatibility

- Old chains: reede-v1/v2 Ed25519 receipts hash and verify unchanged. `verify_receipt(r,
  &VerifyingKey)` keeps its signature (`tests/public_api_compat.rs` guards the API) and becomes a
  wrapper over `verify_receipt_with`. Old binaries given an ES256 chain fail closed.
- Mixed chain (Ed25519 prefix, ES256 after rotation): `verify_chain` is signature-agnostic (links,
  sequence, hashes), so it already passes. Add `verify_export_keys(.., &KeySet, ..)`: per receipt,
  select the key whose id equals `signer_key_id`; a receipt with no id (reede-v1) may only use the
  single Ed25519 key. CLI: `--pubkey` becomes repeatable, `--keys reede-keys.json` loads a key
  document. Seq N carries id A (Ed25519), seq N+1 carries `es256:B`; both keys are in the set.
  The strict report gains `signature_algs`; the plain line becomes
  `SIGNATURES: VERIFIED (ed25519+es256, n links)`, the single-algorithm text stays as is.
- Vectors: add `reede-v2-es256-vector.json` and `reede-v2-mixed-chain-vector.json`, generated
  independently of the Rust writer (Python `cryptography`, low-S normalised) like the v2 vector.
  Both SDK suites run them through the binary (no SDK crypto exists to port);
  `verify_family_vectors.rs` asserts them in Rust.

## 4. Tectic side

- `KmsReceiptSigner` in `crates/tectic-agent-receipt/src/kms_signer.rs` (the crate already holds
  `AgentKeySigner` and depends on reede). Reede gets no HTTP or KMS code.
- Trait: KMS is async, `ReceiptSigner::sign` is sync. Add provided methods (defaults keep every
  implementor compiling): `async fn sign_async` (default calls `sign`) and `fn key_id() ->
  Option<String>` (default derives from `verifying_key_bytes`). `emit_execution_receipt_timestamped`
  (`receipt.rs:352`) and `signer_key_id()` call them. `KmsReceiptSigner::sign` returns an error
  naming `sign_async`.
- Transport: `POST {REEDE_KMS_URL}/api/{okmsId}/v1/servicekey/{keyId}/sign`, body
  `{message, alg:"ES256", isdigest:false}`, reply `{signature}`. Auth: OVH lists a PAT, a service
  account or an access certificate; it recommends PAT/service account for REST and certificates
  for KMIP/mTLS. Default here: mTLS access certificate (no token refresh; OVH's sigstore plugin
  defaults to it); bearer token is the alternative. The REST header name is UNVERIFIED.
- Fail closed: after each call the adapter verifies the returned signature against the pinned
  public key. Any error, timeout, bad length or verify failure returns `ReceiptSigningFailed`, so
  no receipt is written. Writers' existing rules are unchanged (BYOA ingest still errors with no
  signer).
- Timeouts (nested budgets): 3 s per request, one retry on timeout/5xx/429 after 200 ms jitter,
  hard cap 8 s per `sign_async`. The calling route's timeout must exceed 8 s; confirm at
  implementation. `emit_*` re-signs on each head conflict (up to 16, `receipt.rs:28,369`), so the
  worst case is 16 KMS calls; accept it. Retries are logged (`tracing::warn`), not metered.
- Latency: not measured (UNVERIFIED). Expect one network round trip per receipt, serial per tenant
  chain because `prev_hash` forces order. Receipts cannot share a KMS call; throughput comes from
  parallelism across tenants. Anchoring already batches (`docs/anchor.md`).
- Config via Kaien env only (`kaien env set`; list names in `infra/kaien/expected-env`):
  `REEDE_KMS_URL`, `REEDE_KMS_OKMS_ID`, `REEDE_KMS_KEY_ID`, `REEDE_KMS_CLIENT_CERT_PEM`,
  `REEDE_KMS_CLIENT_KEY_PEM`, `REEDE_KMS_PUBKEY_PEM`. Selection at `byoa_ingest.rs:97`: all KMS
  vars present means KMS signer; none means today's Ed25519 path; partial config is a startup
  error. The app never holds the signing key; the mTLS key is an auth credential only.
- Local fake KMS: an in-test axum server holding a p256 key, with switches for DER vs raw, high-S,
  5xx, slow reply and wrong-key signature. No network; runs in `cargo test`.

## 5. Rotation and key-change log

Key document `/.well-known/reede-keys.json`: `{"version":1,"keys":[{"id","alg","jwk","status":
"active|retired|revoked","not_before","not_after"}],"log":[...]}`. Log entries are append-only:
`{seq, at, action: add|retire|revoke, key_id, alg, jwk, prev_entry_hash, sig}`, signed by an
offline Ed25519 root key whose public key is published out of band (repo and docs). Entry hash =
SHA-256 of the injective encoding of the entry's fields. The verifier checks the log chain and
root signature, then that each receipt's key was `active` at the receipt's timestamp (`revoked`
fails regardless of time). The log does not sign `not_before` and `not_after`, so a document that sets
either is refused when it is checked against the root key.

Runbook: (1) create a new KMS P-256 key, state active; (2) export and pin the public key; (3)
append an `add` entry and publish the document; (4) set `REEDE_KMS_KEY_ID`, then `kaien apps
deploy`; (5) confirm the next receipt carries the new id and verifies against the document; (6)
after the overlap window append `retire`, then deactivate the old key in KMS (KMS refuses to sign
with a deactivated key, per the OVH page). Compromise: `revoke` entry, same flow, plus an
incident note.

## 6. Test plan and steps

Tests (both directions): the ES256 vector verifies; tampered hash, wrong key, Ed25519 key on an
ES256 receipt, ES256 key on an Ed25519 receipt, high-S, 63/65-byte signature, ES256 on reede-v1,
and a missing or mismatched `es256:` id all fail. The mixed chain passes only with both keys.
Adapter tests against the fake KMS: DER, raw, high-S normalisation, retry, timeout, bad signature.

Steps (files touched):
1. Reede: `ReceiptKey`, `verify_receipt_with`, key-id helper, provided trait methods:
   `receipt.rs`, `lib.rs`, `Cargo.toml`, `Cargo.lock` (4).
2. Reede: `KeySet`, `verify_export_keys`, CLI `--pubkey` repeat and `es256:`, `--keys`, ingest
   check: `verification.rs`, `bin/verification/mod.rs`, `ingest/mod.rs` (3).
3. Vectors and conformance: 2 fixtures, `verify_family_vectors.rs`, `sdk_conformance.rs`, TS and
   Python tests (6); docs: wire-v2 addendum, this doc's status (2).
4. Tectic: `kms_signer.rs`, fake KMS test helper, `signer.rs` re-export, `Cargo.toml` (4).
5. Wire into `byoa_ingest.rs` and `infra/kaien/expected-env` (2).
6. Spike against a real OVH key (encoding, auth header, latency); then publish the key document
   and log (ops, no code).

## 7. Dependencies

- `p256 = { version = "0.13.2", default-features = false, features = ["ecdsa", "std"] }` (plus
  `pem` on the Tectic side). Already in the root `Cargo.lock` (p256 0.13.2, ecdsa 0.16.9,
  signature 2.2.0); NOT in `reede/Cargo.lock`, so reede gains it (MIT/Apache-2.0).
- `ecdsa` and `signature` arrive transitively; no direct dependency.
- MSRV from the local registry manifests: p256 0.13.2 and ecdsa 0.16.9 `rust-version = "1.65"`,
  signature 2.2.0 `"1.60"`, all below reede's 1.89. Other transitive crates not individually
  checked.
- Tectic side adds only workspace `reqwest` 0.12; mTLS `Identity` needs the rustls feature, so
  check that the workspace feature set provides it.

## 8. What shipped in phase 2 (and where it differs from sections 1-7)

Reede (`reede/`): `src/keys.rs` (`ReceiptKey`, `KeySet`, `KeyDocument` and its log check),
`src/es256.rs` (verify, `normalize_signature`, `InMemoryEs256Signer`), `verify_receipt_with`,
`verify_export_keys`, trait methods `receipt_key`/`key_id`/`sign_async` (all provided, so no
existing implementor changed). The `verify` CLI takes a repeatable `--pubkey` (bare hex is
Ed25519, `es256:<hex SEC1 point>` is ES256), `--keys <reede-keys.json>` and `--keys-root <hex>`.
One bare Ed25519 `--pubkey` still runs the original code path with the original output.
`reede serve --sig es256` creates an ES256 directory (`pubkey.hex` holds the `es256:` form; a
directory keeps its algorithm, and the other one is refused). Ed25519 stays the default.
Vectors come from `scripts/gen_es256_vectors.py` (Python, independent of the Rust writer):
single ES256, Ed25519-then-ES256 chain, five negatives, and a key document with a signed log.
Both SDKs accept a list of keys and run all of them through the shipping binary.

Differences from the design text: the SDK `public_key` argument may be a list (needed for a
rotated chain); the key document is served from `REEDE_KEYS_DOCUMENT` (the app validates ids
against the jwks but does not hold the root key, so it cannot check the log; verifiers do, with
`--keys-root`); the log signature covers the hash of the entry fields (seq, at, action, key_id,
alg, public key hex, prev_entry_hash) as ASCII, like a receipt.

Tectic: `crates/tectic-agent-receipt/src/kms_signer.rs`. `REEDE_SIGNER=kms` selects it; unset
leaves `AGENT_SIGNING_KEY` behaviour untouched. A half-set or invalid KMS config yields NO signer
(the hosted routes answer 503); it never falls back to the Ed25519 key. Env: `REEDE_KMS_URL`,
`REEDE_KMS_OKMS_ID`, `REEDE_KMS_KEY_ID`, `REEDE_KMS_PUBKEY_PEM` (SPKI PEM or `es256:<hex>`), and
either `REEDE_KMS_CLIENT_CERT_PEM` + `REEDE_KMS_CLIENT_KEY_PEM` (mTLS) or `REEDE_KMS_TOKEN`
(bearer; the header name is UNVERIFIED). `infra/kaien/expected-env` was NOT touched (prod config).

Hosted BYOA signers now built through `receipt_signer_from_env()`: `IngestState::from_env`
(`byoa_ingest.rs`, used by the ingest route, the proof route and anchoring through
`IngestState.signer`) and `WitnessConfig::from_env` (`witness.rs`). The proof document
(`byoa_anchor.rs`, `pubkey_hex`) and `/.well-known/reede-verification.json` (`byoa_keys.rs`)
read the signer's `receipt_key()`, so they name an ES256 key as `es256:<hex>` with its
algorithm. `/.well-known/reede-keys.json` is new (`byoa_keys.rs`).
Left alone, still Ed25519 from `AGENT_SIGNING_KEY`: the agent host (`host/run.rs`, `host/patti.rs`),
schriever, plietsch-mcp, `lesson_review`, `main.rs` startup check (the env var must stay set).

Findings to know before enabling it:
- Route timeouts: a `sign_async` is capped at 8 s, under ingest's `WRITE_TIMEOUT` (30 s) and the
  witness `RECORD_TIMEOUT` (30 s), so the inner limit is reachable. But ingest seals a batch
  (up to 5,000 spans) one receipt at a time under that 30 s: at ~100 ms per KMS call only a few
  hundred spans fit. The route already answers 503 "retry the same export" and skips spans sealed
  so far, so it converges, but large exports take several retries. Measure latency first (section 9).
- TLS: the workspace `reqwest` is 0.12 with default features (native-tls) and `rustls-tls` is
  already compiled in through other crates. `KmsReceiptSigner` requests `rustls-tls` and calls
  `use_rustls_tls()` so `Identity::from_pem` (certificate and key in one PEM) works. Not exercised
  against a real mTLS endpoint; the tests use plain loopback http and a bearer token.

## 9. Owner spike: one real sign call (checklist, no code changes needed)

Goal: settle (a) DER or raw signature, (b) base64 alphabet, (c) the auth header, (d) latency.
1. OVH console, Key Management Service: create (or pick) an OKMS in the EU region you want.
   Note the `okmsId` and the regional host (for example `eu-west-rbx`).
2. Create a service key: type Elliptic curve, curve P-256, operations `sign` and `verify`, state
   active. Note the key id. (Never export or look for the private half; it cannot be exported.)
3. Create credentials for the API: either an access certificate for the OKMS (download the
   certificate and its private key as PEM), or a personal access token / service account token.
4. Fetch the public key once (OKMS console, or `GET /api/{okmsId}/v1/servicekey/{keyId}`), convert
   to SPKI PEM (`openssl ec -pubin`) and keep it. This is the pinned `REEDE_KMS_PUBKEY_PEM`.
5. Sign by hand: `printf 'aaaa...64 hex chars...' | base64`, then
   `curl --cert cert.pem --key key.pem -X POST https://<host>/api/<okmsId>/v1/servicekey/<keyId>/sign
   -H 'Content-Type: application/json' -d '{"message":"<b64>","alg":"ES256","isdigest":false}'`
   (for a token: `-H 'Authorization: Bearer <token>'` instead of `--cert/--key`; if that header
   is refused, record which one the OVH API reference names). Run it 20 times with `-w '%{time_total}'`
   and note the median and the worst.
6. Record: signature length after base64 decoding (64 means raw, about 70-72 and starting `0x30`
   means DER), which alphabet it used, the header that worked, the latencies.
7. Check the answer against the pinned key: `openssl dgst -sha256 -verify pub.pem -signature sig.der msg`
   (convert raw to DER first if needed). It must verify with `isdigest:false`.
8. Kaien env for the app (owner, when ready; nothing is set by these PRs):
   `REEDE_SIGNER=kms`, `REEDE_KMS_URL=https://<host>`, `REEDE_KMS_OKMS_ID`, `REEDE_KMS_KEY_ID`,
   `REEDE_KMS_PUBKEY_PEM`, plus `REEDE_KMS_CLIENT_CERT_PEM` and `REEDE_KMS_CLIENT_KEY_PEM` or
   `REEDE_KMS_TOKEN`; then `kaien apps deploy`. To publish the key document set
   `REEDE_KEYS_DOCUMENT` to the JSON from the rotation runbook (section 5).
9. Enablement gate: do not set `REEDE_SIGNER=kms` until step 5's latency is known. Ingest signs
   one receipt per span, so each span costs one KMS round trip inside the 30 s write timeout (the
   `shortcut:` note at the sealing loop in `byoa_ingest.rs`). At 100 ms that is roughly 300 spans
   per request; a larger export still converges, over several 503 "retry the same export"
   rounds. Signatures chain on `prev_hash`, so they cannot run concurrently; if the measured latency
   is too slow, lower `max_spans` per request rather than lengthening the timeout.
10. If the encoding turns out to be neither raw nor DER, or `isdigest:false` is refused, stop and
   report: the adapter's `decode_signature` / request body are the only two places to change.
