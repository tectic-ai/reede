# Changelog

All notable changes to the `reede` crate.

## Unreleased

### Added

- **Three example agents** (repository only) in `examples/agents`: a research agent that may read one
  site, a refund that waits for a person, and two agents on one budget. Python, one command each, no key.

### Fixed

- `reede serve` refused its own `--policy` option with the usage text, so every pre-call check was denied.
  1.0.0-rc.2 is affected.

## 1.0.0-rc.2 - 2026-12-31

The second preview of 1.0. It closes the gaps that a review of receipts, keys and the verifier found.
The receipt formats are unchanged. 1.0.0 follows after four weeks if no breaking fix is needed.

### Security

- `verify` without `--strict` and `receipt::verify_chain` accepted a receipt without `prev_hash` in
  the middle of a chain. `reede-v1` does not sign `sequence_no`, so the first receipt of a v1 chain
  could be renumbered and placed after another one to hide what was in between. It is now a break.
  Strict mode always refused it. `verify_chain` with a `cutoff_timestamp` still allows it before that
  time.
- `verify` without `--strict` and `receipt::verify_chain_from_genesis` accepted an excerpt of a v1
  chain as a whole one once it was renumbered. An excerpt now always needs `--segment`.
- With `--keys-root` (`KeyDocument::verify_log`), a key document that sets `not_before` or `not_after`
  is refused: the root key does not sign them, so whoever can edit the document could move them.
  Retire or revoke the key instead.
- `AllowlistEgress::is_allowed` read only the text before the first `:` or `/` as the host, so
  `https://allowed.example:x@other.example` passed as `allowed.example`. `send_outbound`, `decide` and
  `reede check` use it. Now only a host, `host:port` or http(s) URL without user name, password or
  unusual characters in its host is accepted; international names need their `xn--` form. The
  sandbox's proxy has its own check and was not affected.
- The sandbox's proxy also refuses private IPv4 addresses inside NAT64 and 6to4 addresses. They matter
  only on a host whose network translates them.
- `reede anchor verify` refuses a proof with a batched anchor that claims the v1 schema.
- A key that is both pinned with `--pubkey` and revoked in the key document is refused.
- A `reede-v2` timestamp edited below a microsecond no longer verifies.
- Text from a checked file can no longer add lines to the report of `verify` or `reede anchor verify`.

### Changed

- **Breaking:** `verify` and `reede receipt verify` without `--strict` exit 2, no longer 0, when
  nothing is wrong but not everything could be verified: no key was given, or a receipt has an unknown
  format. They exit 1 for an empty chain.

### Fixed

- A `reede-v1` receipt verifies when the key document also lists another key that was revoked.
- An empty `--tsa-ca` file is an error message, no longer a panic in builds with overflow checks.

## 1.0.0-rc.1 - 2026-12-30

The preview of 1.0. If no breaking fix is needed, 1.0.0 follows after four weeks with this API.

Coming from 0.10? Follow [the upgrade guide](docs/upgrading-from-0.10.md).

### Added

- **Human approval at the tool call.** `approval::ApprovalGateway` wraps a `Gateway` and holds back
  every tool call above `hitl_above_credits`, or of unknown cost, until a person approved exactly that
  call. An approval works once and expires. New errors: `ApprovalRequired` and `ApprovalRejected`.
  `send_outbound` can repeat a send that waited for approval.
- **Trusted timestamps from your own authority** (feature `rfc3161`): `timestamp::Rfc3161Timestamper`,
  `TimestampTransport`, `timestamp_request` and `token_from_response`.
- **A supported sandbox setup.** `docs/sandbox.md` prepares a gVisor host, and `examples/sandbox.rs`
  checks that it holds. CI runs both.
- **Frozen receipt formats.** `docs/receipt-compatibility.md` says which receipts, key documents and
  anchor proofs every release from 1.0 on will verify. Fixed exports in `tests/fixtures/frozen` are
  checked against this version and against the last one on crates.io. Checkpoints stay experimental.
- `docs/stability.md` says what 1.0 promises: compatibility, Rust versions and support period.
  `SECURITY.md` says how to report a vulnerability and what counts as one.

## 0.11.0 - 2026-12-30

### Changed

- **Breaking:** the feedback modules moved to the [weeger](https://crates.io/crates/weeger) crate
  (0.2): signals, reducers, lessons, golden cases, memory hygiene and the modules around them.
  Change `reede::signal` to `weeger::signal`, and so on. Reede now covers limits and receipts only.
- `TOOL_APPLY_LESSON_DELTA` and its legacy id are in `reede::policy`.
- **Breaking:** `ReedeError`, `OutboundChannel`, `ReceiptKey` and other enums that will grow are
  `#[non_exhaustive]`: a `match` on them needs a `_` arm. `Decision`, `SendClaim`, `TaskState` and
  `KeyStatus` stay exhaustive, so a new case in them can never be missed.
- **Breaking:** types that Reede returns, such as `VerificationReport` and `Outcome`, are
  `#[non_exhaustive]`: read their fields, do not build them. `DeniedEgress::new` is there for tests.
- **Breaking:** the types callers build are `#[non_exhaustive]` too, so later releases can add fields.
  Build them with `new` and the `with_…` methods:
  `ToolResponse::new(output).with_duration_ms(12)`, `DerivedPolicy::default().with_agent_id("a")`.
  This covers the gateway types, `DerivedPolicy`, `CheckRequest`, `Task`, `Session`, the spec
  sections, `SandboxCommand`, `ProxyGatedConfig`, `KeyEntry`, `CredentialLease` and `OutboundSend`.
  The receipt, key document, anchor and checkpoint types are fixed formats and stay as they are.
- `cli`, `host`, `ingest` and `sandbox_cli` are internals of the binaries. They are hidden from the
  documentation and may change in any release.

### Added

- Every public item is documented, and CI fails when one is not.
- CI compares the public API with the last release on crates.io (`cargo semver-checks`) and fails
  when a change needs a larger version step than the one made.

### Removed

- The deprecated `reede::frogen` alias.

## 0.10.0 - 2026-12-30

### Added

- **Links between parent and child runs.** When one run hands work to another, the parent's receipt
  names each child receipt by hash and the child names its parent. `verification::verify_run_links`
  checks both directions offline: a missing, swapped, unlisted or doubly listed child fails.
- **Telegram** as an outbound channel (`OutboundChannel::Telegram`, `TOOL_OUTBOUND_TELEGRAM`).
- **Starter agents** (repository only, not in the crate): `scripts/new-agent.sh <dir>` writes a small
  Python or Node agent whose `run.sh` ends with a verified receipt, with no account and no API key.
- **One-command examples** (repository only): `run-local.sh` for LangGraph and for Mastra starts
  `reede serve` on a free port, runs the agent and verifies its receipts.

### Changed

- **Breaking:** `OutboundChannel` has a new variant, so an exhaustive `match` on it no longer
  compiles until it handles `Telegram`.
- `verify` and `reede receipt verify` now also run the parent and child check. An export whose links
  do not match, which 0.9.1 accepted, is refused. Exports without delegated runs verify as before.
- The Mastra example needs Node 22.13 or newer, because its pinned packages do.

## 0.9.1 - 2026-12-23

### Fixed

- **Parallel writers.** Two writers appending to one tenant's chain at the same moment could link a
  receipt to the wrong predecessor and break the chain. The writer now detects this and retries, and
  the in-memory store refuses a sequence number that is already taken. 0.9.0 is affected.

### Added

- **`feedback` example.** Human edits captured as signals, judged, proposed as one lesson, replayed
  against the corrected drafts and applied only after a named person approves.
- **Hybrid-signed checkpoints** (feature `hybrid`, off by default, library only). The
  `ed25519+ml-dsa-65` composite signature of RFC 10073 and a checkpoint record over ranges of a
  receipt chain, with offline verification (`verify_export_checkpointed`). No signer uses it, and
  receipts and anchors are unchanged. Without the feature it fails as unsupported. See
  `docs/checkpoint.md`.

### Changed

- README: tested three-step quick start, and Reede's place in the tectic suite next to takeln and
  weeger. Added a code of conduct.

## 0.9.0 - 2026-12-06

### Added

- **Batch-anchored proofs.** A hosted anchoring cycle now takes one RFC 3161 token for all chains:
  each anchor carries a `BatchInclusion` path into the cycle's Merkle batch, and proofs that use it
  are tagged `reede-byoa-proof-v2`. `reede anchor verify` checks the inclusion path before the
  token. v1 proofs and pre-batch anchors verify unchanged. 0.8.0 cannot check v2 proofs.
- **RFC 3161 token validation in the strict verifier** (feature `rfc3161`, pure Rust): the token's
  signature, its certificate chain against a given TSA CA, and the imprint against the anchored
  digest. Release binaries now build with it.
- **Framework span mapping.** LangGraph, Deep Agents and Mastra spans (LangSmith OTel mode and
  `@mastra/otel-exporter`) map onto runs, steps and model calls on ingest.
- **Pre-call checks.** `reede serve --policy <toml>` answers `POST /api/v1/reede/check` against the
  leash, so an agent can ask before a tool or model call; without a policy every check is denied.
- **Managed sandboxes** (feature `host`): `reede-host` runs agents in gVisor sandboxes, short-lived
  (`run`) and long-running (pause/resume, stop/start, disk and memory fork, egress allowlist,
  credential swap so the guest never holds its API key), with `reede-exec-agent` inside each
  sandbox. The client side is `reede run`, `reede sandbox` and `reede deploy` (feature `cli`).
- **ES256 receipt signatures** (ECDSA P-256, for keys that live in a KMS). reede-v2 is unchanged;
  an ES256 `signer_key_id` is `es256:` plus 16 hex, and the signature is 64-byte low-S `r||s`.
  `ReceiptKey`, `verify_receipt_with`, `KeySet`, `verify_export_keys`, `KeyDocument` (published
  keys and a signed change log), `InMemoryEs256Signer`, and provided `ReceiptSigner` methods
  `receipt_key`, `key_id` and `sign_async`. The algorithm always comes from the trusted key.
  `verify` takes repeatable `--pubkey` (`es256:<hex>` for ES256), `--keys` and `--keys-root`, so a
  chain that rotated from Ed25519 to ES256 verifies; `reede serve --sig es256`. Ed25519 stays the
  default and its output is unchanged. See `docs/design/es256-signatures.md`.

## 0.8.0 - 2026-11-21

First public release candidate. The API changes without notice before 1.0.

### Added

- **Manifests and policy.** `parse_manifest_v1` (unknown keys refused, an EU model provider
  required, a positive budget ceiling) and `derive_policy`, which derives the budget ceiling, an
  approval threshold, the egress allowlist (MCP server hosts plus the manifest's own `egress`
  list) and resource grants. Per-capability rubrics.
- **The leash.** Every check fails closed.
  - `AllowlistEgress` (an empty list allows nothing; direct IPs and metadata endpoints are
    refused) and an allowlist-gated egress proxy for HTTP `CONNECT` and DNS, with connection and
    header bounds, deadlines, and a hook that fires on every denial.
  - Resource grants with fail-closed matching, checked by `Gateway::authorize_tool`.
  - The budget ledger: reserve, settle, release, and recovery of stranded reservations.
  - Per-task hard token ceilings (`TokenBudget`).
  - Credential leases that expire and can be revoked mid-run.
  - Capability fingerprints: a changed tool surface needs re-approval.
  - A model and tool `Gateway` trait for a host to route calls through, with structured-output
    requests.
  - A task state machine and `execute_isolated_task` over an `IsolationBackend`. Production
    refuses an absent or unknown backend; a gVisor (`runsc`) backend exists as opt-in code and is
    not provisioned. Local passthrough needs explicit development settings.
  - An audited outbound-send seam with idempotent claims.
- **Receipts.** `reede-v2` is the emission format: an injective encoding of 11 signed fields
  (including sequence number, timestamp, subject and signer key id), SHA-256, Ed25519 and a
  per-tenant hash chain. `reede-v1` receipts still verify by their own rule.
  `emit_execution_receipt` and `emit_execution_receipt_timestamped` are the single place a
  receipt is hashed, signed and chained, with a bounded retry on a chain-head conflict.
- **Verification.** The offline `verify` binary and `reede receipt verify`. Authenticity is
  fail-closed; timestamp qualification is fail-open and reported as a distinct verdict, so a
  signed but untimestamped receipt is never presented as fully qualified. Strict mode
  (`--json` or `--strict`) requires a trusted public key and supports `--require-genesis`,
  `--expected-head`, `--expected-count` and `--expected-tenant`; it also checks the sequence
  numbers of a `reede-v2` chain.
- **`reede serve` (feature `ingest`).** A local OTLP/HTTP trace ingest that seals every reported
  span into a signed, chained receipt, and `reede ingest check` to verify the sealed directory
  offline. This is the reported tier: it proves what the agent reported and when this machine
  sealed it, not that the report is true. Examples for LangGraph and Mastra are in
  `examples/otel`; the guide is `docs/ingest.md`.
- **Lifecycle CLI.** `reede kill`, `tasks` and `lease` (feature `cli`), `reede deploy`
  (manifest validation only) and `reede status`.
- **Feedback subsystem.** Subject identity, an append-only signal store, producer and reducer
  traits, rating and correction producers, a feedback surface, consumers with human-gated lesson
  deltas, per-role memory with promotion policy, hygiene and retraction, the honesty layer, depth
  bands, and the golden set as a regression gate.
- **Clients.** Python and JavaScript/TypeScript service clients in `sdk/`, with conformance
  tests and offline-verification helpers that call the Rust verifier.
- **Docs and examples.** Four runnable examples (`manifest`, `leash`, `receipt`, `verify`), the
  public specifications in `docs/`, a Claude Code skill (`reede-deploy`) that derives a leash
  from an agent manifest, and standalone CI plus a tag-driven release workflow.

### Not yet wired

- No RFC 3161 timestamp authority is configured, so receipts are signed but not timestamped.
- The default isolation backend is `PassthroughBackend` (no isolation); network-level egress
  enforcement depends on a provisioned sandbox.
- The approval threshold from `derive_policy` is computed, not enforced, in this crate.
- `reede policy` and `reede logs` are not implemented, and there is no `reede run`.
