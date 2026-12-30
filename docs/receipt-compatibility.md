# Which receipts stay verifiable

From Reede 1.0 on, every release verifies every receipt that an earlier release wrote in a frozen
format. This holds across major versions. You do not have to keep an old verifier.

## Frozen

| Format | Specified in |
|---|---|
| Receipts `reede-v1` | [wire addendum](receipt-encoding-spec-addendum-reede-v1-wire.md) |
| Receipts `reede-v2`, signed with Ed25519 or ES256 | [wire format](receipt-wire-v2.md) |
| Links between parent and child runs inside `reede-v2` receipts | `reede::verification::verify_run_links` |
| Key documents, version 1 | `reede::keys::KeyDocument` |
| Anchor proofs `reede-byoa-proof-v1` and `reede-byoa-proof-v2` | [anchors](anchor.md) |
| RFC 3161 tokens on receipts and anchors | [wire format, section 7](receipt-wire-v2.md#7-timestamps-and-verdicts) |

A frozen format never changes. If receipts need another field, that is a new format with its own
name, and the old ones keep verifying next to it.

## Not frozen

- **Checkpoints** (`reede.checkpoint.v1`) and the `ed25519+ml-dsa-65` signature are experimental.
  They may change or go away in any release. Do not keep them as your only evidence.
- **Reading new receipts with an old verifier.** An older verifier refuses a format it does not know.
- **The text that `verify` prints.** Scripts should use the exit code or `--json`. The JSON report
  (`reede-verification-v1`) may gain fields, but the existing ones keep their name and meaning.

The promise covers the format, not the strength of the cryptography. A receipt that verifies was
signed by the key you trust. If a signature algorithm is broken one day, that says less than before.

## How it is checked

`tests/fixtures/frozen` holds exports in every frozen format. A Python script wrote them, not
Reede's own writer. `tests/frozen_receipts.rs` runs the real binaries on them, and checks that an
edited copy is refused. CI does the same with the last version on crates.io, and fails if a file
differs from the one that version shipped.
