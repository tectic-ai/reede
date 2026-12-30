# What you can rely on

These promises start with Reede 1.0. Until then a minor version may break your code, and the
[changelog](../CHANGELOG.md) marks every such change as **Breaking**.

## Your code keeps compiling

Code written against 1.0 compiles with every later 1.x version. CI compares each change with the last
release on crates.io and fails when a break is not matched by a new major version.

Four things may still change in a minor version:

- **New enum variants and struct fields** where the type is marked `#[non_exhaustive]`. Give a `match`
  on such an enum a `_` arm. Enums without the mark, such as `Decision`, `SendClaim` and `TaskState`,
  do not grow in 1.x, so the compiler shows you that you handled every case.
- **New methods on traits you implement**, always with a default.
- **Anything hidden from the documentation** (`cli`, `host`, `ingest`, `sandbox_cli`). These modules
  belong to Reede's own programs.
- **The experimental modules** `checkpoint` and `hybrid`.

## Your receipts keep verifying

Every release from 1.0 on verifies the receipts that earlier releases wrote, also across major
versions. See [which receipts stay verifiable](receipt-compatibility.md).

## The commands keep working

The names, options and exit codes of `verify`, `reede receipt verify` and `reede anchor verify` stay
the same in 1.x, and so do the fields of their `--json` report. The text they print may change.

## Supported Rust versions

Reede 1.0 needs Rust 1.89. A minor version may raise that, but only to a Rust version that is at
least six months old. A patch version never does.

## Support period

- The latest 1.x version gets all fixes. Fixes are not carried back to older minor versions, because
  updating within 1.x does not break your code.
- When 2.0 comes out, the last 1.x version still gets security fixes for 12 months.

How to report a vulnerability is in [SECURITY.md](../SECURITY.md).
