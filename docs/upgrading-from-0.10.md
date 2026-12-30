# Upgrade from 0.10

0.11 carries the breaking changes on the way to 1.0, and 1.0 adds to it. Receipts, key documents and command-line options
do not change, and nothing stored has to be converted.

## 1. Update the dependency

```toml
[dependencies]
reede = "1.0.0-rc.1"   # or "0.11" for the last release without the additions below
```

If you used the feedback modules, also add `weeger = "0.2"` and stay on Reede 0.11 for now: weeger
follows with 1.0.0.

## 2. Import the feedback modules from weeger

Signals, reducers, lessons, golden cases, memory hygiene and the modules around them moved.

```rust
use reede::signal::Signal;   // 0.10
use weeger::signal::Signal;  // 0.11
```

## 3. Build types with `new`

Most types you hand to Reede can now gain fields without breaking you. So a struct literal no longer
compiles (error E0639). Use `new` for what is required and `with_…` for the rest:

```rust
// 0.10
let response = ToolResponse { output, duration_ms: 12, hosts_contacted: vec![] };
let policy = DerivedPolicy { agent_id: "a".into(), ..Default::default() };

// 0.11
let response = ToolResponse::new(output).with_duration_ms(12);
let policy = DerivedPolicy::default().with_agent_id("a");
```

Fields are still public, so reading and assigning them works as before.

## 4. Add a `_` arm

A `match` on `ReedeError`, `OutboundChannel`, `ReceiptKey` and other enums that will grow needs one
(error E0004):

```rust
match error {
    ReedeError::BudgetExhausted { .. } => stop(),
    ReedeError::ApprovalRequired { id, .. } => ask(id), // new in 1.0
    other => return Err(other),
}
```

## 5. Stop using what is gone

- `reede::frogen` was a deprecated name for `reede::inquiry`. Use `weeger::inquiry`.
- `cli`, `host`, `ingest` and `sandbox_cli` still compile, but they may change in any release. If you
  need something from them, open an issue.

## New in 1.0, if you want it

- [`ApprovalGateway`](https://docs.rs/reede/latest/reede/approval/) makes a costly tool call wait for
  a person.
- [`Rfc3161Timestamper`](https://docs.rs/reede/latest/reede/timestamp/) attaches timestamps from an
  authority you choose.
- [The sandbox guide](sandbox.md) prepares a gVisor host and checks it.
