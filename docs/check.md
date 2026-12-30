# Pre-call check

`POST /api/v1/reede/check` asks "may this agent make this call?" before it happens. The answer is
`allow`, `deny` or `needs_approval`, and every answer is receipted. `reede serve` answers it
locally from a policy file; a host can answer the same API from its own tenant policy. Both use
`reede::check::decide`, a pure function of (policy, request, spend so far).

## Request and response

```json
{ "kind": "tool", "name": "search/web", "target_host": "api.example.com",
  "args_digest": "sha256:...", "est_credits": 30, "trace_id": "...", "span_id": "..." }
```

`kind` is `tool` or `model`; `name` is required. The rest is optional. `args_digest` is recorded
and never interpreted.

```json
{ "decision": "allow", "reason": null, "approval_id": null, "receipt_id": "<uuid>" }
```

`reason` explains a `deny` or `needs_approval`. `receipt_id` is the decision's id: it is the
receipt's `task_id`, and its `subject_id` is `check:<tenant>/<receipt_id>`.

## Decision order

First failure wins. Everything is deny by default.

1. Grant: a tool needs a grant for its `name`; a model needs one for `model/<name>` (wildcards
   `server/*` and `*` as in `reede::policy::grant_permits`, action `invoke`). No grants: deny.
2. Egress: when `target_host` is given it must be on the egress allowlist (the allowlist type
   `reede::egress::AllowlistEgress`: localhost, metadata hosts and IP literals are always refused).
   A request that names no host is not checked against egress.
3. Budget: spent credits plus `est_credits` must not exceed the credit ceiling, when there is one.
4. Approval: an estimate above `hitl_above_credits` is `needs_approval` (`<= 0` disables it).

## `reede serve --policy policy.toml`

Without `--policy` every check is denied. The file is a `DerivedPolicy` subset plus the budget;
unknown keys are an error, so a typo cannot loosen the policy:

```toml
budget_credits = 100          # optional; spend counts the est_credits of allowed calls
hitl_above_credits = 50
egress_allowlist = ["api.example.com"]

[[resource_grants]]
resource = "search/*"
actions = ["invoke"]
```

Each decision is sealed into the same chain as the spans (`chain.json`), with its record in
`spans/<seq>.json`; `reede ingest check` verifies both. `needs_approval` returns an
`approval_id`, but `reede serve` has no approval inbox: treat it as a stop. In a Rust host,
`reede::approval::ApprovalGateway` enforces the same threshold at the tool call.
