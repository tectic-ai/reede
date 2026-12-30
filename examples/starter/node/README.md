# Starter agent (Node)

A one-tool agent on a fake model. Each run ends with a verified receipt. No account, no
API key, no model call.

## Run it

```sh
./run.sh
```

You need Node 20.6 or newer, npm, `curl` and the Reede checkout this folder was made from
(its path is in `.reede-repo`; `REEDE_REPO` overrides it). The first run installs three OpenTelemetry packages into `node_modules/`
and, unless `REEDE_BIN` is set, builds `reede` with `cargo`.

`run.sh` starts `reede serve` on a free loopback port, runs `agent.js`, checks the receipts with
`reede ingest check` and `reede receipt verify --strict`, and stops the server. A passing
run prints `VERIFIED: 4 signed receipts`: one for each span (the agent run, two model calls,
one tool call).

The chain and the span files stay under `.reede/`. Span files hold what the agent
reported, in clear text.

## What the receipts prove

They are **reported** receipts: what the agent reported and when this machine sealed it,
not that it is true. No trusted timestamp is attached. Each run signs with a new key, which
is deleted when the run ends.

## Change it

Edit `agent.js`. Add a tool, or swap the fake model for a real one, and keep a span around each
step: only what you trace is sealed.
