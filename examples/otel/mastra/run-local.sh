#!/usr/bin/env bash
# Run the Mastra agent against the local stack (scripts/local-stack.sh) and check that
# its run turns into a receipt that verifies. Exit 0 only when at least one receipt verifies.
#
#   examples/otel/mastra/run-local.sh
#
# Needs Node 22.13 or newer, npm, and, unless REEDE_BIN is set, cargo (the local stack builds
# `reede` with the ingest feature). No API key, no network model call: the agent uses the AI
# SDK's mock model. The pinned npm packages are installed into a scratch copy in a temporary
# directory, so this directory gets no node_modules.
#
# Env: REEDE_BIN  a reede built with the ingest feature (skips the build)
#      WORK_DIR   work directory (default: a new temporary directory, removed on exit)
#      AGENT      agent.js (default) or agent-tools.js
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
work=${WORK_DIR:-$(mktemp -d)}
mkdir -p "$work"
keep_work=${WORK_DIR:+1}

export LOCAL_STACK_DIR="$work/stack" LOCAL_STACK_PORT=0
stack="$repo/scripts/local-stack.sh"
cleanup() {
  "$stack" stop >/dev/null 2>&1 || true
  if [ -z "$keep_work" ]; then rm -rf "$work"; fi
}
trap cleanup EXIT

if [ ! -d "$work/app/node_modules" ]; then
  mkdir -p "$work/app"
  cp "$here/package.json" "$here/package-lock.json" "$here"/*.js "$work/app/"
  (cd "$work/app" && npm ci --silent) ||
    { echo "run-local: npm ci for the pinned Mastra packages failed (network?)" >&2; exit 1; }
fi

"$stack" start
# shellcheck disable=SC1091
. "$LOCAL_STACK_DIR/env"

# The agents read REEDE_OTLP_ENDPOINT, so the local stack's port is used.
(cd "$work/app" && REEDE_OTLP_ENDPOINT="$REEDE_URL" node "${AGENT:-agent.js}")
sleep 1 # the server answers before it returns; keep the sealing race-free

# Strict verification, with the key taken from the server's startup line (not from the directory).
"$REEDE_BIN" ingest check --out "$REEDE_OUT" --pubkey "$REEDE_PUBKEY"
"$REEDE_BIN" receipt verify --strict --chain "$REEDE_OUT/chain.json" --pubkey "$REEDE_PUBKEY" \
  --expected-tenant local --require-genesis

python3 -I - "$REEDE_OUT/chain.json" <<'PY'
import json, sys
receipts = json.load(open(sys.argv[1]))
if not receipts:
    sys.exit("run-local: no receipts were sealed")
for r in receipts:
    print(f"run-local: receipt {r['content_hash']} subject {r['subject_id']}")
print(f"run-local: OK, {len(receipts)} receipt(s) verified, last receipt id {receipts[-1]['content_hash']}")
PY
