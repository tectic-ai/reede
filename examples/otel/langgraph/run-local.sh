#!/usr/bin/env bash
# Run the LangGraph agent against the local stack (scripts/local-stack.sh) and check that
# its run turns into a receipt that verifies. Exit 0 only when at least one receipt verifies.
#
#   examples/otel/langgraph/run-local.sh
#
# Needs python3 (3.12 or newer) and, unless REEDE_BIN is set, cargo (the local stack builds
# `reede` with the ingest feature). No API key, no network model call: the agent uses a fake
# chat model. The pinned Python packages are installed into a venv in a temporary directory.
#
# Env: REEDE_BIN  a reede built with the ingest feature (skips the build)
#      WORK_DIR   work directory (default: a new temporary directory, removed on exit)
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

if [ ! -x "$work/venv/bin/python" ]; then
  python3 -m venv "$work/venv"
  "$work/venv/bin/pip" install --quiet -r "$here/requirements.txt" ||
    { echo "run-local: pip install of $here/requirements.txt failed (network?)" >&2; exit 1; }
fi

"$stack" start
# shellcheck disable=SC1091
. "$LOCAL_STACK_DIR/env"

# agent.py only sets the OTLP endpoint when it is unset, so the local stack's port wins.
OTEL_EXPORTER_OTLP_ENDPOINT="$REEDE_URL" "$work/venv/bin/python" "$here/agent.py"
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
