#!/usr/bin/env bash
# Start a local `reede serve` on a free port, run the agent against it, verify the
# receipts, stop it. Exit 0 only when the chain verifies.
#
# Env: REEDE_REPO  the Reede checkout (default: the path in .reede-repo)
#      REEDE_BIN   a `reede` built with the `ingest` feature (skips the cargo build)
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=${REEDE_REPO:-$(cat "$here/.reede-repo")}
stack="$repo/scripts/local-stack.sh"
[ -f "$stack" ] || { echo "run: no $stack; set REEDE_REPO to your checkout" >&2; exit 1; }

if [ ! -f "$here/.venv/.installed" ]; then
  python3 -m venv "$here/.venv"
  "$here/.venv/bin/python" -m pip install --quiet --disable-pip-version-check -r "$here/requirements.txt" ||
    { echo "run: pip install failed (network?)" >&2; exit 1; }
  touch "$here/.venv/.installed"
fi

# One state directory per run: two runs do not stop each other, and old chains are kept.
mkdir -p "$here/.reede"
export LOCAL_STACK_PORT=0 LOCAL_STACK_DIR
LOCAL_STACK_DIR=$(mktemp -d "$here/.reede/stack.XXXXXX")
trap '"$stack" stop >/dev/null' EXIT

# One retry: local-stack.sh can exit 2 when it reads serve.log before the server created it.
"$stack" start || { "$stack" stop >/dev/null; "$stack" start; }
# shellcheck disable=SC1091
. "$LOCAL_STACK_DIR/env"

NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 REEDE_OTLP_ENDPOINT="$REEDE_URL" \
  "$here/.venv/bin/python" "$here/agent.py"

# The public key comes from the server's startup line, not from the directory being checked.
"$REEDE_BIN" ingest check --out "$REEDE_OUT" --pubkey "$REEDE_PUBKEY"
"$REEDE_BIN" receipt verify --strict --chain "$REEDE_OUT/chain.json" --pubkey "$REEDE_PUBKEY" \
  --expected-tenant local --require-genesis
echo "run: OK, verified chain $REEDE_OUT/chain.json"
echo "run: public key $REEDE_PUBKEY"
