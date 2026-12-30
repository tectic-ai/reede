#!/usr/bin/env bash
# The local stack: one `reede serve` (OTLP ingest that seals each span into a signed
# receipt). No database, no account, no network once the binary is built.
#
#   scripts/local-stack.sh [start]   # build if needed, start, wait until healthy
#   scripts/local-stack.sh stop      # stop it and delete its signing key
#
# Env: LOCAL_STACK_DIR  state directory (default target/local-stack here)
#      LOCAL_STACK_PORT loopback port (default 4318; 0 picks a free one)
#      REEDE_BIN        a `reede` built with the `ingest` feature (skips the build)
#
# Every start makes a new output directory and a new throwaway signing key in it.
# Receipts are "reported" tier and not timestamped: docs/ingest.md.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
state=${LOCAL_STACK_DIR:-$repo/target/local-stack}

running() { # pid and run dir of a server we started and that is still alive
  [ -f "$state/pid" ] && [ -f "$state/run" ] || return 1
  # Match the command line so a reused pid is never taken for ours.
  ps -p "$(cat "$state/pid")" -o command= 2>/dev/null | grep -qF -- "$(cat "$state/run")/ingest"
}

stop() {
  if running; then
    local pid
    pid=$(cat "$state/pid")
    kill "$pid"
    for _ in $(seq 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    if kill -0 "$pid" 2>/dev/null; then kill -9 "$pid"; fi
    echo "local-stack: stopped pid $pid"
  else
    echo "local-stack: not running"
  fi
  if [ -f "$state/run" ]; then
    rm -f "$(cat "$state/run")/ingest/signing.key"
  fi
  rm -f "$state/pid" "$state/run" "$state/env"
}

start() {
  if running; then
    echo "local-stack: already running; run '$0 stop' first" >&2
    exit 1
  fi
  mkdir -p "$state"
  state=$(cd "$state" && pwd)

  local bin=${REEDE_BIN:-}
  if [ -z "$bin" ]; then
    export CARGO_INCREMENTAL=0
    if ! command -v mold >/dev/null 2>&1 && [ -z "${RUSTFLAGS:-}" ]; then
      export RUSTFLAGS="-Clinker=cc"
    fi
    (cd "$repo" && cargo build --locked -p reede --features ingest --bin reede)
    local target # asked of cargo: inside a workspace it is not $repo/target
    target=$(cd "$repo" && cargo metadata --locked --no-deps --format-version 1 |
      sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')
    bin=$target/debug/reede
  fi

  local run pid url="" pubkey
  run=$(mktemp -d "$state/run.XXXXXX")
  # The health loop below reads this file; create it before the server does.
  : >"$run/serve.log"
  nohup "$bin" serve --listen "127.0.0.1:${LOCAL_STACK_PORT:-4318}" --out "$run/ingest" \
    >"$run/serve.log" 2>&1 </dev/null &
  pid=$!
  echo "$pid" >"$state/pid"
  echo "$run" >"$state/run"

  # Healthy: it logged its address and answers HTTP (GET on the trace route is 405).
  for _ in $(seq 100); do
    kill -0 "$pid" 2>/dev/null || break
    url=$(sed -n 's/^reede serve: listening on \(http:\/\/[^ ]*\) .*/\1/p' "$run/serve.log")
    if [ -n "$url" ] &&
      [ "$(curl -s --noproxy 127.0.0.1 -o /dev/null -w '%{http_code}' "$url/v1/traces")" = 405 ]; then
      break
    fi
    url=""
    sleep 0.1
  done
  if [ -z "$url" ]; then
    echo "local-stack: reede serve did not become healthy:" >&2
    cat "$run/serve.log" >&2
    stop >/dev/null
    exit 1
  fi

  pubkey=$(sed -n 's/.* public key: \([0-9a-f]*\)$/\1/p' "$run/serve.log")
  {
    printf 'REEDE_BIN=%q\n' "$bin"
    printf 'REEDE_URL=%q\n' "$url"
    printf 'REEDE_OUT=%q\n' "$run/ingest"
    printf 'REEDE_PUBKEY=%q\n' "$pubkey"
  } >"$state/env"

  echo "local-stack: healthy at $url (pid $pid)"
  echo "  OTEL_EXPORTER_OTLP_ENDPOINT=$url"
  echo "  output: $run/ingest"
  echo "  public key: $pubkey"
  echo "  variables for scripts: $state/env"
}

case ${1:-start} in
  start) start ;;
  stop) stop ;;
  *) echo "usage: $0 [start|stop]" >&2; exit 2 ;;
esac
