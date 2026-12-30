#!/usr/bin/env bash
# Dry-run release of the Reede Python and npm clients.
#
# Builds the npm tarball (npm pack) and the Python wheel + sdist (python -m build)
# into a temporary directory, installs each built file into a fresh venv / fresh
# npm project, imports it and makes one call against a local stub server.
# No registry access for publishing, no token, no writes into the source tree.
#
# Usage: bash reede/sdk/scripts/release-dry-run.sh
# Set KEEP_WORK=1 to keep the temporary directory for inspection.
set -euo pipefail

SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SDK_DIR="$(cd "$SCRIPTS_DIR/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/reede-release-dry-run.XXXXXX")"
DIST="$WORK/dist"
STUB_PID=""

cleanup() {
  if [ -n "$STUB_PID" ]; then kill "$STUB_PID" 2>/dev/null || true; fi
  if [ "${KEEP_WORK:-0}" = "1" ]; then
    echo "kept work directory: $WORK"
  else
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT

fail() {
  echo "release-dry-run: FAILED: $*" >&2
  exit 1
}

for tool in node npm python3; do
  command -v "$tool" >/dev/null 2>&1 || fail "'$tool' is not on PATH"
done
python3 -c "import build" 2>/dev/null \
  || fail "the Python 'build' module is missing; install it with: python3 -m pip install build"

mkdir -p "$DIST" "$WORK/node-app" "$WORK/py-src"

echo "== build: npm pack (@reede/client)"
npm pack --ignore-scripts --pack-destination "$DIST" "$SDK_DIR/typescript" >/dev/null \
  || fail "npm pack failed (see npm output above)"

echo "== build: python -m build (reede-client), from a copy of the source"
cp -R "$SDK_DIR/python/." "$WORK/py-src/"
python3 -m build --sdist --wheel --outdir "$DIST" "$WORK/py-src" >"$WORK/build.log" 2>&1 \
  || { tail -40 "$WORK/build.log" >&2; fail "python -m build failed (full log in $WORK/build.log, kept with KEEP_WORK=1)"; }

TGZ="$(ls "$DIST"/*.tgz 2>/dev/null | head -n 1 || true)"
WHEEL="$(ls "$DIST"/*.whl 2>/dev/null | head -n 1 || true)"
[ -n "$TGZ" ] || fail "no npm tarball was produced"
[ -n "$WHEEL" ] || fail "no Python wheel was produced"

echo "== stub server"
PORT_FILE="$WORK/stub.port"
python3 -I "$SCRIPTS_DIR/release-stub-server.py" "$PORT_FILE" &
STUB_PID=$!
for _ in $(seq 1 50); do
  [ -s "$PORT_FILE" ] && break
  sleep 0.1
done
[ -s "$PORT_FILE" ] || fail "stub server did not start"
BASE_URL="http://127.0.0.1:$(cat "$PORT_FILE")"

echo "== install + smoke: Python wheel in a fresh venv"
python3 -m venv "$WORK/venv"
"$WORK/venv/bin/python" -m pip install --quiet --no-index --no-deps "$WHEEL" \
  || fail "pip could not install the built wheel"
cp "$SCRIPTS_DIR/release-smoke.py" "$WORK/release-smoke.py"
(cd "$WORK" && "$WORK/venv/bin/python" -I release-smoke.py "$BASE_URL") \
  || fail "Python smoke test failed"

echo "== install + smoke: npm tarball in a fresh project"
(cd "$WORK/node-app" && npm init -y >/dev/null && npm install --ignore-scripts --no-audit --no-fund "$TGZ" >/dev/null) \
  || fail "npm could not install the packed tarball"
cp "$SCRIPTS_DIR/release-smoke.mjs" "$WORK/node-app/release-smoke.mjs"
(cd "$WORK/node-app" && node release-smoke.mjs "$BASE_URL") \
  || fail "Node smoke test failed"

echo "== artifacts"
for file in "$DIST"/*; do
  printf '%10s bytes  %s\n' "$(wc -c <"$file" | tr -d ' ')" "$(basename "$file")"
done
echo "release-dry-run: OK (nothing was published)"
