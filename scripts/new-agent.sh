#!/usr/bin/env bash
# Scaffold a starter agent whose run ends with a verified receipt on this machine.
#
#   scripts/new-agent.sh <dir> [--lang python|node]     # default: python
#
# <dir> must not exist yet, or be empty. The templates are examples/starter/<lang>/.
# Then: <dir>/run.sh
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
usage() { echo "usage: $0 <dir> [--lang python|node]" >&2; exit 2; }

dir="" lang=python
while [ $# -gt 0 ]; do
  case $1 in
    --lang) [ $# -ge 2 ] || usage; lang=$2; shift 2 ;;
    -*) usage ;;
    *) [ -z "$dir" ] || usage; dir=$1; shift ;;
  esac
done
[ -n "$dir" ] || usage
# Listed by name, so nothing left over in the template folder is ever copied.
case $lang in
  python) files=(agent.py requirements.txt run.sh README.md .gitignore) ;;
  node) files=(agent.js package.json package-lock.json run.sh README.md .gitignore) ;;
  *) usage ;;
esac

if [ -e "$dir" ] || [ -L "$dir" ]; then
  [ -d "$dir" ] || { echo "new-agent: $dir exists and is not a directory" >&2; exit 1; }
  entries=$(ls -A -- "$dir")
  [ -z "$entries" ] || { echo "new-agent: $dir is not empty; nothing written" >&2; exit 1; }
fi
mkdir -p -- "$dir"
dir=$(cd -- "$dir" && pwd)

for f in "${files[@]}"; do
  cp "$repo/examples/starter/$lang/$f" "$dir/$f"
done
chmod +x "$dir/run.sh"
printf '%s\n' "$repo" >"$dir/.reede-repo"

echo "new-agent: wrote a $lang agent to $dir"
echo "new-agent: run it with: $dir/run.sh"
