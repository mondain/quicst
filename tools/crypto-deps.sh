#!/usr/bin/env bash
# Fail if aws-lc or ring is anywhere in the dependency tree, for any target or feature.
#
#   tools/crypto-deps.sh [package...]   (default: the whole workspace)
set -eu -o pipefail
cd "$(dirname "$0")/.."
sel=()
for p in "$@"; do sel+=(-p "$p"); done
[ ${#sel[@]} -gt 0 ] || sel=(--workspace)
tree=$(cargo tree -q "${sel[@]}" --all-features --target all -e normal,build,dev --prefix none --format '{p}')
found=$(grep -E '^(aws-lc-rs|aws-lc-sys|aws-lc-fips-sys|ring) ' <<<"$tree" | sed 's/ (\*)$//' | sort -u || true)
if [ -n "$found" ]; then
  echo "crypto-deps: these must not be dependencies:" >&2
  echo "$found" >&2
  echo "see why with: cargo tree --all-features --target all -e normal,build,dev -i <name>" >&2
  exit 1
fi
echo "crypto-deps: no aws-lc or ring"
