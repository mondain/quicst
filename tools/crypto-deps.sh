#!/usr/bin/env bash
# Fail if aws-lc or ring is anywhere in the dependency tree, for any target or feature.
#
#   tools/crypto-deps.sh [package...]   (default: the whole workspace and fuzz/)
set -eu -o pipefail
cd "$(dirname "$0")/.."
# check <manifest> <cargo tree selection...>
check() {
  local manifest=$1 tree found
  shift
  tree=$(cargo tree -q --manifest-path "$manifest" "$@" --all-features --target all -e normal,build,dev --prefix none --format '{p}')
  found=$(grep -E '^(aws-lc-rs|aws-lc-sys|aws-lc-fips-sys|ring) ' <<<"$tree" | sed 's/ (\*)$//' | sort -u || true)
  if [ -n "$found" ]; then
    echo "crypto-deps: these must not be dependencies ($manifest):" >&2
    echo "$found" >&2
    echo "see why with: cargo tree --manifest-path $manifest --all-features --target all -e normal,build,dev -i <name>" >&2
    exit 1
  fi
}
sel=()
for p in "$@"; do sel+=(-p "$p"); done
if [ ${#sel[@]} -gt 0 ]; then
  check Cargo.toml "${sel[@]}"
else
  # fuzz/ is a workspace of its own.
  check Cargo.toml --workspace
  check fuzz/Cargo.toml
fi
echo "crypto-deps: no aws-lc or ring"
