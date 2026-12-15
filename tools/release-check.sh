#!/usr/bin/env bash
# Gate for a release (docs/RELEASING.txt, section 6).
#
#   tools/release-check.sh <version> [<picoquicdemo> <picoquic-cert-dir> <secnetperf> <msquic-lib-dir>]
#
# Checks that every crate carries <version>, then formatting, clippy (both TLS variants), tests on
# stable and on the minimum Rust version, the C API test (both variants), and, when the peer
# binaries are given, the interop matrix. Exits non-zero on the first failure.
set -eu
command -v cargo-audit >/dev/null || { echo "install cargo-audit: cargo install cargo-audit --locked" >&2; exit 1; }
VERSION=${1:?version, for example 0.2.0}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
MSRV=$(sed -n 's/^rust-version *= *"\(.*\)"/\1/p' Cargo.toml | head -1)
step() { printf '\n== %s\n' "$*"; }

step "v$VERSION is not already tagged on other code"
if tagged=$(git rev-parse -q --verify "refs/tags/v$VERSION^{commit}"); then
  [ "$tagged" = "$(git rev-parse HEAD)" ] || { echo "v$VERSION is tagged at $tagged; pick a new version" >&2; exit 1; }
fi

step "crate versions are $VERSION"
bad=0
for f in crates/*/Cargo.toml; do
  v=$(sed -n 's/^version *= *"\(.*\)"/\1/p' "$f" | head -1)
  [ "$v" = "$VERSION" ] || { echo "  $f has version $v"; bad=1; }
done
# The published crates depend on each other by the versions in [workspace.dependencies].
while read -r line; do
  case $line in *"version = \"$VERSION\""*) ;; *) echo "  Cargo.toml: $line"; bad=1 ;; esac
done < <(grep '^quicst[-a-z]* = .*version = ' Cargo.toml)
[ $bad = 0 ] || { echo "versions disagree with $VERSION" >&2; exit 1; }

step "Cargo.lock is current"
cargo metadata --locked --format-version 1 >/dev/null

step "the crates package for crates.io"
tools/package-check.sh

step "no known vulnerabilities in the dependencies"
cargo audit

step "third-party licence notices are current"
tools/third-party-licenses.sh --check

step "fmt"
cargo fmt --all --check

step "clippy, default key exchange"
cargo clippy --workspace --all-targets --locked -- -D warnings
step "clippy, post-quantum key exchange"
cargo clippy -p quicst-proto -p quicst-capi -p quicst-jni -p quicst-perf --all-targets --features post-quantum -- -D warnings

step "tests, stable"
cargo test --workspace --locked
step "tests, post-quantum handshakes"
cargo test -p quicst-proto --features post-quantum --locked
step "tests, Rust $MSRV (minimum)"
cargo "+$MSRV" test --workspace --locked

step "C API test, default"
tools/capi-test.sh
step "C API test, post-quantum"
QUICST_FEATURES=post-quantum tools/capi-test.sh

step "the library reports $VERSION"
cargo build -p quicst-clib --locked >/dev/null
printf '#include <stdio.h>\n#include "quicst.h"\nint main(void){puts(qs_version());return 0;}\n' > "${TMPDIR:-/tmp}/qv.c"
cc -I crates/quic-capi/include "${TMPDIR:-/tmp}/qv.c" -L target/debug -lquicst -Wl,-rpath,"$ROOT/target/debug" -o "${TMPDIR:-/tmp}/qv"
got=$("${TMPDIR:-/tmp}/qv"); rm -f "${TMPDIR:-/tmp}/qv" "${TMPDIR:-/tmp}/qv.c"
[ "$got" = "$VERSION" ] || { echo "qs_version() is $got" >&2; exit 1; }

if [ $# -ge 5 ]; then
  step "interop matrix"
  cargo build --release --locked -p quicst-perf >/dev/null
  out=$(mktemp)
  tools/interop.sh "$2" "$3" "$4" "$5" >"$out" 2>&1 || true
  cat "$out"
  grep -q '^failures: 0$' "$out" || { rm -f "$out"; echo "interop failures" >&2; exit 1; }
  rm -f "$out"
else
  step "interop matrix skipped (no peer binaries given)"
fi
printf '\nrelease check passed for %s\n' "$VERSION"
