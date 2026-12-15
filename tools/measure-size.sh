#!/usr/bin/env bash
# Binary size and dependency count. Our engine and kuic are measured as minimal perf servers
# (crates/quic-perf/examples/size_*_server.rs, same release profile, stripped); picoquic and
# msquic are the reference tools as built, with their shared libraries counted. The C builds
# also contain demo/perf code, so read the C numbers as upper bounds, not like-for-like.
#
#   tools/measure-size.sh <picoquicdemo> <secnetperf> <msquic-lib-dir>
set -eu
PQ=${1:?picoquicdemo}; MQ=${2:?secnetperf}; MQLIB=${3:?msquic lib dir}
ROOT=$(cd "$(dirname "$0")/.." && pwd); cd "$ROOT"
cargo build --release -p quicst-perf --examples 2>&1 | tail -1
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
sz() { cp "$1" "$T/x"; strip "$T/x" 2>/dev/null || true; stat -c %s "$T/x"; }
own=$(sz target/release/examples/size_own_server); kuic=$(sz target/release/examples/size_kuic_server)
pq=$(sz "$PQ"); mq=$(sz "$MQ"); mql=0
for f in "$MQLIB"/libmsquic*.so*; do [ -f "$f" ] && [ ! -L "$f" ] && mql=$((mql+$(sz "$f"))); done
printf '%-34s %10s bytes\n' "own engine perf server" "$own" "kuic perf server" "$kuic" "picoquicdemo (static, all-in-one)" "$pq" "secnetperf" "$mq" "libmsquic (shared)" "$mql"
echo
echo "dependency crates (cargo tree, normal edges, unique, excluding the root):"
for p in quicst-wire quicst-crypto quicst-recovery quicst-proto kuic; do
  printf '  %-16s %s\n' "$p" "$(cargo tree -p $p -e normal --prefix none | sort -u | grep -v "^$p " | wc -l)"
done
