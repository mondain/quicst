#!/usr/bin/env bash
# mvfstr's own tperf client against its own tperf server (a different protocol from the perf
# ALPN, so mvfstr cannot be mixed into tools/throughput.sh). 5 s saturating download, one stream,
# loopback, median of RUNS runs, GSO on and off. Needs .upstream/mvfst (tools/fetch-upstreams.sh)
# built with Rust 1.95:
#   (cd .upstream/mvfst/mvfstr && cargo +1.95.0 build --release -p mvfstr_tperf --no-default-features --features ring)
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
T=$ROOT/.upstream/mvfst/mvfstr/target/release/mvfstr-tperf; RUNS=${RUNS:-3}; PORT=${PORT:-5001}
[ -x "$T" ] || { echo "build mvfstr-tperf first (see header)"; exit 2; }
for gso in true false; do
  "$T" --mode=server --host=127.0.0.1 --port=$PORT --gso=$gso >/dev/null 2>&1 & SRV=$!
  sleep 1.5; vals=()
  for ((i=0;i<RUNS;i++)); do
    vals+=("$(timeout 60 "$T" --mode=client --host=127.0.0.1 --port=$PORT --duration=5 --gso=$gso 2>&1 | sed -n 's/.*tperf_summary.* mbps=\([0-9]*\).*/\1/p')")
  done
  kill $SRV 2>/dev/null; sleep 0.5; kill -0 $SRV 2>/dev/null && kill -9 $SRV; wait $SRV 2>/dev/null
  printf 'mvfstr tperf gso=%-5s median %s Mbit/s (runs: %s)\n' $gso "$(printf '%s\n' "${vals[@]}" | sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}')" "${vals[*]}"
done
