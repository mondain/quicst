#!/usr/bin/env bash
# Alternating old/new performance comparison of two builds on one host, own engine at both ends.
#
#   tools/perf-ab.sh save <dir>                 build this tree and copy its binaries to <dir>
#   tools/perf-ab.sh compare <old-dir> <new-dir>  run both alternately and apply tools/perf-gate.py
#
# Environment: RUNS (default 7), BEST (default 5, transfers per single-connection sample). Loopback only: it compares builds, it does not measure a network.
set -eu -o pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
RUNS=${RUNS:-7}
# An old/new comparison of our engine alone: keep the engine default controller.
export QUIC_PERF_CC=${QUIC_PERF_CC:-newreno}

save() {
  local out=$1 t=$ROOT/target
  mkdir -p "$out/lib" "$out/lib-pq"
  cd "$ROOT"
  cargo build --release --locked -p quicst-capi -p quicst-jni --features quicst-capi/post-quantum,quicst-jni/post-quantum
  cp "$t/release/libquicst.so" "$t/release/libquicst_jni.so" "$out/lib-pq/"
  cargo build --release --locked -p quicst-capi -p quicst-jni
  cp "$t/release/libquicst.so" "$t/release/libquicst_jni.so" "$out/lib/"
  cargo build --release --locked -p quicst-perf
  cp "$t/release/quic-perf" "$out/"
  local hs
  hs=$(cargo test --release --locked -p quicst-proto --test handshake_cost --no-run 2>&1 |
    sed -n 's/.*Executable.*(\(.*\))$/\1/p')
  cp "$hs" "$out/handshake_cost"
  git rev-parse HEAD > "$out/commit"
  echo "saved $(cat "$out/commit") to $out"
}

WORK=""; SPID=""
cleanup() { [ -z "$SPID" ] || kill "$SPID" 2>/dev/null || true; [ -z "$WORK" ] || rm -rf "$WORK"; }

die() { echo "perf-ab: $*" >&2; exit 1; }

fan() { # dir workload -> value
  local line
  line=$(BIN=$1/quic-perf ONLY=own RUNS=1 WORKLOAD=$2 "$ROOT/tools/fanout.sh" - - - - | awk '$1=="own"')
  [ -n "$line" ] || die "fanout $2 gave no result"
  [ "$(awk '{print $6}' <<<"$line")" = 0 ] || die "fanout $2 had failed clients: $line"
  awk '{print $5}' <<<"$line"
}

# One sample is the best of BEST transfers. Loopback transfers on one host are bimodal (identical
# binaries land near 8 or 10.5 Gbit/s), so a single transfer says more about scheduling than code.
BEST=${BEST:-5}

single() { # dir down|up port -> Mbit/s
  local bin=$1/quic-perf up=100 down=100 t0 t1 k best=0 v
  [ "$2" = down ] && down=200m || up=200m
  "$bin" server --engine own --bind 127.0.0.1:"$3" >/dev/null 2>&1 & SPID=$!
  sleep 1
  for ((k = 0; k < BEST; k++)); do
    t0=$(date +%s.%N)
    timeout 120 "$bin" client --engine own --target 127.0.0.1:"$3" --streams 1 --up "$up" --down "$down" --count 1 >/dev/null 2>&1 ||
      die "single $2 transfer failed"
    t1=$(date +%s.%N)
    v=$(awk -v a="$t0" -v b="$t1" 'BEGIN {printf "%.0f\n", 200*1048576*8/(b-a)/1e6}')
    [ "$v" -le "$best" ] || best=$v
  done
  kill "$SPID"; wait "$SPID" 2>/dev/null || true; SPID=""
  echo "$best"
}

handshake() { # dir -> us
  local v
  v=$("$1/handshake_cost" --ignored --nocapture 2>/dev/null | grep -o 'handshake_us [0-9.]*' | awk '{print $2}')
  [ -n "$v" ] || die "handshake_cost gave no result"
  echo "$v"
}

idle() { # dir -> bytes per idle connection
  local v
  v=$(BIN=$1/quic-perf ONLY=own "$ROOT/tools/measure-idle.sh" 1000 0 - - - - |
    sed -n 's/.*= *\([0-9]*\) B\/conn.*/\1/p')
  [ -n "$v" ] || die "measure-idle gave no result"
  echo "$v"
}

compare() {
  local old new i side dir v
  old=$(cd "$1" && pwd); new=$(cd "$2" && pwd)
  WORK=$(mktemp -d); trap cleanup EXIT
  echo "old $(cat "$old/commit")  new $(cat "$new/commit")  load $(cut -d' ' -f1-3 /proc/loadavg)"
  for ((i = 1; i <= RUNS; i++)); do
    echo "run $i/$RUNS" >&2
    for m in bulk small down up handshake idle; do
      for side in old new; do
        if [ $side = old ]; then dir=$old; else dir=$new; fi
        case $m in
          bulk) v=$(fan "$dir" bulk); echo "bulk_cpu_s_per_gb $side $v lower" ;;
          small) v=$(fan "$dir" small); echo "small_cpu_us_per_req $side $v lower" ;;
          down) v=$(single "$dir" down $((5700 + i))); echo "single_down_mbit $side $v higher" ;;
          up) v=$(single "$dir" up $((5720 + i))); echo "single_up_mbit $side $v higher" ;;
          handshake) v=$(handshake "$dir"); echo "handshake_us $side $v lower" ;;
          idle) v=$(idle "$dir"); echo "idle_b_per_conn $side $v lower" ;;
        esac >> "$WORK/runs"
      done
    done
  done
  local rc=0
  python3 -I "$ROOT/tools/perf-gate.py" < "$WORK/runs" || rc=$?
  cp "$WORK/runs" "$new/runs-against-$(basename "$old").txt"
  printf '\n%-32s %12s %12s\n' "library bytes" old new
  for f in lib/libquicst.so lib/libquicst_jni.so lib-pq/libquicst.so lib-pq/libquicst_jni.so; do
    # Builds saved before 0.3.0 have the C library under its old name.
    local of=$old/$f
    [ -e "$of" ] || of=$old/${f/libquicst.so/libquic_capi.so}
    printf '%-32s %12s %12s\n' "$f" "$(stat -c %s "$of")" "$(stat -c %s "$new/$f")"
  done
  return $rc
}

case ${1:-} in
  save) save "$(mkdir -p "${2:?dir}" && cd "$2" && pwd)" ;;
  compare) compare "${2:?old dir}" "${3:?new dir}" ;;
  *) sed -n '2,9p' "$0"; exit 2 ;;
esac
