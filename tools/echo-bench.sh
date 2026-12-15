#!/usr/bin/env bash
# Echo benchmark: the same client (examples/echo_bench.c, on the quicst C API) against two QUIC
# echo servers over raw QUIC: quicst (echo_bench server, one thread) and imquic
# (imquic-echo-server). It exists because imquic cannot speak the perf protocol that
# tools/throughput.sh and tools/fanout.sh use, so it cannot join those tables.
#
#   tools/echo-bench.sh <cert-dir>
#
# Environment: IMQUIC (a built imquic checkout, default ../imquic), RUNS (3), MB (200 for the single
# connection; FANMB, 50, per client for the fan-out), CLIENTS (32), SERVER_CORES (0), CLIENT_CORES (1-7),
# ONLYFAN=1 to skip the single connection. imquic's echo server slows sharply with many busy
# connections (32 clients of 20 MB take about 50 s, of 50 MB do not finish in 60 s), so a client
# that does not finish in 150 s counts as a failure.
#
# Single connection: one client, one stream, MB bytes written while the server echoes them, rate
# = MB * 8 over the time to the last echoed byte (each direction carries that rate at once).
# Fan-out: CLIENTS clients at once, one stream each; server CPU read from /proc, reported per GB
# echoed (one GB received and sent back). Server pinned to SERVER_CORES, clients to CLIENT_CORES.
set -u
CERT=${1:?certificate directory (cert.pem, key.pem)}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
IMQ=${IMQUIC:-$ROOT/../imquic}
RUNS=${RUNS:-3}; CLIENTS=${CLIENTS:-32}; SC=${SERVER_CORES:-0}; CC=${CLIENT_CORES:-1-7}
B=${BASE_PORT:-5600}; ticks=$(getconf CLK_TCK)
[ -x "$IMQ/examples/.libs/imquic-echo-server" ] || { echo "imquic is not built at $IMQ" >&2; exit 2; }
WORK=$(mktemp -d); SPID=""; trap 'kill $SPID 2>/dev/null; rm -rf "$WORK"' EXIT
cargo build -q --release -p quicst-clib --manifest-path "$ROOT/Cargo.toml" || exit 1
cc -O2 -std=gnu11 -I"$ROOT/crates/quic-capi/include" "$ROOT/examples/echo_bench.c" \
   -L"$ROOT/target/release" -lquicst -Wl,-rpath,"$ROOT/target/release" -o "$WORK/echo_bench" || exit 1
EB=$WORK/echo_bench

start_server() { # name port
  case $1 in
    quicst) ( exec taskset -c $SC "$EB" server 127.0.0.1:$2 "$CERT/cert.pem" "$CERT/key.pem" echo ) >/dev/null 2>&1 & ;;
    imquic) ( LD_LIBRARY_PATH="$IMQ/src/.libs" exec taskset -c $SC "$IMQ/examples/.libs/imquic-echo-server" -b 127.0.0.1 -p $2 \
                -c "$CERT/cert.pem" -k "$CERT/key.pem" -q -a echo -d 0 ) >/dev/null 2>&1 & ;;
  esac
  SPID=$!; sleep 1.5
  kill -0 $SPID 2>/dev/null || { echo "$1: server did not start" >&2; return 1; }
}
cpu_ticks() { awk '{print $14+$15}' /proc/$1/stat; }
stop_server() { kill $SPID 2>/dev/null; wait $SPID 2>/dev/null; SPID=""; }

[ -n "${ONLYFAN:-}" ] || {
echo "== single connection, one stream, ${MB:-200} MB echoed"
printf '%-8s %12s %8s %6s\n' server "Mbit/s" "wall s" fail
for name in quicst imquic; do
  rows=(); port=$((B + RANDOM % 300))
  for ((r=0; r<RUNS; r++)); do
    start_server $name $port || continue 2
    out=$(taskset -c $CC timeout 150 "$EB" client 127.0.0.1:$port echo ${MB:-200} 2>&1); rc=$?
    stop_server
    if [ $rc = 0 ]; then rows+=("$(echo "$out" | awk '/^ECHO/{print $3, $2, 0}')"); else rows+=("0 0 1"); fi
    sleep 1
  done
  printf '%s\n' "${rows[@]}" | sort -n | awk -v n=$name '{a[NR]=$0} END {split(a[int((NR+1)/2)],f," "); printf "%-8s %12s %8s %6s\n", n, f[1], f[2], f[3]}'
done
}

echo "== fan-out: $CLIENTS clients at once, ${FANMB:-50} MB each"
printf '%-8s %12s %8s %8s %10s %6s\n' server "Gbit/s" "wall s" "cpu s" "cpu s/GB" fail
for name in quicst imquic; do
  rows=(); port=$((B + 300 + RANDOM % 300))
  for ((r=0; r<RUNS; r++)); do
    start_server $name $port || continue 2
    t0=$(date +%s.%N); c0=$(cpu_ticks $SPID); pids=()
    for ((i=0; i<CLIENTS; i++)); do
      ( taskset -c $CC timeout 150 "$EB" client 127.0.0.1:$port echo ${FANMB:-50} > "$WORK/c$i.out" 2>&1; echo $? > "$WORK/c$i.rc" ) & pids+=($!)
    done
    wait "${pids[@]}"
    t1=$(date +%s.%N); c1=$(cpu_ticks $SPID); stop_server
    fail=0; for ((i=0; i<CLIENTS; i++)); do [ "$(cat "$WORK/c$i.rc" 2>/dev/null)" = 0 ] || fail=$((fail+1)); done
    rows+=("$(python3 -c "
wall=$t1-$t0; cpu=($c1-$c0)/$ticks; gb=($CLIENTS-$fail)*${FANMB:-50}/1000
print('%.2f %.2f %.2f %.3f %d' % (gb*8/wall, wall, cpu, (cpu/gb if gb else 0), $fail))")")
    rm -f "$WORK"/c*.out "$WORK"/c*.rc; sleep 1
  done
  printf '%s\n' "${rows[@]}" | sort -n | awk -v n=$name '{a[NR]=$0} END {split(a[int((NR+1)/2)],f," "); printf "%-8s %12s %8s %8s %10s %6s\n", n, f[1], f[2], f[3], f[4], f[5]}'
done
