#!/usr/bin/env bash
# Fan-out comparison: many clients against one server of each stack, server pinned to fixed cores,
# clients pinned to the others, server CPU read from /proc. The same client (our own engine, which
# speaks the perf ALPN to all four servers) loads every server, so the server is the only variable.
#
#   tools/fanout.sh <picoquicdemo> <picoquic-cert-dir> <secnetperf> <msquic-lib-dir>
#
# Environment: CLIENTS (32), WORKLOAD=bulk|small (bulk), MB per client for bulk (50), SECS for
# small (5), SERVER_CORES (0), CLIENT_CORES (1-7), RUNS (3), OWN_WORKERS (cores in SERVER_CORES),
# ONLY (space separated subset of: own own-mmsg own-workers kuic picoquic msquic mvfstr).
# mvfstr (bulk only) needs .upstream/mvfst built (see tools/throughput-mvfstr.sh); it cannot speak the
# perf protocol, so its clients are its own tperf clients, saturating for MVFSTR_SECS (3) seconds.
# BIN: another quic-perf binary to use (default target/release/quic-perf).
# Reports aggregate goodput, server CPU seconds, and CPU per GB (bulk) or per 1000 requests (small).
set -u
# Like for like: our engine and kuic run the same congestion controller (kuic has no NewReno, so
# CUBIC unless QUIC_PERF_CC says bbr), and both use GSO and GRO. QUIC_PERF_MAX_SEGS=1 turns GSO off
# for those two; picoquic, msquic and mvfstr ignore it, so they are left out of such a run.
export QUIC_PERF_CC=${QUIC_PERF_CC:-cubic}
PQ=${1:?picoquicdemo}; PQCERT=${2:?certs}; MQ=${3:?secnetperf}; MQLIB=${4:?msquic lib dir}
ROOT=$(cd "$(dirname "$0")/.." && pwd); BIN=${BIN:-$ROOT/target/release/quic-perf}
CLIENTS=${CLIENTS:-32}; WORKLOAD=${WORKLOAD:-bulk}; MB=${MB:-50}; SECS=${SECS:-5}
SC=${SERVER_CORES:-0}; CC=${CLIENT_CORES:-1-7}; RUNS=${RUNS:-3}; B=${BASE_PORT:-5200}
ONLY=${ONLY:-"own own-mmsg own-workers kuic picoquic msquic mvfstr"}
MVT=$ROOT/.upstream/mvfst/mvfstr/target/release/mvfstr-tperf; MVSECS=${MVFSTR_SECS:-3}
NCORES=$(taskset -c -p $$ >/dev/null; python3 -c "
import sys
n=0
for p in '$SC'.split(','):
    a,_,b=p.partition('-'); n+= (int(b)-int(a)+1) if b else 1
print(n)")
WORKERS=${OWN_WORKERS:-$NCORES}
WORK=$(mktemp -d); SPID=""; trap 'kill $SPID 2>/dev/null; rm -rf "$WORK"' EXIT
export LD_LIBRARY_PATH=$MQLIB
ticks=$(getconf CLK_TCK)

cpu_ticks() { awk '{print $14+$15}' /proc/$1/stat; }

start_server() { # name port
  local port=$2
  case $1 in
    own)         ( cd "$WORK"; exec taskset -c $SC "$BIN" server --engine own --bind 127.0.0.1:$port ) >/dev/null 2>&1 & ;;
    own-mmsg)    ( cd "$WORK"; QUIC_SENDMMSG=1 QUIC_RECVMMSG=1 exec taskset -c $SC "$BIN" server --engine own --bind 127.0.0.1:$port ) >/dev/null 2>&1 & ;;
    own-workers) ( cd "$WORK"; exec taskset -c $SC "$BIN" server --engine own --workers $WORKERS --bind 127.0.0.1:$port ) >/dev/null 2>&1 & ;;
    kuic)        ( cd "$WORK"; exec taskset -c $SC "$BIN" server --engine kuic --bind 127.0.0.1:$port ) >/dev/null 2>&1 & ;;
    picoquic)    ( cd "$WORK"; exec taskset -c $SC "$PQ" -c "$PQCERT/cert.pem" -k "$PQCERT/key.pem" -p $port -a perf -D ) >/dev/null 2>&1 & ;;
    msquic)      ( cd "$WORK"; exec taskset -c $SC "$MQ" -port:$port -bind:127.0.0.1:$port ) >/dev/null 2>&1 & ;;
    mvfstr)      ( cd "$WORK"; exec taskset -c $SC "$MVT" --mode=server --host=127.0.0.1 --port=$port --gso=true ) >/dev/null 2>&1 & ;;
  esac
  SPID=$!
  sleep 1.5
  kill -0 $SPID 2>/dev/null || { echo "$1: server did not start"; return 1; }
}

client_args() {
  if [ "$WORKLOAD" = bulk ]; then echo "--streams 1 --up 100 --down ${MB}m --count 1"
  else echo "--streams 8 --up 100 --down 10k --duration $SECS"; fi
}

OFFLOAD=on
if [ "${QUIC_PERF_MAX_SEGS:-}" = 1 ]; then
  OFFLOAD=off; kept=""
  for n in $ONLY; do case $n in own*|kuic) kept="$kept $n";; esac; done
  ONLY=$kept
fi
echo "GSO $OFFLOAD, congestion control of own and kuic: $QUIC_PERF_CC" >&2
printf '%-12s %10s %10s %10s %12s %6s\n' stack "Gbit/s" "wall s" "cpu s" \
  "$([ "$WORKLOAD" = bulk ] && echo 'cpu s/GB' || echo 'cpu us/req')" fail
for name in $ONLY; do
  port=$((B + RANDOM % 500)); rows=()
  for ((r=0; r<RUNS; r++)); do
    start_server $name $port || continue 2
    t0=$(date +%s.%N); c0=$(cpu_ticks $SPID); pids=()
    for ((i=0; i<CLIENTS; i++)); do
      if [ "$name" = mvfstr ]; then
        ( taskset -c $CC "$MVT" --mode=client --host=127.0.0.1 --port=$port --duration=$MVSECS --gso=true > "$WORK/c$i.out" 2>&1; echo $? > "$WORK/c$i.rc" ) &
      else
        ( taskset -c $CC "$BIN" client --engine own --target 127.0.0.1:$port $(client_args) > "$WORK/c$i.out" 2>&1; echo $? > "$WORK/c$i.rc" ) &
      fi
      pids+=($!)
    done
    wait "${pids[@]}"
    t1=$(date +%s.%N); c1=$(cpu_ticks $SPID)
    kill $SPID 2>/dev/null; wait $SPID 2>/dev/null; SPID=""
    fail=0; down=0; reqs=0
    for ((i=0; i<CLIENTS; i++)); do
      [ "$(cat "$WORK/c$i.rc" 2>/dev/null)" = 0 ] || fail=$((fail+1))
      d=$(sed -n 's/.*bytes_down=\([0-9]*\).*/\1/p' "$WORK/c$i.out")
      [ -n "$d" ] || d=$(sed -n 's/.*tperf_summary.* bytes=\([0-9]*\).*/\1/p' "$WORK/c$i.out")
      down=$((down + ${d:-0}))
      q=$(sed -n 's/^completed=\([0-9]*\).*/\1/p' "$WORK/c$i.out"); reqs=$((reqs + ${q:-0}))
    done
    rows+=("$(python3 -c "
wall=$t1-$t0; cpu=($c1-$c0)/$ticks; gb=$down/1e9
print('%.2f %.2f %.2f %.3f %d' % (gb*8/wall, wall, cpu, (cpu/gb if gb else 0) if '$WORKLOAD'=='bulk' else (cpu*1e6/$reqs if $reqs else 0), $fail))")")
    rm -f "$WORK"/c*.out "$WORK"/c*.rc
    sleep 1
  done
  # median by Gbit/s
  printf '%s\n' "${rows[@]}" | sort -n | awk -v n="$name" '{a[NR]=$0} END {split(a[int((NR+1)/2)],f," "); printf "%-12s %10s %10s %10s %12s %6s\n", n, f[1], f[2], f[3], f[4], f[5]}'
done
