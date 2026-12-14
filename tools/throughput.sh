#!/usr/bin/env bash
# Bulk-transfer matrix on loopback: every client (own engine, kuic, picoquic, msquic) against every
# server (own engine, kuic, picoquic, msquic), one stream, 200 MB download and 200 MB upload, median of
# RUNS runs. One timing method for all: wall time of the whole client process (includes process
# start and the handshake, a few ms against a transfer of about 0.3 to 1 s), converted to Mbit/s.
#
#   tools/throughput.sh <picoquicdemo> <picoquic-cert-dir> <secnetperf> <msquic-lib-dir>
#
# Single host, so client and server compete for CPU; the figures compare stacks under identical
# conditions, they are not network throughput. Set RUNS (default 3) and MB (default 200).
set -u
# Like for like: our engine and kuic run the same congestion controller (kuic has no NewReno, so
# CUBIC unless QUIC_PERF_CC says bbr), and both use GSO and GRO. QUIC_PERF_MAX_SEGS=1 turns GSO off
# for those two; picoquic, msquic and mvfstr ignore it, so they are left out of such a run.
export QUIC_PERF_CC=${QUIC_PERF_CC:-cubic}
PQ=${1:?picoquicdemo}; PQCERT=${2:?certs}; MQ=${3:?secnetperf}; MQLIB=${4:?msquic lib dir}
ROOT=$(cd "$(dirname "$0")/.." && pwd); BIN=$ROOT/target/release/quic-perf
RUNS=${RUNS:-3}; MB=${MB:-200}; BYTES=$((MB*1000000)); B=${BASE_PORT:-4900}
WORK=$(mktemp -d); PIDS=""; trap 'kill $PIDS 2>/dev/null; rm -rf "$WORK"' EXIT
export LD_LIBRARY_PATH=$MQLIB

( cd "$WORK" && exec "$PQ" -c "$PQCERT/cert.pem" -k "$PQCERT/key.pem" -p $((B+1)) -a perf -D ) >/dev/null 2>&1 & PIDS="$PIDS $!"
( cd "$WORK" && exec "$MQ" -port:$((B+2)) -bind:127.0.0.1:$((B+2)) ) >/dev/null 2>&1 & PIDS="$PIDS $!"
( cd "$WORK" && exec "$BIN" server --engine own --bind 127.0.0.1:$((B+3)) ) >/dev/null 2>&1 & PIDS="$PIDS $!"
( cd "$WORK" && exec "$BIN" server --engine kuic --bind 127.0.0.1:$((B+4)) ) >/dev/null 2>&1 & PIDS="$PIDS $!"
sleep 2
declare -A PORT=( [picoquic]=$((B+1)) [msquic]=$((B+2)) [own]=$((B+3)) [kuic]=$((B+4)) )

run() { # client dir port -> command line
  case "$1:$2" in
    own:down)      echo "$BIN client --engine own --target 127.0.0.1:$3 --streams 1 --up 100 --down ${MB}m --count 1";;
    own:up)        echo "$BIN client --engine own --target 127.0.0.1:$3 --streams 1 --up ${MB}m --down 100 --count 1";;
    kuic:down)     echo "$BIN client --engine kuic --target 127.0.0.1:$3 --streams 1 --up 100 --down ${MB}m --count 1";;
    kuic:up)       echo "$BIN client --engine kuic --target 127.0.0.1:$3 --streams 1 --up ${MB}m --down 100 --count 1";;
    picoquic:down) echo "$PQ -a perf -D 127.0.0.1 $3 1000:$BYTES";;
    picoquic:up)   echo "$PQ -a perf -D 127.0.0.1 $3 $BYTES:1000";;
    msquic:down)   echo "$MQ -target:127.0.0.1 -port:$3 -exec:maxtput -streams:1 -upload:0 -download:$BYTES";;
    msquic:up)     echo "$MQ -target:127.0.0.1 -port:$3 -exec:maxtput -streams:1 -upload:$BYTES -download:0";;
  esac
}
median() { printf '%s\n' "$@" | sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}'; }

STACKS="own kuic picoquic msquic"; OFFLOAD=on
if [ "${QUIC_PERF_MAX_SEGS:-}" = 1 ]; then STACKS="own kuic"; OFFLOAD=off; fi
echo "GSO $OFFLOAD, congestion control of own and kuic: $QUIC_PERF_CC"
printf '%-9s -> %-9s %14s %14s\n' client server "down Mbit/s" "up Mbit/s"
for c in $STACKS; do
  for s in $STACKS; do
    row=""
    for d in down up; do
      vals=()
      for ((i=0;i<RUNS;i++)); do
        cmd=$(run $c $d ${PORT[$s]})
        t0=$(date +%s.%N)
        ( cd "$WORK" && timeout 120 $cmd >"$WORK/out" 2>&1 ); rc=$?
        t1=$(date +%s.%N)
        if [ $rc -eq 0 ]; then vals+=("$(echo "$t1 $t0 $BYTES" | awk '{printf "%.0f", $3*8/($1-$2)/1e6}')"); fi
      done
      if [ ${#vals[@]} -eq 0 ]; then row="$row $(printf '%14s' FAIL)"; else row="$row $(printf '%14s' "$(median "${vals[@]}")")"; fi
    done
    printf '%-9s -> %-9s%s\n' $c $s "$row"
  done
done
