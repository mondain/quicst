#!/usr/bin/env bash
# Memory per idle connection and per idle stream, measured from outside: the same client
# (quic-perf --idle) opens C connections to each server, then S half-written bidirectional
# streams on each connection; the server process's VmRSS is read from /proc at three points
# (before, with connections, with streams). Same load, same method, for our engine, kuic,
# picoquic and msquic.
#
#   tools/measure-idle.sh <conns> <streams-per-conn> <picoquicdemo> <picoquic-cert-dir> <secnetperf> <msquic-lib-dir>
#
# Environment: BIN (another quic-perf binary), ONLY (space separated subset of: own kuic picoquic
# msquic imquic; the peer arguments of a skipped stack may be any placeholder), IMQUIC (a built imquic
# checkout, default ../imquic: its echo server accepts the perf ALPN over raw QUIC and keeps the
# connections and streams the client opens, so it can hold the same idle load; it cannot answer
# perf requests, so this is the only measure here that includes it besides tools/echo-bench.sh).
# Needs: cargo build -p quicst-perf --release. Numbers include allocator slack and per-thread
# pools; read them as a comparison under one method, not as the exact size of a connection.
set -u
# Our engine and kuic run the same congestion controller (kuic has no NewReno).
export QUIC_PERF_CC=${QUIC_PERF_CC:-cubic}
N=${1:?connections}; SPC=${2:?streams per connection}; PQ=${3:?picoquicdemo}; PQCERT=${4:?certs}; MQ=${5:?secnetperf}; MQLIB=${6:?msquic lib dir}
ROOT=$(cd "$(dirname "$0")/.." && pwd); BIN=${BIN:-$ROOT/target/release/quic-perf}
WORK=$(mktemp -d); PID=""
trap '[ -n "$PID" ] && kill $PID 2>/dev/null; rm -rf "$WORK"' EXIT
export LD_LIBRARY_PATH=$MQLIB
rss() { awk '/VmRSS/ {print $2}' /proc/$1/status; }   # kB
waitfor() { # pattern, client pid
  local w=0
  until grep -q "^$1" "$WORK/cli.log" 2>/dev/null; do
    sleep 0.25; w=$((w+1)); if [ $w -gt 600 ] || ! kill -0 "$2" 2>/dev/null; then break; fi
  done
  grep -q "^$1" "$WORK/cli.log"
}

measure() { # label, port, server command...
  local label=$1 port=$2; shift 2
  case " ${ONLY:-own kuic picoquic msquic imquic} " in *" $label "*) ;; *) return 0;; esac
  ( cd "$WORK" && exec "$@" ) >"$WORK/srv.log" 2>&1 & PID=$!
  sleep 2
  local base; base=$(rss $PID)
  "$BIN" client --engine own --target "127.0.0.1:$port" --idle "$N" --idle-streams "$SPC" --hold 4 >"$WORK/cli.log" 2>&1 & local cli=$!
  if waitfor ESTABLISHED $cli; then
    sleep 1; local conn; conn=$(rss $PID)
    local line="$label"
    line=$(printf '%-9s base %6s kB | %s conns: %6s kB = %6s B/conn' "$label" "$base" "$N" "$conn" $(( (conn-base)*1024/N )))
    if [ "$SPC" -gt 0 ]; then
      if waitfor STREAMS $cli; then
        sleep 1; local st; st=$(rss $PID); local ns=$((N*SPC))
        line="$line | +$ns streams: $(( (st-conn)*1024/ns )) B/stream"
      else
        line="$line | streams FAILED: $(head -1 "$WORK/cli.log" | cut -c1-80)"
      fi
    fi
    echo "$line"
  else
    printf '%-9s FAILED: %s\n' "$label" "$(head -1 "$WORK/cli.log" | cut -c1-100)"
  fi
  kill $cli 2>/dev/null; wait $cli 2>/dev/null
  kill $PID 2>/dev/null; sleep 0.5; kill -0 $PID 2>/dev/null && kill -9 $PID; wait $PID 2>/dev/null; PID=""
}

B=${BASE_PORT:-4800}
measure own      $((B+1)) "$BIN" server --engine own  --bind 127.0.0.1:$((B+1))
measure kuic     $((B+2)) "$BIN" server --engine kuic --bind 127.0.0.1:$((B+2))
measure picoquic $((B+3)) "$PQ" -c "$PQCERT/cert.pem" -k "$PQCERT/key.pem" -p $((B+3)) -a perf -D -x $((N+100))
measure msquic   $((B+4)) "$MQ" -port:$((B+4)) -bind:127.0.0.1:$((B+4))
IMQ=${IMQUIC:-$ROOT/../imquic}
if [ -x "$IMQ/examples/.libs/imquic-echo-server" ]; then
  measure imquic $((B+5)) env LD_LIBRARY_PATH="$IMQ/src/.libs" "$IMQ/examples/.libs/imquic-echo-server" -b 127.0.0.1 -p $((B+5)) \
    -c "$PQCERT/cert.pem" -k "$PQCERT/key.pem" -q -a perf -d 0
fi
