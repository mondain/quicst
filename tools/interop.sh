#!/usr/bin/env bash
# Interop matrix for the perf protocol on loopback: our engine (quic-perf --engine own) against
# unmodified picoquic and msquic, both directions. Prints PASS/FAIL per case; exit status is
# the number of failures.
#
#   tools/interop.sh <picoquicdemo> <picoquic-cert-dir> <secnetperf> <msquic-lib-dir>
#
# Needs release builds: cargo build -p quicst-perf --release
set -u
PQ=${1:?picoquicdemo path}; PQCERT=${2:?picoquic certs dir}; MQ=${3:?secnetperf path}; MQLIB=${4:?msquic lib dir}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=$ROOT/target/release/quic-perf
WORK=$(mktemp -d); trap 'kill $PIDS 2>/dev/null; rm -rf "$WORK"' EXIT
PIDS=""; FAILS=0; PORT=${BASE_PORT:-4700}
export LD_LIBRARY_PATH=$MQLIB

check() { # name, command...
  local name=$1; shift
  # run in the scratch directory: picoquicdemo leaves its ticket/token stores in the cwd
  if (cd "$WORK" && timeout 60 "$@" >"$WORK/out" 2>&1); then echo "PASS  $name"; else echo "FAIL  $name"; tail -3 "$WORK/out" | sed 's/^/        /'; FAILS=$((FAILS+1)); fi
}
start() { # logfile, command... ; sets LAST_PID
  local log=$1; shift
  ( cd "$WORK" && exec "$@" >"$log" 2>&1 ) & LAST_PID=$!; PIDS="$PIDS $LAST_PID"; sleep 1
}
stop() { kill "$LAST_PID" 2>/dev/null; sleep 0.3; kill -0 "$LAST_PID" 2>/dev/null && kill -9 "$LAST_PID"; }

# our client -> ...
PORT=$((PORT+1)); start "$WORK/pq.log" "$PQ" -c "$PQCERT/cert.pem" -k "$PQCERT/key.pem" -p $PORT -a perf -D
for a in "--streams 1 --up 100 --down 100 --count 10" "--streams 1 --up 1000 --down 1m --count 20" "--streams 4 --up 1m --down 100 --count 20" "--streams 8 --up 100 --down 100 --count 500"; do
  check "own client -> picoquic server   [$a]" "$BIN" client --engine own --target "127.0.0.1:$PORT" $a
done; stop

PORT=$((PORT+1)); start "$WORK/mq.log" "$MQ" -port:$PORT -bind:127.0.0.1:$PORT
for a in "--streams 1 --up 100 --down 100 --count 10" "--streams 1 --up 1000 --down 1m --count 20" "--streams 4 --up 1m --down 100 --count 20" "--streams 8 --up 100 --down 100 --count 300"; do
  check "own client -> msquic server     [$a]" "$BIN" client --engine own --target "127.0.0.1:$PORT" $a
done; stop

# kuic (the Rust stack this project started from): large transfers cross its mid-connection key updates
PORT=$((PORT+1)); start "$WORK/kuic.log" "$BIN" server --engine kuic --bind 127.0.0.1:$PORT
for a in "--streams 1 --up 100 --down 100 --count 10" "--streams 1 --up 100 --down 50m --count 1" "--streams 1 --up 50m --down 100 --count 1" "--streams 8 --up 100 --down 100 --count 300"; do
  check "own client -> kuic server       [$a]" "$BIN" client --engine own --target "127.0.0.1:$PORT" $a
done; stop

PORT=$((PORT+1)); start "$WORK/own.log" "$BIN" server --engine own --bind 127.0.0.1:$PORT
own=$PORT
check "own client -> own server        [4 streams, 1 MB down]" "$BIN" client --engine own --target "127.0.0.1:$own" --streams 4 --up 1000 --down 1m --count 40

# ... -> our server
for a in "--streams 1 --up 100 --down 100 --count 10" "--streams 1 --up 100 --down 50m --count 1" "--streams 1 --up 50m --down 100 --count 1" "--streams 8 --up 100 --down 100 --count 300"; do
  check "kuic client -> own server       [$a]" "$BIN" client --engine kuic --target "127.0.0.1:$own" $a
done
for sc in "1000:1000000" "*4:1000:1000000" "*8:1000:100" "5000000:1000"; do
  check "picoquic client -> own server   [$sc]" "$PQ" -a perf -D 127.0.0.1 $own "$sc"
done
check "picoquic client -> own server   [large ClientHello -Q]" "$PQ" -a perf -D -Q 127.0.0.1 $own "1000:1000000"
check "picoquic client -> own server   [NAT rebinding -f 1, 20 MB]" "$PQ" -a perf -D -f 1 127.0.0.1 $own "1000:20000000"
check "picoquic client -> own server   [migration -f 3, 20 MB]" "$PQ" -a perf -D -f 3 127.0.0.1 $own "1000:20000000"
check "picoquic client -> own server   [client key update -u 200]" "$PQ" -a perf -D -u 200 127.0.0.1 $own "1000:20000000"
for a in "-streams:1 -upload:1000 -download:1000000" "-streams:4 -upload:1000000 -download:100" "-streams:1 -upload:0 -download:50000000" "-streams:1 -upload:50000000 -download:0" "-streams:4 -upload:0 -download:2s" "-streams:8 -upload:100 -download:100 -rstream:1 -runtime:1000000"; do
  check "msquic client -> own server     [$a]" "$MQ" -target:127.0.0.1 -port:$own -exec:maxtput $a
done
stop

# Retry: the server answers first Initials with a Retry, and clients must follow it
PORT=$((PORT+1)); start "$WORK/pqr.log" "$PQ" -c "$PQCERT/cert.pem" -k "$PQCERT/key.pem" -p $PORT -a perf -D -r
check "own client -> picoquic server   [Retry, 1 MB down]" "$BIN" client --engine own --target "127.0.0.1:$PORT" --streams 4 --up 1000 --down 1m --count 20
stop
PORT=$((PORT+1)); QUIC_PERF_RETRY=1 start "$WORK/ownr.log" "$BIN" server --engine own --bind 127.0.0.1:$PORT
own=$PORT
check "own client -> own server        [Retry]" "$BIN" client --engine own --target "127.0.0.1:$own" --streams 4 --up 1000 --down 1m --count 40
check "kuic client -> own server       [Retry]" "$BIN" client --engine kuic --target "127.0.0.1:$own" --streams 1 --up 100 --down 1m --count 10
check "picoquic client -> own server   [Retry]" "$PQ" -a perf -D 127.0.0.1 $own "*4:1000:1000000"
check "msquic client -> own server     [Retry]" "$MQ" -target:127.0.0.1 -port:$own -exec:maxtput -streams:4 -upload:1000 -download:1000000
stop
# Automatic key updates every 500 packets, in both roles, with the reference stacks following
export QUIC_PERF_KU_INTERVAL=500
PORT=$((PORT+1)); start "$WORK/owku.log" "$BIN" server --engine own --bind 127.0.0.1:$PORT
own=$PORT
check "picoquic client -> own server   [we update keys every 500 packets]" "$PQ" -a perf -D 127.0.0.1 $own "1000:30000000"
check "msquic client -> own server     [we update keys every 500 packets]" "$MQ" -target:127.0.0.1 -port:$own -exec:maxtput -streams:1 -upload:0 -download:30000000
check "own client -> own server        [both update keys every 500 packets]" "$BIN" client --engine own --target "127.0.0.1:$own" --streams 2 --up 10m --down 10m --count 2
stop
PORT=$((PORT+1)); start "$WORK/pqku.log" "$PQ" -c "$PQCERT/cert.pem" -k "$PQCERT/key.pem" -p $PORT -a perf -D
check "own client -> picoquic server   [we update keys every 500 packets]" "$BIN" client --engine own --target "127.0.0.1:$PORT" --streams 1 --up 20m --down 20m --count 1
stop
PORT=$((PORT+1)); start "$WORK/mqku.log" "$MQ" -port:$PORT -bind:127.0.0.1:$PORT
check "own client -> msquic server     [we update keys every 500 packets]" "$BIN" client --engine own --target "127.0.0.1:$PORT" --streams 1 --up 20m --down 20m --count 1
stop
unset QUIC_PERF_KU_INTERVAL
echo; echo "failures: $FAILS"
exit $FAILS
