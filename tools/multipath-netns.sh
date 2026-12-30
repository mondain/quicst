#!/usr/bin/env bash
# Failover over real links: a client and a server in two network namespaces, joined by two links of
# 25 ms each way. The first link goes away in the middle of a transfer and comes back later. Prints
# how long the data stood still, and fails if data is lost, if the stall is too long, or if the
# traffic does not return to the first link.
#
#   tools/multipath-netns.sh [quic-perf [picoquicdemo picoquic-cert-dir]]
#
# Needs a release build (cargo build -p quicst-perf --release), iproute2 and unprivileged user
# namespaces; no root. Exits 77 where namespaces or netem are not available. Takes about 40 s.
# With picoquicdemo it also runs our client against its server and its client against ours.
#
#   silent  the link swallows everything, as a radio that lost its signal does
#   down    the client's interface goes down, which its next send reports
#   bulk    the server sends as fast as it can
#   frames  the client sends 4 KB every 33 ms, as a live publisher does
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${1:-$ROOT/target/release/quic-perf}; PQ=${2:-}; PQCERT=${3:-}
[ -x "$BIN" ] || { echo "no $BIN: cargo build -p quicst-perf --release" >&2; exit 2; }
if [ "${IN_NETNS:-}" != 1 ]; then
  unshare -rn true 2>/dev/null || { echo "skipped: no unprivileged network namespaces"; exit 77; }
  IN_NETNS=1 exec unshare -rn "$0" "$BIN" "$PQ" "$PQCERT"
fi

WORK=$(mktemp -d)
unshare -n sleep 600 & PEER=$!
SERVER= PQSERVER=
trap 'kill $SERVER $PQSERVER $PEER 2>/dev/null; rm -rf "$WORK"' EXIT
while [ "$(readlink /proc/$PEER/ns/net)" = "$(readlink /proc/self/ns/net)" ]; do sleep 0.05; done
at_server() { nsenter -t "$PEER" -n "$@"; }

ip link set lo up; at_server ip link set lo up
at_server ip addr add 10.9.0.1/32 dev lo
for i in 1 2; do
  ip link add c$i type veth peer name s$i netns "$PEER" || exit 2
  ip addr add 10.0.$i.1/24 dev c$i; at_server ip addr add 10.0.$i.2/24 dev s$i
  ip link set c$i up; at_server ip link set s$i up
  ip route add 10.9.0.1/32 via 10.0.$i.2 dev c$i metric $i
  tc qdisc add dev c$i root netem delay 25ms limit 20000 2>"$WORK/tc" &&
    at_server tc qdisc add dev s$i root netem delay 25ms limit 20000 2>"$WORK/tc" ||
    { echo "skipped: no netem: $(head -1 "$WORK/tc")"; exit 77; }
done
# Replies come in through the interface their path uses, whatever the routes prefer.
for f in /proc/sys/net/ipv4/conf/{all,c1,c2}/rp_filter; do echo 0 >"$f" 2>/dev/null; done

# exec: the PID must be the server's own, or it would outlive this script.
(exec nsenter -t "$PEER" -n "$BIN" server --engine own --bind 10.9.0.1:4433 --max-paths 2) \
  >"$WORK/server" 2>&1 & SERVER=$!
sleep 0.5

netem() { # loss of the first link, both ways
  tc qdisc change dev c1 root netem delay 25ms limit 20000 loss "$1"
  at_server tc qdisc change dev s1 root netem delay 25ms limit 20000 loss "$1"
}
cut() { if [ "$1" = silent ]; then netem 100%; else ip link set c1 down; fi; }
mend() {
  if [ "$1" = silent ]; then netem 0%; else
    ip link set c1 up; ip route replace 10.9.0.1/32 via 10.0.1.2 dev c1 metric 1
  fi
}

FAILS=0
PORT=4433
run() { # how the link fails, load, most ms the data may stand still, client options...
  local how=$1 load=$2 most=$3 out="$WORK/out" stall why=
  shift 3
  timeout 60 "$BIN" client --engine own --target 10.9.0.1:$PORT --max-paths 2 \
    --local 10.0.1.1%c1 --path 10.0.2.1%c2,backup "$@" >"$out" 2>&1 & local client=$!
  sleep 2; cut "$how"; sleep 2; mend "$how"
  wait $client || why="the client failed"
  # A bulk receiver sees a gap; a sender of small frames sees one that took longer than usual.
  if [ "$load" = bulk ]; then stall=$(sed -n 's/^longest_gap=\([0-9]*\).*/\1/p' "$out")
  else stall=$(sed -n 's/^max=\([0-9]*\).*/\1/p' "$out"); fi
  [ -n "$why" ] || [ "${stall:-9999}" -le "$most" ] || why="over $most ms"
  # Used first, lost, and used again after the link came back.
  [ -n "$why" ] || grep -q "path 0 failed" "$out" || [ "$load" = bulk ] || why="path 0 never failed"
  [ -n "$why" ] || grep -q "^path 0: Usable selected" "$out" || why="the traffic did not return"
  if [ -z "$why" ]; then echo "PASS  $how, $load${PEERNAME:-}: ${stall} ms"; else
    echo "FAIL  $how, $load${PEERNAME:-}: ${stall:-?} ms: $why"; sed 's/^/        /' "$out"; FAILS=$((FAILS + 1))
  fi
}
# One probe timeout (about 95 ms here), a round trip and a send interval, and 50 ms for the machine.
for how in silent down; do
  run $how bulk 200 --streams 1 --down 20m --duration 7
  run $how frames 230 --streams 100 --up 4000 --interval 33 --duration 8
done
if [ -n "$PQ" ]; then
  # Its server decides by itself when to move, so the time is only printed: 2 s is "it moved".
  PORT=4434; PEERNAME=", picoquic server"
  (cd "$WORK" && exec nsenter -t "$PEER" -n "$PQ" -c "$PQCERT/cert.pem" -k "$PQCERT/key.pem" -p $PORT -a perf -D -M) \
    >"$WORK/pqs" 2>&1 & PQSERVER=$!
  sleep 0.5
  run silent frames 2000 --streams 100 --up 4000 --interval 33 --duration 8
  # Its client, our server: the whole answer must arrive although its first link dies for good.
  (cd "$WORK" && timeout 60 "$PQ" -a perf -D -M -A "10.0.2.1/$(ip -o link show c2 | cut -d: -f1)" \
    10.9.0.1 4433 "1000:300000000") >"$WORK/out" 2>&1 & client=$!
  sleep 1; alive=no; kill -0 $client 2>/dev/null && alive=yes
  netem 100%
  if wait $client && [ $alive = yes ] && grep -q "^Path\[1\]" "$WORK/out"; then
    echo "PASS  silent for good, bulk, picoquic client"
  else echo "FAIL  silent for good, bulk, picoquic client (running when cut: $alive)"; sed 's/^/        /' "$WORK/out"; FAILS=$((FAILS + 1)); fi
fi
echo "failures: $FAILS"
exit $FAILS
