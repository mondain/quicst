#!/usr/bin/env bash
# Relay fan-out: one moqxr publisher, the red5 MoQ relay, many libmoq subscribers. Reports the
# relay process's CPU per GB delivered to subscribers, with and without shared forwarding, and
# over WebTransport (variant "wt": shared forwarding, publisher and subscribers over https://).
#
# usage: relay-fanout.sh <relay-dir> <classpath-file> <openmoq-publisher> <moq_example_media_receive> <certs-dir>
#   env: SUBS=32 MBIT=20 SECS=20 WARMUP=15 RUNS=3 RELAY_CORES=0,1 CLIENT_CORES=2-7 PORT=14470
#        DRAFT=22 (MoQT draft) STAGGER=0.2 (seconds between subscriber joins; 0 = all at once) ONLY="copy shared picoquic wt"
# The relay must be built (target/classes) with its quicst native library in place.
set -euo pipefail
[ $# -eq 5 ] || { sed -n '2,11p' "$0"; exit 2; }
RELAY=$(realpath "$1"); CP=$(cat "$2"); PUB=$(realpath "$3"); RX=$(realpath "$4"); CERTS=$(realpath "$5")
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SUBS=${SUBS:-32}; MBIT=${MBIT:-20}; SECS=${SECS:-20}; WARMUP=${WARMUP:-15}; RUNS=${RUNS:-3}
RELAY_CORES=${RELAY_CORES:-0,1}; STAGGER=${STAGGER:-0.2}; DRAFT=${DRAFT:-22}; CLIENT_CORES=${CLIENT_CORES:-2-7}; PORT=${PORT:-14470}
ONLY=${ONLY:-"copy shared picoquic"}
JAVA=${JAVA_HOME:-/usr/lib/jvm/java-21-openjdk-amd64}/bin/java
WORK=${KEEP:-$(mktemp -d)}; mkdir -p "$WORK"; PIDS=()
cleanup() { for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; PIDS=(); }
trap 'cleanup; [ -n "${KEEP:-}" ] || rm -rf "$WORK"' EXIT
export LD_LIBRARY_PATH="$ROOT/target/release${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

# noise keeps the encoder at the requested rate; one-second groups, fragmented MP4
ffmpeg -loglevel error -y -f lavfi -i testsrc2=size=1280x720:rate=24 -t 6 -vf noise=alls=40:allf=t \
  -c:v libx264 -preset veryfast -b:v ${MBIT}M -minrate ${MBIT}M -maxrate ${MBIT}M -bufsize ${MBIT}M \
  -x264-params nal-hrd=cbr -g 24 -bf 0 -pix_fmt yuv420p \
  -movflags +frag_keyframe+empty_moov+default_base_moof+separate_moof "$WORK/clip.mp4"

ticks() { awk '{print $14+$15}' "/proc/$1/stat"; }
delivered() { cat "$WORK"/rx_*.log | grep -a -o 'fragment=[0-9]*' | awk -F= '{n++; b+=$2} END{print n+0, b+0}'; }

run() { # name
  local impl=quicst opt=-Dquicst.shared.forward=true mode=-moq via=raw url="moqt://127.0.0.1:$PORT"
  case $1 in
    copy) opt=-Dquicst.shared.forward=false ;;
    picoquic) impl=picoquic ;;
    # without -moq the relay serves native MoQ and WebTransport on the one port
    wt) mode=; via=webtransport url="https://127.0.0.1:$PORT/moq" ;;
  esac
  rm -f "$WORK"/rx_*.log
  if ss -lun | grep -q ":$PORT "; then echo "port $PORT is in use" >&2; exit 1; fi
  (cd "$RELAY" && MOQ_QUIC_IMPLEMENTATION=$impl exec taskset -c "$RELAY_CORES" "$JAVA" -Xms1g -Xmx1g $opt \
     -cp "target/classes:$CP" org.red5.server.net.picoquic.Main $mode -host 127.0.0.1 -port "$PORT" -wtport "$PORT" \
     -cert "$CERTS/cert.pem" -key "$CERTS/key.pem") > "$WORK/relay.log" 2>&1 &
  local relay=$!; PIDS+=($relay)
  timeout 30 bash -c "until ss -lunp | grep -q ':$PORT '; do sleep 0.2; done"
  taskset -c "$CLIENT_CORES" "$PUB" --input "$WORK/clip.mp4" --libmoq-backend quicst --transport "$via" \
     --endpoint "$url" --draft "$DRAFT" --insecure --namespace fan --paced --loop \
     --timeout $((WARMUP + SECS + SUBS + 40)) > "$WORK/pub.log" 2>&1 &
  PIDS+=($!)
  timeout 20 bash -c "until grep -aq PUBLISH_NAMESPACE '$WORK/relay.log'; do sleep 0.1; done"
  local i
  for i in $(seq "$SUBS"); do
    taskset -c "$CLIENT_CORES" stdbuf -oL -eL "$RX" "$url" fan --insecure-skip-verify \
       --backend quicst --draft "$DRAFT" > "$WORK/rx_$i.log" 2>&1 &
    PIDS+=($!)
    [ "$STAGGER" = 0 ] || sleep "$STAGGER"
  done
  sleep "$WARMUP"
  local c0 c1 n0 b0 n1 b1 t0 t1
  t0=$(date +%s.%N); c0=$(ticks $relay); read -r n0 b0 <<< "$(delivered)"
  sleep "$SECS"
  t1=$(date +%s.%N); c1=$(ticks $relay); read -r n1 b1 <<< "$(delivered)"
  local alive=0 f
  for f in "$WORK"/rx_*.log; do [ "$(grep -ac 'object CMAF' "$f")" -gt 0 ] && alive=$((alive + 1)); done
  # sizes a subscriber saw that the publisher never sent
  local bad
  bad=$(comm -13 <(grep -a kind=media "$WORK/pub.log" | grep -o 'bytes=[0-9]*' | cut -d= -f2 | sort -u) \
                 <(cat "$WORK"/rx_*.log | grep -a -o 'fragment=[0-9]*' | cut -d= -f2 | sort -u) | wc -l)
  awk -v name="$1" -v c=$((c1 - c0)) -v hz="$(getconf CLK_TCK)" -v b=$((b1 - b0)) -v n=$((n1 - n0)) \
      -v t0="$t0" -v t1="$t1" -v alive=$alive -v subs="$SUBS" -v bad="$bad" 'BEGIN {
      cpu = c / hz; dt = t1 - t0
      printf "%-9s subs %d/%d  delivered %.2f Gbit/s  %d objects  relay %.2f cores  %.3f CPU-s/GB  unknown-sizes %d\n",
             name, alive, subs, b * 8 / dt / 1e9, n, cpu / dt, b ? cpu / (b / 1e9) : 0, bad }'
  cleanup
  sleep 2
}

echo "draft $DRAFT, subscribers $SUBS, publisher ${MBIT} Mbit/s, window ${SECS}s after ${WARMUP}s, relay cores $RELAY_CORES"
for r in $(seq "$RUNS"); do
  for v in $ONLY; do run "$v"; done
done
