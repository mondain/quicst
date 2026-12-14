#!/usr/bin/env bash
# Spike: run examples/moqt_probe.cpp (C++ through the C API) against a real MoQT relay.
#
#   tools/moqt-probe.sh <imquic-moq-relay-dir> [picoquic-cert-dir]
# <imquic-moq-relay-dir> holds examples/.libs/imquic-moq-relay and src/.libs/libimquic.so.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
# Cargo reads .cargo/config.toml only from inside the checkout; this script may run from anywhere.
export AWS_LC_SYS_NO_JITTER_ENTROPY=${AWS_LC_SYS_NO_JITTER_ENTROPY:-1}
IMQ=$1
CERTS=${2:-$ROOT/../picoquic/certs}
PORT=${PORT:-14443}
WORK=$(mktemp -d)
cargo build -p quic-capi --manifest-path "$ROOT/Cargo.toml" >/dev/null
LIB=$ROOT/target/debug
c++ -std=c++17 -Wall -Wextra -Werror -I"$ROOT/crates/quic-capi/include" \
  "$ROOT/examples/moqt_probe.cpp" -L"$LIB" -lquic_capi -Wl,-rpath,"$LIB" -o "$WORK/moqt_probe"
if ss -ltnu | grep -q ":$PORT "; then echo "port $PORT busy" >&2; exit 1; fi
LD_LIBRARY_PATH=$IMQ/src/.libs "$IMQ/examples/.libs/imquic-moq-relay" -q -p "$PORT" -b 127.0.0.1 \
  -c "$CERTS/cert.pem" -k "$CERTS/key.pem" -M 22 -d ${RELAY_DEBUG:-4} >"$WORK/relay.log" 2>&1 &
RELAY=$!
trap 'kill $RELAY 2>/dev/null; rm -rf "$WORK"' EXIT
sleep 1
"$WORK/moqt_probe" 127.0.0.1:$PORT localhost --insecure || { tail -20 "$WORK/relay.log"; exit 1; }
sleep 0.3
if [ -n "${SHOW_RELAY_LOG:-}" ]; then cat "$WORK/relay.log"; fi
