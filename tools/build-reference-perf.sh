#!/usr/bin/env bash
# Build the reference perf tools out of tree, from existing local checkouts, without touching them:
#   picoquicdemo (picoquic quicperf) and secnetperf (msquic).
#
# usage: tools/build-reference-perf.sh <picoquic-checkout> <msquic-checkout> <out-dir> [picotls-source]
#
# picotls-source is optional; without it picoquic's CMake fetches picotls from GitHub.
# msquic is built with its bundled quictls, as a SHARED library: a static secnetperf built in
# this environment never exited, even against itself. Run it with LD_LIBRARY_PATH=<out>/msquic/bin/Release.
set -euo pipefail
pq=${1:?picoquic checkout}; mq=${2:?msquic checkout}; out=${3:?output dir}; ptls=${4:-}
mkdir -p "$out/picoquic" "$out/msquic"

args=(-G Ninja -DCMAKE_BUILD_TYPE=Release -DPICOQUIC_FETCH_PTLS=ON)
if [[ -n "$ptls" ]]; then
  args+=("-DFETCHCONTENT_SOURCE_DIR_PICOTLS=$ptls" -DFETCHCONTENT_FULLY_DISCONNECTED=ON)
fi
cmake -S "$pq" -B "$out/picoquic" "${args[@]}"
ninja -C "$out/picoquic" picoquicdemo

cmake -S "$mq" -B "$out/msquic" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DQUIC_BUILD_PERF=ON -DQUIC_TLS_LIB=quictls -DQUIC_ENABLE_LOGGING=OFF -DQUIC_BUILD_SHARED=ON
ninja -C "$out/msquic" secnetperf

echo "picoquicdemo: $out/picoquic/picoquicdemo"
echo "secnetperf:   $out/msquic/bin/Release/secnetperf  (LD_LIBRARY_PATH=$out/msquic/bin/Release)"
for r in "$pq" "$mq"; do printf '%s: ' "$r"; git -C "$r" rev-parse HEAD 2>/dev/null || echo unknown; done
