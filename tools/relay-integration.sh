#!/usr/bin/env bash
# Run the Java relay's quicst integration test (QuicstServerIntegrationTest) against the native
# library built from this checkout: real JNI server, real QUIC client (examples/jni_echo_client.cpp).
#
#   tools/relay-integration.sh [red5-moq-relay-dir]
#
# Needs: cargo, a C++ compiler, openssl, Maven, JDK 21. The relay's own picoquic/quiche native
# builds are skipped (-Dexec.skip=true), so nothing under the relay's tracked files changes.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
# Cargo reads .cargo/config.toml only from inside the checkout; this script may run from anywhere.
export AWS_LC_SYS_NO_JITTER_ENTROPY=${AWS_LC_SYS_NO_JITTER_ENTROPY:-1}
RELAY=${1:-$ROOT/../../github-red5pro/red5-moq-relay}
[ -f "$RELAY/pom.xml" ] || { echo "relay not found at $RELAY" >&2; exit 2; }
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT

cargo build --release --manifest-path "$ROOT/Cargo.toml" -p quic-capi -p quic-jni
c++ -std=c++17 -Wall -Wextra -Werror -I"$ROOT/crates/quic-capi/include" \
  "$ROOT/examples/jni_echo_client.cpp" -L"$ROOT/target/release" -lquic_capi \
  -Wl,-rpath,"$ROOT/target/release" -o "$WORK/jni_echo_client"
QUICST_DIR=$ROOT bash "$RELAY/scripts/build-quicst-native-library.sh" >/dev/null

cd "$RELAY"
QUICST_TEST_CLIENT="$WORK/jni_echo_client" MAVEN_SKIP_RC=1 \
  JAVA_HOME=${JAVA_HOME:-/usr/lib/jvm/java-21-openjdk-amd64} \
  mvn -o -q test -Dexec.skip=true -Dtest=QuicstServerIntegrationTest -Dsurefire.failIfNoSpecifiedTests=false
echo "relay integration test passed"
