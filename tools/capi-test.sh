#!/usr/bin/env bash
# Build the C API and run the C smoke test against it; also check that the header compiles as
# C11 (warnings are errors) and as C++.
#
#   tools/capi-test.sh
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
# Cargo reads .cargo/config.toml only from inside the checkout; this script may run from anywhere.
export AWS_LC_SYS_NO_JITTER_ENTROPY=${AWS_LC_SYS_NO_JITTER_ENTROPY:-1}
INC=$ROOT/crates/quic-capi/include
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
# QUICST_FEATURES=post-quantum builds (and tests) the aws-lc-rs / X25519MLKEM768 variant.
cargo build -p quic-capi ${QUICST_FEATURES:+--features "$QUICST_FEATURES"} --manifest-path "$ROOT/Cargo.toml" >/dev/null
LIBDIR=$ROOT/target/debug
# aws-lc's CPU jitter entropy costs about 34 ms on the first random number of every process.
# .cargo/config.toml turns it off; fail if a build got it back.
if command -v nm >/dev/null && nm "$LIBDIR/libquic_capi.so" 2>/dev/null | grep -qi ' jent_'; then
  echo "FAIL libquic_capi contains CPU jitter entropy (AWS_LC_SYS_NO_JITTER_ENTROPY not applied)" >&2
  exit 1
fi
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" -addext "basicConstraints=critical,CA:FALSE" \
  -keyout "$WORK/key.pem" -out "$WORK/cert.pem" 2>/dev/null
cc -std=c11 -Wall -Wextra -Werror -I"$INC" "$ROOT/crates/quic-capi/tests/c/echo.c" \
   -L"$LIBDIR" -lquic_capi -Wl,-rpath,"$LIBDIR" -o "$WORK/echo"
"$WORK/echo" "$WORK/cert.pem" "$WORK/key.pem"
cc -std=c11 -Wall -Wextra -Werror -I"$INC" "$ROOT/crates/quic-capi/tests/c/resume.c" \
   -L"$LIBDIR" -lquic_capi -Wl,-rpath,"$LIBDIR" -o "$WORK/resume"
"$WORK/resume" "$WORK/cert.pem" "$WORK/key.pem"
"$WORK/resume" "$WORK/cert.pem" "$WORK/key.pem" shared
cc -std=c11 -Wall -Wextra -Werror -I"$INC" "$ROOT/crates/quic-capi/tests/c/reset_at.c" \
   -L"$LIBDIR" -lquic_capi -Wl,-rpath,"$LIBDIR" -o "$WORK/reset_at"
"$WORK/reset_at" "$WORK/cert.pem" "$WORK/key.pem"
cc -std=c11 -Wall -Wextra -Werror -I"$INC" "$ROOT/crates/quic-capi/tests/c/preferred.c" \
   -L"$LIBDIR" -lquic_capi -Wl,-rpath,"$LIBDIR" -o "$WORK/preferred"
"$WORK/preferred" "$WORK/cert.pem" "$WORK/key.pem"
cc -std=c11 -Wall -Wextra -Werror -pthread -I"$INC" "$ROOT/crates/quic-capi/tests/c/group.c" \
   -L"$LIBDIR" -lquic_capi -Wl,-rpath,"$LIBDIR" -o "$WORK/group"
"$WORK/group" "$WORK/cert.pem" "$WORK/key.pem"
cc -std=c11 -Wall -Wextra -Werror -I"$INC" "$ROOT/crates/quic-capi/tests/c/shared.c" \
   -L"$LIBDIR" -lquic_capi -Wl,-rpath,"$LIBDIR" -o "$WORK/shared"
"$WORK/shared" "$WORK/cert.pem" "$WORK/key.pem"
cc -std=c11 -Wall -Wextra -Werror -I"$INC" "$ROOT/crates/quic-capi/tests/c/wt.c" \
   -L"$LIBDIR" -lquic_capi -Wl,-rpath,"$LIBDIR" -o "$WORK/wt"
"$WORK/wt" "$WORK/cert.pem" "$WORK/key.pem"
printf '#include "quicst.h"\nint main(void){qs_config c; qs_config_default(&c); return 0;}\n' > "$WORK/h.cpp"
c++ -std=c++17 -Wall -Wextra -Werror -fsyntax-only -I"$INC" "$WORK/h.cpp"
echo "header ok as C11 and C++17"
