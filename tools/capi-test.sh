#!/usr/bin/env bash
# Build the C API and run the C smoke test against it; also check that the header compiles as
# C11 (warnings are errors) and as C++.
#
#   tools/capi-test.sh
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
INC=$ROOT/crates/quic-capi/include
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
# QUICST_FEATURES=post-quantum builds (and tests) the rind / X25519MLKEM768 variant.
cargo build -p quicst-clib ${QUICST_FEATURES:+--features "$QUICST_FEATURES"} --manifest-path "$ROOT/Cargo.toml" >/dev/null
LIBDIR=$ROOT/target/debug
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" -addext "basicConstraints=critical,CA:FALSE" \
  -keyout "$WORK/key.pem" -out "$WORK/cert.pem" 2>/dev/null
cc -std=c11 -Wall -Wextra -Werror -I"$INC" "$ROOT/crates/quic-capi/tests/c/echo.c" \
   -L"$LIBDIR" -lquicst -Wl,-rpath,"$LIBDIR" -o "$WORK/echo"
"$WORK/echo" "$WORK/cert.pem" "$WORK/key.pem"
cc -std=c11 -Wall -Wextra -Werror -I"$INC" "$ROOT/crates/quic-capi/tests/c/resume.c" \
   -L"$LIBDIR" -lquicst -Wl,-rpath,"$LIBDIR" -o "$WORK/resume"
"$WORK/resume" "$WORK/cert.pem" "$WORK/key.pem"
"$WORK/resume" "$WORK/cert.pem" "$WORK/key.pem" shared
cc -std=c11 -Wall -Wextra -Werror -I"$INC" "$ROOT/crates/quic-capi/tests/c/reset_at.c" \
   -L"$LIBDIR" -lquicst -Wl,-rpath,"$LIBDIR" -o "$WORK/reset_at"
"$WORK/reset_at" "$WORK/cert.pem" "$WORK/key.pem"
cc -std=c11 -Wall -Wextra -Werror -I"$INC" "$ROOT/crates/quic-capi/tests/c/preferred.c" \
   -L"$LIBDIR" -lquicst -Wl,-rpath,"$LIBDIR" -o "$WORK/preferred"
"$WORK/preferred" "$WORK/cert.pem" "$WORK/key.pem"
cc -std=c11 -Wall -Wextra -Werror -pthread -I"$INC" "$ROOT/crates/quic-capi/tests/c/group.c" \
   -L"$LIBDIR" -lquicst -Wl,-rpath,"$LIBDIR" -o "$WORK/group"
"$WORK/group" "$WORK/cert.pem" "$WORK/key.pem"
cc -std=c11 -Wall -Wextra -Werror -I"$INC" "$ROOT/crates/quic-capi/tests/c/shared.c" \
   -L"$LIBDIR" -lquicst -Wl,-rpath,"$LIBDIR" -o "$WORK/shared"
"$WORK/shared" "$WORK/cert.pem" "$WORK/key.pem"
cc -std=c11 -Wall -Wextra -Werror -I"$INC" "$ROOT/crates/quic-capi/tests/c/wt.c" \
   -L"$LIBDIR" -lquicst -Wl,-rpath,"$LIBDIR" -o "$WORK/wt"
"$WORK/wt" "$WORK/cert.pem" "$WORK/key.pem"
cc -std=c11 -Wall -Wextra -Werror -I"$INC" "$ROOT/crates/quic-capi/tests/c/multipath.c" \
   -L"$LIBDIR" -lquicst -Wl,-rpath,"$LIBDIR" -o "$WORK/multipath"
"$WORK/multipath" "$WORK/cert.pem" "$WORK/key.pem"
printf '#include "quicst.h"\nint main(void){qs_config c; qs_config_default(&c); return 0;}\n' > "$WORK/h.cpp"
c++ -std=c++17 -Wall -Wextra -Werror -fsyntax-only -I"$INC" "$WORK/h.cpp"
echo "header ok as C11 and C++17"
