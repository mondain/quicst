# quicst-capi

The C API of quicst, as a Rust library; the header is `include/quicst.h`. To get the C library (`libquicst.so`, `libquicst.dylib`, `quicst.dll`), take a prebuilt one from the GitHub releases or build `cargo build --release -p quicst-clib` in the repository. Rust applications want the `quicst` crate instead. `qs_path_open` and the other `qs_path_*` calls control several network paths (RFC 10069).

Part of [quicst](https://github.com/mondain/quicst), a QUIC library for Media over QUIC software. The API may change between minor versions before 1.0.

**Know before you deploy it:** It has not had an independent security audit. Its cryptography comes from [rind](https://github.com/kixel-ai/rind), which is below 1.0, was written with AI coding agents, has had no third-party audit and is not FIPS 140-3 validated.

MIT licence.
