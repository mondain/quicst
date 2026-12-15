# quicst-capi

The C API of quicst. The library it builds is `quicst` (`libquicst.so`, `libquicst.dylib`, `quicst.dll`), and the header is `include/quicst.h`. Prebuilt libraries are attached to the GitHub releases.

Part of [quicst](https://github.com/mondain/quicst), a QUIC library for Media over QUIC software. The API may change between minor versions before 1.0.

**Know before you deploy it:** It has not had an independent security audit. Its cryptography comes from [rind](https://github.com/kixel-ai/rind), which is below 1.0, was written with AI coding agents, has had no third-party audit and is not FIPS 140-3 validated.

MIT licence.
