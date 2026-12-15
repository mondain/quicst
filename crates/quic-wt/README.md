# quicst-wt

WebTransport over HTTP/3 (drafts 02, 16 and 17) on the quicst engine, sans-I/O. It is not a general HTTP/3 stack. Parts are ported from other projects; see `NOTICE`.

Part of [quicst](https://github.com/mondain/quicst), a QUIC library for Media over QUIC software. The API may change between minor versions before 1.0.

**Know before you deploy it:** It has not had an independent security audit. Its cryptography comes from [rind](https://github.com/kixel-ai/rind), which is below 1.0, was written with AI coding agents, has had no third-party audit and is not FIPS 140-3 validated.

MIT licence.
