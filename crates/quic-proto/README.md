# quicst-proto

The quicst QUIC engine: a sans-I/O connection state machine. It takes datagrams and the time as input and writes packets into buffers you provide; sockets, threads and timers are yours (or use `quicst-driver`). With `Config::max_paths` above 1 a connection can keep a second network path standing by and move to it when the first fails (RFC 10069).

Part of [quicst](https://github.com/mondain/quicst), a QUIC library for Media over QUIC software. The API may change between minor versions before 1.0.

**Know before you deploy it:** It has not had an independent security audit. Its cryptography comes from [rind](https://github.com/kixel-ai/rind), which is below 1.0, was written with AI coding agents, has had no third-party audit and is not FIPS 140-3 validated.

MIT licence.
