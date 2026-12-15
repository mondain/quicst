# quicst-udp

Batched UDP I/O for QUIC: Linux GSO and GRO, `sendmmsg`, `recvmmsg` and `SO_REUSEPORT` groups, with a standard-library fallback elsewhere. This is the one crate of the engine that uses `unsafe`.

Part of [quicst](https://github.com/mondain/quicst), a QUIC library for Media over QUIC software. The API may change between minor versions before 1.0.

**Know before you deploy it:** It has not had an independent security audit.

MIT licence.
