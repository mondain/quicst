# quicst

A small QUIC v1 library written in Rust from the RFCs, meant as an additional transport option for Media over QUIC software.

```sh
cargo add quicst                              # the engine and a blocking UDP driver
cargo add quicst --features wt                # plus WebTransport
cargo add quicst --no-default-features        # the engine alone; you do the I/O
```

`quicst::proto` is the sans-I/O engine, `quicst::driver` and `quicst::udp` the UDP side, and `quicst::wt` WebTransport over HTTP/3. Each is also published on its own as `quicst-proto`, `quicst-driver`, `quicst-udp` and `quicst-wt`. The source, documentation and C and Java bindings are at [github.com/mondain/quicst](https://github.com/mondain/quicst). The API may change between minor versions before 1.0.

**Know before you deploy it:** It has not had an independent security audit. Its cryptography comes from [rind](https://github.com/kixel-ai/rind), which is below 1.0, was written with AI coding agents, has had no third-party audit and is not FIPS 140-3 validated.

MIT licence.
