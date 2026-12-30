# Provenance ledger

Rule (ADR-0003): code is written from the RFCs and drafts. Other stacks are used as running peers and test oracles. A small port from an MIT/Apache/BSD upstream is allowed with attribution and a row below. A port without a row is a defect.

Each ported file also carries an `SPDX-License-Identifier` line and the upstream copyright notice in its header, and the notice text is added to `NOTICE`.

## Written from the specification (no upstream source consulted)

| Area | Written from |
|---|---|
| `quicst-proto` | RFC 9000 (connection, streams, flow control, ACK generation, close, idle), RFC 9001 (handshake driving, key discard), RFC 9221 (datagrams); TLS via rustls QUIC API; no upstream QUIC source consulted |
| `quicst-proto` multipath (`connection/multipath.rs`, `failover.rs`, `path.rs`) | RFC 10069. [mp-quic](https://github.com/qdeconinck/mp-quic) (Go, on a Google QUIC base) and picoquic's behaviour were looked at for ideas; no code was taken |
| `quicst-recovery` | RFC 9002 (RTT estimation, loss detection, PTO, persistent congestion, NewReno); no upstream source consulted; tested against a deterministic lossy-link simulation |
| `quicst-crypto` | RFC 9001 (secrets, AEAD nonce, header protection, key update, retry tag), RFC 8446 section 7.1 (HKDF-Expand-Label); primitives from the `rind` crate; vectors from RFC 9001 appendix A.1, A.2 and A.4; no upstream QUIC source consulted |
| `quicst-udp` | Linux `udp(7)` man page (UDP_SEGMENT, UDP_GRO), `cmsg(3)`, `sendmsg(2)`, `recvmsg(2)`; written from the kernel interface, no upstream source copied (kuic-sock and quinn-udp were not read for this crate) |
| `quicst-recovery` pacer | RFC 9002 section 7.7 (pacing); design of the token bucket is ours; mvfstr, quinn and msquic pacers were not read |
| `quicst-wire` | RFC 9000, RFC 9221 (written 2026-12-11: varint, packet numbers, CIDs, headers, frames, transport parameters; test vectors from RFC 9000 App. A and RFC 9001 App. A.2; no upstream source consulted) |
| `quicst-wt` settings, capsules, error codes | RFC 9114, RFC 9297, draft-ietf-webtrans-http3 -02/-16/-17 |

Not in the table above because no upstream is involved (written for this project, nothing copied; the only ported files are the two listed under "Ported pieces", and `grep SPDX-License-Identifier` finds only those): `quicst-driver` (blocking driver over `quicst-udp` and the engine, ADR-0002), `quicst-capi` and `quicst-clib` (the C API in `quicst.h` and the library built from it, our own design), `quicst-jni` (the JNI library, written against the interface the red5 MoQ relay's `QuicTransportOperations` defines), `quicst` (a facade that re-exports other crates), `quicst-perf` (the QUIC performance protocol, draft-banks-quic-performance, as a server and client; picoquic's quicperf and msquic's `secnetperf` are used as running peers), `examples/` and `tools/`.

The design survey (`docs/DESIGN_SURVEY.md`, 2026-12-11) read picoquic, msquic, mvfstr and kuic for ideas. It is a list of ideas, not code; the rule above still applies.

## Ported pieces

| File in this repo | Upstream project | Upstream path and commit | What was ported | Licence |
|---|---|---|---|---|
| `crates/quic-wt/src/huffman.rs` | web-transport-proto (from h3) | `rs/web-transport-proto/src/huffman.rs` at 8c43c01 (0.7.0) | Huffman decoder | MIT |
| `crates/quic-wt/src/static_table.rs` | web-transport-proto (from h3) | `rs/web-transport-proto/src/qpack.rs` at 8c43c01 (0.7.0) | QPACK static table | MIT |

## Dependencies (not ports)

Third-party crates are listed in `Cargo.lock` and keep their own licences; the notices for those linked into the shipped libraries are in `THIRD-PARTY-LICENSES.txt`. Currently the harness depends on kuic 0.1.2 (MIT OR Apache-2.0) as a backend and oracle; none of the shipped libraries link it. The TLS and crypto stack is rustls with `rind` 0.5.0 (a mix of Apache-2.0, ISC, MIT and BSD-3-Clause components; its notices are in `THIRD-PARTY-LICENSES.txt`; below 1.0, unaudited, see the README). The interop and WebTransport test peers (`interop/wt` uses `web-transport-quinn`) and the benchmark peers are run, not linked or copied: picoquic, msquic, mvfstr, kuic and imquic. imquic, which is built on picoquic, was run as a peer and its source was searched only for connection limits; nothing was taken from it.
