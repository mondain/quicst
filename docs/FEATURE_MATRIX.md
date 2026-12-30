# Feature matrix

Last updated 2026-12-15, for quicst 0.4.0; the multipath row 2026-12-30. The sections up to the upstream audit are what quicst (our own engine, `crates/quic-proto` and friends) does today. The sections after it are the upstream audit from 2026-12-11 that the project started from, with its last column rewritten to say what happened.

Claims are source-verified or covered by a named test; "not audited" means we did not look at that stack. Measured numbers live in `docs/BENCHMARKS.md` and carry its caveats (single shared host, wide error bars).

## quicst today

| Capability | quicst | kuic | mvfstr | Evidence or note |
|---|---|---|---|---|
| Sans-I/O QUIC v1 core | Yes, written from the RFCs; core forbids `unsafe` | Yes | Yes | kuic is now only a test oracle and perf peer, never in the shipped libraries |
| TLS 1.3 | rustls; rind | rustls (rind) | aws-lc-rs or ring | |
| Post-quantum key exchange | X25519MLKEM768 in the `post-quantum` build; see the next section | X25519MLKEM768 (negotiated with quicst, both directions) | not audited | |
| Congestion control | NewReno (default), CUBIC, BBR (v1 state machine, ack-rate bandwidth estimate) | BBR3, CUBIC, GCC, SCReAM | BBR, CUBIC, NewReno | Choice per endpoint (`congestion_control`); benchmarks/2026-12-11-feature-checks.md "Congestion control choices". BBR on a real lossy link is unverified |
| Pacing | Token bucket, `2 x cwnd / srtt` | yes | yes | Needed once GSO bursts were on |
| GCC / SCReAM (real-time media) | No | Yes | No | |
| Multipath (RFC 10069) | Failover: one path in use, up to seven standing by; off by default. No use of several paths at once | Negotiated, only path 0 runs (0.1.2, the version we test with, does not offer it to us) | not documented | `quic-proto/tests/failover.rs`; interop with picoquic (draft 20) both ways; benchmarks/2026-12-30-multipath-failover.md |
| Stream priority | Per-stream key (lower first), round robin within a key | Send groups, deficit round robin | Urgency + incremental | `qs_stream_set_priority`; moq5 bridge schedules by it |
| DATAGRAM (RFC 9221) | Yes | Yes | Yes | |
| Per-stream reports | Drained (send queue empty, opt-in), committed (all bytes and FIN acked), closed; `send_flushed` | not audited | not audited | `quic-proto/tests/stream_events.rs` |
| Reliable stream reset | Yes, draft-ietf-quic-reliable-stream-reset (`RESET_STREAM_AT`, both the 0x1d and draft-07 parameters), plain reset when the peer lacks it | not audited | not audited | `tests/reliable_reset.rs`, C test `reset_at.c`. Untested against another stack: none in this tree speaks the draft |
| UDP GSO / GRO | Yes (`quic-udp`, up to 54 datagrams per syscall) | Yes | Yes | About 4x on loopback: native pair 11.7 Gbit/s with GSO against 2.6 without (benchmarks/2026-12-15-full-rerun-0.4.0.md) |
| `sendmmsg` / `recvmmsg` | `sendmmsg` implemented, opt-in (`Driver::set_send_many`, `QUIC_SENDMMSG=1`, C `qs_config.send_many`); `recvmmsg` implemented, opt-in (`Driver::set_recv_many`, `QUIC_RECVMMSG=1`, C `qs_config.recv_many`); `recvmsg` with GRO by default | `recvmmsg` | both | Loopback: `sendmmsg` fan-out about 8% less time per datagram, `recvmmsg` fan-in about 21% on the receive side; both off by default until measured on a NIC (ADR-0002) |
| io_uring driver | No | Yes (`moq-uring`) | No | |
| SO_REUSEPORT worker steering | Yes (Linux): `quic_udp::bind_group`, `Driver::bind_group`, C `qs_bind_group`; CID-sharded classic BPF, `Config::cid_shard` | Yes | Yes | One endpoint per worker thread. The relay starts N workers with `-Dquicst.workers=N`, `QUICST_WORKERS` or `server.quicst.workers`. Also member by member: C `qs_bind_reuseport`, JNI `QuicstServer.setWorker`, moq5 `moq_quicst_listener_cfg_t.worker_index/worker_count` (one server or listener per worker) |
| Retry, Version Negotiation, stateless reset | Yes | not audited | not audited | benchmarks/2026-12-11-feature-checks.md "Stateless responses" |
| Key update | Yes, scheduled by AEAD limits and on request | Yes | not audited | Interop-tested with a client that updates every 200 and every 500 packets |
| 0-RTT, session tickets, NEW_TOKEN | Yes; 0-RTT opt-in (replayable). 0-RTT is refused under a shared stateless ticket key (rustls) | Disabled by design | Limited | benchmarks/2026-12-11-feature-checks.md "Resumption, 0-RTT and NEW_TOKEN". Not tested against picoquic or msquic 0-RTT |
| PMTU discovery | Yes, probing to a configurable ceiling, with black-hole detection | Yes | Yes, no black-hole detection | |
| ECN | Yes, marks ECT(0), validates feedback | Classic ECN for BBR3 | Not marked | Not tested against a real CE-marking bottleneck |
| Connection migration | Passive, client-initiated, and server preferred address | not documented | Passive server side only | Preferred address also tested over real sockets (`tests/c/preferred.c`) and in the relay |
| QUIC v2 | No | No | No | Not planned |
| Fuzzing | `cargo-fuzz`: wire frames and headers, endpoint datagrams, handshake-stage frames, established connections; plus stable mutation tests | Fuzz targets, simulator | Virtual clock tests | 30 minutes per target on 8 cores; found one remote panic in stream reassembly, fixed. C API and JNI entry points are not fuzzed |
| qlog / event logging | No | not audited | not audited | |
| WebTransport over HTTP/3 | Server drafts 02, 16, 17; client 16, 17; one session per connection | not audited | not audited | `crates/quic-wt`; README "WebTransport". Draft-17 is tested only against ourselves |
| Platforms | Linux x86_64 and arm64 (fast path); macOS arm64 and Windows x86_64 through a portable UDP fallback | Windows, macOS, Linux | Linux only | Each release carries all four platforms, default and `-pq`, with a Windows import library. The macOS and Windows libraries have never been run, nor have the arm64 release files |
| Rust MSRV | 1.91 | 1.91 | 1.95 | |

### Post-quantum TLS

| Aspect | quicst today | Evidence or note |
|---|---|---|
| Hybrid key exchange | X25519MLKEM768, offered first, classical fallback | cargo feature `post-quantum`; `quic-proto/tests/post_quantum.rs`, including loss of the multi-packet flights |
| Default build | Classical key exchange groups only | |
| Released libraries | `-pq` variants for all four platforms, same C ABI and JNI contract | Run only on Linux x86_64 (C tests from the release files; relay quicst tests from a CI build) |
| Querying it | C: `qs_tls_provider()`, `qs_conn_kx_group()`. Java: not exposed | The C echo test asserts the group for each build |
| Negotiated with kuic | X25519MLKEM768, both directions | Measured 2026-12-12 |
| Negotiated with picoquic | X25519 (classical), both directions | picoquic has the hybrid group in its source; the build tested here did not negotiate it |
| Negotiated with msquic | secp384r1 (classical), both directions | The build tested here uses OpenSSL 3.0, which has no ML-KEM |
| Certificates and signatures | Classical only (no ML-DSA) | Authentication is not post-quantum |
| Handshake cost | about 0.31 ms against 0.26 ms for X25519 alone on rind, one more datagram each way (the default build, X25519, about 0.26 ms; measured 2026-12-15) | In-process, release, both ends (`--test post_quantum -- --ignored`) |

### Interop and performance (loopback, one shared host)

| Peer | Result |
|---|---|
| picoquic, msquic | 49-case matrix passes, both directions, including Retry, key update at 500 packets, NAT rebinding, migration and a large ClientHello (`tools/interop.sh`); rerun on 2026-12-15 at 0.4.0; it also passes with the post-quantum build, where these two peers negotiate a classical group |
| kuic | Passes as client and server (Retry, key update) |
| Bulk transfer, native pairs, 200 MB download | quicst 11.7 Gbit/s, mvfstr 11.1 (its own tperf, 5 s), kuic 10.1, msquic 9.0, picoquic 6.5, with GSO and 8 MiB socket buffers (benchmarks/2026-12-15-full-rerun-0.4.0.md). imquic cannot run this protocol; in an echo workload quicst does 5.9 Gbit/s on one connection and imquic 1.0 |
| Idle memory per stream | quicst about 548 bytes, picoquic 548, imquic 579, kuic 714, msquic 5,303 (2026-12-15) |

### Integration surface

| Surface | What exists | Not done |
|---|---|---|
| C API (`quic-capi`, `quicst.h`) | Polling, no callbacks, C11 and C++17 header, struct_size rule, built-in UDP driver, thread-safe waker, tickets and 0-RTT, preferred address, reliable reset, stream reports, flush query, TLS provider and key-exchange group queries | A header-compatibility check in CI |
| JNI (`quic-jni`) and the red5 relay | Third QUIC transport next to picoquic and quiche: server, outbound client, relay peering, moq-lite-06 (moql://) peering, certificate reload, tickets, preferred address (system property or environment variable), WebTransport sessions on the same port | https:// Lite peers are refused; relay-to-relay peering over WebTransport; qlog |
| libmoq (moq5) | Client facade and a polled server listener (`moq_quicst_listener_t`), reliable reset, commit/close reports, stream-drain scheduling, `poll_flush`, WebTransport client | The service endpoint is client-only, so the listener is reachable only through the adapter API; no TSAN or valgrind run |
| moqxr | Own publisher over quicst, raw QUIC or WebTransport (`--quic-stack quicst`); through libmoq with `--libmoq-backend quicst`; builds with no picoquic at all | The libmoq route is not merged |
| Upstream status | Merged in the red5 relay and, for its own publisher, in moqxr. Open: moqxr#191 (libmoq route), moqxr#194 and red5-moq-relay#46 (0.4.0 names). moq5#87 (libmoq) was closed on purpose and will be replaced once quicst is on crates.io | |
| End to end | moqxr publisher, Java relay on quicst, libmoq receiver, draft 16: 603 objects received in every one of six runs. Fan-out: 256 subscribers at once on draft 22, 160 on drafts 18 and 22; the same publisher against a picoquic relay served 160 | Other relays only partly (imquic accepted SETUP and the announce but its catalog flow did not reach the receiver). Not run with the post-quantum libraries |

## Upstream audit (2026-12-11)

Audited against source, not only READMEs:

- moq-dev/moq `ec26aece6785b340828e5ba715babcf2ebf4c2ff` (`rs/kuic`, `rs/kuic-sock`, `rs/kongest`, `rs/moq-uring`)
- meta/mvfst `b7beca1cdbdae298ed83ea2e937ee9387141204a` (`mvfstr`)
- crates.io: `kuic 0.1.2`, `kuic-sock 0.1.1`, `kongest 0.1.2` (a scratch crate depending on all three passes `cargo check`; `mvfstr_*` is not published)

Claims below are documented or source-verified capabilities, not measured benchmarks.

| Capability | kuic | mvfstr | What quicst did |
|---|---|---|---|
| Sans-I/O QUIC v1 | Yes (hard fork of quinn-proto) | Yes, native core | Wrote our own core; kuic is the test oracle |
| Rustls TLS 1.3 | Yes (rind-backed provider) | Yes (aws-lc-rs or ring) | Kept (rustls; no custom crypto) |
| BBR3 | `kongest`, default | Yes (mvfst behaviour) | Own BBR (v1 state machine); compared in BENCHMARKS |
| CUBIC | `kongest` | Yes (RFC 9438) | Implemented |
| NewReno | **No** (kongest has bbr3, cubic, gcc, scream, unlimited) | Yes | Implemented (default), for interop and benchmarks |
| GCC / SCReAMv2 | `kongest` | No | Not implemented |
| Multipath (RFC 10069) | **Negotiated, but only path 0 runs**; limits over 1 are refused; max_paths is crate-private | Not documented | Not implemented |
| Stream scheduling | Send groups, strict group priority, deficit round robin, `i64` stream priority | Urgency + incremental (RFC 9218 style) | Own per-stream priority; `quic-scheduler` removed |
| DATAGRAM (RFC 9221) | Yes, scheduled with streams by priority | Yes, off unless configured | Implemented |
| In-place packet build | `poll_transmit` writes into a caller `Vec<u8>`; zero-copy TX pool contract is planned upstream (`quest/m4/relay-fast-path/quic-engine.md`) | Builds and seals in a UDP backend buffer, no allocation | Own build path; not benchmarked against this contract |
| `recvmmsg` | Yes (`kuic-sock`) | Yes | Implemented, opt-in; about 21% on the receive side of a loopback fan-in |
| `sendmmsg` | **Not found** in `kuic-sock` (uses `sendmsg` + GSO) | Yes | Implemented, opt-in; about 8% on a loopback fan-out, GSO bursts carry most of the gain |
| UDP GSO / GRO | Yes (`kuic-sock::udp`, fork of quinn-udp) | Yes | Have (see the table above) |
| io_uring driver | Yes (`moq-uring`) | No | Not done |
| SO_REUSEPORT worker steering | Yes (CID-sharded classic BPF, handoff between generations) | Yes (reuseport program) | Implemented (CID-sharded classic BPF, Linux); no handoff between generations |
| 0-RTT | Disabled by design | Limited | Implemented, opt-in |
| PMTU discovery | Yes (`connection/mtud.rs`) | Yes (probe by bisection up to `max_mtu`, default 1452; no black-hole detection yet) | Have (see the table above) |
| ECN | Classic ECN for BBR3 | Not marked ECN-capable | Have (see the table above) |
| QUIC v2 | No (v1 only) | No | Not planned |
| Client-initiated migration | Not documented | **No** (passive server-side only) | Have (`quic-proto`: connection ID pool, path validation, passive and client-initiated migration; see BENCHMARKS) |
| Fuzz / simulation | Fuzz targets, seeded simulator (`kio`), benches with instruction counts | Sans-I/O virtual clock tests | Own `cargo-fuzz` targets and mutation tests, virtual clock tests; kuic's targets not reused |
| Windows / macOS | Yes via `kuic-sock` | **Linux only** | Portable fallback plus Linux fast path, as planned |
| Rust MSRV | 1.91 | 1.95 | Project MSRV is 1.91 |

## Reference stacks to compare (audit pending)

Not yet source-audited for this matrix. Only facts confirmed in the local checkouts are listed.

| Stack | Perf tool in tree | Notes |
|---|---|---|
| msquic | `src/perf` (`secnetperf`), implements draft-banks-quic-performance | `-cc:<cubic,bbr>`, `-exec:<lowlat,maxtput,...>`; our interop and throughput peer |
| picoquic | quicperf (`picoquictest/quicperf_test.c`, `picoquicfirst/picoquicdemo.c`) | Current moqxr and red5-moq-relay backend; our interop and throughput peer |
| quiche | not checked | Current red5-moq-relay JNI backend |
| imquic | no perf protocol; `imquic-echo-server` is what we drive | C, GLib; at `6836173` (0.0.2 alpha). Not an independent engine: its QUIC is picoquic (bundled `61fcd56ae0f0`), so it is a MoQ and WebTransport layer on picoquic. Compared by the echo benchmark and by idle memory, not by source audit: one connection 1.0 Gbit/s against quicst 5.9 (a measure of its layer, not of picoquic), many busy connections far slower, and no new connections past about 250 idle ones. Accepted a MoQ SETUP from our probe; its catalog flow did not reach libmoq |

**Caution:** feature claims are not a reason to replace a working implementation; choose per module with measured CPU/throughput/latency and compatible behavior.
