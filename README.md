# quicst - a sans-I/O QUIC library for MoQ relays and publishers

<p align="center">
  <img src="assets/logo.png" alt="Project Logo" width="450">
</p>

quicst is a small QUIC v1 library written in Rust from the RFCs, with a C API and a Java (JNI) binding. It is meant as an additional transport option for Media over QUIC software, next to stacks such as picoquic and msquic.

## Status

Version 0.5.1 (`docs/CHANGELOG.txt`). The API may change between minor versions (see Versioning and releases), and the code has not had an independent security review.

- Interoperates with unmodified picoquic, msquic and kuic in both directions on the QUIC performance protocol (`tools/interop.sh`, 49 cases, including Retry, migration, key updates and, with picoquic, multipath).
- Carries MoQ traffic between moqxr, libmoq and the red5 MoQ relay (see libmoq and moqxr integration).
- Benchmarked against picoquic, msquic, kuic, mvfstr and imquic on one host over loopback (imquic, a layer on picoquic, only through an echo workload, since it does not speak the perf protocol); results, method and caveats are in `docs/BENCHMARKS.md`, with one page per run under `docs/benchmarks/`.
- The parsers, the handshake and established connections are fuzzed with `cargo fuzz` (`fuzz/`; nightly Rust). The C API and JNI entry points are not.
- Linux is the supported platform. macOS and Windows use a portable UDP fallback; their libraries build but have not been run.

Implemented: TLS 1.3 through rustls (optional hybrid post-quantum key exchange), streams and datagrams with flow control, loss recovery with NewReno, CUBIC or BBR, pacing, ECN, path MTU discovery, key updates, connection migration and preferred address, Retry, Version Negotiation and Stateless Reset, session resumption, 0-RTT and NEW_TOKEN, reliable stream reset (a draft extension), multipath with one path in use and others standing by (see Several network paths), and WebTransport over HTTP/3 (see WebTransport).

Not implemented: a general HTTP/3 server or client, qlog, client certificates, post-quantum signatures.

Known limits:

- Throughput has not been measured on a network interface or with impaired links; only the multipath failover time has, on virtual links.
- Multipath does not add up the bandwidth of several links, and has not been tried on real Wi-Fi and cellular.
- 0-RTT and preferred address have not been tested against other stacks, and reliable reset has not been proven against one.
- Session tickets are per worker unless a shared ticket key is set.

## WebTransport

quicst carries WebTransport over HTTP/3, as a server and a client, in Rust (`crates/quic-wt`), C and Java. It exists for MoQ: browsers and native clients reaching a relay on quicst. It is not a general HTTP/3 stack.

| Side | Drafts of WebTransport over HTTP/3 |
|---|---|
| Server | 02 (what Chrome and Firefox speak), 16, 17 |
| Client | 16, 17 |

- C: set `qs_config.enable_webtransport` and list `h3` in `alpn`; each session raises `QS_EV_WT_REQUEST`, answered with `qs_wt_accept` or `qs_wt_reject`. A client calls `qs_wt_connect`. Streams and datagrams then use the usual `qs_*` calls.
- Java (JNI): on when the ALPN list has `h3`; `QuicstServer.configureWebTransportNative(acceptedPaths, allowedOrigins)`.
- One session per connection; no 0-RTT, WebTransport flow control, QPACK dynamic table or HTTP/2.
- Tested: headless Chrome 159 and Firefox 162 (connect, stream, datagram, close; 20 of 20 each) and playback from a relay; `web-transport-quinn` as a client of our server (`interop/wt`); picoquic's WebTransport as client and server (draft-16). Draft-17 is tested only against ourselves: no other stack here offers it. Server-to-browser datagrams and data read by a browser on a bidirectional stream have not been exercised.

## Several network paths

A connection can keep a second path open, over another interface or address, and move to it when the first stops delivering (multipath QUIC, RFC 10069). It is meant for publishers on Wi-Fi with cellular behind it, and for relays joined by two links. One path carries the data; the others stand by.

```rust
let mut cfg = Config::default();
cfg.max_paths = 2;                                      // on both sides; the default, 1, is off
let mut driver = Driver::bind_on("0.0.0.0:0".parse()?, Some("wlan0"))?;
// ... connect; once the connection is confirmed:
let local = driver.add_path_socket("0.0.0.0:0".parse()?, Some("wwan0"))?;
conn.open_path(now, Some(local), None, true)?;          // true: a backup
```

In C: `qs_config.max_paths`, `qs_bind_interface` and the `qs_path_*` calls. In Java: see `crates/quic-jni/README.md`. Applications with their own sockets pass each datagram's local address to the engine and send from the one it names.

- **Mark cellular as a backup.** Traffic goes back from a backup to an unmarked path once that works again. Between two unmarked paths it stays where it is, so after a Wi-Fi outage it would stay on cellular.
- **Tie each socket to an interface or a specific address**, the first one too. From a wildcard address the system may send both paths through one interface.
- A path that goes silent is left after about one probe timeout. If the system tells you sooner that a link is gone, say so with `path_down`. A failed path is tested again and used once it has been stable for a second, or longer if it fails repeatedly.
- Only a client opens paths; either side can close one, mark one as a backup or report one down.

Limits: the peer must support RFC 10069 (picoquic does; no browser is known to, so WebTransport clients see no change). An address-validation token covers one address, so a client that comes back on its other address may get a Retry. If a relay's own interface fails, the client needs a second address of that relay to open a path to, and the relay must answer from it. Measured failover times are in `docs/benchmarks/2026-12-30-multipath-failover.md`.

## Quick start

```bash
cargo test --workspace                 # build and test (Rust 1.91 or newer)
cargo build --release -p quicst-clib     # C library: target/release/libquicst.{so,a}
cargo build --release -p quicst-jni      # Java library: target/release/libquicst_jni.so
tools/capi-test.sh                     # C client and server smoke test
```

The C header is `crates/quic-capi/include/quicst.h`.

The C library is `quicst`, built by the `quicst-clib` package from the code in `quicst-capi` (link with `-lquicst`). Its files by platform:

| Platform | C library | Java (JNI) library |
|---|---|---|
| Linux | `libquicst.so` (static: `libquicst.a`) | `libquicst_jni.so` |
| macOS | `libquicst.dylib` (static: `libquicst.a`) | `libquicst_jni.dylib` |
| Windows | `quicst.dll`, linked through `quicst.lib` | `quicst_jni.dll` |

Up to 0.2.1 the C library was `libquic_capi` / `quic_capi`. On Windows, a source build leaves the import library as `target/release/quicst.dll.lib` (its `quicst.lib` is the static library); the release packages ship the import library as `quicst.lib`.

## Architecture

```text
 moqxr, libmoq (C/C++)        red5 MoQ relay (Java)        Rust applications
          |                            |                           |
      quicst-capi <--------------- quicst-jni                      |
          |                                                        |
          +--------------------------+-----------------------------+
                                     |
          quicst-driver + quicst-udp   (optional; or bring your own I/O)
                                     |
          quicst-proto             (the engine: no I/O, no clock)
                                     |
          quicst-wire    quicst-crypto    quicst-recovery
```

The engine takes datagrams and the current time as input and writes packets into buffers the caller provides. Sockets, threads and timers live in separate layers, so an application with its own event loop can drive the engine directly (ADR-0002).

## Approach

The engine is written from the RFCs and drafts, layered and kept as small as possible. Other stacks serve as running peers and test references; porting a small piece from one is allowed with attribution (`docs/PROVENANCE.md`, ADR-0003). `docs/DESIGN_SURVEY.md` records what was borrowed as an idea from each and what was avoided, and `docs/FEATURE_MATRIX.md` compares them. kuic ([moq-dev/moq `rs/kuic`](https://github.com/moq-dev/moq/tree/main/rs/kuic)) is used by the test harness and benchmark tool only, and is not linked into the libraries.

## What is in the repo

Rust applications depend on the `quicst` crate (`crates/quicst`), which gathers the engine, the UDP driver (on by default) and WebTransport (feature `wt`).

The packages are named `quicst` and `quicst-*`; the directories of the latter are `crates/quic-*`. The library packages are on [crates.io](https://crates.io/crates/quicst) since 0.5.0 (`cargo add quicst`; `docs/RELEASING.txt`, section 9). The C API code is the package `quicst-capi`; the package `quicst-clib` builds it into the library `quicst`, and `quicst-jni` builds the Java one.

- `crates/quic-wire` : our own `no_std`, dependency-free, `forbid(unsafe_code)` wire codec written from RFC 9000/9221 (varints, packet numbers, headers, frames, transport parameters), with RFC test vectors and never-panics tests.
- `crates/quic-crypto` : packet protection from RFC 9001 on `rind`: Initial secrets, AEAD seal/open in place, header protection, key update, Retry integrity tag, with RFC test vectors. Key-exchange agnostic, so hybrid post-quantum TLS groups need no change here (see ADR-0003).
- `crates/quic-udp` : batched UDP I/O (Linux GSO/GRO, one syscall per burst), the only crate of the engine stack with `unsafe` (the C API and JNI crates need it too, for the FFI boundary).
- `crates/quic-proto` : the sans-I/O connection engine: handshake via rustls, Initial packets protected with `quicst-crypto`, coalesced packets, ACK generation, loss recovery through `quicst-recovery`, streams with flow control and stream-count credit, datagrams, close and idle timeout. Tested over an in-memory virtual-time network with up to 30% loss. Interop-tested against unmodified picoquic, msquic and kuic in both directions (`tools/interop.sh`, 41 cases, including Retry, NAT rebinding, migration and automatic key updates); follows and starts 1-RTT key updates (on a schedule, within the AEAD limits), probes the path MTU, paces sending, issues and retires connection IDs, validates and follows peer address changes (NAT rebinding, migration) and can migrate itself, and at the endpoint level answers with Retry (optional), Version Negotiation and Stateless Reset. Our native client/server pair does about 11 Gbit/s on loopback with batched I/O, pacing, path MTU probing and 8 MiB socket buffers (see docs/BENCHMARKS.md for the full matrix and caveats). Idle-connection memory is measured against picoquic, msquic, kuic and imquic with `tools/measure-idle.sh` (see docs/BENCHMARKS.md).
- `crates/quic-driver` : blocking UDP driver for the engine (GSO/GRO batching with an adaptive batch cap, timer waits). Used by `quic-perf` and `quicst-capi`; applications with their own event loop skip it.
- `crates/quic-capi` : C API (`include/quicst.h`; built into the library by `quic-clib`) for embedding in moqxr and the Java relay (via FFM/JNI). Polling style with no callbacks: either `qs_bind` + `qs_poll` (built-in driver) or sans-I/O `qs_input`/`qs_output`/`qs_timeout_ms`/`qs_on_timeout`; connections are 64-bit ids; streams, datagrams and events as in the engine. `tools/capi-test.sh` builds it and runs a C client/server smoke test, and checks the header as C11 and C++17. Stream priorities (`qs_stream_set_priority`), keep-alive and a thread-safe waker are in. Session tickets, 0-RTT (`enable_0rtt`, `qs_conn_early_data`) and NEW_TOKEN are in. WebTransport server and client are in (see WebTransport). Gaps: no client certificates.
- `crates/quic-clib` : builds `quicst-capi` into the C library `quicst` (`libquicst.so`, `libquicst.dylib`, `quicst.dll`, plus the static library); not published to crates.io, because the name `quicst` there belongs to the Rust crate.
- `crates/quic-wt` : sans-I/O WebTransport over HTTP/3 on top of `quicst-proto`: the HTTP/3 and QPACK it needs, sessions, streams, datagrams and close. Small parts of the codec come from moq-dev's `web-transport-proto` (`docs/PROVENANCE.md`).
- `crates/quic-jni` : JNI library `libquicst_jni` that gives the red5 MoQ relay quicst as a third QUIC transport next to picoquic and quiche (`server.quic.implementation=quicst` or `MOQ_QUIC_IMPLEMENTATION=quicst`; build with the relay's `scripts/build-quicst-native-library.sh`). One network thread per server owns the endpoint; calls from other threads queue and wake it, and writes the engine cannot take yet wait in a per-stream backlog. Matches picoquic's `QuicTransportOperations`: stream/datagram I/O, reset and stop-sending, per-session keep-alive, queued bytes, send diagnostics, path-quality and congestion state with change callbacks, peer address, close, certificate reload for new connections, and a shared stateless-reset secret. Session tickets and 0-RTT follow the relay settings (`server.enable.0rtt`; the shared ticket key resumes sessions across nodes but, as the TLS library enforces, not with 0-RTT). Outbound relay-to-relay peering (`relay.upstream.*`) dials through quicst too (`QuicstClient`); moq-lite (`moql://`) peering dials through quicst too; `https://` Lite peers still need picoquic. With `h3` in the ALPN list the same port also serves WebTransport sessions. Not available: qlog/binlog output.
- `examples/echo_bench.c` + `tools/echo-bench.sh` : an echo server and client on the C API, run against quicst and imquic for the echo benchmark in `docs/BENCHMARKS.md`.
- `examples/moqt_probe.cpp` + `tools/moqt-probe.sh` : spike for the moqxr/relay use case. A C++ client built against `quicst.h` connects over raw QUIC to an unmodified imquic MoQ relay, negotiates ALPN `moqt-22`, opens its unidirectional control stream with a SETUP and receives the relay's SETUP on its control stream. It does no subscribe or publish.
- `crates/quic-recovery` : RFC 9002 loss detection and congestion control, `no_std`, no dependencies, clock-free: RTT estimator, per-space sent history, packet and time thresholds, PTO with backoff, persistent congestion, ECN-CE, and a `Controller` trait with NewReno (default), CUBIC (RFC 9438) and a compact BBR (v1 state machine), chosen per connection through `Config::congestion_control`, `qs_config.congestion_control` or `QUICST_CONGESTION_CONTROL=newreno|cubic|bbr` for the JNI server. Tested with RFC scenarios and a seeded lossy-link simulation (up to 30% loss, no wedging, every packet resolved exactly once).
- `crates/quic-harness` (tests only) : sans-I/O `Node` around a kuic endpoint (the caller supplies datagrams and time, and collects datagrams to send), an in-memory `Pair`, a baseline `std` UDP driver (`UdpEndpoint`) and a batched one on `kuic`'s own socket layer (`BatchedUdpEndpoint`, GSO and GRO), which the benchmarks use. Tests cover:
  - handshake in memory and over UDP on 127.0.0.1
  - a 1 MiB unidirectional stream transferred in order, byte-for-byte
  - an unreliable datagram delivered unmodified
  - a negative test: a client that trusts a different certificate must fail the handshake
- `crates/quic-perf` : the QUIC performance protocol (draft-banks-quic-performance, ALPN `perf`, batch streams) as a server and client state machine over `Node`, plus a `quic-perf` CLI. Verified to interoperate with picoquic's quicperf (both directions) and with msquic's `secnetperf` server. See `docs/BENCHMARKS.md`.
- `docs/` : feature matrix, ADRs, the benchmark index (`BENCHMARKS.md`) and its dated pages (`benchmarks/`), provenance and licensing notes.
- `tools/fetch-upstreams.sh` : clones upstream snapshots into the ignored `.upstream/` for comparison. It does not copy code.

`Cargo.lock` is committed and pins every dependency.

## License

MIT (see `LICENSE`). Dependencies keep their own licenses: `THIRD-PARTY-LICENSES.txt` has the notices for everything linked into the libraries (regenerate with `tools/third-party-licenses.sh`). Ship both files with any binary. Read `docs/LICENSING.md` before importing upstream source. Vulnerability reports: see `SECURITY.md`.

## libmoq and moqxr integration

quicst is a selectable QUIC backend in the red5 MoQ relay, moqxr and libmoq (`moq5`); picoquic stays the default. The integration code belongs to those projects. As of 2026-12-22:

| Project | State |
|---|---|
| red5 MoQ relay | merged; the 0.4.0 package names are in an open pull request (red5-moq-relay#46) |
| moqxr, its own publisher (`-DOPENMOQ_ENABLE_QUICST=ON`, `--quic-stack quicst`) | merged, including the library name `quicst` ([openmoq/moqxr#194](https://github.com/openmoq/moqxr/pull/194)) |
| libmoq (moq5) | [openmoq/moq5#87](https://github.com/openmoq/moq5/pull/87) was closed on purpose; a new pull request follows once quicst has settled |
| moqxr through libmoq (`--libmoq-backend quicst`) | open: [openmoq/moqxr#191](https://github.com/openmoq/moqxr/pull/191) |

- libmoq: `adapters/quicst` is a managed facade over `quicst-capi`: a client (one network thread) and a polled server (`moq_quicst_listener_t`: `accept()`/`wait()`, one connection object per accepted client, version from the ALPN). Build with `-DMOQ_BUILD_QUICST_MANAGED=ON -DMOQ_QUICST_ROOT=<this checkout>`; select with `moq_endpoint_cfg_t.backend = MOQ_TRANSPORT_BACKEND_QUICST` (raw QUIC or WebTransport, exact single version). AUTO never resolves to it. Tests: `quicst_listener` (two clients against the listener) and `endpoint_quicst_smoke` (a quicst client against an MsQuic server, a real MoQ SETUP/SUBSCRIBE/object loop).
- moqxr: `-DOPENMOQ_LIBMOQ_ENABLE_QUICST=ON -DOPENMOQ_QUICST_ROOT=<this checkout>` with `OPENMOQ_USE_LIBMOQ_PUBLISHER=ON`, then `--libmoq-backend quicst`. With `-DOPENMOQ_ENABLE_PICOQUIC=OFF` moqxr builds with no picoquic at all (only the libmoq route is usable then). Verified end to end through the moqx relay on draft 16: a moqxr publisher and a libmoq receiver, both on quicst, delivered the catalog and 142 of 143 media objects (imquic accepted SETUP and the announce, but its catalog flow did not reach the receiver).
- The facade reports per-stream commit and close, resets reliably when the peer supports RESET_STREAM_AT, schedules streams by send-queue state (`CAP_STREAM_DRAINED`) and answers `moq_quicst_managed_poll_flush()` (nothing local left unacknowledged). Gaps: the listener has no WebTransport, and the service endpoint (`moq_endpoint`) is client-only, so the listener is reachable only through the adapter API.
- Java relay: verified with `QuicstUnifiedMoqServer` serving a moqxr publisher and a libmoq receiver, both on quicst, on draft 16: the catalog and all 143 media objects were delivered. Repeated after the stream-drain work with `--paced --loop` on the publisher (six runs, a fresh relay each, drain capability on and off): the receiver counted 603 CMAF objects every time. A plain run without `--paced` is a race between the receiver's subscription and a two-second file, so its count varies.
- Native libraries for the relay and other embedders: `.github/workflows/native.yml` builds `libquicst_jni` and the C library `libquicst` per platform (by default Linux x86_64 and arm64 only, in an Ubuntu 22.04 container so they need glibc 2.34 at most; macOS and Windows build only on demand, from a manual run with the `platforms` input set to `macos`, `windows`, `linux+macos` or `all`, and a failure there does not fail the run because they use the portable UDP fallback and have not been run) and uploads them as artifacts laid out as `native/<os>-<arch>/<file>`, plus one merged artifact `quicst-native-all`. Each platform is built twice, the default and the post-quantum variant (staged under `native/<os>-<arch>-pq/`; see Post-quantum TLS below), and on Linux the C test runs against each. Nothing is committed. In the relay, `mvn -Pquicst package` builds the library with cargo and bundles it into the jar, and `mvn -Pquicst -Dquicst.build.skip=true package` bundles libraries already staged under `quicst-jni/build/native` (for example an unpacked CI artifact). `tools/relay-integration.sh` builds this checkout, a C client (`examples/jni_echo_client.cpp`) and the library, and runs the relay's `QuicstServerIntegrationTest` (stream and datagram echo, session details, certificate reload, shutdown with a live session) against them.

## Post-quantum TLS

All cryptography is [rind](https://github.com/kixel-ai/rind), a pure-Rust library (through `rind-rustls` for TLS), so building needs rustc and a linker: no C compiler or cmake. **Know before you deploy it:** rind is below 1.0, was written with AI coding agents, has had no third-party audit and is not FIPS 140-3 validated (its own documentation says so). There is no FIPS option. AES-128-GCM is preferred (ChaCha20-Poly1305 on a CPU without AES instructions); all three TLS 1.3 suites are offered. The default build offers the classical key exchange groups only: X25519 and secp256r1 (a peer that accepts only secp384r1 cannot connect to it). Build with the cargo feature `post-quantum` (for the C and Java libraries: `cargo build --release -p quicst-clib --features post-quantum`, or `-p quicst-jni`) to offer the hybrid group X25519MLKEM768 first; the handshake falls back to a classical group when the peer lacks it. The ClientHello then spans two Initial packets and the server flight is larger; the engine handles both (tested with loss). `qs_tls_provider()` reports `rind` or `rind+mlkem`, and `qs_conn_kx_group()` the group a connection used. Cost (in-process, release, both ends, one handshake incl. signatures): the default build about 0.26 ms, the post-quantum build with X25519 alone about 0.26 ms, with X25519MLKEM768 about 0.31 ms, one more datagram each way. Run `cargo test -p quicst-proto --features post-quantum --release --test post_quantum -- --ignored --nocapture` to reproduce the post-quantum build's figures, and `--test handshake_cost` without the feature for the default build. Certificates and signatures stay classical (no ML-DSA yet). Among the peers tested, only kuic negotiates the hybrid group; the picoquic and msquic builds used here fall back to a classical one.

## Versioning and releases

One SemVer version for the whole workspace; before 1.0 a MINOR bump is the breaking-change number. The C header and the JNI contract are the public surfaces. The policy, the C ABI rules and the release steps are in `docs/RELEASING.txt`; `tools/release-check.sh <version>` is the gate (versions agree, fmt, clippy and tests for both TLS variants on stable and the minimum Rust version, the C test, and the interop matrix when given the peer binaries).

## Many workers: SO_REUSEPORT

On Linux, `qs_bind_group(eps, n, addr)` (C), `Driver::bind_group` (Rust) or `quic_udp::bind_group` bind `n` sockets to one address, one per worker thread. A classic BPF program steers each short header packet to the worker named by the first byte of its destination connection ID, and each worker issues connection IDs that start with its own index (`Config::cid_shard`, set for you by `qs_bind_group`). A connection therefore stays on its worker even when the client changes address. Long header packets use the kernel's 4-tuple hash. For callers that create workers one at a time, `qs_bind_reuseport(ep, addr, index, count)` binds member `index` (create 0, 1, ... in order, same port). The relay exposes it as `QuicstServer.setWorker(index, count)` before each `createServer`, and moq5 as `worker_index` / `worker_count` in `moq_quicst_listener_cfg_t`.

`sendmmsg` batching of the datagrams of one pass to many peers is opt-in (`qs_config.send_many`, `Driver::set_send_many`, or `QUIC_SENDMMSG=1`); on loopback it saved about 8%, so it is off by default. `recvmmsg` (`qs_config.recv_many`, `Driver::set_recv_many`, or `QUIC_RECVMMSG=1`) saved about 21% of receive time with 64 senders, also off by default until measured on a NIC. One buffer can be queued on many streams without copying it: `Connection::stream_write_shared` with a `SharedBytes` in Rust; `qs_buf_new` (copies once) or `qs_buf_wrap` (no copy, release callback) with `qs_stream_write_shared` in C; `createSharedBuffer` and `sendStreamShared` on the Java `QuicstServer`; and in moq5 the quicst adapter passes payloads of 4 KiB and up by reference. The buffer is let go once the bytes are acknowledged, or at once when the stream is reset or the connection closes. `tools/fanout.sh` loads each stack with many clients and reports server CPU per GB; see `docs/BENCHMARKS.md`. The relay runs N workers with `-Dquicst.workers=N` (or `QUICST_WORKERS`, or `server.quicst.workers`).
