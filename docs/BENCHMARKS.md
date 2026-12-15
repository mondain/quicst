# Benchmark and correctness gate

Goal: compare this stack (our own engine; `kuic` core before ADR-0003) against msquic and picoquic using QUIC performance tests that already exist, so results are not self-authored workloads. mvfstr is a secondary Rust comparison.

Run all stacks on the same host, compiler/profile, packet sizes, congestion controller and network impairment settings. Record pinned commit SHAs, crate versions, OS/kernel/CPU/NIC, and CPU governor/affinity.

> Comparisons with `kuic` dated before the like-for-like section at the end of this file mixed a GSO driver (ours) with a non-GSO one (`kuic`'s). Use that section for `kuic`.

## Common harness

- **Protocol:** draft-banks-quic-performance (ALPN `perf`), client-driven. msquic implements it as `secnetperf` (`msquic/src/perf`); picoquic implements it as quicperf. This project adds a server (and client) speaking it, so one unmodified client can drive every server, and every client can drive one server.
- **Interop status:** see "Interop results" below. Batch streams interoperate across all three stacks; picoquic's media and datagram extensions are not implemented in `quic-perf`.
- **Secondary:** `mvfstr-tperf` speaks mvfst's tperf protocol; use it only for Rust-vs-Rust sanity checks, since it is a different protocol.

## Workloads

Perf-protocol scenarios:
- Bulk download/upload at 1 KiB/64 KiB/1 MiB/1 GiB (single stream and parallel streams).
- Request/response (`rstream`-style) with small payloads; handshakes per second; many concurrent connections (1/100/1000).

MoQ-shaped (custom, same on every stack that can run it):
- One publisher to N subscribers fan-out (N = 1/100/1000), small objects (~1-100 KiB), mixed priorities, application-limited media streams, datagrams at 1200 bytes.

Network conditions: RTT 1/20/80/200 ms, loss 0/0.1/1/5%, jitter, reordering, bandwidth caps (netem). Congestion control matched per run (BBR vs BBR, CUBIC vs CUBIC).

Linux I/O: single worker vs multiple workers, plain UDP vs GSO/GRO, `sendmsg` vs `sendmmsg` vs `io_uring`, busy-poll off/on.

## Metrics

- Goodput (Mbps), p50/p95/p99 latency, handshake time and handshakes/sec, requests/sec.
- CPU cycles and instructions per packet, peak RSS, allocations per packet.
- Retransmissions, delivery ratio, congestion fairness, spurious loss, idle CPU.
- Correctness: fuzz property checks, anti-amplification, transport parameter validation, corruption, key updates, QUIC Interop Runner results.

## Acceptance

- Zero regressions in interop/security/unit/fuzz tests.
- No unexplained per-packet instruction regression above 1% on unnegotiated paths, consistent with kuic's own `just bench-kuic count` gate.
- Report full tables with confidence intervals and run counts. No single-number claims.

## Interop results (2026-12-11)

`quic-perf` (this repo, kuic 0.1.2) against unmodified reference tools, on one host over 127.0.0.1. Reference tools are built with `tools/build-reference-perf.sh`. Versions: picoquic `35d827d1`, msquic `ccd6d287` (2.4.12, bundled quictls).

| Direction | Result |
|---|---|
| quic-perf client -> picoquic server (`picoquicdemo`) | 40/40 requests, exact byte counts, 0 errors |
| picoquic client (`-a perf`) -> quic-perf server | Scenarios `1000:1000000`, `*4:1000:1000000`, `*4:1000:100` complete with exact counts |
| quic-perf client -> msquic server (`secnetperf`) | 100/100 requests, exact byte counts, 0 errors |
| msquic client -> quic-perf server | Time-based bulk download and upload, 4 parallel 1 MB streams (exact sizes), request/response loop (about 37k requests/s) all complete |

These are functional results. The throughput figures printed during these runs are NOT benchmark results: both ends shared one machine, `quic-perf` uses the plain `std` UDP baseline driver with an idle sleep, and no impairment, pinning or repetition was applied.

Findings that affect later runs:

- **picoquic's `post_size` includes the 8-byte header.** A scenario with post size 0 sends a stream that is only a FIN, which is malformed per the draft. The `quic-perf` server now resets such streams (it used to wait forever); msquic's server asserts on the same input.
- **msquic's built-in self-signed certificate is X.509 v1**, which webpki rejects even in an accept-any-certificate verifier, because signature verification still parses it. The `Insecure` client trust mode therefore skips handshake signature verification as well. It is for throwaway benchmark servers only.
- **A static-linked `secnetperf` never exited** in this environment, even against itself with the README's example command. The shared-library build works; use that.
- msquic time-based scenarios send a response size of `UINT64_MAX`, which the server treats as unbounded. picoquic reserves header high words `0xFFFFFFFD` and `0xFFFFFFFE` for media and datagram extensions, which `quic-perf` resets as unsupported.

## Interop results for our own engine (2026-12-11)

`quic-perf --engine own` (this project's `quic-proto` engine, std UDP driver) against the same unmodified references, loopback. Reproduce with `tools/interop.sh` (needs `cargo build -p quicst-perf --release`). 41 of 41 cases pass (33 against picoquic and msquic, 8 against kuic; 5 of them use Retry, 5 run with automatic key updates every 500 packets):

| Direction | Cases |
|---|---|
| own client -> picoquic server | 4 (small and 1 MB responses, 1 MB uploads, 8 concurrent streams) |
| own client -> msquic server | 4 (same shapes) |
| own client -> own server | 1 |
| picoquic client -> own server | 4 scenarios, plus `-Q` (large ClientHello spanning two Initial packets) |
| msquic client -> own server | 6 (1 MB, 4 x 1 MB, 50 MB download, 50 MB upload, 2 s time-based download, repeated small streams) |
| picoquic client forced to NAT-rebind (`-f 1`), migrate to a new address (`-f 3`) and update keys (`-u 200`) mid-transfer, 20 MB each | 3 |
| Retry (`QUIC_PERF_RETRY=1` on our server, `-r` on picoquic's) | 5: our client -> picoquic and -> own, kuic, picoquic and msquic clients -> own. The server trace shows a Retry sent to each client before the connection exists. |

Bugs this found that the in-memory tests did not (both fixed, each with a regression test):

- **Coalesced Initial + Handshake datagrams.** The server's Handshake packet in the same datagram as its Initial was dropped, because TLS only ran after the whole datagram and the Handshake keys did not exist yet. The handshake then waited for a probe timeout: 1006 ms to connect to msquic instead of 3 ms. Fix: run TLS after every Initial/Handshake packet. Test: `coalesced_initial_and_handshake_packets_are_all_processed` (fails without the fix).
- **ACK only on the delayed-ACK timer.** A response sent right after receiving a request did not carry the ACK for that request, so a peer that waits for its previous stream to be acknowledged (msquic with repeated streams) stalled 25 ms per round: about 616 streams/s, versus about 62,000/s once an ACK rides on every outgoing packet that has something unacknowledged. (Single-host numbers, not benchmarks.)

As with the kuic results above, throughput figures from these runs are functional checks only.

A third bug surfaced while building the idle-connection measurement below: after about 100 connections sharing one `ClientConfig`, the server starts issuing session tickets and later clients failed with `initial_source_connection_id mismatch`. On a resumed session rustls exposes the transport parameters remembered from the earlier connection before the server's fresh ones arrive. Fix: read the peer's parameters only after the handshake completes. Test: `resumed_sessions_use_fresh_transport_parameters` (fails without the fix).

## Idle-connection memory (lightweight gate, first measurement)

> **The `kuic` figures in this section are not like for like and are superseded** by "kuic compared like for like" below: `kuic` ran here on a one-datagram-per-syscall driver, without GSO or GRO, against our batched one.

Method (`tools/measure-idle.sh`): one client (`quic-perf client --engine own --idle N`) opens N connections to each server, the server process's VmRSS is read from `/proc` before and after, and the difference is divided by N. Same client, same load, same method for every server; loopback, release builds, 1000 connections, two runs.

| Server | Bytes per idle connection (RSS delta / N) | Spread over 2 runs |
|---|---|---|
| own engine (`quic-perf server --engine own`) | about 13,900 | 13,889 to 13,967 |
| picoquic (`picoquicdemo`, perf ALPN) | about 15,800 | 15,732 to 15,847 |
| kuic (`quic-perf server --engine kuic`) | about 27,600 | 27,561 to 27,619 |
| msquic (`secnetperf`) | about 66,800 | 66,711 to 66,895 |

Read these with care:
- RSS includes allocator slack, per-thread pools and the TLS state each stack keeps (a rustls server connection is a large part of ours and kuic's figure); it is a like-for-like comparison, not the minimum size of a connection.
- The servers differ in more than the QUIC layer: msquic pre-allocates worker and partition pools, picoquic and msquic are C, and the `own` and `kuic` servers are both Rust drivers around this repo's perf logic.
- picoquic took about 15 s to accept 1000 connections against about 1.5 s for ours; that is a handshake-rate observation (likely its default anti-DoS pacing), not a tuning result.
- Idle only: no streams open, no data buffered.
- The ADR-0003 target ("lighter than all four") holds on this one metric today, and it should not be extended to other metrics until they are measured.

## Re-check after the hardening pass (2026-12-11)

> **The `kuic` figures in this section are not like for like and are superseded** by "kuic compared like for like" below: `kuic` ran here on a one-datagram-per-syscall driver, without GSO or GRO, against our batched one.

Changes measured: handshake timeout, connection and pending-handshake caps, Initial authentication before state is created, out-of-order chunk cap, receive datagram cap, replay floor, packet-number skipping for optimistic-ACK detection, extra per-connection fields. Same scripts, same host, release builds.

Throughput (`tools/throughput.sh`, 200 MB, median of 3, Mbit/s down / up): native pair **8,773 / 8,756** against 9,049 / 9,114 in the table above, 3% apart and inside the host's noise (do not read differences under about 30% as real). The other rows moved within the same noise; the full matrix is not reproduced here.

Idle connection memory (`tools/measure-idle.sh 1000 0`, two runs): own 15,716 and 15,896 B, kuic 27,852 and 27,480, picoquic 18,305 and 18,485, msquic 67,297 and 66,428. Every stack read about 2 KB higher than in the first measurement above (own 13,900, picoquic 15,800), so the host baseline moved between runs and absolute numbers are not comparable across days. Within one session the order is unchanged: own is about 14% below picoquic, about 44% below kuic, about 76% below msquic. I did not isolate how much of our own increase comes from the new fields; the one regression this pass found (a flat out-of-order chunk cap that broke Retry interop under loss recovery) was caught by `tools/interop.sh` and fixed with a cap that grows with the bytes held.

## Per-stream memory, binary size, dependency count

> **The `kuic` figures in this section are not like for like and are superseded** by "kuic compared like for like" below: `kuic` ran here on a one-datagram-per-syscall driver, without GSO or GRO, against our batched one.

Per-stream memory (`tools/measure-idle.sh 50 100 ...`: 50 connections, 100 half-written bidirectional streams on each, so 5000 idle streams; RSS delta after the streams divided by 5000; two runs agree within 2 bytes):

| Server | Bytes per idle stream |
|---|---|
| own engine (after the changes below) | about 547 |
| picoquic | about 583 |
| kuic | about 652 to 707 |
| own engine (before) | about 1,065 |
| msquic | about 5,270 |

This was the one lightweight metric where we were behind (1,065 bytes against picoquic's 584). Three changes, each measured with a counting allocator in `crates/quic-proto/tests/memory.rs` (heap bytes for both ends of a connection together, per stream, 1,000 streams each with a few bytes written):

| Change | Heap per idle stream, both ends |
|---|---|
| Starting point (already includes the `RecvBuf` change below) | about 1,290 |
| `Box<Stream>` in the stream map: a `BTreeMap` leaf holds 11 entries inline, so a 224-byte `Stream` made every node about 2.5 KB and about a third empty | about 890 |
| `RecvBuf` (done first): in-order bytes in one `VecDeque<u8>`, out-of-order chunks in a map that exists only while there is a gap (a one-entry `BTreeMap` costs a full node) | measured separately on the real server (`heap-stats`, 50 connections x 100 streams): live heap 5.99 MB to 4.32 MB, about 330 bytes per stream saved on the server side; not part of the harness figure above, which was taken after it |

A first version of that test measured 455 bytes because the streams never reached the server: the harness `run_until` with a time limit jumps to the next timer, which was the idle timeout, and the connection was closed. The test now settles until only distant timers remain and asserts that the server sees every stream. `quic-perf` built with `--features heap-stats` prints live heap and RSS once a second under `--verbose 1` for the same kind of check on the real binary.

Finished streams were also never removed from the stream table, so a long-lived connection grew by one entry per request. They are now freed once both halves are done (the receive side read to its final size or reset, the send side acknowledged including FIN). `finished_streams_are_forgotten` runs 3,000 request/response streams over one connection and asserts zero heap growth per finished stream and no tracked streams at the end.


Binary size (`tools/measure-size.sh`; own engine and kuic as minimal perf servers with the same release profile (thin LTO), stripped):

| Binary | Bytes |
|---|---|
| own engine perf server | 3,895,928 |
| kuic perf server | 6,259,104 |
| picoquicdemo | 1,096,000 (plus the system `libcrypto.so.3`, 5.3 MB shared, not counted) |
| secnetperf | 2,881,952 |
| libmsquic.so | 3,104,280 |

Not like-for-like: ours and kuic include rustls, ring, certificate generation and the perf logic; the C tools include their demo code and link their crypto differently (picoquic dynamically against the system library). We are about 38% smaller than kuic; whether we beat the C stacks depends on what is counted, and I have not tried to make that comparison tidy.

Dependency crates (`cargo tree -e normal`, unique, excluding the root): `quic-wire` 0, `quic-recovery` 0, `quic-crypto` 5, `quic-proto` 16 (this includes rustls, ring and their transitive crates), kuic 77.

## mvfstr (added 2026-12-11)

mvfstr (`facebook/mvfst` at `24214fd9`, directory `mvfstr`, built with Rust 1.95, ring provider, default release profile) is in the comparison for the metrics that do not need the perf ALPN. It speaks only mvfst's tperf protocol, so it cannot be mixed into the client/server matrix or the idle-memory client; only its native client-against-server pair is measured. `mvfst` (the C++ original) is not measured: it needs the folly/fizz/wangle dependency stack through its `getdeps` build, which is not available here and which I have not attempted.

| Metric | mvfstr | Notes |
|---|---|---|
| Bulk download, native pair, GSO on (default) | about 10,900 Mbit/s (3 runs: 10,926 / 10,970 / 10,763) | `tools/throughput-mvfstr.sh`; 5 s saturating, one stream, tperf's own timing |
| Same, GSO off (`sendmmsg` only) | about 3,900 Mbit/s (3,869 / 3,880 / 3,874) | comparable to our no-GSO driver |
| Binary size | 4,924,656 bytes stripped | `mvfstr-tperf`: includes the tperf logic, a tokio-based host loop and Roxygen runtime; default profile, no LTO |
| Dependency crates | 56 for `mvfstr_tperf`, 29 for `mvfstr_proto` | `cargo tree -e normal`, unique, ring build |
| Idle memory per connection / per stream | not measured | tperf has no idle-connection mode and cannot talk to our client |

The two timing methods differ (tperf measures its own 5 s window; `tools/throughput.sh` times a whole client process for a 200 MB transfer), so read the mvfstr row as a rough placement, not a tie-break at the 10% level.

## Bulk throughput matrix (2026-12-11)

> **The `kuic` figures in this section are not like for like and are superseded** by "kuic compared like for like" below: `kuic` ran here on a one-datagram-per-syscall driver, without GSO or GRO, against our batched one.

`tools/throughput.sh`: each client against each server, one stream, 200 MB, loopback, median of 3 runs, Mbit/s (down / up). Single host (8 cores); each side runs one connection on one thread, so these compare single-core efficiency under shared-host noise. This is the run after batched I/O, pacing, path MTU discovery and adaptive batch size (all below); our engine ceiling is 1452-byte datagrams, found by probing from 1200.

| client \ server | own | kuic | picoquic | msquic |
|---|---|---|---|---|
| own | 9049 / 9114 | 2683 / 3975 | 7606 / 5581 | 8813 / 9822 |
| kuic | 3925 / 2794 | 3119 / 3139 | 5603 / 3316 | 3437 / 3088 |
| picoquic | 4721 / 5924 | 3177 / 5162 | 6636 / 4984 | 6063 / 8533 |
| msquic | 5762 / 5737 | 2770 / 2479 | 7515 / 5583 | 9034 / 7746 |

Native pairs, download: msquic 9.1 Gbit/s, mvfstr 10.9 (GSO, tperf) and 3.9 (no GSO), **own 9.0**, picoquic 6.6, kuic 3.0.

What this says:
- **Our engine is in the top group on bulk transfer.** Our native pair (9.0 / 9.1) is ahead of picoquic and kuic and close to msquic; our client downloads from and uploads to msquic at 8.8 / 9.8. The "no regression vs kuic" throughput gate is met, by a wide margin (about 2.6 times kuic on the native pair).
- **Larger datagrams are unlocked by path MTU probing** (below). With the ceiling raised to 9000 bytes (`QUIC_PERF_MTU=9000`, loopback only), our native pair reaches 11.9 to 15.6 Gbit/s down and 12.0 to 15.3 up in three runs. That is not comparable with the table: the other stacks were not given a jumbo-frame ceiling.
- **picoquic as the receiving client was the slow cell, and the cause was our burst size.** Our server to a picoquic client ran at 3.5 Gbit/s. The kernel's `RcvbufErrors` rose by 155 to 225 per run, about the number of packets we declared lost, so the client's default-size socket buffer overflowed when 64 datagrams arrived in one GSO burst. Sweeping the cap on datagrams per send (picoquic client, three runs each, Mbit/s): 4 -> about 4,550; 8 -> 4,700 to 5,000; 16 -> about 4,050; 24 -> 3,500 to 3,950; 64 -> about 3,500; 1 (no batching) -> about 2,850 with zero drops, so syscall cost then dominates. A fixed small cap is not the answer: with an msquic client the same sweep went the other way (cap 8: 4,300 to 5,400; cap 64: 5,700 to 6,500), because msquic's buffers take the burst. The driver therefore adapts: the cap starts at 64, halves (floor 4) when packets are declared lost, and grows by 2 after every 4,096 datagrams sent without loss. Result: picoquic client 3,455 -> 4,721 down and 4,929 -> 5,924 up, msquic client unchanged within noise, native pair unchanged or better. Earlier pacer-burst experiments (16 and 32) had not helped because pacing spaces bursts in time but each flush was still one 64-segment send. The remaining gap to picoquic's own server (6.6) is not explained. The adaptation lives in the `quic-perf` driver, not in `quic-proto` or `quic-udp`; moqxr and the relay will need the same logic in their I/O loops, which suggests exposing a recommended batch size from the engine later.
- Error bars are wide on this shared host. For example kuic's native pair read 3.1 / 3.1, 3.1 / 2.8 and 3.0 / 3.1 in three runs, and picoquic's native upload read 1.5, 4.9, 5.1, 0.6 and 4.1 across runs. Do not read differences under about 30% as real.

### What moved our numbers (native pair, 200 MB)

| Step | Down / up Mbit/s | Evidence |
|---|---|---|
| Per-datagram `sendto`/`recvfrom` | about 2,500 / 2,400 | `strace -c`: 180,000 `sendto` for 200 MB, 113,000 `recvfrom` of which 80% returned EAGAIN, 44,000 sleeps |
| + `quic-udp`: GSO send of up to 54 datagrams per syscall, GRO receive | about 7,500 / 7,000 | 3x |
| + pacing (token bucket, `2 x cwnd / srtt`, burst 10 to 64 datagrams) | about 7,400 / 6,900 | no change for the native pair, but it fixed regressions that GSO bursts caused against other stacks: our upload to msquic 959 -> 1,825, msquic client downloading from us 1,421 -> 2,017 |

| + path MTU discovery (1200 -> 1452 found by probing) | about 8,000 / 7,700 | msquic client downloading from us 1,631 -> 6,182 (msquic sends only what its peer's datagram size allows, and at 1200 bytes it was packet-rate bound); our upload to msquic 1,825 -> 9,715 |

Without pacing, a GSO burst of 54 datagrams lands on a receiver's socket buffer at once (the system limit here is 212,992 bytes) and packets are lost; congestion control then backs off. mvfstr's tperf server defaults to pacing off at 10.9 Gbit/s, so pacing is not free in every setup, but for our engine against stacks with default buffers it was necessary.

I could not use `perf` (`perf_event_paranoid=4` on this host and changing the sysctl is not mine to do), so the profile is syscall counts and elapsed time only, not a CPU profile.

## Key update bug found by the kuic matrix (2026-12-11)

Running kuic as a client against our server hung on transfers of a few MB, and our client against the kuic server ran at 53 Mbit/s. Cause: kuic starts a 1-RTT key update after roughly 800 packets (RFC 9001 section 6) and our engine dropped every packet with the flipped key phase bit; the transfer then crawled along on probe timeouts. This was the "peer key flip dropped" gap in our known-gaps list, and it is a conformance bug, not a nicety. Fixed: we now follow a peer's key update (switching send and receive keys, keeping the previous receive keys for reordered packets) and can start one ourselves (`Connection::initiate_key_update`). Tests: `a_client_started_key_update_is_followed_by_the_server`, `a_server_started_key_update_is_followed_by_the_client`, `key_updates_survive_packet_loss`; all three fail with key-phase handling disabled. `tools/interop.sh` now includes both kuic directions (28 cases, all pass, also with GSO/GRO batching and pacing). Automatic scheduling and AEAD usage limits followed (see "AEAD limits and scheduled key updates" below).

## Current status

Superseded by the sections above and below: interop, throughput, memory and per-feature checks have been run (2026-12-11 and 2026-12-12). `docs/FEATURE_MATRIX.md` summarises what is implemented and verified. Still not measured: BBR on a real lossy link, ECN against a real CE-marking bottleneck, and anything off loopback or across hosts. The `sendmmsg` experiment of ADR-0002 has now been run (see below); `io_uring` was not.

## Path MTU discovery (2026-12-11)

The engine starts at 1200-byte datagrams and, once the handshake is confirmed, probes (RFC 8899 style): a PING padded to the largest size worth trying (our configured `max_mtu`, default 1452, capped by the peer's `max_udp_payload_size`). Acknowledged: that becomes the datagram size. Lost: bisect between the known-good size and the failed size, stopping when within 16 bytes. A too-large datagram that the kernel refuses (`EMSGSIZE`) is treated as a drop. Probes carry only PING and padding, so a lost probe needs no retransmission. Tests (virtual network with a link MTU): `the_datagram_size_grows_to_the_ceiling_on_a_clear_path`, `the_datagram_size_settles_just_under_a_path_limit` (1350-byte link settles within 1334 to 1350), `a_minimum_size_path_stays_at_1200`, `probing_can_be_disabled`; the first two fail with probing disabled.

Known limits: a probe lost to ordinary congestion is read as an MTU limit and is not retried; the lost probe is also counted by loss recovery as congestion loss (small cwnd cost); there is no black-hole detection (a path whose MTU later shrinks is not noticed); the search never raises `hi` again after a failure.

## Stateless responses: Retry, Version Negotiation, Stateless Reset (2026-12-11)

Implemented in `quic-proto` (`Endpoint` and `Connection`), tested in `crates/quic-proto/tests/stateless.rs` (8 tests) and in the interop script:

- **Retry (RFC 9000 section 8.1, RFC 9001 section 5.8).** `Endpoint::set_retry(true)` makes the server answer a first Initial with a Retry and create no connection state. The token is a ChaCha20-Poly1305 seal of the client's address, the original destination ID and a timestamp, under a key derived from the endpoint secret; it is good for 10 s and only from the address it was issued to. A client follows a Retry only once, only before any other server packet, and only if the integrity tag over its original destination ID verifies; it re-keys its Initial packets, resends the ClientHello with the token, and checks `original_destination_connection_id` and `retry_source_connection_id` in the server's transport parameters. A server that accepted a Retry-validated client treats the address as validated, so the anti-amplification limit does not apply. An invalid or expired token is answered with a fresh Retry.
- **Version Negotiation (RFC 9000 section 6).** A long header with an unsupported version and a datagram of at least 1,200 bytes gets a Version Negotiation listing version 1; smaller ones get nothing (it would amplify). A client that receives one before any real server packet and without version 1 in the list closes; one that lists version 1 is ignored.
- **Stateless Reset (RFC 9000 section 10.3).** Reset tokens are HMAC-SHA256 of the connection ID under the endpoint secret, so `Endpoint::set_secret` lets a restarted server still reset its previous connections. A short-header packet for an unknown connection gets a reset of 43 to 62 bytes (always smaller than the trigger, nothing for packets of 22 bytes or fewer); clients index the token from the server's transport parameters and close when a datagram ends in it, also when it is too short to parse as a short header.
- At most 32 stateless packets are queued at a time.

Mutation checks: with the Retry tag check removed, `a_forged_retry_is_ignored` fails; with the address binding removed, `a_retry_token_is_only_good_for_the_address_it_was_issued_to` fails. A first version of the reset path failed one run in three because a reset can be shorter than a parsable short header (29 bytes); it now checks the token before the full header parse.

Not done: NEW_TOKEN for returning clients, rate limiting by source address (only the global queue cap), rotating the endpoint secret, Retry in response to server load, version negotiation fallback to other versions (we speak only version 1), 0-RTT.

## Connection IDs, path validation and migration (2026-12-11)

`quic-proto` now manages connection IDs and follows or starts path changes (RFC 9000 sections 5.1, 8 and 9). Tests in `crates/quic-proto/tests/migration.rs` (6) and three picoquic interop cases (`-f 1` NAT rebinding, `-f 3` migration to a new address, `-u 200` client key update; all complete a 20 MB download through our server).

- **Connection IDs.** We advertise `active_connection_id_limit` (default 4, `Config::active_cid_limit`) and, once the handshake is done, issue NEW_CONNECTION_ID up to the peer's limit; RETIRE_CONNECTION_ID from the peer frees one and triggers a replacement. The peer's IDs are kept sorted; `retire_prior_to` is honoured, duplicates with a different ID are a protocol violation, and exceeding our limit is `CONNECTION_ID_LIMIT_ERROR`. Lost NEW_CONNECTION_ID and RETIRE frames are resent. Reset tokens come from the endpoint secret, so every issued ID is covered by Stateless Reset. `Endpoint` mirrors issued and retired IDs into its routing table and indexes every reset token the peer announces.
- **Following the peer.** A connection takes the source address of the newest authenticated non-probing packet. The endpoint no longer overwrites a connection's remote address on every datagram that carries a known connection ID, which let a forged or replayed packet redirect traffic; now only a packet that authenticates, is newer than anything seen, and is not just probing can move a connection, and then only provisionally. The server challenges the new address (PATH_CHALLENGE, resent at PTO), rotates to a fresh peer connection ID, and until the response arrives sends no more than three times what it received from that address. If no response comes within three PTO the connection goes back to the previous address. A challenge arriving from an address that is not the current path is answered in a packet of its own to that address.
- **Starting a migration.** `Endpoint::migrate(handle, now)` switches a client to the next peer connection ID, retires the old one and challenges the path; the application starts sending from a new local port or address at the same time.

Tests fail when the pieces are removed: without issuing IDs the repeated-migration test fails (eight migrations in a row need replacement IDs, so retirement and re-issue are exercised); without the amplification cap the three-times test fails; without the fallback the never-answers test fails; without the retire handling the repeated-migration test fails. A forged packet (valid connection ID, garbage payload) and a replayed genuine packet from another address do not move the connection.

Congestion state: when the peer's IP address changes (or we migrate) the RTT estimate and congestion controller go back to their initial values (RFC 9000 section 9.4); a port change alone keeps them, as a NAT rebinding is usually the same route. Test: `a_new_address_resets_rtt_and_window_but_a_new_port_does_not`.

Not done: preferred_address, `disable_active_migration`, multiple simultaneous paths, a client policy for when to migrate, and the driver side (the perf client does not yet open a second socket to migrate).

## Endpoint polling cost (2026-12-11)

`Endpoint::poll_transmit` collected and sorted every connection handle on each call, and `poll_timeout` and `handle_timeout` walked every connection, so the cost of one poll grew linearly with the number of connections even when all were idle. The endpoint now tracks the connections that may have something to do (touched by a datagram, a timer, an application call through `connection()`, or a new connection), keeps timers in an ordered set, and looks at closed-connection candidates only in `reap_closed`. `crates/quic-proto/tests/scaling.rs` measures an idle poll (`poll_transmit` plus `poll_timeout`, release build): 10 ns with 20 connections and 11 ns with 400. The previous behaviour, emulated by scanning every connection, measured 910 ns with 20 and 32,700 ns with 400, and the test fails on it. Caveat: the test holds only idle connections; an endpoint where thousands of connections are busy still does work proportional to the busy ones, as it should.

Idle memory per connection after the connection ID pool, path and endpoint bookkeeping: 15,683 bytes at 1,000 connections (was about 14,350 before connection IDs and paths were added; picoquic about 15,800, kuic about 27,600, msquic about 66,800).

## AEAD limits and scheduled key updates (2026-12-11)

RFC 9001 section 6.6 limits how many packets one key may protect (confidentiality limit: 2^23 for AES-GCM) and how many may fail authentication (integrity limit). The connection now counts 1-RTT packets sent per key generation and failed ones per receive key, taking the limits from the TLS library's own keys. It starts a key update on its own after `Config::key_update_interval` packets (default 2^23, and never later than half the cipher's limit, so 2^22 for AES-GCM; 0 turns the schedule off). If the confidentiality limit is reached without a completed update the connection closes with AEAD_LIMIT_REACHED (0xf) instead of exceeding it; so does reaching the integrity limit. `Config::packet_limit` is a hard cap below the cipher's, used by the test. `Stats::key_updates` counts completed updates.

Tests (`crates/quic-proto/tests/aead_limits.rs`): with an interval of 150 packets a 3 MB upload crosses at least five updates on each side with nothing dropped as undecryptable and the data intact; with the schedule off no update happens; with scheduling off and a cap of 300 the sender stops at about 300 packets and closes with 0xf (an unlimited sender sends over a thousand in the same time). Disabling the cap or the schedule fails the corresponding test. Interop: `QUIC_PERF_KU_INTERVAL=500` makes our engine update every 500 packets in both roles; picoquic and msquic clients and servers follow through 20 to 30 MB transfers (5 new cases).

Limits of this: the integrity limit is checked but never reached in a test (2^36 or more failures), and our own Initial keys are not limit-checked (Initial packets are few).

## Congestion control choices (2026-12-11)

`Config::congestion_control` (also `qs_config.congestion_control`, `QUIC_PERF_CC` in quic-perf and
`QUICST_CONGESTION_CONTROL` for the JNI server) picks NewReno (default), CUBIC (RFC 9438, integer
arithmetic so the crate stays `no_std`) or a compact BBR (v1 state machine: Startup, Drain, ProbeBW,
ProbeRTT, with ack-aggregation and send-quantum allowances).

Loopback, 8 streams x 100 MB download, two runs each: NewReno 8,126 / 8,695 Mbit/s, CUBIC 7,689 /
7,765, BBR 7,630 / 7,550. Loopback has no loss and no queue, so it does not separate the
algorithms; it only shows none of them throttles a fast clean path (the first BBR build did, at
about 550 Mbit/s, until it got a send quantum and an aggregation allowance). Behaviour under loss
is covered by the simulated-link tests (every packet resolved exactly once at up to 30% loss, for
all three) and the full-engine tests at periodic and 10% random loss.

BBR caveat: its bandwidth estimate is the windowed maximum of the acknowledgement rate, not
per-packet delivery-rate samples, because the loss-detection hooks carry no delivery state. It is
noisier than the full algorithm and has not been measured on a real lossy or shaped link, which
needs root (`tc netem`). Treat CUBIC and BBR as available, NewReno as the tested default.

The work found a real pacer bug: below about 1 MB/s a microsecond of refill is worth less than a
byte, and the pacer advanced its clock anyway, so a sender short by one byte never accumulated it
and woke every microsecond without ever sending. Fixed (the clock moves only when whole bytes are
credited, and the wait rounds up) with a regression test that fails on the old code.

## ECN and path MTU black holes (2026-12-11)

ECN: a connection marks pure 1-RTT datagrams ECT(0) (`Config::ecn`, default on), counts the marks
it receives per packet number space and reports them in ACK frames of type 0x03, and validates the
peer's counts (RFC 9000 13.4.2): counts that go backwards, ECT(1) appearing, fewer counts than
newly acknowledged marked packets, or marked packets acknowledged without counts all turn marking
off. Marked packets that are never acknowledged (10 lost, or repeated probe timeouts) do the same,
so a path that drops ECT packets costs a few packets, not the connection. A CE increase is a
congestion event for the controller without any loss. I/O: `quic-udp` reads IP_TOS / IPV6_TCLASS on
receive and sets it per send (GSO bursts share one codepoint, as GRO only merges equal TOS);
`quic-driver` splits batches when codepoints differ. On loopback the server reports `ecn=Capable
ce=0` and goodput is unchanged (8.2 Gbit/s, 8 x 100 MB). Not measured: a real ECN-marking
bottleneck (needs a shaped link), and interop against peers that mark CE; picoquic and msquic
interop still pass with marking on (they ignore or echo counts).

PMTU black hole: after 3 consecutive probe timeouts with a datagram size above 1200, the size
falls back to 1200 and the search resumes below the size that stopped working. The test shrinks
the path mid-transfer; it stalls without the fix and completes with it.

## Resumption, 0-RTT and NEW_TOKEN (2026-12-11)

Resumption comes from the TLS library's session tickets; the engine adds the QUIC side.

0-RTT (RFC 9001 section 4.6): a client that resumes a session gets early keys from TLS, applies the
transport parameters remembered with the ticket (so streams can be opened at once) and sends
STREAM and DATAGRAM frames in 0-RTT packets that follow its Initial. A server with
`max_early_data_size` set accepts them (only the frame types RFC 9000 12.5 allows). If the
server refuses, or the early packets are lost, everything sent early is requeued and sent again
in 1-RTT, so data is never lost, only delayed. Tests: data reaches the server before the client has
finished its handshake; a refusing server gets the data after the handshake; losing the first
two client datagrams still delivers it; the C API does the same end to end.

Early data can be replayed. The server counts accepted 0-RTT packets
(`Connection::early_packets_received`, `qs_conn_early_data`) so an application can tell. rustls
refuses early data when tickets are stateless (a shared ticket key), because no node could spot a
replay: with `ticket_key` set, sessions resume across nodes but there is no 0-RTT. Per-node
tickets (no shared key) give 0-RTT with single-use tickets.

NEW_TOKEN (RFC 9000 8.1.3): after the handshake the server sends two tokens bound to the client's
IP address (not the port) and valid for 24 hours; the client keeps the latest per server name (C API
does it automatically) and presents it in its next Initial. A server that demands Retry skips it for
a valid token; a token from another address falls back to Retry. A NEW_TOKEN frame from a client is
a protocol violation.

Not tested: 0-RTT against picoquic or msquic servers/clients (only against this engine).

## Preferred address (2026-12-11)

A server can name an address clients should move to once the handshake is done (RFC 9000 section
9.6), for example a unicast address behind a shared one. `Config::preferred_address` (C API
`preferred_addr`) puts it in the transport parameters with a fresh connection ID (sequence 1) and
its stateless reset token. The client moves there when the handshake is confirmed, using that ID,
and validates the path with PATH_CHALLENGE; if the address does not answer within the probe
deadline it goes back to the one it dialled. `use_preferred_address = false` opts out. A client
sending the parameter is rejected. The endpoint must receive datagrams at that address (same
socket, for instance a second IP on a wildcard bind): quicst does not open it.

Also fixed: a client used to follow server packets arriving from a new address as if the server
had migrated. Only servers follow their peer now.

Tested in the virtual-time harness (move, decline, unreachable address falls back). Not tested over
real sockets or against other stacks' preferred-address support.

## Reliable stream reset and stream reports (2026-12-11)

RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset): a sender resets a stream but still delivers
its first N bytes (MoQ uses it so a subgroup's already-sent objects survive a reset). Both sides
offer the `reset_stream_at` transport parameter (`Config::reliable_reset`, default on);
`stream_reset_at` returns `Ok(false)` and does nothing when the peer did not offer it, so the caller
resets plainly. The receiver hands out the bytes below the reliable size, then reports the stream
reset; bytes beyond it are never delivered. Lost prefix bytes are retransmitted, lost bytes beyond
it are not. Tested in the virtual-time harness (prefix delivered, prefix survives one-in-three
client loss, peer without the extension) and through the C API. Not tested against another
stack: neither picoquic nor msquic in this tree is known to speak the draft, so interop is unproven.

Stream reports: `Event::StreamCommitted` (everything sent, FIN included, acknowledged; never for
a reset stream) and `Event::StreamClosed` (finished in both directions and forgotten), exposed as
`QS_EV_STREAM_COMMITTED` / `QS_EV_STREAM_CLOSED`.

## sendmmsg fan-out (2026-12-12)

`cargo test -p quicst-udp --release fanout -- --ignored --nocapture`: one socket sends to 64 loopback peers, `send` per message against one `send_many` (32 messages per `sendmmsg`), best of 5, nanoseconds per datagram. The time includes draining the 64 receive queues, which dominates on loopback, so the true saving on the sending side is larger than shown but not measured separately.

| Datagrams per message | `send` | `send_many` | Change |
|---|---|---|---|
| 1 | 3004 | 2770 | -8% |
| 4 (GSO) | 897 | 823 | -8% |
| 16 (GSO) | 313 | 292 | -7% |

Not measured: a NIC rather than loopback, a real relay workload, CPU time of the sender alone.

### recvmmsg fan-in

`cargo test -p quicst-udp --release recv_fanin -- --ignored --nocapture`: 64 senders, one 200-byte datagram each per round, one receiver; time spent in the receive calls only, best of 5. `recv` 501 ns per datagram, `recv_many` (up to 8 slots of 64 KiB per call) 398 ns, about 21% less. GRO does not help here because the datagrams come from different peers. Loopback only; not the default yet. By the ADR-0002 rule (adopt only on a clear win) it stays opt-in. The test suite passes with `QUIC_SENDMMSG=1` as well.

## Full re-run after sendmmsg, recvmmsg, SO_REUSEPORT, drain events, post-quantum (2026-12-12)

> **The `kuic` figures in this section are not like for like and are superseded** by "kuic compared like for like" below: `kuic` ran here on a one-datagram-per-syscall driver, without GSO or GRO, against our batched one.

Same scripts and host as the earlier sections (8 cores, load 0.2 before the run, loopback, release builds), run in one session: `tools/throughput.sh` (200 MB, median of 3), `tools/throughput-mvfstr.sh`, `tools/measure-idle.sh 1000 0` and `50 100`, `tools/measure-size.sh`. The new I/O paths (`sendmmsg`, `recvmmsg`) are off by default, so this measures the default build; the ring TLS provider, not post-quantum.

Bulk throughput, Mbit/s down / up (earlier run in brackets, own rows only):

| client \ server | own | kuic | picoquic | msquic |
|---|---|---|---|---|
| own | 8447 / 8766 (9049 / 9114) | 2702 / 4076 | 7777 / 5492 | 8811 / 7843 (8813 / 9822) |
| kuic | 4266 / 2813 | 3031 / 3094 | 5451 / 3273 | 3350 / 3058 |
| picoquic | 4679 / 5987 | 3064 / 5087 | 6569 / 4893 | 6015 / 8604 |
| msquic | 4823 / 5560 | 2800 / 2803 | 7929 / 5232 | 9179 / 8934 |

mvfstr tperf (5 s download): 11,042 Mbit/s with GSO (11,009 / 11,164 / 11,042), 3,863 without (3,856 / 3,863 / 3,876), the same as before.

Native pairs, download: mvfstr 11.0 (GSO, tperf's own timing), msquic 9.2, own 8.4, picoquic 6.6, kuic 3.0. Our native pair is 7% lower down and 4% lower up than the earlier 9,049 / 9,114, and our upload to msquic is 20% lower (7,843 against 9,822). Both are inside the 30% band this host needs before a difference means anything, and no change since then touches the default send or receive path, but I did not run a three-way comparison to prove the drop is noise. Order among the stacks is unchanged except that msquic's native pair now edges ahead of ours (9.2 against 8.4; it was 9.1 against 9.0).

Memory (own / kuic / picoquic / msquic):

| Metric | own | kuic | picoquic | msquic |
|---|---|---|---|---|
| Idle connection, 1000 connections | 16,818 B | 28,004 | 18,153 | 66,256 |
| Per idle stream, 50 x 100 | 579 B | 642 | 589 | 5,275 |

Our idle connection is 6% higher than the earlier 15,716 / 15,896 and is now 7% below picoquic (was 14%); the per-stream figure rose from 547 to 579 and is now 2% below picoquic's 589 (was 6%). Picoquic and msquic read within 1% of their earlier values, so the host baseline did not move this time, and the rise is probably ours: new per-connection fields (connection ID shard, flush tracking) and the opt-in drain event path. I did not bisect it. The heap-level test `idle_streams_stay_small` still passes.

Binary size: own perf server 4,027,664 bytes (3,895,928 before, +3.4%: the reuseport, `sendmmsg` and `recvmmsg` code ), kuic 6,259,104, picoquicdemo 1,096,000, secnetperf 2,881,952, libmsquic 3,104,280, all unchanged. Dependency crates: quic-wire 0, quic-recovery 0, quic-crypto 5, quic-proto 16, kuic 77, unchanged.

What this does not show: nothing here exercises the new features (many workers, many peers, `sendmmsg` / `recvmmsg` on, post-quantum, BBR, ECN); those have their own sections above. There is still no many-connection fan-out comparison against the other stacks, and no run off loopback.

## Fan-out comparison and the mvfstr target (2026-12-12)

> **The `kuic` figures in this section are not like for like and are superseded** by "kuic compared like for like" below: `kuic` ran here on a one-datagram-per-syscall driver, without GSO or GRO, against our batched one.

New: `tools/fanout.sh`. Many client processes against one server of each stack; the server is pinned with `taskset` to fixed cores, the clients to the others, and the server's CPU is read from `/proc` (user plus system, all threads). One client (our own engine, which speaks the perf ALPN to all four servers) loads picoquic, msquic, kuic and our server, so the server is the only variable; mvfstr cannot speak that protocol, so it is loaded by its own `tperf` clients (see the caveat below). The metric that survives the caveats is **server CPU seconds per GB served** (bulk) or **per request** (small). Host: i7-9700, 8 cores, loopback, median of 3.

### What the first run found

The first fan-out run showed our server at 2.9 CPU-seconds per GB against 0.97 for picoquic and 0.94 for msquic, although a single connection runs at 8 to 9 Gbit/s. `Endpoint::poll_transmit` moved to the next connection after every datagram, so with many connections consecutive datagrams went to different peers and the driver could not build a GSO burst: one datagram per `sendmsg`. It now stays on a connection for up to 64 datagrams (`BURST`) before moving on. CPU per GB fell from 2.87 to 1.05 and aggregate throughput from 2.4 to 7.5 Gbit/s on the same run. The single-connection benchmarks could not show this.

### Single connection, native pair, against mvfstr

Target set for this round: exceed mvfstr. Method as in the mvfstr section above (server pinned to core 0, client to core 1, mvfstr's `tperf` with GSO on, ours 2 GB download), five alternating runs after the changes below:

| | Mbit/s, five runs | median |
|---|---|---|
| own | 11,283 / 11,228 / 11,422 / 11,365 / 11,380 | 11,365 |
| mvfstr | 11,010 / 11,072 / 10,970 / 10,988 / 11,088 | 11,010 |

That is about 3% ahead, every one of our runs above every one of theirs. At equal larger datagram sizes (mvfstr `--max_receive_packet_size`, ours `QUIC_PERF_MTU`; loopback allows it): 4000 bytes 16,494 against 15,951 (+3%), 9000 bytes 19,441 against 18,613 (+4%). The earlier 8,447 Mbit/s of the same morning is now 10,400 down / 10,012 up in the `tools/throughput.sh` matrix. A 3% lead is small and inside what a different CPU could change; the AES-GCM seal (ring, about 38% of a sender's samples) and the kernel send path (about 20%) are the same for both stacks.

How this was found: `perf` is blocked on this host, so the server was sampled with gdb (`gdb` started as the parent, interrupted every 30 ms, 400 to 1,500 samples, grouped by the first `quic_*` frame). What moved the number, in the order done (native pair, Mbit/s, each step measured separately):

| Change | Result |
|---|---|
| Start of the day | about 9,450 |
| perf loops waited with a fixed 50 us `sleep`; now `Driver::wait` (kernel wakeup on a datagram or a timer) | about 9,600 (the client no longer idles; the server was 100% busy already) |
| `drive_tls` zeroed three 4 KiB buffers on every received datagram (12 KB of memset per packet); now skipped when no handshake bytes wait. Receive buffer filled byte by byte (`.iter().copied()`); now a slice extend | client CPU down about 10% |
| Sent-packet records in a SipHash `HashMap<(space, pn), Vec<Rec>>`, one `Vec` allocated per packet, acked/lost lists copied per ACK; now a fast hasher, reused scratch lists | 9,600 to 10,500 |
| Zero-copy writes: `Connection::stream_write_shared(id, &Arc<[u8]>, start, end)` queues a slice of a shared buffer without copying it (one buffer can feed many streams and connections: a relay forwarding an object to its subscribers); a stream only switches to segments on its first shared write, so idle streams stay as small as before | about 10,600; the real gain is in the relay case, not measured here |
| Per-packet `Vec<Rec>` replaced by an inline list of up to three records (the pool I tried first was too small: ACKs free hundreds of packets at once); driver reads the clock once per 8 datagrams | 10,600 to 11,300 |
| Sent-packet records in a ring indexed by packet number instead of a hash map | fan-out CPU per GB 0.806 to 0.751; single connection unchanged within noise |

What is left in a sender's profile is the AEAD, the syscall, one memcpy of the data into the packet, and many small pieces of 1 to 4% each.

### Bulk fan-out: 32 clients, server CPU per GB

| stack | 1 server core: Gbit/s, cpu s/GB | 4 server cores: Gbit/s, cpu s/GB |
|---|---|---|
| own | 9.9, **0.806** | 10.4, 0.766 |
| own, `sendmmsg` + `recvmmsg` | 9.9, 0.811 | 10.5, 0.758 |
| own, 4 workers (`SO_REUSEPORT`) | (same as own, one worker) | **25.3**, 0.900 |
| mvfstr (its own clients, 3 s) | 9.2, 0.842 | 10.5, **0.737** |
| picoquic | 8.0, 0.995 | 8.4, 0.952 |
| msquic | 22.6, 1.004 | 21.9, 0.960 |
| kuic | 2.8, 2.816 | 2.9, 2.708 |

Read with care:
- **msquic ignores `taskset`**: it sets its own thread affinity, so it used about 3 cores in the "1 core" rows (6.7 CPU-seconds in 2.4 s of wall time). Its Gbit/s is not comparable with the pinned stacks; its CPU per GB is.
- **mvfstr's server is loaded by its own clients**, which may send ACKs differently from ours, so its CPU per GB is not strictly comparable. It is the only reason the mvfstr row is not "apples to apples".
- On one core we use 0.806 CPU-seconds per GB against 0.842 for mvfstr, 0.995 for picoquic, 1.004 for msquic and 2.8 for kuic. With four cores available for clients the order of ours and mvfstr flips (0.766 against 0.737, 4% behind); I read the two as level under fan-out, not as a lead.
- The 4-worker server scales to 25.3 Gbit/s (2.5 times one worker) at 0.90 CPU-seconds per GB, about 17% more CPU per byte than one worker: cross-thread and wakeup costs. The other single-threaded stacks cannot use the extra cores.
- `sendmmsg` and `recvmmsg` do not help bulk transfers (within 1%); GSO already batches them.

### Small requests: 64 clients, 8 requests of 10 KB in flight each, 5 s, server CPU per request

| stack | 1 core: Gbit/s, cpu us/req | 4 cores: Gbit/s, cpu us/req |
|---|---|---|
| own | 7.2, 11.4 | 7.9, 10.3 |
| own, `sendmmsg` + `recvmmsg` | 7.5, **10.9** | 8.4, **9.7** |
| own, 4 workers | | 19.4, 13.8 |
| picoquic | 5.4, 15.2 | 6.2, 13.2 |
| msquic | 21.4, 14.1 (about 3.7 cores) | 21.1, 14.1 |
| kuic | 2.4, 33.5 | 2.8, 29.2 |

Here `sendmmsg` and `recvmmsg` together save about 5 to 6% of CPU per request, where bulk shows nothing: many small messages to many peers is their case. Not enough on loopback to make them the default; they stay opt-in. The 4-worker server costs 13.8 us per request against 10.3 for one worker, for 2.5 times the throughput.

### Not measured

mvfstr under the same client as the others; mvfst (the C++ original); a real NIC or anything off loopback; clients on separate hosts (here clients and server share the CPU); latency under fan-out; the idle-connection and handshake cost under load.

## Relay fan-out with shared forwarding (2026-12-12)

`tools/relay-fanout.sh`: one moqxr publisher, the red5 relay on 2 pinned cores, 30 libmoq subscribers on 6 others, all loopback, MoQT draft 16, subscribers joining 0.2 s apart. "copy" is the quicst relay with `-Dquicst.shared.forward=false`; "shared" hands a payload of 4 KiB or more to the transport once per object. Relay CPU seconds per GB delivered, median of 3 alternating 20 s windows; every subscriber received every time.

| publisher rate (delivered) | quicst copy | quicst shared | picoquic |
|---|---|---|---|
| 20 Mbit/s (0.64 Gbit/s) | 5.84 | 5.16 | 5.85 |
| 60 Mbit/s (1.91 Gbit/s) | 2.15 | 2.07 | 2.22 |
| 120 Mbit/s (3.8 Gbit/s) | 1.36 | 1.13 | 1.59 |

Read the 20 Mbit/s row as noise: single runs ranged from 2.9 to 5.2 for shared. At 120 Mbit/s shared forwarding used 17% less relay CPU than copying and 29% less than the picoquic relay; at 60 the gain is about 4%. The relay never used more than one of its two cores, so this is CPU cost at a fixed load, not a throughput limit.

### Many subscribers joining at once (drafts 18 and 22)

The relay sends the publisher one catalog FETCH per subscriber, and a libmoq publisher holds 16 at once. It refused the rest as `EXCESSIVE_LOAD`, which the relay passed on, so with 32 or 64 simultaneous joins quicst served 26. The relay now asks again after a short pause (up to 5 s): 32, 64, 80 and 96 are all served. A second failure closed the publisher's session at about 128. libmoq tracks 128 streams per connection, and the relay never sent a FIN on the request streams it opened, so no finished FETCH was released: the publisher died after about 125 subscribers in total, however slowly they joined. The relay now finishes its half when the publisher finishes, and the quicst adapter holds or refuses a request that finds no room (`HOLD_BIDI_INPUT`) instead of failing the session. 160 simultaneous joins (drafts 18 and 22), 256 (draft 22) and 160 spaced joins are served; 160 also behind the picoquic relay. libmoq's msquic adapter does not declare that capability, so it was not covered here.


## Relay fan-out over WebTransport (2026-12-13)

`tools/relay-fanout.sh` with `ONLY="shared wt"`: 160 libmoq subscribers, MoQT draft 22, a 20 Mbit/s publisher (3.46 Gbit/s delivered), relay on 2 pinned cores, clients on 6 others, loopback, shared forwarding on. "wt" has the publisher and every subscriber on WebTransport (draft-17, both ends quicst); "shared" is raw QUIC. Relay CPU seconds per GB delivered, 20 s windows, the two alternating; all 160 subscribers received in every run.

| | run 1 | run 2 | run 3 | median |
|---|---|---|---|---|
| raw QUIC | 1.257 | 1.264 | 1.246 | 1.257 |
| WebTransport | 1.301 | 1.250 | 1.254 | 1.254 |

No measurable difference: WebTransport adds a few bytes at the start of each stream and nothing to the payload. Draft-02 (browsers) was not measured, nor were datagrams.

## aws-lc-rs in place of ring (2026-12-14)

`tools/perf-ab.sh`: the build saved before the change (ring) against the build with aws-lc-rs, run
alternately, 7 runs each, own engine at both ends, default build, loopback, i7-9700 (8 cores, powersave
governor), load 0.9 at the start. A single-connection sample is the best of 5 transfers of 200 MB,
because identical binaries land near 8 or 10.5 Gbit/s from one transfer to the next. A measure fails
when the new median is more than 5% worse and the runs do not overlap.

| Measure | ring | aws-lc-rs | change |
|---|---|---|---|
| Server CPU s per GB, 32 clients | 0.805 | 0.823 | +2.2% |
| Server CPU us per 10 KB request, 64 clients | 10.44 | 10.66 | +2.1% |
| Single connection down, Mbit/s | 10,947 | 10,871 | -0.7% |
| Single connection up, Mbit/s | 10,907 | 10,846 | -0.6% |
| Handshake CPU, both ends, us | 1591 | 345 | -78% |
| Memory per idle connection, bytes | 17,362 | 18,325 | +5.5% (fails; accepted) |
| `libquic_capi.so`, bytes | 2,618,768 | 4,849,232 | +85% |

- **CPU jitter entropy.** As first built, aws-lc seeded its generator from CPU timing noise: 34 ms on
  the first random number of every process, which showed as -19% on 200 MB transfers and in short
  processes generally. `.cargo/config.toml` turns that source off.
- **Idle memory.** Live heap grows about 860 bytes per connection, all in key objects held inside
  rustls (header protection keys 504 bytes against about 260). rustls also keeps two TLS record keys
  per connection that QUIC does not use, with either library.
- **Handshake group.** The ring build negotiated secp384r1 after a HelloRetryRequest, because
  rustls's server ranks it above X25519. The default build no longer offers secp384r1, so it now
  uses X25519 with no retry. With secp384r1 still offered, aws-lc-rs measured 639 us.
- **Not measured:** arm64, macOS, Windows, a real network, and the glibc version the libraries need
  for arm64 (a local x86_64 build in Ubuntu 22.04 needs at most 2.34, both variants).

## kuic compared like for like (2026-12-14)

Until now `quic-perf --engine kuic` ran on `quic-harness`'s baseline driver: one `recv_from` and one
`send_to` per datagram, a 50 us sleep when idle, default socket buffers and no ECN, while our engine
ran on `quic-driver` with GSO and GRO. It now runs on `kuic`'s own socket layer, `kuic-sock` (GSO,
GRO, `recvmmsg`, ECN, enlarged buffers, waits when idle), with our engine's windows (16 MiB
connection, 2 MiB stream, 256 streams) and path MTU ceiling (1452, both defaults). `strace` on a
200 MB upload: about 38 datagrams per `sendmsg` with GSO on, one with `QUIC_PERF_MAX_SEGS=1`.

Same host (i7-9700), loopback, release builds, this branch (aws-lc-rs, with the acknowledgement fix
below). Congestion control is CUBIC for both, since `kuic` has no NewReno (our default); its own
default is BBRv3. **Host settings:** `net.core.rmem_max` and `wmem_max` 8388608,
`netdev_max_backlog` 5000 (`/etc/sysctl.d/60-quic-bench.conf`). Linux's default for both buffer
limits is 212992, and every earlier section of this file was measured with that.
`tools/throughput.sh` (200 MB, one stream, median of 5), `tools/fanout.sh` (server on one core,
median of 3), `tools/measure-idle.sh 1000 0`.

| Measure | GSO | ours | kuic |
|---|---|---|---|
| Native pair down / up, Mbit/s | on | 10,085 / 9,995 | 10,045 / 9,690 |
| Native pair down / up, Mbit/s | off | 2,408 / 2,522 | 2,907 / 2,929 |
| Server CPU s per GB, 32 clients | on | 0.852 | 1.085 |
| Server CPU s per GB, 32 clients | off | 3.123 | 3.177 |
| Server CPU us per 10 KB request, 64 clients | on | 10.9 | 13.4 |
| Server CPU us per 10 KB request, 64 clients | off | 32.7 | 29.3 |
| Memory per idle connection, bytes | on | 18,157 | 26,279 |

- **Most of our earlier lead was GSO.** The native pair was reported as about 2.6 times `kuic`; like
  for like the two are level. Fan-out CPU was reported as 3.4 times lower; it is 21% lower for bulk
  and 19% lower for small requests.
- **Without GSO `kuic` is level or ahead:** 16 to 21% faster on the native pair, 10% less CPU per
  small request, level on bulk fan-out.
- **Idle memory** is still clearly ours (31% less).
- **Cross pairs, GSO on** (down / up): our client with the `kuic` server 7,263 / 10,215, the `kuic`
  client with our server 11,312 / 8,080. `kuic` sending to us (7.3 and 8.1) is still below `kuic`
  sending to itself (10.0 and 9.7); not explained.
- **Other figures from the same run:** picoquic 1.049 CPU s per GB, 12.0 us per request and 17,551
  bytes per idle connection; msquic 0.960, 13.8 and 62,914. msquic's fan-out Gbit/s is not
  comparable (it uses more than the pinned core); read its CPU columns only.
- **Binary size** (`tools/measure-size.sh`, stripped): our perf server 5,988,488 bytes, `kuic`'s
  6,187,288. The earlier "about 38% smaller" no longer holds: aws-lc added to ours.
- **Still different:** crypto libraries (ours aws-lc-rs, `kuic`'s `rind`), so the cipher code is not
  the same; `kuic` receives up to 32 messages per `recvmmsg`, ours one unless `QUIC_RECVMMSG=1`.
- Picoquic, msquic and mvfstr have no GSO switch here and are left out of GSO-off runs.

### Acknowledging while the socket drains

The first like-for-like run had one slow direction: `kuic` sending to our engine, 4.5 to 6 Gbit/s
against about 10 for the other pairs. With 416 KB socket buffers (the 212992 default, doubled by
the kernel) packets were dropped at our receiving socket, `kuic`'s window stayed near 300 to 400 KB,
and it then waited for our acknowledgements, which `quic-driver` sent only once the socket was
empty. It now sends them after every 48 KiB received. Measured with our socket held at the default
size, 1 GB on one stream:

| | before | after |
|---|---|---|
| `kuic` client uploading to our server, Gbit/s | 5.5 to 6.3 | 10.2 to 10.5 |
| our client downloading from a `kuic` server, Gbit/s | 5.4 to 5.5 | 8.5 to 9.0 |
| our client and server, Gbit/s | 10.5 to 11.3 | 10.9 to 11.0 |

- With the 8 MiB settings above there are no drops and both slow cases already run at 8 to 9 Gbit/s
  without the change; it neither helps nor hurts there.
- The threshold counts bytes, not datagrams. Counting datagrams also stopped on queues of small
  acknowledgements and cost a bulk fan-out server up to 43% more CPU.
- The cost that remains is the sender handling more acknowledgements: bulk server CPU +4.3% and
  small requests +1.8% in `tools/perf-ab.sh` against the build just before this change (engine
  as of `ecea870`), both within the 5% gate.
- Why our receiver lost more packets than `kuic`'s with the same small buffer (about 20 loss events
  in a run against 2) is not explained.

## rind in place of aws-lc-rs (2026-12-14)

Both our engine and `kuic` now take their cryptography from `rind`, so the earlier "crypto
libraries differ" caveat is gone. Same host and settings as the section above.

### Old against new

`tools/perf-ab.sh`, 7 runs each, alternating, default build, own engine at both ends:

| Measure | aws-lc-rs | rind | change |
|---|---|---|---|
| Server CPU s per GB, 32 clients | 0.858 | 0.751 | -12.5% |
| Server CPU us per 10 KB request, 64 clients | 10.89 | 9.74 | -10.6% |
| Single connection down, Mbit/s | 10,792 | 12,532 | +16.1% |
| Single connection up, Mbit/s | 10,762 | 12,325 | +14.5% |
| Handshake CPU, both ends, us | 342 | 267 | -22.1% |
| Memory per idle connection, bytes | 18,436 | 20,475 | +11.1% (fails; accepted) |
| `libquic_capi.so`, bytes | 4,849,496 | 6,081,384 | +25% |

- **Cipher.** `rind`'s provider prefers AES-128-GCM and aws-lc-rs preferred AES-256-GCM, so the
  throughput and CPU rows include that difference.
- **Idle memory.** `rind` holds its expanded key material inside the key object (`aead::Key` is
  1,152 bytes; aws-lc-rs's is 24 bytes plus a heap context).

### Against the other stacks

`tools/throughput.sh` (median of 5), `tools/fanout.sh` (median of 3), `tools/measure-idle.sh 1000 0`.
Compare within this run only: `kuic`, which did not change, measured 10% less bulk CPU than in the
section above.

| Measure | GSO | ours | kuic | picoquic | msquic |
|---|---|---|---|---|---|
| Native pair down, Mbit/s | on | 11,280 | 9,694 | 6,495 | 9,106 |
| Native pair up, Mbit/s | on | 11,319 | 9,476 | 4,690 | 8,855 |
| Native pair down / up, Mbit/s | off | 2,575 / 2,595 | 2,900 / 2,898 | | |
| Server CPU s per GB, 32 clients | on | 0.751 | 0.983 | 0.972 | 0.953 |
| Server CPU s per GB, 32 clients | off | 3.034 | 3.189 | | |
| Server CPU us per 10 KB request, 64 clients | on | 9.8 | 14.2 | 11.8 | 13.7 |
| Server CPU us per 10 KB request, 64 clients | off | 32.2 | 29.1 | | |
| Memory per idle connection, bytes | on | 20,381 | 25,997 | 18,444 | 62,087 |

- **With GSO** we are ahead of `kuic`: 16 to 19% on the native pair, 24% less bulk CPU, 31% less
  CPU per small request, 22% less idle memory. picoquic now holds an idle connection in 10% less
  than we do.
- **Without GSO** `kuic` is still ahead on the native pair (about 12%) and on small requests (10%
  less CPU); we are 5% ahead on bulk fan-out.
- **Cross pairs, GSO on** (down / up): our client with the `kuic` server 8,657 / 11,469, the `kuic`
  client with our server 11,675 / 8,661. `kuic` sending to us is still below `kuic` sending to
  itself (8,661 against 9,476 up); not explained.
- **Binary size** (`tools/measure-size.sh`, stripped perf server): ours 5,328,296 bytes (5,988,488
  with aws-lc-rs), `kuic` 6,187,480. The shared libraries grew instead, see the table above.
- Not measured: arm64, macOS, Windows, a real network.

## Full re-run at 0.4.0, with mvfstr and imquic (2026-12-15)

Commit `5123fb1` (0.4.0 plus line endings), release builds, the same host as the sections above (i7-9700, 8 cores, kernel 6.8, governor powersave, `rmem_max` and `wmem_max` 8 MiB, `netdev_max_backlog` 5000), loopback, a desktop session running. Each stage started once the CPU had been idle; the load average was 0.8 to 2.7 at the start of a stage. picoquic and msquic are the builds used in the earlier sections, mvfstr is `24214fd`, `kuic` 0.1.2, imquic `6836173` (0.0.2 alpha, `-g -O2`, Ubuntu gcc 13.3). Stages: `tools/interop.sh`, `throughput.sh` (median of 5), `throughput-mvfstr.sh` (5), `fanout.sh` (3), `measure-idle.sh`, `measure-size.sh`, `echo-bench.sh` and `perf-ab.sh` (7).

Not run: the relay fan-out (`tools/relay-fanout.sh`; the relay, libmoq and moqxr builds it needs were not set up), arm64, macOS, Windows, a real network.

### Correctness and 0.3.0 against 0.4.0

`tools/interop.sh`: 41 of 41 pass, 0 failures. `tools/perf-ab.sh`, the 0.3.0 build against this one (both newreno, own engine at both ends): bulk CPU per GB 0.763 / 0.757 (-0.8%), small requests 9.758 / 9.759 us, single connection down 12,442 / 12,454 Mbit/s and up 12,374 / 12,363, handshake 268.3 / 266.8 us, idle memory 20,557 / 20,594 B; every measure passes the gate. The rename changed no performance. `libquicst.so` is 6,024,064 bytes (6,080,672 in 0.3.0).

### Bulk transfer, one stream, 200 MB (`tools/throughput.sh`, GSO and GRO on, Mbit/s down / up)

| client \ server | own | kuic | picoquic | msquic |
|---|---|---|---|---|
| own | 11,705 / 11,567 | 8,846 / 10,732 | 8,593 / 5,736 | 8,905 / 10,121 |
| kuic | 11,853 / 8,520 | 10,078 / 9,484 | 8,538 / 5,880 | 9,416 / 9,162 |
| picoquic | 4,725 / 6,225 | 6,140 / 9,222 | 6,507 / 4,125 | 6,113 / 8,615 |
| msquic | 5,480 / 5,501 | 8,853 / 8,966 | 7,759 / 5,533 | 9,020 / 8,900 |

Native pairs, down: ours 11,705, **mvfstr 11,142** (its own tperf, 5 s, GSO), kuic 10,078, msquic 9,020, picoquic 6,507. Without GSO: ours 2,624 / 2,721, kuic 2,875 / 2,946, mvfstr 3,902 (down); our client with the kuic server 2,775 / 2,935, the kuic client with ours 2,923 / 2,828. With GSO our native pair is 5% above mvfstr's. Differences under about 30% between cross pairs are within the noise seen in earlier sections.

### Fan-out (`tools/fanout.sh`, server on core 0, clients on cores 1 to 7)

32 clients, 50 MB each, server CPU seconds per GB:

| | GSO | ours | kuic | picoquic | msquic | mvfstr |
|---|---|---|---|---|---|---|
| Gbit/s | on | 10.39 | 7.75 | 7.82 | 23.89 | 9.62 |
| cpu s/GB | on | 0.769 | 1.025 | 0.978 | 0.960 | 0.801 |
| cpu s/GB | off | 2.944 (2.199 with `sendmmsg`) | 3.147 | | | |

64 clients, 8 requests of 10 KB in flight each, 5 s, server CPU per request (us):

| | GSO | ours | kuic | picoquic | msquic |
|---|---|---|---|---|---|
| cpu us/req | on | 10.62 (9.97 with `sendmmsg`) | 13.99 | 13.36 | 14.36 |
| cpu us/req | off | 33.44 (25.94 with `sendmmsg`) | 33.46 | | |

Ours uses 25% less CPU per GB than kuic and 21% less than picoquic, and 4% less than mvfstr; per request, 24% less than kuic. Compared with 2026-12-14 every stack read 0 to 13% higher on the small-request load (ours 9.8 to 10.6, picoquic 11.8 to 13.4), so read the difference as host noise; the 0.3.0 against 0.4.0 comparison above is the clean one. msquic's first fan-out run read 0.43 Gbit/s with a 30 s wall time (the median of three, so at least two runs); a rerun of five read 23.89 Gbit/s and 0.960 s/GB. The first result is unexplained and is not used. mvfstr has no request mode here, so it is not in the small-request table.

### Idle memory (`tools/measure-idle.sh`)

| | ours | kuic | picoquic | msquic | imquic |
|---|---|---|---|---|---|
| bytes per idle connection, 1,000 connections (two runs) | 20,537 / 20,631 | 26,423 / 25,944 | 18,280 / 18,436 | 62,418 / 61,968 | fails |
| bytes per idle connection, 250 connections (two runs) | 24,166 / 24,215 | 32,636 / 32,309 | 27,557 / 27,475 | 65,748 / 66,289 | 23,527 / 23,658 |
| bytes per idle stream, 50 connections of 100 streams | 548 | 714 | 548 | 5,303 | 579 |

imquic's echo server (raw QUIC, ALPN `perf`, which the perf client can handshake with and idle on) held 200 and 250 connections but closed new ones with an internal error from 300 on, so it is compared at 250 connections, where the base process size weighs more per connection than at 1,000. mvfstr cannot take part (tperf has no idle mode). At 1,000 connections picoquic holds a connection in 11% less than we do.

### Size

Our perf server 5,328,680 bytes stripped, kuic's 6,187,480, picoquicdemo 1,096,000, secnetperf 2,869,664 plus libmsquic 3,087,896; mvfstr's tperf 4,924,656 (2026-12-11, not rebuilt). Normal dependency crates: `quicst-wire` 0, `quicst-recovery` 0, `quicst-crypto` 4, `quicst-proto` 18, kuic 74.

### imquic

imquic does not speak the perf protocol that `throughput.sh` and `fanout.sh` use, so it is not in those tables. `tools/echo-bench.sh` drives imquic's `imquic-echo-server` and a quicst echo server (`examples/echo_bench.c`, one thread, the C API) with the same client (the C API, raw QUIC, ALPN `echo`): one stream of bytes written while the server echoes them back, rate = bytes written over the time to the last echoed byte. The servers are pinned to core 0, clients to 1 to 7, imquic's logging is off.

| | quicst | imquic |
|---|---|---|
| single connection, 200 MB, Mbit/s each way | 5,889 | 1,047 |
| 32 clients of 5 MB: Gbit/s, server cpu s per GB echoed | 2.64, 2.94 | 0.43, 18.56 |
| 32 clients of 20 MB: Gbit/s, server cpu s per GB echoed | 2.46, 3.20 | 0.10, 80.53 (51.6 s wall) |

imquic is 5.6 times slower on one connection, and with many busy connections it slows far more: 32 clients of 50 MB each (and 16 of 50 MB) did not finish in 60 to 120 s, and its CPU per GB grows from 18.6 to 80.5 as the transfers get longer. The echo server is a demonstration program and the other stacks' servers were not driven this way, so these figures say little about imquic's MoQ relay; they do show it is far from the other stacks on raw transfer. What each side does is not the same either: ours is a polling C API in one thread, imquic's is its own loop.

### Reproducing

```sh
tools/echo-bench.sh <cert-dir>      # needs imquic built next to this checkout (IMQUIC=...)
tools/measure-idle.sh 250 0 <picoquicdemo> <cert-dir> <secnetperf> <msquic-lib-dir>   # includes imquic
```
