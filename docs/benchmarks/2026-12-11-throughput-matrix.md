# Bulk throughput matrix and mvfstr (2026-12-11)

[Back to the benchmarks index](../BENCHMARKS.md)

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

> **The `kuic` figures in this section are not like for like and are superseded** by [kuic compared like for like](2026-12-14-kuic-like-for-like.md): `kuic` ran here on a one-datagram-per-syscall driver, without GSO or GRO, against our batched one.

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
- **Larger datagrams are unlocked by path MTU probing** ([feature checks](2026-12-11-feature-checks.md)). With the ceiling raised to 9000 bytes (`QUIC_PERF_MTU=9000`, loopback only), our native pair reaches 11.9 to 15.6 Gbit/s down and 12.0 to 15.3 up in three runs. That is not comparable with the table: the other stacks were not given a jumbo-frame ceiling.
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
