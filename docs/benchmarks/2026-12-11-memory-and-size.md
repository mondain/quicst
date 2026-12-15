# Idle memory, per-stream memory, binary size, dependencies (2026-12-11)

[Back to the benchmarks index](../BENCHMARKS.md)

> **The `kuic` figures in this section are not like for like and are superseded** by [kuic compared like for like](2026-12-14-kuic-like-for-like.md): `kuic` ran here on a one-datagram-per-syscall driver, without GSO or GRO, against our batched one.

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

> **The `kuic` figures in this section are not like for like and are superseded** by [kuic compared like for like](2026-12-14-kuic-like-for-like.md): `kuic` ran here on a one-datagram-per-syscall driver, without GSO or GRO, against our batched one.

Changes measured: handshake timeout, connection and pending-handshake caps, Initial authentication before state is created, out-of-order chunk cap, receive datagram cap, replay floor, packet-number skipping for optimistic-ACK detection, extra per-connection fields. Same scripts, same host, release builds.

Throughput (`tools/throughput.sh`, 200 MB, median of 3, Mbit/s down / up): native pair **8,773 / 8,756** against 9,049 / 9,114 in the [throughput matrix](2026-12-11-throughput-matrix.md), 3% apart and inside the host's noise (do not read differences under about 30% as real). The other rows moved within the same noise; the full matrix is not reproduced here.

Idle connection memory (`tools/measure-idle.sh 1000 0`, two runs): own 15,716 and 15,896 B, kuic 27,852 and 27,480, picoquic 18,305 and 18,485, msquic 67,297 and 66,428. Every stack read about 2 KB higher than in the first measurement above (own 13,900, picoquic 15,800), so the host baseline moved between runs and absolute numbers are not comparable across days. Within one session the order is unchanged: own is about 14% below picoquic, about 44% below kuic, about 76% below msquic. I did not isolate how much of our own increase comes from the new fields; the one regression this pass found (a flat out-of-order chunk cap that broke Retry interop under loss recovery) was caught by `tools/interop.sh` and fixed with a cap that grows with the bytes held.

## Per-stream memory, binary size, dependency count

> **The `kuic` figures in this section are not like for like and are superseded** by [kuic compared like for like](2026-12-14-kuic-like-for-like.md): `kuic` ran here on a one-datagram-per-syscall driver, without GSO or GRO, against our batched one.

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
