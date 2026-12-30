# Benchmarks and correctness gate

Goal: compare this stack (our own engine, `quicst`) against msquic, picoquic, `kuic`, mvfstr and imquic using QUIC performance tests that already exist, so results are not self-authored workloads. This page holds the method, the standing caveats and the latest headline numbers; every measurement run has its own dated page under [`docs/benchmarks/`](benchmarks/), listed below with the newest first.

Run all stacks on the same host, compiler/profile, packet sizes, congestion controller and network impairment settings. Record pinned commit SHAs, crate versions, OS/kernel/CPU/NIC, and CPU governor/affinity.

## Latest results (2026-12-15, quicst 0.4.0)

From [the full re-run](benchmarks/2026-12-15-full-rerun-0.4.0.md). One host, loopback, a desktop session running: differences under about 30% between cross pairs are within the noise.

| Measure | quicst | kuic | picoquic | msquic | mvfstr | imquic |
|---|---|---|---|---|---|---|
| Bulk, one stream, native pair, GSO, Mbit/s down | 11,705 | 10,078 | 6,507 | 9,020 | 11,142 | not run (no perf protocol) |
| Bulk, GSO off, Mbit/s down | 2,624 | 2,875 | | | 3,902 | |
| 32 clients, server CPU s per GB, GSO | 0.769 | 1.025 | 0.978 | 0.960 | 0.801 | |
| 64 clients, small requests, server CPU us per request, GSO | 10.62 | 13.99 | 13.36 | 14.36 | | |
| Idle connection, bytes (1,000 connections) | 20,537 | 26,423 | 18,280 | 62,418 | | fails above about 250 |
| Echo, one connection, 200 MB, Mbit/s | 5,889 | | | | | 1,047 |

Interop: 41 of 41 cases pass (49 of 49 with the multipath cases, 2026-12-30). 0.3.0 against 0.4.0 (the `quic-*` to `quicst-*` rename): every measure within 1%.

## Host and standing caveats

- One host: i7-9700, 8 cores, kernel 6.8, governor powersave, `net.core.rmem_max` and `wmem_max` 8 MiB, `netdev_max_backlog` 5000. Loopback only; the clients and the server share the machine (server pinned to core 0, clients to the others).
- Pages up to and including [aws-lc-rs in place of ring](benchmarks/2026-12-14-aws-lc-rs.md) were measured with the Linux default socket buffers (212992); later pages use the 8 MiB settings above, so absolute numbers are higher. Compare within a page.
- Do not read differences under about 30% as real; the same code moved 0 to 13% between runs on different days.
- `kuic` figures dated before [kuic compared like for like](benchmarks/2026-12-14-kuic-like-for-like.md) mixed a GSO driver (ours) with a non-GSO one (`kuic`'s); use that page for `kuic`. The pages concerned carry a banner.
- No run off loopback, across hosts, on arm64, macOS or Windows, on a lossy link, or against a real ECN-marking bottleneck.
- mvfstr is measured with its own `tperf` protocol (a different protocol and timing method); imquic cannot speak the perf protocol and is compared through an echo workload; it is built on picoquic, so its numbers measure its own layer.
- Interop status: batch streams interoperate across all stacks; picoquic's media and datagram extensions are not implemented in `quic-perf`.

## Where to look

| Question | Page |
|---|---|
| Do the stacks interoperate? | [Interop](benchmarks/2026-12-11-interop.md), [41 cases at 0.4.0](benchmarks/2026-12-15-full-rerun-0.4.0.md) |
| Single-connection speed against the others | [0.4.0 re-run](benchmarks/2026-12-15-full-rerun-0.4.0.md), [kuic like for like](benchmarks/2026-12-14-kuic-like-for-like.md), [throughput matrix](benchmarks/2026-12-11-throughput-matrix.md) |
| Many clients, CPU per GB and per request | [0.4.0 re-run](benchmarks/2026-12-15-full-rerun-0.4.0.md), [fan-out and the mvfstr target](benchmarks/2026-12-12-fanout-mvfstr.md) |
| Memory per connection and stream, binary size | [0.4.0 re-run](benchmarks/2026-12-15-full-rerun-0.4.0.md), [memory and size](benchmarks/2026-12-11-memory-and-size.md) |
| What a crypto provider change cost | [rind](benchmarks/2026-12-14-rind.md), [aws-lc-rs](benchmarks/2026-12-14-aws-lc-rs.md) |
| Batching the UDP socket | [sendmmsg and recvmmsg](benchmarks/2026-12-12-udp-batching.md) |
| Relay fan-out | [shared forwarding](benchmarks/2026-12-12-relay-fanout.md), [WebTransport](benchmarks/2026-12-13-relay-webtransport.md) |
| A feature (PMTU, Retry, migration, congestion control, ECN, 0-RTT, reset) | [feature checks](benchmarks/2026-12-11-feature-checks.md) |
| How long data stands still when a link fails | [multipath failover](benchmarks/2026-12-30-multipath-failover.md) |
| imquic | [echo benchmark](benchmarks/2026-12-15-full-rerun-0.4.0.md) |

## All pages, newest first

| Date | Page | What it holds |
|---|---|---|
| 2026-12-30 | [Multipath failover and what it costs](benchmarks/2026-12-30-multipath-failover.md) | Stall when a link fails, over two virtual links; the cost to a connection with one path. |
| 2026-12-15 | [Full re-run at 0.4.0, with mvfstr and imquic](benchmarks/2026-12-15-full-rerun-0.4.0.md) | Every benchmark re-run; 0.3.0 against 0.4.0; imquic (a layer on picoquic) through an echo benchmark. **Current.** |
| 2026-12-14 | [rind in place of aws-lc-rs](benchmarks/2026-12-14-rind.md) | Old against new, and against the other stacks. |
| 2026-12-14 | [kuic compared like for like](benchmarks/2026-12-14-kuic-like-for-like.md) | Same GSO/GRO driver and socket buffers on both sides; the reference for `kuic`. |
| 2026-12-14 | [aws-lc-rs in place of ring](benchmarks/2026-12-14-aws-lc-rs.md) | Gate table and library sizes for the first crypto change. |
| 2026-12-13 | [Relay fan-out over WebTransport](benchmarks/2026-12-13-relay-webtransport.md) | WebTransport mode of the relay benchmark. |
| 2026-12-12 | [Relay fan-out with shared forwarding](benchmarks/2026-12-12-relay-fanout.md) | Large payloads through shared buffers; many subscribers joining at once. |
| 2026-12-12 | [Fan-out comparison and the mvfstr target](benchmarks/2026-12-12-fanout-mvfstr.md) | `tools/fanout.sh`, the poll_transmit fix, bulk and small-request fan-out. `kuic` figures superseded. |
| 2026-12-12 | [Full re-run after sendmmsg, recvmmsg, SO_REUSEPORT, drain events, post-quantum](benchmarks/2026-12-12-full-rerun.md) | `kuic` figures superseded. |
| 2026-12-12 | [sendmmsg fan-out and recvmmsg fan-in](benchmarks/2026-12-12-udp-batching.md) | The ADR-0002 experiment. |
| 2026-12-11 | [Per-feature checks](benchmarks/2026-12-11-feature-checks.md) | PMTU, Retry and stateless responses, migration, polling cost, AEAD limits, congestion control, ECN, resumption, preferred address, reliable reset. |
| 2026-12-11 | [Bulk throughput matrix and mvfstr](benchmarks/2026-12-11-throughput-matrix.md) | The first all-against-all matrix; the key update bug it found. `kuic` figures superseded. |
| 2026-12-11 | [Idle memory, per-stream memory, size, dependencies](benchmarks/2026-12-11-memory-and-size.md) | First measurement and the re-check after hardening. `kuic` figures superseded. |
| 2026-12-11 | [Interop results](benchmarks/2026-12-11-interop.md) | First interop runs of the three stacks and of our engine. |

## Common harness

- **Protocol:** draft-banks-quic-performance (ALPN `perf`), client-driven. msquic implements it as `secnetperf` (`msquic/src/perf`); picoquic implements it as quicperf. This project adds a server (and client) speaking it, so one unmodified client can drive every server, and every client can drive one server.
- **Secondary:** `mvfstr-tperf` speaks mvfst's tperf protocol; it is a different protocol, so it is compared on its own method (see the pages above).
- **Scripts:** `tools/interop.sh`, `throughput.sh`, `throughput-mvfstr.sh`, `fanout.sh`, `measure-idle.sh`, `measure-size.sh`, `echo-bench.sh`, `relay-fanout.sh`, `perf-ab.sh` (old build against new, with `perf-gate.py`), and the ignored cargo tests for handshake cost, post-quantum cost and the UDP fan-out and fan-in.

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
- No unexplained per-packet instruction regression above 1% on unnegotiated paths, consistent with kuic's own `just bench-kuic count` gate. `tools/perf-ab.sh` runs this as an old-against-new gate.
- Report full tables with confidence intervals and run counts. No single-number claims.

## Not yet measured

BBR on a real lossy link, ECN against a real CE-marking bottleneck, anything off loopback or across hosts, `io_uring`, latency under fan-out, an imquic relay comparison (its relay did not deliver the catalog to the libmoq receiver), and the relay fan-out at 0.4.0 (the builds it needs were not set up for the 2026-12-15 run). `docs/FEATURE_MATRIX.md` summarises what is implemented and verified.

## Adding a page

Put a new run in `docs/benchmarks/YYYY-MM-DD-topic.md`, give it a `[Back to the benchmarks index](../BENCHMARKS.md)` line under the title, add a row at the top of the table above, and update "Latest results" if it supersedes them. If a page makes an older page's figures obsolete, add a banner to the older page that links to the new one.
