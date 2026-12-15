# Full re-run after sendmmsg, recvmmsg, SO_REUSEPORT, drain events, post-quantum (2026-12-12)

[Back to the benchmarks index](../BENCHMARKS.md)

> **The `kuic` figures in this section are not like for like and are superseded** by [kuic compared like for like](2026-12-14-kuic-like-for-like.md): `kuic` ran here on a one-datagram-per-syscall driver, without GSO or GRO, against our batched one.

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

What this does not show: nothing here exercises the new features (many workers, many peers, `sendmmsg` / `recvmmsg` on, post-quantum, BBR, ECN); those have their own pages (see the [index](../BENCHMARKS.md)). There is still no many-connection fan-out comparison against the other stacks, and no run off loopback.
