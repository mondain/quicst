# sendmmsg fan-out (2026-12-12)

[Back to the benchmarks index](../BENCHMARKS.md)

`cargo test -p quicst-udp --release fanout -- --ignored --nocapture`: one socket sends to 64 loopback peers, `send` per message against one `send_many` (32 messages per `sendmmsg`), best of 5, nanoseconds per datagram. The time includes draining the 64 receive queues, which dominates on loopback, so the true saving on the sending side is larger than shown but not measured separately.

| Datagrams per message | `send` | `send_many` | Change |
|---|---|---|---|
| 1 | 3004 | 2770 | -8% |
| 4 (GSO) | 897 | 823 | -8% |
| 16 (GSO) | 313 | 292 | -7% |

Not measured: a NIC rather than loopback, a real relay workload, CPU time of the sender alone.

### recvmmsg fan-in

`cargo test -p quicst-udp --release recv_fanin -- --ignored --nocapture`: 64 senders, one 200-byte datagram each per round, one receiver; time spent in the receive calls only, best of 5. `recv` 501 ns per datagram, `recv_many` (up to 8 slots of 64 KiB per call) 398 ns, about 21% less. GRO does not help here because the datagrams come from different peers. Loopback only; not the default yet. By the ADR-0002 rule (adopt only on a clear win) it stays opt-in. The test suite passes with `QUIC_SENDMMSG=1` as well.
