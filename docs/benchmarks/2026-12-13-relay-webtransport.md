# Relay fan-out over WebTransport (2026-12-13)

[Back to the benchmarks index](../BENCHMARKS.md)

`tools/relay-fanout.sh` with `ONLY="shared wt"`: 160 libmoq subscribers, MoQT draft 22, a 20 Mbit/s publisher (3.46 Gbit/s delivered), relay on 2 pinned cores, clients on 6 others, loopback, shared forwarding on. "wt" has the publisher and every subscriber on WebTransport (draft-17, both ends quicst); "shared" is raw QUIC. Relay CPU seconds per GB delivered, 20 s windows, the two alternating; all 160 subscribers received in every run.

| | run 1 | run 2 | run 3 | median |
|---|---|---|---|---|
| raw QUIC | 1.257 | 1.264 | 1.246 | 1.257 |
| WebTransport | 1.301 | 1.250 | 1.254 | 1.254 |

No measurable difference: WebTransport adds a few bytes at the start of each stream and nothing to the payload. Draft-02 (browsers) was not measured, nor were datagrams.
