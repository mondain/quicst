# Multipath failover and what it costs (2026-12-30)

[Back to the benchmarks index](../BENCHMARKS.md)

The multipath work on top of 0.5.1, release builds, the usual host (i7-9700, 8 cores, kernel 6.8, a desktop session running).

### How long the data stands still

`tools/multipath-netns.sh`: client and server in two network namespaces joined by two virtual links, each with 25 ms of delay each way (50 ms round trip) and no other impairment. The first link fails in the middle of a transfer and comes back about 3 s later. The number is the longest time in which the client received nothing. Ten runs, all passing: no data lost, and the traffic went back to the first link every time.

| Failure | Traffic | Median | Range |
|---|---|---|---|
| The link swallows everything | server sends as fast as it can | 151 ms | 151 to 173 ms |
| The link swallows everything | client sends 4 KB every 33 ms | 111 ms | 110 to 144 ms |
| The client's interface goes down | server sends as fast as it can | 128 ms | 100 to 174 ms |
| The client's interface goes down | client sends 4 KB every 33 ms | 111 ms | 110 to 146 ms |

A round trip of 50 ms is part of each number. The script fails a case above 200 ms (bulk) or 230 ms (frames).

With picoquic on one side, over the same links: our client against its server lost no data and went back to the first link, with a longest gap of 316, 384 and 336 ms in three runs. Our client gave up on the link about as soon as with our own server; the rest was not traced. Its client against our server finished after the first link was cut for good. That case is not timed.

### What it costs a connection with one path

`tools/perf-ab.sh compare`, `main` at 4c6b7a0 against this work with multipath off, medians of 7 runs, loopback:

| Measure | Before | After | Change |
|---|---|---|---|
| Bulk, server CPU s per GB | 0.685 | 0.709 | +3.5% |
| Small requests, server CPU us each | 9.309 | 9.669 | +3.9% |
| One connection down, Mbit/s | 14,002 | 13,350 | -4.7% |
| One connection up, Mbit/s | 13,742 | 13,194 | -4.0% |
| Handshake, us | 267.6 | 271.1 | +1.3% |
| Idle connection, bytes | 19,394 | 19,439 | +0.2% |
| `libquicst.so`, bytes | 6,020,512 | 6,213,152 | +3.2% |

All within the 5% gate, but the CPU and throughput cost is real: earlier comparisons during this work gave the same 3 to 5%. The state of a path adds about 850 bytes to a connection. Releasing the handshake buffers once the handshake is confirmed, part of the same work, makes up for it.

### Interop

`tools/interop.sh`: 49 of 49 pass. Eight cases are new: seven with picoquic (draft 20 of multipath, the same code points as RFC 10069) as client and as server, using a second path, with one path reported down and with each path abandoned; and a connection to kuic 0.1.2, which does not offer multipath and stays on one path.

### Not measured

Real Wi-Fi and cellular, two relays, links with loss or a changing rate, and the cost of a connection that has two paths open.
