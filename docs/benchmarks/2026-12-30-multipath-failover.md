# Multipath failover and what it costs (2026-12-30)

[Back to the benchmarks index](../BENCHMARKS.md)

The multipath work on top of 0.5.1, release builds, the usual host (i7-9700, 8 cores, kernel 6.8, a desktop session running).

### How long the data stands still

`tools/multipath-netns.sh`: client and server in two network namespaces joined by two virtual links, each with 25 ms of delay each way (50 ms round trip) and no other impairment. The first link fails in the middle of a transfer and comes back about 3 s later. The number is the longest time in which the client received nothing. Ten runs, all passing: no data lost, and the traffic went back to the first link every time. Five more runs with the code of 0.6.0 passed too, with 110 to 175 ms.

| Failure | Traffic | Median | Range |
|---|---|---|---|
| The link swallows everything | server sends as fast as it can | 151 ms | 151 to 173 ms |
| The link swallows everything | client sends 4 KB every 33 ms | 111 ms | 110 to 144 ms |
| The client's interface goes down | server sends as fast as it can | 128 ms | 100 to 174 ms |
| The client's interface goes down | client sends 4 KB every 33 ms | 111 ms | 110 to 146 ms |

A round trip of 50 ms is part of each number. The script fails a case above 200 ms (bulk) or 230 ms (frames).

With picoquic on one side, over the same links: our client against its server lost no data and went back to the first link, with a longest gap of 316, 384 and 336 ms in three runs. Our client gave up on the link about as soon as with our own server; the rest was not traced. Its client against our server finished after the first link was cut for good. That case is not timed.

### What it costs a connection with one path

`tools/perf-ab.sh compare`, `main` at 4c6b7a0 (0.5.1) against 0.6.0 with multipath off, medians of 7 runs, loopback:

| Measure | Before | After | Change |
|---|---|---|---|
| Bulk, server CPU s per GB | 0.691 | 0.721 | +4.3% |
| Small requests, server CPU us each | 9.312 | 9.758 | +4.8% |
| One connection down, Mbit/s | 13,874 | 13,108 | -5.5% (over the limit) |
| One connection up, Mbit/s | 13,749 | 13,081 | -4.9% |
| Handshake, us | 267.7 | 269.5 | +0.7% |
| Idle connection, bytes | 19,406 | 19,484 | +0.4% |
| `libquicst.so`, bytes | 6,020,512 | 6,214,600 | +3.2% |

The gate allows 5%, and one connection down fails it. A second comparison of the transfers alone, 20 rounds with the builds in rotating order, puts the cost at 6.1% down and 4.7% up, each within about 0.6 points; a second copy of the old build came within 0.5% of the first. Nearly all of it is the multipath work: the build before the last stream fixes was 5.4% and 3.9% slower. At these speeds the CPU is the limit; a slower network link should not show it.

**After 0.6.0** most of it is gone. The same comparison of 0.5.1 with the next version (1eef66c):

| Measure | 0.5.1 | After | Change |
|---|---|---|---|
| Bulk, server CPU s per GB | 0.691 | 0.703 | +1.7% |
| Small requests, server CPU us each | 9.383 | 9.549 | +1.8% |
| One connection down, Mbit/s | 13,909 | 13,762 | -1.1% |
| One connection up, Mbit/s | 13,610 | 13,362 | -1.8% |
| Handshake, us | 266.9 | 270.3 | +1.3% |
| Idle connection, bytes | 19,394 | 19,435 | +0.2% |
| `libquicst.so`, bytes | 6,020,512 | 6,233,200 | +3.5% |

Building each commit of the multipath work and counting the server's instructions with `perf stat` put the whole cost on the one that lets a connection have more than one path (4de7e54): the functions that run for every packet looked up their path by number, some of them many times, and asked each time whether it was the first. They are now compiled separately for the first path. The rest of the gain is older: three temporary lists for each packet sent, nearly always empty.

The state of a path adds about 850 bytes to a connection. Releasing the handshake buffers once the handshake is confirmed, part of the same work, makes up for it.

### Interop

`tools/interop.sh`: 49 of 49 pass. Eight cases are new: seven with picoquic (draft 20 of multipath, the same code points as RFC 10069) as client and as server, using a second path, with one path reported down and with each path abandoned; and a connection to kuic 0.1.2, which does not offer multipath and stays on one path.

### Not measured

Real Wi-Fi and cellular, two relays, links with loss or a changing rate, and the cost of a connection that has two paths open.
