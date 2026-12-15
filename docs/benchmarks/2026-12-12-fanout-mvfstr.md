# Fan-out comparison and the mvfstr target (2026-12-12)

[Back to the benchmarks index](../BENCHMARKS.md)

> **The `kuic` figures in this section are not like for like and are superseded** by [kuic compared like for like](2026-12-14-kuic-like-for-like.md): `kuic` ran here on a one-datagram-per-syscall driver, without GSO or GRO, against our batched one.

New: `tools/fanout.sh`. Many client processes against one server of each stack; the server is pinned with `taskset` to fixed cores, the clients to the others, and the server's CPU is read from `/proc` (user plus system, all threads). One client (our own engine, which speaks the perf ALPN to all four servers) loads picoquic, msquic, kuic and our server, so the server is the only variable; mvfstr cannot speak that protocol, so it is loaded by its own `tperf` clients (see the caveat below). The metric that survives the caveats is **server CPU seconds per GB served** (bulk) or **per request** (small). Host: i7-9700, 8 cores, loopback, median of 3.

### What the first run found

The first fan-out run showed our server at 2.9 CPU-seconds per GB against 0.97 for picoquic and 0.94 for msquic, although a single connection runs at 8 to 9 Gbit/s. `Endpoint::poll_transmit` moved to the next connection after every datagram, so with many connections consecutive datagrams went to different peers and the driver could not build a GSO burst: one datagram per `sendmsg`. It now stays on a connection for up to 64 datagrams (`BURST`) before moving on. CPU per GB fell from 2.87 to 1.05 and aggregate throughput from 2.4 to 7.5 Gbit/s on the same run. The single-connection benchmarks could not show this.

### Single connection, native pair, against mvfstr

Target set for this round: exceed mvfstr. Method as in the mvfstr section of the [throughput matrix](2026-12-11-throughput-matrix.md) (server pinned to core 0, client to core 1, mvfstr's `tperf` with GSO on, ours 2 GB download), five alternating runs after the changes below:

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
