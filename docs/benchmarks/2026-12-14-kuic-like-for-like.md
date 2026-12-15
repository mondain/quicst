# kuic compared like for like (2026-12-14)

[Back to the benchmarks index](../BENCHMARKS.md)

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
limits is 212992, and every earlier page was measured with that.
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
