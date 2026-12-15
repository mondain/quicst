# Relay fan-out with shared forwarding (2026-12-12)

[Back to the benchmarks index](../BENCHMARKS.md)

`tools/relay-fanout.sh`: one moqxr publisher, the red5 relay on 2 pinned cores, 30 libmoq subscribers on 6 others, all loopback, MoQT draft 16, subscribers joining 0.2 s apart. "copy" is the quicst relay with `-Dquicst.shared.forward=false`; "shared" hands a payload of 4 KiB or more to the transport once per object. Relay CPU seconds per GB delivered, median of 3 alternating 20 s windows; every subscriber received every time.

| publisher rate (delivered) | quicst copy | quicst shared | picoquic |
|---|---|---|---|
| 20 Mbit/s (0.64 Gbit/s) | 5.84 | 5.16 | 5.85 |
| 60 Mbit/s (1.91 Gbit/s) | 2.15 | 2.07 | 2.22 |
| 120 Mbit/s (3.8 Gbit/s) | 1.36 | 1.13 | 1.59 |

Read the 20 Mbit/s row as noise: single runs ranged from 2.9 to 5.2 for shared. At 120 Mbit/s shared forwarding used 17% less relay CPU than copying and 29% less than the picoquic relay; at 60 the gain is about 4%. The relay never used more than one of its two cores, so this is CPU cost at a fixed load, not a throughput limit.

### Many subscribers joining at once (drafts 18 and 22)

The relay sends the publisher one catalog FETCH per subscriber, and a libmoq publisher holds 16 at once. It refused the rest as `EXCESSIVE_LOAD`, which the relay passed on, so with 32 or 64 simultaneous joins quicst served 26. The relay now asks again after a short pause (up to 5 s): 32, 64, 80 and 96 are all served. A second failure closed the publisher's session at about 128. libmoq tracks 128 streams per connection, and the relay never sent a FIN on the request streams it opened, so no finished FETCH was released: the publisher died after about 125 subscribers in total, however slowly they joined. The relay now finishes its half when the publisher finishes, and the quicst adapter holds or refuses a request that finds no room (`HOLD_BIDI_INPUT`) instead of failing the session. 160 simultaneous joins (drafts 18 and 22), 256 (draft 22) and 160 spaced joins are served; 160 also behind the picoquic relay. libmoq's msquic adapter does not declare that capability, so it was not covered here.
