# Path MTU discovery (2026-12-11)

[Back to the benchmarks index](../BENCHMARKS.md)

The engine starts at 1200-byte datagrams and, once the handshake is confirmed, probes (RFC 8899 style): a PING padded to the largest size worth trying (our configured `max_mtu`, default 1452, capped by the peer's `max_udp_payload_size`). Acknowledged: that becomes the datagram size. Lost: bisect between the known-good size and the failed size, stopping when within 16 bytes. A too-large datagram that the kernel refuses (`EMSGSIZE`) is treated as a drop. Probes carry only PING and padding, so a lost probe needs no retransmission. Tests (virtual network with a link MTU): `the_datagram_size_grows_to_the_ceiling_on_a_clear_path`, `the_datagram_size_settles_just_under_a_path_limit` (1350-byte link settles within 1334 to 1350), `a_minimum_size_path_stays_at_1200`, `probing_can_be_disabled`; the first two fail with probing disabled.

Known limits: a probe lost to ordinary congestion is read as an MTU limit and is not retried; the lost probe is also counted by loss recovery as congestion loss (small cwnd cost) (fixed 2026-12-22: probes no longer count, and the cost was not small, 3.4 s instead of 0.6 s for 5 MB over a 1380-byte, 40 ms path); there is no black-hole detection (a path whose MTU later shrinks is not noticed); the search never raises `hi` again after a failure.

## Stateless responses: Retry, Version Negotiation, Stateless Reset (2026-12-11)

Implemented in `quic-proto` (`Endpoint` and `Connection`), tested in `crates/quic-proto/tests/stateless.rs` (8 tests) and in the interop script:

- **Retry (RFC 9000 section 8.1, RFC 9001 section 5.8).** `Endpoint::set_retry(true)` makes the server answer a first Initial with a Retry and create no connection state. The token is a ChaCha20-Poly1305 seal of the client's address, the original destination ID and a timestamp, under a key derived from the endpoint secret; it is good for 10 s and only from the address it was issued to. A client follows a Retry only once, only before any other server packet, and only if the integrity tag over its original destination ID verifies; it re-keys its Initial packets, resends the ClientHello with the token, and checks `original_destination_connection_id` and `retry_source_connection_id` in the server's transport parameters. A server that accepted a Retry-validated client treats the address as validated, so the anti-amplification limit does not apply. An invalid or expired token is answered with a fresh Retry.
- **Version Negotiation (RFC 9000 section 6).** A long header with an unsupported version and a datagram of at least 1,200 bytes gets a Version Negotiation listing version 1; smaller ones get nothing (it would amplify). A client that receives one before any real server packet and without version 1 in the list closes; one that lists version 1 is ignored.
- **Stateless Reset (RFC 9000 section 10.3).** Reset tokens are HMAC-SHA256 of the connection ID under the endpoint secret, so `Endpoint::set_secret` lets a restarted server still reset its previous connections. A short-header packet for an unknown connection gets a reset of 43 to 62 bytes (always smaller than the trigger, nothing for packets of 22 bytes or fewer); clients index the token from the server's transport parameters and close when a datagram ends in it, also when it is too short to parse as a short header.
- At most 32 stateless packets are queued at a time.

Mutation checks: with the Retry tag check removed, `a_forged_retry_is_ignored` fails; with the address binding removed, `a_retry_token_is_only_good_for_the_address_it_was_issued_to` fails. A first version of the reset path failed one run in three because a reset can be shorter than a parsable short header (29 bytes); it now checks the token before the full header parse.

Not done: NEW_TOKEN for returning clients, rate limiting by source address (only the global queue cap), rotating the endpoint secret, Retry in response to server load, version negotiation fallback to other versions (we speak only version 1), 0-RTT.

## Connection IDs, path validation and migration (2026-12-11)

`quic-proto` now manages connection IDs and follows or starts path changes (RFC 9000 sections 5.1, 8 and 9). Tests in `crates/quic-proto/tests/migration.rs` (6) and three picoquic interop cases (`-f 1` NAT rebinding, `-f 3` migration to a new address, `-u 200` client key update; all complete a 20 MB download through our server).

- **Connection IDs.** We advertise `active_connection_id_limit` (default 4, `Config::active_cid_limit`) and, once the handshake is done, issue NEW_CONNECTION_ID up to the peer's limit; RETIRE_CONNECTION_ID from the peer frees one and triggers a replacement. The peer's IDs are kept sorted; `retire_prior_to` is honoured, duplicates with a different ID are a protocol violation, and exceeding our limit is `CONNECTION_ID_LIMIT_ERROR`. Lost NEW_CONNECTION_ID and RETIRE frames are resent. Reset tokens come from the endpoint secret, so every issued ID is covered by Stateless Reset. `Endpoint` mirrors issued and retired IDs into its routing table and indexes every reset token the peer announces.
- **Following the peer.** A connection takes the source address of the newest authenticated non-probing packet. The endpoint no longer overwrites a connection's remote address on every datagram that carries a known connection ID, which let a forged or replayed packet redirect traffic; now only a packet that authenticates, is newer than anything seen, and is not just probing can move a connection, and then only provisionally. The server challenges the new address (PATH_CHALLENGE, resent at PTO), rotates to a fresh peer connection ID, and until the response arrives sends no more than three times what it received from that address. If no response comes within three PTO the connection goes back to the previous address. A challenge arriving from an address that is not the current path is answered in a packet of its own to that address.
- **Starting a migration.** `Endpoint::migrate(handle, now)` switches a client to the next peer connection ID, retires the old one and challenges the path; the application starts sending from a new local port or address at the same time.

Tests fail when the pieces are removed: without issuing IDs the repeated-migration test fails (eight migrations in a row need replacement IDs, so retirement and re-issue are exercised); without the amplification cap the three-times test fails; without the fallback the never-answers test fails; without the retire handling the repeated-migration test fails. A forged packet (valid connection ID, garbage payload) and a replayed genuine packet from another address do not move the connection.

Congestion state: when the peer's IP address changes (or we migrate) the RTT estimate and congestion controller go back to their initial values (RFC 9000 section 9.4); a port change alone keeps them, as a NAT rebinding is usually the same route. Test: `a_new_address_resets_rtt_and_window_but_a_new_port_does_not`.

Not done: preferred_address, `disable_active_migration`, multiple simultaneous paths, a client policy for when to migrate, and the driver side (the perf client does not yet open a second socket to migrate).

## Endpoint polling cost (2026-12-11)

`Endpoint::poll_transmit` collected and sorted every connection handle on each call, and `poll_timeout` and `handle_timeout` walked every connection, so the cost of one poll grew linearly with the number of connections even when all were idle. The endpoint now tracks the connections that may have something to do (touched by a datagram, a timer, an application call through `connection()`, or a new connection), keeps timers in an ordered set, and looks at closed-connection candidates only in `reap_closed`. `crates/quic-proto/tests/scaling.rs` measures an idle poll (`poll_transmit` plus `poll_timeout`, release build): 10 ns with 20 connections and 11 ns with 400. The previous behaviour, emulated by scanning every connection, measured 910 ns with 20 and 32,700 ns with 400, and the test fails on it. Caveat: the test holds only idle connections; an endpoint where thousands of connections are busy still does work proportional to the busy ones, as it should.

Idle memory per connection after the connection ID pool, path and endpoint bookkeeping: 15,683 bytes at 1,000 connections (was about 14,350 before connection IDs and paths were added; picoquic about 15,800, kuic about 27,600, msquic about 66,800).

## AEAD limits and scheduled key updates (2026-12-11)

RFC 9001 section 6.6 limits how many packets one key may protect (confidentiality limit: 2^23 for AES-GCM) and how many may fail authentication (integrity limit). The connection now counts 1-RTT packets sent per key generation and failed ones per receive key, taking the limits from the TLS library's own keys. It starts a key update on its own after `Config::key_update_interval` packets (default 2^23, and never later than half the cipher's limit, so 2^22 for AES-GCM; 0 turns the schedule off). If the confidentiality limit is reached without a completed update the connection closes with AEAD_LIMIT_REACHED (0xf) instead of exceeding it; so does reaching the integrity limit. `Config::packet_limit` is a hard cap below the cipher's, used by the test. `Stats::key_updates` counts completed updates.

Tests (`crates/quic-proto/tests/aead_limits.rs`): with an interval of 150 packets a 3 MB upload crosses at least five updates on each side with nothing dropped as undecryptable and the data intact; with the schedule off no update happens; with scheduling off and a cap of 300 the sender stops at about 300 packets and closes with 0xf (an unlimited sender sends over a thousand in the same time). Disabling the cap or the schedule fails the corresponding test. Interop: `QUIC_PERF_KU_INTERVAL=500` makes our engine update every 500 packets in both roles; picoquic and msquic clients and servers follow through 20 to 30 MB transfers (5 new cases).

Limits of this: the integrity limit is checked but never reached in a test (2^36 or more failures), and our own Initial keys are not limit-checked (Initial packets are few).

## Congestion control choices (2026-12-11)

`Config::congestion_control` (also `qs_config.congestion_control`, `QUIC_PERF_CC` in quic-perf and
`QUICST_CONGESTION_CONTROL` for the JNI server) picks NewReno (default), CUBIC (RFC 9438, integer
arithmetic so the crate stays `no_std`) or a compact BBR (v1 state machine: Startup, Drain, ProbeBW,
ProbeRTT, with ack-aggregation and send-quantum allowances).

Loopback, 8 streams x 100 MB download, two runs each: NewReno 8,126 / 8,695 Mbit/s, CUBIC 7,689 /
7,765, BBR 7,630 / 7,550. Loopback has no loss and no queue, so it does not separate the
algorithms; it only shows none of them throttles a fast clean path (the first BBR build did, at
about 550 Mbit/s, until it got a send quantum and an aggregation allowance). Behaviour under loss
is covered by the simulated-link tests (every packet resolved exactly once at up to 30% loss, for
all three) and the full-engine tests at periodic and 10% random loss.

BBR caveat: its bandwidth estimate is the windowed maximum of the acknowledgement rate, not
per-packet delivery-rate samples, because the loss-detection hooks carry no delivery state. It is
noisier than the full algorithm and has not been measured on a real lossy or shaped link, which
needs root (`tc netem`). Treat CUBIC and BBR as available, NewReno as the tested default.

The work found a real pacer bug: below about 1 MB/s a microsecond of refill is worth less than a
byte, and the pacer advanced its clock anyway, so a sender short by one byte never accumulated it
and woke every microsecond without ever sending. Fixed (the clock moves only when whole bytes are
credited, and the wait rounds up) with a regression test that fails on the old code.

## ECN and path MTU black holes (2026-12-11)

ECN: a connection marks pure 1-RTT datagrams ECT(0) (`Config::ecn`, default on), counts the marks
it receives per packet number space and reports them in ACK frames of type 0x03, and validates the
peer's counts (RFC 9000 13.4.2): counts that go backwards, ECT(1) appearing, fewer counts than
newly acknowledged marked packets, or marked packets acknowledged without counts all turn marking
off. Marked packets that are never acknowledged (10 lost, or repeated probe timeouts) do the same,
so a path that drops ECT packets costs a few packets, not the connection. A CE increase is a
congestion event for the controller without any loss. I/O: `quic-udp` reads IP_TOS / IPV6_TCLASS on
receive and sets it per send (GSO bursts share one codepoint, as GRO only merges equal TOS);
`quic-driver` splits batches when codepoints differ. On loopback the server reports `ecn=Capable
ce=0` and goodput is unchanged (8.2 Gbit/s, 8 x 100 MB). Not measured: a real ECN-marking
bottleneck (needs a shaped link), and interop against peers that mark CE; picoquic and msquic
interop still pass with marking on (they ignore or echo counts).

PMTU black hole: after 3 consecutive probe timeouts with a datagram size above 1200, the size
falls back to 1200 and the search resumes below the size that stopped working. The test shrinks
the path mid-transfer; it stalls without the fix and completes with it.

## Resumption, 0-RTT and NEW_TOKEN (2026-12-11)

Resumption comes from the TLS library's session tickets; the engine adds the QUIC side.

0-RTT (RFC 9001 section 4.6): a client that resumes a session gets early keys from TLS, applies the
transport parameters remembered with the ticket (so streams can be opened at once) and sends
STREAM and DATAGRAM frames in 0-RTT packets that follow its Initial. A server with
`max_early_data_size` set accepts them (only the frame types RFC 9000 12.5 allows). If the
server refuses, or the early packets are lost, everything sent early is requeued and sent again
in 1-RTT, so data is never lost, only delayed. Tests: data reaches the server before the client has
finished its handshake; a refusing server gets the data after the handshake; losing the first
two client datagrams still delivers it; the C API does the same end to end.

Early data can be replayed. The server counts accepted 0-RTT packets
(`Connection::early_packets_received`, `qs_conn_early_data`) so an application can tell. rustls
refuses early data when tickets are stateless (a shared ticket key), because no node could spot a
replay: with `ticket_key` set, sessions resume across nodes but there is no 0-RTT. Per-node
tickets (no shared key) give 0-RTT with single-use tickets.

NEW_TOKEN (RFC 9000 8.1.3): after the handshake the server sends two tokens bound to the client's
IP address (not the port) and valid for 24 hours; the client keeps the latest per server name (C API
does it automatically) and presents it in its next Initial. A server that demands Retry skips it for
a valid token; a token from another address falls back to Retry. A NEW_TOKEN frame from a client is
a protocol violation.

Not tested: 0-RTT against picoquic or msquic servers/clients (only against this engine).

## Preferred address (2026-12-11)

A server can name an address clients should move to once the handshake is done (RFC 9000 section
9.6), for example a unicast address behind a shared one. `Config::preferred_address` (C API
`preferred_addr`) puts it in the transport parameters with a fresh connection ID (sequence 1) and
its stateless reset token. The client moves there when the handshake is confirmed, using that ID,
and validates the path with PATH_CHALLENGE; if the address does not answer within the probe
deadline it goes back to the one it dialled. `use_preferred_address = false` opts out. A client
sending the parameter is rejected. The endpoint must receive datagrams at that address (same
socket, for instance a second IP on a wildcard bind): quicst does not open it.

Also fixed: a client used to follow server packets arriving from a new address as if the server
had migrated. Only servers follow their peer now.

Tested in the virtual-time harness (move, decline, unreachable address falls back). Not tested over
real sockets or against other stacks' preferred-address support.

## Reliable stream reset and stream reports (2026-12-11)

RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset): a sender resets a stream but still delivers
its first N bytes (MoQ uses it so a subgroup's already-sent objects survive a reset). Both sides
offer the `reset_stream_at` transport parameter (`Config::reliable_reset`, default on);
`stream_reset_at` returns `Ok(false)` and does nothing when the peer did not offer it, so the caller
resets plainly. The receiver hands out the bytes below the reliable size, then reports the stream
reset; bytes beyond it are never delivered. Lost prefix bytes are retransmitted, lost bytes beyond
it are not. Tested in the virtual-time harness (prefix delivered, prefix survives one-in-three
client loss, peer without the extension) and through the C API. Not tested against another
stack: neither picoquic nor msquic in this tree is known to speak the draft, so interop is unproven.

Stream reports: `Event::StreamCommitted` (everything sent, FIN included, acknowledged; never for
a reset stream) and `Event::StreamClosed` (finished in both directions and forgotten), exposed as
`QS_EV_STREAM_COMMITTED` / `QS_EV_STREAM_CLOSED`.
