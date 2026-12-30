# Multipath QUIC (RFC 10069): warm standby failover

Status: draft for approval (2026-12-30). The RFC text is `docs/rfc10069.txt`; section numbers
below refer to it.

## Intent

A connection should survive the loss of a network path without a reconnect and with only a short
stall. Use cases, in order:

1. Publishers on unreliable networks: Wi-Fi and cellular held open together.
2. Relay-to-relay links: failover first, combined bandwidth later.

## Goals

- Standards-track multipath, off by default, negotiated with any RFC 10069 peer.
- Stream data in flight on a path that dies is resent on the standby as soon as the path stops
  acknowledging for one PTO.
- No measurable cost to connections that do not negotiate it.
- Path choice is one small function, so a policy that uses all paths can be added later.

## Non-goals

- Using several paths at once for bandwidth, coupled congestion control, duplicating data.
- Watching network interfaces. The application says which addresses to use (section 1).
- Paths opened by the server (the RFC does not allow it).
- Source-address selection (`IP_PKTINFO`) for a multihomed server on a wildcard socket.
- Changes in moqxr, moq5 or the relay. They follow a quicst release.

Anti-goals: a design that makes the single-path engine slower or larger; a scheduler that alternates
paths per packet and breaks GSO bursts; sending bulk data on a metered path while the preferred one works.

## Approaches

1. **Warm standby.** Send on one path, keep the others validated, move on trouble. Little extra
   data and full GSO bursts; a short stall and no added bandwidth. **Chosen** (user, 2026-12-30).
2. Use all paths, lowest RTT first. Adds bandwidth; uses metered data, reorders, and needs coupled
   congestion control. To be added later for relay links.
3. Duplicate on every path. Almost no stall; at least doubles the upload.

`mp-quic` (qdeconinck) is a 2022-era fork of a Google-QUIC quic-go and does not speak the RFC. Its
"potentially failed" path state is borrowed as an idea. No code is ported.

## Decided by the user

- Approach 1, with approach 2 possible later; unreliable networks before relay links.
- Delivered as a `gh stack` of pull requests.

Everything below is the author's call unless it restates the RFC.

## Engine

### Path state

`Connection` gets a `Path` struct holding what is per path:

- 1-RTT packet number space: next and largest acked numbers, skipped numbers, received ranges, ACK
  timers, ECN counts, probe count
- `Recovery` (RTT, loss detection, congestion control), pacer, sent-frame records
- MTU and its search, ECN validation state
- local and peer connection IDs with their sequence numbers
- peer address, local address, validation probe, byte counts for the amplification limit
- status in both directions with sequence numbers

Path 0 is stored inline. Others live in a `Vec<Box<Path>>` that does not allocate until a second path
exists. Streams, flow control, keys, TLS and the Initial and Handshake spaces stay on the connection;
path 0's `Recovery` keeps handling the two handshake spaces.

Paths are created when the client opens one or when a server first authenticates a packet for an
unused path ID. Section 7.1 prefers allocating after validation. We allocate on the first authenticated
packet instead, because the count is capped at `max_paths` and the peer has finished the handshake.

### Negotiation

- `Config::max_paths: u32`, default 1 (off: the parameter is not sent). Values 2 to 8 allow that many
  paths at once and send `initial_max_path_id = max_paths - 1`. Larger values are clamped to 8.
- Multipath is active once the handshake completes and both sides sent the parameter.
- It needs connection IDs on both sides. `cid_len` 0 with `max_paths` above 1 is a configuration
  error; a peer that sends the parameter with a zero-length ID is a `PROTOCOL_VIOLATION`.
- The parameter is never taken from remembered 0-RTT parameters.
- When a path is fully closed, `MAX_PATH_ID` rises by one, so a long connection can keep opening paths.

### Packet protection

- 1-RTT packets use `encrypt_in_place_for_path` and `decrypt_in_place_for_path`. For path 0 the
  nonce is the same as today. Test vector: the example in section 2.4.
- The path of a short-header packet comes from its destination connection ID. The endpoint's table
  is unchanged; the connection looks the ID up in its own, checking the last path used first.
- AEAD limits count packets on all paths together, as `sent_in_phase` already does.
- Key updates: packet numbers on different paths cannot be compared, so `cur_first_pn` becomes per
  path. On a path that has received a packet of the current generation, the comparison works as
  today. On one that has not, a flipped phase bit means the previous generation while its key is
  kept, and the next one after that. The previous key is kept for three times the largest PTO.
  We start no update until that long after the last one was acknowledged. A failed open destroys the
  buffer, so trying both keys is not an option.

### Acknowledgements

- With multipath active, 1-RTT packets are acknowledged with `PATH_ACK`, path 0 included. Plain
  `ACK` is still accepted and means path 0.
- An ACK goes on the path its packets arrived on while that path is usable, else on the selected path.
- An RTT sample is taken only when the ACK arrived on the path it acknowledges, or when that path
  has no such sample yet.

### Connection IDs

- The active limit applies per path, and each path has its own sequence numbers.
- One ID is issued in advance for each unused path ID both sides allow, in order, and one spare for
  each open path. IDs keep the `cid_shard` byte, so worker steering needs no change.
- With multipath active we send only the `PATH_` forms. The old frames are accepted for path 0.
- `rotate_dcid` stays within a path.
- Reset tokens of peer IDs that are retired, or belong to an abandoned path, are removed from the
  endpoint's table. Today they stay until the connection closes, so a late Stateless Reset for an
  abandoned path would kill the connection (section 3.4.2).

### Path lifecycle

| State | Meaning | Leaves when |
|---|---|---|
| Validating | PATH_CHALLENGE sent | answered: Usable; three PTOs: abandoned |
| Usable | may carry data | silent for one PTO (see Failover): Suspect |
| Suspect | not acknowledging, probes sent | an ACK for a packet sent since: Usable; none in two PTOs: Failed |
| Failed | not used, pinged | stable again: Usable; silent for the idle timeout: abandoned |
| Closing | PATH_ABANDON sent or received | three PTOs after the peer's PATH_ABANDON: state dropped, path ID never reused |

- Validation reuses `PathProbe`, including the second, full-size check when the first was small.
- A server that receives data on a new path validates it before using it, within the amplification
  limit of that path.
- A new source address for an existing path is a migration of that path only.
- Preferred address and `migrate()` act on path 0 and keep its path ID, as section 2.2 requires.
- `PATH_ABANDON` goes on another usable path. The receiver always answers with its own. Packets
  still unacknowledged when the state is dropped count as lost, and their frames are requeued.
- If the peer never answers our `PATH_ABANDON`, the state is dropped after the idle timeout.
- `disable_active_migration` from the peer forbids new paths to its handshake address (section 2.2):
  `open_path` returns an error for that address and still allows others, such as the preferred one.
  `migrate()` ignores the parameter today, against RFC 9000; layer 5 fixes that too.
- The application cannot abandon the last usable path; it closes the connection instead. If the
  peer abandons our only path, a client closes at once and a server waits one PTO for a new path.

## Failover

### Noticing that a path died

The probe timer is not enough. It restarts with every ack-eliciting packet sent (RFC 9002 section
6.2.1), so a publisher sending a frame every 33 ms would push it back until its window filled. While
another path is usable, each path therefore has a silence deadline:

    max(last ACK that acknowledged something new, send time of the oldest unacknowledged
    ack-eliciting packet) + PTO without backoff

New sends do not move it. It runs beside the RFC 9002 timers and changes nothing in them. It is not
armed on connections with one usable path.

### Path choice

Each path has two separate marks: the application's **backup** mark, and the **advertised status** we
send to the peer. Failover changes only the second. `select_path()` works in this order:

1. Only validated paths in state Usable are candidates.
2. Paths that neither our application nor the peer's status marks as backup come first, then the rest.
3. If the current path is in the best group, stay on it. Otherwise take the lowest smoothed RTT.
4. With no candidate, use the path with the fewest consecutive probe timeouts, so the connection
   keeps trying until it idles out.

So traffic returns to a recovered path only if the path in use is marked backup. A publisher marks
cellular as backup and always goes back to Wi-Fi. Two equal relay links have no mark, and traffic
stays where it is instead of moving a second time.

### On trouble

- **Silence deadline passes: Suspect.** Two probes go out on the path. New data moves to the selected
  path, and all frames in flight on the old one are queued again. The packets are marked rescued: a
  late ACK still counts, and a later loss changes the congestion state but does not queue the frames a
  second time. MTU probes are not rescued.
- **An ACK covers a packet sent after that:** a false alarm. The path is Usable, and traffic goes back
  at once, whatever the marks say. ACKs for older packets do not count, as they may have been in
  flight when the path died.
- **No such ACK within two PTOs: Failed.** We advertise the path as backup and the one in use as
  available, so the peer moves too, and raise an event.
- **Return:** a Failed path is pinged with backoff, at most 1 s apart. It is Usable again after
  answering for 1 s without a miss. Each relapse doubles that time, up to 60 s, and 60 s without
  trouble resets it. The advertised status then goes back to the application's marks.
- **Without another usable path** nothing above applies, and recovery behaves as it does today.
- **The application or a socket error can say a path is down.** It then goes straight to Failed.

Expected stall: one PTO plus a round trip. At 50 ms RTT with 5 ms variation, the PTO is about 95 ms
(50 + 4 x 5 + 25). The standby starts with the initial congestion window and grows from there.

DATAGRAM frames in flight are not resent, as with any loss today.

### Datagram size

A standby may have a smaller MTU. Its MTU search runs after validation, before it is needed.
`max_datagram_payload` reports the selected path. A queued datagram that no longer fits the selected
path is dropped and counted, because it would otherwise block the queue for good.

### Keeping the standby warm

`Config::path_keep_alive`, default 15 s, 0 turns it off. An unused path is pinged after that much
silence, which keeps NAT bindings alive, refreshes its RTT and finds a dead standby before it is needed.
Only the client pings. The pings must not keep an unused connection open for ever: they stop when no
stream data, DATAGRAM or connection keep-alive has moved for the idle timeout. The connection then
idles out as usual, at most one idle timeout later than it would today.

### Sending order

`poll_transmit` first sends what belongs to a path (challenges and answers, due ACKs, probes, pings),
one path at a time, then data on the selected path. Datagrams of one path stay together, so GSO bursts
stay full.

## I/O and APIs

### Rust

- `Endpoint` input takes, and output returns, the local address as an `Option`. Existing calls stay
  and pass `None`.
- `Connection::open_path(local, remote, backup)` returns the path ID or why it cannot: not
  negotiated, forbidden by the peer, no path ID left, or no connection ID yet. The last two also send
  the matching blocked frame. `remote` defaults to the peer's address.
- Also: `abandon_path`, `set_path_backup`, `path_down`, `paths()` with per-path statistics. Events:
  path usable, path failed, path closed. Existing connection statistics report the selected path.

### Driver

- A client driver can hold several sockets. `add_path_socket(local, interface)` binds one. On Linux
  `interface` uses `SO_BINDTODEVICE`: binding an address alone does not make traffic leave through
  that interface. Elsewhere, naming an interface is an error.
- The first socket needs the same care. If it is bound to a wildcard address, the system may route path
  0 over cellular when Wi-Fi drops, and both paths then share one link. `bind_on(addr, interface)`
  ties it to an interface, and `add_path_socket` refuses to work unless the first socket has a specific
  address or an interface. An interface with a wildcard address also survives an address change.
- `wait` covers all sockets, and bursts are grouped by local and remote address.
- Network or address errors on send (`ENETUNREACH`, `EHOSTUNREACH`, `ENETDOWN`, `EADDRNOTAVAIL`)
  mark the path down when another path exists. Today they end `pump` with an error.
- Servers keep one socket per worker. Members of a `SO_REUSEPORT` group cannot add sockets.

### C

- `qs_config` gains `max_paths` and `path_keep_alive_ms` at the end.
- New: `qs_bind_interface(ep, addr, interface)`,
  `qs_path_open(ep, conn, local, interface, remote, backup)`, `qs_path_abandon`,
  `qs_path_set_backup`, `qs_path_down`, `qs_path_count`, `qs_path_get_info` (its struct has
  `struct_size`), and `qs_input_from` / `qs_output_to`, which carry the local address.
- New events `QS_EV_PATH_USABLE`, `_FAILED`, `_CLOSED`. `qs_event` has no `struct_size` and cannot
  grow, so the path ID is in `stream` and an error code in `code`.

### Java (JNI)

- `QuicstServer.configureMultipathNative(maxPaths)`, which also covers outbound clients.
- `QuicstClient.configureInterfaceNative` for the first socket, `openPathNative` and
  `abandonPathNative`, with path events in the log.
- The relay declares these methods in its own repository after the release.

Additions only, so it fits a PATCH release under `docs/RELEASING.txt`. Turning multipath on by default
would be a MINOR change and is not proposed.

## Known limits to document

- The peer must support RFC 10069. No browser is known to; WebTransport clients see no change.
- NEW_TOKEN tokens cover one address. Section 3.1.3 says a server SHOULD cover all validated ones;
  a client that returns on the other address may get a Retry.
- If a relay's own interface fails, a client needs a second relay address to open a path to, and
  the relay must answer from that address.

## Verification

- **Virtual network with two links** (extends `tests/common`): link dies mid-transfer, one direction
  only dies, both die, flapping, standby already dead, smaller standby MTU, reordering across paths, key
  update with paths, abandon from each side, path ID reuse refused, NAT rebinding on one path.
  Every test checks that all stream bytes arrive exactly once and in order.
- **Failover bound:** at 50 ms RTT, stream data arrives over the standby within one PTO plus 50 ms plus
  one send interval, both for a bulk sender and for one that sends a small frame every 33 ms and never
  fills its window.
- **Return and idling:** traffic returns to an unmarked path from a backup one, stays put between two
  unmarked ones, and a connection with a standby and no application traffic still idles out.
- **Protocol errors:** every MUST in sections 2 to 4 that names an error has a test.
- **Single-path cost:** `tools/perf-ab.sh` against `main` passes its 5% gate after the refactor and at
  the top of the stack. Idle memory per connection rises by at most 2%.
- **Real sockets:** `tools/multipath-netns.sh` uses an unprivileged network namespace with two links,
  takes one down during a transfer, and measures the stall.
- **Interop with picoquic** (draft 20, same code points; its semantics have not been compared with the
  RFC): handshake, second path, failover and abandon, both directions. kuic: negotiation only.
- **Fuzzing:** `wire_frames` and `established` cover the new frames, 30 minutes per target.
- Existing tests, the C tests and the 41-case interop matrix keep passing on every layer.

## Delivery: the stack

Each layer builds, passes CI and is reviewable alone. The feature cannot be switched on from any public
API before layer 6, so a partly merged stack is safe to release.

| # | Branch | Content |
|---|---|---|
| 1 | `multipath/01-design` | this document, the plan, the RFC text |
| 2 | `multipath/02-path-state` | the `Path` struct, no change in behaviour, performance gate |
| 3 | `multipath/03-wire` | frames, transport parameter, error codes, parser fuzzing |
| 4 | `multipath/04-path-spaces` | negotiation, path nonce, `PATH_ACK`, key updates; path 0 only |
| 5 | `multipath/05-lifecycle` | per-path IDs, open, validate, status, abandon, reset token cleanup |
| 6 | `multipath/06-failover` | path choice, rescue, return, keep-alive, datagram size; Rust API |
| 7 | `multipath/07-driver` | several sockets, local addresses, interface binding, send errors |
| 8 | `multipath/08-bindings` | C API and JNI |
| 9 | `multipath/09-interop` | picoquic interop, namespace test, benchmarks, documentation |

Merge from the bottom. Pushing, opening pull requests and merging each need the user's go-ahead.

## Left to the builder

Names of internal types and modules, whether `connection.rs` is split while `Path` is extracted, test
file layout, and tuning the return timers if the virtual-network tests show a better value.
