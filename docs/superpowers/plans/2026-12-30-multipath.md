# Multipath Failover Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A quicst connection keeps going when a network path dies, using RFC 10069 multipath with a warm standby path.

**Architecture:** Everything that belongs to one network path moves out of `Connection` into a `Path` struct; path 0 is stored inline, others on demand. The wire codec, per-path protection, path lifecycle and failover are added on top, then the driver gets several sockets and the C and JNI APIs expose it. Multipath is off by default.

**Tech Stack:** Rust (MSRV 1.91), rustls 0.23 with rind-rustls 0.23.5 (already has the per-path nonce), `gh stack` 0.3.0.

**Spec:** `docs/superpowers/specs/2026-12-30-multipath-design.md` (RFC text: `docs/rfc10069.txt`)

## Global Constraints

- Default `max_paths` is 1: the transport parameter is not sent and the wire image does not change.
- `max_paths` 2 to 8; larger is clamped to 8. `path_keep_alive` defaults to 15 s, 0 is off.
- Transport parameter `initial_max_path_id` is 0x3e. Frames: PATH_ACK 0x3e/0x3f, PATH_ABANDON 0x3e75, PATH_STATUS_BACKUP 0x3e76, PATH_STATUS_AVAILABLE 0x3e77, PATH_NEW_CONNECTION_ID 0x3e78, PATH_RETIRE_CONNECTION_ID 0x3e79, MAX_PATH_ID 0x3e7a, PATHS_BLOCKED 0x3e7b, PATH_CIDS_BLOCKED 0x3e7c.
- Abandon codes: NO_ERROR 0, APPLICATION_ABANDON_PATH 0x3e, PATH_RESOURCE_LIMIT_REACHED 0x3e75, PATH_UNSTABLE_OR_POOR 0x3e76, NO_CID_AVAILABLE_FOR_PATH 0x3e77.
- Path IDs are at most 2^32 - 1 and never reused.
- `quic-wire`, `quic-crypto`, `quic-recovery` and `quic-proto` keep `forbid(unsafe_code)`; `quic-wire` stays `no_std` without dependencies.
- C structs grow only at the end; `qs_event` cannot grow; enum values are appended (`docs/RELEASING.txt` section 3).
- No feature switch is reachable from the Rust, C or Java configuration before Task 9.
- Every public item is documented (`missing_docs`). No code is copied from picoquic, kuic or mp-quic.
- Commits: no Claude tagline, no Co-Authored-By, no emoji. Do not push, open pull requests or merge without the user's permission.
- Stop only processes you started, by PID.

**Layer gate** (run at the end of every branch; the parts are independent and may run at once in separate target directories):
`cargo fmt --all -- --check`; `cargo clippy --workspace --all-targets --locked -- -D warnings`; `cargo test --workspace --locked`; `cargo +1.91 test --workspace --locked`; `cargo test -p quicst-proto --features post-quantum --locked`; `bash tools/capi-test.sh`. All pass.
New layers are started with `gh stack add <branch>` from the branch below.

## Review Focus

- The peer answers PATH_ACK on one fixed path, not the one the data used: RTT and loss detection stay sane (Task 5).
- The last unacknowledged packet is lost on an otherwise healthy path: a short detour, then straight back; no Failed event (Task 8).
- The application writes more data, resets a stream or closes the connection in the middle of a switch: exact delivery, one reset, a clean close (Task 8).
- A path is opened, abandoned and reopened many times on one long connection: IDs, tokens and memory do not grow, and it still works after the first eight (Task 7).
- Wi-Fi comes back with a new address: the app abandons the old path and opens another; traffic returns to it from the backup (Task 8).

---

## Layer 1: `multipath/01-design`

Holds the spec, this plan and the RFC text. Commit and go on.

## Layer 2: `multipath/02-path-state`

### Task 1: Move per-path state into `Path`

**Files:**
- Create: `crates/quic-proto/src/path.rs`
- Modify: `crates/quic-proto/src/connection.rs`, `crates/quic-proto/src/lib.rs`

**Interfaces:**
- Produces, all `pub(crate)` in `path.rs`:
  - `struct PnState` - the 1-RTT and handshake number-space fields without keys and CRYPTO buffers: `next_pn, largest_acked, recv_pns, recv_floor, largest_recv, largest_recv_time, ack_eliciting_unacked, ack_now, ack_deadline, probe, ecn_in`; methods `new()`, `ack_due(now)`, `register(pn, eliciting, ecn_bits, immediate: bool, now)`
  - `struct Path { id: u32, pn: PnState, recovery: Recovery<AnyController>, sent_frames: SentFrames, pacer: Pacer, pacer_wake: Option<Instant>, mtu: usize, mtu_search: MtuSearch, ecn: EcnState, skip_pn_at: u64, skipped_pns: VecDeque<u64>, local_cids: Vec<LocalCid>, next_cid_seq: u64, peer_cids: Vec<PeerCid>, dcid: ConnectionId, dcid_seq: u64, retire_prior_to_seen: u64, ncid_frames: u64, remote: Option<SocketAddr>, prev_addr, fallback_addr, probe: Option<PathProbe>, challenge: Option<[u8; 8]>, response: Option<[u8; 8]> }`
  - moved from `connection.rs` unchanged: `EcnState`, `MtuSearch`, `PathProbe`, `LocalCid`, `PeerCid`, `SentFrames`, `PnRing`, `RecList`, `Rec`
- `Connection` holds `path0: Path`. `PnSpace` keeps `send`, `recv`, `crypto_tx`, `crypto_rx` and, for the Initial and Handshake spaces, a `PnState`.

- [ ] **Step 1: Baseline.** `tools/perf-ab.sh save <dir>` from a worktree of `main`. Expected: `saved <commit> to <dir>`.
- [ ] **Step 2: Record the current wire image.** Test `single_path_transcript_is_stable` in `crates/quic-proto/tests/single_path.rs`, on the virtual `Net`, 5% seeded loss, 2 MiB up and down: asserts the exact `sent_c2s`, `sent_s2c`, `stats().packets_lost`, final `congestion_window()` and virtual end time as constants taken from `main`. If random packet-number skips or connection IDs make any of them vary between ten runs, assert only those that do not. Expected: PASS before any other change.
- [ ] **Step 3: Move the types,** then the fields, a group at a time, building between groups: ECN and MTU; pacer and recovery; connection IDs; address and probe; number space. No logic changes.
- [ ] **Step 4: Run** `cargo test -p quicst-proto --locked`. Expected: all pass with no test edited.
- [ ] **Step 5: Performance and memory.** `tools/perf-ab.sh compare <baseline> <new>`: gate passes. `ONLY=own tools/measure-idle.sh` on both builds: memory per idle connection rises by at most 2%.
- [ ] **Step 6: Layer gate, commit** `refactor: keep per-path state in its own struct`.

## Layer 3: `multipath/03-wire`

### Task 2: Frames and transport parameter

**Files:**
- Modify: `crates/quic-wire/src/frame.rs`, `transport_params.rs`, `lib.rs`, `tests/robustness.rs`

**Interfaces:**
- Produces:
  - `Frame::{PathAck { path_id: VarInt, ack: AckFrame<'a> }, PathAbandon { path_id, error_code }, PathStatusBackup { path_id, sequence }, PathStatusAvailable { path_id, sequence }, PathNewConnectionId { path_id, sequence, retire_prior_to, cid, reset_token }, PathRetireConnectionId { path_id, sequence }, MaxPathId(VarInt), PathsBlocked(VarInt), PathCidsBlocked { path_id, next_sequence }}` (all fields `VarInt` unless they already have a type in `NewConnectionId`)
  - `Frame::is_multipath(&self) -> bool`
  - `write_path_ack(w, path_id: u32, delay, ranges, ecn) -> Result<()>`, sharing its body with `write_ack`
  - `TransportParams::initial_max_path_id: Option<VarInt>`; `pub const MAX_PATH_ID: u64 = (1 << 32) - 1`

- [ ] **Step 1: Failing tests.** Extend `every_frame_type_round_trips` and `ack_eliciting_classification` (PATH_ACK is not eliciting, the other eight are). Add `multipath_frames_use_the_registered_types`, asserting the first encoded bytes of each: PATH_ACK `[0x3e]`, with ECN `[0x3f]`, PATH_ABANDON `[0x7e, 0x75]` through PATH_CIDS_BLOCKED `[0x7e, 0x7c]`. Add `initial_max_path_id_is_bounded`: 2^32 - 1 parses, 2^32 is an error, absent is `None`, a value with trailing bytes is an error.
- [ ] **Step 2: Run** `cargo test -p quicst-wire --locked`. Expected: does not compile.
- [ ] **Step 3: Implement.** A PATH_NEW_CONNECTION_ID follows the length checks of NEW_CONNECTION_ID. PATH_ACK reuses the ACK body parser.
- [ ] **Step 4: Run again.** Expected: PASS, including `arbitrary_bytes_never_panic`.
- [ ] **Step 5: Engine refusal.** Test in `crates/quic-proto/tests/multipath.rs`, `multipath_frames_are_refused_when_not_negotiated`: each new frame injected into an established connection closes it with PROTOCOL_VIOLATION (0xa). Implement in `handle_frame`.
- [ ] **Step 6: Fuzz** `wire_frames` for 30 minutes in the background (`cd fuzz && cargo +nightly fuzz run wire_frames -- -max_total_time=1800 -jobs=4 -workers=4`). Expected: no crash.
- [ ] **Step 7: Layer gate, commit** `wire: multipath frames and transport parameter (RFC 10069)`.

## Layer 4: `multipath/04-path-spaces`

### Task 3: Path nonce

**Files:**
- Modify: `crates/quic-proto/src/crypto.rs`, `crates/quic-crypto/src/aead.rs`

**Interfaces:**
- Produces: `PacketKey::open(path: u32, pn, buf, header_len)`, `DirKeys::seal(path: u32, pn, buf, header_len, payload_len)`, `DirKeys::open(path: u32, ...)`. Path 0 calls the plain rustls methods; others the `_for_path` ones. `PacketKey::Own` is only used with path 0.

- [ ] **Step 1: Failing tests** in `crypto.rs`: `path_nonce_matches_the_rfc_example` (section 2.4: IV `6b26114b9cba2b63a9e8dd4f`, path 3, packet 54321, nonce `6b2611489cba2b63a9e8097e`, through `rustls::crypto::cipher::Nonce::for_path`); `a_packet_opens_only_on_its_own_path` (sealed on path 2, opens on 2, fails on 0 and 1); `path_zero_equals_the_single_path_packet` (identical bytes), each for all three cipher suites.
- [ ] **Step 2: Run, implement, run.** `cargo test -p quicst-proto --lib crypto`. Expected: FAIL to compile, then PASS.
- [ ] **Step 3: Commit** `proto: protect packets with the path ID in the nonce`.

### Task 4: Negotiation

**Files:**
- Modify: `crates/quic-proto/src/connection.rs`
- Test: `crates/quic-proto/tests/multipath.rs`

**Interfaces:**
- Produces: `Config::max_paths: u32` and `Config::path_keep_alive: Duration`, both `#[doc(hidden)]` until Task 9 and named as unstable in their comments; `Connection::multipath_active(&self) -> bool`; private `max_path_id_local: u32`, `max_path_id_peer: u32`.

- [ ] **Step 1: Failing tests.** `negotiated_only_when_both_offer` (all four combinations of 1 and 2); `the_default_does_not_send_the_parameter`; `more_than_eight_paths_is_clamped` (peer sees 7); `zero_length_ids_cannot_be_combined_with_multipath` (`Connection::client` returns an error); `a_peer_with_a_zero_length_id_is_refused` (PROTOCOL_VIOLATION); `resumption_does_not_remember_the_path_limit` (0-RTT connection, server restarted with `max_paths` 1: inactive, data delivered).
- [ ] **Step 2: Run, implement, run.** `cargo test -p quicst-proto --test multipath`.
- [ ] **Step 3: Commit** `proto: negotiate multipath`.

### Task 5: PATH_ACK and key updates on path 0

**Files:**
- Modify: `crates/quic-proto/src/{connection,path}.rs`, `crates/quic-recovery/src/recovery.rs`
- Test: `crates/quic-proto/tests/multipath.rs`, `crates/quic-recovery/tests/recovery.rs`

**Interfaces:**
- Produces: `Recovery::on_ack_received(space, ranges, ack_delay, ecn_ce_increase, rtt_sample: bool, now)`; `Path::first_pn_in_gen: Option<(u64 /* generation */, u64 /* pn */)>` replacing `KeyUpdate::cur_first_pn`; `KeyUpdate::{prev_until: Option<Instant>, next_update_at: Option<Instant>}`.

- [ ] **Step 1: Failing tests.** `one_rtt_packets_are_acknowledged_with_path_ack`; `plain_ack_still_counts_for_path_zero`; `an_ack_without_a_sample_leaves_rtt_alone` (recovery); `key_updates_work_with_multipath` (interval 200 packets, 5% loss, 4 MiB, data exact, `key_updates >= 3`); `no_update_starts_within_three_ptos_of_the_last` (`initiate_key_update` returns false, then true).
- [ ] **Step 2: Implement.** Selecting keys for a packet on path P whose phase bit differs from the current generation: P has seen the current generation, so a lower packet number means the previous key and a higher one the next; P has not, so the previous key while `now < prev_until`, else the next. The time rules apply only when multipath is active.
- [ ] **Step 3: Run** both test files. Expected: PASS; `key_types`, `aead_limits` and `single_path` unchanged.
- [ ] **Step 4: Layer gate, commit** `proto: per-path acknowledgements and key phase tracking`.

## Layer 5: `multipath/05-lifecycle`

### Task 6: Connection IDs per path, opening and validating

**Files:**
- Modify: `crates/quic-proto/src/{connection,path,endpoint}.rs`
- Create: `crates/quic-proto/tests/common/multi.rs`
- Test: `crates/quic-proto/tests/multipath.rs`

**Interfaces:**
- Produces:
  - `Connection::open_path(&mut self, now, local: Option<SocketAddr>, remote: Option<SocketAddr>, backup: bool) -> Result<u32, PathError>`; `enum PathError { NotNegotiated, Forbidden, NoPathId, NoConnectionId, NotFound, LastPath }` (`#[non_exhaustive]`)
  - `Connection::handle_datagram_on(now, local: Option<SocketAddr>, from, ecn_bits, data)`; `Connection::tx_local() -> Option<SocketAddr>`
  - `enum PathState { Validating, Usable, Suspect, Failed, Closing }`; `Connection::path_state(id) -> Option<PathState>`
  - `Event::{PathUsable(u32), PathFailed(u32), PathClosed(u32, u64)}`
  - `Connection::poll_retired_peer_token() -> Option<[u8; 16]>`, which `Endpoint::sync_ids` uses to clear `reset_tokens`
  - test helper `MultiNet`: two links, each with `up_c2s`, `up_s2c`, `delay`, `mtu`, `loss`; it routes by the (local, remote) pair

- [ ] **Step 1: `MultiNet`,** proved by `two_links_carry_a_plain_connection`.
- [ ] **Step 2: Failing tests.** `ids_are_issued_for_unused_paths_in_order`; `a_second_path_opens_and_validates` (both sides report `PathUsable(1)`, packets start at number 0); `open_path_says_why_not` (one case per error, with PATHS_BLOCKED or PATH_CIDS_BLOCKED on the wire for the two limits); `disable_active_migration_forbids_the_handshake_address` and `migrate_respects_disable_active_migration`; `the_server_sends_at_most_three_times_what_it_got_on_a_new_path`; `a_path_that_never_answers_is_abandoned_after_three_ptos`; `rebinding_moves_only_its_own_path`; `a_retired_reset_token_no_longer_closes_the_connection` (endpoint, single path too); `ids_keep_the_worker_index_on_every_path`.
- [ ] **Step 3: Implement.** Receiving: path from the destination ID, last path first; an unknown ID is dropped when multipath is active. Path-bound frames go out in `poll_transmit` before data, one path at a time.
- [ ] **Step 4: Run** `cargo test -p quicst-proto`. Expected: PASS.
- [ ] **Step 5: Commit** `proto: open and validate additional paths`.

### Task 7: Status, abandon and limits

**Files:**
- Modify: `crates/quic-proto/src/{connection,path}.rs`
- Test: `crates/quic-proto/tests/multipath.rs`, `fuzz/fuzz_targets/established.rs`

**Interfaces:**
- Produces: `Connection::abandon_path(now, id: u32, code: u64) -> Result<(), PathError>`; `Connection::set_path_backup(id: u32, backup: bool) -> Result<(), PathError>`; private per path `app_backup`, `advertised_backup`, `peer_backup: bool`, `status_seq_tx`, `status_seq_rx: Option<u64>`.

- [ ] **Step 1: Failing tests.** `abandon_is_answered_and_the_id_is_not_reused`, from each side; `abandoning_the_last_path_is_refused`; `when_the_peer_abandons_the_only_path` (client closes at once, server after one PTO); `late_packets_on_an_abandoned_path_are_acknowledged_elsewhere`; `state_goes_three_ptos_after_the_peers_abandon`, and after the idle timeout if it never comes; `data_only_in_flight_on_an_abandoned_path_is_resent`; `an_old_status_is_ignored`; `a_lost_status_is_resent_only_if_it_is_the_last`; `reopening_forty_times_keeps_working` (max_paths 2; `local_cids` and endpoint tables return to their size after each round); `protocol_errors` (a table: path ID above our limit in each frame type, MAX_PATH_ID above 2^32 - 1 or below the initial value, PATH_CIDS_BLOCKED with a sequence number too high, a multipath frame in a 0-RTT packet; each gives PROTOCOL_VIOLATION).
- [ ] **Step 2: Implement, run** `cargo test -p quicst-proto`. Expected: PASS.
- [ ] **Step 3: Fuzz** `established` with multipath on and `open_path`, `abandon_path` among its calls, 30 minutes in the background. Expected: no crash.
- [ ] **Step 4: Layer gate, commit** `proto: path status, abandon and path ID limits`.

## Layer 6: `multipath/06-failover`

### Task 8: Path choice and failover

**Files:**
- Create: `crates/quic-proto/src/failover.rs` (choice, silence deadline, return timer; no packet code)
- Modify: `crates/quic-proto/src/{connection,path}.rs`, `crates/quic-recovery/src/recovery.rs`
- Test: `crates/quic-proto/tests/failover.rs`

**Interfaces:**
- Produces: `Connection::path_down(now, id: u32) -> Result<(), PathError>`; `Connection::selected_path() -> u32`; `Recovery::silence_since() -> Option<Instant>` (the later of the last ACK that acknowledged something new and the send time of the oldest unacknowledged ack-eliciting packet; `None` with nothing outstanding); `RecList::rescued: bool`; in `failover.rs`, `fn select_path(current: u32, paths: &[Candidate]) -> u32` with `struct Candidate { id: u32, state: PathState, backup: bool, srtt: Duration, pto_count: u32 }`.

- [ ] **Step 1: Failing unit tests for `select_path`,** a table: stays on the current path in the best group; leaves a backup for an unmarked path; the lowest RTT when it must choose; the fewest probe timeouts when none is usable; `Validating` and `Closing` are never chosen while another exists.
- [ ] **Step 2: Failing scenario tests** on `MultiNet`, 25 ms each way. All check exact, in-order delivery. "Bound" is one PTO + 50 ms + one send interval from the last packet the dead link delivered to the first stream byte arriving over the other.
  - `a_bulk_sender_fails_over_within_the_bound`
  - `a_33_ms_frame_sender_fails_over_within_the_bound` (never fills its window)
  - `the_server_side_sender_fails_over_too`, `one_direction_dying_is_enough`
  - `a_lost_tail_packet_returns_at_once_without_a_failed_event`
  - `traffic_returns_from_a_backup_path`, `traffic_stays_between_unmarked_paths`
  - `flapping_lengthens_the_return_time` (1 s, 2 s, 4 s; cap 60 s; reset after 60 s)
  - `a_dead_standby_is_not_chosen`, `both_dead_idles_out`, `both_dead_then_one_back_recovers`
  - `path_down_skips_the_wait`
  - `write_reset_and_close_during_a_switch`
  - `a_reopened_path_takes_traffic_back_from_the_backup`
  - `a_rescued_packet_acked_late_or_lost_is_not_sent_twice` (count of stream bytes sent)
- [ ] **Step 3: Implement** as the spec's "Failover" section says. The deadline is `silence_since() + pto_duration()`, joins `poll_timeout`, and exists only while another path is usable. Rescue walks `sent_frames`, requeues each record as `on_rec_lost` does except `MtuProbe`, and sets `rescued`; a rescued packet that is later lost skips `on_rec_lost`.
- [ ] **Step 4: Run** `cargo test -p quicst-proto --test failover`, then the same with 5% random loss on both links over 50 seeds. Expected: PASS.
- [ ] **Step 5: Commit** `proto: fail over to a standby path`.

### Task 9: Warm standby, datagram size, public Rust API

**Files:**
- Modify: `crates/quic-proto/src/{connection,endpoint,lib}.rs`, `crates/quicst/src/lib.rs`
- Test: `crates/quic-proto/tests/failover.rs`, `tests/endpoint.rs`

**Interfaces:**
- Produces: `Config::max_paths` and `path_keep_alive` documented and public; `Connection::paths() -> Vec<PathInfo>`; `PathInfo { id, state, local, remote, backup, peer_backup, rtt, congestion_window, bytes_in_flight, max_datagram_size, packets_sent, packets_lost }` (`#[non_exhaustive]`); `Stats::datagrams_too_large: u64`; `Endpoint::handle_datagram_on(now, local: Option<SocketAddr>, remote, ecn_bits, data)`; `Endpoint::tx_local() -> Option<SocketAddr>`; `Endpoint::path_send_failed(now, local: SocketAddr, remote: SocketAddr)`.

- [ ] **Step 1: Failing tests.** `the_client_pings_an_idle_standby_every_15_s` and the server never does; `standby_pings_stop_so_the_connection_idles_out` (closed no later than twice the idle timeout after the last data); `the_standby_finds_its_own_mtu`; `a_datagram_too_large_for_the_new_path_is_dropped_and_counted` and the next one is delivered; `max_datagram_payload_follows_the_selected_path`; `existing_endpoint_calls_work_without_a_local_address`.
- [ ] **Step 2: Implement, run** `cargo test -p quicst-proto`. Expected: PASS.
- [ ] **Step 3: Performance.** `tools/perf-ab.sh compare <main baseline> <this>`. Expected: gate passes.
- [ ] **Step 4: Layer gate, commit** `proto: keep the standby warm; public multipath API`.

## Layer 7: `multipath/07-driver`

### Task 10: Several sockets

**Files:**
- Modify: `crates/quic-udp/src/{lib,sys,fallback}.rs`, `crates/quic-driver/src/lib.rs`
- Test: both crates' tests; create `crates/quic-driver/tests/multipath.rs`

**Interfaces:**
- Produces: `UdpSocket::bind_on(addr, interface: Option<&str>) -> io::Result<Self>` (Linux `SO_BINDTODEVICE`; `ErrorKind::Unsupported` elsewhere when an interface is named); `quicst_udp::wait_any(socks: &[&UdpSocket], writable: &[bool], timeout) -> io::Result<bool>`; `Driver::bind_on(addr, interface: Option<&str>)`; `Driver::add_path_socket(addr, interface: Option<&str>) -> io::Result<SocketAddr>`; `Driver::remove_path_socket(local: SocketAddr)`.

- [ ] **Step 1: Failing tests.** `two_sockets_carry_two_paths` (127.0.0.1 and 127.0.0.2, a transfer over each); `a_wildcard_first_socket_refuses_a_second` (`InvalidInput`); `a_group_member_refuses_a_second_socket`; `an_unreachable_send_marks_the_path_down` (injected ENETUNREACH; `pump` returns Ok and data continues); `with_one_path_a_send_error_is_still_returned`; `a_full_socket_does_not_hold_up_the_other`; `the_waker_interrupts_a_wait_on_two_sockets`.
- [ ] **Step 2: Implement.** One socket takes the present code path. Bursts are keyed by (local, remote), and pending bursts are kept per socket.
- [ ] **Step 3: Run** `cargo test -p quicst-udp -p quicst-driver`, then `tools/perf-ab.sh compare`. Expected: PASS, gate passes.
- [ ] **Step 4: Layer gate, commit** `driver: one socket per path`.

## Layer 8: `multipath/08-bindings`

### Task 11: C API

**Files:**
- Modify: `crates/quic-capi/src/lib.rs`, `include/quicst.h`, `tools/capi-test.sh`
- Create: `crates/quic-capi/tests/c/multipath.c`

**Interfaces:**
- Produces: at the end of `qs_config`, `uint32_t max_paths; uint32_t path_keep_alive_ms;`; `QS_EV_PATH_USABLE = 13, QS_EV_PATH_FAILED = 14, QS_EV_PATH_CLOSED = 15` (`stream` is the path ID, `code` the abandon code); and

```c
int qs_bind_interface(qs_endpoint *ep, const char *addr, const char *interface_name);
int64_t qs_path_open(qs_endpoint *ep, uint64_t conn, const char *local, const char *interface_name,
                     const char *remote, int backup); /* path id; remote NULL = the peer's address */
int qs_path_abandon(qs_endpoint *ep, uint64_t conn, uint64_t path);
int qs_path_set_backup(qs_endpoint *ep, uint64_t conn, uint64_t path, int backup);
int qs_path_down(qs_endpoint *ep, uint64_t conn, uint64_t path);
int qs_path_count(qs_endpoint *ep, uint64_t conn);
int qs_path_get_info(qs_endpoint *ep, uint64_t conn, int index, qs_path_info *out);
int qs_input_from(qs_endpoint *ep, const char *local, const char *from, uint8_t *data, size_t len);
int qs_output_to(qs_endpoint *ep, uint8_t *buf, size_t cap, char *local, size_t local_cap,
                 char *to, size_t to_cap);
```

`qs_path_open` errors: `QS_ERR_STATE` not negotiated or forbidden, `QS_ERR_AGAIN` no path or connection ID yet, `QS_ERR_IO` socket.

- [ ] **Step 1: Failing C test:** open 127.0.0.2 as backup, see `QS_EV_PATH_USABLE`, echo, `qs_path_down` path 0, echo again, read both infos, abandon, close. A second part drives `qs_input_from` and `qs_output_to` with no sockets. The test in `crates/quic-capi/tests/config.rs` for older `struct_size` values covers the two new fields.
- [ ] **Step 2: Implement, run** `bash tools/capi-test.sh`. Expected: PASS as C11 and C++17.
- [ ] **Step 3: Old binaries.** Build the C tests of tag v0.5.1 with its own header and run them against the new library. Expected: PASS.
- [ ] **Step 4: Commit** `capi: multipath`.

### Task 12: JNI

**Files:**
- Modify: `crates/quic-jni/src/{lib,dial}.rs`, `crates/quic-jni/README.md`

**Interfaces:**
- Produces: `QuicstServer.configureMultipathNative(int maxPaths)`; `QuicstClient.configureInterfaceNative(String localAddress, String interfaceName)`; `QuicstClient.openPathNative(long client, String local, String interfaceName, String remote, boolean backup) -> long`; `QuicstClient.abandonPathNative(long client, long path) -> int`. No existing signature changes. Path events are logged.

- [ ] **Step 1: Failing Rust tests** beside the ones in `dial.rs`: an outbound client opens a second path on 127.0.0.2, and keeps echoing after path 0 is marked down.
- [ ] **Step 2: Implement, run** `cargo test -p quicst-jni` and, against the local relay checkout without changing it, `tools/relay-integration.sh`. Expected: PASS.
- [ ] **Step 3: Layer gate, commit** `jni: multipath`.

## Layer 9: `multipath/09-interop`

### Task 13: Real sockets and interop

**Files:**
- Create: `tools/multipath-netns.sh`
- Modify: `crates/quic-perf/src/{main,own}.rs`, `tools/interop.sh`

**Interfaces:**
- Produces: `quic-perf` options `--max-paths N` (both sides) and `--path LOCAL[%IFACE][,backup]` (client, repeatable).

- [ ] **Step 1: Namespace test.** `unshare -rn`, two veth pairs with 25 ms `netem` delay each, a paced and a bulk transfer, link 1 down in the middle, then up. Prints the stall for each and fails if data is lost or the stall is over the bound plus 50 ms. If `netem` is not available, says so and exits 77. Runs in about a minute.
- [ ] **Step 2: picoquic.** Cases in `tools/interop.sh`, both directions, with `-M` and picoquicdemo's alternate address option: negotiation, second path used, path 0 dropped, path abandoned. A difference between draft 20 and the RFC is recorded, not worked around.
- [ ] **Step 3: kuic.** Negotiation with `max_paths` 2, one path, key updates.
- [ ] **Step 4: Run** the full matrix. Expected: all 41 old cases and the new ones pass.
- [ ] **Step 5: Commit** `interop: multipath with picoquic and real links`.

### Task 14: Measurements and documentation

**Files:**
- Create: `docs/benchmarks/<date>-multipath-failover.md`
- Modify: `docs/BENCHMARKS.md`, `docs/FEATURE_MATRIX.md`, `docs/PROVENANCE.md`, `docs/CHANGELOG.txt`, `docs/punchlist.txt`, `README.md`, crate READMEs

- [ ] **Step 1: Measure** stalls from Task 13 (10 runs each), `tools/perf-ab.sh compare` against `main`, and idle memory. Record host, commands and caveats.
- [ ] **Step 2: Document** the API, that cellular must be marked backup, interface binding, and every item under the spec's "Known limits". PROVENANCE: ideas only, from mp-quic.
- [ ] **Step 3: Layer gate, `tools/package-check.sh`, commit** `docs: multipath failover`.
- [ ] **Step 4:** Whole-stack review, then ask the user whether to push and open the pull requests with `gh stack submit`.
