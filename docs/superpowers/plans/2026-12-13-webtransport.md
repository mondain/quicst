# WebTransport Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** moqxr, moq5 and browsers connect to red5-moq-relay over WebTransport on quicst.

**Architecture:** A new sans-I/O crate `quic-wt` runs one WebTransport session on top of a `quic_proto::Connection` whose ALPN is `h3`. The C API and JNI route such connections through it, so consumers keep using the same connection and stream handles.

**Tech Stack:** Rust 2024 (MSRV 1.91), quicst crates, rustls; C11 (moq5, moqy); C++ (moqxr); Java 21 (relay).

**Spec:** `docs/WEBTRANSPORT_DESIGN.txt`. Draft texts are in the scratchpad or at `https://www.ietf.org/archive/id/draft-ietf-webtrans-http3-{02,16,17}.txt`.

## Global Constraints

- Drafts 02, 16 and 17 only. Client speaks 17 and 16; server accepts all three.
- One WebTransport session per QUIC connection. No WebTransport flow control, no HTTP/2, no QPACK dynamic table, no 0-RTT for WebTransport, no relay-to-relay peering over WebTransport.
- `quic-wt` adds no third-party dependency and no async runtime. Rust 1.91 must build it.
- Copied web-transport-proto 0.7.0 code (MIT OR Apache-2.0) is recorded in `docs/PROVENANCE.md` and the licence notices.
- No copy of stream payload added on the data path; shared fan-out buffers keep working.
- Public C and JNI changes are appended fields and new functions only.
- Raw MoQ behaviour unchanged, except that both reliable-reset codepoints are sent.
- Relay fan-out CPU per GB over WebTransport within 5% of raw MoQ.
- Commits: no Co-Authored-By or generator line, no emoji. quicst work on branch `feat/webtransport`. Consumer repos (moq5, moqxr, relay, moqy): no commit or PR until quicst 0.2.0 is released; their base is the open PR branches (`feat/quicst-backend`, `feat/quicst-backend`, `feature/quicst-transport`).
- Java: import classes, no inline fully qualified names. Run Maven with `MAVEN_SKIP_RC=1 JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64`.
- Stop test processes by exact PID, never `pkill -f`; check `ss -ltnp` before a smoke test.
- CI parity: `RUSTUP_TOOLCHAIN=1.100.1 cargo clippy --workspace --all-targets -- -D warnings`.

## Review Focus

- HTTP/3 prefixes, frames and capsules split at every byte boundary across packets: parsed identically (Tasks 4, 5, 6).
- A stream opened while connection flow control is exhausted: its prefix goes first once credit arrives, application bytes never precede it (Task 5).
- A peer resets a stream before its prefix is complete: nothing reaches the application, no record stays behind (Task 5).
- The peer vanishes or loses packets during close: the connection still ends by a deadline (Task 6).
- The client disappears between the request and the application's accept: accept returns an error, nothing crashes (Task 7).

---

## File structure

```
crates/quic-wt/
  Cargo.toml          deps: quic-proto, quic-wire
  src/lib.rs          public types, re-exports
  src/settings.rs     SETTINGS encode/decode, draft selection
  src/code.rs         app error code <-> HTTP/3 code, H3 and WT constants
  src/capsule.rs      CLOSE and DRAIN capsules
  src/qpack.rs        static table, literals
  src/huffman.rs      copied decoder/encoder
  src/connect.rs      HEADERS frame <-> request/response, protocol lists
  src/session.rs      Session: establishment, state, events
  src/stream.rs       per-stream prefix records
  tests/common/mod.rs in-memory client/server pair
  tests/{establish,streams,close}.rs
```

---

### Task 1: Reliable reset codepoint

**Files:** Modify `crates/quic-wire/src/transport_params.rs:23-251`; test in the same file and `crates/quic-proto/tests/reliable_reset.rs`; `docs/FEATURE_MATRIX.md`, `docs/CHANGELOG.txt`.

**Interfaces:** Produces: `TransportParams::reset_stream_at` is true if the peer sent `0x1d` or `0x17f7586d2cb571`; we send both.

- [ ] **Step 1:** Create branch `feat/webtransport`; commit the design and this plan.
- [ ] **Step 2: Failing tests** `reset_stream_at_is_accepted_under_either_codepoint` (decode a parameter list holding only `0x1d`, then only `0x17f7586d2cb571`; both give `reset_stream_at == true`) and `reset_stream_at_is_sent_under_both` (encoded bytes contain both ids, each with length 0). A non-empty value under either id is an error.
- [ ] **Step 3:** Run `cargo test -p quic-wire reset_stream_at`; expect both new tests to fail.
- [ ] **Step 4:** Implement: `const RESET_STREAM_AT: u64 = 0x1d; const RESET_STREAM_AT_DRAFT07: u64 = 0x0017_f758_6d2c_b571;`. Check the frame type in drafts -09/-11 is still 0x24.
- [ ] **Step 5:** `cargo test` and `tools/interop.sh`; expect no failures. Commit `Negotiate reliable stream reset under both codepoints`.

### Task 2: quic-wt codec: settings, error codes, capsules

**Files:** Create `crates/quic-wt/{Cargo.toml,src/lib.rs,src/settings.rs,src/code.rs,src/capsule.rs}`; modify root `Cargo.toml` members, `docs/PROVENANCE.md`, `docs/LICENSING.md`.

**Interfaces:**
```rust
pub enum Draft { D02 = 2, D16 = 16, D17 = 17 }          // Clone, Copy, Eq, Debug
pub struct Settings { pub connect_protocol: bool, pub h3_datagram: bool,
                      pub wt_d02: bool, pub wt_d16: bool, pub wt_d17: bool }
impl Settings {
    pub fn server() -> Self;  pub fn client() -> Self;
    pub fn encode(&self, out: &mut Vec<u8>);             // stream type 0x00 + SETTINGS frame
    pub fn decode(payload: &[u8]) -> Result<Self, H3Error>;
    pub fn select(&self, protocol: &str) -> Result<Draft, H3Error>;  // server side
}
pub struct H3Error { pub code: u64, pub reason: &'static str }
pub fn app_to_h3(draft: Draft, code: u32) -> u64;        // D02 clamps to 0xff
pub fn h3_to_app(draft: Draft, code: u64) -> Option<u32>;
pub enum Capsule { Close { code: u32, reason: String }, Drain, Unknown }
impl Capsule { pub fn encode(&self, out: &mut Vec<u8>);
               pub fn decode(buf: &[u8]) -> Result<Option<(Self, usize)>, H3Error>; }  // None = need more
```
Constants: settings ENABLE_CONNECT_PROTOCOL `0x8`=1, H3_DATAGRAM `0x33` and `0xffd277`=1, WT `0x2b603742`, `0x2c7cf000`, `0x20b8933b` =1, QPACK_MAX_TABLE_CAPACITY `0x1`=0. Codes: WT_BUFFERED_STREAM_REJECTED `0x3994bd84`, WT_SESSION_GONE `0x170d7b68`, WT_REQUIREMENTS_NOT_MET `0x212c0d48`, app base `0x52e4a40fa8db` (`first + n + n / 0x1e`), capsules CLOSE `0x2843`, DRAIN `0x78ae`, close reason at most 1024 bytes.

- [ ] **Step 1: Failing tests**
  - `settings_round_trip`, `unknown_settings_are_ignored`, `duplicate_setting_is_h3_settings_error` (0x109)
  - `select_prefers_17_then_16_then_02`; `no_wt_setting_with_webtransport_h3_is_17`; `no_wt_setting_with_webtransport_is_02`; `d02_setting_with_webtransport_h3_is_refused`
  - `app_codes_round_trip`: for 0, 0x1d, 0x1e, 0xff, u32::MAX; `app_to_h3(D17, 0) == 0x52e4a40fa8db`, `app_to_h3(D17, u32::MAX) == 0x52e5ac983162`; no result satisfies `(h - 0x21) % 0x1f == 0`; a GREASE value gives `None`
  - `close_capsule_needs_more_until_complete` (every prefix length returns `Ok(None)`), `long_reason_is_cut_at_a_char_boundary`
- [ ] **Step 2:** `cargo test -p quic-wt`; fails to compile.
- [ ] **Step 3:** Implement, using `quic_wire`'s varint reader/writer.
- [ ] **Step 4:** `cargo test -p quic-wt` passes; `RUSTUP_TOOLCHAIN=1.91.1 cargo build -p quic-wt` succeeds. Commit.

### Task 3: quic-wt codec: QPACK, CONNECT, protocol lists

**Files:** Create `crates/quic-wt/src/{huffman.rs,qpack.rs,connect.rs}` (from web-transport-proto 0.7.0 `huffman.rs`, `qpack.rs`, `connect.rs`, without `http`, `url`, `sfv`).

**Interfaces:**
```rust
pub struct Request { pub protocol: String, pub scheme: String, pub authority: String,
                     pub path: String, pub origin: Option<String>, pub protocols: Vec<String> }
pub struct Response { pub status: u16, pub protocol: Option<String>, pub d02: bool }
impl Request  { pub fn encode(&self, out: &mut Vec<u8>);                 // one HEADERS frame
                pub fn decode(block: &[u8]) -> Result<Self, H3Error>; }  // QPACK field section
impl Response { pub fn encode(&self, out: &mut Vec<u8>);  pub fn decode(block: &[u8]) -> Result<Self, H3Error>; }
```
`protocols` is header `wt-available-protocols` (structured list of strings), `protocol` is `wt-protocol` (one string). `d02` adds `sec-webtransport-http3-draft: draft02`.

- [ ] **Step 1: Failing tests** `request_round_trip`, `response_round_trip`; the upstream crate's QPACK/Huffman test vectors, copied; `dynamic_table_reference_is_an_error`; `missing_path_or_method_not_connect_is_h3_message_error` (0x10e); `protocol_list_parses_quoted_strings_and_ignores_parameters` (`"moqt-18", "moqt-16";q=1`); `malformed_protocol_list_is_treated_as_absent`; `field_section_over_16_kib_is_refused`.
- [ ] **Step 2:** Run; fail. **Step 3:** Implement. **Step 4:** Pass. Commit.

### Task 4: Session establishment (server and test client)

**Files:** Create `crates/quic-wt/src/session.rs`, `tests/common/mod.rs` (pair of connections like `crates/quic-proto/tests/common/mod.rs`), `tests/establish.rs`.

**Interfaces:**
```rust
pub struct ConnectRequest { pub authority: String, pub path: String,
                            pub origin: Option<String>, pub protocols: Vec<String> }
pub struct Session;
impl Session {
    pub fn server() -> Self;
    pub fn client(req: ConnectRequest) -> Self;
    pub fn on_event(&mut self, conn: &mut Connection, now: Instant, ev: quic_proto::Event);
    pub fn poll_event(&mut self) -> Option<WtEvent>;
    pub fn request(&self) -> Option<&Request>;
    pub fn draft(&self) -> Option<Draft>;
    pub fn protocol(&self) -> Option<&str>;
    pub fn accept(&mut self, conn: &mut Connection, protocol: Option<&str>) -> Result<(), WtError>;
    pub fn reject(&mut self, conn: &mut Connection, status: u16) -> Result<(), WtError>;
}
pub enum WtEvent { Requested, Established, StreamOpened(u64), StreamReadable(u64), StreamReset(u64, u32),
    StreamStopped(u64, u32), StreamCommitted(u64), StreamClosed(u64), StreamDrained(u64),
    DatagramReceived, Closed { code: u32, reason: String, app: bool, remote: bool } }
pub enum WtError { State, Protocol, Stream(StreamError) }   // Protocol: not among those offered
```
The session opens its control stream (SETTINGS) and QPACK streams (types 0x02, 0x03) on `Connected`. The server surfaces `Requested` only after the client's SETTINGS. The client sends CONNECT only after the server's SETTINGS and fails with WT_REQUIREMENTS_NOT_MET if connect protocol, H3 datagrams, a WT setting, `max_datagram_frame_size` or (16/17) reliable reset is missing.

- [ ] **Step 1: Failing tests** `session_is_established_with_path_origin_and_protocol`; `server_picks_the_draft_from_client_settings` (hand-built client bytes for 02, 16, 17); `request_before_settings_is_held_until_settings`; `reject_sends_the_status_and_closes`; `accept_of_an_unoffered_protocol_is_refused`; `second_connect_gets_h3_request_rejected` (0x10b); `control_stream_delivered_one_byte_at_a_time`; `closed_control_stream_is_h3_closed_critical_stream` (0x104); `unknown_stream_and_frame_types_are_ignored`.
- [ ] **Step 2:** Fail. **Step 3:** Implement. **Step 4:** `cargo test -p quic-wt` passes. Commit.

### Task 5: Session streams and datagrams

**Files:** Create `crates/quic-wt/src/stream.rs`, `tests/streams.rs`; modify `session.rs`.

**Interfaces:** on `Session`, each taking `&mut Connection` first and otherwise matching the `Connection` method of the same name: `open_stream(dir: Dir) -> Option<u64>`, `stream_read`, `stream_write`, `stream_write_shared`, `stream_set_priority`, `stream_finish`, `stream_stop_sending(id, code: u32)`, `stream_reset(id, code: u32)`, `send_datagram(data: &[u8]) -> bool`, `recv_datagram() -> Option<Vec<u8>>`, `max_datagram_payload() -> Option<usize>`.

Rules: uni prefix is type `0x54` + session id; bidi prefix is `0x41` + session id. Incoming prefixes are read exactly (one varint at a time) so `stream_read` passes through untouched. A prefix not yet accepted by the engine is held and flushed before any application bytes (writes return 0 until then). In D16/D17 `stream_reset` on a locally opened stream uses `stream_reset_at` with the prefix length. Datagrams carry the quarter stream id. Before establishment hold at most 16 streams, 64 KiB, 32 datagrams; refuse further streams with WT_BUFFERED_STREAM_REJECTED. A session id that is not a client bidi id closes with H3_ID_ERROR (0x108); data for a rejected or closed session gets WT_SESSION_GONE and leaves the connection open. `0x41` anywhere but the start of a bidi stream is H3_FRAME_UNEXPECTED (0x105).

- [ ] **Step 1: Failing tests** `both_sides_open_both_kinds_and_read_only_payload`; `prefix_split_at_every_byte`; `prefix_precedes_data_when_flow_control_is_exhausted` (tiny `initial_max_data`); `reset_before_prefix_surfaces_nothing_and_leaves_no_record`; `reset_keeps_the_prefix_and_maps_the_code` (D17 and D02); `shared_write_delivers_the_same_bytes`; `datagrams_round_trip_and_size_excludes_the_prefix`; `early_streams_are_delivered_after_accept`; `seventeenth_early_stream_is_refused`; `bad_session_id_closes_but_gone_session_does_not`.
- [ ] **Step 2:** Fail. **Step 3:** Implement. **Step 4:** Pass. Commit.

### Task 6: Session termination, and fuzzing

**Files:** Modify `session.rs`; create `tests/close.rs`, `fuzz/fuzz_targets/{wt_codec.rs,wt_session.rs}`.

**Interfaces:** `Session::close(&mut self, conn: &mut Connection, now: Instant, code: u32, reason: &str)`, `Session::poll_timeout(&self) -> Option<Instant>`, `Session::handle_timeout(&mut self, conn, now)`.

`close` sends the CLOSE capsule and FIN, then closes the connection with H3_NO_ERROR (0x100) once the CONNECT stream is committed, or after `max(3 * rtt, 1 s)`.

- [ ] **Step 1: Failing tests** `close_delivers_code_and_reason_then_closes`; `close_completes_when_every_packet_is_lost`; `bare_fin_on_connect_stream_is_code_0`; `data_after_close_capsule_resets_with_h3_message_error`; `connection_close_ends_the_session`; `capsule_split_at_every_byte`; `no_streams_or_datagrams_after_close`.
- [ ] **Step 2:** Fail. **Step 3:** Implement. **Step 4:** Pass. Commit.
- [ ] **Step 5:** Fuzz targets: `wt_codec` feeds arbitrary bytes to every `decode`; `wt_session` feeds arbitrary peer stream bytes and datagrams into an established and a not-yet-established server. Run each `cargo +nightly fuzz run <target> -- -max_total_time=600`; expect no crash. Add to CI as the existing targets are. Commit.

### Task 7: C API (server)

**Files:** Modify `crates/quic-capi/{Cargo.toml,src/lib.rs,include/quicst.h}`, `tools/capi-test.sh`; create `crates/quic-capi/tests/c/wt.c`.

**Interfaces:**
```c
int enable_webtransport;          /* appended to qs_config; needs "h3" in alpn */
QS_EV_WT_REQUEST = 12             /* a session request awaits qs_wt_accept or qs_wt_reject */
#define QS_WT_PATH 1
#define QS_WT_AUTHORITY 2
#define QS_WT_ORIGIN 3
#define QS_WT_OFFERED 4           /* comma separated */
#define QS_WT_PROTOCOL 5
int qs_wt_draft(qs_endpoint *ep, uint64_t conn);                  /* 2, 16, 17; 0 = not WebTransport */
int qs_wt_get(qs_endpoint *ep, uint64_t conn, int field, char *buf, size_t cap);
int qs_wt_accept(qs_endpoint *ep, uint64_t conn, const char *protocol);   /* NULL = none */
int qs_wt_reject(qs_endpoint *ep, uint64_t conn, uint16_t status);
```
For a WebTransport connection `QS_EV_CONNECTED` is deferred until the session is established; all `qs_stream_*`, `qs_datagram_*` and `qs_conn_close` calls go through the session; `QS_EV_CLOSED` carries the WebTransport code with `QS_FLAG_APP`; `qs_conn_alpn` still says `h3`; `max_datagram_payload` in `qs_conn_get_stats` is the session's (prefix excluded). The session's timer is folded into `qs_timeout_ms` and `qs_on_timeout`. Enabling it forces datagrams and reliable reset on.

- [ ] **Step 1: Failing test** `wt.c`, client side driven by a Rust test helper in `quic-capi` until Task 11 (put the end-to-end assertions in `crates/quic-capi/tests/wt.rs`): request event, path/origin/offered read back, accept, streams both ways, datagram, close code 7 seen by the peer, `qs_wt_accept` after the client has gone returns `QS_ERR_NOT_FOUND` or `QS_ERR_STATE`, and `enable_webtransport = 0` leaves an `h3` connection as raw QUIC. Also a raw-ALPN connection on the same endpoint behaves as before.
- [ ] **Step 2:** Fail. **Step 3:** Implement; old `struct_size` values must still work. **Step 4:** `cargo test -p quic-capi && tools/capi-test.sh` pass. Commit.

### Task 8: JNI

**Files:** Modify `crates/quic-jni/src/lib.rs`, `crates/quic-jni/Cargo.toml`.

**Interfaces:** new native `QuicstServer.configureWebTransportNative(String[] acceptedPaths, String[] allowedOrigins)`, applied by the next `createServerNative`; WebTransport is on when the configured ALPN list contains `h3`. Request handling in Rust: path (without query) not accepted gives 404; `Origin` present, list without `*` and not containing it gives 403; no `Origin` is allowed. Protocol chosen: first offered that is in the server ALPN list (excluding `h3`); none offered means accept with none; offered but none match gives 400. Then `onSessionEstablished(sid, "webtransport", path, protocol, remote)`, where `protocol` is `""` if none.

- [ ] **Step 1: Failing tests** in the crate for a pure function `decide(req, paths, origins, supported) -> Result<Option<String>, u16>` covering each rule above.
- [ ] **Step 2:** Fail. **Step 3:** Implement. **Step 4:** `cargo test -p quic-jni` passes. Commit.

### Task 9: Relay (milestone 1)

**Files (red5-moq-relay, `feature/quicst-transport`):** `src/main/java/org/red5/server/net/quicst/{QuicstServer,QuicstUnifiedMoqServer}.java`, `QuicstServerTest`, `server.properties`, `quicst-jni` build.

**Interfaces:** Consumes Task 8. Produces: `createUnifiedServer` adds `h3`; `createServer` for `QuicServerType.WEBTRANSPORT` uses `h3` only; `createNativeServer` unchanged; `getCertificateHash(String certPath)` returns the SHA-256 of the DER leaf certificate in the same text form as `PicoquicServer.getCertificateHash`.

- [ ] **Step 1: Failing tests** `unifiedServerAdvertisesH3`, `nativeServerDoesNot`, `certificateHashMatchesOpenssl`.
- [ ] **Step 2:** Fail. **Step 3:** Implement; remove the "browsers need picoquic" comments and log line. **Step 4:** Full `mvn test` passes with the freshly built library (`LD_LIBRARY_PATH`).
- [ ] **Step 5: Picoquic client interop.** moqxr default build, `--transport webtransport`, publishes to the quicst relay; a libmoq picoquic receiver gets the objects. Record the draft the relay logs.
- [ ] **Step 6: Browsers.** Start the relay with a test certificate; in headless Chrome open `new WebTransport(url, {serverCertificateHashes, protocols: ["moqt-18"]})`, open a stream each way, send a datagram, close; then play a moqxr publication with the relay's web player. Repeat in Firefox if it can run here. Record versions and results.

### Task 10: web-transport-quinn interop

**Files:** `crates/quic-harness` (dev-dependency `web-transport-quinn`; if it will not build on 1.91, put it in a separate excluded workspace member under `interop/`).

- [ ] Its client against our server and, after Task 11, our client against its server (draft-02): one stream each way, one datagram, a close code. Commit.

### Task 11: Client in the C API

**Files:** Modify `crates/quic-capi/{src/lib.rs,include/quicst.h}`, `tests/c/wt.c`, `session.rs` as needed.

**Interfaces:**
```c
uint64_t qs_wt_connect(qs_endpoint *ep, const char *addr, const char *server_name,
                       const char *path, const char *origin, const char *protocols); /* 0 = error */
```
`origin` and `protocols` may be NULL. The endpoint's `alpn` must contain `h3`. A non-2xx response gives `QS_EV_CLOSED` with the status in the close reason.

- [ ] **Step 1: Failing test** `wt.c`: server and client through the C API; chosen protocol read back with `qs_wt_get`; 404 path reports `404`.
- [ ] **Step 2:** Fail. **Step 3:** Implement. **Step 4:** `tools/capi-test.sh` passes. Commit.
- [ ] **Step 5:** Against the relay on picoquic (WebTransport, `moqt.accepted.paths` default): a session is established. Fix what differs.

### Task 12: moq5

**Files (moq5, `feat/quicst-backend`):** `adapters/quicst/{quicst_managed.c,include/moq/quicst_managed.h,CMakeLists.txt}`, `service/src/endpoint.c:384-392`, `service/CMakeLists.txt`, `service/tests/test_endpoint_quicst_smoke.c`.

**Interfaces:** appended to `moq_quicst_managed_cfg_t`: `bool webtransport; const char *wt_path; const char *wt_origin; const char *wt_protocols;` (`wt_path` default `/moq`, as pico_wt). With `webtransport`, ALPN is `h3`, connect uses `qs_wt_connect`, and `negotiated_version` comes from the chosen WT protocol via `moq_alpn.h`. The endpoint allows `MOQ_TRANSPORT_PROTOCOL_WEBTRANSPORT` with `MOQ_TRANSPORT_BACKEND_QUICST`; `wt_profile` other than default or CURRENT is rejected.

- [ ] **Step 1: Failing tests**: endpoint smoke over `https://` against the pico_wt listener, and a config test that `wt_profile = D13_14_COMPAT` is `MOQ_ERR_INVAL`.
- [ ] **Step 2:** `cargo build --release -p quic-capi` first (CMake only builds it when missing), then fail. **Step 3:** Implement. **Step 4:** `ctest` passes apart from the 3 msquic build tests that fail on main; regenerate the Rust bindings snapshot if a service header changed.

### Task 13: moqxr (milestone 2)

**Files (moqxr, `feat/quicst-backend`):** `src/transport/libmoq_publisher.cpp:805-815`, its tests, the option help text.

- [ ] **Step 1: Failing test**: `--libmoq-backend quicst --transport webtransport` is accepted and builds an endpoint config with `protocol = MOQ_TRANSPORT_PROTOCOL_WEBTRANSPORT`.
- [ ] **Step 2:** Fail. **Step 3:** Remove the refusal. **Step 4:** Both builds' tests pass.
- [ ] **Step 5:** moqxr publishes over WebTransport to the quicst relay; a libmoq quicst receiver and Chrome both receive it, drafts 18 and 22.

### Task 14: Performance, documents, release 0.2.0

**Files:** `tools/relay-fanout.sh` (a WebTransport mode), `docs/{BENCHMARKS.md,FEATURE_MATRIX.md,CHANGELOG.txt,RELEASING.txt}`, `README.md`, version in `Cargo.toml`.

- [ ] **Step 1:** Fan-out, 160 subscribers, raw vs WebTransport, three runs each; CPU seconds per GB delivered. Over 5% worse: profile and fix before releasing.
- [ ] **Step 2:** Update documents; state that draft-17 is tested only against ourselves.
- [ ] **Step 3:** `tools/release-check.sh` passes. Commit.
- [ ] **Step 4:** Ask the user before tagging, releasing, or opening consumer commits and PRs.

### Task 15 (stretch): moqy on quicst

**Files (moqy):** `CMakeLists.txt`, `src/main.c:245-254`, `README.md` and `docs/cli-guide.md` (ask before editing markdown there).

**Interfaces:** CMake cache `MOQY_QUICST_ROOT` sets `MOQ_QUICST_ROOT`, `MOQ_BUILD_QUICST_MANAGED=ON`; `MOQ_BUILD_ADAPTER_PICOQUIC`, `PQ_THREADED`, `ADAPTER_PICO_WT` and `PICO_WT_MANAGED` become `OFF`. `main.c` sets `config.backend = MOQ_TRANSPORT_BACKEND_QUICST`. A quicst client offers one exact version, which moqy already does (draft 22).

- [ ] **Step 1:** Configure without `MOQ_PICOQUIC_SOURCE_DIR`; it fails today. **Step 2:** Make the change; configure, build, `ctest` pass, and `ldd`/`nm` show no picoquic or picotls symbols.
- [ ] **Step 3:** Play a moqxr publication from the quicst relay over `moqt://` and `https://`.
