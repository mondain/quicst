# Design survey: what to borrow, what to avoid (2026-12-11)

Source-read by three read-only survey passes over picoquic `35d827d1`, msquic `ccd6d287`, mvfstr (mvfst `b7beca1c`) and kuic/kongest (moq `ec26aece`). Items marked (unverified) were not confirmed in source. This is a list of ideas, not code: ADR-0003 and `docs/PROVENANCE.md` govern anything ported.

## Borrow

| Idea | From | Why it fits us |
|---|---|---|
| Sans-I/O API with caller-owned send slots: a sink hands out `(slot, &mut [u8])` per segment, a run is one GSO batch, and the outcome names the limit that stopped sending (socket, cwnd, pacing) so the driver knows what to wait for | mvfstr (`SegmentSink`, `TxLimits`, `Stop`) | lets drivers batch and tells them which wake to arm |
| Seal in place: AEAD then header protection into the slot's own buffer | mvfstr (`Sealer`) | no copy and no allocation per packet |
| Batch receive: one ACK decision per received batch, decrypt in place | mvfstr (`recv_batch`) | fewer ACKs, less work per datagram |
| Pull-based stream data: the engine asks the app for bytes when building a packet | picoquic (`prepare_to_send`, datagram callbacks) | a relay can hand the same shared payload to many connections without copying |
| Send groups with priority preemption, deficit round robin charged by bytes, datagrams scheduled with streams | kuic (`streams/schedule.rs`) | matches MoQ group/priority semantics |
| Bandwidth probing for application-limited senders (resend in-flight data so BBR can learn the rate) | kuic (`bandwidth_probe.rs`) | media senders are app-limited; BBR otherwise underestimates |
| Small congestion-control interface with per-packet state kept by the transport and returned on ack/loss | kongest, msquic (`congestion_control.c` vtable) | swappable controllers with little code |
| BBRv3 with an RTT step-down variant for media | kongest | proven in the MoQ setting (it must be re-derived from the draft, not copied) |
| Leaky-bucket pacer returning a next-send time; connections kept in a wake-time ordered structure | picoquic (`pacing.c`), msquic timer wheel | simple, and gives the driver one deadline |
| Spurious-loss detection and undo; adaptive packet threshold | picoquic, kuic | fewer false loss reactions on reordering paths |
| HyStart for CUBIC | msquic | safer slow start |
| Partition model: the server CID encodes the worker, a classic-BPF reuseport filter steers by CID, per-worker tables with no global lock | msquic, mvfstr (`steer_by_connection_id`), kuic-sock | thread-per-core without locks |
| GSO failure fallback: on EIO/EINVAL resend as single datagrams and stop using GSO | mvfstr (`io/tx.rs`), kuic-sock | robustness on real NICs |
| Retry driven by memory/queue-delay pressure, retry key rotation, per-binding stateless-op rate limit | msquic (`QuicLibraryEvaluateSendRetryState`, `StatelessOperTable`) | cheap, effective anti-DoS |
| Batched header protection (up to 8 packets) | msquic (`packet_builder.c`); AEAD itself is per packet there | measure before adopting |
| Settings with per-field "is set" bits and layered defaults | msquic (`settings.c`) | clean C ABI configuration |
| Frame-source abstraction: each frame producer (ack, crypto, ping, path, close) offers itself to the packet builder, an admission step decides if it fits | mvfstr (`sources/`, `transmit/admission.rs`) | keeps the packet builder small |
| Counting-allocator test proving zero allocation in steady state | mvfstr (`tests/no_alloc.rs`) | enforces "lightweight" |
| In-process virtual-time network simulator with delay, loss, jitter, reorder, MTU; client and server stepped event to event | mvfstr (`testing.rs` `Pair`), picoquic (`sim_link.c`, golden files), kuic (`sim`) | deterministic tests |
| Structure-aware fuzzing driven by a byte stream; instruction-count regression gate | msquic (`spinquic`), kuic (`fuzz/`, callgrind gate) | catches regressions early |

## Avoid

| Pitfall | Where seen |
|---|---|
| Hard dependency on a runtime or foreign buffer type in the core API (`BufQueue` from Roxygen is in mvfstr's public API and is an unpinned git dependency) | mvfstr |
| A prioritiser far beyond RFC 9218 (treaps, fair-share, about 10k lines) | mvfstr |
| Tracing "tap" threaded through every entry point; qlog and tracing in the hot path | mvfstr, kuic |
| Fixed 1536-byte buffers embedded in packet and chunk structs; one monolithic connection struct; multi-thousand-line files | picoquic |
| Many experimental CC variants and draft-specific frames kept in the tree | picoquic, kongest |
| Global free lists and an integrated socket loop in the core context (not sans-I/O) | picoquic |
| Kernel-mode and Windows variants, IRQL annotations, buffer-mode matrices, global locks, re-homing complexity, C operation-queue API | msquic |
| Hard fork with manual patch porting, a 6k-line connection file, Vec/Bytes transmit buffers, a private runtime crate | kuic |
| Missing features to avoid copying as gaps: no PMTUD, no client migration, no ECN, Linux-only | mvfstr |

## Decisions this implies

1. **API shape:** poll-style sans-I/O, caller-owned send slots (mvfstr) and a pull-based, shared-immutable payload source (picoquic) so one MoQ object is held once and referenced by many connections.
2. **Scheduler:** one structure for streams and datagrams. Priority buckets with a bitmask to find the first non-empty bucket, groups with deficit round robin, nothing heavier. Not treaps.
3. **Congestion control:** a small trait; NewReno as the test baseline, CUBIC with HyStart, BBRv3 with app-limited probing, pacing as a leaky bucket with a release-time hint.
4. **Recovery:** RFC 9002 plus spurious-loss undo and an adaptive packet threshold.
5. **Concurrency:** single thread per connection, worker index in the CID, no shared locks in the core.
6. **Testing from day one:** a virtual-time `Pair` simulator, counting-allocator zero-allocation tests, structure-aware fuzz targets, an instruction-count gate, and the interop harness already in the repo.
7. **Dependencies:** `quic-wire` has none; `quic-proto` may use `bytes` for shared payloads; TLS via rustls' QUIC API; no async runtime, no tracing or qlog crate in the core.

## Not verified

picoquic and msquic per-connection memory (`sizeof`) was not measured; msquic's io_uring integration and key-update trigger policy were not traced; kuic's credit-lease logic was not read in detail; mvfstr's "no panic on peer bytes" claim is the README's. The footprint baselines in ADR-0003 must be measured, not quoted from this survey.
