//! The connection state machine.

mod multipath;

use multipath::{Lifecycle, PendingPaths, ids_of};
pub use multipath::{PathError, PathInfo, PathState};

use crate::crypto::{DirKeys, TAG_LEN};
use crate::path::{
    ECN_TEST_PACKETS, First, LocalCid, Path, PathIds, PathProbe, Paths, PeerCid, PnState, Rec,
    RecList, Slot,
};
use crate::ranges::RangeSet;
use crate::recvbuf::RecvBuf;
use crate::sendbuf::SendBuf;
use crate::tls::Tls;
use quicst_recovery::{
    AnyController, Config as RecConfig, Controller, Instant, Pacer, Recovery, SentPacket,
    Space as RSpace, TimeoutAction,
};
use quicst_wire::{
    AckFrame, ConnectionCloseFrame, ConnectionId, Frame, Frames, Header, PacketType,
    TransportParams, VERSION_1, VarInt, Writer, decode_packet_number, packet_number_len, write_ack,
    write_long, write_path_ack, write_short,
};
use rind::rand;
use rustls::quic::KeyChange;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

const MAX_ACK_RANGES: usize = 16;
const SEND_BUF_LIMIT: usize = 4 << 20;
const CRYPTO_BUF_LIMIT: usize = 512 << 10;
/// Retirements waiting to be sent that a peer may make us queue.
const MAX_PENDING_RETIRES: usize = 64;
/// Bounds on datagrams waiting to be sent; beyond these `send_datagram` returns false.
const MAX_QUEUED_DATAGRAMS: usize = 1024;
const MAX_QUEUED_DATAGRAM_BYTES: usize = 1 << 20;
const MIN_INITIAL: usize = 1200;
/// Nothing is sent when there is room for less than this.
const MIN_DATAGRAM: usize = 64;

/// Most paths one connection may use at once, whatever the configuration says.
const MAX_PATHS: u32 = 8;

// Transport error codes, RFC 9000 section 20.1.
const NO_ERROR: u64 = 0;
const FLOW_CONTROL_ERROR: u64 = 3;
const STREAM_LIMIT_ERROR: u64 = 4;
const STREAM_STATE_ERROR: u64 = 5;
const FINAL_SIZE_ERROR: u64 = 6;
const FRAME_ENCODING_ERROR: u64 = 7;
const TRANSPORT_PARAMETER_ERROR: u64 = 8;
const PROTOCOL_VIOLATION: u64 = 0xa;
const CONNECTION_ID_LIMIT_ERROR: u64 = 0x9;
const CRYPTO_BUFFER_EXCEEDED: u64 = 0xd;
const AEAD_LIMIT_REACHED: u64 = 0xf;
const CRYPTO_ERROR_BASE: u64 = 0x100;

/// Which end this connection is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// Opened the connection.
    Client,
    /// Accepted it.
    Server,
}

/// Stream direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    /// Both ends send.
    Bi,
    /// Only the opener sends.
    Uni,
}

/// Connection settings and the transport parameters we advertise.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Config {
    /// Idle timeout (0 disables).
    pub max_idle_timeout: Duration,
    /// Connection-level receive window.
    pub initial_max_data: u64,
    /// Per-stream receive window.
    pub initial_max_stream_data: u64,
    /// Bidirectional streams the peer may open.
    pub initial_max_streams_bidi: u64,
    /// Unidirectional streams the peer may open.
    pub initial_max_streams_uni: u64,
    /// UDP payload size we start with and use until probing finds more (at least 1200).
    pub max_udp_payload: usize,
    /// Largest UDP payload we will probe for and accept (path MTU discovery, RFC 8899). Set
    /// equal to `max_udp_payload` to disable probing. The peer's own limit also applies.
    pub max_mtu: usize,
    /// Accept DATAGRAM frames up to this size (`None` disables the extension).
    pub max_datagram_frame_size: Option<u64>,
    /// Length of our connection IDs.
    pub cid_len: usize,
    /// Worker index placed in the first byte of every connection ID this side issues, so a
    /// `SO_REUSEPORT` socket group steered by `quicst-udp`'s connection ID filter delivers every
    /// packet of the connection (including after a migration) to the worker that owns it. `None`:
    /// fully random IDs.
    pub cid_shard: Option<u8>,
    /// How many connection IDs we let the peer hold for us at once (advertised as
    /// `active_connection_id_limit`; at least 2).
    pub active_cid_limit: u64,
    /// Send a PING after this long without hearing from the peer, so idle timers on the path
    /// and at the peer stay quiet (zero: never).
    pub keep_alive_interval: Duration,
    /// Congestion control algorithm (default NewReno).
    pub congestion_control: quicst_recovery::Algorithm,
    /// Mark packets ECT(0) and act on the peer's ECN feedback (needs an I/O layer that sets and
    /// reads the TOS byte; without one validation simply fails and marking stops).
    pub ecn: bool,
    /// Offer reliable stream reset (RESET_STREAM_AT, draft-ietf-quic-reliable-stream-reset).
    pub reliable_reset: bool,
    /// Emit `Event::StreamDrained` when a stream's send queue empties. Off by default: it is one
    /// event per burst per stream that an application which does not schedule streams by queue
    /// state has no use for.
    pub stream_drained_events: bool,
    /// Server: an address clients may move to after the handshake (RFC 9000 section 9.6), for
    /// example a unicast address behind a load-balanced one. The endpoint must be reachable
    /// there; connections are moved only if the client opts in.
    pub preferred_address: Option<SocketAddr>,
    /// Client: move to the server's preferred address once the handshake is confirmed.
    pub use_preferred_address: bool,
    /// Start a 1-RTT key update after sending this many packets with one key (0 never starts
    /// one on a schedule). The cipher's own confidentiality limit, halved, also applies.
    pub key_update_interval: u64,
    /// Hard cap on 1-RTT packets protected with one key, below the cipher's limit. When it is
    /// reached without a key update the connection closes with AEAD_LIMIT_REACHED. Mainly for
    /// testing the limit.
    pub packet_limit: Option<u64>,
    /// A connection whose handshake has not finished this long after it started is closed. Zero
    /// disables the limit. Bounds the state an unauthenticated peer can pin (RFC 9000 section 21).
    pub handshake_timeout: Duration,
    /// Server: most connections kept at once; further Initials are dropped.
    pub max_connections: usize,
    /// Server: most connections still handshaking before the endpoint answers every new Initial
    /// with a Retry, whether or not Retry is switched on.
    pub max_pending_handshakes: usize,
    /// Network paths the connection may use at once (RFC 10069), if the peer offers multipath
    /// too. 1, the default, turns it off; more than 8 counts as 8. One path carries the data and
    /// the others stand by: see [`Connection::open_path`].
    pub max_paths: u32,
    /// Client: ping a path that is standing by after this long without hearing from it, which
    /// keeps NAT bindings alive and finds a dead standby before it is needed (zero: never). The
    /// pings stop when the connection itself has carried nothing for the idle timeout.
    pub path_keep_alive: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_idle_timeout: Duration::from_secs(30),
            initial_max_data: 16 << 20,
            initial_max_stream_data: 2 << 20,
            initial_max_streams_bidi: 256,
            initial_max_streams_uni: 256,
            max_udp_payload: 1200,
            max_mtu: 1452,
            max_datagram_frame_size: Some(1200),
            cid_len: 8,
            cid_shard: None,
            active_cid_limit: 4,
            keep_alive_interval: Duration::ZERO,
            congestion_control: quicst_recovery::Algorithm::NewReno,
            ecn: true,
            reliable_reset: true,
            stream_drained_events: false,
            preferred_address: None,
            use_preferred_address: true,
            key_update_interval: 1 << 23,
            packet_limit: None,
            handshake_timeout: Duration::from_secs(10),
            max_connections: 100_000,
            max_pending_handshakes: 4_096,
            max_paths: 1,
            path_keep_alive: Duration::from_secs(15),
        }
    }
}

/// Why a connection ended.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CloseReason {
    /// Error code (transport or application).
    pub code: u64,
    /// True if the code is an application protocol error code.
    pub app: bool,
    /// True if the peer sent it.
    pub remote: bool,
    /// Human-readable detail.
    pub reason: String,
}

/// Things the application should react to.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// The handshake finished.
    Connected,
    /// The peer opened a stream.
    StreamOpened(u64),
    /// Data (or the end of the stream) is readable.
    StreamReadable(u64),
    /// The peer reset a stream we were reading.
    StreamReset(u64, u64),
    /// The peer asked us to stop sending on a stream.
    StreamStopped(u64, u64),
    /// Every byte we sent on the stream, and its FIN, has been acknowledged.
    StreamCommitted(u64),
    /// The stream is finished in both directions and forgotten.
    StreamClosed(u64),
    /// Everything the application wrote on the stream (and its FIN) has been put into packets
    /// and nothing waits for a retransmission: the send queue is empty. Not an acknowledgment
    /// (that is `StreamCommitted`). Fires each time the queue empties, so after loss and
    /// retransmission it can fire again, and again after the next write.
    StreamDrained(u64),
    /// A datagram arrived; fetch it with `recv_datagram`.
    DatagramReceived,
    /// The path with this ID was validated and can carry data (RFC 10069), or works again after
    /// it failed.
    PathUsable(u32),
    /// The path with this ID stopped delivering. Traffic moves to another one, and back when this
    /// one works again if it is preferred.
    PathFailed(u32),
    /// The path with this ID is no longer used: either side abandoned it, giving this error
    /// code, or it could not be validated.
    PathClosed(u32, u64),
    /// The connection is over.
    Closed(CloseReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Handshake,
    Established,
    Closing,
    Draining,
    Closed,
}

/// A fast hasher for keys we count up ourselves (connection handles): the std one is SipHash,
/// built to resist chosen keys, and showed up as several percent of a bulk transfer. Not for keys
/// a peer can choose, such as connection IDs.
#[derive(Default, Clone, Copy)]
pub(crate) struct CountHasher(u64);

impl std::hash::Hasher for CountHasher {
    fn write(&mut self, bytes: &[u8]) {
        for b in bytes {
            self.write_u64(u64::from(*b));
        }
    }
    fn write_u64(&mut self, n: u64) {
        self.0 = (self.0.rotate_left(5) ^ n).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    fn finish(&self) -> u64 {
        self.0
    }
}

pub(crate) type CountBuild = std::hash::BuildHasherDefault<CountHasher>;

#[derive(Default)]
pub(crate) struct Pending {
    ping: bool,
    handshake_done: bool,
    max_data: bool,
    max_stream_data: BTreeSet<u64>,
    max_streams_bidi: bool,
    max_streams_uni: bool,
    resets: BTreeSet<u64>,
    stop_sendings: BTreeSet<u64>,
    /// Path and sequence numbers of our connection IDs to announce.
    new_cids: Vec<(u32, u64)>,
    /// Path and sequence numbers of the peer's connection IDs to retire.
    retire: BTreeSet<(u32, u64)>,
    pub(crate) paths: PendingPaths,
    /// Address validation tokens to offer the client for a later connection (server).
    new_tokens: Vec<Vec<u8>>,
}

impl Pending {
    fn any(&self) -> bool {
        self.ping
            || self.handshake_done
            || self.max_data
            || !self.max_stream_data.is_empty()
            || self.max_streams_bidi
            || self.max_streams_uni
            || !self.resets.is_empty()
            || !self.stop_sendings.is_empty()
            || !self.new_cids.is_empty()
            || !self.retire.is_empty()
            || !self.new_tokens.is_empty()
            || self.paths.any()
    }
}

/// 0-RTT state (RFC 9001 section 4.6).
#[derive(Default)]
struct ZeroRtt {
    /// Keys for sending early data (client), once the ClientHello resumes a session.
    send: Option<DirKeys>,
    /// Keys for receiving early data (server), once TLS accepted it.
    recv: Option<DirKeys>,
    /// Packet numbers sent as 0-RTT and not yet acknowledged or declared lost.
    sent: Vec<u64>,
    /// The peer's remembered parameters are in force instead of its fresh ones.
    early_params: bool,
    /// Client: whether the server accepted the early data, once the handshake settled it.
    accepted: Option<bool>,
    /// The packet being processed is a 0-RTT packet.
    rx: bool,
    /// Server: 0-RTT packets accepted.
    received: u64,
}

/// IP ECN codepoints (the two low bits of the TOS / traffic class byte).
pub mod ecn {
    /// Not ECN-capable transport.
    pub const NOT_ECT: u8 = 0;
    /// ECT(1).
    pub const ECT1: u8 = 1;
    /// ECT(0), what this endpoint marks its packets with.
    pub const ECT0: u8 = 2;
    /// Congestion experienced.
    pub const CE: u8 = 3;
}

/// Where ECN validation stands for the path (RFC 9000 section 13.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EcnStatus {
    /// Disabled by configuration.
    Off,
    /// Marking packets; the peer has not yet confirmed that the marks arrive.
    Testing,
    /// The peer reports the marks and they were not erased on the way.
    Capable,
    /// Validation failed (marks erased, counts wrong, or all marked packets lost): not marking.
    Failed,
}

/// 1-RTT key update state (RFC 9001 section 6).
#[derive(Default)]
struct KeyUpdate {
    /// Secrets the next generation is derived from (given by TLS with the first 1-RTT keys).
    secrets: Option<rustls::quic::Secrets>,
    /// Key phase bit we send with.
    send_phase: bool,
    /// Key phase bit of the generation we receive with.
    recv_phase: bool,
    /// Receive keys of the previous generation, for packets reordered across an update.
    prev_recv: Option<crate::crypto::PacketKey>,
    /// Multipath: when `prev_recv` is no longer used.
    prev_until: Option<Instant>,
    /// Updates of our send key.
    send_gen: u64,
    /// Multipath: when the next update may start; `None` until the peer has acknowledged a
    /// packet sent with the current key.
    next_update_at: Option<Instant>,
    /// Next generation's keys, derived on the first packet with a flipped phase bit and kept
    /// until one authenticates, so a forged packet cannot make us derive twice.
    pending: Option<rustls::quic::PacketKeySet>,
    /// After we started an update: the receive keys the peer will switch to.
    own_recv: Option<Box<dyn rustls::quic::PacketKey>>,
    /// 1-RTT packets sent with the current send key.
    sent_in_phase: u64,
    /// 1-RTT packets that failed authentication with the current receive key.
    failed_in_phase: u64,
    /// Updates completed (started by either side).
    updates: u64,
}

/// Keys and handshake data of one encryption level.
pub(crate) struct PnSpace {
    send: Option<DirKeys>,
    pub(crate) recv: Option<DirKeys>,
    crypto_tx: SendBuf,
    crypto_rx: RecvBuf,
}

impl PnSpace {
    fn new() -> Self {
        Self {
            send: None,
            recv: None,
            crypto_tx: SendBuf::new(),
            crypto_rx: RecvBuf::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResetState {
    None,
    Pending(u64),
    InFlight(u64),
    /// A reliable reset the peer acknowledged; the bytes below its reliable size may still be
    /// in flight.
    Acked,
}

/// Send urgency used until the application sets one: in the middle, so it can go either way.
pub const DEFAULT_STREAM_PRIORITY: u32 = 1 << 31;

/// Streams with data to send, grouped by priority key: the lowest key is served first and
/// streams with equal keys take turns.
#[derive(Default)]
struct SendQueue {
    /// The bucket served last, kept (even empty) so a stream that stays busy costs no allocation.
    /// Its key is never in `buckets`.
    cur: (u32, VecDeque<u64>),
    buckets: BTreeMap<u32, VecDeque<u64>>,
    len: usize,
}

impl SendQueue {
    fn bucket(&mut self, prio: u32) -> &mut VecDeque<u64> {
        if self.cur.0 != prio {
            if !self.cur.1.is_empty() {
                return self.buckets.entry(prio).or_default();
            }
            self.cur.0 = prio;
            if let Some(b) = self.buckets.remove(&prio) {
                self.cur.1 = b;
            }
        }
        &mut self.cur.1
    }

    fn push_back(&mut self, prio: u32, id: u64) {
        self.bucket(prio).push_back(id);
        self.len += 1;
    }

    fn push_front(&mut self, prio: u32, id: u64) {
        self.bucket(prio).push_front(id);
        self.len += 1;
    }

    fn pop_front(&mut self) -> Option<(u32, u64)> {
        if let Some((&p, _)) = self.buckets.first_key_value()
            && (self.cur.1.is_empty() || p < self.cur.0)
        {
            let next = self.buckets.remove(&p)?;
            let (old, q) = std::mem::replace(&mut self.cur, (p, next));
            if !q.is_empty() {
                self.buckets.insert(old, q);
            }
        }
        let id = self.cur.1.pop_front()?;
        self.len -= 1;
        Some((self.cur.0, id))
    }

    fn remove(&mut self, prio: u32, id: u64) {
        if self.cur.0 == prio {
            if let Some(i) = self.cur.1.iter().position(|x| *x == id) {
                self.cur.1.remove(i);
                self.len -= 1;
            }
            return;
        }
        if let Some(b) = self.buckets.get_mut(&prio) {
            if let Some(i) = b.iter().position(|x| *x == id) {
                b.remove(i);
                self.len -= 1;
            }
            if b.is_empty() {
                self.buckets.remove(&prio);
            }
        }
    }

    fn iter(&self) -> impl Iterator<Item = u64> + '_ {
        self.cur
            .1
            .iter()
            .chain(self.buckets.values().flatten())
            .copied()
    }
}

struct SendHalf {
    buf: SendBuf,
    /// Scheduling key (lower is served first).
    prio: u32,
    /// Whether the stream is in the connection's send queue.
    queued: bool,
    /// Peer's flow control limit for this stream.
    max: u64,
    reset: ResetState,
}

struct RecvHalf {
    buf: RecvBuf,
    /// Limit we advertised.
    max: u64,
    notified: bool,
    reset: bool,
    stop_sending: Option<u64>,
    counted_closed: bool,
    /// RESET_STREAM_AT received: error code and the bytes to deliver first.
    reset_at: Option<Box<(u64, u64)>>,
    /// The application was told that the stream ended.
    end_read: bool,
}

impl RecvHalf {
    /// Nothing more to deliver. The end counts as something to deliver, unless the application
    /// has lost interest.
    fn is_over(&self) -> bool {
        self.reset || self.buf.is_finished() && (self.end_read || self.stop_sending.is_some())
    }
}

struct Stream {
    send: Option<SendHalf>,
    recv: Option<RecvHalf>,
}

/// Counters for diagnostics.
#[derive(Debug, Default, Clone, Copy)]
#[non_exhaustive]
pub struct Stats {
    /// Datagrams received.
    pub datagrams_recv: u64,
    /// Datagrams sent.
    pub datagrams_sent: u64,
    /// Packets that failed authentication or parsing.
    pub dropped_packets: u64,
    /// Packets sent.
    pub packets_sent: u64,
    /// Packets declared lost, path MTU probes included.
    pub packets_lost: u64,
    /// Path MTU probes declared lost: the path takes less than their size.
    pub mtu_probes_lost: u64,
    /// 1-RTT key updates completed, started by either side.
    pub key_updates: u64,
    /// Times the datagram size fell back to the minimum after repeated probe timeouts.
    pub pmtu_black_holes: u64,
    /// Queued datagrams dropped because the path in use no longer takes their size: it changed, or
    /// its MTU shrank.
    pub datagrams_too_large: u64,
}

/// A QUIC connection. Feed it datagrams and time; collect datagrams and events.
pub struct Connection {
    side: Side,
    cfg: Config,
    state: State,
    tls: Tls,
    scid: ConnectionId,
    odcid: ConnectionId,
    /// The destination ID of the very first Initial a client sent (before any Retry).
    orig_odcid: ConnectionId,
    /// Retry token a client must echo in its Initial packets.
    token: Vec<u8>,
    /// Client: the source ID of the Retry it followed. Server: the Initial's destination ID when
    /// the client came back with a valid Retry token.
    retry_scid: Option<ConnectionId>,
    /// The stateless reset token the peer gave for its connection ID.
    peer_reset_token: Option<[u8; 16]>,
    /// Key our reset tokens are derived from.
    reset_key: [u8; 32],
    new_local_out: VecDeque<ConnectionId>,
    retired_out: VecDeque<ConnectionId>,
    new_peer_tokens: VecDeque<[u8; 16]>,
    retired_peer_tokens: VecDeque<[u8; 16]>,
    /// NEW_TOKEN tokens received from the server (client).
    received_tokens: VecDeque<Vec<u8>>,
    /// Source address of the datagram being processed.
    cur_from: Option<SocketAddr>,
    /// Our address it arrived at, if the I/O layer told us.
    cur_local: Option<SocketAddr>,
    /// ECN codepoint it arrived with.
    cur_ecn: u8,
    /// Answer a PATH_CHALLENGE that came from an address that is not our path, alone and there.
    probe_reply: Option<Box<ProbeReply>>,
    /// Size of the datagram being processed.
    cur_len: usize,
    reply_only: bool,
    /// Addresses and ECN codepoint of the datagram `poll_transmit` last returned.
    tx_dest: Option<SocketAddr>,
    tx_local: Option<SocketAddr>,
    tx_ecn: u8,
    peer_cid_set: bool,
    pub(crate) spaces: [PnSpace; 3],
    /// Packet number state of the Initial and Handshake spaces; 1-RTT numbers belong to the path.
    hs_pn: [PnState; 2],
    /// The path the connection started on.
    pub(crate) paths: Paths,
    /// Slot of the path that carries everything not tied to one path.
    main: usize,
    pub(crate) life: Lifecycle,
    /// The peer's address during the handshake.
    handshake_addr: Option<SocketAddr>,
    pub(crate) peer: Option<TransportParams>,
    /// Both sides offered multipath.
    multipath: bool,
    /// Highest path ID the peer may use, as we told it.
    pub(crate) max_path_id_local: u32,
    /// Highest path ID the peer lets us use.
    pub(crate) max_path_id_peer: u32,
    write_level: usize,
    handshake_done: bool,
    confirmed: bool,
    address_validated: bool,
    bytes_recv: u64,
    bytes_sent: u64,
    events: VecDeque<Event>,
    pub(crate) pending: Pending,
    /// Scratch copies of the acked and lost packets, reused across acknowledgements.
    scratch_acked: Vec<SentPacket>,
    scratch_lost: Vec<SentPacket>,
    // flow control
    send_max_data: u64,
    /// Streams dropped from the send queue for lack of connection credit.
    conn_blocked: BTreeSet<u64>,
    data_sent: u64,
    recv_max_data: u64,
    data_received: u64,
    data_consumed: u64,
    // streams
    streams: BTreeMap<u64, Box<Stream>>,
    send_q: SendQueue,
    peer_max_streams: [u64; 2],
    next_local: [u64; 2],
    our_max_streams: [u64; 2],
    peer_opened: [u64; 2],
    peer_closed: [u64; 2],
    peer_stream_send_limits: [u64; 3],
    datagrams_in: VecDeque<Vec<u8>>,
    datagrams_in_bytes: usize,
    datagrams_out: VecDeque<Vec<u8>>,
    datagrams_out_bytes: usize,
    // timers and close
    pub(crate) last_activity: Instant,
    /// Last time stream data, a datagram or a keep-alive went either way.
    last_use: Instant,
    /// One of those is in the packet being built or read.
    in_use: bool,
    /// When the connection was created, for the handshake deadline.
    created: Instant,
    eliciting_since_activity: bool,
    idle: Duration,
    pub(crate) close: Option<CloseReason>,
    close_pending: bool,
    ku: KeyUpdate,
    zero_rtt: ZeroRtt,
    /// Client: the server's preferred address, to move to once the handshake is confirmed.
    pref_target: Option<SocketAddr>,
    close_deadline: Option<Instant>,
    stats: Stats,
}

type Fail = (u64, &'static str);

/// An answer to a PATH_CHALLENGE that did not come from the path's own address.
#[derive(Clone, Copy)]
struct ProbeReply {
    slot: usize,
    data: [u8; 8],
    to: SocketAddr,
    from: Option<SocketAddr>,
    /// Size of the datagram the challenge came in, which bounds the answer.
    len: usize,
}

fn new_recovery(cfg: &Config, side: Side, mtu: usize) -> Recovery<AnyController> {
    let mut c = RecConfig::default();
    c.max_datagram_size = mtu as u64;
    c.is_server = side == Side::Server;
    Recovery::new(c, AnyController::new(cfg.congestion_control, mtu as u64))
}

fn level_type(i: usize) -> PacketType {
    [
        PacketType::Initial,
        PacketType::Handshake,
        PacketType::Short,
    ][i]
}

fn stream_dir(id: u64) -> Dir {
    if id & 2 != 0 { Dir::Uni } else { Dir::Bi }
}

fn dir_index(d: Dir) -> usize {
    usize::from(d == Dir::Uni)
}

impl Connection {
    /// Start a client connection to `server_name`.
    pub fn client(
        cfg: Config,
        tls: Arc<rustls::ClientConfig>,
        server_name: rustls::pki_types::ServerName<'static>,
        now: Instant,
    ) -> Result<Self, rustls::Error> {
        Self::client_with_token(cfg, tls, server_name, now, Vec::new())
    }

    /// Like [`Connection::client`], presenting a token the server gave out earlier in a
    /// NEW_TOKEN frame so it can skip address validation (RFC 9000 section 8.1.3).
    pub fn client_with_token(
        cfg: Config,
        tls: Arc<rustls::ClientConfig>,
        server_name: rustls::pki_types::ServerName<'static>,
        now: Instant,
        token: Vec<u8>,
    ) -> Result<Self, rustls::Error> {
        let mut odcid = [0u8; 8];
        rand::fill(&mut odcid).expect("system randomness");
        let odcid = ConnectionId::new(&odcid).expect("8 bytes");
        let scid = random_cid(cfg.cid_len, cfg.cid_shard);
        let params = encode_params(&cfg, Side::Client, &scid, None, &ServerOrigin::default());
        let tls = Tls::client(tls, server_name, params)?;
        let mut c = Self::build(Side::Client, cfg, tls, scid, odcid, odcid, now);
        c.token = token;
        c.install_initial_keys();
        c.drive_tls(now);
        Ok(c)
    }

    /// Accept a connection from the first datagram of a client (an Initial packet).
    pub fn server(
        cfg: Config,
        tls: Arc<rustls::ServerConfig>,
        first_datagram: &[u8],
        now: Instant,
    ) -> Result<Self, AcceptError> {
        Self::server_with(cfg, tls, first_datagram, now, ServerOrigin::default())
    }

    /// Like [`Connection::server`], with what the endpoint knows about the first datagram: a
    /// stateless reset token it can recompute later, and the original destination ID if the
    /// client came back after a Retry (so the address is already validated).
    pub fn server_with(
        cfg: Config,
        tls: Arc<rustls::ServerConfig>,
        first_datagram: &[u8],
        now: Instant,
        origin: ServerOrigin,
    ) -> Result<Self, AcceptError> {
        if first_datagram.len() < MIN_INITIAL {
            return Err(AcceptError::TooShort);
        }
        let h = Header::parse(first_datagram, 0).map_err(|_| AcceptError::NotInitial)?;
        if h.packet_type != PacketType::Initial || h.dcid.len() < 8 {
            return Err(AcceptError::NotInitial);
        }
        let scid = random_cid(cfg.cid_len, cfg.cid_shard);
        // A preferred address comes with its own connection ID (sequence 1) and reset token.
        let pref = cfg.preferred_address.map(|a| {
            let cid = random_cid(cfg.cid_len, cfg.cid_shard);
            let token = origin.reset_key.map_or_else(
                || {
                    let mut t = [0u8; 16];
                    rand::fill(&mut t).expect("system randomness");
                    t
                },
                |k| reset_token(&k, cid.as_slice()),
            );
            (a, cid, token)
        });
        let params = encode_params(&cfg, Side::Server, &scid, pref, &{
            let mut o = origin;
            // Without a Retry the original destination ID is the one in this Initial; with one,
            // this Initial's destination ID is the Retry's source ID.
            o.retry_scid = o.original_dcid.map(|_| h.dcid);
            o.original_dcid = Some(o.original_dcid.unwrap_or(h.dcid));
            o
        });
        let tls = Tls::server(tls, params).map_err(AcceptError::Tls)?;
        let mut c = Self::build(Side::Server, cfg, tls, scid, h.scid, h.dcid, now);
        c.peer_cid_set = true;
        if let Some((_, cid, _)) = pref {
            // Sequence 1 is the preferred address's ID: routed like any other, never announced
            // in a NEW_CONNECTION_ID frame.
            c.paths[0].ids.local_cids.push(LocalCid { seq: 1, cid });
            c.paths[0].ids.next_cid_seq = 2;
            c.new_local_out.push_back(cid);
        }
        if origin.original_dcid.is_some() || origin.address_validated {
            c.address_validated = true;
        }
        if let Some(k) = origin.reset_key {
            c.reset_key = k;
        }
        c.install_initial_keys();
        Ok(c)
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        side: Side,
        cfg: Config,
        tls: Tls,
        scid: ConnectionId,
        dcid: ConnectionId,
        odcid: ConnectionId,
        now: Instant,
    ) -> Self {
        let mtu = cfg.max_udp_payload.max(MIN_INITIAL);
        let recovery = new_recovery(&cfg, side, mtu);
        let mut c = Self {
            side,
            state: State::Handshake,
            tls,
            scid,
            odcid,
            orig_odcid: odcid,
            token: Vec::new(),
            retry_scid: None,
            peer_reset_token: None,
            reset_key: {
                let mut k = [0u8; 32];
                rand::fill(&mut k).expect("system randomness");
                k
            },
            new_local_out: VecDeque::new(),
            retired_out: VecDeque::new(),
            new_peer_tokens: VecDeque::new(),
            retired_peer_tokens: VecDeque::new(),
            received_tokens: VecDeque::new(),
            cur_from: None,
            cur_local: None,
            cur_ecn: 0,
            probe_reply: None,
            cur_len: 0,
            reply_only: false,
            tx_dest: None,
            tx_local: None,
            tx_ecn: ecn::NOT_ECT,
            peer_cid_set: false,
            spaces: [PnSpace::new(), PnSpace::new(), PnSpace::new()],
            hs_pn: [PnState::new(), PnState::new()],
            paths: Paths::new(Path::new(
                0,
                PathIds::handshake(scid, dcid),
                recovery,
                mtu,
                cfg.ecn,
            )),
            main: 0,
            life: Lifecycle::default(),
            handshake_addr: None,
            peer: None,
            multipath: false,
            max_path_id_local: path_limit(&cfg).unwrap_or(0),
            max_path_id_peer: 0,
            write_level: 0,
            handshake_done: false,
            confirmed: false,
            address_validated: side == Side::Client,
            bytes_recv: 0,
            bytes_sent: 0,
            events: VecDeque::new(),
            pending: Pending::default(),
            scratch_acked: Vec::new(),
            scratch_lost: Vec::new(),
            send_max_data: 0,
            conn_blocked: BTreeSet::new(),
            data_sent: 0,
            recv_max_data: cfg.initial_max_data,
            data_received: 0,
            data_consumed: 0,
            streams: BTreeMap::new(),
            send_q: SendQueue::default(),
            peer_max_streams: [0; 2],
            next_local: [0; 2],
            our_max_streams: [cfg.initial_max_streams_bidi, cfg.initial_max_streams_uni],
            peer_opened: [0; 2],
            peer_closed: [0; 2],
            peer_stream_send_limits: [0; 3],
            datagrams_in: VecDeque::new(),
            datagrams_in_bytes: 0,
            datagrams_out: VecDeque::new(),
            datagrams_out_bytes: 0,
            last_activity: now,
            last_use: now,
            in_use: false,
            created: now,
            eliciting_since_activity: false,
            idle: cfg.max_idle_timeout,
            close: None,
            close_pending: false,
            ku: KeyUpdate::default(),
            zero_rtt: ZeroRtt::default(),
            pref_target: None,
            close_deadline: None,
            stats: Stats::default(),
            cfg,
        };
        c.paths[0].recovery.set_handshake_keys_available(false);
        c
    }

    fn install_initial_keys(&mut self) {
        let side = if self.side == Side::Client {
            quicst_crypto::Side::Client
        } else {
            quicst_crypto::Side::Server
        };
        let (send, recv) = quicst_crypto::initial_keys(self.odcid.as_slice(), side);
        self.spaces[0].send = Some(DirKeys::from_own(send));
        self.spaces[0].recv = Some(DirKeys::from_own(recv));
    }

    // ---- public queries -------------------------------------------------------------------

    /// Our connection ID, which the peer puts in packets it sends us.
    pub fn local_cid(&self) -> ConnectionId {
        self.scid
    }

    /// The destination ID of the client's first Initial; the server also answers to it until
    /// the client learns the server's own ID.
    pub fn initial_cid(&self) -> ConnectionId {
        self.odcid
    }

    /// True while the handshake is in progress.
    pub fn is_handshaking(&self) -> bool {
        !self.handshake_done
    }

    /// True once the connection is closed and may be dropped.
    pub fn is_closed(&self) -> bool {
        self.state == State::Closed
    }

    /// True when no stream holds send-side work: every byte written, every FIN and every reset
    /// has been acknowledged by the peer (a reset withdraws what it cuts off). Datagrams and the
    /// connection's own control frames are not considered. Walks the streams, so use it for
    /// occasional checks, not per packet.
    pub fn send_flushed(&self) -> bool {
        self.streams.values().all(|s| match &s.send {
            None => true,
            Some(h) => match h.reset {
                ResetState::Pending(_) | ResetState::InFlight(_) => false,
                ResetState::Acked => h.buf.reliable_done(),
                ResetState::None => h.buf.flushed(),
            },
        })
    }

    /// The key exchange group the handshake used, once known (`X25519MLKEM768` is the hybrid
    /// post-quantum group, available in builds with the `post-quantum` feature).
    pub fn key_exchange_group(&self) -> Option<String> {
        self.tls.kx_group()
    }

    /// The negotiated application protocol.
    pub fn alpn(&self) -> Option<&[u8]> {
        self.tls.alpn()
    }

    /// Counters.
    pub fn stats(&self) -> Stats {
        Stats {
            key_updates: self.ku.updates,
            ..self.stats
        }
    }

    /// Datagram size currently used for sending (grows as path MTU probes succeed).
    pub fn max_datagram_size(&self) -> usize {
        self.paths[self.main].mtu
    }

    /// Largest datagram payload [`Connection::send_datagram`] accepts now, or `None` if the
    /// peer does not take datagrams (or none is set up yet).
    pub fn max_datagram_payload(&self) -> Option<usize> {
        let peer = self.peer.as_ref()?.max_datagram_frame_size?.get();
        let by_peer = usize::try_from(peer).ok()?.checked_sub(3)?;
        Some(by_peer.min(self.paths[self.main].mtu.saturating_sub(40)))
    }

    /// Smoothed round-trip time.
    pub fn rtt(&self) -> Duration {
        self.paths[self.main].recovery.rtt().smoothed()
    }

    /// Congestion window in bytes.
    pub fn congestion_window(&self) -> u64 {
        self.paths[self.main].recovery.window()
    }

    /// Bytes sent and not yet acknowledged or declared lost.
    pub fn bytes_in_flight(&self) -> u64 {
        self.paths[self.main].recovery.bytes_in_flight()
    }

    /// Current pacing rate in bytes per second, if there is an RTT sample.
    pub fn pacing_rate_bytes_per_sec(&self) -> Option<u64> {
        self.pacing_rate(self.main)
    }

    /// Connection-level flow control credit left for new stream data.
    pub fn send_credit(&self) -> u64 {
        self.send_max_data.saturating_sub(self.data_sent)
    }

    /// The largest DATAGRAM frame the peer accepts (its transport parameter), if any.
    pub fn peer_max_datagram_frame_size(&self) -> Option<u64> {
        self.peer.as_ref()?.max_datagram_frame_size.map(|v| v.get())
    }

    /// Whether both sides offered multipath (RFC 10069) and the handshake is complete.
    pub fn multipath_active(&self) -> bool {
        self.multipath && self.handshake_done
    }

    /// Whether the peer offered reliable stream reset (RESET_STREAM_AT).
    pub fn peer_reliable_reset(&self) -> bool {
        self.peer.as_ref().is_some_and(|p| p.reset_stream_at)
    }

    /// Ping after this long without hearing from the peer; zero turns keepalive off.
    pub fn set_keep_alive(&mut self, interval: Duration) {
        self.cfg.keep_alive_interval = interval;
    }

    /// Next application event.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    // ---- receiving ------------------------------------------------------------------------

    /// Process one received UDP datagram. The buffer is decrypted in place.
    pub fn handle_datagram(&mut self, now: Instant, data: &mut [u8]) {
        self.cur_from = None;
        self.handle_datagram_inner(now, data);
    }

    /// Like [`Connection::handle_datagram_from_ecn`], also giving the local address the datagram
    /// arrived at. Needed once a connection has paths from several local addresses.
    pub fn handle_datagram_on(
        &mut self,
        now: Instant,
        local: Option<SocketAddr>,
        from: SocketAddr,
        ecn_bits: u8,
        data: &mut [u8],
    ) {
        if self.paths[0].local.is_none() {
            self.paths[0].local = local;
        }
        self.cur_local = local;
        self.handle_datagram_from_ecn(now, from, ecn_bits, data);
        self.cur_local = None;
    }

    /// Like [`Connection::handle_datagram`], also telling the connection where the datagram came
    /// from. A packet that authenticates and is the newest non-probing one from a new address
    /// moves the connection to that address, subject to path validation (RFC 9000 section 9);
    /// an unauthenticated datagram never changes anything.
    pub fn handle_datagram_from(&mut self, now: Instant, from: SocketAddr, data: &mut [u8]) {
        if self.paths[0].remote.is_none() {
            self.paths[0].remote = Some(from);
        }
        self.cur_from = Some(from);
        self.handle_datagram_inner(now, data);
        self.cur_from = None;
    }

    fn handle_datagram_inner(&mut self, now: Instant, data: &mut [u8]) {
        if matches!(self.state, State::Draining | State::Closed) {
            return;
        }
        self.stats.datagrams_recv += 1;
        self.bytes_recv += data.len() as u64;
        self.cur_len = data.len();
        let total = data.len();
        let mut off = 0;
        while off < data.len() {
            let pkt = &mut data[off..];
            let Ok(h) = Header::parse(pkt, self.scid.len()) else {
                self.stats.dropped_packets += 1;
                break;
            };
            let (ty, pn_offset, plen, scid) = (h.packet_type, h.pn_offset, h.packet_len, h.scid);
            let dcid = h.dcid;
            let i = match ty {
                PacketType::Initial => 0,
                PacketType::Handshake => 1,
                PacketType::Short => 2,
                PacketType::Retry => {
                    if h.dcid == self.scid && pkt.len() == plen && plen > 16 {
                        let (body, tag) = pkt.split_at(plen - 16);
                        let (token, rscid) = (h.token.to_vec(), h.scid);
                        self.on_retry(now, rscid, token, body, tag);
                    }
                    return;
                }
                PacketType::VersionNegotiation => {
                    // A trailing partial version is ignored.
                    let (versions, _) = h.trailer.as_chunks::<4>();
                    let versions: Vec<u32> =
                        versions.iter().map(|v| u32::from_be_bytes(*v)).collect();
                    self.on_version_negotiation(now, &versions);
                    return;
                }
                PacketType::ZeroRtt
                    if self.side == Side::Server && self.zero_rtt.recv.is_some() =>
                {
                    self.zero_rtt.rx = true;
                    self.recv_packet(0, now, 2, &mut pkt[..plen], pn_offset, scid);
                    self.zero_rtt.rx = false;
                    off += plen;
                    continue;
                }
                _ => {
                    // 0-RTT without keys (not enabled, not accepted, or ahead of the
                    // ClientHello) is dropped; the client recovers by retransmitting.
                    off += plen;
                    continue;
                }
            };
            let (pi, new_path) = match i {
                2 => match self.route(dcid, now) {
                    Some(found) => found,
                    None => {
                        self.stats.dropped_packets += 1;
                        off += plen;
                        continue;
                    }
                },
                _ => (0, false),
            };
            if off == 0
                && self.cur_from.is_some()
                && self.cur_from == self.paths[pi].remote
                && let Some(p) = self.paths[pi].probe.as_mut()
            {
                p.recv += total as u64;
            }
            if pi == 0 {
                self.recv_packet(First, now, i, &mut pkt[..plen], pn_offset, scid);
            } else {
                self.recv_packet_on_slot(pi, now, i, &mut pkt[..plen], pn_offset, scid);
            }
            if new_path {
                self.settle_new_path(pi, now, total);
            }
            if self.state == State::Closed {
                return;
            }
            // Handshake keys come out of the TLS step, and a Handshake packet may follow an
            // Initial in the same datagram, so run TLS after every packet, not once per datagram.
            if i < 2 {
                self.drive_tls(now);
            }
            off += plen;
        }
        self.drive_tls(now);
        if self.state == State::Closing && self.close.is_some() {
            self.close_pending = true;
        }
    }

    /// Decrypt a 1-RTT packet whose key phase bit differs from our receive generation: a late
    /// packet of the previous generation, the peer's answer to an update we started, or the
    /// peer's own update. When the new generation authenticates, switch to it (RFC 9001 section
    /// 6.2: an update started by the peer is answered by updating our send keys too) and keep the
    /// old receive keys for packets still in flight.
    fn open_other_phase(
        &mut self,
        pi: usize,
        now: Instant,
        pn: u64,
        pkt: &mut [u8],
        header_len: usize,
    ) -> Option<usize> {
        let path = self.paths[pi].id;
        let old = match self.paths[pi].first_pn_in_gen {
            Some((g, first)) if g == self.ku.updates => pn < first,
            // Nothing of the current generation has come on this path: the packet is a late one
            // of the previous generation for as long as that key is kept.
            _ => self.ku.prev_until.is_some_and(|t| now < t),
        };
        if old {
            if self.ku.prev_until.is_some_and(|t| now >= t) {
                self.ku.prev_recv = None;
            }
            return self
                .ku
                .prev_recv
                .as_ref()?
                .open(path, pn, pkt, header_len)
                .ok();
        }
        if !self.handshake_done || pkt.len() < header_len + crate::crypto::TAG_LEN {
            return None;
        }
        let (recv, send_key) = if let Some(k) = self.ku.own_recv.take() {
            // The peer is answering our update: only the receive side changes.
            let n = {
                let (header, rest) = pkt.split_at_mut(header_len);
                crate::crypto::open_tls(k.as_ref(), path, pn, header, rest)
            };
            match n {
                Ok(n) => (k, (None, n)),
                Err(_) => {
                    self.ku.own_recv = Some(k);
                    return None;
                }
            }
        } else {
            if self.ku.pending.is_none() {
                let secrets = self.ku.secrets.as_mut()?;
                self.ku.pending = Some(secrets.next_packet_keys());
            }
            let n = {
                let next = self.ku.pending.as_ref()?;
                let (header, rest) = pkt.split_at_mut(header_len);
                crate::crypto::open_tls(next.remote.as_ref(), path, pn, header, rest).ok()?
            };
            let next = self.ku.pending.take()?;
            (next.remote, (Some(next.local), n))
        };
        let (new_send, plain_len) = send_key;
        let recv_slot = self.spaces[2].recv.as_mut()?;
        self.ku.prev_recv = Some(std::mem::replace(
            &mut recv_slot.packet,
            crate::crypto::PacketKey::Tls(recv),
        ));
        if let Some(local) = new_send {
            self.spaces[2].send.as_mut()?.packet = crate::crypto::PacketKey::Tls(local);
            self.on_send_key_changed();
        }
        self.ku.recv_phase = !self.ku.recv_phase;
        self.ku.failed_in_phase = 0;
        self.ku.updates += 1;
        self.paths[pi].first_pn_in_gen = Some((self.ku.updates, pn));
        if self.multipath {
            self.ku.prev_until = Some(now + self.largest_pto() * 3);
        }
        Some(plain_len)
    }

    /// Start a 1-RTT key update: send with the next generation's keys and flip the key phase
    /// bit. The peer follows when it sees the new phase. Returns false if one is already under
    /// way or the handshake is not confirmed. With multipath also until three probe timeouts
    /// after the peer acknowledged the last one (RFC 10069 section 2.5).
    pub fn initiate_key_update(&mut self) -> bool {
        // No clock here; the last time we heard from the peer errs on the side of waiting.
        self.start_key_update(self.last_activity)
    }

    fn start_key_update(&mut self, now: Instant) -> bool {
        if self.multipath && self.ku.send_gen > 0 && self.ku.next_update_at.is_none_or(|t| now < t)
        {
            return false;
        }
        if !self.confirmed
            || self.ku.own_recv.is_some()
            || self.ku.send_phase != self.ku.recv_phase
            || self.ku.pending.is_some()
        {
            return false;
        }
        let (Some(secrets), Some(send)) = (self.ku.secrets.as_mut(), self.spaces[2].send.as_mut())
        else {
            return false;
        };
        let next = secrets.next_packet_keys();
        send.packet = crate::crypto::PacketKey::Tls(next.local);
        self.ku.own_recv = Some(next.remote);
        self.on_send_key_changed();
        true
    }

    fn on_send_key_changed(&mut self) {
        self.ku.send_phase = !self.ku.send_phase;
        self.ku.sent_in_phase = 0;
        self.ku.send_gen += 1;
        self.ku.next_update_at = None;
    }

    /// The largest probe timeout of the open paths, or of the last one that was open.
    pub(crate) fn largest_pto(&self) -> Duration {
        if !self.paths.several() {
            return self.paths[0].recovery.pto_duration();
        }
        self.paths
            .slots()
            .filter(|&s| self.paths[s].closing.is_none())
            .map(|s| self.paths[s].recovery.pto_duration())
            .max()
            .unwrap_or_else(|| self.paths[self.main].recovery.pto_duration())
    }

    /// Packets sent with the current key against what the cipher and our settings allow: start
    /// the update in good time, and refuse to go past the limit (RFC 9001 section 6.6).
    fn check_aead_limits(&mut self, now: Instant) {
        if self.state != State::Established || self.spaces[2].send.is_none() {
            return;
        }
        let cipher = self.spaces[2]
            .send
            .as_ref()
            .map_or(u64::MAX, |k| k.packet.confidentiality_limit());
        let hard = self.cfg.packet_limit.map_or(cipher, |l| l.min(cipher));
        let sent = self.ku.sent_in_phase;
        if sent >= hard {
            self.close_with(
                now,
                AEAD_LIMIT_REACHED,
                false,
                "AEAD confidentiality limit".into(),
            );
            return;
        }
        let soft = match self.cfg.key_update_interval {
            0 => u64::MAX,
            n => n,
        }
        .min(cipher / 2);
        if sent >= soft {
            self.start_key_update(now);
        }
    }

    #[inline(never)]
    fn recv_packet_on_slot(
        &mut self,
        pi: usize,
        now: Instant,
        i: usize,
        pkt: &mut [u8],
        pn_offset: usize,
        peer_scid: ConnectionId,
    ) {
        self.recv_packet(pi, now, i, pkt, pn_offset, peer_scid);
    }

    fn recv_packet(
        &mut self,
        slot: impl Slot,
        now: Instant,
        i: usize,
        pkt: &mut [u8],
        pn_offset: usize,
        peer_scid: ConnectionId,
    ) {
        let pi = slot.get();
        let early = self.zero_rtt.rx;
        if i == 2 && !early && !self.handshake_done {
            // Overtook the end of the handshake (RFC 9001 section 5.7): the peer is not
            // authenticated yet and its parameters are not in force. It resends what we drop.
            self.stats.dropped_packets += 1;
            return;
        }
        let Some(keys) = (if early {
            self.zero_rtt.recv.as_ref()
        } else {
            self.spaces[i].recv.as_ref()
        }) else {
            self.stats.dropped_packets += 1;
            return;
        };
        let Ok(pn_len) = keys.unprotect_header(pkt, pn_offset) else {
            self.stats.dropped_packets += 1;
            return;
        };
        let mut trunc = 0u64;
        for b in &pkt[pn_offset..pn_offset + pn_len] {
            trunc = (trunc << 8) | u64::from(*b);
        }
        let pn = decode_packet_number(self.pn(pi, i).largest_recv, trunc, pn_len);
        if pn < self.pn(pi, i).recv_floor || self.pn(pi, i).recv_pns.contains(pn) {
            return;
        }
        let header_len = pn_offset + pn_len;
        let opened = if i == 2 && !early && (pkt[0] & 0x04 != 0) != self.ku.recv_phase {
            self.open_other_phase(pi, now, pn, pkt, header_len)
        } else {
            keys.open(self.paths[pi].id, pn, pkt, header_len).ok()
        };
        let Some(plain_len) = opened else {
            self.stats.dropped_packets += 1;
            if i == 2 && !early {
                self.ku.failed_in_phase += 1;
                let limit = self.spaces[2]
                    .recv
                    .as_ref()
                    .map_or(u64::MAX, |k| k.packet.integrity_limit());
                if self.ku.failed_in_phase >= limit {
                    self.close_with(
                        now,
                        AEAD_LIMIT_REACHED,
                        false,
                        "AEAD integrity limit".into(),
                    );
                }
            }
            return;
        };
        // From here the packet is authentic.
        if i == 2 && !early {
            // The first packet of a generation another path brought in.
            let current = (pkt[0] & 0x04 != 0) == self.ku.recv_phase;
            let seen =
                matches!(self.paths[pi].first_pn_in_gen, Some((g, _)) if g == self.ku.updates);
            if current && !seen {
                self.paths[pi].first_pn_in_gen = Some((self.ku.updates, pn));
            }
        }
        if early {
            self.zero_rtt.received += 1;
        }
        self.last_activity = now;
        self.paths[pi].quiet_since = now;
        self.eliciting_since_activity = false;
        if self.side == Side::Client && !self.peer_cid_set && i < 2 {
            self.paths[pi].ids.dcid = peer_scid;
            self.peer_cid_set = true;
        }
        if self.side == Side::Server && i == 1 && !self.address_validated {
            // A Handshake packet proves the client received our Initial: address validated,
            // and Initial keys are no longer needed (RFC 9001 section 4.9.1).
            self.address_validated = true;
            self.discard_space(0, now);
        }
        let data_len = pkt.len();
        let payload = &pkt[header_len..header_len + plain_len];
        self.on_payload(slot, now, i, pn, payload, data_len);
    }

    /// Act on the frames of an authenticated packet number `pn` in space `i`.
    fn on_payload(
        &mut self,
        slot: impl Slot,
        now: Instant,
        i: usize,
        pn: u64,
        payload: &[u8],
        data_len: usize,
    ) {
        let pi = slot.get();
        let mut eliciting = false;
        let mut non_probing = false;
        let mut failure: Option<Fail> = None;
        let mut any = false;
        let newest = self.pn(pi, i).largest_recv.is_none_or(|l| pn > l);
        for f in Frames::new(payload) {
            any = true;
            let frame = match f {
                Ok(f) => f,
                Err(_) => {
                    failure = Some((FRAME_ENCODING_ERROR, "malformed frame"));
                    break;
                }
            };
            eliciting |= frame.is_ack_eliciting();
            self.in_use |= match frame {
                Frame::Stream(_) | Frame::Datagram(_) => true,
                // On the path in use this is the peer's keep-alive. Elsewhere it only asks
                // whether the path works.
                Frame::Ping => pi == self.main,
                _ => false,
            };
            non_probing |= !matches!(
                frame,
                Frame::Padding(_)
                    | Frame::PathChallenge(_)
                    | Frame::PathResponse(_)
                    | Frame::NewConnectionId { .. }
            );
            if let Err(e) = self.handle_frame(pi, now, i, frame) {
                failure = Some(e);
                break;
            }
            if matches!(self.state, State::Draining | State::Closed) {
                break;
            }
        }
        if !any {
            failure = Some((PROTOCOL_VIOLATION, "empty packet"));
        }
        // Only a server follows its peer to a new address: a client's server stays where it is
        // (or moves through its preferred address, which the client decides itself).
        if i == 2
            && self.side == Side::Server
            && failure.is_none()
            && newest
            && non_probing
            && self.handshake_done
            && self.paths[pi].closing.is_none()
            && let Some(from) = self.cur_from
        {
            // Answer from the address the client now sends to.
            self.paths[pi].local = self.cur_local.or(self.paths[pi].local);
            if self.paths[pi].remote != Some(from) {
                self.on_path_change(pi, now, from, data_len);
            }
        }
        if std::mem::take(&mut self.in_use) {
            self.last_use = now;
        }
        self.register_received(slot, i, pn, eliciting, now);
        if i == 2 && eliciting && self.paths.several() {
            self.note_arrival(pi);
        }
        if let Some((code, why)) = failure {
            self.close_with(now, code, false, why.to_string());
        }
    }

    /// Fuzzing and unit tests only: `payload` as the frames of the next 1-RTT packet, as if it had passed
    /// decryption. Lets a fuzzer reach the handlers of an established connection.
    #[cfg(any(fuzzing, test))]
    pub fn fuzz_receive_frames(&mut self, now: Instant, payload: &[u8]) {
        if self.is_closed() || !self.handshake_done {
            return;
        }
        let pi = self.main;
        let pn = self.paths[pi].pn.largest_recv.map_or(0, |l| l + 1);
        self.on_payload(pi, now, 2, pn, payload, payload.len() + 30);
    }

    fn register_received(
        &mut self,
        slot: impl Slot,
        i: usize,
        pn: u64,
        eliciting: bool,
        now: Instant,
    ) {
        let pi = slot.get();
        let ecn_bits = self.cur_ecn;
        self.pn_mut(pi, i)
            .register(pn, eliciting, ecn_bits, i < 2, now);
    }

    /// The frames of RFC 10069. Out of line to keep the loop over other frames small.
    #[inline(never)]
    fn on_multipath_frame(
        &mut self,
        pi: usize,
        now: Instant,
        i: usize,
        frame: Frame<'_>,
    ) -> Result<(), Fail> {
        if !self.multipath {
            return Err((PROTOCOL_VIOLATION, "multipath was not negotiated"));
        }
        if self.zero_rtt.rx {
            return Err((PROTOCOL_VIOLATION, "frame not allowed in 0-RTT"));
        }
        match frame {
            Frame::PathAck { path_id, ack } => {
                let id = self.checked_path(path_id)?;
                if let Some(slot) = self.paths.find(id) {
                    self.on_ack_frame(slot, pi, now, i, ack)?;
                }
            }
            Frame::PathAbandon {
                path_id,
                error_code,
            } => {
                let id = self.checked_path(path_id)?;
                self.on_path_abandon(now, id, error_code.get());
            }
            Frame::PathStatusBackup { path_id, sequence } => {
                let id = self.checked_path(path_id)?;
                self.on_path_status(id, sequence.get(), true);
            }
            Frame::PathStatusAvailable { path_id, sequence } => {
                let id = self.checked_path(path_id)?;
                self.on_path_status(id, sequence.get(), false);
            }
            Frame::PathNewConnectionId {
                path_id,
                sequence,
                retire_prior_to,
                cid,
                reset_token,
            } => {
                let id = self.checked_path(path_id)?;
                let (seq, prior) = (sequence.get(), retire_prior_to.get());
                self.on_new_connection_id(id, seq, prior, cid, reset_token)?;
            }
            Frame::PathRetireConnectionId { path_id, sequence } => {
                let id = self.checked_path(path_id)?;
                self.on_retire_connection_id(id, sequence.get())?;
            }
            Frame::MaxPathId(max) => self.on_max_path_id(max.get())?,
            // MAX_PATH_ID is repeated until it arrives, so there is nothing to do.
            Frame::PathsBlocked(max) => {
                self.checked_path(max)?;
            }
            Frame::PathCidsBlocked {
                path_id,
                next_sequence,
            } => {
                let id = self.checked_path(path_id)?;
                self.on_path_cids_blocked(id, next_sequence.get())?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Packet number state of encryption level `i`.
    #[inline]
    fn pn(&self, pi: usize, i: usize) -> &PnState {
        self.hs_pn.get(i).unwrap_or(&self.paths[pi].pn)
    }

    #[inline]
    fn pn_mut(&mut self, pi: usize, i: usize) -> &mut PnState {
        self.hs_pn.get_mut(i).unwrap_or(&mut self.paths[pi].pn)
    }

    /// An ACK for packets of level `i` sent on the path in slot `pi`, which came on the one in
    /// slot `via`.
    fn on_ack_frame(
        &mut self,
        slot: impl Slot,
        via: usize,
        now: Instant,
        i: usize,
        a: AckFrame<'_>,
    ) -> Result<(), Fail> {
        let pi = slot.get();
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for r in a.ranges() {
            ranges.push(r.map_err(|_| (FRAME_ENCODING_ERROR, "bad ACK ranges"))?);
        }
        let largest = a.largest.get();
        if largest >= self.pn(pi, i).next_pn {
            return Err((PROTOCOL_VIOLATION, "ACK of an unsent packet"));
        }
        if i == 2
            && self.paths[pi]
                .skipped_pns
                .iter()
                .any(|k| ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(k)))
        {
            return Err((PROTOCOL_VIOLATION, "ACK of a packet number never sent"));
        }
        let exp = self
            .peer
            .as_ref()
            .map_or(3, |p| u32::from(p.effective_ack_delay_exponent()));
        let delay = Duration::from_micros(
            a.delay
                .get()
                .checked_shl(exp)
                .unwrap_or(u64::MAX)
                .min(1 << 40),
        );
        self.pn_mut(pi, i).largest_acked = Some(
            self.pn(pi, i)
                .largest_acked
                .map_or(largest, |l| l.max(largest)),
        );
        let ce_inc = i == 2 && self.ecn_counts_increased_ce(pi, a.ecn);
        // An ACK that took another way back measures neither path. It is better than nothing.
        let recovery = &mut self.paths[pi].recovery;
        let sample = pi == via || !recovery.rtt().has_sample();
        recovery.on_ack_received_with(RSpace::ALL[i], ranges, delay, ce_inc, sample, now);
        if i == 2 {
            self.ecn_validate(pi, a.ecn);
            self.on_key_update_acked(pi, now);
            if pi == via {
                self.on_path_answer(pi, now, largest);
            }
        }
        self.after_ack_or_loss(slot);
        Ok(())
    }

    /// Multipath: once a packet sent with the current key is acknowledged, the wait before the
    /// next update begins.
    fn on_key_update_acked(&mut self, pi: usize, now: Instant) {
        if !self.multipath || self.ku.send_gen == 0 || self.ku.next_update_at.is_some() {
            return;
        }
        if let Some((g, first)) = self.paths[pi].first_tx_in_gen
            && g == self.ku.send_gen
            && self.paths[pi]
                .recovery
                .acked()
                .iter()
                .any(|p| p.cookie == 2 && p.pn >= first)
        {
            self.ku.next_update_at = Some(now + self.largest_pto() * 3);
        }
    }

    fn handle_frame(
        &mut self,
        pi: usize,
        now: Instant,
        i: usize,
        frame: Frame<'_>,
    ) -> Result<(), Fail> {
        // Only a few frame types may appear in Initial and Handshake packets.
        if i < 2
            && !matches!(
                frame,
                Frame::Padding(_)
                    | Frame::Ping
                    | Frame::Ack(_)
                    | Frame::Crypto { .. }
                    | Frame::ConnectionClose(_)
            )
        {
            return Err((PROTOCOL_VIOLATION, "frame not allowed in this packet type"));
        }
        if frame.is_multipath() {
            return self.on_multipath_frame(pi, now, i, frame);
        }
        if self.zero_rtt.rx
            && matches!(
                frame,
                Frame::Ack(_)
                    | Frame::Crypto { .. }
                    | Frame::NewToken(_)
                    | Frame::HandshakeDone
                    | Frame::PathResponse(_)
                    | Frame::RetireConnectionId(_)
            )
        {
            return Err((PROTOCOL_VIOLATION, "frame not allowed in 0-RTT"));
        }
        match frame {
            Frame::Padding(_) | Frame::Ping => {}
            Frame::Ack(a) => {
                let slot = if i < 2 { Some(0) } else { self.paths.find(0) };
                if let Some(slot) = slot {
                    self.on_ack_frame(slot, pi, now, i, a)?;
                }
            }
            _ if frame.is_multipath() => {} // handled above
            Frame::Crypto { offset, data } => {
                let sp = &mut self.spaces[i];
                if offset.get() + data.len() as u64
                    > CRYPTO_BUF_LIMIT as u64 + sp.crypto_rx.read_offset()
                {
                    return Err((CRYPTO_BUFFER_EXCEEDED, "CRYPTO data too far ahead"));
                }
                sp.crypto_rx
                    .insert(offset.get(), data, false)
                    .map_err(|_| (CRYPTO_BUFFER_EXCEEDED, "bad or too fragmented CRYPTO"))?;
            }
            Frame::Stream(s) => self.on_stream_frame(s.id.get(), s.offset.get(), s.data, s.fin)?,
            Frame::ResetStream {
                id,
                error_code,
                final_size,
            } => self.on_reset_stream(id.get(), error_code.get(), final_size.get(), 0)?,
            Frame::ResetStreamAt {
                id,
                error_code,
                final_size,
                reliable_size,
            } => {
                if !self.cfg.reliable_reset {
                    return Err((PROTOCOL_VIOLATION, "RESET_STREAM_AT was not negotiated"));
                }
                if reliable_size.get() > final_size.get() {
                    return Err((FRAME_ENCODING_ERROR, "reliable size beyond final size"));
                }
                self.on_reset_stream(
                    id.get(),
                    error_code.get(),
                    final_size.get(),
                    reliable_size.get(),
                )?
            }
            Frame::StopSending { id, error_code } => {
                let id = id.get();
                if self.is_local(id) && stream_dir(id) == Dir::Bi
                    || !self.is_local(id) && stream_dir(id) == Dir::Bi
                {
                    self.open_peer_streams(id)?;
                } else if !self.is_local(id) {
                    return Err((STREAM_STATE_ERROR, "STOP_SENDING on a receive-only stream"));
                }
                let code = error_code.get();
                if let Some(s) = self.streams.get_mut(&id).and_then(|s| s.send.as_mut())
                    && s.reset == ResetState::None
                {
                    s.reset = ResetState::Pending(code);
                    s.buf.forget_shared();
                    self.pending.resets.insert(id);
                    self.events.push_back(Event::StreamStopped(id, code));
                }
            }
            Frame::NewToken(t) => {
                if self.side == Side::Server {
                    return Err((PROTOCOL_VIOLATION, "NEW_TOKEN from a client"));
                }
                if t.is_empty() {
                    return Err((FRAME_ENCODING_ERROR, "empty NEW_TOKEN"));
                }
                if self.received_tokens.len() < 8 {
                    self.received_tokens.push_back(t.to_vec());
                }
            }
            Frame::DataBlocked(_)
            | Frame::StreamDataBlocked { .. }
            | Frame::StreamsBlocked { .. } => {}
            Frame::MaxData(v) => {
                if v.get() > self.send_max_data {
                    self.send_max_data = v.get();
                    for id in std::mem::take(&mut self.conn_blocked) {
                        self.enqueue_send(id);
                    }
                }
            }
            Frame::MaxStreamData { id, max } => {
                let id = id.get();
                if let Some(s) = self.streams.get_mut(&id).and_then(|s| s.send.as_mut()) {
                    s.max = s.max.max(max.get());
                    self.enqueue_send(id);
                }
            }
            Frame::MaxStreams { bidi, max } => {
                let k = usize::from(!bidi);
                self.peer_max_streams[k] = self.peer_max_streams[k].max(max.get());
            }
            Frame::NewConnectionId {
                sequence,
                retire_prior_to,
                cid,
                reset_token,
            } => self.on_new_connection_id(
                0,
                sequence.get(),
                retire_prior_to.get(),
                cid,
                reset_token,
            )?,
            Frame::RetireConnectionId(seq) => self.on_retire_connection_id(0, seq.get())?,
            Frame::PathChallenge(d) => match (self.cur_from, self.paths[pi].remote) {
                _ if self.paths[pi].closing.is_some() => {} // nothing is sent there any more
                (Some(from), Some(path)) if from != path => {
                    // Probing from another address: answer there, not on our path.
                    self.probe_reply = Some(Box::new(ProbeReply {
                        slot: pi,
                        data: d,
                        to: from,
                        from: self.cur_local,
                        len: self.cur_len,
                    }));
                }
                _ => self.paths[pi].response = Some(d),
            },
            Frame::PathResponse(d) => {
                let on_path = self.cur_from.is_none() || self.cur_from == self.paths[pi].remote;
                if on_path && let Some(p) = self.paths[pi].probe.take_if(|p| p.challenge == d) {
                    self.paths[pi].prev_addr = None;
                    self.paths[pi].fallback_addr = None;
                    if p.small {
                        // The address is good and the budget lifted: now check the size.
                        self.start_path_probe(pi, now, 0);
                        if let Some(p) = self.paths[pi].probe.as_mut() {
                            p.size_only = true;
                        }
                    } else {
                        self.on_validated(pi);
                    }
                } else if on_path {
                    self.on_asked_answer(pi, now, d);
                }
            }
            Frame::ConnectionClose(c) => {
                let reason = CloseReason {
                    code: c.error_code.get(),
                    app: c.frame_type.is_none(),
                    remote: true,
                    reason: String::from_utf8_lossy(c.reason).into_owned(),
                };
                self.enter_draining(now, reason);
            }
            Frame::HandshakeDone => {
                if self.side == Side::Server {
                    return Err((PROTOCOL_VIOLATION, "HANDSHAKE_DONE from a client"));
                }
                self.on_confirmed(now);
            }
            Frame::Datagram(d) => {
                if self
                    .cfg
                    .max_datagram_frame_size
                    .is_none_or(|m| d.len() as u64 + 3 > m + 3)
                {
                    return Err((PROTOCOL_VIOLATION, "DATAGRAM not negotiated or too large"));
                }
                // Datagrams are unreliable: when the application is not draining them, drop
                // the newest instead of growing without bound.
                if self.datagrams_in.len() < MAX_QUEUED_DATAGRAMS
                    && self.datagrams_in_bytes + d.len() <= MAX_QUEUED_DATAGRAM_BYTES
                {
                    self.datagrams_in_bytes += d.len();
                    self.datagrams_in.push_back(d.to_vec());
                    self.events.push_back(Event::DatagramReceived);
                }
            }
            // `Frame` may gain variants; one the parser knows and we do not must not be ignored.
            _ => return Err((FRAME_ENCODING_ERROR, "frame type not handled")),
        }
        Ok(())
    }

    fn is_local(&self, id: u64) -> bool {
        (id & 1 == 1) == (self.side == Side::Server)
    }

    /// STREAM or RESET_STREAM from the peer is only valid on streams the peer can send on.
    fn check_peer_can_send(&self, id: u64) -> Result<(), Fail> {
        if self.is_local(id) && stream_dir(id) == Dir::Uni {
            return Err((STREAM_STATE_ERROR, "peer sent on our send-only stream"));
        }
        Ok(())
    }

    /// Create the streams the peer opened implicitly by using `id` (all lower IDs of the same type).
    fn open_peer_streams(&mut self, id: u64) -> Result<(), Fail> {
        if self.is_local(id) {
            return if self.streams.contains_key(&id)
                || id >> 2 < self.next_local[dir_index(stream_dir(id))]
            {
                Ok(())
            } else {
                Err((
                    STREAM_STATE_ERROR,
                    "frame for a local stream not yet opened",
                ))
            };
        }
        let d = stream_dir(id);
        let k = dir_index(d);
        let idx = id >> 2;
        if idx >= self.our_max_streams[k] {
            return Err((STREAM_LIMIT_ERROR, "stream limit exceeded"));
        }
        while self.peer_opened[k] <= idx {
            let sid = (self.peer_opened[k] << 2) | (id & 3);
            self.peer_opened[k] += 1;
            let window = self.cfg.initial_max_stream_data;
            let send = (d == Dir::Bi).then(|| SendHalf {
                prio: DEFAULT_STREAM_PRIORITY,
                queued: false,
                buf: SendBuf::new(),
                max: self.peer_stream_send_limits[0],
                reset: ResetState::None,
            });
            let recv = Some(RecvHalf {
                buf: RecvBuf::new(),
                max: window,
                notified: false,
                reset: false,
                stop_sending: None,
                counted_closed: false,
                reset_at: None,
                end_read: false,
            });
            self.streams.insert(sid, Box::new(Stream { send, recv }));
            self.events.push_back(Event::StreamOpened(sid));
        }
        Ok(())
    }

    /// RESET_STREAM (`reliable == 0`) or RESET_STREAM_AT from the peer.
    fn on_reset_stream(&mut self, id: u64, code: u64, fin: u64, reliable: u64) -> Result<(), Fail> {
        self.check_peer_can_send(id)?;
        self.open_peer_streams(id)?;
        let known = self.streams.get(&id).is_some_and(|s| s.recv.is_some());
        let (mut new_bytes, mut unread) = (0, 0);
        if let Some(r) = self.streams.get_mut(&id).and_then(|s| s.recv.as_mut()) {
            if fin > r.max {
                return Err((
                    FLOW_CONTROL_ERROR,
                    "reset final size beyond the stream window",
                ));
            }
            new_bytes = r
                .buf
                .insert(fin, &[], true)
                .map_err(|_| (FINAL_SIZE_ERROR, "reset final size"))?;
            if reliable == 0 {
                r.reset = true;
                unread = r.buf.unread();
                r.buf.discard();
            } else if !r.reset {
                // Keep the smallest reliable size seen; the error code goes with it.
                if r.reset_at.as_ref().is_none_or(|b| reliable < b.1) {
                    r.reset_at = Some(Box::new((code, reliable)));
                }
                r.buf.set_limit(reliable);
            }
        }
        self.data_received += new_bytes;
        if self.data_received > self.recv_max_data {
            return Err((FLOW_CONTROL_ERROR, "connection window exceeded"));
        }
        if reliable == 0 {
            self.on_consumed(unread);
            self.stream_maybe_closed(id);
            if known {
                self.events.push_back(Event::StreamReset(id, code));
            }
        } else {
            self.fire_reset_at(id);
        }
        Ok(())
    }

    /// A reliable reset takes effect once the application has read the bytes below its
    /// reliable size, or wants none of them: then the stream reads as reset.
    fn fire_reset_at(&mut self, id: u64) {
        let Some(r) = self.streams.get_mut(&id).and_then(|s| s.recv.as_mut()) else {
            return;
        };
        let Some((code, reliable)) = r.reset_at.as_deref().copied() else {
            return;
        };
        if r.reset || (r.buf.read_offset() < reliable && r.stop_sending.is_none()) {
            return;
        }
        r.reset = true;
        r.reset_at = None;
        let unread = r.buf.unread();
        r.buf.discard();
        self.on_consumed(unread);
        self.stream_maybe_closed(id);
        self.events.push_back(Event::StreamReset(id, code));
    }

    fn on_stream_frame(&mut self, id: u64, off: u64, data: &[u8], fin: bool) -> Result<(), Fail> {
        self.check_peer_can_send(id)?;
        self.open_peer_streams(id)?;
        let Some(r) = self.streams.get_mut(&id).and_then(|s| s.recv.as_mut()) else {
            return Ok(()); // stream already fully closed and forgotten
        };
        if off + data.len() as u64 > r.max {
            return Err((FLOW_CONTROL_ERROR, "stream window exceeded"));
        }
        if r.reset {
            return Ok(());
        }
        let new = r.buf.insert(off, data, fin).map_err(|e| match e {
            crate::recvbuf::RecvError::FinalSize => (FINAL_SIZE_ERROR, "final size violation"),
            crate::recvbuf::RecvError::TooFragmented => {
                (FLOW_CONTROL_ERROR, "too many out-of-order chunks")
            }
        })?;
        let stopped = r.stop_sending.is_some() && r.buf.is_complete();
        let wake = !r.notified && (r.buf.readable() > 0 || r.buf.is_complete());
        if wake {
            r.notified = true;
        }
        self.data_received += new;
        if self.data_received > self.recv_max_data {
            return Err((FLOW_CONTROL_ERROR, "connection window exceeded"));
        }
        if stopped {
            self.drop_if_stopped(id);
        } else if wake {
            self.events.push_back(Event::StreamReadable(id));
        }
        Ok(())
    }

    /// Called whenever a stream may just have finished: grants the peer new stream credit for a
    /// finished peer-opened stream, and frees the stream once both halves are done so a
    /// long-lived connection does not accumulate state for streams that are over.
    fn stream_maybe_closed(&mut self, id: u64) {
        self.account_closed_peer_stream(id);
        let Some(s) = self.streams.get(&id) else {
            return;
        };
        let recv_done = s.recv.as_ref().is_none_or(RecvHalf::is_over);
        let send_done = s.send.as_ref().is_none_or(|h| {
            if h.buf.reliable() > 0 {
                h.reset == ResetState::Acked && h.buf.reliable_done()
            } else {
                h.buf.is_done() && h.reset == ResetState::None
            }
        });
        if recv_done && send_done {
            if let Some(h) = self.streams.remove(&id).and_then(|s| s.send)
                && h.queued
            {
                self.send_q.remove(h.prio, id);
            }
            self.pending.max_stream_data.remove(&id);
            self.pending.resets.remove(&id);
            self.pending.stop_sendings.remove(&id);
            self.events.push_back(Event::StreamClosed(id));
        }
    }

    /// Streams currently tracked (open, or finished on one side only).
    pub fn stream_count(&self) -> usize {
        self.streams.len()
    }

    fn account_closed_peer_stream(&mut self, id: u64) {
        if self.is_local(id) {
            return;
        }
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        let done_recv = s.recv.as_ref().is_some_and(RecvHalf::is_over);
        let done_send = s.send.as_ref().is_none_or(|h| h.buf.is_done());
        if done_recv
            && done_send
            && let Some(r) = s.recv.as_mut()
            && !r.counted_closed
        {
            r.counted_closed = true;
            let k = dir_index(stream_dir(id));
            self.peer_closed[k] += 1;
            let want = self.peer_closed[k]
                + match k {
                    0 => self.cfg.initial_max_streams_bidi,
                    _ => self.cfg.initial_max_streams_uni,
                };
            if want > self.our_max_streams[k] {
                self.our_max_streams[k] = want;
                if k == 0 {
                    self.pending.max_streams_bidi = true
                } else {
                    self.pending.max_streams_uni = true
                }
            }
        }
    }

    // ---- TLS ------------------------------------------------------------------------------

    fn drive_tls(&mut self, now: Instant) {
        if self.state == State::Closed || self.close.is_some() {
            return;
        }
        // Feed contiguous handshake bytes from each level.
        for i in 0..3 {
            // Called for every datagram: do not touch the 4 KiB buffer unless bytes are waiting.
            if self.spaces[i].crypto_rx.readable() == 0 {
                continue;
            }
            let mut buf = [0u8; 4096];
            loop {
                let n = self.spaces[i].crypto_rx.read(&mut buf);
                if n == 0 {
                    break;
                }
                if let Err(e) = self.tls.read(i, &buf[..n]) {
                    let code = self
                        .tls
                        .alert()
                        .map_or(PROTOCOL_VIOLATION, |a| CRYPTO_ERROR_BASE + u64::from(a));
                    self.close_with(now, code, false, format!("TLS error: {e}"));
                    return;
                }
                self.after_tls_read(now);
                if self.close.is_some() {
                    return;
                }
            }
        }
        // Collect what TLS wants to send.
        loop {
            let mut out = Vec::new();
            let change = self.tls.write(&mut out);
            if !out.is_empty() {
                self.spaces[self.write_level].crypto_tx.write(&out);
            }
            match change {
                Some(KeyChange::Handshake { keys }) => {
                    self.spaces[1].send = Some(DirKeys::from_tls(keys.local));
                    self.spaces[1].recv = Some(DirKeys::from_tls(keys.remote));
                    self.write_level = 1;
                    self.paths[0].recovery.set_handshake_keys_available(true);
                }
                Some(KeyChange::OneRtt { keys, next }) => {
                    self.ku.secrets = Some(next);
                    self.spaces[2].send = Some(DirKeys::from_tls(keys.local));
                    self.spaces[2].recv = Some(DirKeys::from_tls(keys.remote));
                    self.write_level = 2;
                }
                None => break,
            }
        }
        self.try_early_keys();
        if !self.handshake_done && !self.tls.is_handshaking() {
            self.on_handshake_complete(now);
        }
    }

    /// Pick up 0-RTT keys when TLS has them, and with them the peer's remembered parameters so
    /// streams can be opened before the handshake finishes (client).
    fn try_early_keys(&mut self) {
        if self.handshake_done || self.spaces[2].send.is_some() && self.side == Side::Client {
            return;
        }
        let slot_empty = match self.side {
            Side::Client => self.zero_rtt.send.is_none(),
            Side::Server => self.zero_rtt.recv.is_none(),
        };
        if !slot_empty {
            return;
        }
        let Some(k) = self.tls.zero_rtt_keys() else {
            return;
        };
        match self.side {
            Side::Client => {
                let Some(raw) = self.tls.peer_params() else {
                    return;
                };
                let Ok(p) = TransportParams::parse(raw) else {
                    return;
                };
                self.zero_rtt.send = Some(DirKeys::from_tls(k));
                self.zero_rtt.early_params = true;
                self.apply_peer_params(p);
            }
            Side::Server => self.zero_rtt.recv = Some(DirKeys::from_tls(k)),
        }
    }

    /// The server refused (or could not use) the early data: everything sent in 0-RTT packets
    /// is sent again under 1-RTT keys.
    fn reject_early_data(&mut self) {
        self.zero_rtt.send = None;
        for pn in std::mem::take(&mut self.zero_rtt.sent) {
            if let Some(recs) = self.paths[0].sent_frames.remove(&(2, pn)) {
                for r in recs {
                    self.on_rec_lost(0, 2, r);
                }
            }
        }
    }

    fn after_tls_read(&mut self, now: Instant) {
        // Not before the handshake completes: on a resumed session rustls can expose the
        // parameters remembered from the earlier connection before the peer's fresh ones arrive.
        if (self.peer.is_none() || self.zero_rtt.early_params)
            && !self.tls.is_handshaking()
            && let Some(raw) = self.tls.peer_params()
        {
            match TransportParams::parse(raw) {
                Ok(p) => {
                    if let Err((code, why)) = self.validate_peer_params(&p) {
                        self.close_with(now, code, false, why.to_string());
                        return;
                    }
                    self.zero_rtt.early_params = false;
                    self.apply_peer_params(p);
                }
                Err(_) => self.close_with(
                    now,
                    TRANSPORT_PARAMETER_ERROR,
                    false,
                    "malformed transport parameters".into(),
                ),
            }
        }
    }

    pub(crate) fn validate_peer_params(&self, p: &TransportParams) -> Result<(), Fail> {
        let bad = |why| Err((TRANSPORT_PARAMETER_ERROR, why));
        if p.initial_max_path_id.is_some()
            && path_limit(&self.cfg).is_some()
            && self.paths[0].ids.dcid.is_empty()
        {
            return Err((
                PROTOCOL_VIOLATION,
                "multipath with a zero-length connection ID",
            ));
        }
        if p.initial_source_connection_id != Some(self.paths[0].ids.dcid) {
            return bad("initial_source_connection_id mismatch");
        }
        if self.side == Side::Server && p.preferred_address.is_some() {
            return bad("preferred_address from a client");
        }
        if self.side == Side::Client {
            if p.original_destination_connection_id != Some(self.orig_odcid) {
                return bad("original_destination_connection_id mismatch");
            }
            if p.retry_source_connection_id != self.retry_scid {
                return bad("retry_source_connection_id mismatch");
            }
        }
        Ok(())
    }

    fn apply_peer_params(&mut self, p: TransportParams) {
        if self.side == Side::Client
            && !self.zero_rtt.early_params
            && let Some(pa) = p.preferred_address
            && let Some(peer) = self.paths[0].remote
        {
            let (ip, port) = match peer {
                SocketAddr::V4(_) => (std::net::IpAddr::from(pa.ipv4), pa.ipv4_port),
                SocketAddr::V6(_) => (std::net::IpAddr::from(pa.ipv6), pa.ipv6_port),
            };
            if port != 0 && !ip.is_unspecified() && SocketAddr::new(ip, port) != peer {
                let at = self.paths[0].ids.peer_cids.partition_point(|c| c.seq < 1);
                self.paths[0].ids.peer_cids.insert(
                    at,
                    PeerCid {
                        seq: 1,
                        cid: pa.cid,
                        token: Some(pa.reset_token),
                    },
                );
                self.new_peer_tokens.push_back(pa.reset_token);
                self.pref_target = Some(SocketAddr::new(ip, port));
            }
        }
        self.peer_reset_token = p.stateless_reset_token;
        self.paths[0].ids.dcid_token = p.stateless_reset_token;
        self.handshake_addr = self.paths[0].remote;
        let v = |x: Option<VarInt>| x.map_or(0, VarInt::get);
        self.send_max_data = v(p.initial_max_data);
        self.peer_max_streams = [v(p.initial_max_streams_bidi), v(p.initial_max_streams_uni)];
        // [0]: bidi streams the peer opened (we send with its "bidi local" limit),
        // [1]: bidi streams we opened (its "bidi remote" limit), [2]: uni.
        self.peer_stream_send_limits = [
            v(p.initial_max_stream_data_bidi_local),
            v(p.initial_max_stream_data_bidi_remote),
            v(p.initial_max_stream_data_uni),
        ];
        for (id, s) in self.streams.iter_mut() {
            if let Some(h) = s.send.as_mut()
                && h.max == 0
                && stream_dir(*id) == Dir::Bi
            {
                h.max = self.peer_stream_send_limits[0];
            }
        }
        let peer_idle = v(p.max_idle_timeout);
        let ours = self.cfg.max_idle_timeout.as_millis() as u64;
        let idle = match (ours, peer_idle) {
            (0, 0) => 0,
            (0, x) | (x, 0) => x,
            (a, b) => a.min(b),
        };
        self.idle = Duration::from_millis(idle);
        self.paths[0]
            .recovery
            .set_max_ack_delay(Duration::from_millis(p.effective_max_ack_delay()));
        let peer_mtu = p.effective_max_udp_payload_size().min(usize::MAX as u64) as usize;
        self.paths[0].mtu = self.paths[0]
            .mtu
            .min(peer_mtu)
            .max(MIN_INITIAL.min(peer_mtu));
        self.paths[0].mtu_search.hi = self.cfg.max_mtu.min(peer_mtu);
        // Remembered parameters say nothing about multipath (RFC 10069 section 2.1).
        if !self.zero_rtt.early_params
            && path_limit(&self.cfg).is_some()
            && let Some(n) = p.initial_max_path_id
        {
            self.multipath = true;
            self.max_path_id_peer = u32::try_from(n.get()).unwrap_or(u32::MAX);
        }
        self.peer = Some(p);
    }

    fn on_handshake_complete(&mut self, now: Instant) {
        if self.side == Side::Client
            && (self.zero_rtt.send.is_some() || !self.zero_rtt.sent.is_empty())
        {
            let accepted = self.tls.early_data_accepted();
            self.zero_rtt.accepted = Some(accepted);
            if accepted {
                self.zero_rtt.send = None;
                self.zero_rtt.sent.clear();
            } else {
                self.reject_early_data();
            }
        }
        self.handshake_done = true;
        self.issue_cids();
        self.state = State::Established;
        self.events.push_back(Event::Connected);
        if self.side == Side::Server {
            self.pending.handshake_done = true;
            self.on_confirmed(now);
        }
    }

    fn on_confirmed(&mut self, now: Instant) {
        if self.confirmed {
            return;
        }
        self.confirmed = true;
        self.paths[0].recovery.set_handshake_confirmed(now);
        self.migrate_to_preferred(now);
        self.discard_space(0, now);
        self.discard_space(1, now);
    }

    fn discard_space(&mut self, i: usize, now: Instant) {
        let sp = &mut self.spaces[i];
        if sp.send.is_none() && sp.recv.is_none() {
            return;
        }
        sp.send = None;
        sp.recv = None;
        // What they grew to for the handshake would stay for the life of the connection.
        sp.crypto_tx = SendBuf::new();
        sp.crypto_rx = RecvBuf::new();
        let pn = self.pn_mut(0, i);
        pn.ack_now = false;
        pn.ack_deadline = None;
        pn.recv_pns.clear();
        self.paths[0].sent_frames.clear_space(i);
        self.paths[0].recovery.discard_space(RSpace::ALL[i], now);
    }

    // ---- acknowledgements and loss ---------------------------------------------------------

    fn after_ack_or_loss(&mut self, slot: impl Slot) {
        let pi = slot.get();
        let mut acked = std::mem::take(&mut self.scratch_acked);
        let mut lost = std::mem::take(&mut self.scratch_lost);
        acked.clear();
        acked.extend_from_slice(self.paths[pi].recovery.acked());
        lost.clear();
        lost.extend_from_slice(self.paths[pi].recovery.lost());
        for p in &acked {
            if let Some(recs) = self.paths[pi].sent_frames.remove(&(p.cookie, p.pn)) {
                for r in recs {
                    self.on_rec_acked(pi, r);
                }
            }
        }
        self.stats.packets_lost += lost.len() as u64;
        self.paths[pi].packets_lost += lost.len() as u64;
        for p in &lost {
            if p.cookie == 2 && self.paths[pi].sent_frames.take_mark(p.pn) {
                self.paths[pi].ecn.lost += 1;
            }
        }
        // Every one of the first marked packets lost and none acked: something on the path
        // drops ECT-marked packets.
        if self.paths[pi].ecn.status == EcnStatus::Testing
            && self.paths[pi].ecn.sent >= ECN_TEST_PACKETS
            && self.paths[pi].ecn.acked == 0
            && self.paths[pi].ecn.lost >= ECN_TEST_PACKETS
        {
            self.paths[pi].ecn.status = EcnStatus::Failed;
        }
        for p in &lost {
            if let Some(recs) = self.paths[pi].sent_frames.remove(&(p.cookie, p.pn)) {
                let rescued = recs.rescued;
                for r in recs {
                    // What was rescued is on its way again, except probes, which never are.
                    if !rescued || matches!(r, Rec::MtuProbe(_)) {
                        self.on_rec_lost(pi, p.cookie as usize, r);
                    }
                }
            }
        }
        self.scratch_acked = acked;
        self.scratch_lost = lost;
    }

    fn on_rec_acked(&mut self, pi: usize, r: Rec) {
        match r {
            Rec::Crypto { off, len } => {
                // The level is not recorded in the frame; offsets are per level, so the record
                // carries it in the high bits of `off` (see `crypto_rec`).
                let (lvl, off) = unpack_level(off);
                self.spaces[lvl]
                    .crypto_tx
                    .on_acked(off, len as usize, false);
            }
            Rec::Stream { id, off, len, fin } => {
                if let Some(h) = self.streams.get_mut(&id).and_then(|s| s.send.as_mut()) {
                    let was = h.buf.is_done();
                    h.buf.on_acked(off, len as usize, fin);
                    if !was && h.buf.is_done() && h.reset == ResetState::None {
                        self.events.push_back(Event::StreamCommitted(id));
                    }
                }
                self.stream_maybe_closed(id);
            }
            Rec::Reset(id) => {
                if let Some(h) = self.streams.get_mut(&id).and_then(|s| s.send.as_mut()) {
                    if h.buf.reliable() > 0 {
                        h.reset = ResetState::Acked;
                    } else {
                        h.reset = ResetState::None;
                        h.buf.abandon();
                    }
                }
                self.stream_maybe_closed(id);
            }
            Rec::MtuProbe(size) => {
                let size = size as usize;
                self.paths[pi].mtu_search.inflight = false;
                if size > self.paths[pi].mtu {
                    self.paths[pi].mtu = size;
                    self.paths[pi].recovery.set_max_datagram_size(size as u64);
                }
            }
            _ => {}
        }
    }

    fn on_rec_lost(&mut self, pi: usize, _space: usize, r: Rec) {
        match r {
            Rec::Crypto { off, len } => {
                let (lvl, off) = unpack_level(off);
                self.spaces[lvl].crypto_tx.on_lost(off, len as usize, false);
            }
            Rec::Stream { id, off, len, fin } => {
                if let Some(h) = self.streams.get_mut(&id).and_then(|s| s.send.as_mut()) {
                    h.buf.on_lost(off, len as usize, fin);
                    self.enqueue_send(id);
                }
            }
            Rec::Reset(id) => {
                if let Some(h) = self.streams.get_mut(&id).and_then(|s| s.send.as_mut())
                    && let ResetState::InFlight(c) = h.reset
                {
                    h.reset = ResetState::Pending(c);
                    self.pending.resets.insert(id);
                }
            }
            Rec::StopSending(id) => {
                self.pending.stop_sendings.insert(id);
            }
            Rec::MaxData => self.pending.max_data = true,
            Rec::MaxStreamData(id) => {
                self.pending.max_stream_data.insert(id);
            }
            Rec::MaxStreams(Dir::Bi) => self.pending.max_streams_bidi = true,
            Rec::MaxStreams(Dir::Uni) => self.pending.max_streams_uni = true,
            Rec::HandshakeDone => self.pending.handshake_done = true,
            Rec::NewCid(path, seq) => {
                if let Some(ids) = ids_of(&mut self.paths, &mut self.life, path)
                    && ids.local_cids.iter().any(|c| c.seq == seq)
                {
                    self.pending.new_cids.push((path, seq));
                }
            }
            Rec::RetireCid(path, seq) => {
                if ids_of(&mut self.paths, &mut self.life, path).is_some() {
                    self.pending.retire.insert((path, seq));
                }
            }
            Rec::PathAbandon { id, code } => {
                self.pending.paths.abandons.insert(id, code);
            }
            Rec::PathStatus { id, seq } => self.on_status_lost(id, seq),
            Rec::MaxPathId => self.pending.paths.max_path_id = true,
            Rec::MtuProbe(size) => {
                // The probe did not get through: the path takes less than `size`. Loss recovery
                // knows it was a probe and has left the congestion window alone.
                self.stats.mtu_probes_lost += 1;
                self.paths[pi].mtu_search.inflight = false;
                self.paths[pi].mtu_search.failed = true;
                self.paths[pi].mtu_search.hi = self.paths[pi]
                    .mtu_search
                    .hi
                    .min((size as usize).saturating_sub(1));
            }
        }
    }

    // ---- timers ---------------------------------------------------------------------------

    /// When the connection next needs `handle_timeout`.
    pub fn poll_timeout(&self) -> Option<Instant> {
        if self.state == State::Closed {
            return None;
        }
        let mut t = self.close_deadline;
        let mut min = |x: Option<Instant>| {
            if let Some(x) = x {
                t = Some(t.map_or(x, |c| c.min(x)));
            }
        };
        if self.matches_closing() {
            return t;
        }
        // An ACK that cannot be sent, for want of amplification budget or of an open path, must not
        // keep waking us.
        let can_send = |s: usize| {
            self.paths[s].closing.is_none() && self.amplification_budget(s) >= MIN_DATAGRAM
        };
        for s in self.paths.slots() {
            let p = &self.paths[s];
            if let Some(c) = &p.closing {
                // Its last packets are acknowledged on the path in use, if there is one.
                if s != self.main {
                    min(Some(c.drop_at));
                    min(p.pn.ack_deadline.filter(|_| can_send(self.main)));
                }
                continue;
            }
            min(self.health_timer(s));
            min(p.recovery.loss_detection_timer());
            min(p.pacer_wake);
            if let Some(p) = &p.probe {
                min(Some(p.resend_at.min(p.deadline)));
            }
            let via = if self.acks_elsewhere(s) { self.main } else { s };
            if via == 0 || can_send(via) {
                min(p.pn.ack_deadline);
            }
        }
        for pn in &self.hs_pn {
            min(pn.ack_deadline);
        }
        min(self.life.no_path_deadline);
        if !self.idle.is_zero() {
            min(Some(self.idle_deadline()));
        }
        min(self.keep_alive_deadline());
        min(self.handshake_deadline());
        t
    }

    fn handshake_deadline(&self) -> Option<Instant> {
        (!self.handshake_done && !self.cfg.handshake_timeout.is_zero())
            .then(|| self.created + self.cfg.handshake_timeout)
    }

    /// When to ping, if keepalive is on, the handshake is done and no ping is waiting to go.
    fn keep_alive_deadline(&self) -> Option<Instant> {
        let iv = self.cfg.keep_alive_interval;
        (!iv.is_zero() && self.handshake_done && !self.pending.ping)
            .then(|| self.last_activity + iv)
    }

    fn matches_closing(&self) -> bool {
        matches!(self.state, State::Closing | State::Draining)
    }

    fn idle_deadline(&self) -> Instant {
        let pto3 = self.largest_pto() * 3;
        self.last_activity + self.idle.max(pto3)
    }

    /// Handle expiry of the timer reported by `poll_timeout`.
    pub fn handle_timeout(&mut self, now: Instant) {
        if let Some(d) = self.close_deadline
            && now >= d
        {
            self.state = State::Closed;
            self.close_deadline = None;
            if let Some(r) = self.close.take() {
                self.events.push_back(Event::Closed(r));
            }
            return;
        }
        if self.matches_closing() {
            return;
        }
        if self.life.no_path_deadline.is_some_and(|t| now >= t) {
            self.close_without_path(now);
            return;
        }
        let mut from = 0;
        while let Some(s) = self.paths.next_slot(from) {
            from = s + 1;
            self.on_path_timers(s, now);
            if self.matches_closing() {
                return;
            }
        }
        if self.handshake_deadline().is_some_and(|d| now >= d) {
            self.state = State::Closed;
            self.forget_shared_buffers();
            self.events.push_back(Event::Closed(CloseReason {
                code: 0,
                app: false,
                remote: false,
                reason: "handshake timeout".into(),
            }));
            return;
        }
        if !self.idle.is_zero() && now >= self.idle_deadline() {
            self.state = State::Closed;
            self.forget_shared_buffers();
            self.events.push_back(Event::Closed(CloseReason {
                code: 0,
                app: false,
                remote: false,
                reason: "idle timeout".into(),
            }));
            return;
        }
        if self.keep_alive_deadline().is_some_and(|t| now >= t) {
            self.pending.ping = true;
            self.last_use = now;
        }
        let mut from = 0;
        while let Some(s) = self.paths.next_slot(from) {
            from = s + 1;
            if self.paths[s].closing.is_none() {
                self.on_loss_timer(s, now);
                self.on_health_timer(s, now);
            }
            if self.matches_closing() {
                return;
            }
        }
    }

    /// Path validation and the end of a closing path.
    fn on_path_timers(&mut self, pi: usize, now: Instant) {
        let main = pi == self.main;
        let path = &mut self.paths[pi];
        if let Some(c) = &path.closing {
            if now >= c.drop_at && !main {
                self.drop_path(pi);
            }
            return;
        }
        let Some(p) = path.probe.as_mut() else {
            return;
        };
        if now >= p.deadline {
            path.probe = None;
            if !path.validated {
                self.on_validation_failed(pi, now);
            } else if let Some(prev) = path.prev_addr.take().or(path.fallback_addr.take()) {
                // The new address did not answer: back to the one that worked.
                path.remote = Some(prev);
            }
        } else if now >= p.resend_at {
            path.challenge = Some(p.challenge);
            p.resend_at = (now + path.recovery.pto_duration()).min(p.deadline);
        }
    }

    fn on_loss_timer(&mut self, pi: usize, now: Instant) {
        let timer = self.paths[pi].recovery.loss_detection_timer();
        if timer.is_none_or(|t| now < t) {
            return;
        }
        match self.paths[pi].recovery.on_timeout(now) {
            TimeoutAction::LossDetected => self.after_ack_or_loss(pi),
            TimeoutAction::Probe { space, count } => {
                self.check_pmtu_black_hole(pi, now);
                // Probe timeouts with marked packets outstanding and none ever acked: the
                // marks may be what the path drops. Send unmarked from now on.
                let path = &mut self.paths[pi];
                if path.ecn.status == EcnStatus::Testing
                    && path.ecn.sent > 0
                    && path.ecn.acked == 0
                    && path.recovery.pto_count() >= 2
                {
                    path.ecn.status = EcnStatus::Failed;
                }
                let i = space as usize;
                self.pn_mut(pi, i).probe = count;
                if i < 2 {
                    self.spaces[i].crypto_tx.requeue_unacked();
                }
            }
            _ => {}
        }
    }

    // ---- closing --------------------------------------------------------------------------

    /// Close the connection with an application error code.
    pub fn close(&mut self, now: Instant, code: u64, reason: &str) {
        self.close_with(now, code, true, reason.to_string());
    }

    fn close_with(&mut self, now: Instant, code: u64, app: bool, reason: String) {
        if self.matches_closing() || self.state == State::Closed {
            return;
        }
        self.close = Some(CloseReason {
            code,
            app,
            remote: false,
            reason,
        });
        self.state = State::Closing;
        self.forget_shared_buffers();
        self.close_pending = true;
        self.close_deadline = Some(now + self.largest_pto() * 3);
    }

    // ---- connection IDs and paths ---------------------------------------------------------

    /// Top the pool of our connection IDs held by the peer up to its limit.
    fn issue_cids(&mut self) {
        let Some(peer) = self.peer.as_ref() else {
            return;
        };
        let limit = peer
            .effective_active_connection_id_limit()
            .min(self.cfg.active_cid_limit.max(2));
        let open: Vec<(u32, u64)> = (self.paths.slots())
            .map(|s| (self.paths[s].id, self.cids_wanted(s, limit)))
            .collect();
        for (id, want) in open {
            self.issue_path_cids(id, want);
        }
        self.issue_unopened_cids();
    }

    /// Give the peer connection IDs for path `id` until it holds `want`.
    fn issue_path_cids(&mut self, id: u32, want: u64) {
        let Some(ids) = ids_of(&mut self.paths, &mut self.life, id) else {
            return;
        };
        while (ids.local_cids.len() as u64) < want {
            let cid = random_cid(self.cfg.cid_len, self.cfg.cid_shard);
            let seq = ids.next_cid_seq;
            ids.next_cid_seq += 1;
            ids.local_cids.push(LocalCid { seq, cid });
            self.new_local_out.push_back(cid);
            self.pending.new_cids.push((id, seq));
        }
    }

    fn on_new_connection_id(
        &mut self,
        path: u32,
        seq: u64,
        retire_prior_to: u64,
        cid: ConnectionId,
        token: [u8; 16],
    ) -> Result<(), Fail> {
        if retire_prior_to > seq {
            return Err((FRAME_ENCODING_ERROR, "retire_prior_to above sequence"));
        }
        let Some(ids) = ids_of(&mut self.paths, &mut self.life, path) else {
            return Ok(()); // the path was abandoned
        };
        if ids.dcid_seq.is_some() && ids.dcid.is_empty() {
            return Err((
                PROTOCOL_VIOLATION,
                "NEW_CONNECTION_ID with a zero-length ID",
            ));
        }
        let known = if ids.dcid_seq == Some(seq) {
            Some(ids.dcid)
        } else {
            ids.peer_cids.iter().find(|c| c.seq == seq).map(|c| c.cid)
        };
        if let Some(c) = known {
            return if c == cid {
                Ok(())
            } else {
                Err((PROTOCOL_VIOLATION, "sequence number reused for another ID"))
            };
        }
        if seq < ids.retire_prior_to_seen {
            // Already retired by an earlier frame: just retire it again.
            if self.pending.retire.len() >= MAX_PENDING_RETIRES {
                return Err((CONNECTION_ID_LIMIT_ERROR, "too many retired connection IDs"));
            }
            self.pending.retire.insert((path, seq));
            return Ok(());
        }
        // Frames that keep arriving with ever-higher sequence numbers are bounded too: the live
        // IDs are capped below, but a peer could cycle them through retire_prior_to forever.
        ids.ncid_frames += 1;
        if ids.ncid_frames > 64 + 16 * self.cfg.active_cid_limit {
            return Err((
                CONNECTION_ID_LIMIT_ERROR,
                "too many NEW_CONNECTION_ID frames",
            ));
        }
        let at = ids.peer_cids.partition_point(|c| c.seq < seq);
        let token = Some(token);
        ids.peer_cids.insert(at, PeerCid { seq, cid, token });
        self.new_peer_tokens.extend(token);
        if retire_prior_to > ids.retire_prior_to_seen {
            ids.retire_prior_to_seen = retire_prior_to;
            let keep = ids.peer_cids.partition_point(|c| c.seq < retire_prior_to);
            for c in ids.peer_cids.drain(..keep) {
                self.pending.retire.insert((path, c.seq));
                self.retired_peer_tokens.extend(c.token);
            }
            if ids.dcid_seq.is_some_and(|s| s < retire_prior_to) {
                let (seq, token) = ids.switch_to(0);
                self.pending.retire.extend(seq.map(|s| (path, s)));
                self.retired_peer_tokens.extend(token);
            }
        }
        let held = ids.peer_cids.len() as u64 + u64::from(ids.dcid_seq.is_some());
        if held > self.cfg.active_cid_limit.max(2) {
            return Err((CONNECTION_ID_LIMIT_ERROR, "too many connection IDs"));
        }
        Ok(())
    }

    fn on_retire_connection_id(&mut self, path: u32, seq: u64) -> Result<(), Fail> {
        let Some(ids) = ids_of(&mut self.paths, &mut self.life, path) else {
            return Ok(()); // the path was abandoned
        };
        if seq >= ids.next_cid_seq {
            return Err((PROTOCOL_VIOLATION, "retiring a connection ID never issued"));
        }
        if let Some(at) = ids.local_cids.iter().position(|c| c.seq == seq) {
            let gone = ids.local_cids.remove(at);
            self.retired_out.push_back(gone.cid);
            self.pending.new_cids.retain(|c| *c != (path, seq));
            self.issue_cids();
        }
        Ok(())
    }

    /// Start using the peer's next unused connection ID, retiring the one in use.
    fn rotate_dcid(&mut self, pi: usize) -> bool {
        if self.paths[pi].ids.peer_cids.is_empty() {
            return false;
        }
        self.switch_dcid(pi, 0);
        true
    }

    /// Use spare connection ID `at` on the path in slot `pi` and retire the one it replaces.
    fn switch_dcid(&mut self, pi: usize, at: usize) {
        let p = &mut self.paths[pi];
        let (seq, token) = p.ids.switch_to(at);
        self.pending.retire.extend(seq.map(|s| (p.id, s)));
        self.retired_peer_tokens.extend(token);
    }

    fn start_path_probe(&mut self, pi: usize, now: Instant, recv: u64) {
        let mut challenge = [0u8; 8];
        rand::fill(&mut challenge).expect("system randomness");
        let pto = self.paths[pi].recovery.pto_duration();
        self.paths[pi].probe = Some(PathProbe {
            challenge,
            deadline: now + pto * 3,
            resend_at: now + pto,
            recv,
            sent: 0,
            small: false,
            size_only: false,
        });
        self.paths[pi].challenge = Some(challenge);
    }

    /// The newest non-probing packet came from a new address: follow it, but check it.
    fn on_path_change(&mut self, pi: usize, now: Instant, from: SocketAddr, recv: usize) {
        if self.paths[pi].probe.as_ref().is_none_or(|p| p.size_only) {
            self.paths[pi].prev_addr = self.paths[pi].remote;
        }
        // A port change alone is most likely a NAT rebinding on the same route; a different
        // address is a different path and what we measured does not carry over.
        if self.paths[pi].remote.is_none_or(|a| a.ip() != from.ip()) {
            self.paths[pi].recovery.on_path_change(now);
        }
        self.paths[pi].remote = Some(from);
        self.start_path_probe(pi, now, recv as u64);
        if self.side == Side::Server {
            self.rotate_dcid(pi);
        }
    }

    /// Client: move to the address the server asked clients to use, with the connection ID it
    /// came with, and validate it with a PATH_CHALLENGE. If it never answers the connection
    /// goes back to the address it had.
    fn migrate_to_preferred(&mut self, now: Instant) {
        let Some(target) = self.pref_target.take() else {
            return;
        };
        if !self.cfg.use_preferred_address
            || self.side != Side::Client
            || self.paths[0].probe.is_some()
            || self.state != State::Established
        {
            return;
        }
        let Some(i) = self.paths[0].ids.peer_cids.iter().position(|c| c.seq == 1) else {
            return;
        };
        self.switch_dcid(0, i);
        self.paths[0].fallback_addr = self.paths[0].remote;
        self.paths[0].remote = Some(target);
        self.paths[0].recovery.on_path_change(now);
        self.start_path_probe(0, now, 0);
    }

    /// Move to a fresh path on purpose (client): use the next connection ID the peer gave us and
    /// challenge the path. The caller starts sending from a different local address or port.
    /// Returns false if there is no spare connection ID, the handshake is not finished or the
    /// server forbids it. With multipath this moves the path the connection started on.
    pub fn migrate(&mut self, now: Instant) -> bool {
        if !self.confirmed || self.state != State::Established || self.paths[0].probe.is_some() {
            return false;
        }
        let open = self.paths.find(0) == Some(0) && self.paths[0].closing.is_none();
        if !open || self.move_forbidden(self.paths[0].remote) || !self.rotate_dcid(0) {
            return false;
        }
        // The new local address is a new path as far as measurements go.
        self.paths[0].recovery.on_path_change(now);
        self.start_path_probe(0, now, 0);
        true
    }

    /// The address the peer is on right now (where datagrams go).
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.paths[self.main].remote
    }

    /// Set the address of a peer we connect to, before the first datagram.
    pub fn set_peer_addr(&mut self, a: SocketAddr) {
        self.paths[0].remote.get_or_insert(a);
    }

    /// Destination of the datagram `poll_transmit` just produced.
    pub fn tx_dest(&self) -> Option<SocketAddr> {
        self.tx_dest
    }

    /// Local address to send the datagram `poll_transmit` just produced from; `None` if the
    /// I/O layer never named one.
    pub fn tx_local(&self) -> Option<SocketAddr> {
        self.tx_local
    }

    /// Whether connection IDs or reset tokens have changed since they were last polled.
    #[inline]
    pub(crate) fn ids_changed(&self) -> bool {
        !(self.new_local_out.is_empty()
            && self.retired_out.is_empty()
            && self.new_peer_tokens.is_empty()
            && self.retired_peer_tokens.is_empty())
    }

    /// A connection ID we issued, to route to this connection.
    pub fn poll_new_local_cid(&mut self) -> Option<ConnectionId> {
        self.new_local_out.pop_front()
    }

    /// A connection ID of ours the peer retired: stop routing it.
    pub fn poll_retired_local_cid(&mut self) -> Option<ConnectionId> {
        self.retired_out.pop_front()
    }

    /// A token the server offered for address validation on a later connection (client). Keep
    /// it with the server's name and pass it to [`Connection::client_with_token`] or
    /// [`crate::Endpoint::connect_with_token`] next time.
    pub fn poll_new_token(&mut self) -> Option<Vec<u8>> {
        self.received_tokens.pop_front()
    }

    /// Offer the client a token for its next connection (server). Tokens are made by the
    /// endpoint, which holds the secret.
    pub fn queue_new_token(&mut self, token: Vec<u8>) {
        if self.side == Side::Server && !token.is_empty() {
            self.pending.new_tokens.push(token);
        }
    }

    /// True on the server side of the connection.
    pub fn is_server(&self) -> bool {
        self.side == Side::Server
    }

    /// A stateless reset token the peer announced for one of its connection IDs.
    pub fn poll_new_peer_token(&mut self) -> Option<[u8; 16]> {
        self.new_peer_tokens.pop_front()
    }

    /// A stateless reset token that no longer counts, because its connection ID was retired: a
    /// datagram ending in it must not close the connection (RFC 9000 section 10.3.1).
    pub fn poll_retired_peer_token(&mut self) -> Option<[u8; 16]> {
        self.retired_peer_tokens.pop_front()
    }

    /// Account for bytes sent: the connection total and, on an unvalidated path, that path.
    fn note_sent(&mut self, pi: usize, n: usize) {
        self.bytes_sent += n as u64;
        if let Some(p) = self.paths[pi].probe.as_mut() {
            p.sent += n as u64;
        }
    }

    /// A Retry arrived (client only). Valid only before any other packet from the server, once,
    /// with a correct integrity tag over our first destination ID (RFC 9000 section 17.2.5.2).
    fn on_retry(
        &mut self,
        now: Instant,
        new_dcid: ConnectionId,
        token: Vec<u8>,
        body: &[u8],
        tag: &[u8],
    ) {
        if self.side != Side::Client
            || self.retry_scid.is_some()
            || self.hs_pn[0].largest_recv.is_some()
            || token.is_empty()
            || new_dcid.is_empty()
        {
            return;
        }
        match quicst_crypto::retry_integrity_tag(self.orig_odcid.as_slice(), body) {
            Ok(expect) if expect[..] == *tag => {}
            _ => return,
        }
        self.token = token;
        self.retry_scid = Some(new_dcid);
        self.paths[0].ids.dcid = new_dcid;
        self.odcid = new_dcid;
        // New Initial keys come from the new destination ID. What we sent under the old keys
        // is gone from the server's point of view: forget it without treating it as loss and
        // send the ClientHello again.
        self.install_initial_keys();
        self.paths[0].sent_frames.clear_space(0);
        self.paths[0].recovery.discard_space(RSpace::ALL[0], now);
        self.spaces[0].crypto_tx.requeue_unacked();
    }

    /// A Version Negotiation packet arrived (client only). It is only believable before any
    /// real packet from the server, and only if it does not list the version we already speak
    /// (RFC 9000 section 6.2). We speak only version 1, so there is nothing to retry with.
    fn on_version_negotiation(&mut self, now: Instant, versions: &[u32]) {
        if self.side != Side::Client
            || self.hs_pn[0].largest_recv.is_some()
            || versions.contains(&VERSION_1)
        {
            return;
        }
        self.enter_draining(
            now,
            CloseReason {
                code: 0,
                app: false,
                remote: true,
                reason: "no common QUIC version".into(),
            },
        );
    }

    /// The peer's stateless reset token, once its transport parameters are known (client side).
    pub fn peer_stateless_reset_token(&self) -> Option<[u8; 16]> {
        self.peer_reset_token
    }

    /// A datagram ended in this connection's reset token: the peer has lost our state.
    pub fn on_stateless_reset(&mut self, now: Instant) {
        self.enter_draining(
            now,
            CloseReason {
                code: 0,
                app: false,
                remote: true,
                reason: "stateless reset".into(),
            },
        );
    }

    fn enter_draining(&mut self, now: Instant, reason: CloseReason) {
        if self.state == State::Draining || self.state == State::Closed {
            return;
        }
        self.state = State::Draining;
        self.forget_shared_buffers();
        self.close = Some(reason);
        self.close_deadline = Some(now + self.largest_pto() * 3);
    }

    /// A closing connection sends no more stream data, so the buffers applications shared with it
    /// are released at once rather than when the connection is finally discarded. That happens in
    /// the call that closes it, on the thread that made it.
    fn forget_shared_buffers(&mut self) {
        for s in self.streams.values_mut() {
            if let Some(h) = s.send.as_mut() {
                h.buf.forget_shared();
            }
        }
    }

    // ---- streams API ----------------------------------------------------------------------

    /// Open a stream, if the peer's limit allows. Returns its ID.
    pub fn open_stream(&mut self, dir: Dir) -> Option<u64> {
        self.peer.as_ref()?;
        let k = dir_index(dir);
        if self.next_local[k] >= self.peer_max_streams[k] {
            return None;
        }
        let id = (self.next_local[k] << 2) | (k as u64) << 1 | u64::from(self.side == Side::Server);
        self.next_local[k] += 1;
        let send_max = if dir == Dir::Bi {
            self.peer_stream_send_limits[1]
        } else {
            self.peer_stream_send_limits[2]
        };
        let recv = (dir == Dir::Bi).then(|| RecvHalf {
            buf: RecvBuf::new(),
            max: self.cfg.initial_max_stream_data,
            notified: false,
            reset: false,
            stop_sending: None,
            counted_closed: false,
            reset_at: None,
            end_read: false,
        });
        self.streams.insert(
            id,
            Box::new(Stream {
                send: Some(SendHalf {
                    prio: DEFAULT_STREAM_PRIORITY,
                    queued: false,
                    buf: SendBuf::new(),
                    max: send_max,
                    reset: ResetState::None,
                }),
                recv,
            }),
        );
        Some(id)
    }

    /// Queue bytes on a stream; returns how many were accepted (0 when the buffer is full).
    pub fn stream_write(&mut self, id: u64, data: &[u8]) -> Result<usize, StreamError> {
        let h = self
            .streams
            .get_mut(&id)
            .and_then(|s| s.send.as_mut())
            .ok_or(StreamError::Unknown)?;
        if h.buf.fin_written() || h.reset != ResetState::None {
            return Err(StreamError::Closed);
        }
        let room = SEND_BUF_LIMIT.saturating_sub(h.buf.buffered());
        let n = room.min(data.len());
        if n > 0 {
            h.buf.write(&data[..n]);
            self.enqueue_send(id);
        }
        Ok(n)
    }

    /// Like [`Connection::stream_write`], but queues `buf[start..end]` without copying it: the
    /// stream holds a reference to `buf` until the bytes are acknowledged. One buffer can be
    /// written to many streams and connections (a relay forwarding an object to its subscribers).
    /// The bytes must not change while referenced.
    /// Returns how many bytes were accepted from the start of the range (0 when the stream's
    /// buffer is full); `end` is clamped to `buf.len()`.
    pub fn stream_write_shared(
        &mut self,
        id: u64,
        buf: &crate::SharedBytes,
        start: usize,
        end: usize,
    ) -> Result<usize, StreamError> {
        let h = self
            .streams
            .get_mut(&id)
            .and_then(|s| s.send.as_mut())
            .ok_or(StreamError::Unknown)?;
        if h.buf.fin_written() || h.reset != ResetState::None {
            return Err(StreamError::Closed);
        }
        let end = end.min((**buf).as_ref().len());
        let start = start.min(end);
        let room = SEND_BUF_LIMIT.saturating_sub(h.buf.buffered());
        let n = room.min(end - start);
        // Closing: nothing will be sent, so report the bytes taken without holding the buffer.
        let closing = matches!(self.state, State::Closing | State::Draining | State::Closed);
        if n > 0 && !closing {
            h.buf.write_shared(buf, start, start + n);
            self.enqueue_send(id);
        }
        Ok(n)
    }

    /// Put a stream in the send queue unless it is there already.
    fn enqueue_send(&mut self, id: u64) {
        if let Some(h) = self.streams.get_mut(&id).and_then(|s| s.send.as_mut())
            && !h.queued
        {
            h.queued = true;
            self.send_q.push_back(h.prio, id);
        }
    }

    /// Set how urgent a stream's data is: lower keys are sent first, streams with equal keys
    /// take turns. Takes effect on the next packet; a stream starts at
    /// [`DEFAULT_STREAM_PRIORITY`].
    pub fn stream_set_priority(&mut self, id: u64, prio: u32) -> Result<(), StreamError> {
        let h = self
            .streams
            .get_mut(&id)
            .and_then(|s| s.send.as_mut())
            .ok_or(StreamError::Unknown)?;
        if h.prio != prio {
            let old = h.prio;
            h.prio = prio;
            if h.queued {
                self.send_q.remove(old, id);
                self.send_q.push_back(prio, id);
            }
        }
        Ok(())
    }

    /// End the sending side of a stream.
    pub fn stream_finish(&mut self, id: u64) -> Result<(), StreamError> {
        let h = self
            .streams
            .get_mut(&id)
            .and_then(|s| s.send.as_mut())
            .ok_or(StreamError::Unknown)?;
        h.buf.finish();
        self.enqueue_send(id);
        Ok(())
    }

    /// Abort sending on a stream with an application error code.
    pub fn stream_reset(&mut self, id: u64, code: u64) -> Result<(), StreamError> {
        let h = self
            .streams
            .get_mut(&id)
            .and_then(|s| s.send.as_mut())
            .ok_or(StreamError::Unknown)?;
        if h.reset == ResetState::None {
            h.reset = ResetState::Pending(code);
            // A reset stream sends no more data.
            h.buf.forget_shared();
            self.pending.resets.insert(id);
        }
        Ok(())
    }

    /// Reliable reset (RESET_STREAM_AT): abort the stream with `code` but still deliver its first
    /// `reliable_size` bytes (at most what was written). Returns `Ok(false)`, having done
    /// nothing, when the peer did not offer the extension: use [`Self::stream_reset`] then.
    /// A `reliable_size` of 0 is a plain reset.
    pub fn stream_reset_at(
        &mut self,
        id: u64,
        code: u64,
        reliable_size: u64,
    ) -> Result<bool, StreamError> {
        if reliable_size == 0 {
            self.stream_reset(id, code)?;
            return Ok(true);
        }
        if !self.peer.as_ref().is_some_and(|p| p.reset_stream_at) || !self.cfg.reliable_reset {
            return Ok(false);
        }
        let h = self
            .streams
            .get_mut(&id)
            .and_then(|s| s.send.as_mut())
            .ok_or(StreamError::Unknown)?;
        if h.reset != ResetState::None {
            return Err(StreamError::Closed);
        }
        if reliable_size > h.buf.end() {
            return Err(StreamError::Unknown);
        }
        h.buf.limit_reliable(reliable_size);
        h.reset = ResetState::Pending(code);
        self.pending.resets.insert(id);
        self.enqueue_send(id);
        Ok(true)
    }

    /// Ask the peer to stop sending on a stream. What has arrived can still be read, until all of
    /// the stream has: then it is dropped, read or not.
    pub fn stream_stop_sending(&mut self, id: u64, code: u64) -> Result<(), StreamError> {
        let r = self
            .streams
            .get_mut(&id)
            .and_then(|s| s.recv.as_mut())
            .ok_or(StreamError::Unknown)?;
        if r.stop_sending.is_none() {
            r.stop_sending = Some(code);
            self.pending.stop_sendings.insert(id);
        }
        self.fire_reset_at(id);
        self.drop_if_stopped(id);
        Ok(())
    }

    /// Free the receiving side of a stream the application has stopped, once all of it is here.
    /// The peer will not reset it any more, and the application need not read it.
    fn drop_if_stopped(&mut self, id: u64) {
        let Some(r) = self.streams.get_mut(&id).and_then(|s| s.recv.as_mut()) else {
            return;
        };
        if r.stop_sending.is_none() || r.reset || r.reset_at.is_some() || !r.buf.is_complete() {
            return;
        }
        let unread = r.buf.unread();
        r.buf.discard();
        self.pending.max_stream_data.remove(&id);
        self.on_consumed(unread);
        self.stream_maybe_closed(id);
    }

    /// The application is done with `n` more bytes: extend the connection window once half of it
    /// is consumed.
    fn on_consumed(&mut self, n: u64) {
        self.data_consumed += n;
        let conn_window = self.cfg.initial_max_data;
        if self.recv_max_data - self.data_consumed < conn_window / 2 {
            self.recv_max_data = self.data_consumed + conn_window;
            self.pending.max_data = true;
        }
    }

    /// Read from a stream. Returns the byte count and whether the stream has ended.
    pub fn stream_read(&mut self, id: u64, out: &mut [u8]) -> Result<(usize, bool), StreamError> {
        let r = self
            .streams
            .get_mut(&id)
            .and_then(|s| s.recv.as_mut())
            .ok_or(StreamError::Unknown)?;
        if r.reset {
            return Err(StreamError::Reset);
        }
        let n = r.buf.read(out);
        // A pending reliable reset wins over the end of the stream: it is reported as a reset.
        let fin = r.buf.is_finished() && r.reset_at.is_none();
        r.end_read |= fin;
        if r.buf.readable() == 0 {
            r.notified = false;
        }
        // Extend the stream window once half of it is consumed.
        let window = self.cfg.initial_max_stream_data;
        if r.max - r.buf.read_offset() < window / 2 && !fin {
            r.max = r.buf.read_offset() + window;
            self.pending.max_stream_data.insert(id);
        }
        self.on_consumed(n as u64);
        if fin {
            self.stream_maybe_closed(id);
        }
        self.fire_reset_at(id);
        Ok((n, fin))
    }

    /// Queue an unreliable datagram. Returns false if the peer does not accept datagrams, it
    /// is too large for a packet, or the send queue is full (the caller may drop or retry).
    pub fn send_datagram(&mut self, data: Vec<u8>) -> bool {
        let Some(max) = self.peer.as_ref().and_then(|p| p.max_datagram_frame_size) else {
            return false;
        };
        if data.len() as u64 + 3 > max.get() || data.len() + 40 > self.paths[self.main].mtu {
            return false;
        }
        if self.datagrams_out.len() >= MAX_QUEUED_DATAGRAMS
            || self.datagrams_out_bytes + data.len() > MAX_QUEUED_DATAGRAM_BYTES
        {
            return false;
        }
        self.datagrams_out_bytes += data.len();
        self.datagrams_out.push_back(data);
        true
    }

    /// Next received datagram.
    pub fn recv_datagram(&mut self) -> Option<Vec<u8>> {
        let d = self.datagrams_in.pop_front();
        if let Some(d) = &d {
            self.datagrams_in_bytes -= d.len();
        }
        d
    }

    // ---- transmitting ---------------------------------------------------------------------

    fn amplification_budget(&self, slot: impl Slot) -> usize {
        let pi = slot.get();
        let conn = if self.address_validated {
            usize::MAX
        } else {
            (3 * self.bytes_recv)
                .saturating_sub(self.bytes_sent)
                .min(usize::MAX as u64) as usize
        };
        let path = &self.paths[pi];
        let new = !path.validated && self.side == Side::Server;
        match &path.probe {
            // Probing a path the peer opened or moved to: three times what it sent from there.
            Some(p) if (new && !p.size_only) || path.prev_addr.is_some() => {
                conn.min((3 * p.recv).saturating_sub(p.sent).min(usize::MAX as u64) as usize)
            }
            _ => conn,
        }
    }

    /// Answer a PATH_CHALLENGE that arrived from an address other than our path, in a packet of
    /// its own sent back there (RFC 9000 section 8.2.2).
    fn try_path_reply(&mut self, now: Instant, buf: &mut [u8]) -> Option<usize> {
        let reply = self.probe_reply.take()?;
        if self.state != State::Established || self.spaces[2].send.is_none() {
            return None;
        }
        let pi = reply.slot;
        self.paths[pi].response = Some(reply.data);
        self.reply_only = true;
        // The connection may have moved to that address since: then its budget counts.
        let on_path = self.paths[pi].remote == Some(reply.to);
        let budget = if on_path {
            self.amplification_budget(pi)
        } else {
            3 * reply.len
        };
        let size = self.paths[pi].mtu.min(buf.len()).min(budget);
        let pad = (size >= MIN_INITIAL).then_some(MIN_INITIAL);
        let n = self.write_packet(pi, 2, &mut buf[..size], now, pad);
        self.reply_only = false;
        let n = n?;
        self.set_tx(pi);
        self.tx_dest = Some(reply.to);
        self.tx_local = reply.from.or(self.tx_local);
        if on_path {
            self.note_sent(pi, n);
        } else {
            self.bytes_sent += n as u64;
        }
        self.stats.datagrams_sent += 1;
        Some(n)
    }

    /// Where, from where and with which ECN codepoint the datagram just built goes out.
    fn set_tx(&mut self, pi: usize) {
        let p = &self.paths[pi];
        self.tx_dest = p.remote;
        self.tx_local = p.local;
        self.tx_ecn = if p.ecn.marking {
            ecn::ECT0
        } else {
            ecn::NOT_ECT
        };
    }

    /// Send application data in a 0-RTT packet (client, before 1-RTT keys exist).
    fn try_zero_rtt(&mut self, now: Instant, buf: &mut [u8]) -> Option<usize> {
        if self.side != Side::Client
            || self.zero_rtt.send.is_none()
            || self.spaces[2].send.is_some()
            || self.state != State::Handshake
            || !self.can_send_eliciting(0)
            || (!self.streams_have_data() && self.datagrams_out.is_empty())
        {
            return None;
        }
        let limit = self.paths[0].mtu.min(buf.len());
        if limit < 64 {
            return None;
        }
        let pn = self.paths[0].pn.next_pn;
        let pn_len = packet_number_len(pn, self.paths[0].pn.largest_acked);
        let mut recs = RecList::default();
        let (header_len, payload_len, pn_offset) = {
            let mut w = Writer::new(&mut buf[..limit]);
            let layout = write_long(
                &mut w,
                PacketType::ZeroRtt,
                VERSION_1,
                &self.paths[0].ids.dcid,
                &self.scid,
                &[],
                pn_len,
            )
            .ok()?;
            w.bytes(&pn.to_be_bytes()[8 - pn_len..]).ok()?;
            let header_len = w.position();
            let end = limit - TAG_LEN;
            self.fill_app_data(&mut w, end, &mut recs);
            let mut payload_len = w.position() - header_len;
            if payload_len == 0 {
                return None;
            }
            let want = 4usize
                .saturating_sub(pn_len)
                .saturating_sub(payload_len)
                .min(end - w.position());
            if want > 0 {
                w.zeros(want).ok()?;
                payload_len += want;
            }
            layout
                .patch_length(&mut w, pn_len + payload_len + TAG_LEN)
                .ok()?;
            (header_len, payload_len, layout.pn_offset)
        };
        let keys = self.zero_rtt.send.as_ref()?;
        let total = keys
            .seal(0, pn, &mut buf[..limit], header_len, payload_len)
            .ok()?;
        keys.protect_header(&mut buf[..total], pn_offset).ok()?;
        self.paths[0].pn.next_pn += 1;
        self.stats.packets_sent += 1;
        self.paths[0]
            .recovery
            .on_packet_sent(RSpace::ALL[2], pn, now, total as u32, true, true, 2);
        self.paths[0].sent_frames.insert((2, pn), recs);
        self.zero_rtt.sent.push(pn);
        if !self.eliciting_since_activity {
            self.eliciting_since_activity = true;
            self.last_activity = now;
        }
        self.note_sent(0, total);
        self.stats.datagrams_sent += 1;
        Some(total)
    }

    /// Whether the server accepted early data this client sent: `None` until the handshake
    /// settles it (or if none was sent).
    pub fn early_data_accepted(&self) -> Option<bool> {
        self.zero_rtt.accepted
    }

    /// Client: early data can be sent now (resuming a session the server may take 0-RTT on).
    pub fn can_send_early_data(&self) -> bool {
        self.zero_rtt.send.is_some()
    }

    /// Server: how many 0-RTT packets were accepted on this connection. Early data can be
    /// replayed by an attacker; treat what arrived this way as replayable (RFC 8446 section 8).
    pub fn early_packets_received(&self) -> u64 {
        self.zero_rtt.received
    }

    /// Whether the peer's ECN counts report new CE marks (a congestion signal, RFC 9002
    /// section 7.1). Counts that went backwards are caught by [`Self::ecn_validate`].
    fn ecn_counts_increased_ce(&self, pi: usize, c: Option<quicst_wire::EcnCounts>) -> bool {
        if self.paths[pi].ecn.status == EcnStatus::Off
            || self.paths[pi].ecn.status == EcnStatus::Failed
        {
            return false;
        }
        c.is_some_and(|c| c.ce.get() > self.paths[pi].ecn.peer[2])
    }

    /// RFC 9000 section 13.4.2: check the counts of an ACK against the marked packets it
    /// newly acknowledged. Any inconsistency turns marking off for the connection.
    fn ecn_validate(&mut self, pi: usize, c: Option<quicst_wire::EcnCounts>) {
        if matches!(
            self.paths[pi].ecn.status,
            EcnStatus::Off | EcnStatus::Failed
        ) {
            return;
        }
        let path = &mut self.paths[pi];
        let newly = path
            .recovery
            .acked()
            .iter()
            .filter(|p| path.sent_frames.take_mark(p.pn))
            .count() as u64;
        self.paths[pi].ecn.acked += newly;
        let Some(c) = c else {
            if newly > 0 {
                self.paths[pi].ecn.status = EcnStatus::Failed; // marked packets acked, nothing counted
            }
            return;
        };
        let new = [c.ect0.get(), c.ect1.get(), c.ce.get()];
        let old = self.paths[pi].ecn.peer;
        if new[0] < old[0] || new[1] < old[1] || new[2] < old[2] {
            self.paths[pi].ecn.status = EcnStatus::Failed;
            return;
        }
        let (d0, d1, dce) = (new[0] - old[0], new[1] - old[1], new[2] - old[2]);
        // We only send ECT(0): counts must cover what was acked, and ECT(1) must not appear.
        if d1 > 0 || d0 + dce < newly {
            self.paths[pi].ecn.status = EcnStatus::Failed;
            return;
        }
        self.paths[pi].ecn.peer = new;
        self.paths[pi].ecn.ce_seen += dce;
        if newly > 0 && self.paths[pi].ecn.status == EcnStatus::Testing {
            self.paths[pi].ecn.status = EcnStatus::Capable;
        }
    }

    /// Where ECN validation stands.
    pub fn ecn_status(&self) -> EcnStatus {
        self.paths[self.main].ecn.status
    }

    /// ECN codepoint to put on the datagram the last [`Connection::poll_transmit`] returned.
    pub fn tx_ecn(&self) -> u8 {
        self.tx_ecn
    }

    /// CE marks the peer has reported on our packets.
    pub fn ecn_ce_marks(&self) -> u64 {
        self.paths[self.main].ecn.ce_seen
    }

    /// Like [`Connection::handle_datagram_from`], also giving the ECN codepoint the datagram
    /// arrived with (the low two bits of its TOS or traffic class byte).
    pub fn handle_datagram_from_ecn(
        &mut self,
        now: Instant,
        from: SocketAddr,
        ecn_bits: u8,
        data: &mut [u8],
    ) {
        self.cur_ecn = ecn_bits & 3;
        self.handle_datagram_from(now, from, data);
        self.cur_ecn = 0;
    }

    /// Like [`Connection::handle_datagram`], with the datagram's ECN codepoint.
    pub fn handle_datagram_ecn(&mut self, now: Instant, ecn_bits: u8, data: &mut [u8]) {
        self.cur_ecn = ecn_bits & 3;
        self.handle_datagram(now, data);
        self.cur_ecn = 0;
    }

    /// Consecutive probe timeouts after the datagram size was raised suggest the path now drops
    /// packets of that size (RFC 8899 section 4.5, RFC 9000 section 14.4): fall back to the
    /// minimum size and search again below the size that stopped working.
    fn check_pmtu_black_hole(&mut self, pi: usize, _now: Instant) {
        if self.paths[pi].mtu <= MIN_INITIAL || self.state != State::Established || !self.confirmed
        {
            return;
        }
        if self.paths[pi].recovery.pto_count() < 3 {
            return;
        }
        let was = self.paths[pi].mtu;
        self.paths[pi].mtu = MIN_INITIAL;
        self.paths[pi].mtu_search.inflight = false;
        self.paths[pi].mtu_search.failed = true;
        self.paths[pi].mtu_search.hi = self.paths[pi].mtu_search.hi.min(was - 1);
        self.paths[pi]
            .recovery
            .set_max_datagram_size(MIN_INITIAL as u64);
        self.stats.pmtu_black_holes += 1;
    }

    /// Size of the next path MTU probe, if one should be sent now.
    fn next_probe_size(&self, pi: usize) -> Option<usize> {
        let m = &self.paths[pi].mtu_search;
        if m.inflight || m.hi < self.paths[pi].mtu + 16 {
            return None;
        }
        Some(if m.failed {
            (self.paths[pi].mtu + m.hi).div_ceil(2)
        } else {
            m.hi
        })
    }

    /// Send a path MTU probe if the connection is ready for one (RFC 8899).
    fn try_mtu_probe(&mut self, slot: impl Slot, now: Instant, buf: &mut [u8]) -> Option<usize> {
        let pi = slot.get();
        if self.state != State::Established || !self.confirmed || self.spaces[2].send.is_none() {
            return None;
        }
        if !self.usable(pi) {
            return None;
        }
        let size = self.next_probe_size(pi)?;
        if buf.len().min(self.amplification_budget(slot)) < size
            || self.paths[pi].recovery.available() < size as u64
        {
            return None;
        }
        self.paths[pi].mtu_search.send = Some(size);
        let n = self.write_packet(slot, 2, &mut buf[..size], now, Some(size));
        self.paths[pi].mtu_search.send = None;
        let n = n?;
        self.note_sent(pi, n);
        self.stats.datagrams_sent += 1;
        Some(n)
    }

    /// Bytes per second to pace 1-RTT data at, once there is an RTT sample.
    fn pacing_rate(&self, slot: impl Slot) -> Option<u64> {
        let pi = slot.get();
        let rtt = self.paths[pi].recovery.rtt();
        if !rtt.has_sample() {
            return None;
        }
        self.paths[pi]
            .recovery
            .controller()
            .pacing_rate(rtt)
            .or_else(|| {
                Pacer::rate_from_window(self.paths[pi].recovery.window(), rtt.smoothed(), 8)
            })
    }

    fn can_send_eliciting(&self, pi: usize) -> bool {
        self.paths[pi].recovery.available() > 0
    }

    fn close_level(&self) -> Option<usize> {
        (0..3).rev().find(|&i| self.spaces[i].send.is_some())
    }

    fn streams_have_data(&self) -> bool {
        self.send_q.iter().any(|id| self.stream_sendable(id))
    }

    fn stream_sendable(&self, id: u64) -> bool {
        let Some(h) = self.streams.get(&id).and_then(|s| s.send.as_ref()) else {
            return false;
        };
        if h.reset != ResetState::None && h.buf.reliable() == 0 {
            return false;
        }
        let credit = (h.max.saturating_sub(h.buf.sent()))
            .min(self.send_max_data.saturating_sub(self.data_sent));
        h.buf.has_pending(credit)
    }

    fn wants_to_send(&self, slot: impl Slot, i: usize, now: Instant) -> bool {
        let pi = slot.get();
        let sp = &self.spaces[i];
        if sp.send.is_none() {
            return false;
        }
        let main = pi == self.main;
        if self.state == State::Closing {
            return main && self.close_pending && self.close_level() == Some(i);
        }
        let own_acks = i < 2 || !self.acks_elsewhere(pi);
        if own_acks && self.pn(pi, i).ack_due(now) || self.pn(pi, i).probe > 0 {
            return true;
        }
        if i == 2 && self.paths.several() && self.acks_of_others_wait(pi, now) {
            return true;
        }
        if !self.can_send_eliciting(pi) {
            return false;
        }
        if main && sp.crypto_tx.has_pending(u64::MAX) {
            return true;
        }
        let path = &self.paths[pi];
        i == 2
            && self.handshake_done
            && (path.challenge.is_some()
                || path.response.is_some()
                || path.ping
                || main
                    && (self.pending.any()
                        || !self.datagrams_out.is_empty()
                        || self.streams_have_data()))
    }

    /// Whether an ACK of another path is to go out on the one in slot `pi`.
    #[inline(never)]
    fn acks_of_others_wait(&self, pi: usize, now: Instant) -> bool {
        pi == self.main && self.others_to_ack(now).next().is_some()
            || self.acks_to_repeat(pi).next().is_some()
    }

    /// Paths with packets to acknowledge on the path in use, because they are closing.
    fn others_to_ack(&self, now: Instant) -> impl Iterator<Item = usize> {
        self.paths
            .slots()
            .filter(move |&s| self.acks_elsewhere(s) && self.paths[s].pn.ack_due(now))
    }

    /// Paths whose last ACK is to be repeated on the path in slot `via`.
    fn acks_to_repeat(&self, via: usize) -> impl Iterator<Item = usize> {
        self.paths
            .slots()
            .filter(move |&s| s != via && self.paths[s].ack_again && self.ack_carrier(s) == via)
    }

    /// Produce the next UDP datagram to send into `buf`; returns its length. It goes to
    /// [`Connection::tx_dest`], from [`Connection::tx_local`].
    pub fn poll_transmit(&mut self, now: Instant, buf: &mut [u8]) -> Option<usize> {
        if matches!(self.state, State::Draining | State::Closed) {
            return None;
        }
        self.check_aead_limits(now);
        if matches!(self.state, State::Draining | State::Closed) {
            return None;
        }
        if self.state != State::Closing {
            if let Some(n) = self.try_path_reply(now, buf) {
                return Some(n);
            }
            // What belongs to one path goes first, then everything else on the path in use.
            if self.paths.several()
                && let Some(n) = self.transmit_on_others(now, buf)
            {
                return Some(n);
            }
            if self.paths[self.main].closing.is_some() {
                return None; // no path left
            }
        }
        if self.main == 0 {
            self.transmit_on(First, now, buf)
        } else {
            self.transmit_on_slot(self.main, now, buf)
        }
    }

    /// The next datagram of a path other than the one in use.
    #[inline(never)]
    fn transmit_on_others(&mut self, now: Instant, buf: &mut [u8]) -> Option<usize> {
        let mut from = 0;
        while let Some(s) = self.paths.next_slot(from) {
            from = s + 1;
            if s != self.main
                && self.paths[s].closing.is_none()
                && let Some(n) = self.transmit_on_slot(s, now, buf)
            {
                return Some(n);
            }
        }
        None
    }

    /// The next datagram of the path in slot `pi`.
    #[inline(never)]
    fn transmit_on_slot(&mut self, pi: usize, now: Instant, buf: &mut [u8]) -> Option<usize> {
        self.transmit_on(pi, now, buf)
    }

    // Always inlined, so that the copy for path 0, which carries nearly all traffic, is compiled
    // for a constant slot. That saves about 2% of the CPU time per datagram.
    #[inline(always)]
    fn transmit_on(&mut self, slot: impl Slot, now: Instant, buf: &mut [u8]) -> Option<usize> {
        let pi = slot.get();
        let budget = self.amplification_budget(slot);
        let limit = self.paths[pi].mtu.min(buf.len()).min(budget);
        if limit < MIN_DATAGRAM {
            return None;
        }
        if let Some(n) = self.try_mtu_probe(slot, now, buf) {
            self.set_tx(pi);
            return Some(n);
        }
        let mut levels = [0usize; 3];
        let mut n_levels = 0;
        for i in 0..3 {
            if self.wants_to_send(slot, i, now) {
                levels[n_levels] = i;
                n_levels += 1;
            }
        }
        let plan = &levels[..n_levels];
        if plan.is_empty()
            && let Some(n) = self.try_zero_rtt(now, buf)
        {
            self.set_tx(pi);
            self.tx_ecn = ecn::NOT_ECT;
            return Some(n);
        }
        self.paths[pi].ecn.marking = *plan == [2]
            && matches!(
                self.paths[pi].ecn.status,
                EcnStatus::Testing | EcnStatus::Capable
            );
        if plan.is_empty() {
            self.paths[pi].pacer_wake = None;
            return None;
        }
        // Pace ordinary 1-RTT sending. ACKs, probes, handshake data and close are never held.
        let paced = *plan == [2]
            && self.state == State::Established
            && self.paths[pi].pn.probe == 0
            && !self.paths[pi].pn.ack_due(now)
            && !(self.paths.several() && self.acks_of_others_wait(pi, now));
        if paced && let Some(rate) = self.pacing_rate(slot) {
            let mtu = self.paths[pi].mtu as u64;
            if let Some(t) = self.paths[pi].pacer.delay(now, mtu, rate, mtu) {
                self.paths[pi].pacer_wake = Some(t);
                return None;
            }
        }
        self.paths[pi].pacer_wake = None;
        // A datagram carrying an ack-eliciting Initial must be at least 1200 bytes.
        let initial_elicits = plan.contains(&0)
            && (self.spaces[0].crypto_tx.has_pending(u64::MAX) || self.hs_pn[0].probe > 0)
            && self.state != State::Closing;
        // So must one with a PATH_CHALLENGE or PATH_RESPONSE, unless the amplification limit is in
        // the way (RFC 9000 sections 8.2.1 and 8.2.2): then it goes as small as it is, which
        // leaves the budget to other frames.
        let challenging = self.paths[pi].challenge.is_some();
        let path_frames = plan.contains(&2)
            && (challenging || self.paths[pi].response.is_some())
            && (self.can_send_eliciting(pi) || self.paths[pi].pn.probe > 0)
            && self.state != State::Closing;
        let target = if initial_elicits || (path_frames && limit >= MIN_INITIAL) {
            Some(MIN_INITIAL.min(limit))
        } else {
            None
        };
        let mut off = 0;
        for (k, &i) in plan.iter().enumerate() {
            let last = k + 1 == plan.len();
            let pad = if last {
                target.map(|t| t.saturating_sub(off))
            } else {
                None
            };
            if let Some(n) = self.write_packet(slot, i, &mut buf[off..limit], now, pad) {
                off += n;
            }
        }
        if off == 0 {
            return None;
        }
        if challenging
            && self.paths[pi].challenge.is_none()
            && off < MIN_INITIAL
            && let Some(p) = self.paths[pi].probe.as_mut()
        {
            p.small = true;
        }
        self.set_tx(pi);
        if paced {
            self.paths[pi].pacer.on_sent(off as u64);
        }
        self.note_sent(pi, off);
        self.stats.datagrams_sent += 1;
        if self.state == State::Closing {
            self.close_pending = false;
        }
        Some(off)
    }

    /// Occasionally leave a 1-RTT packet number unused so that acknowledging it exposes a peer
    /// that ACKs what it has not received (optimistic ACK attack).
    fn maybe_skip_pn(&mut self, slot: impl Slot, pn: u64) -> u64 {
        let pi = slot.get();
        let gap = || {
            let mut b = [0u8; 2];
            let _ = rand::fill(&mut b);
            64 + u64::from(u16::from_be_bytes(b)) % 960
        };
        if self.paths[pi].skip_pn_at == 0 {
            self.paths[pi].skip_pn_at = pn + gap();
        }
        if pn < self.paths[pi].skip_pn_at {
            return pn;
        }
        self.paths[pi].skipped_pns.push_back(pn);
        if self.paths[pi].skipped_pns.len() > 8 {
            self.paths[pi].skipped_pns.pop_front();
        }
        self.paths[pi].pn.next_pn = pn + 1;
        self.paths[pi].skip_pn_at = pn + 1 + gap();
        pn + 1
    }

    fn write_packet(
        &mut self,
        slot: impl Slot,
        i: usize,
        buf: &mut [u8],
        now: Instant,
        pad_to: Option<usize>,
    ) -> Option<usize> {
        let pi = slot.get();
        let mut pn = self.pn(pi, i).next_pn;
        if i == 2 {
            pn = self.maybe_skip_pn(slot, pn);
        }
        let pn_len = packet_number_len(pn, self.pn(pi, i).largest_acked);
        let cap = buf.len();
        if cap < 64 {
            return None;
        }
        let mut recs = RecList::default();
        // Read before `fill_frames` writes the probe and clears it.
        let mtu_probe = i == 2 && self.paths[pi].mtu_search.send.is_some();
        let (header_len, payload_len, pn_offset, eliciting, padded) = {
            let mut w = Writer::new(buf);
            let layout = if i < 2 {
                write_long(
                    &mut w,
                    level_type(i),
                    VERSION_1,
                    &self.paths[pi].ids.dcid,
                    &self.scid,
                    &self.token,
                    pn_len,
                )
                .ok()?
            } else {
                write_short(
                    &mut w,
                    &self.paths[pi].ids.dcid,
                    false,
                    self.ku.send_phase,
                    pn_len,
                )
                .ok()?
            };
            w.bytes(&pn.to_be_bytes()[8 - pn_len..]).ok()?;
            let header_len = w.position();
            let end = cap - TAG_LEN;
            let eliciting = self.fill_frames(slot, i, &mut w, end, now, &mut recs);
            let mut payload_len = w.position() - header_len;
            if payload_len == 0 {
                return None;
            }
            let mut padded = false;
            let min_plain = 4usize.saturating_sub(pn_len);
            let mut want = min_plain.saturating_sub(payload_len);
            if let Some(total) = pad_to {
                let cur = header_len + payload_len + TAG_LEN;
                want = want.max(total.saturating_sub(cur));
            }
            want = want.min(end - w.position());
            if want > 0 {
                w.zeros(want).ok()?;
                payload_len += want;
                padded = true;
            }
            if i < 2 {
                layout
                    .patch_length(&mut w, pn_len + payload_len + TAG_LEN)
                    .ok()?;
            }
            (header_len, payload_len, layout.pn_offset, eliciting, padded)
        };
        let keys = self.spaces[i].send.as_ref()?;
        let total = keys
            .seal(self.paths[pi].id, pn, buf, header_len, payload_len)
            .ok()?;
        keys.protect_header(&mut buf[..total], pn_offset).ok()?;
        self.pn_mut(pi, i).next_pn += 1;
        if i == 2 {
            self.ku.sent_in_phase += 1;
            if !matches!(self.paths[pi].first_tx_in_gen, Some((g, _)) if g == self.ku.send_gen) {
                self.paths[pi].first_tx_in_gen = Some((self.ku.send_gen, pn));
            }
        }
        self.stats.packets_sent += 1;
        self.paths[pi].packets_sent += 1;
        if std::mem::take(&mut self.in_use) {
            self.last_use = now;
        }
        let in_flight = eliciting || padded;
        if mtu_probe {
            self.paths[pi].recovery.on_mtu_probe_sent(
                RSpace::ALL[i],
                pn,
                now,
                total as u32,
                i as u64,
            );
        } else {
            self.paths[pi].recovery.on_packet_sent(
                RSpace::ALL[i],
                pn,
                now,
                total as u32,
                eliciting,
                in_flight,
                i as u64,
            );
        }
        if i == 2 && self.paths[pi].ecn.marking && eliciting {
            recs.marked = true;
            self.paths[pi].ecn.sent += 1;
        }
        if eliciting {
            self.paths[pi].sent_frames.insert((i as u64, pn), recs);
            if !self.eliciting_since_activity {
                self.eliciting_since_activity = true;
                self.last_activity = now;
            }
        }
        if self.side == Side::Client && i == 1 {
            // First Handshake packet sent: the client no longer needs Initial keys.
            self.discard_space(0, now);
        }
        Some(total)
    }

    /// DATAGRAM and STREAM frames: what may travel in 0-RTT packets as well as 1-RTT ones.
    fn fill_app_data(&mut self, w: &mut Writer<'_>, end: usize, recs: &mut RecList) -> bool {
        let mut eliciting = false;
        let room = |w: &Writer<'_>| end.saturating_sub(w.position());
        while let Some(d) = self.datagrams_out.front() {
            if room(w) < d.len() + 4 {
                if d.len() + 40 <= self.paths[self.main].mtu {
                    break;
                }
                // It fitted when it was queued. Now it never will, and it would block the rest.
                self.stats.datagrams_too_large += 1;
                self.datagrams_out_bytes -= d.len();
                self.datagrams_out.pop_front();
                continue;
            }
            let _ = w.u8(0x31);
            let _ = w.varint_u64(d.len() as u64);
            let _ = w.bytes(d);
            if let Some(d) = self.datagrams_out.pop_front() {
                self.datagrams_out_bytes -= d.len();
            }
            eliciting = true;
        }
        // Stream data, round robin.
        let mut tried = self.send_q.len;
        while tried > 0 && room(w) > 32 {
            tried -= 1;
            let Some((_, id)) = self.send_q.pop_front() else {
                break;
            };
            if let Some(h) = self.streams.get_mut(&id).and_then(|s| s.send.as_mut()) {
                h.queued = false;
            }
            let conn_credit = self.send_max_data.saturating_sub(self.data_sent);
            let Some(h) = self.streams.get_mut(&id).and_then(|s| s.send.as_mut()) else {
                continue;
            };
            if h.reset != ResetState::None && h.buf.reliable() == 0 {
                continue;
            }
            let credit = h.max.saturating_sub(h.buf.sent()).min(conn_credit);
            if !h.buf.has_pending(credit) {
                // Held back by the connection window alone: MAX_DATA must bring it back.
                if h.buf.has_pending(h.max.saturating_sub(h.buf.sent())) {
                    self.conn_blocked.insert(id);
                }
                continue;
            }
            let idsz = VarInt::new(id).map_or(8, VarInt::size);
            let overhead = 1 + idsz + VarInt::new(h.buf.sent()).map_or(8, VarInt::size) + 2;
            let r = room(w);
            if r <= overhead {
                h.queued = true;
                self.send_q.push_front(h.prio, id);
                break;
            }
            let before = h.buf.sent();
            let Some(c) = h.buf.next_chunk(r - overhead, credit) else {
                continue;
            };
            let new_bytes = h.buf.sent() - before;
            let off = c.offset > 0;
            let _ = w.u8(0x08 | 0x02 | (u8::from(off) << 2) | u8::from(c.fin));
            let _ = w.varint_u64(id);
            if off {
                let _ = w.varint_u64(c.offset);
            }
            let _ = w.varint_u64(c.len as u64);
            if let Ok(dst) = w.reserve(c.len) {
                h.buf.copy(c.offset, dst);
            }
            let more = h.buf.has_pending(
                h.max
                    .saturating_sub(h.buf.sent())
                    .min(conn_credit.saturating_sub(new_bytes)),
            );
            self.data_sent += new_bytes;
            recs.push(Rec::Stream {
                id,
                off: c.offset,
                len: c.len as u32,
                fin: c.fin,
            });
            eliciting = true;
            if more {
                h.queued = true;
                self.send_q.push_back(h.prio, id);
            } else if h.buf.has_pending(h.max.saturating_sub(h.buf.sent())) {
                // Only the connection window stopped it (see above).
                self.conn_blocked.insert(id);
            }
            if self.cfg.stream_drained_events && h.buf.drained() {
                self.events.push_back(Event::StreamDrained(id));
            }
        }
        self.in_use |= eliciting;
        eliciting
    }

    /// Write frames for space `i`; returns whether any is ack-eliciting.
    fn fill_frames(
        &mut self,
        slot: impl Slot,
        i: usize,
        w: &mut Writer<'_>,
        end: usize,
        now: Instant,
        recs: &mut RecList,
    ) -> bool {
        let pi = slot.get();
        let mut eliciting = false;
        let room = |w: &Writer<'_>| end.saturating_sub(w.position());

        if self.state == State::Closing {
            if let Some(c) = &self.close {
                let f = Frame::ConnectionClose(ConnectionCloseFrame {
                    error_code: VarInt::new(c.code).unwrap_or(VarInt::ZERO),
                    frame_type: if c.app && i == 2 {
                        None
                    } else {
                        Some(VarInt::ZERO)
                    },
                    reason: if room(w) > 40 + c.reason.len() {
                        c.reason.as_bytes()
                    } else {
                        b""
                    },
                });
                // Application close codes are only valid in 1-RTT; otherwise convert to a transport error.
                let f = match (c.app, i) {
                    (true, 0 | 1) => Frame::ConnectionClose(ConnectionCloseFrame {
                        error_code: VarInt::new(0x0c).unwrap(),
                        frame_type: Some(VarInt::ZERO),
                        reason: b"",
                    }),
                    _ => f,
                };
                let _ = f.encode(w);
            }
            return false;
        }

        if i == 2 && self.reply_only {
            if let Some(d) = self.paths[pi].response.take() {
                let _ = w.u8(0x1b);
                let _ = w.bytes(&d);
            }
            return true;
        }

        // A path MTU probe is a PING padded to the probe size and nothing else, so losing it
        // needs no retransmission.
        if i == 2
            && let Some(size) = self.paths[pi].mtu_search.send.take()
        {
            let _ = Frame::Ping.encode(w);
            recs.push(Rec::MtuProbe(size as u32));
            self.paths[pi].mtu_search.inflight = true;
            return true;
        }

        if i < 2 || !self.acks_elsewhere(pi) {
            self.fill_ack(slot, i, w, end, now, false);
        }
        if i == 2 && self.paths.several() {
            self.fill_acks_of_others(pi, w, end, now);
        }

        // CRYPTO
        loop {
            let r = room(w);
            if r < 24 || pi != self.main || !self.spaces[i].crypto_tx.has_pending(u64::MAX) {
                break;
            }
            let sp = &mut self.spaces[i];
            let Some(c) = sp.crypto_tx.next_chunk(r - 16, u64::MAX) else {
                break;
            };
            let _ = w.u8(0x06);
            let _ = w.varint_u64(c.offset);
            let _ = w.varint_u64(c.len as u64);
            if let Ok(dst) = w.reserve(c.len) {
                sp.crypto_tx.copy(c.offset, dst);
            }
            recs.push(Rec::Crypto {
                off: pack_level(i, c.offset),
                len: c.len as u32,
            });
            eliciting = true;
        }

        if i == 2 && self.handshake_done {
            eliciting |= self.fill_app_frames(slot, w, end, recs);
        }

        // Probe: make sure the packet elicits an ACK.
        if self.pn(pi, i).probe > 0 {
            if !eliciting && room(w) >= 1 {
                let _ = w.u8(0x01);
                eliciting = true;
            }
            self.pn_mut(pi, i).probe -= 1;
        }
        eliciting
    }

    /// The ACKs of other paths that go out on the one in slot `pi`.
    #[inline(never)]
    fn fill_acks_of_others(&mut self, pi: usize, w: &mut Writer<'_>, end: usize, now: Instant) {
        if pi == self.main {
            loop {
                let Some(s) = self.others_to_ack(now).next() else {
                    break;
                };
                if !self.fill_ack(s, 2, w, end, now, false) {
                    break;
                }
            }
        }
        loop {
            let Some(s) = self.acks_to_repeat(pi).next() else {
                break;
            };
            if !self.fill_ack(s, 2, w, end, now, true) && end - w.position() < MIN_DATAGRAM {
                break; // no room; next time
            }
            self.paths[s].ack_again = false;
        }
    }

    /// Acknowledge what level `i` of the path in slot `pi` received, if there is anything
    /// unacknowledged: an ACK riding in a packet we send anyway costs a few bytes, and some
    /// peers wait for it before their next request. With `again` the last one is repeated, and one
    /// that is due on the path itself stays due.
    fn fill_ack(
        &mut self,
        slot: impl Slot,
        i: usize,
        w: &mut Writer<'_>,
        end: usize,
        now: Instant,
        again: bool,
    ) -> bool {
        let pi = slot.get();
        if !self.pn(pi, i).recv_pns.is_empty()
            && (again || self.pn(pi, i).ack_due(now) || self.pn(pi, i).ack_eliciting_unacked > 0)
        {
            let id = self.paths[pi].id;
            let path_ack = i == 2 && self.multipath_active();
            let sp = self.pn_mut(pi, i);
            let counts = if sp.ecn_in.iter().any(|&n| n > 0) {
                let v = |n: u64| VarInt::new(n).unwrap_or(VarInt::ZERO);
                Some(quicst_wire::EcnCounts {
                    ect0: v(sp.ecn_in[0]),
                    ect1: v(sp.ecn_in[1]),
                    ce: v(sp.ecn_in[2]),
                })
            } else {
                None
            };
            let ranges = sp.recv_pns.as_slice();
            let mut n = ranges.len().min(MAX_ACK_RANGES);
            let exp = 3u32;
            let delay = now.saturating_since(sp.largest_recv_time).as_micros() as u64 >> exp;
            let delay = VarInt::new(delay).unwrap_or(VarInt::ZERO);
            let mut tmp = [0u8; 512];
            let mut len = None;
            while n > 0 {
                let mut tw = Writer::new(&mut tmp);
                let it = ranges.iter().rev().take(n).map(|&(s, e)| (s, e - 1));
                let wrote = if path_ack {
                    write_path_ack(&mut tw, id, delay, it, counts)
                } else {
                    write_ack(&mut tw, delay, it, counts)
                };
                if wrote.is_ok() {
                    len = Some(tw.position());
                    break;
                }
                n /= 2;
            }
            if let Some(l) = len
                && l <= end.saturating_sub(w.position())
            {
                let _ = w.bytes(&tmp[..l]);
                if !again {
                    sp.ack_now = false;
                    sp.ack_deadline = None;
                    sp.ack_eliciting_unacked = 0;
                }
                return true;
            }
        }
        false
    }

    fn fill_app_frames(
        &mut self,
        slot: impl Slot,
        w: &mut Writer<'_>,
        end: usize,
        recs: &mut RecList,
    ) -> bool {
        let pi = slot.get();
        let mut eliciting = false;
        let room = |w: &Writer<'_>| end.saturating_sub(w.position());
        let gate = self.can_send_eliciting(pi) || self.paths[pi].pn.probe > 0;
        if !gate {
            return false;
        }
        if self.paths[pi].ping && room(w) >= 1 {
            let _ = w.u8(0x01);
            self.paths[pi].ping = false;
            eliciting = true;
        }
        if pi != self.main {
            eliciting |= self.fill_challenge(pi, w, end);
            eliciting |= self.fill_response(pi, w, end);
            return eliciting;
        }
        if self.pending.ping && room(w) >= 1 {
            let _ = w.u8(0x01);
            self.pending.ping = false;
            eliciting = true;
        }
        if self.pending.handshake_done && room(w) >= 1 {
            let _ = w.u8(0x1e);
            self.pending.handshake_done = false;
            recs.push(Rec::HandshakeDone);
            eliciting = true;
        }
        if self.pending.max_data && room(w) >= 9 {
            let _ = w.u8(0x10);
            let _ = w.varint_u64(self.recv_max_data);
            self.pending.max_data = false;
            recs.push(Rec::MaxData);
            eliciting = true;
        }
        let ids: Vec<u64> = self.pending.max_stream_data.iter().copied().collect();
        for id in ids {
            if room(w) < 17 {
                break;
            }
            let Some(max) = self
                .streams
                .get(&id)
                .and_then(|s| s.recv.as_ref())
                .map(|r| r.max)
            else {
                self.pending.max_stream_data.remove(&id);
                continue;
            };
            let _ = w.u8(0x11);
            let _ = w.varint_u64(id);
            let _ = w.varint_u64(max);
            self.pending.max_stream_data.remove(&id);
            recs.push(Rec::MaxStreamData(id));
            eliciting = true;
        }
        for (flag, dir) in [
            (self.pending.max_streams_bidi, Dir::Bi),
            (self.pending.max_streams_uni, Dir::Uni),
        ] {
            if flag && room(w) >= 9 {
                let k = dir_index(dir);
                let _ = w.u8(if dir == Dir::Bi { 0x12 } else { 0x13 });
                let _ = w.varint_u64(self.our_max_streams[k]);
                if dir == Dir::Bi {
                    self.pending.max_streams_bidi = false
                } else {
                    self.pending.max_streams_uni = false
                }
                recs.push(Rec::MaxStreams(dir));
                eliciting = true;
            }
        }
        let resets: Vec<u64> = self.pending.resets.iter().copied().collect();
        for id in resets {
            if room(w) < 25 {
                break;
            }
            self.pending.resets.remove(&id);
            let Some(h) = self.streams.get_mut(&id).and_then(|s| s.send.as_mut()) else {
                continue;
            };
            if let ResetState::Pending(code) = h.reset {
                if h.buf.reliable() > 0 {
                    let _ = w.u8(0x24);
                    let _ = w.varint_u64(id);
                    let _ = w.varint_u64(code);
                    let _ = w.varint_u64(h.buf.end());
                    let _ = w.varint_u64(h.buf.reliable());
                } else {
                    let _ = w.u8(0x04);
                    let _ = w.varint_u64(id);
                    let _ = w.varint_u64(code);
                    let _ = w.varint_u64(h.buf.sent());
                }
                h.reset = ResetState::InFlight(code);
                recs.push(Rec::Reset(id));
                eliciting = true;
            }
        }
        let stops: Vec<u64> = self.pending.stop_sendings.iter().copied().collect();
        for id in stops {
            if room(w) < 17 {
                break;
            }
            self.pending.stop_sendings.remove(&id);
            if let Some(code) = self
                .streams
                .get(&id)
                .and_then(|s| s.recv.as_ref())
                .and_then(|r| r.stop_sending)
            {
                let _ = w.u8(0x05);
                let _ = w.varint_u64(id);
                let _ = w.varint_u64(code);
                recs.push(Rec::StopSending(id));
                eliciting = true;
            }
        }
        eliciting |= self.fill_challenge(pi, w, end);
        if self.pending.paths.any() {
            eliciting |= self.fill_lifecycle_frames(w, end, recs);
        }
        // The path forms say which path an ID belongs to; the old ones mean path 0.
        let by_path = self.multipath_active();
        let head = if by_path { 2 + 4 } else { 1 };
        while let Some(&(id, seq)) = self.pending.new_cids.first() {
            if room(w) < head + 8 + 8 + 1 + 20 + 16 {
                break;
            }
            self.pending.new_cids.remove(0);
            let Some(ids) = ids_of(&mut self.paths, &mut self.life, id) else {
                continue;
            };
            let Some(cid) = ids.local_cids.iter().find(|c| c.seq == seq).map(|c| c.cid) else {
                continue;
            };
            let reset_token = reset_token(&self.reset_key, cid.as_slice());
            let sequence = VarInt::new(seq).unwrap_or(VarInt::MAX);
            let retire_prior_to = VarInt::ZERO;
            let _ = if by_path {
                Frame::PathNewConnectionId {
                    path_id: VarInt::from_u32(id),
                    sequence,
                    retire_prior_to,
                    cid,
                    reset_token,
                }
            } else {
                Frame::NewConnectionId {
                    sequence,
                    retire_prior_to,
                    cid,
                    reset_token,
                }
            }
            .encode(w);
            recs.push(Rec::NewCid(id, seq));
            eliciting = true;
        }
        while let Some(&(id, seq)) = self.pending.retire.first() {
            if room(w) < head + 8 {
                break;
            }
            self.pending.retire.remove(&(id, seq));
            let sequence = VarInt::new(seq).unwrap_or(VarInt::MAX);
            let _ = if by_path {
                Frame::PathRetireConnectionId {
                    path_id: VarInt::from_u32(id),
                    sequence,
                }
            } else {
                Frame::RetireConnectionId(sequence)
            }
            .encode(w);
            recs.push(Rec::RetireCid(id, seq));
            eliciting = true;
        }
        while let Some(t) = self.pending.new_tokens.last() {
            if room(w) < t.len() + 4 {
                break;
            }
            let _ = w.u8(0x07);
            let _ = w.varint_u64(t.len() as u64);
            let _ = w.bytes(t);
            self.pending.new_tokens.pop();
            eliciting = true;
        }
        eliciting |= self.fill_response(pi, w, end);
        eliciting |= self.fill_app_data(w, end, recs);
        eliciting
    }

    fn fill_challenge(&mut self, pi: usize, w: &mut Writer<'_>, end: usize) -> bool {
        let fits = end.saturating_sub(w.position()) >= 9;
        let Some(d) = self.paths[pi].challenge.take_if(|_| fits) else {
            return false;
        };
        let _ = w.u8(0x1a);
        let _ = w.bytes(&d);
        true
    }

    fn fill_response(&mut self, pi: usize, w: &mut Writer<'_>, end: usize) -> bool {
        let fits = end.saturating_sub(w.position()) >= 9;
        let Some(d) = self.paths[pi].response.take_if(|_| fits) else {
            return false;
        };
        let _ = w.u8(0x1b);
        let _ = w.bytes(&d);
        true
    }
}

/// Why a server could not accept a first datagram.
#[derive(Debug)]
#[non_exhaustive]
pub enum AcceptError {
    /// The datagram is shorter than the 1200 bytes an Initial requires.
    TooShort,
    /// Not a QUIC version 1 Initial packet.
    NotInitial,
    /// The TLS stack refused the configuration.
    Tls(rustls::Error),
}

/// Stream operation errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamError {
    /// No such stream, or it does not support this operation.
    Unknown,
    /// The sending side was already finished or reset.
    Closed,
    /// The peer reset the stream.
    Reset,
}

pub(crate) fn random_cid(len: usize, shard: Option<u8>) -> ConnectionId {
    let mut b = [0u8; 20];
    let len = len.clamp(4, 20);
    rand::fill(&mut b[..len]).expect("system randomness");
    if let Some(s) = shard {
        b[0] = s;
    }
    ConnectionId::new(&b[..len]).expect("length checked")
}

/// The stateless reset token for `cid` under `key` (RFC 9000 section 10.3.2): a keyed hash, so
/// an endpoint that lost all state can still recompute it.
pub(crate) fn reset_token(key: &[u8; 32], cid: &[u8]) -> [u8; 16] {
    let k = rind::hmac::Key::new(&rind::hmac::HMAC_SHA256, key);
    let tag = rind::hmac::sign(&k, cid);
    let mut out = [0u8; 16];
    out.copy_from_slice(&tag.as_ref()[..16]);
    out
}

/// What a server knows when it accepts a connection beyond the first datagram itself.
#[derive(Debug, Clone, Copy, Default)]
pub struct ServerOrigin {
    /// Key the endpoint derives stateless reset tokens from (a random token when absent).
    pub reset_key: Option<[u8; 32]>,
    /// Set when the client followed a Retry: the destination ID of its first Initial, before
    /// the Retry.
    pub original_dcid: Option<ConnectionId>,
    retry_scid: Option<ConnectionId>,
    /// The client presented a valid NEW_TOKEN token: its address is already validated.
    pub address_validated: bool,
}

/// The highest path ID a configuration allows at the start, or `None` if it does not offer
/// multipath.
fn path_limit(cfg: &Config) -> Option<u32> {
    (cfg.max_paths > 1).then(|| cfg.max_paths.min(MAX_PATHS) - 1)
}

fn encode_params(
    cfg: &Config,
    side: Side,
    scid: &ConnectionId,
    pref: Option<(SocketAddr, ConnectionId, [u8; 16])>,
    origin: &ServerOrigin,
) -> Vec<u8> {
    let v = VarInt::new;
    let mut p = {
        let mut c = TransportParams::default();
        c.max_idle_timeout = v(cfg.max_idle_timeout.as_millis() as u64);
        c.max_udp_payload_size = v(cfg.max_udp_payload.max(cfg.max_mtu) as u64);
        c.initial_max_data = v(cfg.initial_max_data);
        c.initial_max_stream_data_bidi_local = v(cfg.initial_max_stream_data);
        c.initial_max_stream_data_bidi_remote = v(cfg.initial_max_stream_data);
        c.initial_max_stream_data_uni = v(cfg.initial_max_stream_data);
        c.initial_max_streams_bidi = v(cfg.initial_max_streams_bidi);
        c.initial_max_streams_uni = v(cfg.initial_max_streams_uni);
        c.initial_source_connection_id = Some(*scid);
        c.active_connection_id_limit = v(cfg.active_cid_limit.max(2));
        c.max_datagram_frame_size = cfg.max_datagram_frame_size.and_then(v);
        c.reset_stream_at = cfg.reliable_reset;
        c.initial_max_path_id = path_limit(cfg).map(VarInt::from_u32);
        c
    };
    if side == Side::Server {
        let token = origin.reset_key.map_or_else(
            || {
                let mut t = [0u8; 16];
                rand::fill(&mut t).expect("system randomness");
                t
            },
            |k| reset_token(&k, scid.as_slice()),
        );
        p.stateless_reset_token = Some(token);
        p.original_destination_connection_id = origin.original_dcid;
        p.retry_source_connection_id = origin.retry_scid;
        if let Some((addr, cid, reset_token)) = pref {
            let mut pa = quicst_wire::PreferredAddress {
                ipv4: [0; 4],
                ipv4_port: 0,
                ipv6: [0; 16],
                ipv6_port: 0,
                cid,
                reset_token,
            };
            match addr {
                SocketAddr::V4(a) => {
                    pa.ipv4 = a.ip().octets();
                    pa.ipv4_port = a.port();
                }
                SocketAddr::V6(a) => {
                    pa.ipv6 = a.ip().octets();
                    pa.ipv6_port = a.port();
                }
            }
            p.preferred_address = Some(pa);
        }
    }
    let mut buf = [0u8; 512];
    let mut w = Writer::new(&mut buf);
    p.encode(&mut w).expect("parameters fit in 512 bytes");
    w.written().to_vec()
}

/// CRYPTO records need their level; pack it into the top bits of the offset.
fn pack_level(level: usize, off: u64) -> u64 {
    ((level as u64) << 60) | off
}

fn unpack_level(v: u64) -> (usize, u64) {
    ((v >> 60) as usize, v & ((1 << 60) - 1))
}

#[allow(dead_code)]
const _: u64 = NO_ERROR;

#[cfg(test)]
mod tests {
    use super::*;

    /// Computed independently (HMAC-SHA256): a node on another crypto library must get the same
    /// token from the same secret, or a rolling upgrade breaks stateless reset.
    #[test]
    fn reset_tokens_do_not_depend_on_the_crypto_library() {
        assert_eq!(
            reset_token(&[0x11; 32], &[1, 2, 3, 4, 5, 6, 7, 8]),
            0x250a8578172bf9cdcfe1d3eccd2fab1a_u128.to_be_bytes()
        );
    }

    /// The queue against the plain map of buckets it stands for, over a long run of mixed calls.
    #[test]
    fn the_send_queue_orders_like_a_map_of_buckets() {
        let mut q = SendQueue::default();
        let mut model: BTreeMap<u32, VecDeque<u64>> = BTreeMap::new();
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = 0u64;
        for _ in 0..50_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let prio = (x >> 8) as u32 % 4;
            match x % 7 {
                0 | 1 => {
                    q.push_back(prio, next);
                    model.entry(prio).or_default().push_back(next);
                    next += 1;
                }
                2 => {
                    q.push_front(prio, next);
                    model.entry(prio).or_default().push_front(next);
                    next += 1;
                }
                3 => {
                    // Half the time an entry that exists, otherwise one that does not.
                    let id = match model.get(&prio).and_then(|b| b.back()) {
                        Some(&id) if x & 0x10000 != 0 => id,
                        _ => u64::MAX,
                    };
                    q.remove(prio, id);
                    if let Some(b) = model.get_mut(&prio) {
                        b.retain(|v| *v != id);
                    }
                }
                _ => {
                    let want = model
                        .iter_mut()
                        .find_map(|(p, b)| b.pop_front().map(|id| (*p, id)));
                    assert_eq!(q.pop_front(), want);
                }
            }
            model.retain(|_, b| !b.is_empty());
            let mut have: Vec<u64> = q.iter().collect();
            let mut want: Vec<u64> = model.values().flatten().copied().collect();
            assert_eq!(q.len, want.len());
            have.sort_unstable();
            want.sort_unstable();
            assert_eq!(have, want);
        }
    }
}
