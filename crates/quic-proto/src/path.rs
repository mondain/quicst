//! What belongs to one network path: its packet numbers, loss recovery and pacing, its MTU and
//! ECN state, the connection IDs used on it and the address it leads to. The connection keeps
//! everything that is shared: streams, flow control, keys and the handshake.

use crate::connection::{Dir, EcnStatus, ecn};
use crate::failover::{Health, Hold};
use crate::ranges::RangeSet;
use quicst_recovery::{AnyController, Instant, Pacer, Recovery};
use quicst_wire::ConnectionId;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::Duration;

/// Delay before a lone ack-eliciting 1-RTT packet is acknowledged.
const MAX_ACK_DELAY: Duration = Duration::from_millis(25);

/// Sending and receiving state of one packet number space.
pub(crate) struct PnState {
    pub(crate) next_pn: u64,
    pub(crate) largest_acked: Option<u64>,
    pub(crate) recv_pns: RangeSet,
    /// Packet numbers below this were tracked once and forgotten; they are dropped unseen, since
    /// they might be replays (RFC 9000 section 13.2.3).
    pub(crate) recv_floor: u64,
    pub(crate) largest_recv: Option<u64>,
    pub(crate) largest_recv_time: Instant,
    pub(crate) ack_eliciting_unacked: u32,
    pub(crate) ack_now: bool,
    pub(crate) ack_deadline: Option<Instant>,
    pub(crate) probe: u8,
    /// ECT(0), ECT(1) and CE counts of the packets received in this space.
    pub(crate) ecn_in: [u64; 3],
}

impl PnState {
    pub(crate) fn new() -> Self {
        Self {
            next_pn: 0,
            largest_acked: None,
            recv_pns: RangeSet::new(),
            recv_floor: 0,
            largest_recv: None,
            largest_recv_time: Instant::ZERO,
            ack_eliciting_unacked: 0,
            ack_now: false,
            ack_deadline: None,
            probe: 0,
            ecn_in: [0; 3],
        }
    }

    pub(crate) fn ack_due(&self, now: Instant) -> bool {
        !self.recv_pns.is_empty() && (self.ack_now || self.ack_deadline.is_some_and(|d| now >= d))
    }

    /// Record the receipt of packet `pn`, which arrived with ECN codepoint `ecn_bits`. With
    /// `immediate` an ack-eliciting packet is acknowledged at once.
    pub(crate) fn register(
        &mut self,
        pn: u64,
        eliciting: bool,
        ecn_bits: u8,
        immediate: bool,
        now: Instant,
    ) {
        let gap = self.largest_recv.is_some_and(|l| pn > l + 1 || pn < l);
        self.recv_pns.insert_one(pn);
        match ecn_bits {
            ecn::ECT0 => self.ecn_in[0] += 1,
            ecn::ECT1 => self.ecn_in[1] += 1,
            ecn::CE => self.ecn_in[2] += 1,
            _ => {}
        }
        if let Some(&(_, end)) = self
            .recv_pns
            .as_slice()
            .len()
            .checked_sub(65)
            .and_then(|k| self.recv_pns.as_slice().get(k))
        {
            self.recv_floor = self.recv_floor.max(end);
        }
        self.recv_pns.truncate_oldest(64);
        if self.largest_recv.is_none_or(|l| pn > l) {
            self.largest_recv = Some(pn);
            self.largest_recv_time = now;
        }
        if eliciting {
            self.ack_eliciting_unacked += 1;
            if immediate || gap || self.ack_eliciting_unacked >= 2 {
                self.ack_now = true;
            } else if self.ack_deadline.is_none() {
                self.ack_deadline = Some(now + MAX_ACK_DELAY);
            }
        }
    }
}

/// The records of one sent packet: the first few inline (almost every packet has one to three),
/// the rest on the heap, so a sender does not allocate per packet.
#[derive(Debug, Default)]
pub(crate) struct RecList {
    pub(crate) inline: [Option<Rec>; 3],
    pub(crate) n: u8,
    /// Sent with ECT(0) and not yet counted as acknowledged or lost.
    pub(crate) marked: bool,
    /// The path went quiet and the frames were queued again: do not repeat that when the packet
    /// is declared lost.
    pub(crate) rescued: bool,
    pub(crate) more: Vec<Rec>,
}

impl RecList {
    pub(crate) fn push(&mut self, r: Rec) {
        if usize::from(self.n) < self.inline.len() {
            self.inline[usize::from(self.n)] = Some(r);
            self.n += 1;
        } else {
            self.more.push(r);
        }
    }
}

impl RecList {
    fn iter(&self) -> impl Iterator<Item = &Rec> {
        self.inline.iter().flatten().chain(&self.more)
    }
}

impl IntoIterator for RecList {
    type Item = Rec;
    type IntoIter = std::iter::Chain<
        std::iter::Flatten<std::array::IntoIter<Option<Rec>, 3>>,
        std::vec::IntoIter<Rec>,
    >;
    fn into_iter(self) -> Self::IntoIter {
        self.inline.into_iter().flatten().chain(self.more)
    }
}

/// The records of the packets in flight, by space and packet number. Packet numbers rise by one
/// per packet, so each space is a ring indexed from the oldest packet still recorded: no hashing,
/// and acknowledgements that arrive in order only touch the front.
#[derive(Debug, Default)]
pub(crate) struct SentFrames {
    pub(crate) spaces: [PnRing; 3],
}

#[derive(Debug, Default)]
pub(crate) struct PnRing {
    /// Packet number of `slots[0]`.
    pub(crate) base: u64,
    pub(crate) slots: VecDeque<Option<RecList>>,
}

impl SentFrames {
    pub(crate) fn insert(&mut self, key: (u64, u64), recs: RecList) {
        let r = &mut self.spaces[key.0 as usize];
        if r.slots.is_empty() {
            r.base = key.1;
        }
        if key.1 < r.base {
            return; // older than anything kept: cannot happen with rising packet numbers
        }
        let i = (key.1 - r.base) as usize;
        if r.slots.len() <= i {
            r.slots.resize_with(i + 1, || None);
        }
        r.slots[i] = Some(recs);
    }

    pub(crate) fn remove(&mut self, key: &(u64, u64)) -> Option<RecList> {
        let r = &mut self.spaces[key.0 as usize];
        let i = key.1.checked_sub(r.base)? as usize;
        let out = r.slots.get_mut(i)?.take();
        while r.slots.front().is_some_and(Option::is_none) {
            r.slots.pop_front();
            r.base += 1;
        }
        out
    }

    /// Take the ECN mark of a 1-RTT packet, if it has one.
    pub(crate) fn take_mark(&mut self, pn: u64) -> bool {
        let r = &mut self.spaces[2];
        pn.checked_sub(r.base)
            .and_then(|i| r.slots.get_mut(i as usize)?.as_mut())
            .is_some_and(|l| std::mem::take(&mut l.marked))
    }

    pub(crate) fn clear_space(&mut self, space: usize) {
        self.spaces[space] = PnRing::default();
    }

    /// Copies of what is in flight in `space`, for sending again on another path. A path MTU
    /// probe says something about this path only. Nothing is returned twice.
    pub(crate) fn rescue(&mut self, space: usize) -> Vec<Rec> {
        let mut out = Vec::new();
        for l in self.spaces[space].slots.iter_mut().flatten() {
            if !std::mem::replace(&mut l.rescued, true) {
                let recs = l.iter().filter(|r| !matches!(r, Rec::MtuProbe(_)));
                out.extend(recs.cloned());
            }
        }
        out
    }

    /// The records of every packet of `space` not queued again already. The space is empty
    /// afterwards.
    pub(crate) fn take_space(&mut self, space: usize) -> Vec<Rec> {
        let ring = std::mem::take(&mut self.spaces[space]);
        let lists = ring.slots.into_iter().flatten();
        lists.filter(|l| !l.rescued).flatten().collect()
    }
}

#[derive(Debug, Clone)]
pub(crate) enum Rec {
    Crypto {
        off: u64,
        len: u32,
    },
    Stream {
        id: u64,
        off: u64,
        len: u32,
        fin: bool,
    },
    Reset(u64),
    StopSending(u64),
    MaxData,
    MaxStreamData(u64),
    MaxStreams(Dir),
    HandshakeDone,
    /// Path ID and sequence number.
    NewCid(u32, u64),
    RetireCid(u32, u64),
    PathAbandon {
        id: u32,
        code: u64,
    },
    PathStatus {
        id: u32,
        seq: u64,
    },
    MaxPathId,
    /// A path MTU probe of this many bytes.
    MtuProbe(u32),
}

/// ECN sender and receiver bookkeeping.
#[derive(Debug)]
pub(crate) struct EcnState {
    pub(crate) status: EcnStatus,
    pub(crate) sent: u64,
    pub(crate) acked: u64,
    pub(crate) lost: u64,
    /// The peer's counts from the last valid ACK.
    pub(crate) peer: [u64; 3],
    /// The datagram being built is being marked.
    pub(crate) marking: bool,
    /// CE marks the peer reported.
    pub(crate) ce_seen: u64,
}

impl EcnState {
    pub(crate) fn new(on: bool) -> Self {
        Self {
            status: if on {
                EcnStatus::Testing
            } else {
                EcnStatus::Off
            },
            sent: 0,
            acked: 0,
            lost: 0,
            peer: [0; 3],
            marking: false,
            ce_seen: 0,
        }
    }
}

/// Packets sent with ECT(0) before an all-lost run counts as a black hole.
pub(crate) const ECN_TEST_PACKETS: u64 = 10;

/// Path MTU search state: probe sizes between the current datagram size and `hi`.
#[derive(Default)]
pub(crate) struct MtuSearch {
    /// Largest size still worth trying.
    pub(crate) hi: usize,
    /// A probe is in flight.
    pub(crate) inflight: bool,
    /// A probe was lost: bisect instead of trying `hi` again.
    pub(crate) failed: bool,
    /// Size to send in the next datagram, set by `poll_transmit`.
    pub(crate) send: Option<usize>,
}

/// One of our connection IDs the peer may use.
pub(crate) struct LocalCid {
    pub(crate) seq: u64,
    pub(crate) cid: ConnectionId,
}

/// One of the peer's connection IDs we may use.
pub(crate) struct PeerCid {
    pub(crate) seq: u64,
    pub(crate) cid: ConnectionId,
    /// The stateless reset token that came with it.
    pub(crate) token: Option<[u8; 16]>,
}

/// A path whose address the peer has not yet proven (RFC 9000 section 8.2): until it echoes
/// our challenge we send it at most three times what it sent us.
pub(crate) struct PathProbe {
    pub(crate) challenge: [u8; 8],
    /// Give up and fall back at this time.
    pub(crate) deadline: Instant,
    /// Send the challenge again at this time.
    pub(crate) resend_at: Instant,
    pub(crate) recv: u64,
    pub(crate) sent: u64,
    /// A challenge went out in a datagram under 1200 bytes, for want of amplification budget: an
    /// answer proves the address but not that the path carries what QUIC needs.
    pub(crate) small: bool,
    /// The address is proven already; this is the second, full-size validation that `small`
    /// calls for (RFC 9000 section 8.2.3).
    pub(crate) size_only: bool,
}

/// The connection IDs of one path ID. They exist before the path is opened.
pub(crate) struct PathIds {
    pub(crate) local_cids: Vec<LocalCid>,
    pub(crate) next_cid_seq: u64,
    /// The peer's connection IDs we hold and do not use yet.
    pub(crate) peer_cids: Vec<PeerCid>,
    /// The peer's connection ID in use.
    pub(crate) dcid: ConnectionId,
    /// `None` until the path is opened.
    pub(crate) dcid_seq: Option<u64>,
    pub(crate) dcid_token: Option<[u8; 16]>,
    pub(crate) retire_prior_to_seen: u64,
    /// NEW_CONNECTION_ID frames accepted so far.
    pub(crate) ncid_frames: u64,
    /// The peer prefers that this path is not used.
    pub(crate) peer_backup: bool,
    /// Sequence number of the last status frame taken into account.
    pub(crate) status_seq_rx: Option<u64>,
}

impl PathIds {
    /// The IDs a handshake leaves path 0 with.
    pub(crate) fn handshake(scid: ConnectionId, dcid: ConnectionId) -> Self {
        Self {
            local_cids: vec![LocalCid { seq: 0, cid: scid }],
            next_cid_seq: 1,
            dcid,
            dcid_seq: Some(0),
            ..Self::unused()
        }
    }

    /// A path ID nothing has been exchanged for.
    pub(crate) fn unused() -> Self {
        Self {
            local_cids: Vec::new(),
            next_cid_seq: 0,
            peer_cids: Vec::new(),
            dcid: ConnectionId::EMPTY,
            dcid_seq: None,
            dcid_token: None,
            retire_prior_to_seen: 0,
            ncid_frames: 0,
            peer_backup: false,
            status_seq_rx: None,
        }
    }

    /// Use the peer's spare connection ID at `at` from now on. Returns the sequence number and
    /// the reset token of the one it replaces.
    pub(crate) fn switch_to(&mut self, at: usize) -> (Option<u64>, Option<[u8; 16]>) {
        let next = self.peer_cids.remove(at);
        self.dcid = next.cid;
        (
            self.dcid_seq.replace(next.seq),
            std::mem::replace(&mut self.dcid_token, next.token),
        )
    }
}

/// The open paths. A path keeps its slot while it exists; slot 0 is the path the connection
/// started on, stored inline so that connections with one path need nothing more.
pub(crate) struct Paths {
    first: Path,
    /// The first path was closed and forgotten; what is left in its slot means nothing.
    first_gone: bool,
    more: Vec<Option<Box<Path>>>,
}

impl Paths {
    pub(crate) fn new(first: Path) -> Self {
        Self {
            first,
            first_gone: false,
            more: Vec::new(),
        }
    }

    fn exists(&self, slot: usize) -> bool {
        match slot {
            0 => !self.first_gone,
            n => self.more.get(n - 1).is_some_and(Option::is_some),
        }
    }

    // Out of line: the per-packet functions index paths many times each and nearly always want the
    // first, and the checks for the others would bloat them.
    #[cold]
    #[inline(never)]
    fn other(&self, slot: usize) -> &Path {
        self.more[slot - 1].as_ref().expect("an open path")
    }

    #[cold]
    #[inline(never)]
    fn other_mut(&mut self, slot: usize) -> &mut Path {
        self.more[slot - 1].as_mut().expect("an open path")
    }

    /// Whether there may be more than one path.
    #[inline]
    pub(crate) fn several(&self) -> bool {
        !self.more.is_empty()
    }

    /// The slots in use, closing paths included.
    pub(crate) fn slots(&self) -> impl Iterator<Item = usize> {
        (0..=self.more.len()).filter(|&s| self.exists(s))
    }

    /// The slot in use at or after `from`: for loops that change the connection as they go.
    pub(crate) fn next_slot(&self, from: usize) -> Option<usize> {
        (from..=self.more.len()).find(|&s| self.exists(s))
    }

    /// The slot of path `id`.
    pub(crate) fn find(&self, id: u32) -> Option<usize> {
        self.slots().find(|&s| self[s].id == id)
    }

    pub(crate) fn insert(&mut self, path: Path) -> usize {
        let path = Some(Box::new(path));
        let free = self.more.iter().position(Option::is_none);
        let at = free.unwrap_or(self.more.len());
        match free {
            Some(at) => self.more[at] = path,
            None => self.more.push(path),
        }
        at + 1
    }

    /// Forget the path in `slot`; returns it, or for slot 0 what matters of it.
    pub(crate) fn remove(&mut self, slot: usize) -> Option<Removed> {
        if slot > 0 {
            let p = self.more.get_mut(slot - 1)?.take()?;
            return Some(Removed {
                id: p.id,
                ids: p.ids,
            });
        }
        if std::mem::replace(&mut self.first_gone, true) {
            return None;
        }
        Some(Removed {
            id: self.first.id,
            ids: std::mem::replace(&mut self.first.ids, PathIds::unused()),
        })
    }
}

/// What is left of a path that was removed.
pub(crate) struct Removed {
    pub(crate) id: u32,
    pub(crate) ids: PathIds,
}

/// A path either side has abandoned.
pub(crate) struct Closing {
    /// Forget the path at this time.
    pub(crate) drop_at: Instant,
    /// The peer has abandoned it too.
    pub(crate) peer_done: bool,
}

/// The slot of the path a function works on.
///
/// The functions that run for every packet look at their path many times and take `impl Slot`, so
/// they are compiled twice: for [`First`], where every lookup is a plain field access, and for a
/// slot number. With the number alone, a connection with one path was about 2% slower.
pub(crate) trait Slot: Copy {
    fn get(self) -> usize;
}

/// The slot of the path the connection started on.
#[derive(Clone, Copy)]
pub(crate) struct First;

impl Slot for First {
    #[inline(always)]
    fn get(self) -> usize {
        0
    }
}

impl Slot for usize {
    #[inline(always)]
    fn get(self) -> usize {
        self
    }
}

impl std::ops::Index<usize> for Paths {
    type Output = Path;

    #[inline]
    fn index(&self, slot: usize) -> &Path {
        if slot == 0 {
            &self.first
        } else {
            self.other(slot)
        }
    }
}

impl std::ops::IndexMut<usize> for Paths {
    #[inline]
    fn index_mut(&mut self, slot: usize) -> &mut Path {
        if slot == 0 {
            &mut self.first
        } else {
            self.other_mut(slot)
        }
    }
}

/// One network path of a connection.
pub(crate) struct Path {
    /// The path ID (RFC 10069); 0 is the path the connection started on.
    pub(crate) id: u32,
    /// 1-RTT (and 0-RTT) packet numbers.
    pub(crate) pn: PnState,
    pub(crate) recovery: Recovery<AnyController>,
    pub(crate) sent_frames: SentFrames,
    pub(crate) pacer: Pacer,
    pub(crate) pacer_wake: Option<Instant>,
    pub(crate) mtu: usize,
    pub(crate) mtu_search: MtuSearch,
    pub(crate) ecn: EcnState,
    /// 1-RTT packet number at which to skip one (0 = not scheduled yet). A peer that acknowledges
    /// a skipped number is acknowledging packets it never received (RFC 9000 section 21.4).
    pub(crate) skip_pn_at: u64,
    pub(crate) skipped_pns: VecDeque<u64>,
    /// Key generation we receive with and the first packet number seen of it on this path.
    /// Packet numbers of different paths cannot be compared (RFC 10069 section 2.5).
    pub(crate) first_pn_in_gen: Option<(u64, u64)>,
    /// Key generation we send with and the first packet number sent with it on this path.
    pub(crate) first_tx_in_gen: Option<(u64, u64)>,
    pub(crate) ids: PathIds,
    /// The peer has answered a full-size challenge (or this is the first path).
    pub(crate) validated: bool,
    pub(crate) closing: Option<Closing>,
    pub(crate) health: Health,
    pub(crate) hold: Hold,
    /// Repeat the last ACK of this path on the one in use: it may not have come through here.
    pub(crate) ack_again: bool,
    /// The application wants this path used only when no other is usable.
    pub(crate) backup: bool,
    /// The status last told to the peer, and its sequence number.
    pub(crate) advertised_backup: bool,
    pub(crate) status_seq_tx: Option<u64>,
    /// Send a PING.
    pub(crate) ping: bool,
    /// Last time anything arrived here or a keep-alive ping was sent.
    pub(crate) quiet_since: Instant,
    pub(crate) packets_sent: u64,
    pub(crate) packets_lost: u64,
    /// Our address on this path, if the I/O layer told us.
    pub(crate) local: Option<SocketAddr>,
    /// Where the peer is: its source address on this path.
    pub(crate) remote: Option<SocketAddr>,
    /// Address to go back to if a new one fails validation.
    pub(crate) prev_addr: Option<SocketAddr>,
    /// Where to go back to if the preferred address does not answer.
    pub(crate) fallback_addr: Option<SocketAddr>,
    pub(crate) probe: Option<PathProbe>,
    /// What a path in trouble was asked with PATH_CHALLENGEs, and when, oldest first. Several, for
    /// the answer may take longer than the time between two pings.
    pub(crate) asked: Vec<([u8; 8], Instant)>,
    /// PATH_CHALLENGE to send.
    pub(crate) challenge: Option<[u8; 8]>,
    /// PATH_RESPONSE to send.
    pub(crate) response: Option<[u8; 8]>,
}

impl Path {
    /// A path with nothing sent or received on it yet.
    pub(crate) fn new(
        id: u32,
        ids: PathIds,
        recovery: Recovery<AnyController>,
        mtu: usize,
        ecn: bool,
    ) -> Self {
        Self {
            id,
            pn: PnState::new(),
            recovery,
            sent_frames: SentFrames::default(),
            pacer: Pacer::new(),
            pacer_wake: None,
            mtu,
            mtu_search: MtuSearch::default(),
            ecn: EcnState::new(ecn),
            skip_pn_at: 0,
            skipped_pns: VecDeque::new(),
            first_pn_in_gen: Some((0, 0)),
            first_tx_in_gen: Some((0, 0)),
            ids,
            validated: true,
            closing: None,
            health: Health::Good,
            hold: Hold::default(),
            ack_again: false,
            backup: false,
            advertised_backup: false,
            status_seq_tx: None,
            ping: false,
            quiet_since: Instant::ZERO,
            packets_sent: 0,
            packets_lost: 0,
            local: None,
            remote: None,
            prev_addr: None,
            fallback_addr: None,
            probe: None,
            asked: Vec::new(),
            challenge: None,
            response: None,
        }
    }
}
