//! Opening, choosing and closing network paths (RFC 10069).

use super::*;
use crate::failover::{Candidate, Failed, Health, select_path};
use crate::path::{Closing, MtuSearch};

// Error codes of PATH_ABANDON, RFC 10069 section 4.2.
const PATH_UNSTABLE_OR_POOR: u64 = 0x3e76;

/// Spare connection IDs the peer gets for an open path other than the first.
const SPARE_CIDS: u64 = 1;

/// Unanswered PATH_CHALLENGEs remembered for a path in trouble: with a ping a second, enough for
/// round trips of several seconds.
const ASKED_MAX: usize = 8;

/// Why a path operation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathError {
    /// Multipath is not in force: a side did not offer it, or the handshake is not confirmed.
    NotNegotiated,
    /// This side may not open the path: only clients open paths, and a server can forbid new
    /// paths to the address of its handshake.
    Forbidden,
    /// Every path ID both sides allow is in use. One comes free some time after a path closes.
    NoPathId,
    /// The peer has not given us a connection ID for the next path yet.
    NoConnectionId,
    /// No open path has this ID.
    NotFound,
    /// No other usable path would remain. Close the connection instead.
    LastPath,
}

impl std::fmt::Display for PathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotNegotiated => "multipath is not in force",
            Self::Forbidden => "this side may not open the path",
            Self::NoPathId => "no path ID left",
            Self::NoConnectionId => "no connection ID for the path yet",
            Self::NotFound => "no such path",
            Self::LastPath => "no other usable path",
        })
    }
}

impl std::error::Error for PathError {}

/// Where a path is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathState {
    /// Waiting for the peer to answer our challenge.
    Validating,
    /// May carry data.
    Usable,
    /// Did not acknowledge anything for a probe timeout. It is being probed, and other paths
    /// carry the data.
    Suspect,
    /// Does not deliver. It is pinged until it does again.
    Failed,
    /// Abandoned by either side; the last packets are still being received.
    Closing,
}

/// One network path of a connection, as [`Connection::paths`] describes it.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PathInfo {
    /// The path ID; the connection starts on path 0.
    pub id: u32,
    /// Where it is in its life.
    pub state: PathState,
    /// Our address, if the I/O layer named one.
    pub local: Option<SocketAddr>,
    /// The peer's address.
    pub remote: Option<SocketAddr>,
    /// The application marked it as a backup.
    pub backup: bool,
    /// The peer asks us to treat it as a backup.
    pub peer_backup: bool,
    /// Smoothed round-trip time.
    pub rtt: Duration,
    /// Congestion window in bytes.
    pub congestion_window: u64,
    /// Bytes sent and not yet acknowledged or declared lost.
    pub bytes_in_flight: u64,
    /// Datagram size in use.
    pub max_datagram_size: usize,
    /// 1-RTT packets sent, and on path 0 those of the handshake.
    pub packets_sent: u64,
    /// Packets declared lost, path MTU probes included.
    pub packets_lost: u64,
}

/// Multipath frames waiting to be sent.
#[derive(Default)]
pub(crate) struct PendingPaths {
    /// Path ID and error code.
    pub(crate) abandons: BTreeMap<u32, u64>,
    /// Paths whose latest status the peer has not been told.
    pub(super) statuses: BTreeSet<u32>,
    pub(super) max_path_id: bool,
    paths_blocked: bool,
    cids_blocked: BTreeSet<u32>,
}

impl PendingPaths {
    pub(super) fn any(&self) -> bool {
        self.max_path_id
            || self.paths_blocked
            || !self.abandons.is_empty()
            || !self.statuses.is_empty()
            || !self.cids_blocked.is_empty()
    }
}

/// Multipath state that belongs to no single open path.
#[derive(Default)]
pub(crate) struct Lifecycle {
    /// Connection IDs of path IDs that are not open yet.
    pub(crate) unopened: BTreeMap<u32, PathIds>,
    /// Path IDs that are done with. Never used again.
    closed: RangeSet,
    /// Slot of the path that last received a packet.
    rx_slot: usize,
    /// Slot of the path that last received an ack-eliciting packet.
    data_slot: usize,
    /// Server: the peer abandoned the only path; close unless it opens another by then.
    pub(super) no_path_deadline: Option<Instant>,
}

/// The connection IDs of path `id`, unless the path is closing or gone.
pub(super) fn ids_of<'a>(
    paths: &'a mut Paths,
    life: &'a mut Lifecycle,
    id: u32,
) -> Option<&'a mut PathIds> {
    if let Some(slot) = paths.find(id) {
        let p = &mut paths[slot];
        return p.closing.is_none().then_some(&mut p.ids);
    }
    if life.closed.contains(u64::from(id)) {
        return None;
    }
    Some(life.unopened.entry(id).or_insert_with(PathIds::unused))
}

impl Connection {
    /// Open another path (client): from `local` (`None`: wherever the I/O layer sends from) to
    /// `remote` (`None`: the address the connection uses now). It can carry data once
    /// [`Event::PathUsable`] names the ID returned here. A `backup` path is used only while no
    /// other is usable.
    pub fn open_path(
        &mut self,
        now: Instant,
        local: Option<SocketAddr>,
        remote: Option<SocketAddr>,
        backup: bool,
    ) -> Result<u32, PathError> {
        if !self.multipath_active() || !self.confirmed || self.state != State::Established {
            return Err(PathError::NotNegotiated);
        }
        let remote = remote.or(self.paths[self.main].remote);
        if self.side == Side::Server || self.move_forbidden(remote) {
            return Err(PathError::Forbidden);
        }
        let next = self.live_ids().find(|id| self.paths.find(*id).is_none());
        let Some(id) = next else {
            self.pending.paths.paths_blocked = self.max_path_id_peer <= self.max_path_id_local;
            return Err(PathError::NoPathId);
        };
        let ready = |ids: &PathIds| !ids.peer_cids.is_empty();
        if !self.life.unopened.get(&id).is_some_and(ready) {
            self.pending.paths.cids_blocked.insert(id);
            return Err(PathError::NoConnectionId);
        }
        let slot = self.insert_path(id, local, remote, now);
        self.paths[slot].ids.switch_to(0);
        self.start_path_probe(slot, now, 0);
        self.issue_cids();
        if backup {
            self.paths[slot].backup = true;
            self.update_statuses();
        }
        Ok(id)
    }

    /// Stop using path `id`, telling the peer `code`: an application's own, or 0 for no error.
    /// The ID is never used again.
    pub fn abandon_path(&mut self, now: Instant, id: u32, code: u64) -> Result<(), PathError> {
        let slot = self.open_slot(id)?;
        // One that is merely suspect may well be fine, and the next moment will tell.
        let alive = |s| matches!(self.state_of(s), PathState::Usable | PathState::Suspect);
        if !self.others_open(slot).any(alive) {
            return Err(PathError::LastPath);
        }
        self.close_path(slot, now, code);
        Ok(())
    }

    /// Mark path `id` as a backup, used only while no other path is usable, or take the mark
    /// away. The peer is told and should do the same for what it sends.
    pub fn set_path_backup(&mut self, id: u32, backup: bool) -> Result<(), PathError> {
        let slot = self.open_slot(id)?;
        self.paths[slot].backup = backup;
        self.choose_main();
        self.update_statuses();
        Ok(())
    }

    /// Path `id` cannot deliver, as the application or the network stack knows: do not wait to
    /// notice. It is pinged and used again once it works.
    pub fn path_down(&mut self, now: Instant, id: u32) -> Result<(), PathError> {
        let slot = self.open_slot(id)?;
        let p = &self.paths[slot];
        if p.validated && !matches!(p.health, Health::Failed(_)) {
            self.fail_path(slot, now);
        }
        Ok(())
    }

    /// The path that carries everything not tied to one path.
    pub fn selected_path(&self) -> u32 {
        self.paths[self.main].id
    }

    /// Send a PING on path `id`.
    pub fn ping_path(&mut self, id: u32) -> Result<(), PathError> {
        let slot = self.open_slot(id)?;
        self.paths[slot].ping = true;
        Ok(())
    }

    /// The state of path `id`; `None` if it is not open or already gone.
    pub fn path_state(&self, id: u32) -> Option<PathState> {
        Some(self.state_of(self.paths.find(id)?))
    }

    fn state_of(&self, slot: usize) -> PathState {
        let p = &self.paths[slot];
        match p.health {
            _ if p.closing.is_some() => PathState::Closing,
            _ if !p.validated => PathState::Validating,
            Health::Good => PathState::Usable,
            Health::Suspect { .. } => PathState::Suspect,
            Health::Failed(_) => PathState::Failed,
        }
    }

    /// Every path that is open or closing, in no particular order.
    pub fn paths(&self) -> Vec<PathInfo> {
        (self.paths.slots())
            .map(|s| {
                let p = &self.paths[s];
                PathInfo {
                    id: p.id,
                    state: self.state_of(s),
                    local: p.local,
                    remote: p.remote,
                    backup: p.backup,
                    peer_backup: p.ids.peer_backup,
                    rtt: p.recovery.rtt().smoothed(),
                    congestion_window: p.recovery.window(),
                    bytes_in_flight: p.recovery.bytes_in_flight(),
                    max_datagram_size: p.mtu,
                    packets_sent: p.packets_sent,
                    packets_lost: p.packets_lost,
                }
            })
            .collect()
    }

    /// Sending from `local` to `remote` fails: take the paths between them down. Returns false,
    /// and changes nothing, if there is no such path or no other to go on with.
    pub(crate) fn send_failed(
        &mut self,
        now: Instant,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> bool {
        let here = |c: &Self, s: usize| {
            let p = &c.paths[s];
            p.local == Some(local) && p.remote == Some(remote) && p.closing.is_none()
        };
        let hit: Vec<u32> = (self.paths.slots())
            .filter(|&s| here(self, s))
            .map(|s| self.paths[s].id)
            .collect();
        let others = (self.paths.slots())
            .any(|s| !here(self, s) && self.paths[s].closing.is_none() && self.paths[s].validated);
        if hit.is_empty() || !others {
            return false;
        }
        for id in hit {
            let _ = self.path_down(now, id);
        }
        true
    }

    /// Whether the server forbids reaching `to` from a new address (RFC 9000 section 18.2,
    /// RFC 10069 section 2.2): only the address of its handshake can be closed off like that.
    pub(super) fn move_forbidden(&self, to: Option<SocketAddr>) -> bool {
        self.peer
            .as_ref()
            .is_some_and(|p| p.disable_active_migration)
            && (to.is_none() || to == self.handshake_addr)
    }

    fn open_slot(&self, id: u32) -> Result<usize, PathError> {
        if !self.multipath_active() || self.state != State::Established {
            return Err(PathError::NotNegotiated);
        }
        self.paths
            .find(id)
            .filter(|&s| self.paths[s].closing.is_none())
            .ok_or(PathError::NotFound)
    }

    fn others_open(&self, slot: usize) -> impl Iterator<Item = usize> {
        self.paths
            .slots()
            .filter(move |&s| s != slot && self.paths[s].closing.is_none())
    }

    /// Path IDs both sides allow that are not closed yet, lowest first. There are never more
    /// than `max_paths`: our limit rises only when a path has closed.
    fn live_ids(&self) -> impl Iterator<Item = u32> {
        let end = u64::from(self.max_path_id_local.min(self.max_path_id_peer)) + 1;
        let closed = self.life.closed.as_slice();
        let starts = std::iter::once(0).chain(closed.iter().map(|r| r.1));
        let ends = closed.iter().map(|r| r.0).chain(std::iter::once(end));
        starts
            .zip(ends)
            .flat_map(move |(s, e)| s..e.min(end))
            .map(|id| id as u32)
    }

    /// Tell the peer which paths to prefer: as the application marked them, except that while a
    /// path fails the peer should leave it too and join us on the one in use.
    fn update_statuses(&mut self) {
        let failed = |s: usize| self.state_of(s) == PathState::Failed;
        let trouble = self.paths.slots().any(failed);
        let wanted: Vec<_> = (self.paths.slots())
            .filter(|&s| self.paths[s].closing.is_none())
            .map(|s| {
                let avoid = failed(s) && s != self.main;
                let join = trouble && s == self.main;
                (s, avoid || self.paths[s].backup && !join)
            })
            .collect();
        for (s, backup) in wanted {
            let p = &mut self.paths[s];
            if p.advertised_backup != backup {
                p.advertised_backup = backup;
                p.status_seq_tx = Some(p.status_seq_tx.map_or(0, |s| s + 1));
                self.pending.paths.statuses.insert(p.id);
            }
        }
    }

    /// Make path `id` out of the connection IDs kept for it. It has no destination ID yet.
    fn insert_path(
        &mut self,
        id: u32,
        local: Option<SocketAddr>,
        remote: Option<SocketAddr>,
        now: Instant,
    ) -> usize {
        let ids = self.life.unopened.remove(&id);
        let peer_mtu = self.peer.as_ref().map_or(MIN_INITIAL, |p| {
            p.effective_max_udp_payload_size().min(usize::MAX as u64) as usize
        });
        let mtu = self.cfg.max_udp_payload.max(MIN_INITIAL).min(peer_mtu);
        let mut recovery = new_recovery(&self.cfg, self.side, mtu);
        if let Some(p) = &self.peer {
            recovery.set_max_ack_delay(Duration::from_millis(p.effective_max_ack_delay()));
        }
        recovery.set_handshake_confirmed(now);
        let ids = ids.unwrap_or_else(PathIds::unused);
        let mut p = Path::new(id, ids, recovery, mtu, self.cfg.ecn);
        p.validated = false;
        p.first_pn_in_gen = None;
        p.first_tx_in_gen = None;
        p.mtu_search.hi = self.largest_probe();
        p.local = local;
        p.remote = remote;
        p.quiet_since = now;
        self.paths.insert(p)
    }

    /// The slot a 1-RTT packet with destination ID `dcid` belongs to. The second value is true
    /// if the path was made for this packet: call [`Self::settle_new_path`] afterwards.
    #[inline]
    pub(super) fn route(&mut self, dcid: ConnectionId, now: Instant) -> Option<(usize, bool)> {
        if !self.multipath_active() {
            return Some((0, false));
        }
        self.route_by_id(dcid, now)
    }

    #[inline(never)]
    fn route_by_id(&mut self, dcid: ConnectionId, now: Instant) -> Option<(usize, bool)> {
        let ours = |ids: &PathIds| ids.local_cids.iter().any(|c| c.cid == dcid);
        let last = self.life.rx_slot;
        if ours(&self.paths[last].ids) {
            return Some((last, false));
        }
        if let Some(slot) = self.paths.slots().find(|&s| ours(&self.paths[s].ids)) {
            self.life.rx_slot = slot;
            return Some((slot, false));
        }
        if self.side == Side::Client || self.state != State::Established {
            return None;
        }
        // Without a connection ID to answer with the packet is no use yet: the client repeats
        // its challenge.
        let (&id, _) =
            (self.life.unopened.iter()).find(|(_, ids)| ours(ids) && !ids.peer_cids.is_empty())?;
        let remote = self.cur_from.or(self.paths[self.main].remote);
        Some((self.insert_path(id, self.cur_local, remote, now), true))
    }

    /// Keep the path made for a packet if the packet was authentic, and validate it.
    #[inline(never)]
    pub(super) fn settle_new_path(&mut self, slot: usize, now: Instant, len: usize) {
        if self.paths[slot].pn.largest_recv.is_none() {
            if let Some(p) = self.paths.remove(slot) {
                self.life.unopened.insert(p.id, p.ids);
            }
            return;
        }
        self.life.rx_slot = slot;
        if self.paths[slot].closing.is_some() || self.state != State::Established {
            return;
        }
        self.paths[slot].ids.switch_to(0);
        self.start_path_probe(slot, now, len as u64);
        self.life.no_path_deadline = None;
        self.choose_main();
        self.issue_cids();
    }

    /// The peer answered the challenge of `slot` in full: the path can carry data.
    pub(super) fn on_validated(&mut self, slot: usize) {
        if !self.paths[slot].validated {
            self.paths[slot].validated = true;
            self.events
                .push_back(Event::PathUsable(self.paths[slot].id));
            self.choose_main();
            self.update_statuses();
        }
    }

    /// Pick the path to carry the data.
    fn choose_main(&mut self) {
        let paths: Vec<Candidate> = (self.paths.slots())
            .map(|s| {
                let p = &self.paths[s];
                Candidate {
                    id: p.id,
                    state: self.state_of(s),
                    avoid: 2 * u8::from(p.ids.peer_backup) + u8::from(p.backup),
                    srtt: p.recovery.rtt().smoothed(),
                    pto_count: p.recovery.pto_count(),
                }
            })
            .collect();
        let id = select_path(self.paths[self.main].id, &paths);
        self.main = self.paths.find(id).unwrap_or(self.main);
    }

    // ---- failover ---

    /// Whether the path in `slot` may carry data and delivers it.
    pub(super) fn usable(&self, slot: usize) -> bool {
        let p = &self.paths[slot];
        p.validated && p.closing.is_none() && p.health == Health::Good
    }

    fn other_usable(&self, slot: usize) -> bool {
        self.paths.several() && self.paths.slots().any(|s| s != slot && self.usable(s))
    }

    /// Whether packets that arrive on `slot` are acknowledged on the path in use.
    pub(super) fn acks_elsewhere(&self, slot: usize) -> bool {
        let p = &self.paths[slot];
        slot != self.main && p.closing.is_some()
    }

    /// The slot that repeats the ACKs of `slot`: where the peer sends now, or the path in use.
    pub(super) fn ack_carrier(&self, slot: usize) -> usize {
        let data = self.life.data_slot;
        if data != slot && self.paths[data].closing.is_none() {
            data
        } else {
            self.main
        }
    }

    /// An ack-eliciting packet arrived on `slot`. When traffic moves from one path to another,
    /// the last ACKs of the old one may be lost with it, and the peer would send again what we
    /// have: repeat them where it sends now. The same for a path we think does not deliver.
    #[inline(never)]
    pub(super) fn note_arrival(&mut self, slot: usize) {
        let last = std::mem::replace(&mut self.life.data_slot, slot);
        if last != slot && self.paths.slots().any(|s| s == last) {
            self.paths[last].ack_again = true;
        }
        if self.paths[slot].health != Health::Good {
            self.paths[slot].ack_again = true;
        }
    }

    /// When a path that acknowledges nothing counts as silent.
    fn silent_at(&self, slot: usize) -> Option<Instant> {
        let r = &self.paths[slot].recovery;
        r.silence_since().map(|t| t + r.pto_duration())
    }

    /// When a path on trial has missed: it acknowledged nothing, or left a question unanswered. In
    /// the second case it hears us, perhaps, but we do not hear it.
    fn miss_at(&self, slot: usize) -> Option<Instant> {
        let p = &self.paths[slot];
        let asked = p.asked.first().map(|a| a.1 + p.recovery.pto_duration());
        self.silent_at(slot).into_iter().chain(asked).min()
    }

    /// When an open path needs [`Self::on_health_timer`].
    #[inline]
    pub(super) fn health_timer(&self, slot: usize) -> Option<Instant> {
        if !self.paths.several() && self.paths[slot].health == Health::Good {
            return None; // the usual case: one path, nothing to fail over to
        }
        self.next_health_check(slot)
    }

    #[inline(never)]
    fn next_health_check(&self, slot: usize) -> Option<Instant> {
        match self.paths[slot].health {
            Health::Good if self.paths[slot].validated && self.other_usable(slot) => {
                let ping = self.standby_ping_at(slot);
                self.silent_at(slot).into_iter().chain(ping).min()
            }
            Health::Good => None,
            Health::Suspect { until, .. } => Some(until),
            Health::Failed(f) => {
                let trial = f.good_since.map(|t| t + self.paths[slot].hold.time());
                let miss = f.good_since.and_then(|_| self.miss_at(slot));
                [Some(f.next_ping), trial, miss, self.give_up_at(slot, &f)]
                    .into_iter()
                    .flatten()
                    .min()
            }
        }
    }

    /// Whether the connection has carried anything of its own lately. If not, pings on its paths
    /// must not keep it from idling out.
    fn in_use_at(&self, t: Instant) -> bool {
        self.idle.is_zero() || t < self.last_use + self.idle
    }

    /// When to ping a path that stands by (client).
    fn standby_ping_at(&self, slot: usize) -> Option<Instant> {
        let every = self.cfg.path_keep_alive;
        if self.side == Side::Server || every.is_zero() || slot == self.main {
            return None;
        }
        let at = self.paths[slot].quiet_since + every;
        self.in_use_at(at).then_some(at)
    }

    /// A failed path is abandoned after the idle timeout, while there is another.
    fn give_up_at(&self, slot: usize, f: &Failed) -> Option<Instant> {
        let another = !self.idle.is_zero() && self.others_open(slot).next().is_some();
        another.then(|| f.heard + self.idle)
    }

    pub(super) fn on_health_timer(&mut self, slot: usize, now: Instant) {
        if self.health_timer(slot).is_none_or(|t| now < t) {
            return;
        }
        let silent = self.silent_at(slot).is_some_and(|t| now >= t);
        let next_pn = self.paths[slot].pn.next_pn;
        match self.paths[slot].health {
            Health::Good if silent => self.suspect_path(slot, now),
            Health::Good => {
                self.paths[slot].quiet_since = now;
                self.paths[slot].ping = true;
            }
            Health::Suspect { .. } => self.fail_path(slot, now),
            Health::Failed(mut f) => {
                if self.give_up_at(slot, &f).is_some_and(|t| now >= t) {
                    self.close_path(slot, now, PATH_UNSTABLE_OR_POOR);
                    return;
                }
                if let Some(t) = f.good_since {
                    if self.miss_at(slot).is_some_and(|t| now >= t) {
                        f.on_miss(next_pn);
                    } else if now >= t + self.paths[slot].hold.time() {
                        self.restore_path(slot, now);
                        return;
                    }
                }
                if f.ping_due(now) && self.in_use_at(now) {
                    let p = &mut self.paths[slot];
                    p.pn.probe = p.pn.probe.max(1);
                    self.ask(slot, now);
                }
                self.paths[slot].health = Health::Failed(f);
            }
        }
    }

    /// Nothing was acknowledged for a probe timeout: carry on elsewhere and ask the path.
    fn suspect_path(&mut self, slot: usize, now: Instant) {
        let p = &mut self.paths[slot];
        p.health = Health::Suspect {
            mark: p.pn.next_pn,
            until: now + p.recovery.pto_duration() * 2,
            was_main: self.main == slot,
        };
        p.pn.probe = 2;
        self.ask(slot, now);
        self.rescue(slot);
        self.choose_main();
    }

    /// Have the next packet on a path in trouble carry a PATH_CHALLENGE. The answer must come back
    /// on the same path, while the peer may send its ACKs on any other (RFC 10069 section 3).
    fn ask(&mut self, slot: usize, now: Instant) {
        let p = &mut self.paths[slot];
        if p.probe.is_some() {
            return; // its address is being validated: that is the same question
        }
        let mut challenge = [0; 8];
        rand::fill(&mut challenge).expect("system randomness");
        if p.asked.len() == ASKED_MAX {
            p.asked.remove(0);
        }
        p.asked.push((challenge, now));
        p.challenge = Some(challenge);
    }

    /// A PATH_RESPONSE arrived on `slot` that no address validation was waiting for.
    #[inline(never)]
    pub(crate) fn on_asked_answer(&mut self, slot: usize, now: Instant, data: [u8; 8]) {
        let p = &mut self.paths[slot];
        let Some(i) = p.asked.iter().position(|a| a.0 == data) else {
            return;
        };
        // The path may have become slower or faster than it was. ACKs do not tell, if they come
        // on another path.
        let rtt = now.saturating_since(p.asked[i].1);
        p.recovery.on_rtt_measured(rtt);
        // Earlier questions are not waited for any more.
        p.asked.drain(..=i);
        // Whatever was asked was asked since the path went quiet.
        self.on_path_answer(slot, now, u64::MAX);
    }

    /// The path does not deliver.
    fn fail_path(&mut self, slot: usize, now: Instant) {
        let hi = self.largest_probe();
        let p = &mut self.paths[slot];
        let pto = p.recovery.pto_duration();
        p.health = Health::Failed(Failed::new(p.pn.next_pn, now, pto));
        p.hold.on_failed(now);
        // Perhaps only full-size packets are dropped. Start over from what every path carries.
        p.mtu = p.mtu.min(MIN_INITIAL);
        p.recovery.set_max_datagram_size(p.mtu as u64);
        p.mtu_search = MtuSearch {
            hi,
            ..MtuSearch::default()
        };
        self.events.push_back(Event::PathFailed(p.id));
        if self.other_usable(slot) {
            self.rescue(slot);
        }
        self.choose_main();
        self.update_statuses();
    }

    /// The path delivers again.
    fn restore_path(&mut self, slot: usize, now: Instant) {
        let p = &mut self.paths[slot];
        p.health = Health::Good;
        p.hold.on_returned(now);
        self.events.push_back(Event::PathUsable(p.id));
        self.choose_main();
        self.update_statuses();
    }

    /// Queue what is in flight on `slot` again. A late ACK still counts.
    fn rescue(&mut self, slot: usize) {
        for r in self.paths[slot].sent_frames.rescue(2) {
            self.on_rec_lost(slot, 2, r);
        }
    }

    /// An ACK up to packet `newest` of `slot`, or the answer to a PATH_CHALLENGE, arrived on that
    /// path. Only packets sent after the path went quiet prove that it is back: older ones may have
    /// made it before. That another path may have brought the same news already does not matter.
    #[inline(never)]
    pub(super) fn on_path_answer(&mut self, slot: usize, now: Instant, newest: u64) {
        // A closed path stays closed, whatever still comes in on it.
        if self.paths[slot].health == Health::Good || self.paths[slot].closing.is_some() {
            return;
        }
        let p = &mut self.paths[slot];
        let pto = p.recovery.pto_duration();
        match &mut p.health {
            Health::Suspect { mark, was_main, .. } if newest >= *mark => {
                // A false alarm, or a short one.
                if *was_main {
                    self.main = slot;
                }
                p.health = Health::Good;
            }
            Health::Failed(f) if newest >= f.mark => {
                f.on_answer(now, pto);
                // It need not prove itself for long if nothing else works.
                let main = self.main;
                let silent = self.silent_at(main).is_some_and(|t| now >= t);
                if !self.usable(main) || silent {
                    self.restore_path(slot, now);
                }
            }
            _ => {}
        }
    }

    /// The largest datagram worth probing a path for.
    fn largest_probe(&self) -> usize {
        let peer = self.peer.as_ref().map_or(MIN_INITIAL, |p| {
            p.effective_max_udp_payload_size().min(usize::MAX as u64) as usize
        });
        self.cfg.max_mtu.min(peer)
    }

    /// The probe of a new path went unanswered.
    pub(super) fn on_validation_failed(&mut self, slot: usize, now: Instant) {
        self.close_path(slot, now, PATH_UNSTABLE_OR_POOR);
    }

    /// Abandon a path: nothing is sent on it any more, but what still arrives is accepted until
    /// three probe timeouts after the peer has abandoned it too.
    fn close_path(&mut self, slot: usize, now: Instant, code: u64) {
        let keep = self.idle.max(self.largest_pto() * 3);
        let p = &mut self.paths[slot];
        let id = p.id;
        p.closing = Some(Closing {
            drop_at: now + keep,
            peer_done: false,
        });
        p.probe = None;
        p.challenge = None;
        p.asked = Vec::new();
        p.response = None;
        p.ping = false;
        p.pacer_wake = None;
        p.pn.probe = 0;
        // The peer's IDs are retired by the frame itself. The one in use is kept for a
        // CONNECTION_CLOSE, should this have been the only path.
        let tokens = p.ids.peer_cids.drain(..).filter_map(|c| c.token);
        self.retired_peer_tokens.extend(tokens);
        self.retired_peer_tokens.extend(p.ids.dcid_token.take());
        let unacked = p.sent_frames.take_space(2);
        self.pending.new_cids.retain(|(path, _)| *path != id);
        self.pending.retire.retain(|(path, _)| *path != id);
        self.pending.paths.statuses.remove(&id);
        self.pending.paths.cids_blocked.remove(&id);
        self.pending.paths.abandons.insert(id, code);
        if self.probe_reply.as_ref().is_some_and(|r| r.slot == slot) {
            self.probe_reply = None;
        }
        // The other paths carry on with what this one had not delivered. A probe of its MTU is
        // neither of use to them nor known to be lost.
        for r in unacked {
            if !matches!(r, Rec::MtuProbe(_)) {
                self.on_rec_lost(slot, 2, r);
            }
        }
        self.events.push_back(Event::PathClosed(id, code));
        self.choose_main();
        if self.main != slot {
            return;
        }
        match self.side {
            Side::Client => self.close_without_path(now),
            // The client may be about to open another (RFC 10069 section 3.4).
            Side::Server => self.life.no_path_deadline = Some(now + self.largest_pto()),
        }
    }

    pub(super) fn close_without_path(&mut self, now: Instant) {
        self.life.no_path_deadline = None;
        self.close_with(now, NO_ERROR, false, "the only path was abandoned".into());
    }

    /// Forget a closed path. Its ID counts as used, and one more becomes available.
    pub(super) fn drop_path(&mut self, slot: usize) {
        let Some(p) = self.paths.remove(slot) else {
            return;
        };
        self.retired_out
            .extend(p.ids.local_cids.iter().map(|c| c.cid));
        if self.life.rx_slot == slot {
            self.life.rx_slot = self.main;
        }
        if self.life.data_slot == slot {
            self.life.data_slot = self.main;
        }
        self.life.closed.insert_one(u64::from(p.id));
        self.max_path_id_local = self.max_path_id_local.saturating_add(1);
        self.pending.paths.max_path_id = true;
        self.issue_cids();
    }

    /// One connection ID in advance for every path ID that can be opened next.
    pub(super) fn issue_unopened_cids(&mut self) {
        if !self.multipath_active() {
            return;
        }
        let ids: Vec<u32> = self.live_ids().collect();
        for id in ids {
            self.issue_path_cids(id, 1);
        }
    }

    /// How many connection IDs the peer should hold for the open path in `slot`.
    pub(super) fn cids_wanted(&self, slot: usize, limit: u64) -> u64 {
        match self.paths[slot].id {
            0 => limit,
            _ => limit.min(1 + SPARE_CIDS),
        }
    }

    /// Check a path ID from the peer against the limit we gave it.
    pub(super) fn checked_path(&self, id: VarInt) -> Result<u32, Fail> {
        u32::try_from(id.get())
            .ok()
            .filter(|id| *id <= self.max_path_id_local)
            .ok_or((PROTOCOL_VIOLATION, "path ID above the limit"))
    }

    pub(super) fn on_path_abandon(&mut self, now: Instant, id: u32, code: u64) {
        let slot = match self.paths.find(id) {
            Some(slot) => slot,
            None if self.life.closed.contains(u64::from(id)) => return,
            // Given up before we saw anything on it. Packets may still be on their way.
            None => {
                let slot = self.insert_path(id, None, None, now);
                self.paths[slot].closing = Some(Closing {
                    drop_at: now,
                    peer_done: false,
                });
                let p = &mut self.paths[slot];
                let tokens = p.ids.peer_cids.drain(..).filter_map(|c| c.token);
                self.retired_peer_tokens.extend(tokens);
                self.pending.new_cids.retain(|(path, _)| *path != id);
                self.pending.retire.retain(|(path, _)| *path != id);
                self.pending.paths.cids_blocked.remove(&id);
                self.pending.paths.abandons.insert(id, NO_ERROR);
                slot
            }
        };
        let keep = self
            .largest_pto()
            .max(self.paths[slot].recovery.pto_duration())
            * 3;
        if self.paths[slot].closing.is_none() {
            self.close_path(slot, now, code);
            self.pending.paths.abandons.insert(id, NO_ERROR);
        }
        if let Some(c) = self.paths[slot].closing.as_mut()
            && !c.peer_done
        {
            c.peer_done = true;
            c.drop_at = now + keep;
        }
    }

    pub(super) fn on_path_status(&mut self, id: u32, seq: u64, backup: bool) {
        if let Some(ids) = ids_of(&mut self.paths, &mut self.life, id)
            && ids.status_seq_rx.is_none_or(|s| seq > s)
        {
            ids.status_seq_rx = Some(seq);
            ids.peer_backup = backup;
            self.choose_main();
        }
    }

    pub(super) fn on_max_path_id(&mut self, max: u64) -> Result<(), Fail> {
        let initial = (self.peer.as_ref())
            .and_then(|p| p.initial_max_path_id)
            .map_or(0, VarInt::get);
        match u32::try_from(max) {
            Ok(m) if max >= initial => {
                if m > self.max_path_id_peer {
                    self.max_path_id_peer = m;
                    self.issue_cids();
                }
                Ok(())
            }
            _ => Err((PROTOCOL_VIOLATION, "MAX_PATH_ID out of range")),
        }
    }

    pub(super) fn on_path_cids_blocked(&mut self, id: u32, next: u64) -> Result<(), Fail> {
        match ids_of(&mut self.paths, &mut self.life, id) {
            Some(ids) if next > ids.next_cid_seq => Err((
                PROTOCOL_VIOLATION,
                "PATH_CIDS_BLOCKED beyond what was issued",
            )),
            _ => Ok(()),
        }
    }

    /// Write the multipath frames that can go on any path.
    #[inline(never)]
    pub(super) fn fill_lifecycle_frames(
        &mut self,
        w: &mut Writer<'_>,
        end: usize,
        recs: &mut RecList,
    ) -> bool {
        const ROOM: usize = 4 + 8 + 8;
        let mut eliciting = false;
        let v = |n: u64| VarInt::new(n).unwrap_or(VarInt::MAX);
        let room = |w: &Writer<'_>| end.saturating_sub(w.position()) >= ROOM;
        while room(w)
            && let Some((id, code)) = self.pending.paths.abandons.pop_first()
        {
            let f = Frame::PathAbandon {
                path_id: VarInt::from_u32(id),
                error_code: v(code),
            };
            let _ = f.encode(w);
            recs.push(Rec::PathAbandon { id, code });
            eliciting = true;
        }
        while room(w)
            && let Some(id) = self.pending.paths.statuses.pop_first()
        {
            let Some(slot) = self.paths.find(id) else {
                continue;
            };
            let p = &self.paths[slot];
            let Some(seq) = p.status_seq_tx else { continue };
            let (path_id, sequence) = (VarInt::from_u32(id), v(seq));
            let _ = if p.advertised_backup {
                Frame::PathStatusBackup { path_id, sequence }
            } else {
                Frame::PathStatusAvailable { path_id, sequence }
            }
            .encode(w);
            recs.push(Rec::PathStatus { id, seq });
            eliciting = true;
        }
        if self.pending.paths.max_path_id && room(w) {
            self.pending.paths.max_path_id = false;
            let _ = Frame::MaxPathId(VarInt::from_u32(self.max_path_id_local)).encode(w);
            recs.push(Rec::MaxPathId);
            eliciting = true;
        }
        // Hints for the peer's operator; not repeated if lost.
        if self.pending.paths.paths_blocked && room(w) {
            self.pending.paths.paths_blocked = false;
            let _ = Frame::PathsBlocked(VarInt::from_u32(self.max_path_id_peer)).encode(w);
            eliciting = true;
        }
        while room(w)
            && let Some(id) = self.pending.paths.cids_blocked.pop_first()
        {
            let f = Frame::PathCidsBlocked {
                path_id: VarInt::from_u32(id),
                next_sequence: VarInt::ZERO,
            };
            let _ = f.encode(w);
            eliciting = true;
        }
        eliciting
    }

    /// A status frame was lost: repeat it unless a newer one replaced it.
    pub(super) fn on_status_lost(&mut self, id: u32, seq: u64) {
        if let Some(s) = self.paths.find(id)
            && self.paths[s].closing.is_none()
            && self.paths[s].status_seq_tx == Some(seq)
        {
            self.pending.paths.statuses.insert(id);
        }
    }
}
