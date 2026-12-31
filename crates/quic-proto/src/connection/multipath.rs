//! Opening, choosing and closing network paths (RFC 10069).

use super::*;
use crate::path::Closing;

// Error codes of PATH_ABANDON, RFC 10069 section 4.2.
const PATH_UNSTABLE_OR_POOR: u64 = 0x3e76;

/// Spare connection IDs the peer gets for an open path other than the first.
const SPARE_CIDS: u64 = 1;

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
    /// Abandoned by either side; the last packets are still being received.
    Closing,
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
            self.set_backup(slot, true);
        }
        Ok(id)
    }

    /// Stop using path `id`, telling the peer `code`: an application's own, or 0 for no error.
    /// The ID is never used again.
    pub fn abandon_path(&mut self, now: Instant, id: u32, code: u64) -> Result<(), PathError> {
        let slot = self.open_slot(id)?;
        if !self.others_open(slot).any(|p| self.paths[p].validated) {
            return Err(PathError::LastPath);
        }
        self.close_path(slot, now, code);
        Ok(())
    }

    /// Mark path `id` as a backup, used only while no other path is usable, or take the mark
    /// away. The peer is told and should do the same for what it sends.
    pub fn set_path_backup(&mut self, id: u32, backup: bool) -> Result<(), PathError> {
        let slot = self.open_slot(id)?;
        if self.paths[slot].backup != backup {
            self.set_backup(slot, backup);
        }
        Ok(())
    }

    /// Send a PING on path `id`.
    pub fn ping_path(&mut self, id: u32) -> Result<(), PathError> {
        let slot = self.open_slot(id)?;
        self.paths[slot].ping = true;
        Ok(())
    }

    /// The state of path `id`; `None` if it is not open or already gone.
    pub fn path_state(&self, id: u32) -> Option<PathState> {
        let p = &self.paths[self.paths.find(id)?];
        Some(match (&p.closing, p.validated) {
            (Some(_), _) => PathState::Closing,
            (None, true) => PathState::Usable,
            (None, false) => PathState::Validating,
        })
    }

    /// The peer's address on path `id`.
    pub fn path_remote(&self, id: u32) -> Option<SocketAddr> {
        self.paths[self.paths.find(id)?].remote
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

    fn set_backup(&mut self, slot: usize, backup: bool) {
        let p = &mut self.paths[slot];
        p.backup = backup;
        p.status_seq_tx = Some(p.status_seq_tx.map_or(0, |s| s + 1));
        self.pending.paths.statuses.insert(p.id);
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
        p.mtu_search.hi = self.cfg.max_mtu.min(peer_mtu);
        p.local = local;
        p.remote = remote;
        self.paths.insert(p)
    }

    /// The slot a 1-RTT packet with destination ID `dcid` belongs to. The second value is true
    /// if the path was made for this packet: call [`Self::settle_new_path`] afterwards.
    pub(super) fn route(&mut self, dcid: ConnectionId, now: Instant) -> Option<(usize, bool)> {
        if !self.multipath_active() {
            return Some((0, false));
        }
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
        }
    }

    /// If the path that carries the data has closed, pick another.
    fn choose_main(&mut self) {
        if self.paths[self.main].closing.is_none() {
            return;
        }
        let best = self.others_open(self.main).min_by_key(|&s| {
            let p = &self.paths[s];
            let backup = p.backup || p.ids.peer_backup;
            (!p.validated, backup, p.recovery.rtt().smoothed())
        });
        if let Some(s) = best {
            self.main = s;
        }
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
        if self.probe_reply.is_some_and(|r| r.slot == slot) {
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
            let _ = if p.backup {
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
