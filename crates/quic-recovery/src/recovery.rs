use crate::cc::Controller;
use crate::rtt::{GRANULARITY, INITIAL_RTT};
use crate::space::{SentPacket, Space, SpaceState, State};
use crate::{Instant, RttEstimator};
use alloc::vec::Vec;
use core::time::Duration;

/// Loss detection settings.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Config {
    /// Largest UDP payload in use, for the initial window.
    pub max_datagram_size: u64,
    /// RTT before the first sample.
    pub initial_rtt: Duration,
    /// True for the server side, which counts as having validated the peer's address.
    pub is_server: bool,
    /// Peer's max_ack_delay (default 25 ms until transport parameters arrive).
    pub max_ack_delay: Duration,
    /// Reordering threshold in packets, 3 per RFC 9002 section 6.1.1.
    pub packet_threshold: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_datagram_size: 1200,
            initial_rtt: INITIAL_RTT,
            is_server: false,
            max_ack_delay: Duration::from_millis(25),
            packet_threshold: 3,
        }
    }
}

/// What the caller must do after [`Recovery::on_timeout`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TimeoutAction {
    /// Nothing; the timer was stale.
    None,
    /// Packets were declared lost; read them from [`Recovery::lost`] and retransmit.
    LossDetected,
    /// Send `count` ack-eliciting probe packets in `space` (they may exceed the congestion
    /// window), carrying new data or retransmissions, or a PING.
    Probe {
        /// Space to probe in.
        space: Space,
        /// Datagrams to send (1 for the client's anti-deadlock probe, otherwise 2).
        count: u8,
    },
}

/// Loss detection, RTT estimation and congestion control for one connection path.
#[derive(Debug)]
pub struct Recovery<C: Controller> {
    cfg: Config,
    rtt: RttEstimator,
    spaces: [SpaceState; 3],
    pto_count: u32,
    bytes_in_flight: u64,
    cc: C,
    handshake_confirmed: bool,
    handshake_keys: bool,
    address_validated: bool,
    cwnd_limited: bool,
    acked: Vec<SentPacket>,
    lost: Vec<SentPacket>,
    timer: Option<Instant>,
    /// When an ACK last acknowledged something new.
    last_progress: Option<Instant>,
}

impl<C: Controller> Recovery<C> {
    /// New recovery state around controller `cc`.
    pub fn new(cfg: Config, cc: C) -> Self {
        Self {
            rtt: RttEstimator::new(cfg.initial_rtt),
            spaces: Default::default(),
            pto_count: 0,
            bytes_in_flight: 0,
            cc,
            handshake_confirmed: false,
            handshake_keys: false,
            address_validated: cfg.is_server,
            cwnd_limited: false,
            acked: Vec::new(),
            lost: Vec::new(),
            timer: None,
            last_progress: None,
            cfg,
        }
    }

    /// RTT estimator.
    pub fn rtt(&self) -> &RttEstimator {
        &self.rtt
    }
    /// Congestion controller.
    pub fn controller(&self) -> &C {
        &self.cc
    }
    /// Mutable congestion controller (for PMTU changes and tests).
    pub fn controller_mut(&mut self) -> &mut C {
        &mut self.cc
    }
    /// Bytes in flight.
    pub fn bytes_in_flight(&self) -> u64 {
        self.bytes_in_flight
    }
    /// Congestion window.
    pub fn window(&self) -> u64 {
        self.cc.window()
    }
    /// Room left in the congestion window.
    pub fn available(&self) -> u64 {
        self.cc.window().saturating_sub(self.bytes_in_flight)
    }
    /// Consecutive PTOs without an acknowledgement.
    pub fn pto_count(&self) -> u32 {
        self.pto_count
    }
    /// The loss detection timer, if armed. Call [`Self::on_timeout`] when it fires.
    pub fn loss_detection_timer(&self) -> Option<Instant> {
        self.timer
    }
    /// The round-trip time was measured by other means than an ACK, such as a PATH_CHALLENGE.
    pub fn on_rtt_measured(&mut self, rtt: Duration) {
        let max_delay = self.cfg.max_ack_delay;
        self.rtt
            .update(rtt, Duration::ZERO, max_delay, self.handshake_confirmed);
    }

    /// Since when 1-RTT packets have been waiting for an acknowledgement without any progress:
    /// the last time something new was acknowledged, or the time the oldest ack-eliciting packet
    /// still outstanding was sent if that is later. `None` with nothing outstanding. Unlike the
    /// probe timer, sending more does not move it. Path MTU probes do not count: they may be too
    /// large to arrive.
    pub fn silence_since(&self) -> Option<Instant> {
        let s = &self.spaces[Space::Application as usize];
        if s.ack_eliciting_in_flight == 0 {
            return None;
        }
        let oldest = (s.entries.iter())
            .find(|e| e.state == State::Sent && e.pkt.ack_eliciting && !e.pkt.mtu_probe)?
            .pkt
            .time_sent;
        Some(self.last_progress.map_or(oldest, |t| t.max(oldest)))
    }

    /// Packets acknowledged by the last [`Self::on_ack_received`], newest first within each range.
    pub fn acked(&self) -> &[SentPacket] {
        &self.acked
    }
    /// Packets declared lost by the last call that could declare loss.
    pub fn lost(&self) -> &[SentPacket] {
        &self.lost
    }
    /// True if `space` has ack-eliciting packets outstanding.
    pub fn has_ack_eliciting_in_flight(&self, space: Space) -> bool {
        self.spaces[space as usize].ack_eliciting_in_flight > 0
    }
    /// The PTO duration without backoff, including `max_ack_delay`; used for the 3 * PTO
    /// closing and draining periods.
    pub fn pto_duration(&self) -> Duration {
        self.rtt.pto_base() + self.cfg.max_ack_delay
    }

    /// Update the peer's `max_ack_delay` from its transport parameters.
    pub fn set_max_ack_delay(&mut self, d: Duration) {
        self.cfg.max_ack_delay = d;
    }
    /// Tell the controller the datagram size changed.
    pub fn set_max_datagram_size(&mut self, size: u64) {
        self.cfg.max_datagram_size = size;
        self.cc.set_max_datagram_size(size);
    }
    /// Handshake keys exist (affects which space a client probes before validation).
    pub fn set_handshake_keys_available(&mut self, v: bool) {
        self.handshake_keys = v;
    }
    /// The handshake is confirmed: `max_ack_delay` now applies to the Application space and
    /// ACK delays are capped.
    pub fn set_handshake_confirmed(&mut self, now: Instant) {
        self.handshake_confirmed = true;
        self.address_validated = true;
        self.set_timer(now);
    }
    /// The client has received an acknowledgement for a Handshake packet, proving the server
    /// validated its address.
    pub fn on_peer_address_validated(&mut self, now: Instant) {
        self.address_validated = true;
        self.set_timer(now);
    }

    /// Record a packet that was just sent.
    #[allow(clippy::too_many_arguments)]
    pub fn on_packet_sent(
        &mut self,
        space: Space,
        pn: u64,
        now: Instant,
        size: u32,
        ack_eliciting: bool,
        in_flight: bool,
        cookie: u64,
    ) {
        self.record_sent(
            space,
            SentPacket {
                pn,
                time_sent: now,
                size,
                ack_eliciting,
                in_flight,
                mtu_probe: false,
                cookie,
            },
        );
    }

    /// Record a path MTU probe that was just sent. It is tracked like any ack-eliciting packet,
    /// but its loss is no sign of congestion (RFC 9000 section 14.4) and leaves the window alone.
    pub fn on_mtu_probe_sent(
        &mut self,
        space: Space,
        pn: u64,
        now: Instant,
        size: u32,
        cookie: u64,
    ) {
        self.record_sent(
            space,
            SentPacket {
                pn,
                time_sent: now,
                size,
                ack_eliciting: true,
                in_flight: true,
                mtu_probe: true,
                cookie,
            },
        );
    }

    fn record_sent(&mut self, space: Space, pkt: SentPacket) {
        let SentPacket {
            time_sent: now,
            size,
            ack_eliciting,
            in_flight,
            ..
        } = pkt;
        let s = &mut self.spaces[space as usize];
        s.push(pkt);
        if in_flight {
            self.bytes_in_flight += u64::from(size);
            self.cc.on_sent(now, size);
            self.cwnd_limited |= self.bytes_in_flight >= self.cc.window();
        }
        if ack_eliciting {
            s.last_ack_eliciting_sent = Some(now);
            s.ack_eliciting_in_flight += 1;
            self.set_timer(now);
        }
    }

    /// Process an ACK frame. `ranges` are inclusive `(smallest, largest)` pairs from the highest
    /// range down, as `quicst_wire::AckFrame::ranges` yields them. `ecn_ce_increase` is true if
    /// the ECN-CE count grew.
    pub fn on_ack_received<I>(
        &mut self,
        space: Space,
        ranges: I,
        ack_delay: Duration,
        ecn_ce_increase: bool,
        now: Instant,
    ) where
        I: IntoIterator<Item = (u64, u64)>,
    {
        self.on_ack_received_with(space, ranges, ack_delay, ecn_ce_increase, true, now);
    }

    /// Like [`Self::on_ack_received`]. With several network paths an ACK may return over another
    /// path than its packets took; `rtt_sample` is false then. Such an ACK can only raise the
    /// smoothed round-trip time, for probe timeouts must allow for the way ACKs really take. Each
    /// counts as twice the probe timeout at most: it may be a copy of one lost long ago.
    pub fn on_ack_received_with<I>(
        &mut self,
        space: Space,
        ranges: I,
        ack_delay: Duration,
        ecn_ce_increase: bool,
        rtt_sample: bool,
        now: Instant,
    ) where
        I: IntoIterator<Item = (u64, u64)>,
    {
        self.acked.clear();
        self.lost.clear();
        let mut ranges = ranges.into_iter().peekable();
        let Some(&(_, largest)) = ranges.peek() else {
            return;
        };
        let si = space as usize;
        self.spaces[si].largest_acked = Some(
            self.spaces[si]
                .largest_acked
                .map_or(largest, |l| l.max(largest)),
        );

        // RTT sample only if the largest acknowledged packet is newly acknowledged and ack-eliciting.
        if let Some(i) = self.spaces[si].index_of(largest) {
            let e = self.spaces[si].entries[i];
            if e.state == State::Sent && e.pkt.ack_eliciting {
                let mut latest = now.saturating_since(e.pkt.time_sent);
                if !rtt_sample {
                    latest = latest.min(self.pto_duration() * 2);
                }
                if rtt_sample || latest > self.rtt.smoothed() {
                    self.rtt.update(
                        latest,
                        ack_delay,
                        self.cfg.max_ack_delay,
                        self.handshake_confirmed,
                    );
                }
            }
        }

        let mut largest_acked_sent = None;
        for (small, large) in ranges {
            let s = &mut self.spaces[si];
            let mut i = s.entries.partition_point(|e| e.pkt.pn < small);
            while let Some(e) = s.entries.get_mut(i) {
                if e.pkt.pn > large {
                    break;
                }
                if e.state == State::Sent {
                    e.state = State::Acked;
                    let pkt = e.pkt;
                    if pkt.ack_eliciting {
                        s.ack_eliciting_in_flight -= 1;
                    }
                    if pkt.in_flight {
                        self.bytes_in_flight -= u64::from(pkt.size);
                        self.cc.on_acked(now, &pkt, &self.rtt, self.cwnd_limited);
                    }
                    largest_acked_sent = Some(
                        largest_acked_sent.map_or(pkt.time_sent, |t: Instant| t.max(pkt.time_sent)),
                    );
                    self.acked.push(pkt);
                }
                i += 1;
            }
        }
        self.cwnd_limited = false;

        if ecn_ce_increase && let Some(t) = largest_acked_sent {
            self.cc.on_ecn_ce(now, t);
        }
        if self.acked.is_empty() {
            return;
        }
        self.last_progress = Some(now);
        if space == Space::Handshake && !self.cfg.is_server {
            self.address_validated = true;
        }
        self.detect_lost(space, now);
        if self.address_validated {
            self.pto_count = 0;
        }
        self.spaces[si].trim();
        self.set_timer(now);
    }

    /// The loss detection timer fired.
    pub fn on_timeout(&mut self, now: Instant) -> TimeoutAction {
        self.acked.clear();
        self.lost.clear();
        if self.timer.is_none_or(|t| now < t) {
            return TimeoutAction::None;
        }
        if let Some((_, space)) = self.earliest_loss_time() {
            self.detect_lost(space, now);
            self.spaces[space as usize].trim();
            self.set_timer(now);
            return TimeoutAction::LossDetected;
        }
        let any = Space::ALL
            .iter()
            .any(|s| self.has_ack_eliciting_in_flight(*s));
        let action = if !any {
            // Client with nothing in flight before the server validated it: anti-deadlock probe.
            let space = if self.handshake_keys {
                Space::Handshake
            } else {
                Space::Initial
            };
            TimeoutAction::Probe { space, count: 1 }
        } else {
            let (_, space) = self
                .pto_time_and_space(now)
                .expect("something is in flight");
            TimeoutAction::Probe { space, count: 2 }
        };
        self.pto_count += 1;
        self.set_timer(now);
        action
    }

    /// The peer is reached over a different path (RFC 9000 section 9.4): the RTT estimate and
    /// congestion state of the old path say nothing about it. Packets still in flight stay
    /// accounted for until they are acknowledged or lost.
    pub fn on_path_change(&mut self, now: Instant) {
        self.rtt = RttEstimator::new(self.cfg.initial_rtt);
        self.cc.reset();
        self.pto_count = 0;
        self.set_timer(now);
    }

    /// Stop tracking `space` because its keys were discarded: its packets no longer count
    /// toward bytes in flight and the PTO backoff resets.
    pub fn discard_space(&mut self, space: Space, now: Instant) {
        let s = &mut self.spaces[space as usize];
        for e in s.entries.drain(..) {
            if e.state == State::Sent && e.pkt.in_flight {
                self.bytes_in_flight -= u64::from(e.pkt.size);
            }
        }
        s.loss_time = None;
        s.ack_eliciting_in_flight = 0;
        s.last_ack_eliciting_sent = None;
        s.largest_acked = None;
        self.pto_count = 0;
        self.set_timer(now);
    }

    fn earliest_loss_time(&self) -> Option<(Instant, Space)> {
        Space::ALL
            .iter()
            .filter_map(|&sp| self.spaces[sp as usize].loss_time.map(|t| (t, sp)))
            .min_by_key(|(t, _)| *t)
    }

    fn pto_time_and_space(&self, now: Instant) -> Option<(Instant, Space)> {
        let backoff = 1u32.checked_shl(self.pto_count).unwrap_or(u32::MAX);
        let mut duration = self.rtt.pto_base().saturating_mul(backoff);
        if !Space::ALL
            .iter()
            .any(|s| self.has_ack_eliciting_in_flight(*s))
        {
            let space = if self.handshake_keys {
                Space::Handshake
            } else {
                Space::Initial
            };
            return Some((now + duration, space));
        }
        let mut best: Option<(Instant, Space)> = None;
        for sp in Space::ALL {
            let s = &self.spaces[sp as usize];
            if s.ack_eliciting_in_flight == 0 {
                continue;
            }
            if sp == Space::Application {
                // Application PTO is not armed until the handshake is confirmed.
                if !self.handshake_confirmed {
                    return best;
                }
                duration += self.cfg.max_ack_delay.saturating_mul(backoff);
            }
            let t = s.last_ack_eliciting_sent.unwrap_or(now) + duration;
            if best.is_none_or(|(b, _)| t < b) {
                best = Some((t, sp));
            }
        }
        best
    }

    fn set_timer(&mut self, now: Instant) {
        if let Some((t, _)) = self.earliest_loss_time() {
            self.timer = Some(t);
            return;
        }
        let any = Space::ALL
            .iter()
            .any(|s| self.has_ack_eliciting_in_flight(*s));
        if !any && self.address_validated {
            self.timer = None;
            return;
        }
        self.timer = self.pto_time_and_space(now).map(|(t, _)| t);
    }

    fn detect_lost(&mut self, space: Space, now: Instant) {
        let si = space as usize;
        self.spaces[si].loss_time = None;
        let Some(largest_acked) = self.spaces[si].largest_acked else {
            return;
        };
        let loss_delay = self.rtt.loss_delay();
        let lost_send_time = now - loss_delay;
        let threshold = self.cfg.packet_threshold;

        let first_new = self.lost.len();
        let mut newest_lost_in_flight: Option<Instant> = None;
        let mut min_new_pn = u64::MAX;
        let s = &mut self.spaces[si];
        for e in s.entries.iter_mut() {
            if e.pkt.pn >= largest_acked {
                break;
            }
            if e.state != State::Sent {
                continue;
            }
            if e.pkt.time_sent <= lost_send_time || largest_acked >= e.pkt.pn + threshold {
                e.state = State::Lost;
                if e.pkt.ack_eliciting {
                    s.ack_eliciting_in_flight -= 1;
                }
                if e.pkt.in_flight {
                    self.bytes_in_flight -= u64::from(e.pkt.size);
                    if !e.pkt.mtu_probe {
                        newest_lost_in_flight = Some(
                            newest_lost_in_flight
                                .map_or(e.pkt.time_sent, |t| t.max(e.pkt.time_sent)),
                        );
                    }
                }
                min_new_pn = min_new_pn.min(e.pkt.pn);
                self.lost.push(e.pkt);
            } else {
                let t = e.pkt.time_sent + loss_delay;
                s.loss_time = Some(s.loss_time.map_or(t, |x| x.min(t)));
            }
        }
        if self.lost.len() == first_new {
            return;
        }
        if let Some(sent) = newest_lost_in_flight {
            let persistent = self.persistent_congestion(si, min_new_pn);
            self.cc.on_loss(now, sent, persistent);
        }
    }

    /// RFC 9002 section 7.6: a run of lost ack-eliciting packets spanning more than
    /// `3 * PTO` with no acknowledged packet sent between them.
    fn persistent_congestion(&self, si: usize, min_new_pn: u64) -> bool {
        if !self.rtt.has_sample() {
            return false;
        }
        let duration = (self.rtt.pto_base() + self.cfg.max_ack_delay) * 3;
        let mut run_start: Option<Instant> = None;
        for e in &self.spaces[si].entries {
            match e.state {
                State::Acked => run_start = None,
                State::Lost if e.pkt.ack_eliciting && !e.pkt.mtu_probe => {
                    let start = *run_start.get_or_insert(e.pkt.time_sent);
                    if e.pkt.pn >= min_new_pn && e.pkt.time_sent.saturating_since(start) >= duration
                    {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }
}

const _: () = {
    // The granularity is part of the PTO and loss delay formulas.
    assert!(GRANULARITY.as_millis() == 1);
};
