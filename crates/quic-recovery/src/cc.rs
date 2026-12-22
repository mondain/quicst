use crate::{Instant, RttEstimator, SentPacket};

/// A congestion controller. Loss detection owns the bookkeeping and calls these hooks.
pub trait Controller {
    /// Bytes the controller currently allows in flight.
    fn window(&self) -> u64;
    /// A packet counted against the window was sent.
    fn on_sent(&mut self, now: Instant, bytes: u32);
    /// An in-flight packet was acknowledged. `cwnd_limited` is false when the sender was
    /// application-limited and the window should not grow.
    fn on_acked(&mut self, now: Instant, pkt: &SentPacket, rtt: &RttEstimator, cwnd_limited: bool);
    /// Packets were declared lost. `largest_lost_sent` is the send time of the newest of them.
    /// `persistent` is true if they form persistent congestion (RFC 9002 section 7.6).
    fn on_loss(&mut self, now: Instant, largest_lost_sent: Instant, persistent: bool);
    /// The peer reported new ECN-CE marks; a congestion signal without loss.
    fn on_ecn_ce(&mut self, now: Instant, largest_acked_sent: Instant);
    /// The maximum datagram size changed (PMTU discovery).
    fn set_max_datagram_size(&mut self, size: u64);
    /// The path changed (RFC 9000 section 9.4): forget what was learned about the old one and
    /// start again from the initial window.
    fn reset(&mut self);
    /// Pacing rate in bytes per second, if the controller wants a specific one. `None`
    /// means the caller paces from window and RTT.
    fn pacing_rate(&self, _rtt: &RttEstimator) -> Option<u64> {
        None
    }
}

/// NewReno, RFC 9002 section 7.
#[derive(Debug, Clone)]
pub struct NewReno {
    mds: u64,
    cwnd: u64,
    ssthresh: u64,
    recovery_start: Option<Instant>,
}

impl NewReno {
    /// With the RFC 9002 section 7.2 initial window for datagrams of `max_datagram_size`.
    pub fn new(max_datagram_size: u64) -> Self {
        Self {
            mds: max_datagram_size,
            cwnd: (10 * max_datagram_size).min((2 * max_datagram_size).max(14_720)),
            ssthresh: u64::MAX,
            recovery_start: None,
        }
    }

    fn min_window(&self) -> u64 {
        2 * self.mds
    }

    /// Slow start threshold.
    pub fn ssthresh(&self) -> u64 {
        self.ssthresh
    }

    fn in_recovery(&self, sent: Instant) -> bool {
        self.recovery_start.is_some_and(|start| sent <= start)
    }

    fn congestion_event(&mut self, now: Instant, sent: Instant) {
        if self.in_recovery(sent) {
            return;
        }
        self.recovery_start = Some(now);
        self.cwnd = (self.cwnd / 2).max(self.min_window());
        self.ssthresh = self.cwnd;
    }
}

impl Controller for NewReno {
    fn reset(&mut self) {
        *self = Self::new(self.mds);
    }

    fn window(&self) -> u64 {
        self.cwnd
    }

    fn on_sent(&mut self, _now: Instant, _bytes: u32) {}

    fn on_acked(
        &mut self,
        _now: Instant,
        pkt: &SentPacket,
        _rtt: &RttEstimator,
        cwnd_limited: bool,
    ) {
        if self.in_recovery(pkt.time_sent) || !cwnd_limited {
            return;
        }
        let size = u64::from(pkt.size);
        if self.cwnd < self.ssthresh {
            self.cwnd += size;
        } else {
            self.cwnd += (self.mds * size / self.cwnd).max(1);
        }
    }

    fn on_loss(&mut self, now: Instant, largest_lost_sent: Instant, persistent: bool) {
        self.congestion_event(now, largest_lost_sent);
        if persistent {
            self.cwnd = self.min_window();
            self.recovery_start = None;
        }
    }

    fn on_ecn_ce(&mut self, now: Instant, largest_acked_sent: Instant) {
        self.congestion_event(now, largest_acked_sent);
    }

    fn set_max_datagram_size(&mut self, size: u64) {
        self.mds = size;
        self.cwnd = self.cwnd.max(self.min_window());
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn reset_returns_to_the_initial_window() {
        use super::*;
        let mut c = NewReno::new(1200);
        let initial = c.window();
        c.on_loss(Instant::from_micros(10), Instant::from_micros(5), false);
        assert!(c.window() < initial);
        c.reset();
        assert_eq!(c.window(), initial);
        assert_eq!(c.ssthresh(), u64::MAX);
    }

    use super::*;
    use core::time::Duration;

    fn pkt(pn: u64, sent_us: u64) -> SentPacket {
        SentPacket {
            pn,
            time_sent: Instant::from_micros(sent_us),
            size: 1200,
            ack_eliciting: true,
            in_flight: true,
            mtu_probe: false,
            cookie: 0,
        }
    }

    #[test]
    fn initial_window_follows_rfc9002() {
        assert_eq!(NewReno::new(1200).window(), 12_000);
        assert_eq!(NewReno::new(1452).window(), 14_520);
        assert_eq!(NewReno::new(9000).window(), 18_000); // max(2 * 9000, 14720) wins over 10 * 9000
    }

    #[test]
    fn slow_start_adds_acked_bytes_and_loss_halves_once_per_round() {
        let rtt = RttEstimator::new(Duration::from_millis(50));
        let mut cc = NewReno::new(1200);
        let start = cc.window();
        cc.on_acked(Instant::from_micros(10), &pkt(1, 0), &rtt, true);
        assert_eq!(cc.window(), start + 1200);

        cc.on_loss(Instant::from_micros(100), Instant::from_micros(50), false);
        let after = cc.window();
        assert_eq!(after, (start + 1200) / 2);
        // A second loss of a packet sent before the recovery started does not halve again.
        cc.on_loss(Instant::from_micros(110), Instant::from_micros(60), false);
        assert_eq!(cc.window(), after);
        // Acks of packets sent before recovery began do not grow the window.
        cc.on_acked(Instant::from_micros(120), &pkt(2, 70), &rtt, true);
        assert_eq!(cc.window(), after);
        // After recovery, congestion avoidance adds about one datagram per window.
        let before = cc.window();
        for i in 0..(before / 1200) {
            cc.on_acked(Instant::from_micros(300 + i), &pkt(10 + i, 200), &rtt, true);
        }
        let grown = cc.window() - before;
        assert!((900..=1300).contains(&grown), "grew {grown}");
    }

    #[test]
    fn application_limited_senders_do_not_grow() {
        let rtt = RttEstimator::default();
        let mut cc = NewReno::new(1200);
        let w = cc.window();
        cc.on_acked(Instant::from_micros(10), &pkt(1, 0), &rtt, false);
        assert_eq!(cc.window(), w);
    }

    #[test]
    fn persistent_congestion_collapses_to_the_minimum_window() {
        let mut cc = NewReno::new(1200);
        cc.on_loss(Instant::from_micros(1000), Instant::from_micros(900), true);
        assert_eq!(cc.window(), 2400);
        // Recovery state was cleared, so slow start restarts below ssthresh.
        let rtt = RttEstimator::default();
        cc.on_acked(Instant::from_micros(2000), &pkt(5, 1500), &rtt, true);
        assert_eq!(cc.window(), 3600);
    }

    #[test]
    fn never_drops_below_two_datagrams() {
        let mut cc = NewReno::new(1200);
        for i in 0..20u64 {
            cc.on_loss(
                Instant::from_micros(1000 * (i + 1)),
                Instant::from_micros(1000 * (i + 1) - 1),
                false,
            );
        }
        assert_eq!(cc.window(), 2400);
    }
}
