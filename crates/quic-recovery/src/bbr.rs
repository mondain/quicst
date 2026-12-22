//! A compact BBR (v1 state machine): Startup, Drain, ProbeBW, ProbeRTT.
//!
//! The bandwidth estimate is the windowed maximum of the acknowledgement rate over about a
//! round trip, not per-packet delivery-rate samples, because the loss-detection hooks do not
//! carry delivery state. That makes it a little noisier than the full algorithm; the model
//! (bandwidth times minimum RTT, paced, with a window of two BDP) is the same.

use crate::cc::Controller;
use crate::{Instant, RttEstimator, SentPacket};
use core::time::Duration;

/// Gain that doubles the rate each round: 2 / ln 2, as a fraction of 1000.
const STARTUP_GAIN: u64 = 2885;
const DRAIN_GAIN: u64 = 1000 * 1000 / 2885;
const CYCLE: [u64; 8] = [1250, 750, 1000, 1000, 1000, 1000, 1000, 1000];
/// Rounds of bandwidth samples kept.
const BW_WINDOW_ROUNDS: u64 = 10;
const MIN_RTT_EXPIRY: Duration = Duration::from_secs(10);
const PROBE_RTT_TIME: Duration = Duration::from_millis(200);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

/// BBR congestion control.
#[derive(Debug, Clone)]
pub struct Bbr {
    mds: u64,
    initial: u64,
    mode: Mode,
    /// Best recent bandwidth, bytes per second, and the round it was seen in.
    bw: u64,
    bw_round: u64,
    prev_bw: u64,
    /// Rounds so far, advanced about once per minimum RTT.
    round: u64,
    round_start: Instant,
    /// Acknowledged bytes in the current sampling interval.
    acked_in_round: u64,
    full_bw: u64,
    full_bw_count: u32,
    cycle_idx: usize,
    cycle_start: Instant,
    drain_until: Instant,
    min_rtt: Duration,
    min_rtt_stamp: Instant,
    probe_rtt_until: Option<Instant>,
    cwnd: u64,
    in_recovery_until: Option<Instant>,
    /// Ack aggregation: bytes acked beyond what the bandwidth estimate predicts, over the
    /// current epoch, and the best of this and the previous round.
    ack_epoch_start: Instant,
    ack_epoch_bytes: u64,
    extra_cur: u64,
    extra_prev: u64,
}

impl Bbr {
    /// With the RFC 9002 initial window.
    pub fn new(max_datagram_size: u64) -> Self {
        let initial = (10 * max_datagram_size).min((2 * max_datagram_size).max(14_720));
        Self {
            mds: max_datagram_size,
            initial,
            mode: Mode::Startup,
            bw: 0,
            bw_round: 0,
            prev_bw: 0,
            round: 0,
            round_start: Instant::ZERO,
            acked_in_round: 0,
            full_bw: 0,
            full_bw_count: 0,
            cycle_idx: 0,
            cycle_start: Instant::ZERO,
            drain_until: Instant::ZERO,
            min_rtt: Duration::MAX,
            min_rtt_stamp: Instant::ZERO,
            probe_rtt_until: None,
            cwnd: initial,
            in_recovery_until: None,
            ack_epoch_start: Instant::ZERO,
            ack_epoch_bytes: 0,
            extra_cur: 0,
            extra_prev: 0,
        }
    }

    fn min_window(&self) -> u64 {
        4 * self.mds
    }

    fn rtt_or(&self, rtt: &RttEstimator) -> Duration {
        if self.min_rtt == Duration::MAX {
            rtt.smoothed()
        } else {
            self.min_rtt
        }
    }

    fn bdp(&self, gain_milli: u64, rtt: Duration) -> u64 {
        let us = rtt.as_micros().min(u128::from(u64::MAX));
        (u128::from(self.bw) * us * u128::from(gain_milli) / 1_000_000 / 1000)
            .min(u128::from(u64::MAX / 4)) as u64
    }

    /// About a millisecond of data at the estimated rate, so a path with a tiny RTT still
    /// keeps enough in flight to cover scheduling and ACK batching (the BBR send quantum).
    fn send_quantum(&self) -> u64 {
        (self.bw / 1000).clamp(2 * self.mds, 64 * 1024)
    }

    fn pacing_gain(&self) -> u64 {
        match self.mode {
            Mode::Startup => STARTUP_GAIN,
            Mode::Drain => DRAIN_GAIN,
            Mode::ProbeBw => CYCLE[self.cycle_idx],
            Mode::ProbeRtt => 1000,
        }
    }

    fn end_round(&mut self, now: Instant, rtt: Duration) {
        let elapsed = now.saturating_since(self.round_start);
        if elapsed.is_zero() {
            return;
        }
        let rate = (u128::from(self.acked_in_round) * 1_000_000 / elapsed.as_micros().max(1))
            .min(u128::from(u64::MAX)) as u64;
        self.round += 1;
        self.round_start = now;
        self.acked_in_round = 0;
        if rate >= self.bw || self.round - self.bw_round > BW_WINDOW_ROUNDS {
            self.bw = rate;
            self.bw_round = self.round;
        }
        if self.mode == Mode::Startup {
            if self.bw >= self.full_bw * 5 / 4 {
                self.full_bw = self.bw;
                self.full_bw_count = 0;
            } else {
                self.full_bw_count += 1;
                if self.full_bw_count >= 3 {
                    self.mode = Mode::Drain;
                    self.drain_until = now + rtt;
                }
            }
        }
        self.prev_bw = self.bw;
        self.extra_prev = self.extra_cur;
        self.extra_cur = 0;
    }
}

impl Controller for Bbr {
    fn reset(&mut self) {
        *self = Self::new(self.mds);
    }

    fn window(&self) -> u64 {
        self.cwnd
    }

    fn on_sent(&mut self, _now: Instant, _bytes: u32) {}

    fn on_acked(
        &mut self,
        now: Instant,
        pkt: &SentPacket,
        rtt: &RttEstimator,
        _cwnd_limited: bool,
    ) {
        // Minimum RTT with expiry, which also triggers ProbeRTT.
        if rtt.has_sample() {
            let m = rtt.min();
            let expired = now.saturating_since(self.min_rtt_stamp) > MIN_RTT_EXPIRY;
            if m <= self.min_rtt || expired {
                if m <= self.min_rtt || self.mode == Mode::ProbeRtt {
                    self.min_rtt_stamp = now;
                }
                self.min_rtt = m.min(self.min_rtt).max(Duration::from_micros(1));
                if expired && self.mode != Mode::ProbeRtt {
                    self.mode = Mode::ProbeRtt;
                    self.probe_rtt_until = Some(now + PROBE_RTT_TIME + self.min_rtt);
                }
            }
        }
        self.acked_in_round += u64::from(pkt.size);
        // Ack aggregation: acknowledgements that arrive in bursts look like a lower rate than
        // the path delivers, and a window of two BDP would then starve the sender.
        {
            let dt = now.saturating_since(self.ack_epoch_start).as_micros();
            let expected = (u128::from(self.bw) * dt / 1_000_000).min(u128::from(u64::MAX)) as u64;
            if self.ack_epoch_bytes <= expected {
                self.ack_epoch_bytes = 0;
                self.ack_epoch_start = now;
            }
            self.ack_epoch_bytes += u64::from(pkt.size);
            let expected = if self.ack_epoch_bytes == u64::from(pkt.size) {
                0
            } else {
                expected
            };
            let extra = self.ack_epoch_bytes.saturating_sub(expected).min(4 << 20);
            self.extra_cur = self.extra_cur.max(extra);
        }
        let rt = self.rtt_or(rtt);
        if self.round_start == Instant::ZERO {
            self.round_start = now;
        }
        if now.saturating_since(self.round_start) >= rt.max(Duration::from_millis(1)) {
            self.end_round(now, rt);
        }
        match self.mode {
            Mode::Drain if now >= self.drain_until => {
                self.mode = Mode::ProbeBw;
                self.cycle_idx = 2;
                self.cycle_start = now;
            }
            Mode::ProbeBw if now.saturating_since(self.cycle_start) >= rt => {
                self.cycle_idx = (self.cycle_idx + 1) % CYCLE.len();
                self.cycle_start = now;
            }
            Mode::ProbeRtt if self.probe_rtt_until.is_some_and(|t| now >= t) => {
                self.probe_rtt_until = None;
                self.min_rtt_stamp = now;
                self.mode = if self.full_bw_count >= 3 {
                    Mode::ProbeBw
                } else {
                    Mode::Startup
                };
                self.cycle_idx = 2;
                self.cycle_start = now;
            }
            _ => {}
        }
        // Window: gain times BDP, never below four datagrams; before a bandwidth sample
        // exists, grow like slow start.
        self.cwnd = if self.bw == 0 {
            self.cwnd + u64::from(pkt.size)
        } else if self.mode == Mode::ProbeRtt {
            self.min_window()
        } else {
            let gain = if self.mode == Mode::Startup {
                STARTUP_GAIN
            } else {
                2000
            };
            self.bdp(gain, rt)
                .saturating_add(3 * self.send_quantum())
                .saturating_add(self.extra_cur.max(self.extra_prev))
                .max(self.min_window())
                .max(self.initial.min(self.cwnd))
        };
        if let Some(until) = self.in_recovery_until
            && now >= until
        {
            self.in_recovery_until = None;
        }
    }

    fn on_loss(&mut self, now: Instant, largest_lost_sent: Instant, persistent: bool) {
        // BBR does not treat isolated loss as a congestion signal; it keeps its model.
        if persistent {
            self.cwnd = self.min_window();
            self.mode = Mode::Startup;
            self.bw = 0;
            self.full_bw = 0;
            self.full_bw_count = 0;
        } else if self.bw == 0 && self.in_recovery_until.is_none_or(|t| largest_lost_sent > t) {
            // No model yet: behave like a conservative window-based sender.
            self.cwnd = (self.cwnd / 2).max(self.min_window());
            self.in_recovery_until = Some(now);
        }
    }

    fn on_ecn_ce(&mut self, _now: Instant, _largest_acked_sent: Instant) {}

    fn set_max_datagram_size(&mut self, size: u64) {
        self.mds = size;
        self.cwnd = self.cwnd.max(self.min_window());
    }

    fn pacing_rate(&self, rtt: &RttEstimator) -> Option<u64> {
        if self.bw == 0 {
            // Until a bandwidth sample exists, pace the initial window over one RTT.
            let us = rtt.smoothed().as_micros().max(1) as u64;
            return Some((self.cwnd.saturating_mul(1_000_000) / us).saturating_mul(2));
        }
        Some(
            (u128::from(self.bw) * u128::from(self.pacing_gain()) / 1000).min(u128::from(u64::MAX))
                as u64,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkt(sent_us: u64) -> SentPacket {
        SentPacket {
            pn: 0,
            time_sent: Instant::from_micros(sent_us),
            size: 1200,
            ack_eliciting: true,
            in_flight: true,
            mtu_probe: false,
            cookie: 0,
        }
    }

    fn rtt(ms: u64) -> RttEstimator {
        let mut r = RttEstimator::new(Duration::from_millis(ms));
        r.update(
            Duration::from_millis(ms),
            Duration::ZERO,
            Duration::ZERO,
            true,
        );
        r
    }

    /// Acks arrive at `rate` bytes/s for `secs` seconds; the window should settle near 2 BDP
    /// and the pacing rate near the link rate.
    #[test]
    fn converges_to_the_delivery_rate() {
        let r = rtt(40);
        let mut c = Bbr::new(1200);
        let rate = 12_500_000u64; // 100 Mbit/s
        let gap_us = 1200 * 1_000_000 / rate;
        let mut now = 1_000u64;
        for _ in 0..(3 * 1_000_000 / gap_us) {
            now += gap_us;
            c.on_acked(Instant::from_micros(now), &pkt(0), &r, true);
        }
        let bdp = rate * 40 / 1000;
        let w = c.window();
        assert!(w > bdp && w < 4 * bdp, "window {w} bdp {bdp}");
        let p = c.pacing_rate(&r).unwrap();
        assert!(p > rate * 7 / 10 && p < rate * 2, "pacing {p} rate {rate}");
        assert_ne!(c.mode, Mode::Startup, "should have left startup");
    }

    #[test]
    fn isolated_loss_keeps_the_model() {
        let r = rtt(40);
        let mut c = Bbr::new(1200);
        let mut now = 1_000u64;
        for _ in 0..2000 {
            now += 96;
            c.on_acked(Instant::from_micros(now), &pkt(0), &r, true);
        }
        let w = c.window();
        c.on_loss(
            Instant::from_micros(now),
            Instant::from_micros(now - 10),
            false,
        );
        assert_eq!(c.window(), w);
        c.on_loss(
            Instant::from_micros(now),
            Instant::from_micros(now - 10),
            true,
        );
        assert_eq!(c.window(), 4 * 1200);
    }

    #[test]
    fn reset_restores_the_initial_window() {
        let mut c = Bbr::new(1200);
        let w = c.window();
        c.on_loss(Instant::from_micros(10), Instant::from_micros(5), true);
        c.reset();
        assert_eq!(c.window(), w);
    }
}
