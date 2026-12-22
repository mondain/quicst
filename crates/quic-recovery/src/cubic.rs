//! CUBIC, RFC 9438, in integer arithmetic (the crate is `no_std`, so no floating point
//! library is assumed). Slow start is the classic one; congestion avoidance follows the
//! cubic function with the Reno-friendly region and fast convergence.

use crate::cc::Controller;
use crate::{Instant, RttEstimator, SentPacket};

/// Multiplicative decrease, beta_cubic = 0.7 as `70/100`.
const BETA_NUM: u64 = 70;
const BETA_DEN: u64 = 100;

/// Integer cube root, floor.
fn icbrt(x: u128) -> u64 {
    let (mut lo, mut hi) = (0u64, 1u64 << 42);
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if u128::from(mid).pow(3) <= x {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

/// CUBIC congestion control.
#[derive(Debug, Clone)]
pub struct Cubic {
    mds: u64,
    cwnd: u64,
    ssthresh: u64,
    recovery_start: Option<Instant>,
    /// Window before the last reduction, bytes.
    w_max: u64,
    /// Start of the current congestion avoidance epoch.
    epoch: Option<Instant>,
    /// Time in milliseconds from the epoch start to the plateau at `w_max`.
    k_ms: u64,
    /// Reno-friendly estimate, bytes.
    w_est: u64,
    /// Bytes acked since the Reno estimate last grew by a datagram.
    est_acc: u64,
}

impl Cubic {
    /// With the RFC 9002 initial window.
    pub fn new(max_datagram_size: u64) -> Self {
        Self {
            mds: max_datagram_size,
            cwnd: (10 * max_datagram_size).min((2 * max_datagram_size).max(14_720)),
            ssthresh: u64::MAX,
            recovery_start: None,
            w_max: 0,
            epoch: None,
            k_ms: 0,
            w_est: 0,
            est_acc: 0,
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
        self.epoch = None;
        // Fast convergence: if we lost before regaining the old maximum, release bandwidth.
        self.w_max = if self.cwnd < self.w_max {
            self.cwnd * (BETA_DEN + BETA_NUM) / (2 * BETA_DEN)
        } else {
            self.cwnd
        };
        self.cwnd = (self.cwnd * BETA_NUM / BETA_DEN).max(self.min_window());
        self.ssthresh = self.cwnd;
    }

    /// The cubic target window, bytes, `t_ms` after the epoch start.
    fn w_cubic(&self, t_ms: u64) -> u64 {
        // W(t) = C * (t - K)^3 + W_max with C = 0.4 segments per second cubed; t in ms.
        let d = i128::from(t_ms) - i128::from(self.k_ms);
        let cubed = d * d * d; // ms^3
        let delta = cubed * 4 * i128::from(self.mds) / 10 / 1_000_000_000;
        (i128::from(self.w_max) + delta).clamp(0, i128::from(u64::MAX)) as u64
    }
}

impl Controller for Cubic {
    fn reset(&mut self) {
        *self = Self::new(self.mds);
    }

    fn window(&self) -> u64 {
        self.cwnd
    }

    fn on_sent(&mut self, _now: Instant, _bytes: u32) {}

    fn on_acked(&mut self, now: Instant, pkt: &SentPacket, rtt: &RttEstimator, cwnd_limited: bool) {
        if self.in_recovery(pkt.time_sent) || !cwnd_limited {
            return;
        }
        let size = u64::from(pkt.size);
        if self.cwnd < self.ssthresh {
            self.cwnd += size;
            return;
        }
        let epoch = match self.epoch {
            Some(e) => e,
            None => {
                // New epoch: K is how long the cubic takes to climb back to w_max.
                self.epoch = Some(now);
                if self.w_max > self.cwnd {
                    let diff = u128::from(self.w_max - self.cwnd);
                    // K^3 = diff / (C * mds) s^3 = diff * 2.5e9 / mds in ms^3.
                    self.k_ms = icbrt(diff * 2_500_000_000 / u128::from(self.mds));
                } else {
                    self.w_max = self.cwnd;
                    self.k_ms = 0;
                }
                now
            }
        };
        if self.w_est == 0 {
            self.w_est = self.cwnd;
        }
        let t_ms = now.saturating_since(epoch).as_millis() as u64;
        let rtt_ms = rtt.min().as_millis() as u64;
        let target = self.w_cubic(t_ms + rtt_ms);

        // Reno-friendly estimate: alpha = 3 * (1 - beta) / (1 + beta) ~ 0.53 datagrams per window.
        self.est_acc += size;
        let est_step = self.w_est * 17 / 32; // bytes acked per datagram of growth
        if self.est_acc >= est_step.max(1) {
            self.est_acc -= est_step.max(1);
            self.w_est += self.mds;
        }

        if target > self.cwnd {
            // Reach the target within one window of acknowledgements.
            let inc = (target - self.cwnd) * size / self.cwnd;
            self.cwnd += inc.max(1);
        } else {
            // Probing slowly past the plateau: one datagram per hundred windows.
            self.cwnd += self.mds * size / (100 * self.cwnd);
        }
        if self.w_est > self.cwnd {
            self.cwnd = self.w_est;
        }
    }

    fn on_loss(&mut self, now: Instant, largest_lost_sent: Instant, persistent: bool) {
        self.congestion_event(now, largest_lost_sent);
        if persistent {
            self.cwnd = self.min_window();
            self.recovery_start = None;
            self.epoch = None;
            self.k_ms = 0;
            self.w_est = 0;
        } else {
            self.k_ms = 0;
            self.w_est = self.cwnd;
            self.est_acc = 0;
        }
    }

    fn on_ecn_ce(&mut self, now: Instant, largest_acked_sent: Instant) {
        self.congestion_event(now, largest_acked_sent);
        self.k_ms = 0;
        self.w_est = self.cwnd;
        self.est_acc = 0;
    }

    fn set_max_datagram_size(&mut self, size: u64) {
        self.mds = size;
        self.cwnd = self.cwnd.max(self.min_window());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::time::Duration;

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

    fn rtt50() -> RttEstimator {
        let mut r = RttEstimator::new(Duration::from_millis(50));
        r.update(
            Duration::from_millis(50),
            Duration::ZERO,
            Duration::ZERO,
            true,
        );
        r
    }

    #[test]
    fn icbrt_is_exact_on_cubes() {
        for n in [1u64, 2, 7, 100, 1000, 12_345, 1 << 20] {
            assert_eq!(icbrt(u128::from(n).pow(3)), n);
            assert_eq!(icbrt(u128::from(n).pow(3) + 1), n);
        }
    }

    #[test]
    fn slow_start_then_loss_cuts_by_beta() {
        let rtt = rtt50();
        let mut c = Cubic::new(1200);
        let start = c.window();
        c.on_acked(Instant::from_micros(10), &pkt(0), &rtt, true);
        assert_eq!(c.window(), start + 1200);
        let w = c.window();
        c.on_loss(Instant::from_micros(100), Instant::from_micros(50), false);
        assert_eq!(c.window(), w * 70 / 100);
        let after = c.window();
        c.on_loss(Instant::from_micros(110), Instant::from_micros(60), false);
        assert_eq!(c.window(), after, "one reduction per round");
    }

    #[test]
    fn regrows_toward_w_max_and_past_it() {
        let rtt = rtt50();
        let mut c = Cubic::new(1200);
        c.cwnd = 120_000;
        c.on_loss(
            Instant::from_micros(1_000),
            Instant::from_micros(900),
            false,
        );
        let low = c.window();
        assert_eq!(low, 84_000);
        // Ack a window's worth every 50 ms for ten seconds of virtual time.
        let mut now = 2_000u64;
        let mut crossed = None;
        for round in 0..200u64 {
            now += 50_000;
            for _ in 0..(c.window() / 1200) {
                c.on_acked(Instant::from_micros(now), &pkt(1_500), &rtt, true);
            }
            if crossed.is_none() && c.window() >= 120_000 {
                crossed = Some(round);
            }
        }
        let r = crossed.expect("never regained w_max");
        assert!(r > 3, "returned to w_max implausibly fast: round {r}");
        assert!(c.window() > 120_000, "no probing beyond w_max");
    }

    #[test]
    fn fast_convergence_lowers_w_max_on_repeated_loss() {
        let mut c = Cubic::new(1200);
        c.cwnd = 100_000;
        c.on_loss(
            Instant::from_micros(1_000),
            Instant::from_micros(900),
            false,
        );
        assert_eq!(c.w_max, 100_000);
        c.on_loss(
            Instant::from_micros(5_000),
            Instant::from_micros(4_000),
            false,
        );
        assert!(c.w_max < 100_000 * 70 / 100 + 1, "w_max {}", c.w_max);
    }

    #[test]
    fn app_limited_and_persistent_congestion() {
        let rtt = rtt50();
        let mut c = Cubic::new(1200);
        let w = c.window();
        c.on_acked(Instant::from_micros(10), &pkt(0), &rtt, false);
        assert_eq!(c.window(), w);
        c.on_loss(Instant::from_micros(1000), Instant::from_micros(900), true);
        assert_eq!(c.window(), 2400);
    }
}
