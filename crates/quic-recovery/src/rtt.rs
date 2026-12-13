use core::time::Duration;

/// Timer granularity, RFC 9002 section 6.1.2.
pub(crate) const GRANULARITY: Duration = Duration::from_millis(1);
/// RTT assumed before any sample, RFC 9002 section 6.2.2.
pub const INITIAL_RTT: Duration = Duration::from_millis(333);

/// Round-trip time estimation, RFC 9002 section 5.
#[derive(Debug, Clone, Copy)]
pub struct RttEstimator {
    latest: Duration,
    smoothed: Duration,
    var: Duration,
    min: Duration,
    has_sample: bool,
}

impl Default for RttEstimator {
    fn default() -> Self {
        Self::new(INITIAL_RTT)
    }
}

impl RttEstimator {
    /// Start from `initial` (used until the first sample).
    pub fn new(initial: Duration) -> Self {
        Self {
            latest: initial,
            smoothed: initial,
            var: initial / 2,
            min: initial,
            has_sample: false,
        }
    }

    /// Most recent sample.
    pub fn latest(&self) -> Duration {
        self.latest
    }
    /// Smoothed RTT.
    pub fn smoothed(&self) -> Duration {
        self.smoothed
    }
    /// RTT variation.
    pub fn var(&self) -> Duration {
        self.var
    }
    /// Smallest sample seen.
    pub fn min(&self) -> Duration {
        self.min
    }
    /// True once a real sample exists.
    pub fn has_sample(&self) -> bool {
        self.has_sample
    }

    /// Feed a sample. `ack_delay` is the peer-reported delay; it is capped at `max_ack_delay`
    /// once the handshake is confirmed and subtracted only if that keeps the result above
    /// `min`.
    pub fn update(
        &mut self,
        latest: Duration,
        ack_delay: Duration,
        max_ack_delay: Duration,
        handshake_confirmed: bool,
    ) {
        self.latest = latest;
        if !self.has_sample {
            self.has_sample = true;
            self.min = latest;
            self.smoothed = latest;
            self.var = latest / 2;
            return;
        }
        self.min = self.min.min(latest);
        let ack_delay = if handshake_confirmed {
            ack_delay.min(max_ack_delay)
        } else {
            ack_delay
        };
        let adjusted = if latest >= self.min + ack_delay {
            latest - ack_delay
        } else {
            latest
        };
        let diff = self.smoothed.abs_diff(adjusted);
        self.var = self.var * 3 / 4 + diff / 4;
        self.smoothed = self.smoothed * 7 / 8 + adjusted / 8;
    }

    /// `smoothed + max(4 * var, granularity)`, the PTO base without `max_ack_delay`.
    pub fn pto_base(&self) -> Duration {
        self.smoothed + (self.var * 4).max(GRANULARITY)
    }

    /// Delay after which an unacknowledged packet is lost by the time threshold:
    /// `9/8 * max(latest, smoothed)`, at least the granularity.
    pub fn loss_delay(&self) -> Duration {
        (self.latest.max(self.smoothed) * 9 / 8).max(GRANULARITY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn first_sample_initialises_everything() {
        let mut r = RttEstimator::default();
        assert!(!r.has_sample());
        r.update(ms(100), ms(0), ms(25), false);
        assert_eq!((r.smoothed(), r.var(), r.min()), (ms(100), ms(50), ms(100)));
    }

    #[test]
    fn ack_delay_is_subtracted_but_never_below_min_rtt() {
        let mut r = RttEstimator::default();
        r.update(ms(100), ms(0), ms(25), true);
        // 120 ms with a 20 ms ack delay: adjusted 100, so smoothed stays 100.
        r.update(ms(120), ms(20), ms(25), true);
        assert_eq!(r.smoothed(), ms(100));
        // 105 ms with a 20 ms delay would go below min (100): the delay is ignored.
        r.update(ms(105), ms(20), ms(25), true);
        assert!(r.smoothed() > ms(100));
        // Delay is capped at max_ack_delay after confirmation: 130 - min(60,25) = 105 >= min.
        let before = r.smoothed();
        r.update(ms(130), ms(60), ms(25), true);
        assert!(r.smoothed() > before);
    }

    #[test]
    fn converges_towards_a_steady_rtt() {
        let mut r = RttEstimator::default();
        for _ in 0..200 {
            r.update(ms(40), ms(0), ms(25), true);
        }
        assert!(r.smoothed() >= ms(39) && r.smoothed() <= ms(41));
        assert!(r.var() < ms(2));
    }
}
