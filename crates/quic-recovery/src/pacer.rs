use crate::Instant;
use core::time::Duration;

/// Spreads sending over time with a token bucket (RFC 9002 section 7.7), so a full congestion
/// window is not dumped on the network, and so on a receiver's socket buffer, in one burst.
///
/// The bucket holds at most a burst of between 10 and 64 datagrams (about one millisecond of
/// sending at the current rate) and refills at the pacing rate.
#[derive(Debug, Clone)]
pub struct Pacer {
    tokens: u64,
    last: Instant,
    started: bool,
}

/// Smallest burst, in datagrams (the RFC 9002 initial window).
const MIN_BURST: u64 = 10;
/// Largest burst, in datagrams.
const MAX_BURST: u64 = 64;

impl Default for Pacer {
    fn default() -> Self {
        Self::new()
    }
}

impl Pacer {
    /// A pacer that starts with a full bucket.
    pub const fn new() -> Self {
        Self {
            tokens: 0,
            last: Instant::ZERO,
            started: false,
        }
    }

    /// The rate to pace at, in bytes per second: `factor` times window over smoothed RTT.
    /// `None` until there is an RTT sample, in which case sending is not paced.
    pub fn rate_from_window(window: u64, srtt: Duration, factor_x4: u64) -> Option<u64> {
        let us = srtt.as_micros() as u64;
        if us == 0 {
            return None;
        }
        Some(window.saturating_mul(factor_x4).saturating_mul(250_000) / us)
    }

    fn capacity(rate: u64, mtu: u64) -> u64 {
        (rate / 1000).clamp(MIN_BURST * mtu, MAX_BURST * mtu)
    }

    /// When `bytes` may be sent: `None` means now. Otherwise the earliest time to ask again.
    pub fn delay(&mut self, now: Instant, bytes: u64, rate: u64, mtu: u64) -> Option<Instant> {
        let cap = Self::capacity(rate, mtu);
        if !self.started {
            self.started = true;
            self.tokens = cap;
            self.last = now;
        }
        let elapsed = now.saturating_since(self.last).as_micros() as u64;
        let refill = elapsed.saturating_mul(rate) / 1_000_000;
        // Only move the clock when whole bytes were credited. At rates below 1 MB/s a
        // microsecond is worth less than a byte; advancing `last` anyway would throw that
        // fraction away on every call and a caller waking each microsecond would never
        // accumulate the byte it is short of.
        if refill > 0 {
            self.last = now;
        }
        self.tokens = self.tokens.saturating_add(refill).min(cap);
        // Allow a send when one datagram's worth is available; the bucket may go below zero
        // by less than one datagram, which `on_sent` records as a debt.
        if self.tokens >= bytes.min(cap) {
            return None;
        }
        let missing = bytes.min(cap) - self.tokens;
        let wait_us = missing
            .saturating_mul(1_000_000)
            .div_ceil(rate.max(1))
            .max(1);
        Some(now + Duration::from_micros(wait_us))
    }

    /// Record that `bytes` were sent.
    pub fn on_sent(&mut self, bytes: u64) {
        self.tokens = self.tokens.saturating_sub(bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MTU: u64 = 1200;
    const RATE: u64 = 12_000_000; // 12 MB/s: 1200 bytes every 100 us

    fn send_all(p: &mut Pacer, mut now: Instant, count: u64) -> Instant {
        for _ in 0..count {
            while let Some(t) = p.delay(now, MTU, RATE, MTU) {
                assert!(t > now);
                now = t;
            }
            p.on_sent(MTU);
        }
        now
    }

    #[test]
    fn the_first_burst_goes_out_immediately() {
        let mut p = Pacer::new();
        let t0 = Instant::from_micros(1_000_000);
        for _ in 0..10 {
            assert_eq!(p.delay(t0, MTU, RATE, MTU), None);
            p.on_sent(MTU);
        }
    }

    #[test]
    fn after_the_burst_sending_is_spread_at_the_rate() {
        let mut p = Pacer::new();
        let t0 = Instant::from_micros(1_000_000);
        // 12 MB/s over 1 ms is 12,000 bytes: the burst is 10 datagrams (the floor).
        let end = send_all(&mut p, t0, 110);
        let took = end.saturating_since(t0).as_micros() as u64;
        // 100 datagrams beyond the burst at 100 us each.
        assert!((9_000..=11_000).contains(&took), "took {took} us");
    }

    #[test]
    fn idle_time_refills_only_up_to_the_burst() {
        let mut p = Pacer::new();
        let t0 = Instant::from_micros(1_000_000);
        let t1 = send_all(&mut p, t0, 10);
        let later = t1 + Duration::from_secs(10);
        let mut sent = 0;
        while p.delay(later, MTU, RATE, MTU).is_none() {
            p.on_sent(MTU);
            sent += 1;
            assert!(sent <= 64, "burst unbounded");
        }
        assert!((10..=64).contains(&sent), "burst of {sent}");
    }

    #[test]
    fn no_rtt_sample_means_no_rate() {
        assert_eq!(Pacer::rate_from_window(12_000, Duration::ZERO, 8), None);
        // window 12,000 over 1 ms with factor 2.0 (8 quarters): 24 MB/s.
        assert_eq!(
            Pacer::rate_from_window(12_000, Duration::from_millis(1), 8),
            Some(24_000_000)
        );
    }

    #[test]
    fn slow_rates_still_accumulate_tokens_between_microsecond_wakeups() {
        // 572_550 B/s is worth 0.57 bytes per microsecond. A caller that wakes at the time the
        // pacer names must get to send, not be told to retry one microsecond later forever.
        let (rate, mtu) = (572_550u64, 1436u64);
        let mut p = Pacer::new();
        let mut now = Instant::from_micros(1_000);
        let mut calls = 0u32;
        for _ in 0..200 {
            while let Some(t) = p.delay(now, mtu, rate, mtu) {
                assert!(t > now);
                now = t;
                calls += 1;
                assert!(calls < 100_000, "pacer never lets the packet go");
            }
            p.on_sent(mtu);
        }
        // 200 packets at that rate take about 0.5 s after the initial burst.
        let secs = now.as_micros() as f64 / 1e6;
        assert!(secs > 0.3 && secs < 0.7, "took {secs}");
    }
}
