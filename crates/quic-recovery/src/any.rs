use crate::cc::{Controller, NewReno};
use crate::{Bbr, Cubic, Instant, RttEstimator, SentPacket};

/// Which congestion control algorithm to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Algorithm {
    /// NewReno, RFC 9002 section 7.
    #[default]
    NewReno,
    /// CUBIC, RFC 9438.
    Cubic,
    /// A compact BBR (v1 state machine).
    Bbr,
}

/// A congestion controller chosen at run time, so a connection does not need a type
/// parameter to offer a choice.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum AnyController {
    /// NewReno.
    NewReno(NewReno),
    /// CUBIC.
    Cubic(Cubic),
    /// BBR.
    Bbr(Bbr),
}

impl AnyController {
    /// A controller of the given kind for datagrams of `max_datagram_size`.
    pub fn new(algorithm: Algorithm, max_datagram_size: u64) -> Self {
        match algorithm {
            Algorithm::NewReno => Self::NewReno(NewReno::new(max_datagram_size)),
            Algorithm::Cubic => Self::Cubic(Cubic::new(max_datagram_size)),
            Algorithm::Bbr => Self::Bbr(Bbr::new(max_datagram_size)),
        }
    }

    /// The algorithm in use.
    pub fn algorithm(&self) -> Algorithm {
        match self {
            Self::NewReno(_) => Algorithm::NewReno,
            Self::Cubic(_) => Algorithm::Cubic,
            Self::Bbr(_) => Algorithm::Bbr,
        }
    }
}

macro_rules! each {
    ($s:expr, $c:ident => $e:expr) => {
        match $s {
            AnyController::NewReno($c) => $e,
            AnyController::Cubic($c) => $e,
            AnyController::Bbr($c) => $e,
        }
    };
}

impl Controller for AnyController {
    fn window(&self) -> u64 {
        each!(self, c => c.window())
    }
    fn on_sent(&mut self, now: Instant, bytes: u32) {
        each!(self, c => c.on_sent(now, bytes))
    }
    fn on_acked(&mut self, now: Instant, pkt: &SentPacket, rtt: &RttEstimator, cwnd_limited: bool) {
        each!(self, c => c.on_acked(now, pkt, rtt, cwnd_limited))
    }
    fn on_loss(&mut self, now: Instant, largest_lost_sent: Instant, persistent: bool) {
        each!(self, c => c.on_loss(now, largest_lost_sent, persistent))
    }
    fn on_ecn_ce(&mut self, now: Instant, largest_acked_sent: Instant) {
        each!(self, c => c.on_ecn_ce(now, largest_acked_sent))
    }
    fn set_max_datagram_size(&mut self, size: u64) {
        each!(self, c => c.set_max_datagram_size(size))
    }
    fn reset(&mut self) {
        each!(self, c => c.reset())
    }
    fn pacing_rate(&self, rtt: &RttEstimator) -> Option<u64> {
        each!(self, c => c.pacing_rate(rtt))
    }
}
