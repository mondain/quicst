//! When to leave a network path and when to come back to it: the policy, without any packets.
//! RFC 10069 leaves all of this to the implementation.

use crate::connection::PathState;
use quicst_recovery::Instant;
use std::time::Duration;

/// How long a path that failed must answer without a miss before it is used again.
const HOLD_MIN: Duration = Duration::from_secs(1);
/// The most that time grows to when a path keeps failing.
const HOLD_MAX: Duration = Duration::from_secs(60);
/// This long without trouble and a path is trusted like new.
const FORGIVEN_AFTER: Duration = Duration::from_secs(60);
/// The longest gap between pings on a failed path.
pub(crate) const PING_GAP_MAX: Duration = Duration::from_secs(1);

/// What the choice of a path depends on.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Candidate {
    pub(crate) id: u32,
    pub(crate) state: PathState,
    /// How much to avoid the path. That the peer says it is a backup counts for more than our
    /// own mark: the peer may say so because it does not get through to us there.
    pub(crate) avoid: u8,
    pub(crate) srtt: Duration,
    /// Consecutive probe timeouts.
    pub(crate) pto_count: u32,
}

/// The path to carry everything that is not tied to a path. `paths` is not empty.
pub(crate) fn select_path(current: u32, paths: &[Candidate]) -> u32 {
    let usable = |p: &&Candidate| p.state == PathState::Usable;
    if let Some(best) = paths.iter().filter(usable).map(|p| p.avoid).min() {
        let group = || paths.iter().filter(usable).filter(|p| p.avoid == best);
        if group().any(|p| p.id == current) {
            return current;
        }
        return group().min_by_key(|p| p.srtt).map_or(current, |p| p.id);
    }
    // Nothing works: keep trying where it looks least hopeless.
    let rank = |s| match s {
        PathState::Closing => 2,
        PathState::Validating => 1,
        _ => 0,
    };
    paths
        .iter()
        .min_by_key(|p| (rank(p.state), p.pto_count, p.id != current))
        .map_or(current, |p| p.id)
}

/// Whether a path delivers.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Health {
    Good,
    /// Nothing was acknowledged for one probe timeout.
    Suspect {
        /// Packets from this number on were sent since.
        mark: u64,
        /// Give up at this time.
        until: Instant,
        /// The path was the one in use.
        was_main: bool,
    },
    Failed(Failed),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Failed {
    /// Packets from this number on were sent since the path failed or last missed.
    pub(crate) mark: u64,
    /// When the path last delivered anything, or failed.
    pub(crate) heard: Instant,
    pub(crate) next_ping: Instant,
    pub(crate) ping_gap: Duration,
    /// Answering without a miss since then.
    pub(crate) good_since: Option<Instant>,
}

impl Failed {
    pub(crate) fn new(mark: u64, now: Instant, pto: Duration) -> Self {
        Self {
            mark,
            heard: now,
            next_ping: now,
            ping_gap: pto.min(PING_GAP_MAX),
            good_since: None,
        }
    }

    /// The path answered. Its trial starts with frequent pings.
    pub(crate) fn on_answer(&mut self, now: Instant, pto: Duration) {
        self.heard = now;
        if self.good_since.is_none() {
            self.good_since = Some(now);
            self.ping_gap = pto.min(PING_GAP_MAX);
            self.next_ping = self.next_ping.min(now + self.ping_gap);
        }
    }

    /// The path went quiet again while on trial.
    pub(crate) fn on_miss(&mut self, mark: u64) {
        self.good_since = None;
        self.mark = mark;
    }

    /// Whether to send a ping now; schedules the next.
    pub(crate) fn ping_due(&mut self, now: Instant) -> bool {
        if now < self.next_ping {
            return false;
        }
        self.ping_gap = (self.ping_gap * 2).min(PING_GAP_MAX);
        self.next_ping = now + self.ping_gap;
        true
    }
}

/// How long a path must hold before it is used again: longer each time it fails soon after.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Hold {
    time: Duration,
    returned: Option<Instant>,
}

impl Hold {
    pub(crate) fn on_failed(&mut self, now: Instant) {
        self.time = match self.returned {
            Some(t) if now.saturating_since(t) < FORGIVEN_AFTER => {
                (self.time * 2).clamp(HOLD_MIN, HOLD_MAX)
            }
            _ => HOLD_MIN,
        };
    }

    pub(crate) fn on_returned(&mut self, now: Instant) {
        self.returned = Some(now);
    }

    pub(crate) fn time(&self) -> Duration {
        self.time
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use PathState::*;

    fn p(id: u32, state: PathState, avoid: u8, srtt: u64, pto_count: u32) -> Candidate {
        Candidate {
            id,
            state,
            avoid,
            srtt: Duration::from_millis(srtt),
            pto_count,
        }
    }

    #[test]
    fn the_choice_of_a_path() {
        let cases: &[(&str, u32, &[Candidate], u32)] = &[
            (
                "stays in the best group, even if slower",
                0,
                &[p(0, Usable, 0, 90, 0), p(1, Usable, 0, 10, 0)],
                0,
            ),
            (
                "leaves a backup for an unmarked path",
                1,
                &[p(0, Usable, 0, 90, 0), p(1, Usable, 1, 10, 0)],
                0,
            ),
            (
                "stays on a backup when there is nothing else",
                1,
                &[p(0, Failed, 0, 10, 3), p(1, Usable, 1, 90, 0)],
                1,
            ),
            (
                "leaves a path the peer avoids for our own backup",
                0,
                &[p(0, Usable, 2, 10, 0), p(1, Usable, 1, 90, 0)],
                1,
            ),
            (
                "the fastest when it must choose",
                0,
                &[
                    p(0, Suspect, 0, 5, 0),
                    p(1, Usable, 0, 90, 0),
                    p(2, Usable, 0, 40, 0),
                    p(3, Usable, 1, 10, 0),
                ],
                2,
            ),
            (
                "the fewest probe timeouts when nothing works",
                0,
                &[p(0, Failed, 0, 10, 5), p(1, Suspect, 1, 90, 2)],
                1,
            ),
            (
                "never a closing or unvalidated path while another exists",
                0,
                &[
                    p(0, Closing, 0, 10, 0),
                    p(1, Validating, 0, 10, 0),
                    p(2, Failed, 1, 90, 9),
                ],
                2,
            ),
            (
                "an unvalidated path rather than a closing one",
                0,
                &[p(0, Closing, 0, 10, 0), p(1, Validating, 1, 10, 4)],
                1,
            ),
        ];
        for (name, current, paths, want) in cases {
            assert_eq!(select_path(*current, paths), *want, "{name}");
        }
    }

    #[test]
    fn the_hold_time_doubles_and_is_forgiven() {
        let at = |s: u64| Instant::from_micros(s * 1_000_000);
        let mut h = Hold::default();
        let mut now = 0;
        for want in [1, 2, 4, 8, 16, 32, 60, 60] {
            h.on_failed(at(now));
            assert_eq!(h.time(), Duration::from_secs(want));
            now += 100;
            h.on_returned(at(now));
            now += 59;
        }
        h.on_failed(at(now + 1));
        assert_eq!(h.time(), HOLD_MIN);
    }

    /// A trial can last a minute, on a link that may be metered.
    #[test]
    fn a_long_trial_is_pinged_once_a_second() {
        let pto = Duration::from_millis(100);
        let mut now = Instant::from_micros(1_000_000);
        let end = now + Duration::from_secs(60);
        let mut f = super::Failed::new(0, now, pto);
        f.on_answer(now, pto);
        let mut pings = vec![];
        while now < end {
            if f.ping_due(now) {
                pings.push(now);
                f.on_answer(now, pto);
            }
            now = f.next_ping;
        }
        let first = pings[1].saturating_since(pings[0]);
        assert!(
            first <= pto * 2,
            "starts at the pace of the path: {first:?}"
        );
        assert!((60..=65).contains(&pings.len()), "{}", pings.len());
    }
}
