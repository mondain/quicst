//! A deterministic one-path simulation: a sender limited only by the congestion window sends
//! 1200-byte packets over a link with delay and random loss; the receiver acknowledges every
//! second packet. Checks that recovery never wedges and its accounting stays consistent.

use core::time::Duration;
use quicst_recovery::{Algorithm, AnyController, Config, Instant, Recovery, Space, TimeoutAction};
use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn chance(&mut self, per_mille: u64) -> bool {
        self.next() % 1000 < per_mille
    }
}

enum Ev {
    Deliver(u64),
    Ack(Vec<(u64, u64)>),
}

struct Outcome {
    acked: u64,
    lost: u64,
    sent: u64,
    finished_at: Instant,
    max_window: u64,
}

fn run(total: u64, loss_per_mille: u64, one_way_ms: u64, seed: u64) -> Outcome {
    run_with(Algorithm::NewReno, total, loss_per_mille, one_way_ms, seed)
}

fn run_with(
    algo: Algorithm,
    total: u64,
    loss_per_mille: u64,
    one_way_ms: u64,
    seed: u64,
) -> Outcome {
    let cfg = {
        let mut c = Config::default();
        c.is_server = true;
        c
    };
    let mut r: Recovery<AnyController> =
        Recovery::new(cfg, AnyController::new(algo, cfg.max_datagram_size));
    r.set_handshake_confirmed(Instant::ZERO);
    let mut rng = Rng(seed);
    let mut queue: BinaryHeap<Reverse<(u64, u64, usize)>> = BinaryHeap::new();
    let mut events: Vec<Option<Ev>> = Vec::new();
    let push = |queue: &mut BinaryHeap<Reverse<(u64, u64, usize)>>,
                events: &mut Vec<Option<Ev>>,
                at: u64,
                ev: Ev| {
        events.push(Some(ev));
        queue.push(Reverse((at, events.len() as u64, events.len() - 1)));
    };
    let mut received: BTreeSet<u64> = BTreeSet::new();
    let (mut next_pn, mut acked, mut lost) = (0u64, 0u64, 0u64);
    let mut now = 0u64; // microseconds
    let mut unacked_rx = 0;
    let mut max_window = 0;
    let end = 600_000_000; // 600 s of virtual time is far more than needed
    while now < end {
        // Send as much as the window allows.
        while next_pn < total && r.available() >= 1200 {
            r.on_packet_sent(
                Space::Application,
                next_pn,
                Instant::from_micros(now),
                1200,
                true,
                true,
                0,
            );
            if !rng.chance(loss_per_mille) {
                push(
                    &mut queue,
                    &mut events,
                    now + one_way_ms * 1000,
                    Ev::Deliver(next_pn),
                );
            }
            next_pn += 1;
        }
        max_window = max_window.max(r.window());
        if next_pn == total && r.bytes_in_flight() == 0 && queue.is_empty() {
            break;
        }
        // Next thing that happens: an event or the recovery timer.
        let next_event = queue.peek().map(|Reverse((t, _, _))| *t);
        let timer = r.loss_detection_timer().map(Instant::as_micros);
        let step = match (next_event, timer) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => panic!(
                "deadlock: bytes_in_flight {} but no event or timer",
                r.bytes_in_flight()
            ),
        };
        now = now.max(step);
        let inst = Instant::from_micros(now);
        if timer == Some(step) && next_event != Some(step) {
            if let TimeoutAction::Probe { count, .. } = r.on_timeout(inst) {
                for _ in 0..count {
                    // Probes may exceed the window.
                    if next_pn < total {
                        r.on_packet_sent(Space::Application, next_pn, inst, 1200, true, true, 0);
                        if !rng.chance(loss_per_mille) {
                            push(
                                &mut queue,
                                &mut events,
                                now + one_way_ms * 1000,
                                Ev::Deliver(next_pn),
                            );
                        }
                        next_pn += 1;
                    }
                }
            }
            lost += r.lost().len() as u64;
            continue;
        }
        let Some(Reverse((_, _, idx))) = queue.pop() else {
            continue;
        };
        match events[idx].take().unwrap() {
            Ev::Deliver(pn) => {
                received.insert(pn);
                unacked_rx += 1;
                if unacked_rx >= 2 || next_pn == total {
                    unacked_rx = 0;
                    // Build ranges from the highest down.
                    let mut ranges: Vec<(u64, u64)> = Vec::new();
                    for &p in received.iter().rev() {
                        match ranges.last_mut() {
                            Some((lo, _)) if *lo == p + 1 => *lo = p,
                            _ => ranges.push((p, p)),
                        }
                    }
                    ranges.truncate(32);
                    push(
                        &mut queue,
                        &mut events,
                        now + one_way_ms * 1000,
                        Ev::Ack(ranges),
                    );
                }
            }
            Ev::Ack(ranges) => {
                r.on_ack_received(Space::Application, ranges, Duration::ZERO, false, inst);
                acked += r.acked().len() as u64;
                lost += r.lost().len() as u64;
            }
        }
    }
    Outcome {
        acked,
        lost,
        sent: next_pn,
        finished_at: Instant::from_micros(now),
        max_window,
    }
}

#[test]
fn every_packet_is_resolved_exactly_once_under_loss() {
    for (loss, seed) in [(0, 1), (10, 2), (50, 3), (100, 4), (300, 5)] {
        let o = run(3000, loss, 20, 0x9e37_79b9_7f4a_7c15 ^ seed);
        assert_eq!(o.sent, 3000, "loss {loss}: all packets sent");
        // Probes after the end of data can leave a few outstanding, but every packet is
        // accounted for exactly once as acked or lost, never both and never twice.
        assert_eq!(
            o.acked + o.lost,
            o.sent,
            "loss {loss}/1000: acked {} lost {} sent {}",
            o.acked,
            o.lost,
            o.sent
        );
        assert!(
            o.finished_at.as_micros() < 590_000_000,
            "loss {loss}: did not finish"
        );
    }
}

#[test]
fn lossless_link_ramps_up_and_finishes_quickly() {
    let o = run(5000, 0, 20, 7);
    assert_eq!(o.lost, 0);
    assert_eq!(o.acked, 5000);
    assert!(
        o.max_window > 100_000,
        "slow start should open the window, got {}",
        o.max_window
    );
    // 6 MB over a 40 ms RTT with exponential growth finishes in well under 5 seconds.
    assert!(
        o.finished_at.as_micros() < 5_000_000,
        "took {:?}",
        o.finished_at
    );
}

#[test]
fn heavier_loss_means_a_smaller_window_and_slower_transfer() {
    let clean = run(3000, 0, 20, 11);
    let lossy = run(3000, 50, 20, 11);
    assert!(lossy.max_window < clean.max_window);
    assert!(lossy.finished_at > clean.finished_at);
}

#[test]
fn cubic_and_bbr_resolve_every_packet_and_finish_under_loss() {
    for algo in [Algorithm::Cubic, Algorithm::Bbr] {
        for (loss, seed) in [(0, 1), (10, 2), (50, 3), (300, 5)] {
            let o = run_with(algo, 3000, loss, 20, 0x9e37_79b9_7f4a_7c15 ^ seed);
            assert_eq!(o.sent, 3000, "{algo:?} loss {loss}: all packets sent");
            assert_eq!(o.acked + o.lost, o.sent, "{algo:?} loss {loss}");
            assert!(
                o.finished_at.as_micros() < 590_000_000,
                "{algo:?} loss {loss}: did not finish"
            );
        }
    }
}

#[test]
fn cubic_and_bbr_ramp_up_on_a_clean_link() {
    for algo in [Algorithm::Cubic, Algorithm::Bbr] {
        let o = run_with(algo, 5000, 0, 20, 7);
        assert_eq!(o.acked, 5000, "{algo:?}");
        assert!(o.max_window > 50_000, "{algo:?} window {}", o.max_window);
        assert!(
            o.finished_at.as_micros() < 8_000_000,
            "{algo:?} took {:?}",
            o.finished_at
        );
    }
}
