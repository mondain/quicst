use core::time::Duration;
use quicst_recovery::{Config, Controller, Instant, NewReno, Recovery, Space, TimeoutAction};

fn t(ms: u64) -> Instant {
    Instant::from_micros(ms * 1000)
}
fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}
fn rec(is_server: bool) -> Recovery<NewReno> {
    let cfg = {
        let mut c = Config::default();
        c.is_server = is_server;
        c
    };
    Recovery::new(cfg, NewReno::new(cfg.max_datagram_size))
}
fn send(r: &mut Recovery<NewReno>, space: Space, pn: u64, at_ms: u64) {
    r.on_packet_sent(space, pn, t(at_ms), 1200, true, true, pn);
}

#[test]
fn ack_updates_rtt_and_bytes_in_flight() {
    let mut r = rec(true);
    send(&mut r, Space::Application, 0, 0);
    assert_eq!(r.bytes_in_flight(), 1200);
    r.on_ack_received(Space::Application, [(0, 0)], ms(0), false, t(50));
    assert_eq!(r.bytes_in_flight(), 0);
    assert_eq!(r.rtt().smoothed(), ms(50));
    assert_eq!(r.acked().len(), 1);
    assert!(
        r.loss_detection_timer().is_none(),
        "nothing outstanding on a validated server"
    );
}

#[test]
fn packet_threshold_declares_loss_after_three_later_packets_are_acked() {
    let mut r = rec(true);
    for pn in 0..5 {
        send(&mut r, Space::Application, pn, pn);
    }
    // Ack 1..=4 only: packet 0 is 4 behind the largest, over the threshold of 3.
    r.on_ack_received(Space::Application, [(1, 4)], ms(0), false, t(40));
    let lost: Vec<u64> = r.lost().iter().map(|p| p.pn).collect();
    assert_eq!(lost, [0]);
    assert!(
        r.controller().window() < 12_000,
        "loss must reduce the window"
    );
    assert_eq!(r.bytes_in_flight(), 0);
}

#[test]
fn reordering_below_the_threshold_arms_the_time_threshold_timer() {
    let mut r = rec(true);
    for pn in 0..3 {
        send(&mut r, Space::Application, pn, 100 + pn);
    }
    r.on_ack_received(Space::Application, [(2, 2)], ms(0), false, t(150));
    assert!(
        r.lost().is_empty(),
        "only 2 later than packet 0: not lost yet"
    );
    let timer = r.loss_detection_timer().expect("loss timer armed");
    assert!(timer > t(150));
    // Packet 0 is declared lost when it fires; packet 1 was sent 1 ms later, so the timer
    // re-arms for it and fires again.
    assert_eq!(r.on_timeout(timer), TimeoutAction::LossDetected);
    assert_eq!(r.lost().iter().map(|p| p.pn).collect::<Vec<_>>(), [0]);
    let timer = r.loss_detection_timer().expect("re-armed for packet 1");
    assert_eq!(r.on_timeout(timer), TimeoutAction::LossDetected);
    assert_eq!(r.lost().iter().map(|p| p.pn).collect::<Vec<_>>(), [1]);
    assert!(r.loss_detection_timer().is_none());
}

#[test]
fn pto_backs_off_exponentially_and_resets_on_ack() {
    let mut r = rec(true);
    send(&mut r, Space::Application, 0, 0);
    // The Application PTO is not armed before the handshake is confirmed.
    assert!(r.loss_detection_timer().is_none());
    r.set_handshake_confirmed(t(0));
    let first = r.loss_detection_timer().unwrap();
    assert_eq!(
        r.on_timeout(first),
        TimeoutAction::Probe {
            space: Space::Application,
            count: 2
        }
    );
    assert_eq!(r.pto_count(), 1);
    let second = r.loss_detection_timer().unwrap();
    let d1 = first.saturating_since(t(0));
    let d2 = second.saturating_since(t(0));
    assert!(
        d2 > d1 * 3 / 2,
        "second PTO {d2:?} should be about double the first {d1:?}"
    );
    // A stale firing does nothing.
    assert_eq!(r.on_timeout(t(0)), TimeoutAction::None);
    send(&mut r, Space::Application, 1, 1000);
    r.on_ack_received(Space::Application, [(1, 1)], ms(0), false, t(1050));
    assert_eq!(r.pto_count(), 0);
}

#[test]
fn client_probes_even_with_nothing_in_flight_until_the_server_validates_it() {
    let mut r = rec(false);
    send(&mut r, Space::Initial, 0, 0);
    r.on_ack_received(Space::Initial, [(0, 0)], ms(0), false, t(30));
    // Everything acknowledged, but the client has not been validated yet: timer stays armed.
    let timer = r.loss_detection_timer().expect("anti-deadlock timer");
    assert_eq!(
        r.on_timeout(timer),
        TimeoutAction::Probe {
            space: Space::Initial,
            count: 1
        }
    );
    r.set_handshake_keys_available(true);
    let timer = r.loss_detection_timer().unwrap();
    assert_eq!(
        r.on_timeout(timer),
        TimeoutAction::Probe {
            space: Space::Handshake,
            count: 1
        }
    );
    // A Handshake ACK validates the address and disarms the timer.
    send(&mut r, Space::Handshake, 0, 500);
    r.on_ack_received(Space::Handshake, [(0, 0)], ms(0), false, t(530));
    assert!(r.loss_detection_timer().is_none());
    assert_eq!(r.pto_count(), 0);
}

#[test]
fn discarding_a_space_releases_its_bytes_and_resets_backoff() {
    let mut r = rec(false);
    send(&mut r, Space::Initial, 0, 0);
    send(&mut r, Space::Initial, 1, 1);
    send(&mut r, Space::Handshake, 0, 2);
    assert_eq!(r.bytes_in_flight(), 3600);
    let timer = r.loss_detection_timer().unwrap();
    r.on_timeout(timer);
    assert_eq!(r.pto_count(), 1);
    r.discard_space(Space::Initial, t(100));
    assert_eq!(r.bytes_in_flight(), 1200);
    assert_eq!(r.pto_count(), 0);
    assert!(!r.has_ack_eliciting_in_flight(Space::Initial));
}

#[test]
fn persistent_congestion_needs_a_long_run_with_no_ack_between() {
    // RTT 10 ms gives a persistent congestion duration of 3 * (10 + 20 + 25) = 165 ms.
    let setup = || {
        let mut r = rec(true);
        send(&mut r, Space::Application, 0, 0);
        r.on_ack_received(Space::Application, [(0, 0)], ms(0), false, t(10));
        // Three packets a second apart, then four late ones that get acknowledged.
        for (pn, at) in [(1, 100), (2, 600), (3, 1100)] {
            send(&mut r, Space::Application, pn, at);
        }
        for pn in 4..=7 {
            send(&mut r, Space::Application, pn, 2000);
        }
        r
    };

    let mut r = setup();
    r.on_ack_received(Space::Application, [(4, 7)], ms(0), false, t(2010));
    assert_eq!(r.lost().len(), 3);
    assert_eq!(
        r.controller().window(),
        2400,
        "persistent congestion collapses to 2 datagrams"
    );

    // Control: packet 2, sent between the losses, is acknowledged, so there is no run.
    let mut r = setup();
    r.on_ack_received(Space::Application, [(4, 7), (2, 2)], ms(0), false, t(2010));
    assert_eq!(r.lost().len(), 2);
    assert!(r.controller().window() > 2400);
}

#[test]
fn duplicate_and_late_acks_are_harmless() {
    let mut r = rec(true);
    for pn in 0..6 {
        send(&mut r, Space::Application, pn, pn);
    }
    r.on_ack_received(Space::Application, [(2, 5)], ms(0), false, t(30));
    let lost: Vec<u64> = r.lost().iter().map(|p| p.pn).collect();
    assert_eq!(lost, [0, 1], "5 is at least 3 ahead of both");
    let in_flight = r.bytes_in_flight();
    // Same ACK again: no state change, no double counting.
    r.on_ack_received(Space::Application, [(2, 5)], ms(0), false, t(31));
    assert_eq!(r.bytes_in_flight(), in_flight);
    assert!(r.acked().is_empty());
    // An ACK for an unknown packet number is ignored.
    r.on_ack_received(Space::Application, [(900, 905)], ms(0), false, t(32));
    assert_eq!(r.bytes_in_flight(), in_flight);
}

#[test]
fn ecn_ce_is_a_congestion_signal_without_loss() {
    let mut r = rec(true);
    for pn in 0..4 {
        send(&mut r, Space::Application, pn, pn);
    }
    let before = r.window();
    r.on_ack_received(Space::Application, [(0, 3)], ms(0), true, t(40));
    assert!(r.lost().is_empty());
    assert!(
        r.window() < before + 4 * 1200,
        "window must not have grown as if nothing happened"
    );
    assert_eq!(r.window(), before / 2);
}

#[test]
fn history_storage_is_trimmed_as_packets_resolve() {
    let mut r = rec(true);
    for round in 0..1000u64 {
        let base = round * 10;
        for i in 0..10 {
            send(&mut r, Space::Application, base + i, round * 20);
        }
        r.on_ack_received(
            Space::Application,
            [(base, base + 9)],
            ms(0),
            false,
            t(round * 20 + 10),
        );
    }
    assert_eq!(r.bytes_in_flight(), 0);
}

#[test]
fn a_lost_mtu_probe_leaves_the_window_alone_and_a_lost_packet_does_not() {
    for probe in [true, false] {
        let mut r = rec(true);
        let before = r.window();
        if probe {
            r.on_mtu_probe_sent(Space::Application, 0, t(0), 1452, 0);
        } else {
            r.on_packet_sent(Space::Application, 0, t(0), 1452, true, true, 0);
        }
        for pn in 1..5 {
            send(&mut r, Space::Application, pn, 1);
        }
        r.on_ack_received(Space::Application, [(1, 4)], ms(0), false, t(50));
        assert_eq!(r.lost().iter().map(|p| p.pn).collect::<Vec<_>>(), [0]);
        assert_eq!(r.bytes_in_flight(), 0, "lost either way");
        assert_eq!(r.window() < before, !probe, "probe={probe}");
    }
}

/// With several paths an ACK can come back over another path than the one its packets took. A fast
/// way back does not make this path faster, but the probe timeout must allow for a slow one.
#[test]
fn an_ack_by_another_path_can_only_raise_the_rtt() {
    let mut r = rec(true);
    for (pn, at) in [(0, 0), (1, 100), (2, 200)] {
        send(&mut r, Space::Application, pn, at);
    }
    r.on_ack_received(Space::Application, [(0, 0)], ms(0), false, t(50));
    let before = (r.rtt().smoothed(), r.rtt().var(), r.rtt().min());
    r.on_ack_received_with(Space::Application, [(1, 1)], ms(0), false, false, t(130));
    assert_eq!((r.rtt().smoothed(), r.rtt().var(), r.rtt().min()), before);
    assert_eq!(r.rtt().latest(), ms(50));
    assert_eq!(r.acked().len(), 1, "still acks");
    let pto = r.pto_duration();
    r.on_ack_received_with(Space::Application, [(2, 2)], ms(0), false, false, t(600));
    assert_eq!((r.rtt().latest(), r.rtt().min()), (pto * 2, ms(50)));
    // If that is how long they take from now on, a few are enough.
    for pn in 3..8 {
        send(&mut r, Space::Application, pn, 600 + pn * 500);
        let at = t(1000 + pn * 500);
        r.on_ack_received_with(Space::Application, [(pn, pn)], ms(0), false, false, at);
    }
    assert!(r.pto_duration() > ms(400), "{:?}", r.pto_duration());
}

#[test]
fn a_round_trip_measured_otherwise_counts_like_an_ack() {
    let mut r = rec(true);
    r.on_rtt_measured(ms(80));
    assert_eq!((r.rtt().smoothed(), r.rtt().min()), (ms(80), ms(80)));
    r.on_rtt_measured(ms(160));
    assert_eq!(r.rtt().smoothed(), ms(90));
}

/// New sends must not move it, or a steady sender would never notice a dead path.
#[test]
fn silence_counts_from_the_last_progress_not_the_last_send() {
    let mut r = rec(true);
    assert_eq!(r.silence_since(), None);
    // An ACK-only packet expects no answer.
    r.on_packet_sent(Space::Application, 0, t(0), 40, false, false, 0);
    assert_eq!(r.silence_since(), None);
    for pn in 1..=4 {
        send(&mut r, Space::Application, pn, pn * 10);
        assert_eq!(r.silence_since(), Some(t(10)), "the oldest one waiting");
    }
    r.on_ack_received(Space::Application, [(1, 1)], ms(0), false, t(60));
    assert_eq!(r.silence_since(), Some(t(60)));
    // The same ACK again is no progress.
    r.on_ack_received(Space::Application, [(1, 1)], ms(0), false, t(70));
    assert_eq!(r.silence_since(), Some(t(60)));
    r.on_ack_received(Space::Application, [(1, 4)], ms(0), false, t(80));
    assert_eq!(r.silence_since(), None, "nothing outstanding");
    send(&mut r, Space::Application, 5, 500);
    assert_eq!(r.silence_since(), Some(t(500)));
}

/// A path MTU probe may well be too large for the path: its loss says nothing about the rest.
#[test]
fn an_unanswered_mtu_probe_is_not_silence() {
    let mut r = rec(true);
    r.on_mtu_probe_sent(Space::Application, 0, t(0), 1452, 0);
    assert_eq!(r.silence_since(), None);
    send(&mut r, Space::Application, 1, 30);
    assert_eq!(r.silence_since(), Some(t(30)));
}
