//! Failover to a standby path (RFC 10069 leaves the policy to us). Two links of 25 ms each way.
//! Every transfer checks that the bytes arrive exactly once and in order.
#![allow(clippy::field_reassign_with_default)] // `Config` is non-exhaustive
mod common;
use common::multi::MultiNet;
use quicst_proto::{Config, Dir, Event, Instant, PathState};
use std::time::Duration;

/// The most the probe timeout can be on these links once the round-trip time is known: 50 ms, four
/// times a variation of 5 ms, and the 25 ms an ACK may be delayed.
const PTO: Duration = Duration::from_millis(95);

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// One stream carrying a known byte sequence, as fast as it goes or one frame at a time.
struct Flow {
    from_client: bool,
    id: u64,
    /// Frame size and interval; `None` for a bulk sender.
    paced: Option<(usize, Duration)>,
    written: usize,
    got: usize,
    fin: bool,
    next: Instant,
    /// When bytes became readable, and how many had by then.
    arrivals: Vec<(Instant, usize)>,
}

fn pattern(from: usize, len: usize) -> Vec<u8> {
    (from..from + len).map(|i| (i % 251) as u8).collect()
}

impl Flow {
    fn new(net: &mut MultiNet, from_client: bool, paced: Option<(usize, Duration)>) -> Self {
        let c = if from_client {
            &mut net.client
        } else {
            net.server.as_mut().unwrap()
        };
        Self {
            from_client,
            id: c.open_stream(Dir::Uni).unwrap(),
            paced,
            written: 0,
            got: 0,
            fin: false,
            next: net.now,
            arrivals: vec![],
        }
    }

    fn frames(net: &mut MultiNet, from_client: bool) -> Self {
        Self::new(net, from_client, Some((1000, ms(33))))
    }

    fn ends<'a>(&self, net: &'a mut MultiNet) -> [&'a mut quicst_proto::Connection; 2] {
        let (c, s) = (&mut net.client, net.server.as_mut().unwrap());
        if self.from_client { [c, s] } else { [s, c] }
    }

    fn write(&mut self, net: &mut MultiNet, len: usize) {
        let id = self.id;
        let data = pattern(self.written, len);
        self.written += self.ends(net)[0].stream_write(id, &data).unwrap();
    }

    fn read(&mut self, net: &mut MultiNet) {
        let (id, now) = (self.id, net.now);
        let mut buf = vec![0u8; 65536];
        let before = self.got;
        while let Ok((n, fin)) = self.ends(net)[1].stream_read(id, &mut buf) {
            assert!(
                buf[..n] == pattern(self.got, n),
                "wrong bytes at {}",
                self.got
            );
            self.got += n;
            self.fin |= fin;
            if n == 0 {
                break;
            }
        }
        if self.got > before {
            self.arrivals.push((now, self.got));
        }
    }

    /// Keep sending for `d`.
    fn run(&mut self, net: &mut MultiNet, d: Duration) {
        let end = net.now + d;
        while net.now < end {
            let until = match self.paced {
                Some((len, every)) => {
                    if net.now >= self.next {
                        self.write(net, len);
                        self.next = net.now + every;
                    }
                    self.next.min(end)
                }
                None => end,
            };
            net.run_until(until.saturating_since(net.now), |n| {
                if self.paced.is_none() && self.written < self.got + (2 << 20) {
                    self.write(n, 65536);
                }
                self.read(n);
                false
            });
        }
    }

    /// Finish the stream and check that all of it arrived.
    fn finish(mut self, net: &mut MultiNet, limit: Duration) {
        let id = self.id;
        self.ends(net)[0].stream_finish(id).unwrap();
        net.run_until(limit, |n| {
            self.read(n);
            self.fin
        });
        assert!(self.fin, "{} of {} bytes", self.got, self.written);
        assert_eq!(self.got, self.written);
    }

    /// The first time after `t` that bytes arrived.
    fn first_after(&self, t: Instant) -> Instant {
        let at = self.arrivals.iter().find(|a| a.0 > t);
        at.expect("something arrived").0
    }
}

fn with_standby(backup: bool) -> MultiNet {
    let mut net = MultiNet::connected(2);
    net.open_usable(backup);
    net.run_for(ms(500));
    net
}

fn link(net: &mut MultiNet, i: usize, up: bool) {
    net.links[i].up_c2s = up;
    net.links[i].up_s2c = up;
}

/// Cut link 0 in the middle of a flow and check how long nothing arrives.
fn stall_when_link_0_dies(mut flow: Flow, net: &mut MultiNet, cut: impl Fn(&mut MultiNet)) {
    flow.run(net, secs(2));
    cut(net);
    let last = net.now + ms(25); // what was on its way still arrives
    flow.run(net, secs(2));
    // Up to a round trip of a bulk transfer has arrived without its ACKs making it back. That is
    // sent again first, so bytes the receiver does not have take half a round trip more.
    let slack = flow.paced.map_or(ms(25), |p| p.1);
    let stall = flow.first_after(last).saturating_since(last);
    assert!(stall <= PTO + ms(50) + slack, "stalled for {stall:?}");
    assert_eq!(net.client.selected_path(), 1);
    flow.finish(net, secs(20));
}

#[test]
fn a_bulk_sender_fails_over_within_the_bound() {
    let mut net = with_standby(true);
    let flow = Flow::new(&mut net, true, None);
    stall_when_link_0_dies(flow, &mut net, |n| link(n, 0, false));
    assert!(net.client_events.contains(&Event::PathFailed(0)));
    assert_eq!(net.client.path_state(0), Some(PathState::Failed));
}

/// Each frame it sends puts off the ordinary probe timer (RFC 9002 section 6.2.1).
#[test]
fn a_33_ms_frame_sender_fails_over_within_the_bound() {
    let mut net = with_standby(true);
    let flow = Flow::frames(&mut net, true);
    stall_when_link_0_dies(flow, &mut net, |n| link(n, 0, false));
}

#[test]
fn the_server_side_sender_fails_over_too() {
    for paced in [None, Some((1000, ms(33)))] {
        let mut net = with_standby(true);
        let flow = Flow::new(&mut net, false, paced);
        stall_when_link_0_dies(flow, &mut net, |n| link(n, 0, false));
        assert_eq!(net.server().selected_path(), 1);
    }
}

#[test]
fn one_direction_dying_is_enough() {
    for up in [true, false] {
        for from_client in [true, false] {
            let mut net = with_standby(true);
            let mut flow = Flow::frames(&mut net, from_client);
            flow.run(&mut net, secs(1));
            if up {
                net.links[0].up_c2s = false;
            } else {
                net.links[0].up_s2c = false;
            }
            let cut = net.now;
            flow.run(&mut net, secs(3));
            // No gap longer than the bound, whichever way the data and its ACKs went.
            let times = flow.arrivals.iter().map(|a| a.0).filter(|t| *t > cut);
            let times: Vec<_> = times.collect();
            for w in times.windows(2) {
                let gap = w[1].saturating_since(w[0]);
                assert!(gap <= PTO + ms(50) + ms(33), "{up} {from_client}: {gap:?}");
            }
            // The sender has settled on the other path rather than trying again and again.
            let (sender, events) = if from_client {
                (&net.client, &net.client_events)
            } else {
                (net.server.as_ref().unwrap(), &net.server_events)
            };
            assert_eq!(sender.selected_path(), 1);
            assert!(events.contains(&Event::PathFailed(0)));
            flow.finish(&mut net, secs(20));
        }
    }
}

/// A single lost packet at the end of a burst looks like a dead path for a moment.
#[test]
fn a_lost_tail_packet_returns_at_once_without_a_failed_event() {
    let mut net = with_standby(true);
    let mut flow = Flow::new(&mut net, true, Some((1000, secs(10))));
    flow.run(&mut net, ms(1)); // written, not sent before the next step
    flow.run(&mut net, secs(1));
    let mut first = true;
    net.links[0].loss = Box::new(move |c| c && std::mem::take(&mut first));
    flow.write(&mut net, 1000);
    flow.run(&mut net, secs(1));
    assert_eq!(net.client.selected_path(), 0, "back on the preferred path");
    assert_eq!(net.client.path_state(0), Some(PathState::Usable));
    let failed = |e: &Event| matches!(e, Event::PathFailed(_));
    assert!(!net.client_events.iter().any(failed));
    flow.finish(&mut net, secs(5));
}

#[test]
fn traffic_returns_from_a_backup_path() {
    let mut net = with_standby(true);
    let mut flow = Flow::frames(&mut net, true);
    flow.run(&mut net, secs(1));
    link(&mut net, 0, false);
    flow.run(&mut net, secs(3));
    assert_eq!(net.server().selected_path(), 1, "the server followed");
    link(&mut net, 0, true);
    flow.run(&mut net, ms(900));
    assert_eq!(net.client.selected_path(), 1, "not before it held for 1 s");
    flow.run(&mut net, secs(2));
    assert_eq!(net.client.selected_path(), 0);
    assert_eq!(net.server().selected_path(), 0);
    assert!(
        net.client_events
            .iter()
            .filter(|e| **e == Event::PathUsable(0))
            .count()
            == 1
    );
    let since = net.now;
    flow.run(&mut net, secs(1));
    assert_eq!(net.sent(1, true, since), 0);
    flow.finish(&mut net, secs(5));
}

#[test]
fn traffic_stays_between_unmarked_paths() {
    let mut net = with_standby(false);
    let mut flow = Flow::frames(&mut net, true);
    flow.run(&mut net, secs(1));
    link(&mut net, 0, false);
    flow.run(&mut net, secs(3));
    link(&mut net, 0, true);
    flow.run(&mut net, secs(5));
    assert_eq!(net.client.path_state(0), Some(PathState::Usable));
    assert_eq!(net.client.selected_path(), 1);
    assert_eq!(net.server().selected_path(), 1);
    flow.finish(&mut net, secs(5));
}

/// How long the path takes to be used again after it came back.
fn time_to_return(net: &mut MultiNet, flow: &mut Flow) -> Duration {
    let up = net.now;
    while net.client.selected_path() != 0 {
        flow.run(net, ms(10));
        assert!(net.now < up + secs(120), "never came back");
    }
    net.now.saturating_since(up)
}

#[test]
fn flapping_lengthens_the_return_time() {
    let mut net = with_standby(true);
    let mut flow = Flow::frames(&mut net, true);
    flow.run(&mut net, secs(1));
    // The path answers again up to 1 s after it is back, the longest gap between pings.
    for want in [1, 2, 4, 8, 16, 32, 60, 60] {
        link(&mut net, 0, false);
        flow.run(&mut net, secs(2));
        link(&mut net, 0, true);
        let took = time_to_return(&mut net, &mut flow);
        let range = secs(want)..=secs(want) + ms(1300);
        assert!(range.contains(&took), "{took:?}, not {want} s");
        flow.run(&mut net, ms(500));
    }
    flow.run(&mut net, secs(61));
    link(&mut net, 0, false);
    flow.run(&mut net, secs(2));
    link(&mut net, 0, true);
    let took = time_to_return(&mut net, &mut flow);
    assert!(took <= ms(2300), "{took:?} after a minute without trouble");
    flow.finish(&mut net, secs(5));
}

/// The standby is lost without anyone noticing, then the path in use.
#[test]
fn a_dead_standby_is_not_chosen() {
    let mut net = with_standby(true);
    link(&mut net, 1, false);
    net.client.ping_path(1).unwrap();
    net.run_for(secs(2));
    assert_eq!(net.client.path_state(1), Some(PathState::Failed));
    let mut flow = Flow::frames(&mut net, true);
    flow.run(&mut net, secs(1));
    // A short outage of the only good path is ridden out on it.
    link(&mut net, 0, false);
    flow.run(&mut net, ms(300));
    assert_eq!(net.client.selected_path(), 0);
    link(&mut net, 0, true);
    flow.run(&mut net, secs(2));
    flow.finish(&mut net, secs(5));
}

#[test]
fn both_dead_idles_out() {
    let mut net = with_standby(true);
    let mut flow = Flow::frames(&mut net, true);
    flow.run(&mut net, secs(1));
    link(&mut net, 0, false);
    link(&mut net, 1, false);
    flow.run(&mut net, secs(45));
    for c in [&net.client, net.server.as_ref().unwrap()] {
        assert!(c.is_closed());
    }
}

#[test]
fn both_dead_then_one_back_recovers() {
    for back in [0, 1] {
        let mut net = with_standby(true);
        let mut flow = Flow::frames(&mut net, true);
        flow.run(&mut net, secs(1));
        link(&mut net, 0, false);
        flow.run(&mut net, secs(1));
        link(&mut net, 1, false);
        flow.run(&mut net, secs(4));
        link(&mut net, back, true);
        let up = net.now;
        flow.run(&mut net, secs(10));
        // The failed path is asked at least about once a second and need not prove itself for
        // long. The path in use backs off as a connection with one path does.
        let took = flow.first_after(up).saturating_since(up);
        let limit = [ms(1300), secs(5)][back];
        assert!(took <= limit, "path {back} back, data after {took:?}");
        assert_eq!(net.client.selected_path(), back as u32);
        flow.finish(&mut net, secs(20));
    }
}

#[test]
fn path_down_skips_the_wait() {
    let mut net = with_standby(true);
    let mut flow = Flow::frames(&mut net, true);
    flow.run(&mut net, secs(1));
    link(&mut net, 0, false);
    let now = net.now;
    net.client.path_down(now, 0).unwrap();
    assert_eq!(net.client.selected_path(), 1);
    assert_eq!(net.client.path_state(0), Some(PathState::Failed));
    flow.run(&mut net, secs(1));
    let took = flow.first_after(now + ms(25)).saturating_since(now);
    assert!(took <= ms(60), "{took:?}");
    flow.finish(&mut net, secs(5));
}

#[test]
fn write_reset_and_close_during_a_switch() {
    let mut net = with_standby(true);
    let mut flow = Flow::frames(&mut net, true);
    let doomed = net.client.open_stream(Dir::Uni).unwrap();
    net.client.stream_write(doomed, &[1; 5000]).unwrap();
    flow.run(&mut net, ms(500));
    link(&mut net, 0, false);
    // In flight on the dead path: data, a reset and a new stream.
    net.client.stream_reset(doomed, 7).unwrap();
    let late = net.client.open_stream(Dir::Uni).unwrap();
    net.client.stream_write(late, b"late").unwrap();
    net.client.stream_finish(late).unwrap();
    flow.run(&mut net, ms(500));
    assert!(net.server_events.contains(&Event::StreamReset(doomed, 7)));
    let mut buf = [0u8; 16];
    assert_eq!(net.server().stream_read(late, &mut buf).unwrap(), (4, true));
    flow.finish(&mut net, secs(5));
    let now = net.now;
    net.client.close(now, 42, "done");
    net.run_for(ms(100));
    let closed = |e: &Event| matches!(e, Event::Closed(r) if r.code == 42 && r.remote);
    net.run_for(secs(5));
    assert!(net.server_events.iter().any(closed));
}

/// Wi-Fi gone for good, then a new network: the new path takes over from the backup.
#[test]
fn a_reopened_path_takes_traffic_back_from_the_backup() {
    let mut net = with_standby(true);
    let mut flow = Flow::frames(&mut net, true);
    flow.run(&mut net, secs(1));
    link(&mut net, 0, false);
    flow.run(&mut net, secs(1));
    let now = net.now;
    net.client.abandon_path(now, 0, 0).unwrap();
    flow.run(&mut net, secs(2));
    link(&mut net, 0, true);
    let (now, local) = (net.now, net.links[0].addr);
    assert_eq!(net.client.open_path(now, Some(local), None, false), Ok(2));
    flow.run(&mut net, secs(1));
    assert_eq!(net.client.selected_path(), 2);
    assert_eq!(net.server().selected_path(), 2);
    flow.finish(&mut net, secs(5));
}

/// The path goes quiet for a moment, so its packets are queued again elsewhere; then the ACKs
/// arrive after all, or the packets are declared lost. Neither sends anything a second time.
#[test]
fn a_rescued_packet_acked_late_or_lost_is_not_sent_twice() {
    for acked in [true, false] {
        // A slow standby: path 0 has declared its packets lost before the copies are acknowledged.
        let mut net = MultiNet::connected(2);
        net.links[1].delay = ms(200);
        net.open_usable(true);
        net.run_for(secs(1));
        let mut flow = Flow::new(&mut net, true, Some((20_000, secs(100))));
        flow.run(&mut net, secs(2));
        // 20 kB leave on path 0; everything on it is held up (or lost) for a while.
        flow.write(&mut net, 20_000);
        if acked {
            net.links[0].delay = ms(200);
        } else {
            link(&mut net, 0, false);
        }
        let start = net.now;
        flow.run(&mut net, ms(100));
        link(&mut net, 0, true);
        flow.run(&mut net, secs(5));
        assert_eq!(flow.got, 40_000);
        let sent = (net.log.iter()).filter(|s| s.from_client && s.at >= start);
        let bytes: usize = sent.map(|s| s.data.len()).sum();
        // Twice the data at most, and what headers, pings and ACKs add.
        assert!(bytes <= 2 * 20_000 + 12_000, "acked {acked}: {bytes} bytes");
        flow.finish(&mut net, secs(5));
    }
}

/// A path that stays dead for as long as the idle timeout is given up.
#[test]
fn a_failed_path_is_abandoned_after_the_idle_timeout() {
    let mut net = with_standby(true);
    let mut flow = Flow::frames(&mut net, true);
    flow.run(&mut net, secs(1));
    link(&mut net, 0, false);
    flow.run(&mut net, secs(29));
    assert_eq!(net.client.path_state(0), Some(PathState::Failed));
    flow.run(&mut net, secs(3));
    assert!(
        net.client_events
            .iter()
            .any(|e| matches!(e, Event::PathClosed(0, _)))
    );
    flow.finish(&mut net, secs(5));
}

#[test]
fn failover_with_random_loss_on_both_links() {
    for seed in 1..=50u64 {
        let mut net = with_standby(seed % 2 == 0);
        for (i, l) in net.links.iter_mut().enumerate() {
            let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) + i as u64 + 1;
            l.loss = Box::new(move |_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x % 100 < 5
            });
        }
        let from_client = seed % 3 != 0;
        let mut flow = if seed % 5 < 3 {
            Flow::frames(&mut net, from_client)
        } else {
            Flow::new(&mut net, from_client, None)
        };
        for i in [0, 1, 0] {
            flow.run(&mut net, ms(700));
            link(&mut net, i, false);
            flow.run(&mut net, ms(1500));
            link(&mut net, i, true);
        }
        flow.finish(&mut net, secs(60));
    }
}

// ---- the standby --------------------------------------------------------------------------

/// Client and server datagrams on link 1, as (seconds since `since`, from the client).
fn on_standby(net: &MultiNet, since: Instant) -> Vec<(f64, bool)> {
    let sent = (net.log.iter()).filter(|s| s.link == 1 && s.at >= since);
    sent.map(|s| (s.at.saturating_since(since).as_secs_f64(), s.from_client))
        .collect()
}

#[test]
fn the_client_pings_an_idle_standby_every_15_s() {
    let mut net = with_standby(true);
    let mut flow = Flow::frames(&mut net, true);
    let since = net.now;
    flow.run(&mut net, secs(50));
    let sent = on_standby(&net, since);
    let pings: Vec<_> = sent.iter().filter(|s| s.1).map(|s| s.0).collect();
    assert_eq!(pings.len(), 3, "{sent:?}");
    for w in pings.windows(2) {
        assert!((15.0..15.2).contains(&(w[1] - w[0])), "{pings:?}");
    }
    // The server only answers.
    assert_eq!(sent.len(), 6, "{sent:?}");
    assert!(sent.chunks(2).all(|c| c[0].1 && !c[1].1), "{sent:?}");
}

#[test]
fn path_keep_alive_zero_never_pings() {
    let mut c = Config::default();
    c.max_paths = 2;
    c.path_keep_alive = Duration::ZERO;
    let mut net = MultiNet::connected_with(c.clone(), c);
    net.open_usable(true);
    net.run_for(ms(500));
    let mut flow = Flow::frames(&mut net, true);
    let since = net.now;
    flow.run(&mut net, secs(50));
    assert!(on_standby(&net, since).is_empty());
}

/// A standby is not a reason to keep a connection nobody uses.
#[test]
fn standby_pings_stop_so_the_connection_idles_out() {
    for keep_alive in [false, true] {
        let mut c = Config::default();
        c.max_paths = 2;
        let mut client = c.clone();
        if keep_alive {
            client.keep_alive_interval = secs(10);
        }
        let mut net = MultiNet::connected_with(client, c);
        net.open_usable(true);
        let mut flow = Flow::frames(&mut net, true);
        flow.run(&mut net, secs(1));
        flow.finish(&mut net, secs(1));
        let idle = net.now;
        let closed = |n: &mut MultiNet| n.client.is_closed() && n.server().is_closed();
        if keep_alive {
            // The application asked for the connection to stay, and the standby stays with it.
            net.run_for(secs(120));
            assert!(!closed(&mut net));
            let late = |s: &(f64, bool)| s.0 > 100.0;
            assert!(on_standby(&net, idle).iter().any(late));
        } else {
            assert!(net.run_until(secs(61), closed));
            assert!(net.now.saturating_since(idle) >= secs(30));
        }
    }
}

/// Nor is one that comes and goes, whose probes are answered every now and then.
#[test]
fn a_flapping_standby_does_not_keep_an_unused_connection() {
    for period in [2_000, 3_000, 4_500] {
        let mut net = with_standby(true);
        let mut flow = Flow::frames(&mut net, true);
        flow.run(&mut net, secs(1));
        flow.finish(&mut net, secs(1));
        let idle = net.now;
        let mut up = true;
        while !(net.client.is_closed() && net.server().is_closed()) {
            let unused = net.now.saturating_since(idle);
            // Pings end after 30 s; what they left unanswered is retried for a while.
            assert!(unused < secs(120), "still open, period {period}");
            up = !up;
            net.links[1].up_c2s = up;
            net.links[1].up_s2c = up;
            // Something for the path to miss, as an application watching its interfaces would do.
            if !up && unused < secs(20) {
                let _ = net.client.ping_path(1);
                let _ = net.server().ping_path(1);
            }
            net.run_for(ms(period));
        }
    }
}

/// Before it is needed: a transfer that moves there continues at full size.
#[test]
fn the_standby_finds_its_own_mtu() {
    let mut net = MultiNet::connected(2);
    net.links[1].mtu = 1350;
    net.open_usable(true);
    net.run_for(secs(2));
    let size = |net: &MultiNet, id: u32| {
        let p = net.client.paths().into_iter().find(|p| p.id == id);
        p.unwrap().max_datagram_size
    };
    assert_eq!(size(&net, 0), 1452);
    let found = size(&net, 1);
    assert!((1330..=1350).contains(&found), "{found}");
}

#[test]
fn a_lost_mtu_probe_does_not_move_traffic() {
    let mut net = MultiNet::connected(2);
    net.links[1].mtu = 1350;
    net.client.set_path_backup(0, true).unwrap();
    net.open_usable(false);
    assert!(net.run_until(secs(1), |n| n.client.selected_path() == 1));
    let moved = |n: &mut MultiNet| n.client.selected_path() != 1;
    assert!(!net.run_until(secs(3), moved), "at {:?}", net.now);
    assert!(net.client.stats().mtu_probes_lost > 0);
}

/// A path that goes quiet with a probe in flight still finds its size once it answers again.
#[test]
fn the_mtu_search_survives_a_short_silence() {
    let mut net = MultiNet::connected(2);
    net.links[1].mtu = 1350;
    net.open_usable(true);
    let probe = |n: &mut MultiNet| {
        (n.log.iter()).any(|s| s.link == 1 && s.from_client && s.data.len() == 1389)
    };
    assert!(net.run_until(secs(1), probe));
    net.links[1].up_s2c = false;
    net.client.ping_path(1).unwrap();
    let suspect = |n: &mut MultiNet| n.client.path_state(1) == Some(PathState::Suspect);
    assert!(net.run_until(secs(1), suspect));
    net.links[1].up_s2c = true;
    net.run_for(secs(2));
    let p = net.client.paths().into_iter().find(|p| p.id == 1).unwrap();
    assert_eq!(p.state, PathState::Usable);
    assert!(
        (1330..=1350).contains(&p.max_datagram_size),
        "{}",
        p.max_datagram_size
    );
}

#[test]
fn max_datagram_payload_follows_the_selected_path() {
    let mut net = MultiNet::connected(2);
    net.links[1].mtu = 1210;
    net.open_usable(true);
    net.run_for(secs(2));
    let before = net.client.max_datagram_payload().unwrap();
    let now = net.now;
    net.client.path_down(now, 0).unwrap();
    let after = net.client.max_datagram_payload().unwrap();
    assert!(
        after < before && after <= 1210 - 40,
        "{before} then {after}"
    );
}

/// It would otherwise block the queue for good.
#[test]
fn a_datagram_too_large_for_the_new_path_is_dropped_and_counted() {
    let mut net = MultiNet::connected(2);
    net.links[1].mtu = 1210;
    net.open_usable(true);
    net.run_for(secs(2));
    let big = net.client.max_datagram_payload().unwrap();
    assert!(net.client.send_datagram(vec![1; big]));
    assert!(net.client.send_datagram(vec![2; 100]));
    let now = net.now;
    net.client.path_down(now, 0).unwrap();
    net.run_for(ms(100));
    assert_eq!(net.server().recv_datagram(), Some(vec![2; 100]));
    assert_eq!(net.server().recv_datagram(), None);
    assert_eq!(net.client.stats().datagrams_too_large, 1);
}

#[test]
fn paths_describes_every_path() {
    let mut net = with_standby(true);
    let mut flow = Flow::frames(&mut net, true);
    flow.run(&mut net, secs(1));
    let client = net.client.paths();
    let ids: Vec<_> = client.iter().map(|p| (p.id, p.state, p.backup)).collect();
    let usable = PathState::Usable;
    assert_eq!(ids, [(0, usable, false), (1, usable, true)]);
    for (p, l) in client.iter().zip(&net.links) {
        assert_eq!((p.local, p.remote), (Some(l.addr), Some(net.server_addr)));
        assert!((ms(50)..ms(60)).contains(&p.rtt), "{:?}", p.rtt);
        assert!(p.congestion_window >= 12_000 && p.packets_lost == 0);
    }
    assert!(client[0].packets_sent > client[1].packets_sent);
    let server = net.server().paths();
    assert!(!server[0].peer_backup && server[1].peer_backup);
    assert_eq!(server[1].remote, Some(net.links[1].addr));
    flow.finish(&mut net, secs(1));
}

/// PATH_ACK may be sent on any path (RFC 10069 section 3), and picoquic sends all of them on one.
/// A path is still found to work again: the answer to a PATH_CHALLENGE comes back where it was
/// asked, in a full-size datagram. So it does after an outage long enough for unanswered
/// challenges to fill the congestion window.
#[test]
fn a_path_returns_although_its_acks_come_on_another() {
    for outage in [1, 15, 18, 20, 22, 25] {
        let mut net = with_standby(true);
        let mut flow = Flow::frames(&mut net, true);
        flow.run(&mut net, secs(1));
        link(&mut net, 0, false);
        // The server has noticed too, and asks as well.
        let now = net.now;
        net.server().path_down(now, 0).unwrap();
        flow.run(&mut net, secs(outage));
        assert_eq!(net.client.path_state(0), Some(PathState::Failed));
        link(&mut net, 0, true);
        net.links[0].least_s2c = 1200;
        let before = net.client_events.len();
        // At most a second until it is asked, a second on trial, and a round trip or two.
        flow.run(&mut net, ms(2300));
        assert!(
            net.client_events[before..].contains(&Event::PathUsable(0)),
            "after {outage} s"
        );
    }
}

/// That the peer hears us does not mean that we hear the peer.
#[test]
fn a_path_that_delivers_one_way_only_does_not_return() {
    let mut net = with_standby(true);
    let mut flow = Flow::frames(&mut net, true);
    flow.run(&mut net, secs(1));
    link(&mut net, 0, false);
    flow.run(&mut net, secs(1));
    net.links[0].up_c2s = true;
    flow.run(&mut net, secs(8));
    assert_eq!(net.client.path_state(0), Some(PathState::Failed));
    assert_eq!(net.client.selected_path(), 1);
}

/// Nor for a path that stops delivering to us while on trial, when its ACKs come on another.
#[test]
fn a_trial_ends_when_the_answers_stop() {
    let mut net = with_standby(true);
    let mut flow = Flow::frames(&mut net, true);
    // Each failure soon after a return doubles the time on trial: 1, 2 and then 4 s.
    for _ in 0..3 {
        assert_eq!(net.client.selected_path(), 0);
        link(&mut net, 0, false);
        flow.run(&mut net, secs(1));
        assert_eq!(net.client.path_state(0), Some(PathState::Failed));
        link(&mut net, 0, true);
        if net
            .client_events
            .iter()
            .filter(|e| **e == Event::PathFailed(0))
            .count()
            == 3
        {
            break;
        }
        flow.run(&mut net, secs(4));
    }
    net.links[0].least_s2c = 1200;
    flow.run(&mut net, ms(2500));
    assert_eq!(net.client.selected_path(), 1, "still on trial");
    net.links[0].up_s2c = false;
    flow.run(&mut net, secs(8));
    assert_eq!(net.client.path_state(0), Some(PathState::Failed));
    assert_eq!(net.client.selected_path(), 1);
}

/// A link gets slow, its path is suspected, and one side gives it up. ACKs still on their way must
/// not bring the closed path back into use.
#[test]
fn a_suspect_path_can_be_abandoned() {
    for by_server in [false, true] {
        let mut net = with_standby(true);
        let mut flow = Flow::frames(&mut net, true);
        flow.run(&mut net, secs(1));
        net.links[0].delay = ms(80);
        while net.client.path_state(0) != Some(PathState::Suspect) {
            flow.run(&mut net, ms(1));
        }
        flow.run(&mut net, ms(60));
        assert_eq!(net.client.path_state(0), Some(PathState::Suspect));
        let now = net.now;
        let side = if by_server {
            net.server()
        } else {
            &mut net.client
        };
        side.abandon_path(now, 0, 0).unwrap();
        flow.run(&mut net, secs(2));
        assert_eq!(net.client.selected_path(), 1, "by_server {by_server}");
        assert!(flow.got + 10_000 > flow.written, "by_server {by_server}");
    }
}

/// Wi-Fi may come back much slower than it was: farther away, or with a queue in the way. What
/// the path was like before must not count against it, wherever the peer sends its ACKs.
#[test]
fn a_path_returns_slower_than_it_was() {
    let rtts = [100, 120, 200, 400, 900, 1200, 1800];
    for (rtt, acks_elsewhere) in rtts.into_iter().flat_map(|r| [(r, false), (r, true)]) {
        let case = format!("{rtt} ms, ACKs elsewhere: {acks_elsewhere}");
        let mut net = with_standby(true);
        let mut flow = Flow::frames(&mut net, true);
        flow.run(&mut net, secs(1));
        link(&mut net, 0, false);
        flow.run(&mut net, secs(2));
        assert_eq!(net.client.path_state(0), Some(PathState::Failed));
        net.links[0].delay = ms(rtt / 2);
        link(&mut net, 0, true);
        if acks_elsewhere {
            net.links[0].least_s2c = 1200;
        }
        let before = net.client_events.len();
        flow.run(&mut net, secs(10));
        assert!(
            net.client_events[before..].contains(&Event::PathUsable(0)),
            "{case}"
        );
        if !acks_elsewhere {
            flow.run(&mut net, secs(15));
            assert_eq!(net.client.selected_path(), 0, "{case}");
        }
    }
}

/// The same without an outage: the path may be left for a while, but it is measured anew.
#[test]
fn a_path_that_gets_slower_stays_in_use() {
    for rtt in [120, 200, 400, 600, 1200] {
        let mut net = with_standby(true);
        let mut flow = Flow::frames(&mut net, true);
        flow.run(&mut net, secs(1));
        net.links[0].delay = ms(rtt / 2);
        flow.run(&mut net, secs(25));
        assert_eq!(net.client.selected_path(), 0, "{rtt} ms");
        let paths = net.client.paths();
        let srtt = paths.iter().find(|p| p.id == 0).unwrap().rtt;
        assert!(srtt >= ms(rtt * 8 / 10), "{rtt} ms: {srtt:?}");
    }
}
