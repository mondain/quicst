//! Failover to a standby path (RFC 10069 leaves the policy to us). Two links of 25 ms each way.
//! Every transfer checks that the bytes arrive exactly once and in order.
mod common;
use common::multi::MultiNet;
use quicst_proto::{Dir, Event, Instant, PathState};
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
