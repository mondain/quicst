//! Per-stream commit and close reports.
mod common;
use common::Net;
use quicst_proto::{Dir, Event};
use std::time::Duration;

#[test]
fn a_stream_is_committed_when_its_fin_is_acked_and_closed_when_both_halves_are_done() {
    let mut net = Net::new();
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.client_events.contains(&Event::Connected) && n.server_events.contains(&Event::Connected)
    }));
    let id = net.client.open_stream(Dir::Uni).unwrap();
    net.client.stream_write(id, b"payload").unwrap();
    net.client.stream_finish(id).unwrap();
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.client_events.contains(&Event::StreamCommitted(id))
    }));
    // Nothing was reported early: the commit comes only after the data crossed.
    let mut buf = [0u8; 64];
    let s = net.server.as_mut().unwrap();
    let (k, fin) = s.stream_read(id, &mut buf).unwrap();
    assert_eq!((&buf[..k], fin), (&b"payload"[..], true));
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.client_events.contains(&Event::StreamClosed(id))
            && n.server_events.contains(&Event::StreamClosed(id))
    }));
    // A reset stream is closed but never "committed".
    let r = net.client.open_stream(Dir::Uni).unwrap();
    net.client.stream_write(r, b"x").unwrap();
    net.client.stream_reset(r, 5).unwrap();
    net.run_until(Duration::from_secs(5), |n| {
        n.client_events.contains(&Event::StreamClosed(r))
    });
    assert!(!net.client_events.contains(&Event::StreamCommitted(r)));
}

fn drain_net() -> Net {
    let cfg = {
        let mut c = quicst_proto::Config::default();
        c.stream_drained_events = true;
        c
    };
    Net::with_config(cfg.clone(), cfg)
}

#[test]
fn drained_events_are_off_unless_asked_for() {
    let mut net = Net::new();
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.client_events.contains(&Event::Connected) && n.server_events.contains(&Event::Connected)
    }));
    let id = net.client.open_stream(Dir::Uni).unwrap();
    net.client.stream_write(id, &[1u8; 5000]).unwrap();
    net.run_until(Duration::from_millis(300), |_| false);
    assert!(!net.client_events.contains(&Event::StreamDrained(id)));
}

fn pos(events: &[Event], e: &Event) -> Option<usize> {
    events.iter().position(|x| x == e)
}

#[test]
fn a_stream_drains_when_its_queue_empties_before_it_is_acknowledged() {
    let mut net = drain_net();
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.client_events.contains(&Event::Connected) && n.server_events.contains(&Event::Connected)
    }));
    let id = net.client.open_stream(Dir::Uni).unwrap();
    // Nothing written, nothing drained.
    net.run_until(Duration::from_millis(50), |_| false);
    assert!(!net.client_events.contains(&Event::StreamDrained(id)));
    net.client.stream_write(id, &[7u8; 20_000]).unwrap();
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.client_events.contains(&Event::StreamDrained(id))
    }));
    // The queue emptied (bytes are in flight) before the acknowledgment arrived: with the
    // virtual network delay the commit cannot be there yet.
    assert!(!net.client_events.contains(&Event::StreamCommitted(id)));
    // Another write refills the queue and drains it again.
    let first = net
        .client_events
        .iter()
        .filter(|e| **e == Event::StreamDrained(id))
        .count();
    net.client.stream_write(id, &[8u8; 100]).unwrap();
    net.client.stream_finish(id).unwrap();
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.client_events.contains(&Event::StreamCommitted(id))
    }));
    let all = net
        .client_events
        .iter()
        .filter(|e| **e == Event::StreamDrained(id))
        .count();
    assert!(all > first, "second write drained again");
    let last_drained = net
        .client_events
        .iter()
        .rposition(|e| *e == Event::StreamDrained(id))
        .unwrap();
    assert!(last_drained < pos(&net.client_events, &Event::StreamCommitted(id)).unwrap());
}

#[test]
fn a_loss_that_needs_retransmission_drains_again() {
    let mut net = drain_net();
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.client_events.contains(&Event::Connected) && n.server_events.contains(&Event::Connected)
    }));
    let mut n = 0u32;
    net.loss = Box::new(move |from_client, _| {
        n += 1;
        from_client && n.is_multiple_of(2)
    });
    let id = net.client.open_stream(Dir::Uni).unwrap();
    net.client.stream_write(id, &[1u8; 6_000]).unwrap();
    net.client.stream_finish(id).unwrap();
    assert!(net.run_until(Duration::from_secs(20), |n| {
        n.client_events.contains(&Event::StreamCommitted(id))
    }));
    let drains = net
        .client_events
        .iter()
        .filter(|e| **e == Event::StreamDrained(id))
        .count();
    assert!(
        drains >= 2,
        "drained after the first pass and after retransmission: {drains}"
    );
}

/// Every datagram `$from` has to send now.
macro_rules! datagrams {
    ($from:expr, $now:expr) => {{
        let mut all = vec![];
        let mut buf = [0u8; 1500];
        while let Some(n) = $from.poll_transmit($now, &mut buf) {
            all.push(buf[..n].to_vec());
        }
        all
    }};
}

/// A client whose question was answered with a bare FIN, which overtook the ACK of the question.
/// `stop`: it asked the server not to answer. Returns the stream and whether it was closed.
fn answered_before_acked(stop: bool) -> (Net, u64, bool) {
    let mut net = Net::new();
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.client_events.contains(&Event::Connected) && n.server_events.contains(&Event::Connected)
    }));
    // What is left of the handshake; not longer, or the connection would idle out.
    for _ in 0..4 {
        net.step();
    }
    let id = net.client.open_stream(Dir::Bi).unwrap();
    net.client.stream_write(id, b"question").unwrap();
    net.client.stream_finish(id).unwrap();
    let server = net.server.as_mut().unwrap();
    for mut d in datagrams!(net.client, net.now) {
        server.handle_datagram(net.now, &mut d);
    }
    if stop {
        net.client.stream_stop_sending(id, 1).unwrap();
    }
    let now = net.now + Duration::from_millis(30);
    server.handle_timeout(now);
    let ack = datagrams!(server, now);
    assert_eq!(ack.len(), 1);
    server.stream_finish(id).unwrap();
    let answer = datagrams!(server, now);
    assert_eq!(answer.len(), 1);
    for mut d in answer.into_iter().chain(ack) {
        net.client.handle_datagram(now, &mut d);
    }
    let mut closed = false;
    while let Some(e) = net.client.poll_event() {
        closed |= e == Event::StreamClosed(id);
    }
    (net, id, closed)
}

/// Otherwise the application would find it unknown and never learn how it ended.
#[test]
fn a_stream_stays_until_its_end_was_read() {
    let (mut net, id, closed) = answered_before_acked(false);
    assert!(!closed);
    let mut buf = [0u8; 8];
    assert_eq!(net.client.stream_read(id, &mut buf), Ok((0, true)));
    assert_eq!(net.client.stream_count(), 0);
}

#[test]
fn a_stream_nobody_wants_to_read_does_not_stay() {
    let (net, _, closed) = answered_before_acked(true);
    assert!(closed);
    assert_eq!(net.client.stream_count(), 0);
}
