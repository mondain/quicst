//! Resource limits that keep an unauthenticated or misbehaving peer from pinning memory.

mod common;
use common::Net;
use quicst_proto::{Config, Event};
use std::time::Duration;

#[test]
fn a_handshake_that_never_completes_is_closed_after_the_handshake_timeout() {
    let mut net = Net::new();
    // Nothing reaches the server, so the client can only retransmit its Initial.
    net.loss = Box::new(|_, _| true);
    let closed = net.run_until(Duration::from_secs(15), |n| {
        n.client_events
            .iter()
            .any(|e| matches!(e, Event::Closed(_)))
    });
    assert!(closed, "still handshaking after 15 s");
    let Some(Event::Closed(r)) = net
        .client_events
        .iter()
        .find(|e| matches!(e, Event::Closed(_)))
    else {
        unreachable!()
    };
    assert_eq!(r.reason, "handshake timeout");
}

#[test]
fn the_receive_datagram_queue_is_bounded() {
    // The virtual clock jumps to the next timer when traffic stops; keep idle out of the way.
    let cfg = || {
        let mut c = Config::default();
        c.max_idle_timeout = Duration::from_secs(3600);
        c.keep_alive_interval = Duration::from_secs(1);
        c
    };
    let mut net = Net::with_config(cfg(), cfg());
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.client_events.contains(&Event::Connected) && n.server_events.contains(&Event::Connected)
    }));
    // The server application never reads. Push well over the 1 MiB cap through.
    let mut sent = 0usize;
    for _ in 0..40 {
        while net.client.send_datagram(vec![1u8; 1000]) {
            sent += 1;
        }
        let until = net.now + Duration::from_millis(100);
        net.run_until(Duration::from_millis(100), |n| n.now >= until);
    }
    assert!(sent > 1500, "only {sent} datagrams were offered");
    let server = net.server.as_mut().unwrap();
    let mut held = 0usize;
    while let Some(d) = server.recv_datagram() {
        held += d.len();
    }
    assert!(held > 0, "nothing was delivered");
    assert!(held <= 1 << 20, "queue held {held} bytes");
    let ev: Vec<_> = net
        .server_events
        .iter()
        .filter(|e| matches!(e, Event::Closed(_)))
        .collect();
    assert!(!net.server.as_ref().unwrap().is_closed(), "closed: {ev:?}");
}
