//! Automatic key updates and AEAD usage limits (RFC 9001 section 6.6).

mod common;
use common::Net;
use quicst_proto::{Config, Dir, Event};
use std::time::Duration;

fn connected(n: &Net) -> bool {
    n.client_events.contains(&Event::Connected) && n.server_events.contains(&Event::Connected)
}

/// Upload `len` bytes from the client; returns what the server received.
fn upload(net: &mut Net, len: usize, limit: Duration) -> Vec<u8> {
    let id = net.client.open_stream(Dir::Bi).expect("stream credit");
    let data: Vec<u8> = (0..len as u32).map(|i| (i * 31 % 251) as u8).collect();
    let (mut written, mut got) = (0usize, Vec::new());
    let mut fin = false;
    net.run_until(limit, |n| {
        if written < data.len() {
            written += n.client.stream_write(id, &data[written..]).unwrap_or(0);
            if written == data.len() {
                n.client.stream_finish(id).unwrap();
            }
        }
        let mut buf = vec![0u8; 65536];
        if let Some(s) = n.server.as_mut() {
            while let Ok((k, f)) = s.stream_read(id, &mut buf) {
                got.extend_from_slice(&buf[..k]);
                fin |= f;
                if k == 0 {
                    break;
                }
            }
        }
        fin
    });
    got
}

/// With a short interval the connection updates its keys on its own, repeatedly, and neither
/// side drops a packet or loses data across the updates.
#[test]
fn keys_are_updated_on_a_schedule() {
    let cfg = {
        let mut c = Config::default();
        c.key_update_interval = 150;
        c
    };
    let mut net = Net::with_config(cfg.clone(), cfg);
    assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
    let got = upload(&mut net, 3_000_000, Duration::from_secs(60));
    assert_eq!(got.len(), 3_000_000);
    assert!(
        got.iter()
            .enumerate()
            .all(|(i, b)| *b == (i as u32 * 31 % 251) as u8),
        "data intact across key updates"
    );
    let (c, s) = (net.client.stats(), net.server.as_ref().unwrap().stats());
    assert!(c.key_updates >= 5, "client updated {} times", c.key_updates);
    assert!(s.key_updates >= 5, "server updated {} times", s.key_updates);
    assert_eq!(
        c.dropped_packets + s.dropped_packets,
        0,
        "nothing undecryptable"
    );
}

#[test]
fn a_zero_interval_never_updates_on_its_own() {
    let cfg = {
        let mut c = Config::default();
        c.key_update_interval = 0;
        c
    };
    let mut net = Net::with_config(cfg.clone(), cfg);
    assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
    assert_eq!(
        upload(&mut net, 1_000_000, Duration::from_secs(60)).len(),
        1_000_000
    );
    assert_eq!(net.client.stats().key_updates, 0);
}

/// A key may protect only so many packets. With scheduling off and a small cap, the sender
/// stops and closes with AEAD_LIMIT_REACHED (0xf) instead of exceeding it.
#[test]
fn the_packet_limit_closes_the_connection_instead_of_being_exceeded() {
    let cfg = {
        let mut c = Config::default();
        c.key_update_interval = 0;
        c.packet_limit = Some(300);
        c
    };
    let mut net = Net::with_config(cfg, Config::default());
    assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
    let id = net.client.open_stream(Dir::Bi).unwrap();
    let data = vec![9u8; 3_000_000];
    let mut written = 0;
    net.run_until(Duration::from_secs(30), |n| {
        if written < data.len() {
            written += n.client.stream_write(id, &data[written..]).unwrap_or(0);
        }
        n.client_events
            .iter()
            .any(|e| matches!(e, Event::Closed(_)))
    });
    let r = net
        .client_events
        .iter()
        .find_map(|e| match e {
            Event::Closed(r) => Some(r.clone()),
            _ => None,
        })
        .unwrap_or_else(|| {
            panic!(
                "the client closed; sent {} written {written} events {:?}",
                net.client.stats().packets_sent,
                &net.client_events[..net.client_events.len().min(4)]
            )
        });
    assert_eq!((r.code, r.remote), (0xf, false), "{r:?}");
    // Handshake packets and the packets that carry the close are a few dozen at most; the
    // 1-RTT data is capped at the limit (an unlimited sender reaches over a thousand).
    let sent = net.client.stats().packets_sent;
    assert!(sent <= 300 + 50, "sent {sent} packets with a limit of 300");
    assert!(
        sent >= 250,
        "the limit, not something else, ended it ({sent})"
    );
}
