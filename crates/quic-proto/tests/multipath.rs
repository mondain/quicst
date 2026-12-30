//! Multipath (RFC 10069) between two engine connections.
mod common;
use common::multi::{MultiNet, addr};
use common::{Net, configs};
use quicst_proto::{Config, Dir, Event, PathError, PathState};
use std::sync::Arc;
use std::time::Duration;

fn cfg(max_paths: u32) -> Config {
    let mut c = Config::default();
    c.max_paths = max_paths;
    c
}

fn connected(net: &Net) -> bool {
    net.client_events.contains(&Event::Connected) && net.server_events.contains(&Event::Connected)
}

fn connect(client: Config, server: Config) -> Net {
    let mut net = Net::with_config(client, server);
    assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
    net
}

/// Send `data` from the client on a new stream and return what the server read, to the end.
fn upload(net: &mut Net, data: &[u8], limit: Duration) -> Vec<u8> {
    let id = net.client.open_stream(Dir::Bi).unwrap();
    let (mut written, mut got, mut fin) = (0, Vec::new(), false);
    let mut buf = vec![0u8; 65536];
    net.run_until(limit, |n| {
        if written < data.len() {
            written += n.client.stream_write(id, &data[written..]).unwrap_or(0);
            if written == data.len() {
                n.client.stream_finish(id).unwrap();
            }
        }
        while let Some(Ok((k, f))) = n.server.as_mut().map(|s| s.stream_read(id, &mut buf)) {
            got.extend_from_slice(&buf[..k]);
            fin |= f;
            if k == 0 {
                break;
            }
        }
        fin
    });
    assert!(fin, "the stream ended");
    got
}

#[test]
fn negotiated_only_when_both_offer() {
    for (c, s) in [(1, 1), (1, 2), (2, 1), (2, 2)] {
        let mut net = connect(cfg(c), cfg(s));
        let both = c == 2 && s == 2;
        assert_eq!(net.client.multipath_active(), both, "client {c} {s}");
        assert_eq!(
            net.server.as_ref().unwrap().multipath_active(),
            both,
            "server {c} {s}"
        );
        assert_eq!(upload(&mut net, b"hello", Duration::from_secs(5)), b"hello");
    }
}

/// The path limit of the earlier connection must not carry over (section 2.1).
#[test]
fn resumption_does_not_remember_the_path_limit() {
    let (c, s) = configs();
    let mut c = Arc::try_unwrap(c).ok().unwrap();
    c.enable_early_data = true;
    let mut s = Arc::try_unwrap(s).ok().unwrap();
    s.max_early_data_size = u32::MAX;
    let (c, s) = (Arc::new(c), Arc::new(s));

    let mut first = Net::with_tls(cfg(2), cfg(2), c.clone(), s.clone());
    assert!(first.run_until(Duration::from_secs(5), |n| connected(n)));
    assert!(first.client.multipath_active());
    first.run_until(Duration::from_secs(2), |_| false);

    let mut net = Net::with_tls(cfg(2), cfg(1), c, s);
    assert!(net.client.can_send_early_data());
    assert!(!net.client.multipath_active());
    assert_eq!(upload(&mut net, b"early", Duration::from_secs(5)), b"early");
    assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
    assert!(net.server.as_ref().unwrap().early_packets_received() > 0);
    assert!(!net.client.multipath_active());
    assert!(!net.server.as_ref().unwrap().multipath_active());
}

/// The peer's parameters count only once the handshake is complete, so a server must not act on
/// 1-RTT packets that overtake the client's last handshake message (RFC 9001 section 5.7).
#[test]
fn the_server_reads_no_1_rtt_packet_before_the_handshake_is_complete() {
    for lost in 2..6 {
        let mut net = Net::with_config(cfg(2), cfg(2));
        net.loss = Box::new(move |from_client, idx| from_client && idx == lost);
        assert!(net.run_until(Duration::from_secs(5), |n| {
            n.client_events.contains(&Event::Connected)
        }));
        assert_eq!(upload(&mut net, b"hello", Duration::from_secs(5)), b"hello");
        assert_eq!(net.server_events[0], Event::Connected, "datagram {lost}");
        assert!(net.server.as_ref().unwrap().multipath_active());
    }
}

#[test]
fn key_updates_work_with_multipath() {
    let mut c = cfg(2);
    c.key_update_interval = 200;
    let mut net = connect(c.clone(), c);
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    net.loss = Box::new(move |_, _| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % 100 < 5
    });
    let data: Vec<u8> = (0..4u32 << 20).map(|i| (i * 31 % 251) as u8).collect();
    let got = upload(&mut net, &data, Duration::from_secs(300));
    assert!(got == data, "data intact across key updates");
    for (who, s) in [
        ("client", net.client.stats()),
        ("server", net.server.as_ref().unwrap().stats()),
    ] {
        assert!(s.key_updates >= 3, "{who} updated {} times", s.key_updates);
        assert_eq!(s.dropped_packets, 0, "{who} could not decrypt");
    }
}

/// RFC 10069 section 2.5: wait three PTOs after the last update was acknowledged.
#[test]
fn no_update_starts_within_three_ptos_of_the_last() {
    for client_starts in [true, false] {
        let mut net = connect(cfg(2), cfg(2));
        // A few exchanges, so the round trip time has settled.
        for _ in 0..20 {
            upload(&mut net, &[1; 5000], Duration::from_secs(5));
        }
        assert!(if client_starts {
            net.client.initiate_key_update()
        } else {
            net.server.as_mut().unwrap().initiate_key_update()
        });
        // Each side switches when it hears the other use the new key.
        let updates = |n: &Net| {
            let server = n.server.as_ref().unwrap().stats();
            (n.client.stats().key_updates, server.key_updates)
        };
        for _ in 0..10 {
            if updates(&net) != (1, 1) {
                upload(&mut net, &[2; 5000], Duration::from_secs(5));
            }
        }
        assert_eq!(updates(&net), (1, 1));
        assert!(!net.client.initiate_key_update(), "too early");
        assert!(!net.server.as_mut().unwrap().initiate_key_update());
        // Long enough for the acknowledgements to arrive, and then for the wait to pass.
        for _ in 0..5 {
            upload(&mut net, &[3; 5000], Duration::from_secs(5));
        }
        net.now = net.now + Duration::from_secs(1);
        upload(&mut net, &[3; 5000], Duration::from_secs(5));
        assert!(net.client.initiate_key_update(), "late enough");
    }
}

// ---- opening paths ------------------------------------------------------------------------

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// Client to server on one stream, exactly once and in order.
fn send_over(net: &mut MultiNet, len: usize, limit: Duration) {
    let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
    let id = net.client.open_stream(Dir::Bi).unwrap();
    let (mut written, mut got, mut fin) = (0, Vec::new(), false);
    let mut buf = vec![0u8; 65536];
    net.run_until(limit, |n| {
        if written < len {
            written += n.client.stream_write(id, &data[written..]).unwrap();
            if written == len {
                n.client.stream_finish(id).unwrap();
            }
        }
        while let Ok((k, f)) = n.server().stream_read(id, &mut buf) {
            got.extend_from_slice(&buf[..k]);
            fin |= f;
            if k == 0 {
                break;
            }
        }
        fin
    });
    assert!(fin, "got {} of {len} bytes", got.len());
    assert!(got == data, "bytes differ");
}

#[test]
fn two_links_carry_a_plain_connection() {
    let mut net = MultiNet::connected(1);
    send_over(&mut net, 1 << 20, secs(60));
    assert!(net.log.iter().all(|s| s.link == 0));
}

#[test]
fn a_second_path_opens_and_validates() {
    let mut net = MultiNet::connected(2);
    let start = net.now;
    assert_eq!(net.client.path_state(1), None);
    assert_eq!(net.open(true), Ok(1));
    assert_eq!(net.client.path_state(1), Some(PathState::Validating));
    net.run_for(Duration::from_millis(400));
    for (events, c) in [
        (&net.client_events, &net.client),
        (&net.server_events, net.server.as_ref().unwrap()),
    ] {
        assert!(events.contains(&Event::PathUsable(1)));
        assert_eq!(c.path_state(1), Some(PathState::Usable));
        assert_eq!(c.path_state(0), Some(PathState::Usable));
    }
    assert!(net.sent(1, true, start) > 0 && net.sent(1, false, start) > 0);
    // The backup path stays quiet while the first one carries the data.
    let start = net.now;
    send_over(&mut net, 1 << 20, secs(60));
    assert_eq!(net.sent(1, true, start), 0);
    assert_eq!(net.sent(1, false, start), 0);
}

#[test]
fn open_path_says_why_not() {
    let mut off = MultiNet::connected(1);
    assert_eq!(off.open(false), Err(PathError::NotNegotiated));
    let mut net = MultiNet::connected(2);
    let now = net.now;
    let there = Some(net.links[1].addr);
    assert_eq!(
        net.server().open_path(now, None, there, false),
        Err(PathError::Forbidden),
        "only clients open paths"
    );
    assert_eq!(net.open(false), Ok(1));
    assert_eq!(net.open(false), Err(PathError::NoPathId));
}

/// RFC 10069 section 3.1 and RFC 9000 section 8.
#[test]
fn the_server_sends_at_most_three_times_what_it_got_on_a_new_path() {
    let mut net = MultiNet::connected(2);
    let start = net.now;
    net.open(false).unwrap();
    // The client hears nothing back, so the server stays unsure about the address.
    net.links[1].up_s2c = false;
    net.run_for(secs(2));
    let bytes = |c: bool| -> usize {
        (net.log.iter())
            .filter(|s| s.link == 1 && s.from_client == c && s.at >= start)
            .map(|s| s.data.len())
            .sum()
    };
    assert!(bytes(false) > 0);
    assert!(bytes(false) <= 3 * bytes(true));
    assert!(!net.server_events.contains(&Event::PathUsable(1)));
}

#[test]
fn a_path_that_never_answers_is_abandoned() {
    let mut net = MultiNet::connected(2);
    net.links[1].up_c2s = false;
    net.open(false).unwrap();
    net.run_for(secs(5));
    let gone = |e: &Event| matches!(e, Event::PathClosed(1, _));
    assert!(net.client_events.iter().any(gone));
    assert!(!net.client_events.contains(&Event::PathUsable(1)));
    send_over(&mut net, 100_000, secs(5));
    // Its ID is used up; the next one works, once both sides have forgotten the first.
    net.links[1].up_c2s = true;
    net.run_for(secs(4));
    assert_eq!(net.open_usable(false), 2);
}

fn remote_of(c: &quicst_proto::Connection, id: u32) -> Option<std::net::SocketAddr> {
    c.paths().iter().find(|p| p.id == id)?.remote
}

/// RFC 10069 section 3.1.2: a new address on a known path ID moves that path and no other.
#[test]
fn rebinding_moves_only_its_own_path() {
    let mut net = MultiNet::connected(2);
    net.open_usable(false);
    let moved = addr("10.0.1.77:6000");
    net.links[1].nat = Some(moved);
    net.client.ping_path(1).unwrap();
    net.run_for(secs(1));
    assert_eq!(remote_of(net.server(), 1), Some(moved));
    assert_eq!(remote_of(net.server(), 0), Some(net.links[0].addr));
    assert_eq!(net.server().path_state(1), Some(PathState::Usable));
    send_over(&mut net, 100_000, secs(5));
}

#[test]
fn ids_keep_the_worker_index_on_every_path() {
    let mut server = cfg(4);
    server.cid_shard = Some(0xa7);
    let mut net = MultiNet::connected_with(cfg(4), server);
    net.open_usable(false);
    let mut seen = 0;
    while let Some(id) = net.server().poll_new_local_cid() {
        assert_eq!(id.as_slice()[0], 0xa7);
        seen += 1;
    }
    assert!(
        seen >= 3 + 3,
        "{seen} IDs: spares of path 0 and one for each other path"
    );
    let short = |s: &&common::multi::Sent| s.link == 1 && s.from_client && s.data[0] & 0x80 == 0;
    assert!(net.log.iter().filter(short).all(|s| s.data[1] == 0xa7));
}

// ---- closing paths ------------------------------------------------------------------------

#[test]
fn abandon_is_answered_and_the_id_is_not_reused() {
    for from_client in [true, false] {
        let mut net = MultiNet::connected(2);
        net.open_usable(false);
        let now = net.now;
        let side = if from_client {
            &mut net.client
        } else {
            net.server.as_mut().unwrap()
        };
        assert_eq!(side.abandon_path(now, 1, 0x3e), Ok(()));
        assert_eq!(side.path_state(1), Some(PathState::Closing));
        assert_eq!(side.abandon_path(now, 1, 0x3e), Err(PathError::NotFound));
        net.run_for(secs(3));
        for (events, c) in [
            (&net.client_events, &net.client),
            (&net.server_events, net.server.as_ref().unwrap()),
        ] {
            let closed = events.iter().filter(|e| **e == Event::PathClosed(1, 0x3e));
            assert_eq!(closed.count(), 1, "started by the client: {from_client}");
            assert_eq!(c.path_state(1), None, "state is gone");
        }
        assert_eq!(net.open_usable(false), 2);
        send_over(&mut net, 100_000, secs(5));
    }
}

/// The driver takes one count from the other: probes in flight on a path that ends are not lost.
#[test]
fn a_path_abandoned_with_an_mtu_probe_in_flight_counts_no_loss() {
    let mut net = MultiNet::connected(2);
    net.open_usable(false);
    let probed = |n: &mut MultiNet| {
        (n.log.iter()).any(|s| s.link == 1 && s.from_client && s.data.len() > 1200)
    };
    assert!(net.run_until(secs(1), probed));
    let now = net.now;
    net.client.abandon_path(now, 1, 0).unwrap();
    let st = net.client.stats();
    assert!(st.mtu_probes_lost <= st.packets_lost, "{st:?}");
}

/// The path the connection started on is no special case.
#[test]
fn path_zero_can_be_abandoned() {
    for from_client in [true, false] {
        let mut net = MultiNet::connected(2);
        net.open_usable(true);
        let now = net.now;
        let side = if from_client {
            &mut net.client
        } else {
            net.server.as_mut().unwrap()
        };
        side.abandon_path(now, 0, 0).unwrap();
        send_over(&mut net, 1 << 20, secs(60));
        net.run_for(secs(3));
        assert_eq!(net.client.path_state(0), None);
        let since = net.now;
        send_over(&mut net, 100_000, secs(5));
        assert_eq!(net.sent(0, true, since) + net.sent(0, false, since), 0);
        assert_eq!(net.open(false), Ok(2));
    }
}

#[test]
fn abandoning_the_last_path_is_refused() {
    let mut net = MultiNet::connected(2);
    let now = net.now;
    assert_eq!(net.client.abandon_path(now, 0, 0), Err(PathError::LastPath));
    assert_eq!(net.client.abandon_path(now, 5, 0), Err(PathError::NotFound));
    // A path that is not validated yet cannot take over.
    net.open(false).unwrap();
    assert_eq!(net.client.abandon_path(now, 0, 0), Err(PathError::LastPath));
    let mut off = MultiNet::connected(1);
    assert_eq!(
        off.client.abandon_path(now, 0, 0),
        Err(PathError::NotNegotiated)
    );
}

#[test]
fn data_only_in_flight_on_an_abandoned_path_is_resent() {
    let mut net = MultiNet::connected(2);
    net.open_usable(true);
    let id = net.client.open_stream(Dir::Bi).unwrap();
    net.links[0].up_c2s = false;
    net.client.stream_write(id, b"only copy").unwrap();
    net.client.stream_finish(id).unwrap();
    net.run_for(Duration::from_millis(1));
    let now = net.now;
    net.client.abandon_path(now, 0, 0).unwrap();
    let mut buf = [0u8; 64];
    let mut got = Vec::new();
    net.run_until(Duration::from_millis(200), |n| {
        if let Ok((k, _)) = n.server().stream_read(id, &mut buf) {
            got.extend_from_slice(&buf[..k]);
        }
        !got.is_empty()
    });
    assert_eq!(got, b"only copy");
}

/// Two paths at most, forty times over: nothing may pile up and the IDs keep coming.
#[test]
fn reopening_forty_times_keeps_working() {
    let mut net = MultiNet::connected(2);
    let mut routed = [0i64; 2];
    let mut after_first = None;
    for round in 1..=40u32 {
        assert_eq!(net.open_usable(false), round);
        let now = net.now;
        net.client.abandon_path(now, round, 0).unwrap();
        net.run_for(secs(3));
        assert_eq!(net.client.path_state(round), None);
        for (n, c) in routed
            .iter_mut()
            .zip([&mut net.client, net.server.as_mut().unwrap()])
        {
            while c.poll_new_local_cid().is_some() {
                *n += 1;
            }
            while c.poll_retired_local_cid().is_some() {
                *n -= 1;
            }
        }
        assert_eq!(*after_first.get_or_insert(routed), routed, "round {round}");
    }
    send_over(&mut net, 100_000, secs(5));
}

/// The path ID limits and the ID pools of both sides must survive losing the frames that raise
/// them.
#[test]
fn opening_and_abandoning_survive_loss() {
    for seed in 1..=20u64 {
        let mut net = MultiNet::connected(3);
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let lossy = move |_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % 100 < 20
        };
        net.links[0].loss = Box::new(lossy);
        for round in 0..6 {
            let mut id = None;
            let opened = net.run_until(secs(20), |n| {
                if id.is_none() {
                    id = n.open(false).ok();
                }
                id.is_some_and(|i| n.client_events.contains(&Event::PathUsable(i)))
            });
            assert!(opened, "seed {seed} round {round}: {id:?}");
            let now = net.now;
            net.client.abandon_path(now, id.unwrap(), 0).unwrap();
        }
        send_over(&mut net, 50_000, secs(60));
    }
}
