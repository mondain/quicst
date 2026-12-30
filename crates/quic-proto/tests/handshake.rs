mod common;
use common::Net;
use quicst_proto::{Config, Dir, Event};
use std::time::Duration;

fn connected(net: &Net) -> bool {
    net.client_events.contains(&Event::Connected) && net.server_events.contains(&Event::Connected)
}

#[test]
fn handshake_completes_over_a_clean_network() {
    let mut net = Net::new();
    assert!(
        net.run_until(Duration::from_secs(5), |n| connected(n)),
        "events: {:?} / {:?}",
        net.client_events,
        net.server_events
    );
    assert_eq!(net.client.alpn(), Some(&b"test"[..]));
    assert_eq!(net.server.as_ref().unwrap().alpn(), Some(&b"test"[..]));
    // Roughly 1.5 to 2 round trips of 20 ms.
    assert!(
        net.now.as_micros() - 1_000_000 < 200_000,
        "took {} us",
        net.now.as_micros() - 1_000_000
    );
}

#[test]
fn a_stream_carries_data_and_fin_in_order() {
    let mut net = Net::new();
    assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
    let id = net.client.open_stream(Dir::Bi).expect("stream credit");
    let payload: Vec<u8> = (0..300_000u32).map(|i| (i * 31 % 251) as u8).collect();
    let mut written = 0;
    let mut got: Vec<u8> = vec![];
    let mut fin = false;
    let ok = net.run_until(Duration::from_secs(20), |n| {
        if written < payload.len() {
            written += n.client.stream_write(id, &payload[written..]).unwrap();
            if written == payload.len() {
                n.client.stream_finish(id).unwrap();
            }
        }
        if let Some(s) = n.server.as_mut() {
            let mut buf = vec![0u8; 65536];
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
    assert!(ok, "got {} of {} bytes", got.len(), payload.len());
    assert_eq!(got, payload);
}

#[test]
fn a_datagram_is_delivered() {
    let mut net = Net::new();
    assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
    assert!(net.client.send_datagram(b"ping".to_vec()));
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.server_events.contains(&Event::DatagramReceived)
    }));
    assert_eq!(
        net.server.as_mut().unwrap().recv_datagram().unwrap(),
        b"ping"
    );
}

#[test]
fn the_datagram_queue_is_bounded_and_drains() {
    let mut net = Net::new();
    assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
    // Nothing is pumped while queueing, so the queue fills and then refuses.
    let mut accepted = 0;
    while net.client.send_datagram(vec![7u8; 1000]) {
        accepted += 1;
        assert!(accepted <= 2000, "queue never filled");
    }
    assert!(accepted >= 100, "accepted only {accepted}");
    // Once the packets go out, there is room again.
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.server_events.contains(&Event::DatagramReceived)
    }));
    assert!(net.client.send_datagram(vec![7u8; 1000]));
}

#[test]
fn close_reaches_the_peer() {
    let mut net = Net::new();
    assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
    let now = net.now;
    net.client.close(now, 42, "bye");
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.server_events
            .iter()
            .any(|e| matches!(e, Event::Closed(_)))
    }));
    let Some(Event::Closed(r)) = net
        .server_events
        .iter()
        .find(|e| matches!(e, Event::Closed(_)))
    else {
        unreachable!()
    };
    assert_eq!(
        (r.code, r.remote, r.app, r.reason.as_str()),
        (42, true, true, "bye")
    );
}

/// msquic and others send the server's Initial and Handshake packets in one datagram. The
/// Handshake packet can only be read after TLS has processed the Initial before it.
#[test]
fn coalesced_initial_and_handshake_packets_are_all_processed() {
    let mut net = Net::new();
    net.coalesce_s2c = true;
    assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
    let took = net.now.as_micros() - 1_000_000;
    assert!(
        took < 60_000,
        "handshake took {took} us (a dropped packet waits for a probe timeout)"
    );
    assert_eq!(net.client.stats().dropped_packets, 0);
}

/// Move data both ways while one side starts several key updates. Both directions must keep
/// flowing intact with no packet dropped as undecryptable: a peer that flips the key phase
/// bit must be followed (RFC 9001 section 6).
fn key_updates_keep_data_flowing(client_initiates: bool, lossy: bool) {
    let mut net = Net::new();
    if lossy {
        let mut n = 0u64;
        net.loss = Box::new(move |_, _| {
            n += 1;
            n.is_multiple_of(37)
        });
    }
    assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
    let id = net.client.open_stream(Dir::Bi).expect("stream credit");
    let up: Vec<u8> = (0..600_000u32).map(|i| (i * 31 % 251) as u8).collect();
    let down: Vec<u8> = (0..600_000u32).map(|i| (i * 17 % 241) as u8).collect();
    let (mut up_written, mut down_written) = (0, 0);
    let (mut up_got, mut down_got): (Vec<u8>, Vec<u8>) = (vec![], vec![]);
    let (mut up_fin, mut down_fin) = (false, false);
    let mut updates = 0;
    let mut steps = 0u64;
    let ok = net.run_until(Duration::from_secs(60), |n| {
        steps += 1;
        if steps.is_multiple_of(3) && updates < 6 {
            let started = if client_initiates {
                n.client.initiate_key_update()
            } else {
                n.server.as_mut().unwrap().initiate_key_update()
            };
            updates += usize::from(started);
        }
        if up_written < up.len() {
            up_written += n.client.stream_write(id, &up[up_written..]).unwrap();
            if up_written == up.len() {
                n.client.stream_finish(id).unwrap();
            }
        }
        let mut buf = vec![0u8; 65536];
        if let Some(s) = n.server.as_mut() {
            if down_written < down.len() {
                down_written += s.stream_write(id, &down[down_written..]).unwrap_or(0);
                if down_written == down.len() {
                    s.stream_finish(id).unwrap();
                }
            }
            while let Ok((k, f)) = s.stream_read(id, &mut buf) {
                up_got.extend_from_slice(&buf[..k]);
                up_fin |= f;
                if k == 0 {
                    break;
                }
            }
        }
        while let Ok((k, f)) = n.client.stream_read(id, &mut buf) {
            down_got.extend_from_slice(&buf[..k]);
            down_fin |= f;
            if k == 0 {
                break;
            }
        }
        up_fin && down_fin
    });
    assert!(
        ok,
        "up {} of {}, down {} of {}",
        up_got.len(),
        up.len(),
        down_got.len(),
        down.len()
    );
    assert_eq!(up_got, up);
    assert_eq!(down_got, down);
    assert!(updates >= 2, "only {updates} key updates happened");
    assert_eq!(
        net.client.stats().dropped_packets,
        0,
        "client dropped packets"
    );
    assert_eq!(
        net.server.as_ref().unwrap().stats().dropped_packets,
        0,
        "server dropped packets"
    );
}

#[test]
fn a_client_started_key_update_is_followed_by_the_server() {
    key_updates_keep_data_flowing(true, false);
}

#[test]
fn a_server_started_key_update_is_followed_by_the_client() {
    key_updates_keep_data_flowing(false, false);
}

#[test]
fn key_updates_survive_packet_loss() {
    key_updates_keep_data_flowing(true, true);
}

fn mtu_after_transfer(link_limit: Option<usize>, ceiling: usize) -> (usize, usize) {
    let ccfg = {
        let mut c = Config::default();
        c.max_mtu = ceiling;
        c
    };
    let scfg = {
        let mut c = Config::default();
        c.max_mtu = ceiling;
        c
    };
    let mut net = Net::with_config(ccfg, scfg);
    if let Some(limit) = link_limit {
        net.link_mtu = limit;
    }
    assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
    let id = net.client.open_stream(Dir::Bi).unwrap();
    let payload = vec![7u8; 400_000];
    let (mut written, mut got) = (0, 0);
    let ok = net.run_until(Duration::from_secs(30), |n| {
        if written < payload.len() {
            written += n.client.stream_write(id, &payload[written..]).unwrap();
            if written == payload.len() {
                n.client.stream_finish(id).unwrap();
            }
        }
        let mut buf = vec![0u8; 65536];
        let mut fin = false;
        if let Some(s) = n.server.as_mut() {
            while let Ok((k, f)) = s.stream_read(id, &mut buf) {
                got += k;
                fin |= f;
                if k == 0 {
                    break;
                }
            }
        }
        fin
    });
    assert!(ok, "transfer stalled at {got} bytes");
    assert_eq!(got, payload.len());
    // The transfer can finish before the search has.
    net.run_until(Duration::from_secs(2), |_| false);
    (
        net.client.max_datagram_size(),
        net.server.as_ref().unwrap().max_datagram_size(),
    )
}

/// With nothing in the way, probing reaches the configured ceiling on both sides.
#[test]
fn the_datagram_size_grows_to_the_ceiling_on_a_clear_path() {
    assert_eq!(mtu_after_transfer(None, 1452), (1452, 1452));
}

/// A path that silently drops anything larger than 1350 bytes is found by bisection: the size
/// settles within one search step (16 bytes) below the limit and never above it.
#[test]
fn the_datagram_size_settles_just_under_a_path_limit() {
    let (c, s) = mtu_after_transfer(Some(1350), 1452);
    assert!((1334..=1350).contains(&c), "client settled at {c}");
    assert!((1334..=1350).contains(&s), "server settled at {s}");
}

/// Probes lost to a smaller path MTU are not congestion (RFC 9000 section 14.4): the transfer
/// takes no longer than one that never probes.
#[test]
fn lost_mtu_probes_do_not_slow_a_transfer() {
    let time = |ceiling: usize| {
        let mut c = Config::default();
        c.max_mtu = ceiling;
        let mut net = Net::with_config(c.clone(), c);
        net.link_mtu = 1380;
        assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
        let id = net.client.open_stream(Dir::Uni).unwrap();
        let payload = vec![7u8; 5_000_000];
        let (start, mut written, mut got) = (net.now, 0, 0);
        let mut buf = vec![0u8; 65536];
        assert!(net.run_until(Duration::from_secs(60), |n| {
            written += n.client.stream_write(id, &payload[written..]).unwrap();
            let s = n.server.as_mut().unwrap();
            while let Ok((k, _)) = s.stream_read(id, &mut buf) {
                if k == 0 {
                    break;
                }
                got += k;
            }
            got == payload.len()
        }));
        (
            net.now.saturating_since(start),
            net.client.stats().mtu_probes_lost,
        )
    };
    let (probing, lost) = time(1452);
    let (fixed, none) = time(1200);
    assert!(lost >= 1 && none == 0, "{lost} and {none} probes lost");
    assert!(
        probing < fixed * 3 / 2,
        "{probing:?} with probing, {fixed:?} without"
    );
}

/// A path that only carries the 1200-byte minimum is left alone.
#[test]
fn a_minimum_size_path_stays_at_1200() {
    assert_eq!(mtu_after_transfer(Some(1200), 1452), (1200, 1200));
}

/// Probing can be turned off by making the ceiling equal to the starting size.
#[test]
fn probing_can_be_disabled() {
    assert_eq!(mtu_after_transfer(None, 1200), (1200, 1200));
}

/// The path shrinks after the datagram size was raised: every larger packet silently vanishes.
/// Repeated probe timeouts must drop the size back so the transfer still completes.
#[test]
fn a_path_that_shrinks_after_probing_is_recovered_by_falling_back() {
    let cfg = {
        let mut c = Config::default();
        c.max_mtu = 1452;
        c
    };
    let mut net = Net::with_config(cfg.clone(), cfg);
    assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
    let id = net.client.open_stream(Dir::Bi).unwrap();
    let payload = vec![9u8; 600_000];
    let (mut written, mut got) = (0, 0);
    let mut shrunk = false;
    let ok = net.run_until(Duration::from_secs(120), |n| {
        if !shrunk && n.client.max_datagram_size() >= 1400 && got > 50_000 {
            // Grown and flowing: now cut the path below the grown size.
            n.link_mtu = 1250;
            shrunk = true;
        }
        if written < payload.len() {
            written += n.client.stream_write(id, &payload[written..]).unwrap();
            if written == payload.len() {
                n.client.stream_finish(id).unwrap();
            }
        }
        let mut buf = vec![0u8; 65536];
        let mut fin = false;
        if let Some(s) = n.server.as_mut() {
            while let Ok((k, f)) = s.stream_read(id, &mut buf) {
                got += k;
                fin |= f;
                if k == 0 {
                    break;
                }
            }
        }
        fin
    });
    assert!(
        shrunk,
        "the path never grew, so the test did not exercise the case"
    );
    assert!(ok, "transfer stalled at {got} bytes");
    assert_eq!(got, payload.len());
    assert!(net.client.stats().pmtu_black_holes >= 1);
    assert!(net.client.max_datagram_size() <= 1250);
}

/// RFC 9001 section 5.7: until the client's last handshake message has been checked, its 1-RTT
/// data must not reach the application, which could act on it for a client not yet authenticated.
#[test]
fn a_server_reads_no_stream_data_before_the_handshake_is_complete() {
    for lost in 2..6 {
        let mut net = Net::new();
        net.loss = Box::new(move |from_client, idx| from_client && idx == lost);
        assert!(net.run_until(Duration::from_secs(5), |n| {
            n.client_events.contains(&Event::Connected)
        }));
        let id = net.client.open_stream(Dir::Bi).unwrap();
        net.client.stream_write(id, b"request").unwrap();
        net.client.stream_finish(id).unwrap();
        let (mut got, mut buf) = (Vec::new(), [0u8; 64]);
        net.run_until(Duration::from_secs(5), |n| {
            if let Some(s) = n.server.as_mut()
                && let Ok((k, _)) = s.stream_read(id, &mut buf)
                && k > 0
            {
                assert!(!s.is_handshaking(), "read early, datagram {lost} lost");
                got.extend_from_slice(&buf[..k]);
            }
            got.len() == 7
        });
        assert_eq!(
            got, b"request",
            "resent and delivered, datagram {lost} lost"
        );
        assert_eq!(net.server_events[0], Event::Connected);
    }
}
