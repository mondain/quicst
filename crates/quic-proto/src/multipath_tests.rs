//! Multipath (RFC 10069) against a peer that breaks the rules: frames are handed to a connection
//! as if they had arrived in an authentic 1-RTT packet.

use crate::common::Net;
use crate::{Config, Connection, Event};
use quicst_wire::{ConnectionId, Frame, VarInt, Writer, write_path_ack};
use std::time::Duration;

const PROTOCOL_VIOLATION: u64 = 0xa;

fn cfg(max_paths: u32) -> Config {
    Config {
        max_paths,
        ..Config::default()
    }
}

fn connected(client: Config, server: Config) -> Net {
    let mut net = Net::with_config(client, server);
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.client_events.contains(&Event::Connected) && n.server_events.contains(&Event::Connected)
    }));
    net
}

fn encode(f: Frame<'_>) -> Vec<u8> {
    let mut buf = [0u8; 128];
    let mut w = Writer::new(&mut buf);
    f.encode(&mut w).unwrap();
    w.written().to_vec()
}

/// The transport error a connection closes with, if it is closing by its own decision.
fn close_code(c: &mut Connection, net_now: crate::Instant) -> Option<u64> {
    c.handle_timeout(net_now + Duration::from_secs(60));
    std::iter::from_fn(|| c.poll_event()).find_map(|e| match e {
        Event::Closed(r) if !r.remote && !r.app => Some(r.code),
        _ => None,
    })
}

#[test]
fn multipath_frames_are_refused_when_not_negotiated() {
    let v = VarInt::from_u32;
    let mut ack = [0u8; 32];
    let mut w = Writer::new(&mut ack);
    write_path_ack(&mut w, 0, v(0), [(0, 0)], None).unwrap();
    let path_id = v(0);
    let mut frames = vec![w.written().to_vec()];
    frames.extend(
        [
            Frame::PathAbandon {
                path_id,
                error_code: v(0),
            },
            Frame::PathStatusBackup {
                path_id,
                sequence: v(0),
            },
            Frame::PathStatusAvailable {
                path_id,
                sequence: v(0),
            },
            Frame::PathNewConnectionId {
                path_id,
                sequence: v(9),
                retire_prior_to: v(0),
                cid: ConnectionId::new(&[7; 8]).unwrap(),
                reset_token: [1; 16],
            },
            Frame::PathRetireConnectionId {
                path_id,
                sequence: v(0),
            },
            Frame::MaxPathId(v(1)),
            Frame::PathsBlocked(v(0)),
            Frame::PathCidsBlocked {
                path_id,
                next_sequence: v(1),
            },
        ]
        .map(encode),
    );
    for f in frames {
        let mut net = connected(cfg(1), cfg(1));
        let now = net.now;
        net.client.fuzz_receive_frames(now, &f);
        assert_eq!(
            close_code(&mut net.client, now),
            Some(PROTOCOL_VIOLATION),
            "frame {f:02x?}"
        );
    }
}

/// The path limit each side was told: the client's by the server and the server's by the client.
fn limits_seen(net: &Net) -> [Option<u64>; 2] {
    let seen = |c: &Connection| Some(c.peer.as_ref()?.initial_max_path_id?.get());
    [seen(&net.client), seen(net.server.as_ref().unwrap())]
}

#[test]
fn the_default_does_not_send_the_parameter() {
    assert_eq!(Config::default().max_paths, 1);
    let net = connected(Config::default(), Config::default());
    assert_eq!(limits_seen(&net), [None, None]);
    // Zero means the same as one.
    assert_eq!(limits_seen(&connected(cfg(0), cfg(0))), [None, None]);
}

#[test]
fn more_than_eight_paths_is_clamped() {
    let net = connected(cfg(9), cfg(3));
    assert_eq!(limits_seen(&net), [Some(2), Some(7)]);
    assert_eq!(
        (net.client.max_path_id_local, net.client.max_path_id_peer),
        (7, 2)
    );
}

/// RFC 10069 section 2.1. A side that does not offer multipath ignores the parameter.
#[test]
fn a_peer_with_a_zero_length_id_is_refused() {
    for (offer, want) in [(2, Some(PROTOCOL_VIOLATION)), (1, None)] {
        let mut net = connected(cfg(1), cfg(offer));
        let server = net.server.as_mut().unwrap();
        // Our own client never uses an empty ID, so pretend it did.
        let empty = ConnectionId::new(&[]).unwrap();
        server.path0.dcid = empty;
        let mut p = server.peer.unwrap();
        p.initial_source_connection_id = Some(empty);
        assert!(server.validate_peer_params(&p).is_ok());
        p.initial_max_path_id = Some(VarInt::from_u32(1));
        let got = server.validate_peer_params(&p).err().map(|(code, _)| code);
        assert_eq!(got, want);
    }
}
