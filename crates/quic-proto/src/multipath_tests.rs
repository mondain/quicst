//! Multipath (RFC 10069) against a peer that breaks the rules: frames are handed to a connection
//! as if they had arrived in an authentic 1-RTT packet.

use crate::common::Net;
use crate::{Config, Connection, Event};
use quicst_wire::{
    ConnectionId, Frame, Frames, Header, PacketType, VarInt, Writer, decode_packet_number,
    write_ack, write_path_ack,
};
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
        server.paths[0].ids.dcid = empty;
        let mut p = server.peer.unwrap();
        p.initial_source_connection_id = Some(empty);
        assert!(server.validate_peer_params(&p).is_ok());
        p.initial_max_path_id = Some(VarInt::from_u32(1));
        let got = server.validate_peer_params(&p).err().map(|(code, _)| code);
        assert_eq!(got, want);
    }
}

/// The payload of the 1-RTT packet in `datagram`, opened with the keys of its receiver.
fn open(rx: &Connection, datagram: &[u8]) -> Vec<u8> {
    let mut d = datagram.to_vec();
    let h = Header::parse(&d, rx.local_cid().len()).unwrap();
    assert_eq!(h.packet_type, PacketType::Short);
    let at = h.pn_offset;
    let keys = rx.spaces[2].recv.as_ref().unwrap();
    let n = keys.unprotect_header(&mut d, at).unwrap();
    let trunc = d[at..at + n].iter().fold(0, |v, b| v << 8 | u64::from(*b));
    let pn = decode_packet_number(rx.paths[0].pn.largest_recv, trunc, n);
    let len = keys.open(0, pn, &mut d, at + n).unwrap();
    d[at + n..at + n + len].to_vec()
}

/// Send one stream frame from the client and return the server's answer, both undelivered to
/// the client.
fn answer_to_a_write(net: &mut Net) -> Vec<u8> {
    // Let the handshake settle, but not run into the idle timeout.
    let settled = net.now + Duration::from_millis(200);
    net.run_until(Duration::from_secs(1), |n| {
        n.now >= settled || n.client.bytes_in_flight() == 0
    });
    let (now, mut buf) = (net.now, vec![0; 2048]);
    let id = net.client.open_stream(crate::Dir::Bi).unwrap();
    net.client.stream_write(id, b"x").unwrap();
    let n = net.client.poll_transmit(now, &mut buf).unwrap();
    let server = net.server.as_mut().unwrap();
    server.handle_datagram(now, &mut buf[..n]);
    let later = now + Duration::from_millis(30);
    server.handle_timeout(later);
    let n = server.poll_transmit(later, &mut buf).unwrap();
    buf.truncate(n);
    buf
}

#[test]
fn one_rtt_packets_are_acknowledged_with_path_ack() {
    for paths in [1, 2] {
        let mut net = connected(cfg(paths), cfg(paths));
        let answer = answer_to_a_write(&mut net);
        let payload = open(&net.client, &answer);
        let acks: Vec<_> = Frames::new(&payload)
            .filter_map(|f| match f.unwrap() {
                Frame::Ack(_) => Some(None),
                Frame::PathAck { path_id, .. } => Some(Some(path_id.get())),
                _ => None,
            })
            .collect();
        assert_eq!(acks, [(paths == 2).then_some(0)], "max_paths {paths}");
        assert!(net.client.bytes_in_flight() > 0);
        let now = net.now + Duration::from_millis(40);
        net.client.handle_datagram(now, &mut answer.clone());
        assert_eq!(net.client.bytes_in_flight(), 0);
    }
}

#[test]
fn plain_ack_still_counts_for_path_zero() {
    let mut net = connected(cfg(2), cfg(2));
    answer_to_a_write(&mut net);
    assert!(net.client.bytes_in_flight() > 0);
    let last = net.client.paths[0].pn.next_pn - 1;
    let mut buf = [0u8; 32];
    let mut w = Writer::new(&mut buf);
    write_ack(&mut w, VarInt::ZERO, [(last, last)], None).unwrap();
    let now = net.now + Duration::from_millis(40);
    net.client.fuzz_receive_frames(now, w.written());
    assert_eq!(net.client.bytes_in_flight(), 0);
    assert_eq!(net.client.close, None);
}

#[test]
fn path_ack_limits() {
    for (path_id, pn, want) in [
        (2, 0, Some(PROTOCOL_VIOLATION)), // above the limit we announced
        (1, 0, None),                     // allowed, but no such path: ignored
        (0, 1 << 40, Some(PROTOCOL_VIOLATION)), // a packet never sent
    ] {
        let mut net = connected(cfg(2), cfg(2));
        let mut buf = [0u8; 32];
        let mut w = Writer::new(&mut buf);
        write_path_ack(&mut w, path_id, VarInt::ZERO, [(pn, pn)], None).unwrap();
        let now = net.now;
        net.client.fuzz_receive_frames(now, w.written());
        let closed = net.client.close.as_ref().map(|c| c.code);
        assert_eq!(closed, want, "path {path_id} packet {pn}");
    }
}
