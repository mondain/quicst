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

// ---- path lifecycle -----------------------------------------------------------------------

use crate::common::multi::{MultiNet, addr};
use crate::{PathError, PathState};

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// The frames of the 1-RTT packets one side sent since `since`, decrypted, as debug text.
fn frames_sent(net: &MultiNet, from_client: bool, since: crate::Instant) -> Vec<String> {
    let rx = if from_client {
        net.server.as_ref().unwrap()
    } else {
        &net.client
    };
    let mut out = Vec::new();
    for s in &net.log {
        if s.from_client == from_client && s.at >= since && s.data[0] & 0x80 == 0 {
            let id = (0..8).find_map(|id| open_on(rx, &s.data, id));
            let payload = id.expect("a packet of one of the first paths");
            out.extend(Frames::new(&payload).map(|f| format!("{:?}", f.unwrap())));
        }
    }
    out
}

/// The payload of a 1-RTT packet of path `id`.
fn open_on(rx: &Connection, datagram: &[u8], id: u32) -> Option<Vec<u8>> {
    let mut d = datagram.to_vec();
    let at = Header::parse(&d, rx.local_cid().len()).unwrap().pn_offset;
    let keys = rx.spaces[2].recv.as_ref().unwrap();
    let n = keys.unprotect_header(&mut d, at).unwrap();
    let trunc = d[at..at + n].iter().fold(0, |v, b| v << 8 | u64::from(*b));
    // Short connections only: the numbers are still small enough not to need decoding.
    let len = keys.open(id, trunc, &mut d, at + n).ok()?;
    Some(d[at + n..at + n + len].to_vec())
}

#[test]
fn ids_are_issued_for_unused_paths_in_order() {
    // The smaller of the two limits counts.
    let net = MultiNet::connected_with(cfg(4), cfg(3));
    for c in [&net.client, net.server.as_ref().unwrap()] {
        let ids: Vec<_> = (c.life.unopened.iter())
            .filter(|(_, ids)| !ids.local_cids.is_empty())
            .map(|(id, ids)| (*id, ids.local_cids[0].seq, ids.peer_cids.len()))
            .collect();
        assert_eq!(ids, [(1, 0, 1), (2, 0, 1)]);
    }
}

/// RFC 10069 section 2.2.
#[test]
fn disable_active_migration_forbids_the_handshake_address() {
    let mut net = MultiNet::connected(2);
    net.client.peer.as_mut().unwrap().disable_active_migration = true;
    assert_eq!(net.open(false), Err(PathError::Forbidden));
    let (now, local, server) = (net.now, Some(net.links[1].addr), net.server_addr);
    let same = net.client.open_path(now, local, Some(server), false);
    assert_eq!(same, Err(PathError::Forbidden));
    let other = Some(addr("10.9.0.2:443"));
    assert_eq!(net.client.open_path(now, local, other, false), Ok(1));
}

/// RFC 9000 section 9, so without multipath too.
#[test]
fn migrate_respects_disable_active_migration() {
    for paths in [1, 2] {
        let mut net = MultiNet::connected(paths);
        let now = net.now;
        net.client.peer.as_mut().unwrap().disable_active_migration = true;
        assert!(!net.client.migrate(now));
        net.client.peer.as_mut().unwrap().disable_active_migration = false;
        assert!(net.client.migrate(now));
    }
}

#[test]
fn the_peer_is_told_what_blocks_a_new_path() {
    let mut net = MultiNet::connected(2);
    let start = net.now;
    let spare = std::mem::take(&mut net.client.life.unopened.get_mut(&1).unwrap().peer_cids);
    assert_eq!(net.open(false), Err(PathError::NoConnectionId));
    net.client.life.unopened.get_mut(&1).unwrap().peer_cids = spare;
    assert_eq!(net.open(false), Ok(1));
    assert_eq!(net.open(false), Err(PathError::NoPathId));
    net.run_for(ms(200));
    let sent = frames_sent(&net, true, start).join("\n");
    assert!(sent.contains("PathCidsBlocked"), "{sent}");
    assert!(sent.contains("PathsBlocked"), "{sent}");
    assert_eq!(net.server().path_state(1), Some(PathState::Usable));
}

#[test]
fn a_new_path_counts_packets_from_zero_and_uses_the_path_frames() {
    let mut net = MultiNet::connected(2);
    let start = net.now;
    net.open_usable(false);
    let first = (net.log.iter()).find(|s| s.link == 1 && s.from_client);
    let payload = open_on(net.server.as_ref().unwrap(), &first.unwrap().data, 1).unwrap();
    assert!(Frames::new(&payload).any(|f| matches!(f, Ok(Frame::PathChallenge(_)))));
    net.run_for(ms(200));
    for side in [true, false] {
        let sent = frames_sent(&net, side, start).join("\n");
        assert!(!sent.contains(" NewConnectionId") && !sent.starts_with("NewConnectionId"));
        assert!(!sent.contains("\nAck("), "{sent}");
    }
}

#[test]
fn an_old_status_is_ignored() {
    let mut net = MultiNet::connected(2);
    net.open_usable(false);
    let now = net.now;
    let server = net.server();
    let mut status = |backup: bool, seq: u32| {
        let (path_id, sequence) = (VarInt::from_u32(1), VarInt::from_u32(seq));
        let f = encode(if backup {
            Frame::PathStatusBackup { path_id, sequence }
        } else {
            Frame::PathStatusAvailable { path_id, sequence }
        });
        server.fuzz_receive_frames(now, &f);
        let slot = server.paths.find(1).unwrap();
        server.paths[slot].ids.peer_backup
    };
    assert!(status(true, 5));
    assert!(status(false, 4), "older");
    assert!(status(false, 5), "the same again");
    assert!(!status(false, 6));
}

#[test]
fn a_lost_status_is_resent_only_if_it_is_the_last() {
    let mut net = MultiNet::connected(2);
    net.open_usable(false);
    let start = net.now;
    net.client.set_path_backup(1, true).unwrap();
    net.links[0].up_c2s = false;
    net.run_for(ms(1));
    net.client.set_path_backup(1, false).unwrap();
    net.run_for(ms(1));
    net.links[0].up_c2s = true;
    net.run_for(Duration::from_secs(2));
    let sent = frames_sent(&net, true, start);
    let count = |name: &str| sent.iter().filter(|f| f.starts_with(name)).count();
    assert_eq!(count("PathStatusBackup"), 1);
    assert!(count("PathStatusAvailable") >= 2);
    let server = net.server.as_ref().unwrap();
    let ids = &server.paths[server.paths.find(1).unwrap()].ids;
    assert_eq!((ids.status_seq_rx, ids.peer_backup), (Some(1), false));
}

#[test]
fn late_packets_on_an_abandoned_path_are_acknowledged_elsewhere() {
    let mut net = MultiNet::connected(2);
    net.open_usable(false);
    // A ping leaves on the slower path, then the path is abandoned over the faster one.
    net.links[1].delay = ms(200);
    net.client.ping_path(1).unwrap();
    net.run_for(ms(1));
    let now = net.now;
    net.client.abandon_path(now, 1, 0).unwrap();
    net.run_for(ms(300));
    let sent = frames_sent(&net, false, now + ms(150)).join("\n");
    assert!(sent.contains("PathAck { path_id: VarInt(1)"), "{sent}");
    assert_eq!(net.sent(1, false, now + ms(60)), 0);
}

#[test]
fn state_goes_three_ptos_after_the_peers_abandon() {
    let mut net = MultiNet::connected(2);
    net.open_usable(false);
    let now = net.now;
    let pto = net.client.largest_pto();
    net.client.abandon_path(now, 1, 0).unwrap();
    assert!(net.run_until(ms(5000), |n| n.client.path_state(1).is_none()));
    // The answer takes one round trip of 50 ms.
    let took = net.now.saturating_since(now);
    assert!(
        took >= ms(50) + pto * 5 / 2 && took <= ms(80) + pto * 4,
        "{took:?} with {pto:?}"
    );
}

#[test]
fn state_goes_after_the_idle_timeout_without_an_answer() {
    let mut net = MultiNet::connected(2);
    net.open_usable(false);
    let now = net.now;
    net.client.abandon_path(now, 1, 0).unwrap();
    let mut at = now;
    while net.client.path_state(1).is_some() {
        at = at + ms(100);
        net.client.last_activity = at; // the server is there, it only never abandons the path
        net.client.handle_timeout(at);
    }
    assert_eq!(at, now + Duration::from_secs(30));
}

fn abandon(id: u32) -> Vec<u8> {
    encode(Frame::PathAbandon {
        path_id: VarInt::from_u32(id),
        error_code: VarInt::from_u32(0),
    })
}

#[test]
fn when_the_peer_abandons_the_only_path() {
    // A client closes at once.
    let mut net = MultiNet::connected(2);
    let now = net.now;
    net.client.fuzz_receive_frames(now, &abandon(0));
    assert_eq!(close_code(&mut net.client, now), Some(0));
    // A server waits one probe timeout for another path ...
    let mut net = MultiNet::connected(2);
    let now = net.now;
    net.server().fuzz_receive_frames(now, &abandon(0));
    let wait = net.server().largest_pto();
    let at = net.server().poll_timeout().unwrap();
    assert_eq!(at, now + wait);
    let mut buf = [0u8; 1500];
    assert_eq!(net.server().poll_transmit(now, &mut buf), None);
    net.server().handle_timeout(at);
    assert!(
        net.server().poll_transmit(at, &mut buf).is_some(),
        "CONNECTION_CLOSE"
    );
    assert_eq!(close_code(net.server(), at), Some(0));
    // ... and carries on over it.
    let mut net = MultiNet::connected(2);
    net.client.pending.paths.abandons.insert(0, 0);
    net.run_for(ms(1));
    net.open(false).unwrap();
    net.run_for(Duration::from_secs(3));
    assert_eq!(net.server().path_state(1), Some(PathState::Usable));
    assert_eq!(net.client.path_state(0), None);
}

#[test]
fn a_path_abandoned_before_use_is_closed_too() {
    let mut net = MultiNet::connected(3);
    net.server().pending.paths.abandons.insert(1, 0);
    net.run_for(ms(100));
    assert_eq!(net.open(false), Ok(2), "path 1 is used up");
    assert!(
        !net.client_events
            .iter()
            .any(|e| matches!(e, Event::PathClosed(..)))
    );
    net.run_for(Duration::from_secs(8));
    assert_eq!(net.client.path_state(1), None);
    assert_eq!(net.client.max_path_id_local, 3);
}

#[test]
fn a_packet_that_fails_to_decrypt_opens_no_path() {
    let mut net = MultiNet::connected(2);
    let (now, from) = (net.now, net.links[1].addr);
    let server = net.server.as_mut().unwrap();
    let cid = server.life.unopened[&1].local_cids[0].cid;
    let mut junk = vec![0x55u8; 1200];
    junk[0] = 0x40;
    junk[1..1 + cid.len()].copy_from_slice(cid.as_slice());
    server.handle_datagram_on(now, None, from, 0, &mut junk);
    assert_eq!(server.path_state(1), None);
    assert_eq!(net.open_usable(false), 1);
}

#[test]
fn protocol_errors() {
    let v = VarInt::from_u32;
    let two = v(2); // the limit is 1
    let mut ack = [0u8; 32];
    let mut w = Writer::new(&mut ack);
    write_path_ack(&mut w, 2, v(0), [(0, 0)], None).unwrap();
    let mut frames = vec![w.written().to_vec()];
    frames.extend(
        [
            Frame::PathAbandon {
                path_id: two,
                error_code: v(0),
            },
            Frame::PathStatusBackup {
                path_id: two,
                sequence: v(0),
            },
            Frame::PathStatusAvailable {
                path_id: two,
                sequence: v(0),
            },
            Frame::PathNewConnectionId {
                path_id: two,
                sequence: v(0),
                retire_prior_to: v(0),
                cid: ConnectionId::new(&[7; 8]).unwrap(),
                reset_token: [1; 16],
            },
            Frame::PathRetireConnectionId {
                path_id: two,
                sequence: v(0),
            },
            Frame::PathsBlocked(two),
            Frame::PathCidsBlocked {
                path_id: two,
                next_sequence: v(0),
            },
            Frame::MaxPathId(v(0)),
            Frame::MaxPathId(VarInt::new(1 << 32).unwrap()),
            // One ID was issued for path 1, so the next has sequence number 1.
            Frame::PathCidsBlocked {
                path_id: v(1),
                next_sequence: v(2),
            },
            Frame::PathRetireConnectionId {
                path_id: v(1),
                sequence: v(1),
            },
        ]
        .map(encode),
    );
    for f in frames {
        let mut net = MultiNet::connected(2);
        let now = net.now;
        net.client.fuzz_receive_frames(now, &f);
        let code = close_code(&mut net.client, now);
        assert_eq!(code, Some(PROTOCOL_VIOLATION), "frame {f:02x?}");
    }
    // The nearest allowed ones.
    let fine = [
        Frame::MaxPathId(v(1)),
        Frame::PathsBlocked(v(1)),
        Frame::PathCidsBlocked {
            path_id: v(1),
            next_sequence: v(1),
        },
    ];
    let mut net = MultiNet::connected(2);
    let now = net.now;
    for f in fine {
        net.client.fuzz_receive_frames(now, &encode(f));
    }
    assert_ne!(close_code(&mut net.client, now), Some(PROTOCOL_VIOLATION));
}

/// RFC 9000 section 8: whatever the server has to say, an address that has not answered gets three
/// times what came from it.
#[test]
fn a_server_moved_to_an_unvalidated_path_keeps_to_the_amplification_limit() {
    let mut net = MultiNet::connected(2);
    let id = net.server().open_stream(crate::Dir::Uni).unwrap();
    net.server().stream_write(id, &vec![7; 1 << 20]).unwrap();
    net.links[1].up_s2c = false;
    let start = net.now;
    net.client.pending.paths.abandons.insert(0, 0);
    net.open(false).unwrap();
    net.run_for(ms(900));
    let bytes = |c: bool| -> usize {
        (net.log.iter())
            .filter(|s| s.link == 1 && s.from_client == c && s.at >= start)
            .map(|s| s.data.len())
            .sum()
    };
    assert!(bytes(false) > 2 * bytes(true), "it had more to send");
    assert!(bytes(false) <= 3 * bytes(true));
}

/// Found by fuzzing: with every path abandoned an owed ACK has nowhere to go, and its timer must
/// not keep waking the driver while the server waits for a new path.
#[test]
fn an_ack_owed_when_every_path_is_gone_wakes_nobody() {
    let mut net = MultiNet::connected(2);
    net.open_usable(false);
    let now = net.now;
    let ping = encode(Frame::Ping);
    net.server()
        .fuzz_receive_frames(now, &[ping, abandon(1)].concat());
    net.server().fuzz_receive_frames(now, &abandon(0));
    let slot = net.server().paths.find(1).unwrap();
    net.server().paths[slot].pn.ack_deadline = Some(now);
    let mut buf = [0u8; 1500];
    assert_eq!(net.server().poll_transmit(now, &mut buf), None);
    let next = net.server().poll_timeout().unwrap();
    assert!(next > now, "stuck");
}

/// A peer may answer a PATH_CHALLENGE without any ACK beside it. The answer counts, and is timed,
/// even if later questions have gone out since.
#[test]
fn a_late_answer_to_an_earlier_question_counts() {
    let mut net = MultiNet::connected(2);
    net.open_usable(true);
    let c = &mut net.client;
    let start = net.now;
    c.path_down(start, 0).unwrap();
    let slot = c.paths.find(0).unwrap();
    let mut now = start;
    while c.paths[slot].asked.len() < 3 {
        now = now + Duration::from_millis(10);
        c.handle_timeout(now);
        assert!(now.saturating_since(start) < Duration::from_secs(5));
    }
    let failed = |c: &Connection| matches!(c.paths[slot].health, crate::failover::Health::Failed(f) if f.good_since.is_none());
    assert!(failed(c));
    let (first, at) = c.paths[slot].asked[0];
    let now = at + Duration::from_millis(1500);
    c.on_asked_answer(slot, now, [0; 8]);
    assert!(failed(c), "nobody asked that");
    c.on_asked_answer(slot, now, first);
    assert!(!failed(c), "on trial, or in use again");
    assert_eq!(
        c.paths[slot].recovery.rtt().latest(),
        Duration::from_millis(1500)
    );
    assert_eq!(c.paths[slot].asked.len(), 2, "still waiting for the others");
}

/// Found by fuzzing: the last ACK of a closing path goes out on the path in use. Pacing must not
/// hold it, or its timer stays due and a driver spins until the pacer lets go.
#[test]
fn pacing_does_not_hold_the_ack_of_a_closing_path() {
    let mut net = MultiNet::connected(2);
    net.open_usable(true);
    net.run_for(ms(500));
    let id = net.client.open_stream(crate::Dir::Uni).unwrap();
    net.client.stream_write(id, &vec![0; 1 << 20]).unwrap();
    // Until the pacer holds the transfer back.
    assert!(net.run_until(Duration::from_secs(2), |n| {
        n.client.paths[0].pacer_wake.is_some_and(|t| t > n.now)
    }));
    let now = net.now;
    let c = &mut net.client;
    c.abandon_path(now, 1, 0).unwrap();
    let mut buf = [0; 2048];
    while c.poll_transmit(now, &mut buf).is_some() {}
    assert!(c.paths[0].pacer_wake.is_some_and(|t| t > now), "paced");
    // A packet that was still on its way arrived there.
    let slot = c.paths.find(1).unwrap();
    c.paths[slot].pn.ack_eliciting_unacked = 1;
    c.paths[slot].pn.ack_deadline = Some(now);
    c.handle_timeout(now);
    assert!(c.poll_transmit(now, &mut buf).is_some(), "the ACK");
    while c.poll_transmit(now, &mut buf).is_some() {}
    assert!(c.poll_timeout().is_none_or(|t| t > now), "still due");
}
