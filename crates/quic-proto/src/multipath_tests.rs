//! Multipath (RFC 10069) against a peer that breaks the rules: frames are handed to a connection
//! as if they had arrived in an authentic 1-RTT packet.

use crate::common::Net;
use crate::{Connection, Event};
use quicst_wire::{ConnectionId, Frame, VarInt, Writer, write_path_ack};
use std::time::Duration;

const PROTOCOL_VIOLATION: u64 = 0xa;

fn connected() -> Net {
    let mut net = Net::new();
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
        let mut net = connected();
        let now = net.now;
        net.client.fuzz_receive_frames(now, &f);
        assert_eq!(
            close_code(&mut net.client, now),
            Some(PROTOCOL_VIOLATION),
            "frame {f:02x?}"
        );
    }
}
