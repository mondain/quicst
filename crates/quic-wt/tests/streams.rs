mod common;

use common::*;
use quicst_proto::{Config, Dir, Event, StreamError};
use quicst_wt::{Session, Settings, WtEvent};
use std::sync::Arc;

fn up() -> Net {
    let mut net = Net::pair();
    establish(&mut net);
    net
}

fn closed(events: &[WtEvent]) -> bool {
    events.iter().any(|e| matches!(e, WtEvent::Closed { .. }))
}

/// A hand-driven client with its settings and CONNECT sent, not yet accepted.
fn raw_pending(protocol: &str, settings: Settings) -> (Net, u64) {
    let mut net = Net::raw_client();
    net.raw_control(settings);
    let session_id = net.raw_connect(protocol);
    assert!(net.until(|n| n.server.as_ref().unwrap().has(&WtEvent::Requested)));
    (net, session_id)
}

fn accept(net: &mut Net) {
    let (s, c) = net.server().wt();
    s.accept(c, Some("moqt-18")).unwrap();
}

#[test]
fn both_sides_open_both_kinds_and_read_only_payload() {
    let mut net = up();
    for from_client in [true, false] {
        for dir in [Dir::Bi, Dir::Uni] {
            let from = if from_client {
                &mut net.client
            } else {
                net.server.as_mut().unwrap()
            };
            let (s, c) = from.wt();
            let id = s.open_stream(c, dir).unwrap();
            assert_eq!(s.stream_write(c, id, b"payload").unwrap(), 7);
            s.stream_finish(c, id).unwrap();
            assert!(net.until(|n| {
                let to = if from_client {
                    n.server.as_ref().unwrap()
                } else {
                    &n.client
                };
                to.opened().contains(&id)
            }));
            net.settle();
            let to = if from_client {
                net.server.as_mut().unwrap()
            } else {
                &mut net.client
            };
            assert!(to.has(&WtEvent::StreamReadable(id)));
            assert_eq!(
                to.read_all(id),
                (b"payload".to_vec(), Ok(true)),
                "{from_client} {dir:?}"
            );
            if dir == Dir::Bi {
                // And back on the same stream, with no prefix this way.
                let (s, c) = to.wt();
                s.stream_write(c, id, b"reply").unwrap();
                net.settle();
                let back = if from_client {
                    &mut net.client
                } else {
                    net.server.as_mut().unwrap()
                };
                assert_eq!(back.read_all(id).0, b"reply");
            }
        }
    }
}

#[test]
fn streams_cannot_be_opened_or_reached_before_the_session() {
    let mut net = Net::pair();
    let (s, c) = net.client.wt();
    assert_eq!(s.open_stream(c, Dir::Bi), None);
    establish(&mut net);
    // The CONNECT and control streams are not the application's.
    let (s, c) = net.client.wt();
    assert_eq!(s.stream_write(c, 0, b"x"), Err(StreamError::Unknown));
    assert_eq!(s.stream_read(c, 3, &mut [0; 8]), Err(StreamError::Unknown));
}

#[test]
fn a_stream_of_only_a_prefix_and_fin_is_seen() {
    let mut net = up();
    let (s, c) = net.client.wt();
    let id = s.open_stream(c, Dir::Uni).unwrap();
    s.stream_finish(c, id).unwrap();
    net.settle();
    assert!(net.server().opened().contains(&id));
    assert_eq!(net.server().read_all(id), (Vec::new(), Ok(true)));
}

#[test]
fn prefix_split_at_every_byte() {
    let (mut net, sid) = raw_pending("webtransport-h3", Settings::client());
    accept(&mut net);
    for dir in [Dir::Uni, Dir::Bi] {
        // Two-byte varints for the type: 0x40 0x54 and 0x40 0x41.
        let kind = if dir == Dir::Uni { 0x54 } else { 0x41 };
        let id = net.client.conn.open_stream(dir).unwrap();
        for b in [0x40, kind, 0x40, sid as u8, b'h', b'i'] {
            net.client.conn.stream_write(id, &[b]).unwrap();
            net.settle();
        }
        assert!(net.server().opened().contains(&id), "{dir:?}");
        assert_eq!(net.server().read_all(id).0, b"hi");
    }
}

#[test]
fn prefix_precedes_data_when_flow_control_is_exhausted() {
    let scfg = {
        let mut c = Config::default();
        c.initial_max_data = 600;
        c
    };
    let mut net = Net::with_config(
        Config::default(),
        scfg,
        Some(Session::client(connect_request())),
        Some(Session::server()),
    );
    establish(&mut net);
    let data: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
    let (s, c) = net.client.wt();
    let id = s.open_stream(c, Dir::Uni).unwrap();
    assert_eq!(s.stream_write(c, id, &data).unwrap(), data.len());
    s.stream_finish(c, id).unwrap();
    let mut got = Vec::new();
    assert!(net.until(|n| {
        let server = n.server.as_mut().unwrap();
        if server.opened().contains(&id) {
            got.extend(server.read_all(id).0);
        }
        got.len() == 5000
    }));
    assert_eq!(got, data);
}

#[test]
fn reset_before_prefix_surfaces_nothing_and_leaves_no_record() {
    let (mut net, _) = raw_pending("webtransport-h3", Settings::client());
    accept(&mut net);
    net.settle();
    let before = net.server().wt().0.tracked_streams();
    let id = net.raw_stream(Dir::Bi, &[0x40]);
    net.settle();
    net.client.conn.stream_reset(id, 1).unwrap();
    net.client.conn.stream_stop_sending(id, 1).unwrap();
    net.settle();
    assert_eq!(net.server().opened(), Vec::<u64>::new());
    assert!(
        !net.server()
            .events
            .iter()
            .any(|e| matches!(e, WtEvent::StreamReset(..)))
    );
    assert_eq!(net.server().wt().0.tracked_streams(), before);
}

#[test]
fn reset_keeps_the_prefix_and_maps_the_code() {
    let mut net = up();
    let (s, c) = net.client.wt();
    let id = s.open_stream(c, Dir::Uni).unwrap();
    // Reset in the same flight: without a reliable prefix the server could not tell whose it was.
    s.stream_reset(c, id, 0x1234).unwrap();
    assert!(net.until(|n| {
        n.server
            .as_ref()
            .unwrap()
            .has(&WtEvent::StreamReset(id, 0x1234))
    }));
    assert!(net.server().opened().contains(&id));

    // Draft-02: a plain reset, codes mapped into the range.
    let (mut net, sid) = raw_pending("webtransport", only(true, false, false));
    accept(&mut net);
    let id = net.raw_stream(Dir::Uni, &[0x40, 0x54, sid as u8, b'x']);
    net.settle();
    net.client
        .conn
        .stream_reset(id, quicst_wt::app_to_h3(quicst_wt::Draft::D02, 7))
        .unwrap();
    assert!(net.until(|n| n.server.as_ref().unwrap().has(&WtEvent::StreamReset(id, 7))));
}

#[test]
fn stop_sending_maps_the_code() {
    let mut net = up();
    let (s, c) = net.client.wt();
    let id = s.open_stream(c, Dir::Bi).unwrap();
    s.stream_write(c, id, b"x").unwrap();
    assert!(net.until(|n| n.server.as_ref().unwrap().opened().contains(&id)));
    let (s, c) = net.server().wt();
    s.stream_stop_sending(c, id, 99).unwrap();
    assert!(net.until(|n| n.client.has(&WtEvent::StreamStopped(id, 99))));
}

#[test]
fn shared_write_delivers_the_same_bytes() {
    let mut net = up();
    let shared: quicst_proto::SharedBytes = Arc::new(b"one object".to_vec());
    let (s, c) = net.server().wt();
    let id = s.open_stream(c, Dir::Uni).unwrap();
    assert_eq!(s.stream_write_shared(c, id, &shared, 0, 10).unwrap(), 10);
    s.stream_finish(c, id).unwrap();
    net.settle();
    assert_eq!(net.client.read_all(id), (b"one object".to_vec(), Ok(true)));
}

#[test]
fn datagrams_round_trip_and_size_excludes_the_prefix() {
    let mut net = up();
    let (s, c) = net.client.wt();
    let max = s.max_datagram_payload(c).unwrap();
    assert_eq!(
        max + 1,
        c.max_datagram_payload().unwrap(),
        "quarter stream id 0 is one byte"
    );
    assert!(s.send_datagram(c, b"ping"));
    assert!(!s.send_datagram(c, &vec![0; max + 1]));
    assert!(net.until(|n| n.server.as_ref().unwrap().has(&WtEvent::DatagramReceived)));
    let (s, c) = net.server().wt();
    assert_eq!(s.recv_datagram(), Some(b"ping".to_vec()));
    assert!(s.send_datagram(c, b"pong"));
    assert!(net.until(|n| n.client.has(&WtEvent::DatagramReceived)));
    assert_eq!(net.client.wt().0.recv_datagram(), Some(b"pong".to_vec()));
}

#[test]
fn early_streams_and_datagrams_are_delivered_after_accept() {
    let (mut net, sid) = raw_pending("webtransport-h3", Settings::client());
    let id = net.raw_stream(
        Dir::Uni,
        &[0x40, 0x54, sid as u8, b'e', b'a', b'r', b'l', b'y'],
    );
    assert!(net.client.conn.send_datagram(vec![0, b'd']));
    net.settle();
    assert_eq!(net.server().opened(), Vec::<u64>::new());
    accept(&mut net);
    net.settle();
    assert!(net.server().opened().contains(&id));
    assert_eq!(net.server().read_all(id).0, b"early");
    assert_eq!(net.server().wt().0.recv_datagram(), Some(b"d".to_vec()));
}

#[test]
fn seventeenth_early_stream_is_refused() {
    let (mut net, sid) = raw_pending("webtransport-h3", Settings::client());
    let ids: Vec<u64> = (0..17)
        .map(|_| net.raw_stream(Dir::Uni, &[0x40, 0x54, sid as u8]))
        .collect();
    net.settle();
    let refused: Vec<(u64, u64)> = net
        .client
        .raw
        .iter()
        .filter_map(|e| match e {
            Event::StreamStopped(id, code) => Some((*id, *code)),
            _ => None,
        })
        .collect();
    assert_eq!(refused, [(ids[16], 0x3994_bd84)]);
}

#[test]
fn bad_session_id_closes_but_gone_session_does_not() {
    // A session id that is a client bidirectional stream, but not our session.
    let (mut net, sid) = raw_pending("webtransport-h3", Settings::client());
    accept(&mut net);
    let id = net.raw_stream(Dir::Uni, &[0x40, 0x54, sid as u8 + 8]);
    net.settle();
    assert!(
        net.client
            .raw
            .contains(&Event::StreamStopped(id, 0x170d_7b68))
    );
    assert!(!closed(&net.server().events));

    // Not a client bidirectional stream id at all.
    net.raw_stream(Dir::Uni, &[0x40, 0x54, 0x03]);
    assert!(net.until(|n| {
        n.client
            .raw
            .iter()
            .any(|e| matches!(e, Event::Closed(r) if r.code == 0x108))
    }));
}

#[test]
fn wt_stream_signal_in_the_middle_of_a_stream_is_refused() {
    let (mut net, _) = raw_pending("webtransport-h3", Settings::client());
    let mut b = vec![0x21, 0x00]; // a reserved frame, then 0x41
    b.extend([0x40, 0x41, 0x00]);
    net.raw_stream(Dir::Bi, &b);
    assert!(net.until(|n| {
        n.client
            .raw
            .iter()
            .any(|e| matches!(e, Event::Closed(r) if r.code == 0x105))
    }));
}

#[test]
fn reset_at_counts_the_application_bytes_only() {
    let mut net = Net::pair();
    establish(&mut net);
    let (s, c) = net.client.wt();
    let id = s.open_stream(c, Dir::Uni).unwrap();
    s.stream_write(c, id, b"hello world").unwrap();
    assert_eq!(s.stream_reset_at(c, id, 9, 5), Ok(true));
    assert!(net.until(|n| n.server.as_ref().unwrap().has(&WtEvent::StreamOpened(id))));
    net.settle();
    let (data, _) = net.server().read_all(id);
    assert_eq!(data, b"hello");
}
