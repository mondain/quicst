mod common;

use common::*;
use quicst_proto::{Dir, Event};
use quicst_wt::{Capsule, Session, Settings, WtError, WtEvent};

fn up() -> Net {
    let mut net = Net::pair();
    establish(&mut net);
    net
}

fn closed(events: &[WtEvent]) -> Vec<(u32, String, bool, bool)> {
    events
        .iter()
        .filter_map(|e| match e {
            WtEvent::Closed {
                code,
                reason,
                app,
                remote,
            } => Some((*code, reason.clone(), *app, *remote)),
            _ => None,
        })
        .collect()
}

/// A hand-driven client with an accepted session; returns the session id.
fn raw_up() -> (Net, u64) {
    let mut net = Net::raw_client();
    net.raw_control(Settings::client());
    let sid = net.raw_connect("webtransport-h3");
    assert!(net.until(|n| n.server.as_ref().unwrap().has(&WtEvent::Requested)));
    let (s, c) = net.server().wt();
    s.accept(c, None).unwrap();
    net.settle();
    (net, sid)
}

/// An HTTP/3 DATA frame.
fn data(payload: &[u8]) -> Vec<u8> {
    let mut b = vec![0x00, payload.len() as u8];
    b.extend_from_slice(payload);
    b
}

fn close_capsule(code: u32, reason: &str) -> Vec<u8> {
    let mut b = Vec::new();
    Capsule::Close {
        code,
        reason: reason.into(),
    }
    .encode(&mut b);
    b
}

#[test]
fn close_delivers_code_and_reason_then_closes() {
    let mut net = up();
    let now = net.now;
    let (s, c) = net.client.wt();
    s.close(c, now, 7, "done");
    assert!(
        net.until(|n| { n.client.conn.is_closed() && n.server.as_ref().unwrap().conn.is_closed() })
    );
    assert_eq!(
        closed(&net.client.events),
        [(7, "done".into(), true, false)]
    );
    assert_eq!(
        closed(&net.server().events),
        [(7, "done".into(), true, true)]
    );
}

#[test]
fn close_completes_when_every_packet_is_lost() {
    let mut net = up();
    net.loss = Box::new(|_| true);
    let start = net.now;
    let (s, c) = net.client.wt();
    s.close(c, start, 7, "done");
    assert!(net.until(|n| n.client.conn.is_closed()));
    assert!(net.now.as_micros() - start.as_micros() <= 5_000_000);
}

#[test]
fn bare_fin_on_connect_stream_is_code_0() {
    let (mut net, sid) = raw_up();
    net.client.conn.stream_finish(sid).unwrap();
    assert!(net.until(|n| !closed(&n.server.as_ref().unwrap().events).is_empty()));
    assert_eq!(
        closed(&net.server().events),
        [(0, String::new(), true, true)]
    );
    assert!(net.until(|n| n.server.as_ref().unwrap().conn.is_closed()));
}

#[test]
fn reset_of_the_connect_stream_ends_the_session() {
    let (mut net, sid) = raw_up();
    net.client.conn.stream_reset(sid, 0x10c).unwrap();
    assert!(net.until(|n| !closed(&n.server.as_ref().unwrap().events).is_empty()));
}

#[test]
fn a_client_that_leaves_before_accept_makes_accept_fail() {
    let mut net = Net::raw_client();
    net.raw_control(Settings::client());
    let sid = net.raw_connect("webtransport-h3");
    assert!(net.until(|n| n.server.as_ref().unwrap().has(&WtEvent::Requested)));
    net.client.conn.stream_finish(sid).unwrap();
    net.settle();
    assert_eq!(closed(&net.server().events).len(), 1);
    let (s, c) = net.server().wt();
    assert_eq!(s.accept(c, None), Err(WtError::State));
}

#[test]
fn data_after_close_capsule_resets_with_h3_message_error() {
    let (mut net, sid) = raw_up();
    net.client
        .conn
        .stream_write(sid, &data(&close_capsule(3, "x")))
        .unwrap();
    net.settle();
    assert_eq!(closed(&net.server().events), [(3, "x".into(), true, true)]);
    net.client.conn.stream_write(sid, &data(b"more")).unwrap();
    assert!(net.until(|n| n.client.raw.contains(&Event::StreamReset(sid, 0x10e))));
}

#[test]
fn capsule_split_at_every_byte() {
    let (mut net, sid) = raw_up();
    let capsule = close_capsule(9, "split");
    // Two DATA frames, cut inside the capsule, delivered a byte at a time.
    let mut wire = data(&capsule[..3]);
    wire.extend(data(&capsule[3..]));
    for b in wire {
        net.client.conn.stream_write(sid, &[b]).unwrap();
        net.settle();
    }
    assert_eq!(
        closed(&net.server().events),
        [(9, "split".into(), true, true)]
    );
}

#[test]
fn connection_close_ends_the_session() {
    let (mut net, _) = raw_up();
    let now = net.now;
    net.client.conn.close(now, 0x100, "bye");
    assert!(net.until(|n| !closed(&n.server.as_ref().unwrap().events).is_empty()));
    assert_eq!(
        closed(&net.server().events),
        [(0, "bye".into(), false, true)]
    );
}

#[test]
fn no_streams_or_datagrams_after_close() {
    let mut net = up();
    let (s, c) = net.client.wt();
    let id = s.open_stream(c, Dir::Bi).unwrap();
    s.stream_write(c, id, b"x").unwrap();
    net.settle();
    let now = net.now;
    let (s, c) = net.server().wt();
    s.close(c, now, 0, "");
    assert_eq!(s.open_stream(c, Dir::Bi), None);
    assert!(!s.send_datagram(c, b"x"));
    assert!(s.stream_write(c, id, b"x").is_err());
    assert!(net.until(|n| !closed(&n.client.events).is_empty()));
    let (s, c) = net.client.wt();
    assert_eq!(s.open_stream(c, Dir::Uni), None);
    assert!(!s.send_datagram(c, b"x"));
}

#[test]
fn closing_before_the_session_is_up_closes_the_connection() {
    let mut net = Net::new(
        Some(Session::client(connect_request())),
        Some(Session::server()),
    );
    let now = net.now;
    let (s, c) = net.client.wt();
    s.close(c, now, 1, "never mind");
    assert!(net.until(|n| n.client.conn.is_closed()));
}

#[test]
fn reject_takes_only_an_error_status() {
    let mut net = Net::raw_client();
    net.raw_control(Settings::client());
    net.raw_connect("webtransport-h3");
    assert!(net.until(|n| n.server.as_ref().unwrap().has(&WtEvent::Requested)));
    let (s, c) = net.server().wt();
    assert_eq!(s.reject(c, 200), Err(WtError::Protocol));
    assert_eq!(s.reject(c, 404), Ok(()));
}
