mod common;

use common::*;
use quicst_proto::{Dir, Event};
use quicst_wt::{Draft, Session, Settings, WtError, WtEvent};

fn requested(n: &mut Net) -> bool {
    n.server
        .as_ref()
        .is_some_and(|s| s.has(&WtEvent::Requested))
}

fn closed_with(e: &WtEvent, want: &str) -> bool {
    matches!(e, WtEvent::Closed { reason, .. } if reason.contains(want))
}

fn peer_close_code(n: &Net) -> Option<u64> {
    n.client.raw.iter().find_map(|e| match e {
        Event::Closed(r) => Some(r.code),
        _ => None,
    })
}

#[test]
fn session_is_established_with_path_origin_and_protocol() {
    let mut net = Net::pair();
    establish(&mut net);
    let s = net.server().session.as_ref().unwrap();
    let r = s.request().unwrap();
    assert_eq!(
        (r.path.as_str(), r.authority.as_str()),
        ("/moq", "localhost")
    );
    assert_eq!(r.origin.as_deref(), Some("https://player.example"));
    assert_eq!(r.protocols, ["moqt-18", "moqt-16"]);
    assert_eq!(s.draft(), Some(Draft::D17));
    assert_eq!(s.protocol(), Some("moqt-18"));
    let c = net.client.session.as_ref().unwrap();
    assert_eq!(
        (c.draft(), c.protocol()),
        (Some(Draft::D17), Some("moqt-18"))
    );
}

#[test]
fn server_picks_the_draft_from_client_settings() {
    for (settings, token, draft) in [
        (only(true, false, false), "webtransport", Draft::D02),
        (only(true, true, false), "webtransport-h3", Draft::D16),
        (Settings::client(), "webtransport-h3", Draft::D17),
    ] {
        let mut net = Net::raw_client();
        net.raw_control(settings);
        net.raw_connect(token);
        assert!(net.until(requested), "{draft:?}");
        assert_eq!(net.server().session.as_ref().unwrap().draft(), Some(draft));
    }
}

#[test]
fn request_before_settings_is_held_until_settings() {
    let mut net = Net::raw_client();
    net.raw_connect("webtransport-h3");
    net.settle();
    assert!(!requested(&mut net));
    net.raw_control(Settings::client());
    assert!(net.until(requested));
}

#[test]
fn reject_sends_the_status_and_closes() {
    let mut net = Net::pair();
    assert!(net.until(requested));
    let s = net.server();
    s.session
        .as_mut()
        .unwrap()
        .reject(&mut s.conn, 403)
        .unwrap();
    assert!(net.until(|n| {
        n.client.events.iter().any(|e| closed_with(e, "403"))
            && n.server.as_ref().unwrap().conn.is_closed()
    }));
    assert!(!net.client.has(&WtEvent::Established));
}

#[test]
fn accept_of_an_unoffered_protocol_is_refused() {
    let mut net = Net::pair();
    assert!(net.until(requested));
    let s = net.server();
    let session = s.session.as_mut().unwrap();
    assert_eq!(
        session.accept(&mut s.conn, Some("moqt-99")),
        Err(WtError::Protocol)
    );
    // The request is still open, and may be accepted without a protocol.
    assert_eq!(session.accept(&mut s.conn, None), Ok(()));
    assert_eq!(session.accept(&mut s.conn, None), Err(WtError::State));
    assert!(net.until(|n| n.client.has(&WtEvent::Established)));
    assert_eq!(net.client.session.as_ref().unwrap().protocol(), None);
}

#[test]
fn second_connect_gets_h3_request_rejected() {
    let mut net = Net::raw_client();
    net.raw_control(Settings::client());
    net.raw_connect("webtransport-h3");
    assert!(net.until(requested));
    let second = net.raw_connect("webtransport-h3");
    assert!(net.until(|n| n.client.raw.contains(&Event::StreamReset(second, 0x10b))));
    let asked = net
        .server()
        .events
        .iter()
        .filter(|e| **e == WtEvent::Requested)
        .count();
    assert_eq!(asked, 1);
}

#[test]
fn control_stream_delivered_one_byte_at_a_time() {
    let mut net = Net::raw_client();
    let mut bytes = Vec::new();
    Settings::client().encode(&mut bytes);
    let control = net.client.conn.open_stream(Dir::Uni).unwrap();
    let connect = net.client.conn.open_stream(Dir::Bi).unwrap();
    for (id, data) in [
        (connect, connect_bytes("webtransport-h3")),
        (control, bytes),
    ] {
        for b in data {
            net.client.conn.stream_write(id, &[b]).unwrap();
            net.settle();
        }
    }
    assert!(requested(&mut net));
    assert_eq!(
        net.server()
            .session
            .as_ref()
            .unwrap()
            .request()
            .unwrap()
            .path,
        "/moq"
    );
}

#[test]
fn closed_control_stream_is_h3_closed_critical_stream() {
    let mut net = Net::raw_client();
    let control = net.raw_control(Settings::client());
    net.settle();
    net.client.conn.stream_finish(control).unwrap();
    assert!(net.until(|n| peer_close_code(n).is_some()));
    assert_eq!(peer_close_code(&net), Some(0x104));
}

#[test]
fn a_control_stream_that_does_not_open_with_settings_is_refused() {
    let mut net = Net::raw_client();
    net.raw_stream(Dir::Uni, &[0x00, 0x07, 0x01, 0x00]); // GOAWAY first
    assert!(net.until(|n| peer_close_code(n).is_some()));
    assert_eq!(peer_close_code(&net), Some(0x10a));
}

#[test]
fn unknown_stream_and_frame_types_are_ignored() {
    let mut net = Net::raw_client();
    let control = net.raw_control(Settings::client());
    // A reserved frame on the control stream, a reserved uni stream, and a reserved frame
    // before the request headers.
    net.client
        .conn
        .stream_write(control, &[0x21, 0x03, 1, 2, 3])
        .unwrap();
    net.raw_stream(Dir::Uni, &[0x21, 9, 9, 9]);
    let mut request = vec![0x21, 0x02, 7, 7];
    request.extend(connect_bytes("webtransport-h3"));
    net.raw_stream(Dir::Bi, &request);
    assert!(net.until(requested));
    assert_eq!(peer_close_code(&net), None);
}

#[test]
fn a_client_refuses_a_server_without_webtransport() {
    let mut net = Net::new(Some(Session::client(connect_request())), None);
    assert!(net.until(|n| {
        n.server
            .as_ref()
            .is_some_and(|s| s.raw.contains(&Event::Connected))
    }));
    let mut b = Vec::new();
    only(false, false, false).encode(&mut b);
    let s = net.server();
    let control = s.conn.open_stream(Dir::Uni).unwrap();
    s.conn.stream_write(control, &b).unwrap();
    assert!(net.until(|n| {
        n.client
            .events
            .iter()
            .any(|e| closed_with(e, "WebTransport"))
    }));
    assert!(net.until(|n| {
        n.server
            .as_ref()
            .unwrap()
            .raw
            .iter()
            .any(|e| matches!(e, Event::Closed(r) if r.code == 0x212c_0d48))
    }));
}

/// A WebTransport client whose request the raw server peer has received but not answered.
fn awaiting_answer() -> Net {
    let mut net = Net::new(Some(Session::client(connect_request())), None);
    assert!(net.until(|n| {
        n.server
            .as_ref()
            .is_some_and(|s| s.raw.contains(&Event::Connected))
    }));
    let mut settings = Vec::new();
    Settings::server().encode(&mut settings);
    let s = net.server();
    let control = s.conn.open_stream(Dir::Uni).unwrap();
    s.conn.stream_write(control, &settings).unwrap();
    assert!(net.until(|n| {
        n.server
            .as_ref()
            .unwrap()
            .raw
            .contains(&Event::StreamReadable(0))
    }));
    net
}

/// Well inside the idle timeout, which a keep-alive would hold off for good.
fn client_fails_promptly(net: &mut Net) {
    let start = net.now;
    assert!(net.until(|n| n.client.events.iter().any(|e| closed_with(e, "refused"))));
    assert!(net.now.as_micros() - start.as_micros() < 5_000_000);
    assert!(net.until(|n| n.client.conn.is_closed()));
}

#[test]
fn a_reset_request_stream_fails_the_client() {
    let mut net = awaiting_answer();
    net.server().conn.stream_reset(0, 0x10b).unwrap();
    client_fails_promptly(&mut net);
}

#[test]
fn a_stopped_request_stream_fails_the_client() {
    let mut net = awaiting_answer();
    net.server().conn.stream_stop_sending(0, 0x10b).unwrap();
    client_fails_promptly(&mut net);
}

#[test]
fn a_client_abandoning_its_request_ends_the_server_session() {
    let mut net = Net::raw_client();
    net.raw_control(Settings::client());
    let connect = net.raw_connect("webtransport-h3");
    assert!(net.until(requested));
    net.client.conn.stream_reset(connect, 0x10c).unwrap();
    assert!(net.until(|n| {
        n.server
            .as_ref()
            .unwrap()
            .events
            .iter()
            .any(|e| closed_with(e, "CONNECT"))
    }));
    let s = net.server();
    let session = s.session.as_mut().unwrap();
    assert_eq!(session.accept(&mut s.conn, None), Err(WtError::State));
}
