//! Streams the application has stopped and does not read any more.
#![allow(clippy::field_reassign_with_default)] // `Config` is non-exhaustive
mod common;
use common::Net;
use quicst_proto::{Dir, Event};
use std::time::Duration;

/// A client sends streams of 1000 bytes that the server stops and never reads to the end.
/// `early`: it stops them before it has the end.
fn stop_unread_streams(read_data: bool, early: bool) {
    let cfg = {
        let mut c = quicst_proto::Config::default();
        c.keep_alive_interval = Duration::from_secs(2);
        c.initial_max_streams_uni = 4;
        c.initial_max_data = 4000;
        c
    };
    let mut net = Net::with_config(cfg.clone(), cfg);
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.client_events.contains(&Event::Connected) && n.server_events.contains(&Event::Connected)
    }));
    let case = format!("read_data {read_data}, early {early}");
    let mut buf = [0u8; 2000];
    // Five times what the stream limit and the connection window allow at once.
    for k in 0..20 {
        let id = net.client.open_stream(Dir::Uni);
        let id = id.unwrap_or_else(|| panic!("no stream {k}: {case}"));
        assert_eq!(net.client.stream_write(id, &[7; 1000]), Ok(1000));
        if !early {
            net.client.stream_finish(id).unwrap();
        }
        for _ in 0..4 {
            net.step();
        }
        let server = net.server.as_mut().unwrap();
        if read_data {
            let (n, _) = server.stream_read(id, &mut buf[..999]).unwrap();
            assert_eq!(n, 999, "{case}");
        }
        server.stream_stop_sending(id, 1).unwrap();
        if early {
            // On its way before the client hears that nobody wants it.
            net.client.stream_finish(id).unwrap();
        }
        for _ in 0..6 {
            net.step();
        }
        let server = net.server.as_mut().unwrap();
        assert_eq!(server.stream_count(), 0, "stream {k}: {case}");
        assert!(
            net.server_events.contains(&Event::StreamClosed(id)),
            "{case}"
        );
    }
    assert!(!net.client.is_closed() && !net.server.as_ref().unwrap().is_closed());
}

/// The application need not read a stream it has stopped: it is freed once all of it is here, and
/// the peer gets back the stream and the bytes.
#[test]
fn a_stopped_stream_is_freed_unread() {
    for read_data in [false, true] {
        for early in [false, true] {
            stop_unread_streams(read_data, early);
        }
    }
}

/// A peer may answer the stop with a reliable reset, and mean the application to read up to there.
#[test]
fn a_stopped_stream_ends_at_a_reliable_reset() {
    let mut cfg = quicst_proto::Config::default();
    cfg.keep_alive_interval = Duration::from_secs(2);
    cfg.reliable_reset = true;
    let mut net = Net::with_config(cfg.clone(), cfg);
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.client_events.contains(&Event::Connected) && n.server_events.contains(&Event::Connected)
    }));
    for stop_first in [false, true] {
        let id = net.client.open_stream(Dir::Uni).unwrap();
        net.client.stream_write(id, &[7; 1000]).unwrap();
        for _ in 0..4 {
            net.step();
        }
        if stop_first {
            net.server
                .as_mut()
                .unwrap()
                .stream_stop_sending(id, 1)
                .unwrap();
        }
        net.client.stream_reset_at(id, 5, 500).unwrap();
        for _ in 0..4 {
            net.step();
        }
        let server = net.server.as_mut().unwrap();
        if !stop_first {
            assert_eq!(server.stream_count(), 1, "still to be read");
            server.stream_stop_sending(id, 1).unwrap();
        }
        assert_eq!(server.stream_count(), 0, "stop_first {stop_first}");
    }
}
