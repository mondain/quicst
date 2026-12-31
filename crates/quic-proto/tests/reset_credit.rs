//! What a reset stream leaves unread goes back to the connection's window.
#![allow(clippy::field_reassign_with_default)] // `Config` is non-exhaustive
mod common;
use common::Net;
use quicst_proto::{Dir, Event};
use std::time::Duration;

const WINDOW: u64 = 10_000;

/// Resets 30 streams of 1000 bytes, three times the window, of which the server has read `read`.
/// `reliable`: up to where they are to be delivered.
fn reset_streams(read: usize, reliable: Option<u64>) {
    let case = format!("read {read}, reliable {reliable:?}");
    let mut cfg = quicst_proto::Config::default();
    cfg.keep_alive_interval = Duration::from_secs(2);
    cfg.initial_max_data = WINDOW;
    cfg.reliable_reset = true;
    let mut net = Net::with_config(cfg.clone(), cfg);
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.client_events.contains(&Event::Connected) && n.server_events.contains(&Event::Connected)
    }));
    let mut buf = [0u8; 2000];
    for k in 0..30 {
        let id = net.client.open_stream(Dir::Uni).unwrap();
        assert_eq!(net.client.stream_write(id, &[7; 1000]), Ok(1000));
        for _ in 0..4 {
            net.step();
        }
        let server = net.server.as_mut().unwrap();
        if read > 0 {
            let got = server.stream_read(id, &mut buf[..read]);
            assert_eq!(got, Ok((read, false)), "stream {k}: {case}");
        }
        match reliable {
            None => net.client.stream_reset(id, 5).unwrap(),
            Some(size) => assert!(net.client.stream_reset_at(id, 5, size).unwrap()),
        }
        for _ in 0..4 {
            net.step();
        }
        let server = net.server.as_mut().unwrap();
        if let Some(size) = reliable {
            let rest = size as usize - read;
            let got = server.stream_read(id, &mut buf);
            assert_eq!(got, Ok((rest, false)), "stream {k}: {case}");
        }
        assert_eq!(server.stream_count(), 0, "stream {k}: {case}");
        for _ in 0..4 {
            net.step();
        }
    }
    // Everything sent so far is done with: half a window at least must be free.
    let id = net.client.open_stream(Dir::Uni).unwrap();
    net.client
        .stream_write(id, &[7; WINDOW as usize / 2])
        .unwrap();
    net.client.stream_finish(id).unwrap();
    let mut got = 0;
    for _ in 0..20 {
        net.step();
        while let Ok((n, _)) = net.server.as_mut().unwrap().stream_read(id, &mut buf) {
            if n == 0 {
                break;
            }
            got += n;
        }
    }
    assert_eq!(got as u64, WINDOW / 2, "{case}");
}

#[test]
fn a_reset_stream_gives_back_what_was_not_read() {
    reset_streams(0, None);
    reset_streams(400, None);
}

#[test]
fn a_reliably_reset_stream_gives_back_what_was_not_read() {
    reset_streams(0, Some(500));
    reset_streams(400, Some(500));
}

/// The reset may overtake the data. What is still to be read counts once, when it is read.
#[test]
fn a_reliable_reset_before_its_data_is_not_counted_twice() {
    let mut cfg = quicst_proto::Config::default();
    cfg.initial_max_data = WINDOW;
    cfg.reliable_reset = true;
    let mut net = Net::with_config(cfg.clone(), cfg);
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.client_events.contains(&Event::Connected) && n.server_events.contains(&Event::Connected)
    }));
    let id = net.client.open_stream(Dir::Uni).unwrap();
    net.loss = Box::new(|from_client, _| from_client);
    net.client.stream_write(id, &[7; 8000]).unwrap();
    for _ in 0..4 {
        net.step();
    }
    // The reset gets through; the data follows when it is sent again.
    net.loss = Box::new(|_, _| false);
    assert!(net.client.stream_reset_at(id, 5, 8000).unwrap());
    let mut buf = [0u8; 8000];
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.server.as_ref().unwrap().stream_count() == 1
    }));
    let readable = net.server_events.contains(&Event::StreamReadable(id));
    assert!(!readable, "the reset came first");
    net.run_until(Duration::from_secs(2), |_| false);
    let all = net.server.as_mut().unwrap().stream_read(id, &mut buf);
    assert_eq!(all, Ok((8000, false)));
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.server_events.contains(&Event::StreamReset(id, 5))
    }));
}
