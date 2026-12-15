//! Reliable stream reset (RESET_STREAM_AT): the receiver still gets the bytes below the
//! reliable size, then sees the reset.
mod common;
use common::Net;
use quicst_proto::{Config, Dir, Event, StreamError};
use std::time::Duration;

fn up(net: &mut Net) {
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.client_events.contains(&Event::Connected) && n.server_events.contains(&Event::Connected)
    }));
}

fn read_until_end(net: &mut Net, id: u64) -> (Vec<u8>, Result<(), StreamError>) {
    let mut got = Vec::new();
    let mut buf = vec![0u8; 512];
    let s = net.server.as_mut().unwrap();
    loop {
        match s.stream_read(id, &mut buf) {
            Ok((0, _)) => return (got, Ok(())),
            Ok((n, _)) => got.extend_from_slice(&buf[..n]),
            Err(e) => return (got, Err(e)),
        }
    }
}

#[test]
fn the_reliable_prefix_is_delivered_then_the_stream_reads_as_reset() {
    let mut net = Net::new();
    up(&mut net);
    let data: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
    let id = net.client.open_stream(Dir::Uni).unwrap();
    net.client.stream_write(id, &data).unwrap();
    assert!(net.client.stream_reset_at(id, 77, 1000).unwrap());
    // The application reads on the readable event; the reset surfaces after the prefix.
    let mut got = Vec::new();
    assert!(net.run_until(Duration::from_secs(5), |n| {
        got.extend(read_until_end(n, id).0);
        n.server_events.contains(&Event::StreamReset(id, 77))
    }));
    assert_eq!(got, data[..1000], "exactly the reliable prefix");
    // Both ends forget the stream once the reset and the prefix are acknowledged.
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.client_events.contains(&Event::StreamClosed(id))
    }));
    assert!(!net.client_events.contains(&Event::StreamCommitted(id)));
}

#[test]
fn the_prefix_survives_loss() {
    let mut net = Net::new();
    up(&mut net);
    let mut n = 0u32;
    net.loss = Box::new(move |from_client, _| {
        n += 1;
        from_client && n.is_multiple_of(3)
    });
    let data: Vec<u8> = (0..20_000u32).map(|i| (i % 253) as u8).collect();
    let id = net.client.open_stream(Dir::Uni).unwrap();
    net.client.stream_write(id, &data).unwrap();
    assert!(net.client.stream_reset_at(id, 5, 15_000).unwrap());
    let mut got = Vec::new();
    let mut ended = false;
    let ok = net.run_until(Duration::from_secs(30), |nt| {
        if !ended {
            got.extend(read_until_end(nt, id).0);
            ended = nt.server_events.contains(&Event::StreamReset(id, 5));
        }
        ended
    });
    assert!(ok, "the reset never surfaced; got {} bytes", got.len());
    assert_eq!(got, data[..15_000]);
}

#[test]
fn without_the_extension_the_caller_is_told_to_reset_plainly() {
    let scfg = {
        let mut c = Config::default();
        c.reliable_reset = false;
        c
    };
    let mut net = Net::with_config(Config::default(), scfg);
    up(&mut net);
    let id = net.client.open_stream(Dir::Uni).unwrap();
    net.client.stream_write(id, b"abcdef").unwrap();
    assert_eq!(net.client.stream_reset_at(id, 1, 3), Ok(false));
    net.client.stream_reset(id, 1).unwrap();
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.server_events.contains(&Event::StreamReset(id, 1))
    }));
}
