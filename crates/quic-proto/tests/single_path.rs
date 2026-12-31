//! What a connection on one path sends, pinned: a change to the engine that is meant to leave
//! single-path behaviour alone must not move these numbers.

mod common;

use common::Net;
use quicst_proto::{Config, Dir, Event};
use std::time::Duration;

const SIZE: usize = 2 << 20;

/// Loss drawn from a fixed sequence, the same in every run.
fn lossy(percent: u64) -> Box<dyn FnMut(bool, usize) -> bool> {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    Box::new(move |_, _| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % 100 < percent
    })
}

/// Transfer `SIZE` bytes each way on one stream; returns what the run looked like.
fn run(percent: u64) -> [u64; 7] {
    let mut net = Net::with_config(Config::default(), Config::default());
    net.loss = lossy(percent);
    assert!(net.run_until(Duration::from_secs(10), |n| {
        n.client_events.contains(&Event::Connected)
    }));
    let id = net.client.open_stream(Dir::Bi).unwrap();
    let data: Vec<u8> = (0..SIZE).map(|i| (i % 251) as u8).collect();
    let (mut cw, mut sw) = (0, 0);
    let (mut cr, mut sr) = (vec![], vec![]);
    let mut buf = vec![0u8; 65536];
    let ok = net.run_until(Duration::from_secs(300), |n| {
        if cw < SIZE {
            cw += n.client.stream_write(id, &data[cw..]).unwrap_or(0);
            if cw == SIZE {
                n.client.stream_finish(id).unwrap();
            }
        }
        let now = n.server.as_mut().unwrap();
        while let Ok((k, _)) = now.stream_read(id, &mut buf) {
            if k == 0 {
                break;
            }
            sr.extend_from_slice(&buf[..k]);
        }
        if !sr.is_empty() && sw < SIZE {
            sw += now.stream_write(id, &data[sw..]).unwrap_or(0);
            if sw == SIZE {
                now.stream_finish(id).unwrap();
            }
        }
        while let Ok((k, _)) = n.client.stream_read(id, &mut buf) {
            if k == 0 {
                break;
            }
            cr.extend_from_slice(&buf[..k]);
        }
        cr.len() == SIZE && sr.len() == SIZE
    });
    assert!(ok, "transfer finished");
    assert!(cr == data && sr == data, "data intact");
    let s = net.server.as_ref().unwrap();
    [
        net.sent_c2s,
        net.sent_s2c,
        net.client.stats().packets_lost,
        s.stats().packets_lost,
        net.client.congestion_window(),
        s.congestion_window(),
        net.now.as_micros(),
    ]
}

/// Packet number skips and signature lengths are random, so the counts move a little from run to
/// run; the bounds are the spread of 600 runs from before paths became their own type, and a
/// margin.
#[test]
fn single_path_transcript_is_stable() {
    let [c2s, s2c, c_lost, s_lost, _, _, end] = run(0);
    assert!((1540..=1800).contains(&c2s), "client datagrams {c2s}");
    assert!((1460..=1620).contains(&s2c), "server datagrams {s2c}");
    assert_eq!((c_lost, s_lost), (0, 0), "nothing lost on a clean link");
    assert!((1_270_000..=1_400_000).contains(&end), "finished at {end}");

    let [c2s, s2c, c_lost, s_lost, _, _, end] = run(5);
    assert!((1650..=1950).contains(&c2s), "client datagrams {c2s}");
    assert!((1600..=1900).contains(&s2c), "server datagrams {s2c}");
    assert!((50..=120).contains(&c_lost), "client lost {c_lost}");
    assert!((50..=120).contains(&s_lost), "server lost {s_lost}");
    assert!((5_500_000..=7_800_000).contains(&end), "finished at {end}");
}
