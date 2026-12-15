//! CPU time of one full handshake (both ends, in process) with the build's default TLS provider.
//! Used by `tools/perf-ab.sh`:
//! `cargo test -p quicst-proto --release --test handshake_cost -- --ignored --nocapture`
mod common;
use common::Net;
use quicst_proto::{Config, Event};
use std::time::Duration;

#[test]
#[ignore]
fn handshake_cost() {
    const N: u32 = 200;
    let (c, s) = common::configs();
    let t = std::time::Instant::now();
    for _ in 0..N {
        let mut net = Net::with_tls(Config::default(), Config::default(), c.clone(), s.clone());
        assert!(net.run_until(Duration::from_secs(10), |n| {
            n.client_events.contains(&Event::Connected)
                && n.server_events.contains(&Event::Connected)
        }));
    }
    println!("handshake_us {:.1}", (t.elapsed() / N).as_secs_f64() * 1e6);
}
