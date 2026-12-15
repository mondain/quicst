//! Keep-alive pings hold an idle connection open past the idle timeout.

mod common;
use common::Net;
use quicst_proto::{Config, Event};
use std::time::Duration;

fn connected(n: &Net) -> bool {
    n.client_events.contains(&Event::Connected) && n.server_events.contains(&Event::Connected)
}

fn closed(n: &Net) -> bool {
    n.client_events
        .iter()
        .any(|e| matches!(e, Event::Closed(_)))
        || n.server_events
            .iter()
            .any(|e| matches!(e, Event::Closed(_)))
}

fn idle_for(keep: Duration, wait: Duration) -> bool {
    let cfg = {
        let mut c = Config::default();
        c.max_idle_timeout = Duration::from_secs(6);
        c
    };
    let ccfg = {
        let mut c = cfg.clone();
        c.keep_alive_interval = keep;
        c
    };
    let mut net = Net::with_config(ccfg, cfg);
    assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
    net.run_until(wait, |n| closed(n));
    closed(&net)
}

#[test]
fn idle_connection_closes_without_keepalive() {
    assert!(idle_for(Duration::ZERO, Duration::from_secs(20)));
}

#[test]
fn keepalive_holds_an_idle_connection_open() {
    assert!(!idle_for(Duration::from_secs(2), Duration::from_secs(40)));
}
