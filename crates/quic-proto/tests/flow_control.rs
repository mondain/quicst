//! Connection-level flow control: data blocked on the connection window goes out once the
//! reader has made room, without the writer touching the stream again.
mod common;
use common::Net;
use quicst_proto::{Config, Dir, Event};
use std::time::Duration;

#[test]
fn streams_blocked_on_the_connection_window_resume_on_max_data() {
    let scfg = {
        let mut c = Config::default();
        c.initial_max_data = 600;
        c
    };
    let mut net = Net::with_config(Config::default(), scfg);
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.client_events.contains(&Event::Connected) && n.server.is_some()
    }));
    let ids = [0, 1].map(|_| net.client.open_stream(Dir::Uni).unwrap());
    for id in ids {
        assert_eq!(net.client.stream_write(id, &[7; 5000]).unwrap(), 5000);
        net.client.stream_finish(id).unwrap();
    }
    let mut got = [0usize; 2];
    let mut buf = [0u8; 512];
    let done = net.run_until(Duration::from_secs(10), |n| {
        for (i, id) in ids.iter().enumerate() {
            while let Some(Ok((len, _))) = n.server.as_mut().map(|s| s.stream_read(*id, &mut buf)) {
                if len == 0 {
                    break;
                }
                got[i] += len;
            }
        }
        got == [5000; 2]
    });
    assert!(done, "stalled at {got:?}");
}
