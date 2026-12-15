mod common;
use common::Net;
use quicst_proto::{Config, Dir, Event};
use std::time::Duration;

fn connected(net: &Net) -> bool {
    net.client_events.contains(&Event::Connected) && net.server_events.contains(&Event::Connected)
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn pattern(len: usize, salt: u32) -> Vec<u8> {
    (0..len as u32)
        .map(|i| (i.wrapping_mul(2654435761).wrapping_add(salt) >> 11) as u8)
        .collect()
}

/// Client uploads `up` bytes on one stream and the server answers with `down` bytes on the
/// same stream; checks both directions byte for byte.
fn exchange(net: &mut Net, up: usize, down: usize, limit: Duration) {
    assert!(
        net.run_until(limit, |n| connected(n)),
        "handshake did not finish"
    );
    let id = net.client.open_stream(Dir::Bi).expect("stream credit");
    let (up_data, down_data) = (pattern(up, 1), pattern(down, 2));
    let (mut up_w, mut down_w) = (0, 0);
    let (mut up_got, mut down_got) = (vec![], vec![]);
    let (mut up_fin, mut down_fin) = (false, false);
    let ok = net.run_until(limit, |n| {
        if up_w < up_data.len() {
            up_w += n.client.stream_write(id, &up_data[up_w..]).unwrap();
            if up_w == up_data.len() {
                n.client.stream_finish(id).unwrap();
            }
        } else if up == 0 && !up_fin {
            // nothing to send: finish immediately
        }
        let mut buf = vec![0u8; 32768];
        if let Some(s) = n.server.as_mut() {
            while let Ok((k, f)) = s.stream_read(id, &mut buf) {
                up_got.extend_from_slice(&buf[..k]);
                up_fin |= f;
                if k == 0 {
                    break;
                }
            }
            if up_fin && down_w < down_data.len() {
                down_w += s.stream_write(id, &down_data[down_w..]).unwrap();
                if down_w == down_data.len() {
                    s.stream_finish(id).unwrap();
                }
            }
        }
        while let Ok((k, f)) = n.client.stream_read(id, &mut buf) {
            down_got.extend_from_slice(&buf[..k]);
            down_fin |= f;
            if k == 0 {
                break;
            }
        }
        up_fin && down_fin
    });
    assert!(
        ok,
        "up {}/{} down {}/{} at {:?}",
        up_got.len(),
        up,
        down_got.len(),
        down,
        net.now
    );
    assert!(up_got == up_data, "upload corrupted");
    assert!(down_got == down_data, "download corrupted");
}

#[test]
fn bidirectional_exchange_on_a_clean_network() {
    let mut net = Net::new();
    exchange(&mut net, 700_000, 900_000, Duration::from_secs(30));
}

#[test]
fn small_flow_control_windows_still_move_everything() {
    let small = {
        let mut c = Config::default();
        c.initial_max_stream_data = 16 * 1024;
        c.initial_max_data = 64 * 1024;
        c
    };
    let mut net = Net::with_config(small.clone(), small);
    exchange(&mut net, 500_000, 500_000, Duration::from_secs(60));
}

#[test]
fn periodic_loss_in_both_directions() {
    let mut net = Net::new();
    net.loss = Box::new(|_, i| i % 7 == 3);
    exchange(&mut net, 600_000, 600_000, Duration::from_secs(120));
}

#[test]
fn random_loss_ten_percent() {
    for seed in [1u64, 2, 3, 4, 5] {
        let mut net = Net::new();
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ seed.wrapping_mul(0x1234_5678_9abc_def1));
        net.loss = Box::new(move |_, _| rng.next() % 100 < 10);
        exchange(&mut net, 300_000, 300_000, Duration::from_secs(300));
    }
}

#[test]
fn losing_the_whole_first_flights_is_recovered_by_probes() {
    // Drop the first four packets the client sends and the first three from the server.
    let mut net = Net::new();
    net.loss = Box::new(|from_client, i| if from_client { i <= 4 } else { i <= 3 });
    exchange(&mut net, 50_000, 50_000, Duration::from_secs(60));
}

#[test]
fn heavy_loss_thirty_percent_still_completes() {
    let mut net = Net::new();
    let mut rng = Rng(77);
    net.loss = Box::new(move |_, _| rng.next() % 100 < 30);
    exchange(&mut net, 100_000, 100_000, Duration::from_secs(600));
}

#[test]
fn more_streams_than_the_initial_limit_need_credit_updates() {
    let cfg = {
        let mut c = Config::default();
        c.initial_max_streams_bidi = 8;
        c
    };
    let mut net = Net::with_config(Config::default(), cfg);
    assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
    let total = 100;
    let mut opened = 0;
    let mut finished = 0;
    let mut open_ids = vec![];
    let ok = net.run_until(Duration::from_secs(60), |n| {
        while opened < total {
            let Some(id) = n.client.open_stream(Dir::Bi) else {
                break;
            };
            n.client.stream_write(id, b"request").unwrap();
            n.client.stream_finish(id).unwrap();
            open_ids.push(id);
            opened += 1;
        }
        let mut buf = [0u8; 64];
        if let Some(s) = n.server.as_mut() {
            let ids: Vec<u64> = n
                .server_events
                .drain(..)
                .filter_map(|e| {
                    if let Event::StreamReadable(id) = e {
                        Some(id)
                    } else {
                        None
                    }
                })
                .collect();
            for id in ids {
                while let Ok((k, f)) = s.stream_read(id, &mut buf) {
                    if f {
                        s.stream_write(id, b"response").unwrap();
                        s.stream_finish(id).unwrap();
                        break;
                    }
                    if k == 0 {
                        break;
                    }
                }
            }
        }
        for id in open_ids.clone() {
            if let Ok((_, true)) = n.client.stream_read(id, &mut buf) {
                finished += 1;
                open_ids.retain(|x| *x != id);
            }
        }
        finished == total
    });
    assert!(ok, "opened {opened} finished {finished}");
}

#[test]
fn an_idle_connection_times_out_on_both_sides() {
    let cfg = {
        let mut c = Config::default();
        c.max_idle_timeout = Duration::from_millis(500);
        c
    };
    let mut net = Net::with_config(cfg.clone(), cfg);
    assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
    assert!(
        net.run_until(Duration::from_secs(10), |n| n.client.is_closed()
            && n.server.as_ref().unwrap().is_closed())
    );
}

fn with_cc(cc: quicst_proto::CongestionControl) -> Net {
    let cfg = {
        let mut c = Config::default();
        c.congestion_control = cc;
        c
    };
    Net::with_config(cfg.clone(), cfg)
}

fn clean(cc: quicst_proto::CongestionControl) {
    let mut net = with_cc(cc);
    exchange(&mut net, 700_000, 900_000, Duration::from_secs(60));
}

fn periodic(cc: quicst_proto::CongestionControl) {
    let mut net = with_cc(cc);
    net.loss = Box::new(|_, i| i % 7 == 3);
    exchange(&mut net, 400_000, 400_000, Duration::from_secs(200));
}

fn random(cc: quicst_proto::CongestionControl, seed: u64) {
    let mut net = with_cc(cc);
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ seed.wrapping_mul(0x1234_5678_9abc_def1));
    net.loss = Box::new(move |_, _| rng.next() % 100 < 10);
    exchange(&mut net, 200_000, 200_000, Duration::from_secs(300));
}

macro_rules! cc_tests {
    ($($name:ident: $cc:ident,)*) => {$(
        mod $name {
            use super::*;
            use quicst_proto::CongestionControl::$cc;
            #[test] fn clean_network() { clean($cc); }
            #[test] fn periodic_loss() { periodic($cc); }
            #[test] fn random_loss_seed1() { random($cc, 1); }
            #[test] fn random_loss_seed2() { random($cc, 2); }
            #[test] fn random_loss_seed3() { random($cc, 3); }
        }
    )*};
}
cc_tests! { cubic: Cubic, bbr: Bbr, reno: NewReno, }
