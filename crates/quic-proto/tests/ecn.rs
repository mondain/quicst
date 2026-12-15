//! ECN marking and validation (RFC 9000 section 13.4) over the virtual network, with paths that
//! pass, erase, mark or drop the ECN bits.
mod common;
use common::Net;
use quicst_proto::{Dir, EcnStatus, Event, ecn};
use std::time::Duration;

fn connected(net: &Net) -> bool {
    net.client_events.contains(&Event::Connected) && net.server_events.contains(&Event::Connected)
}

/// Client uploads `len` bytes to the server and the server answers with the same amount, so
/// both directions carry marked packets and ACKs with counts.
fn transfer(net: &mut Net, len: usize) {
    assert!(net.run_until(Duration::from_secs(10), |n| connected(n)));
    let id = net.client.open_stream(Dir::Bi).unwrap();
    let data = vec![0x5au8; len];
    let (mut up_w, mut down_w, mut up_got, mut down_got) = (0, 0, 0, 0);
    let (mut up_fin, mut down_fin) = (false, false);
    let ok = net.run_until(Duration::from_secs(120), |n| {
        if up_w < len {
            up_w += n.client.stream_write(id, &data[up_w..]).unwrap();
            if up_w == len {
                n.client.stream_finish(id).unwrap();
            }
        }
        let mut buf = vec![0u8; 65536];
        if let Some(s) = n.server.as_mut() {
            while let Ok((k, f)) = s.stream_read(id, &mut buf) {
                up_got += k;
                up_fin |= f;
                if k == 0 {
                    break;
                }
            }
            if up_fin && down_w < len {
                down_w += s.stream_write(id, &data[down_w..]).unwrap();
                if down_w == len {
                    s.stream_finish(id).unwrap();
                }
            }
        }
        while let Ok((k, f)) = n.client.stream_read(id, &mut buf) {
            down_got += k;
            down_fin |= f;
            if k == 0 {
                break;
            }
        }
        up_fin && down_fin
    });
    assert!(ok, "stalled: up {up_got}/{len} down {down_got}/{len}");
}

#[test]
fn a_clean_path_validates_ecn_on_both_sides() {
    let mut net = Net::new();
    transfer(&mut net, 300_000);
    assert_eq!(net.client.ecn_status(), EcnStatus::Capable);
    assert_eq!(
        net.server.as_ref().unwrap().ecn_status(),
        EcnStatus::Capable
    );
    assert_eq!(net.client.ecn_ce_marks(), 0);
}

#[test]
fn a_path_that_erases_the_bits_turns_marking_off_but_data_still_flows() {
    let mut net = Net::new();
    net.ecn_path = Box::new(|_, _, _| Some(ecn::NOT_ECT));
    transfer(&mut net, 300_000);
    assert_eq!(net.client.ecn_status(), EcnStatus::Failed);
    assert_eq!(net.client.tx_ecn(), ecn::NOT_ECT);
}

#[test]
fn a_path_that_drops_marked_packets_is_detected_and_recovered() {
    let mut net = Net::new();
    net.ecn_path = Box::new(|_, e, _| if e == ecn::ECT0 { None } else { Some(e) });
    transfer(&mut net, 200_000);
    assert_eq!(net.client.ecn_status(), EcnStatus::Failed);
}

#[test]
fn ce_marks_are_reported_and_slow_the_sender_without_loss() {
    let mut net = Net::new();
    let mut marked = 0u32;
    net.ecn_path = Box::new(move |from_client, e, _| {
        if from_client && e == ecn::ECT0 {
            marked += 1;
            if marked.is_multiple_of(40) {
                return Some(ecn::CE);
            }
        }
        Some(e)
    });
    transfer(&mut net, 600_000);
    assert_eq!(net.client.ecn_status(), EcnStatus::Capable);
    assert!(net.client.ecn_ce_marks() > 0, "no CE reported back");
    assert_eq!(
        net.client.stats().packets_lost,
        0,
        "CE marks must not cost packets"
    );
}

#[test]
fn ecn_off_in_the_config_never_marks() {
    let cfg = {
        let mut c = quicst_proto::Config::default();
        c.ecn = false;
        c
    };
    let mut net = Net::with_config(cfg.clone(), cfg);
    let seen = std::rc::Rc::new(std::cell::Cell::new(0u32));
    let s2 = seen.clone();
    net.ecn_path = Box::new(move |_, e, _| {
        if e != ecn::NOT_ECT {
            s2.set(s2.get() + 1);
        }
        Some(e)
    });
    transfer(&mut net, 100_000);
    assert_eq!(seen.get(), 0);
    assert_eq!(net.client.ecn_status(), EcnStatus::Off);
}
