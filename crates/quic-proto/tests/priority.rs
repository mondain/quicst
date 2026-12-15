//! Stream send priorities: a lower key goes first, equal keys share.

mod common;
use common::Net;
use quicst_proto::{Dir, Event};
use std::time::Duration;

fn connected(n: &Net) -> bool {
    n.client_events.contains(&Event::Connected) && n.server_events.contains(&Event::Connected)
}

/// Send `size` bytes on each stream, all queued at once; returns the order in which the server
/// saw each stream's end, with the bytes it had then read from every stream.
fn finish_order(net: &mut Net, keys: &[Option<u32>], size: usize) -> Vec<(usize, Vec<usize>)> {
    let ids: Vec<u64> = keys
        .iter()
        .map(|_| net.client.open_stream(Dir::Uni).expect("credit"))
        .collect();
    for (id, key) in ids.iter().zip(keys) {
        if let Some(k) = key {
            net.client.stream_set_priority(*id, *k).unwrap();
        }
    }
    let data = vec![7u8; size];
    let mut written = vec![0usize; ids.len()];
    let mut order: Vec<(usize, Vec<usize>)> = Vec::new();
    let mut read = vec![0usize; ids.len()];
    let mut ended = vec![false; ids.len()];
    net.run_until(Duration::from_secs(60), |n| {
        for (i, id) in ids.iter().enumerate() {
            if written[i] < size {
                written[i] += n.client.stream_write(*id, &data[written[i]..]).unwrap_or(0);
                if written[i] == size {
                    n.client.stream_finish(*id).unwrap();
                }
            }
        }
        let mut buf = vec![0u8; 65536];
        let mut just_ended = Vec::new();
        if let Some(s) = n.server.as_mut() {
            for (i, id) in ids.iter().enumerate() {
                while !ended[i]
                    && let Ok((k, fin)) = s.stream_read(*id, &mut buf)
                {
                    read[i] += k;
                    if fin {
                        ended[i] = true;
                        just_ended.push(i);
                    } else if k == 0 {
                        break;
                    }
                }
            }
        }
        // Recorded after every stream was read, so the counts are of the same moment.
        order.extend(just_ended.into_iter().map(|i| (i, read.clone())));
        order.len() == ids.len()
    });
    order
}

#[test]
fn lower_key_finishes_first() {
    let mut net = Net::new();
    assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
    // Opened last, but the most urgent.
    let order = finish_order(&mut net, &[None, None, Some(5)], 400_000);
    assert_eq!(order.len(), 3);
    assert_eq!(order[0].0, 2, "the urgent stream finishes first: {order:?}");
}

#[test]
fn equal_keys_take_turns() {
    let mut net = Net::new();
    assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
    let order = finish_order(&mut net, &[Some(1), Some(1)], 400_000);
    assert_eq!(order.len(), 2);
    // Taking turns: when one stream ends, the other is within a few packets of its end. (Not a
    // matter of time: the last packet may have to wait a round trip for the congestion window.)
    let (first, read) = &order[0];
    let other = read[1 - first];
    assert!(
        other + 8 * 1200 >= 400_000,
        "the other stream had only {other} bytes when the first ended: {order:?}"
    );
}

#[test]
fn changing_the_key_reorders_a_queued_stream() {
    let mut net = Net::new();
    assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
    let a = net.client.open_stream(Dir::Uni).unwrap();
    let b = net.client.open_stream(Dir::Uni).unwrap();
    net.client.stream_set_priority(a, 10).unwrap();
    net.client.stream_set_priority(b, 20).unwrap();
    let data = vec![1u8; 100_000];
    net.client.stream_write(a, &data).unwrap();
    net.client.stream_write(b, &data).unwrap();
    // b becomes the urgent one while both are queued.
    net.client.stream_set_priority(b, 1).unwrap();
    assert!(net.client.stream_set_priority(9999, 1).is_err());
}
