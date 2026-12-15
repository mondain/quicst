//! Heap used per idle stream, measured with a counting allocator.

mod common;
use common::Net;
use quicst_proto::{Dir, Event};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);

// SAFETY: forwards to the system allocator, only adding to a counter.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        LIVE.fetch_add(l.size(), Ordering::Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size(), Ordering::Relaxed);
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        if n >= l.size() {
            LIVE.fetch_add(n - l.size(), Ordering::Relaxed);
        } else {
            LIVE.fetch_sub(l.size() - n, Ordering::Relaxed);
        }
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

/// Run until only distant timers (idle timeout) remain. `run_until` with a time limit would
/// jump straight to the idle timer and close the connection.
fn settle(net: &mut Net) {
    let near = |n: &Net| {
        let limit = n.now + Duration::from_secs(1);
        n.client.poll_timeout().is_some_and(|t| t < limit)
            || n.server
                .as_ref()
                .and_then(|s| s.poll_timeout())
                .is_some_and(|t| t < limit)
    };
    for _ in 0..10_000 {
        if !near(net) {
            break;
        }
        net.step();
    }
}

/// Live heap bytes per idle stream, both ends of the connection together: the client opens
/// `n` bidirectional streams and writes 4 bytes on each, the server sees them all and leaves
/// them open.
fn bytes_per_stream(n: usize) -> usize {
    let mut net = Net::with_config(
        {
            let mut c = quicst_proto::Config::default();
            c.initial_max_streams_bidi = 2000;
            c
        },
        {
            let mut c = quicst_proto::Config::default();
            c.initial_max_streams_bidi = 2000;
            c
        },
    );
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.client_events.contains(&Event::Connected) && n.server_events.contains(&Event::Connected)
    }));
    // Let handshake garbage settle, then take the baseline.
    settle(&mut net);
    net.client_events.clear();
    net.server_events.clear();
    let before = LIVE.load(Ordering::Relaxed);
    for _ in 0..n {
        let id = net.client.open_stream(Dir::Bi).expect("stream credit");
        net.client.stream_write(id, &[0, 0, 0, 0]).unwrap();
    }
    let client_only = LIVE.load(Ordering::Relaxed).saturating_sub(before) / n;
    eprintln!("  client-side heap per stream before any packet is sent: {client_only} bytes");
    // The server reads what arrives on each stream, like an application would.
    let mut opened = std::collections::BTreeSet::new();
    let mut buf = [0u8; 64];
    net.run_until(Duration::from_secs(10), |net| {
        for e in net.server_events.drain(..) {
            if let Event::StreamOpened(id) = e {
                opened.insert(id);
            }
        }
        if let Some(s) = net.server.as_mut() {
            for id in &opened {
                let _ = s.stream_read(*id, &mut buf);
            }
        }
        opened.len() >= n
    });
    settle(&mut net);
    // The application has consumed its notifications.
    net.client_events.clear();
    net.server_events.clear();
    let after = LIVE.load(Ordering::Relaxed);
    (after.saturating_sub(before)) / n
}

#[test]
fn idle_streams_stay_small() {
    let per = bytes_per_stream(1000);
    eprintln!("heap per idle stream (both ends): {per} bytes");
    // Ceiling, to be tightened as the structures shrink.
    assert!(per <= 1100, "{per} bytes per stream");
}

/// Many short request/response streams over one connection, far more than the concurrent
/// stream limit: finished streams must be forgotten, so neither side keeps a table entry or
/// heap per stream once the exchanges are over.
#[test]
fn finished_streams_are_forgotten() {
    const TOTAL: usize = 3000;
    const BATCH: usize = 100;
    let mut net = Net::new(); // default limit: 256 concurrent bidirectional streams
    assert!(net.run_until(Duration::from_secs(5), |n| {
        n.client_events.contains(&Event::Connected) && n.server_events.contains(&Event::Connected)
    }));
    settle(&mut net);
    let mut buf = [0u8; 64];
    let mut done = 0usize;
    let mut heap_after_first_batches = 0usize;
    while done < TOTAL {
        let ids: Vec<u64> = (0..BATCH)
            .map(|_| {
                let id = net
                    .client
                    .open_stream(Dir::Bi)
                    .expect("stream credit is recycled");
                net.client.stream_write(id, b"request").unwrap();
                net.client.stream_finish(id).unwrap();
                id
            })
            .collect();
        let mut answered = std::collections::BTreeSet::new();
        let mut served = std::collections::BTreeSet::new();
        let ok = net.run_until(Duration::from_secs(10), |net| {
            if let Some(s) = net.server.as_mut() {
                for &id in &ids {
                    if served.contains(&id) {
                        continue;
                    }
                    if let Ok((_, true)) = s.stream_read(id, &mut buf) {
                        s.stream_write(id, b"response").unwrap();
                        s.stream_finish(id).unwrap();
                        served.insert(id);
                    }
                }
            }
            for &id in &ids {
                if answered.contains(&id) {
                    continue;
                }
                if let Ok((_, true)) = net.client.stream_read(id, &mut buf) {
                    answered.insert(id);
                }
            }
            answered.len() == ids.len()
        });
        assert!(
            ok,
            "batch stalled after {done} streams: served {} answered {} of {}, client tracks {}, server tracks {}",
            served.len(),
            answered.len(),
            ids.len(),
            net.client.stream_count(),
            net.server.as_ref().unwrap().stream_count()
        );
        done += BATCH;
        net.client_events.clear();
        net.server_events.clear();
        if done == 5 * BATCH {
            settle(&mut net);
            heap_after_first_batches = LIVE.load(Ordering::Relaxed);
        }
    }
    settle(&mut net);
    net.client_events.clear();
    net.server_events.clear();
    let (c, s) = (
        net.client.stream_count(),
        net.server.as_ref().unwrap().stream_count(),
    );
    assert!(
        c <= 2 && s <= 2,
        "streams still tracked: client {c}, server {s}"
    );
    let growth = LIVE
        .load(Ordering::Relaxed)
        .saturating_sub(heap_after_first_batches);
    let per = growth / (TOTAL - 5 * BATCH);
    eprintln!("heap growth per finished stream: {per} bytes");
    assert!(per <= 16, "{per} bytes of heap kept per finished stream");
}
