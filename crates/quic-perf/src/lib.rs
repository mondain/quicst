//! The QUIC performance protocol of draft-banks-quic-performance (ALPN `perf`), batch mode.
//!
//! The client opens bidirectional streams. The first 8 bytes it sends on each are the
//! big-endian number of bytes the server must send back; the client may follow them with
//! more bytes ("post" data) up to FIN. Once the server has the FIN it sends the requested
//! number of bytes and finishes its half. msquic's `secnetperf` and picoquic's quicperf use
//! the same wire format.
//!
//! The media and datagram extensions picoquic adds (header high word 0xFFFFFFFD/E) are not
//! implemented; a server resets a stream that asks for them.
//!
//! [`Server`] and [`Client`] are state machines over a [`Node`](quicst_harness::Node): call `step` after every
//! `Node::drive`/`handle_datagram` round. They do no I/O and read no sockets.

mod client;
pub mod kuic_settings;
pub mod own;
pub mod paths;
mod server;

pub use client::{Client, ClientConfig, Report};
pub use server::Server;

pub const ALPN: &str = "perf";
/// Largest write handed to a stream at a time. Content is zeros: the protocol does not
/// constrain payload bytes.
pub(crate) const CHUNK: usize = 64 * 1024;
pub(crate) static ZEROS: [u8; CHUNK] = [0; CHUNK];

pub(crate) fn waiter() -> kio::Waiter {
    kio::Waiter::noop()
}

/// Live heap bytes, when built with `--features heap-stats`.
#[cfg(feature = "heap-stats")]
pub mod heap {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static LIVE: AtomicUsize = AtomicUsize::new(0);

    pub struct Counting;

    // SAFETY: forwards to the system allocator and only maintains a counter.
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

    pub fn live() -> usize {
        LIVE.load(Ordering::Relaxed)
    }
}
