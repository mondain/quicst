//! QUIC loss detection and congestion control from RFC 9002.
//!
//! Sans-I/O and clock-free: every call takes `now`. `no_std` with `alloc`; no dependencies.
//! The sent-packet history is a ring that reuses its storage, so steady state does not
//! allocate. Congestion control is a small trait ([`Controller`]) so NewReno, CUBIC and BBR
//! variants can be swapped without touching loss detection.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod any;
mod bbr;
mod cc;
mod cubic;
mod pacer;
mod recovery;
mod rtt;
mod space;
mod time;

pub use any::{Algorithm, AnyController};
pub use bbr::Bbr;
pub use cc::{Controller, NewReno};
pub use cubic::Cubic;
pub use pacer::Pacer;
pub use recovery::{Config, Recovery, TimeoutAction};
pub use rtt::RttEstimator;
pub use space::{SentPacket, Space};
pub use time::Instant;
