//! Sans-I/O QUIC connection state machine.
//!
//! Feed it received datagrams with [`Connection::handle_datagram`], ask for datagrams to send
//! with [`Connection::poll_transmit`], and drive its timers with
//! [`Connection::poll_timeout`] and [`Connection::handle_timeout`]. It never reads a clock,
//! opens a socket or spawns a task.

#![warn(missing_docs)]
#![forbid(unsafe_code)]

// Unit tests share the virtual network of the integration tests, which names this crate.
#[cfg(test)]
extern crate self as quicst_proto;
#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod common;
#[cfg(test)]
mod multipath_tests;

mod connection;
mod crypto;
mod endpoint;
mod failover;
mod path;
mod provider;
mod ranges;
mod recvbuf;
mod sendbuf;
mod tls;

pub use connection::{
    AcceptError, CloseReason, Config, Connection, DEFAULT_STREAM_PRIORITY, Dir, EcnStatus, Event,
    PathError, PathInfo, PathState, ServerOrigin, Side, Stats, StreamError, ecn,
};
pub use endpoint::{Endpoint, Handle};
pub use provider::default_provider;
pub use quicst_recovery::{Algorithm as CongestionControl, Instant};
/// The TLS library whose types appear in this crate's API (configurations, providers, key
/// exchange groups), at the version the engine was built with.
pub use rustls;
pub use sendbuf::SharedBytes;
