//! quicst: a small QUIC v1 library.
//!
//! This crate gathers the pieces an application uses. Each is also published on its own.
//!
//! - [`proto`]: the sans-I/O engine. It takes datagrams and the time as input; you own the
//!   sockets, threads and timers.
//! - `driver` (feature `driver`, on by default): a blocking UDP driver for the engine, with the
//!   socket layer under it as `udp`.
//! - `wt` (feature `wt`): WebTransport over HTTP/3.
//!
//! The C API is not here; it is the `quicst-capi` crate and the `libquicst` library built from
//! it.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub use quicst_proto as proto;

#[cfg(feature = "driver")]
pub use quicst_driver as driver;
#[cfg(feature = "driver")]
pub use quicst_udp as udp;

#[cfg(feature = "wt")]
pub use quicst_wt as wt;
