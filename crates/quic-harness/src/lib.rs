//! Sans-I/O drivers and a loopback harness around kuic.
//!
//! [`Node`] owns a kuic endpoint and its connections and never touches a socket or a
//! clock: the caller supplies datagrams and the time, and collects datagrams to send.

pub mod certs;
mod node;
mod pair;
pub mod tls;
mod udp;

pub use node::{Node, Outgoing};
pub use pair::{Pair, SERVER_NAME};
pub use udp::UdpEndpoint;
