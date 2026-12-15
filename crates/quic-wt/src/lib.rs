//! WebTransport over HTTP/3 (draft-ietf-webtrans-http3 -02, -16, -17) on a QUIC connection.
#![warn(missing_docs)]
#![forbid(unsafe_code)]

mod capsule;
pub mod code;
mod connect;
mod huffman;
mod qpack;
mod session;
mod settings;
mod static_table;
mod wire;

pub use capsule::Capsule;
pub use code::{app_to_h3, h3_to_app};
pub use connect::{Request, Response};
pub use session::{ConnectRequest, Session, WtError, WtEvent};
pub use settings::Settings;

/// The WebTransport draft a session speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Draft {
    /// draft-ietf-webtrans-http3-02, what browsers speak.
    D02 = 2,
    /// draft-ietf-webtrans-http3-16.
    D16 = 16,
    /// draft-ietf-webtrans-http3-17.
    D17 = 17,
}

/// A violation by the peer: the HTTP/3 error code to close or reset with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H3Error {
    /// The HTTP/3 or WebTransport error code (see [`code`]).
    pub code: u64,
    /// What was wrong, for logs.
    pub reason: &'static str,
}

impl H3Error {
    pub(crate) const fn new(code: u64, reason: &'static str) -> Self {
        Self { code, reason }
    }
}
