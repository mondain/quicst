//! QUIC packet protection from RFC 9001: Initial secrets, AEAD packet protection, header
//! protection, key update and the Retry integrity tag.
//!
//! Scope: everything that happens to a packet once a TLS secret exists. The TLS handshake
//! itself, including key exchange, is behind the TLS backend in `quicst-proto`; nothing here
//! assumes how the secret was agreed, so hybrid post-quantum groups such as X25519MLKEM768
//! need no change in this crate.
//!
//! Post-quantum readiness built in here: secrets are stored in 64-byte buffers sized for any
//! hash up to SHA-512; the suite set is open to new AEADs and hashes (`#[non_exhaustive]`);
//! all operations work in place with fixed-size state and never allocate.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod aead;
mod hkdf;
mod initial;
mod retry;
mod suite;

pub use aead::{HeaderKey, PacketKey, TAG_LEN};
pub use hkdf::Secret;
pub use initial::{Keys, Side, initial_keys, keys_from_secret};
pub use retry::retry_integrity_tag;
pub use suite::Suite;

/// Why a crypto operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Authentication failed: the packet was altered, truncated or sent under another key.
    Decrypt,
    /// A buffer is too small or a length is out of range.
    Length,
    /// The key has reached its confidentiality or integrity limit and must be replaced.
    KeyLimit,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Decrypt => "packet authentication failed",
            Self::Length => "buffer or length out of range",
            Self::KeyLimit => "key usage limit reached",
        })
    }
}

impl std::error::Error for Error {}

/// Result alias.
pub type Result<T> = core::result::Result<T, Error>;
