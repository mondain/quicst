//! QUIC wire formats, written from RFC 9000, RFC 9221 and RFC 10069 (multipath).
//!
//! `no_std`, no allocation, no dependencies, no unsafe. Parsing borrows from the input
//! buffer; encoding writes into a caller-supplied slice. Nothing here panics on peer
//! input: every malformed or truncated byte string is an [`Error`].

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(test)]
extern crate std;

mod cid;
mod error;
mod frame;
mod header;
mod io;
mod packet_number;
mod transport_params;
mod varint;

pub use cid::{ConnectionId, MAX_CID_LEN};
pub use error::Error;
pub use frame::{
    AckFrame, AckRanges, ConnectionCloseFrame, EcnCounts, Frame, Frames, StreamFrame, write_ack,
    write_path_ack,
};
pub use header::{
    Header, Invariants, Layout, PacketType, VERSION_1, parse_invariants, write_long, write_retry,
    write_short, write_version_negotiation,
};
pub use io::{Reader, Writer};
pub use packet_number::{decode_packet_number, packet_number_len};
pub use transport_params::{MAX_PATH_ID, PreferredAddress, TransportParams};
pub use varint::VarInt;

/// Result alias for this crate.
pub type Result<T> = core::result::Result<T, Error>;
