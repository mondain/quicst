//! HTTP/3 and WebTransport error codes.

use crate::Draft;

/// HTTP/3: no error.
pub const H3_NO_ERROR: u64 = 0x100;
/// HTTP/3: a protocol violation with no more specific code.
pub const H3_GENERAL_PROTOCOL_ERROR: u64 = 0x101;
/// HTTP/3: a critical stream was closed.
pub const H3_CLOSED_CRITICAL_STREAM: u64 = 0x104;
/// HTTP/3: a frame that is not allowed here.
pub const H3_FRAME_UNEXPECTED: u64 = 0x105;
/// HTTP/3: a malformed frame.
pub const H3_FRAME_ERROR: u64 = 0x106;
/// HTTP/3: the peer generates excessive load.
pub const H3_EXCESSIVE_LOAD: u64 = 0x107;
/// HTTP/3: a stream or push ID used wrongly.
pub const H3_ID_ERROR: u64 = 0x108;
/// HTTP/3: a bad SETTINGS frame.
pub const H3_SETTINGS_ERROR: u64 = 0x109;
/// HTTP/3: no SETTINGS frame where one was due.
pub const H3_MISSING_SETTINGS: u64 = 0x10a;
/// HTTP/3: the request was not processed.
pub const H3_REQUEST_REJECTED: u64 = 0x10b;
/// HTTP/3: a malformed request or response.
pub const H3_MESSAGE_ERROR: u64 = 0x10e;
/// QPACK: a header block could not be decoded.
pub const QPACK_DECOMPRESSION_FAILED: u64 = 0x200;
/// WebTransport: a stream arrived before its session and could not be held.
pub const WT_BUFFERED_STREAM_REJECTED: u64 = 0x3994_bd84;
/// WebTransport: the stream belongs to a session that is over.
pub const WT_SESSION_GONE: u64 = 0x170d_7b68;
/// WebTransport: the peer's settings do not allow a session.
pub const WT_REQUIREMENTS_NOT_MET: u64 = 0x212c_0d48;

/// The application error range, shared with HTTP/3's code space.
const APP_FIRST: u64 = 0x52e4_a40f_a8db;

/// The HTTP/3 code that carries application stream error `code`. Draft-02 codes are 8 bits;
/// larger ones are sent as 0xff.
pub fn app_to_h3(draft: Draft, code: u32) -> u64 {
    let n = u64::from(match draft {
        Draft::D02 => code.min(0xff),
        Draft::D16 | Draft::D17 => code,
    });
    // Skip the reserved codepoints of the form 0x1f * N + 0x21.
    APP_FIRST + n + n / 0x1e
}

/// The application error carried by HTTP/3 code `code`, if it is in the range.
pub fn h3_to_app(draft: Draft, code: u64) -> Option<u32> {
    if code < APP_FIRST || code > app_to_h3(draft, u32::MAX) || (code - 0x21).is_multiple_of(0x1f) {
        return None;
    }
    let shifted = code - APP_FIRST;
    u32::try_from(shifted - shifted / 0x1f).ok()
}
