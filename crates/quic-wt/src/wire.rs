//! QUIC variable length integers over `Vec` and slices.

use quicst_wire::VarInt;

/// Append `v`, which must be below 2^62.
pub(crate) fn put_varint(out: &mut Vec<u8>, v: u64) {
    let v = VarInt::new(v).expect("value fits a QUIC varint");
    let mut buf = [0u8; 8];
    let n = v.encode(&mut buf).expect("8 bytes hold any varint");
    out.extend_from_slice(&buf[..n]);
}

/// The varint at the start of `buf` and its length, or `None` if it is not all there.
pub(crate) fn get_varint(buf: &[u8]) -> Option<(u64, usize)> {
    VarInt::decode(buf).ok().map(|(v, n)| (v.get(), n))
}
