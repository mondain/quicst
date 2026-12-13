//! The part of QPACK (RFC 9204) a WebTransport CONNECT needs: the static table and literals.
//! We advertise a table capacity of zero, so a peer may not use the dynamic table.

use crate::H3Error;
use crate::code::{H3_EXCESSIVE_LOAD, QPACK_DECOMPRESSION_FAILED};
use crate::huffman::HpackStringDecode;
use crate::static_table::StaticTable;

/// Limit on a decoded field section: name + value + 32 per line (RFC 9114 section 4.2.2).
pub(crate) const MAX_FIELD_SECTION: usize = 16 * 1024;

const BAD: H3Error = H3Error::new(QPACK_DECOMPRESSION_FAILED, "bad field section");

/// A prefixed integer (RFC 7541 section 5.1): the bits above the `size`-bit prefix, and the value.
fn int(buf: &mut &[u8], size: u32) -> Result<(u8, usize), H3Error> {
    let (&first, mut rest) = buf.split_first().ok_or(BAD)?;
    let mask = 0xffu8 >> (8 - size);
    let flags = if size == 8 { 0 } else { first >> size };
    let mut value = usize::from(first & mask);
    if value == usize::from(mask) {
        let mut shift = 0;
        loop {
            let (&b, more) = rest.split_first().ok_or(BAD)?;
            rest = more;
            // Four continuation bytes exceed any length we accept.
            if shift > 21 {
                return Err(BAD);
            }
            value += usize::from(b & 0x7f) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                break;
            }
        }
    }
    *buf = rest;
    Ok((flags, value))
}

/// A string whose length has a `size - 1` bit prefix below its Huffman flag.
fn string(buf: &mut &[u8], size: u32, budget: &mut usize) -> Result<String, H3Error> {
    let (flags, len) = int(buf, size - 1)?;
    let (raw, rest) = buf.split_at_checked(len).ok_or(BAD)?;
    *buf = rest;
    let bytes = if flags & 1 == 0 {
        charge(budget, len)?;
        raw.to_vec()
    } else {
        let mut out = Vec::new();
        for b in raw.hpack_decode() {
            charge(budget, 1)?;
            out.push(b.map_err(|_| BAD)?);
        }
        out
    };
    String::from_utf8(bytes).map_err(|_| BAD)
}

fn charge(budget: &mut usize, n: usize) -> Result<(), H3Error> {
    *budget = budget
        .checked_sub(n)
        .ok_or(H3Error::new(H3_EXCESSIVE_LOAD, "field section too large"))?;
    Ok(())
}

pub(crate) fn decode(mut buf: &[u8]) -> Result<Vec<(String, String)>, H3Error> {
    let mut budget = MAX_FIELD_SECTION;
    let (_, required_insert_count) = int(&mut buf, 8)?;
    if required_insert_count != 0 {
        return Err(BAD);
    }
    int(&mut buf, 7)?; // delta base
    let mut fields = Vec::new();
    while let Some(&first) = buf.first() {
        charge(&mut budget, 32)?;
        let entry = |i| StaticTable::get(i).ok_or(BAD);
        let field = if first & 0xc0 == 0xc0 {
            // Indexed line, static table.
            let (name, value) = entry(int(&mut buf, 6)?.1)?;
            charge(&mut budget, name.len() + value.len())?;
            (name.to_string(), value.to_string())
        } else if first & 0xd0 == 0x50 {
            // Literal value with a static name reference.
            let (name, _) = entry(int(&mut buf, 4)?.1)?;
            charge(&mut budget, name.len())?;
            (name.to_string(), string(&mut buf, 8, &mut budget)?)
        } else if first & 0xe0 == 0x20 {
            // Literal name and value.
            (
                string(&mut buf, 4, &mut budget)?,
                string(&mut buf, 8, &mut budget)?,
            )
        } else {
            return Err(BAD); // every other form refers to the dynamic table
        };
        fields.push(field);
    }
    Ok(fields)
}

fn put_int(out: &mut Vec<u8>, size: u32, flags: u8, value: usize) {
    let mask = 0xffu8 >> (8 - size);
    let high = if size == 8 { 0 } else { flags << size };
    if value < usize::from(mask) {
        out.push(high | value as u8);
        return;
    }
    out.push(high | mask);
    let mut rest = value - usize::from(mask);
    while rest >= 128 {
        out.push(rest as u8 | 0x80);
        rest >>= 7;
    }
    out.push(rest as u8);
}

/// Encode without Huffman coding. Pseudo-headers must come first in `fields`.
pub(crate) fn encode(out: &mut Vec<u8>, fields: &[(&str, &str)]) {
    out.extend_from_slice(&[0, 0]); // Required Insert Count 0, Delta Base 0
    for &(name, value) in fields {
        if let Some(i) = StaticTable::find(name, value) {
            put_int(out, 6, 0b11, i);
            continue;
        }
        if let Some(i) = StaticTable::find_name(name) {
            put_int(out, 4, 0b0101, i);
        } else {
            put_int(out, 3, 0b00100, name.len());
            out.extend_from_slice(name.as_bytes());
        }
        put_int(out, 7, 0, value.len());
        out.extend_from_slice(value.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7541 appendix C.4 and C.6.
    #[test]
    fn huffman_vectors() {
        for (wire, text) in [
            (
                &[
                    0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
                ][..],
                "www.example.com",
            ),
            (&[0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf], "no-cache"),
            (
                &[0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf],
                "custom-value",
            ),
        ] {
            // Literal name ref to static :authority (index 0) with a Huffman value.
            let mut s = vec![0, 0, 0x50, 0x80 | wire.len() as u8];
            s.extend_from_slice(wire);
            assert_eq!(
                decode(&s).unwrap(),
                [(":authority".to_string(), text.to_string())]
            );
        }
    }

    #[test]
    fn static_entries_and_truncation() {
        // 0xcf = static 15, ":method CONNECT"; 0xd7 = static 23, ":scheme https".
        let got = decode(&[0, 0, 0xcf, 0xd7]).unwrap();
        assert_eq!(got[0], (":method".into(), "CONNECT".into()));
        assert_eq!(got[1], (":scheme".into(), "https".into()));
        for bad in [
            &[0][..],
            &[0, 0, 0x50],
            &[0, 0, 0x50, 5, b'a'],
            &[0, 0, 0xff],
        ] {
            assert!(decode(bad).is_err(), "{bad:x?}");
        }
    }
}
