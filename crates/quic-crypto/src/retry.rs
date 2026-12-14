use crate::{Error, Result};
use aws_lc_rs::aead;

/// RFC 9001 section 5.8, fixed key and nonce for QUIC version 1 Retry integrity.
const RETRY_KEY_V1: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const RETRY_NONCE_V1: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

/// Largest Retry pseudo-packet handled (original DCID, length byte and the Retry up to the tag).
const MAX_PSEUDO: usize = 1 + 20 + 1500;

/// The 16-byte Retry integrity tag for a Retry packet (everything before the tag) answering a
/// client Initial whose destination connection ID was `original_dcid`. Use it to build a Retry
/// and to verify a received one.
pub fn retry_integrity_tag(original_dcid: &[u8], retry_without_tag: &[u8]) -> Result<[u8; 16]> {
    if original_dcid.len() > 20 || retry_without_tag.len() > 1500 {
        return Err(Error::Length);
    }
    let mut pseudo = [0u8; MAX_PSEUDO];
    pseudo[0] = original_dcid.len() as u8;
    let mut n = 1;
    pseudo[n..n + original_dcid.len()].copy_from_slice(original_dcid);
    n += original_dcid.len();
    pseudo[n..n + retry_without_tag.len()].copy_from_slice(retry_without_tag);
    n += retry_without_tag.len();
    let key = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_128_GCM, &RETRY_KEY_V1).expect("16-byte key"),
    );
    let tag = key
        .seal_in_place_separate_tag(
            aead::Nonce::assume_unique_for_key(RETRY_NONCE_V1),
            aead::Aad::from(&pseudo[..n]),
            &mut [],
        )
        .map_err(|_| Error::Length)?;
    let mut out = [0u8; 16];
    out.copy_from_slice(tag.as_ref());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 9001 appendix A.4.
    #[test]
    fn rfc9001_a4_retry_tag() {
        let odcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let retry = [
            0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62,
            0xb5, 0x74, 0x6f, 0x6b, 0x65, 0x6e,
        ];
        let tag = retry_integrity_tag(&odcid, &retry).unwrap();
        assert_eq!(
            tag,
            [
                0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82, 0x90, 0x58, 0xfb, 0x3f, 0x0f, 0x24,
                0x96, 0xba
            ]
        );
    }

    #[test]
    fn rejects_oversize_input() {
        assert_eq!(retry_integrity_tag(&[0; 21], &[]), Err(Error::Length));
        assert_eq!(retry_integrity_tag(&[], &[0; 1501]), Err(Error::Length));
    }
}
