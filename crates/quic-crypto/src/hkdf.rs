use crate::Suite;
use aws_lc_rs::hkdf::{self, KeyType};

/// Longest secret held (SHA-512 sized), leaving room for larger hashes later.
const MAX_SECRET: usize = 64;

/// A traffic secret, stored inline.
#[derive(Clone)]
pub struct Secret {
    bytes: [u8; MAX_SECRET],
    len: usize,
}

impl core::fmt::Debug for Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Secret(..)")
    }
}

struct Len(usize);
impl KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

impl Secret {
    /// Wrap secret bytes handed over by TLS. Panics if longer than 64 bytes, which no
    /// TLS 1.3 hash produces.
    pub fn new(bytes: &[u8]) -> Self {
        assert!(
            bytes.len() <= MAX_SECRET,
            "secret longer than any supported hash"
        );
        let mut b = [0; MAX_SECRET];
        b[..bytes.len()].copy_from_slice(bytes);
        Self {
            bytes: b,
            len: bytes.len(),
        }
    }

    /// The secret bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// HKDF-Expand-Label (RFC 8446 section 7.1) with an empty context, into `out`.
    pub(crate) fn expand_label(&self, suite: Suite, label: &[u8], out: &mut [u8]) {
        expand_label(
            &hkdf::Prk::new_less_safe(suite.hkdf(), self.as_slice()),
            label,
            out,
        );
    }

    /// The secret for the next key phase: `HKDF-Expand-Label(secret, "quic ku", "", Hash.length)`.
    pub fn next_generation(&self, suite: Suite) -> Self {
        let mut out = [0u8; MAX_SECRET];
        self.expand_label(suite, b"quic ku", &mut out[..self.len]);
        Self {
            bytes: out,
            len: self.len,
        }
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        // Best effort without unsafe: overwrite before the memory is released.
        self.bytes.fill(0);
    }
}

pub(crate) fn expand_label(prk: &hkdf::Prk, label: &[u8], out: &mut [u8]) {
    // struct { uint16 length; opaque label<7..255> = "tls13 " + Label; opaque context<0..255>; }
    let len = (out.len() as u16).to_be_bytes();
    let label_len = [(6 + label.len()) as u8];
    let ctx_len = [0u8];
    let info = [&len[..], &label_len, b"tls13 ", label, &ctx_len];
    prk.expand(&info, Len(out.len()))
        .expect("output length is valid for the hash")
        .fill(out)
        .expect("length matches");
}

pub(crate) fn extract(alg: hkdf::Algorithm, salt: &[u8], ikm: &[u8]) -> hkdf::Prk {
    hkdf::Salt::new(alg, salt).extract(ikm)
}
