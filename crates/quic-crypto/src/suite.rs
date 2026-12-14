use rind::{aead, aead::quic, hkdf};

/// An AEAD plus hash pairing that QUIC can negotiate through TLS 1.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Suite {
    /// TLS_AES_128_GCM_SHA256. Also the fixed suite for Initial packets.
    Aes128GcmSha256,
    /// TLS_AES_256_GCM_SHA384.
    Aes256GcmSha384,
    /// TLS_CHACHA20_POLY1305_SHA256.
    ChaCha20Poly1305Sha256,
}

impl Suite {
    /// Map an IANA TLS cipher suite code point.
    pub const fn from_tls_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    /// AEAD key length in bytes.
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            _ => 32,
        }
    }

    /// Hash output length, which is also the traffic secret length.
    pub const fn hash_len(self) -> usize {
        match self {
            Self::Aes256GcmSha384 => 48,
            _ => 32,
        }
    }

    pub(crate) fn aead(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128GcmSha256 => &aead::AES_128_GCM,
            Self::Aes256GcmSha384 => &aead::AES_256_GCM,
            Self::ChaCha20Poly1305Sha256 => &aead::CHACHA20_POLY1305,
        }
    }

    pub(crate) fn hp(self) -> &'static quic::Algorithm {
        match self {
            Self::Aes128GcmSha256 => &quic::AES_128,
            Self::Aes256GcmSha384 => &quic::AES_256,
            Self::ChaCha20Poly1305Sha256 => &quic::CHACHA20,
        }
    }

    pub(crate) fn hkdf(self) -> &'static hkdf::Algorithm {
        match self {
            Self::Aes256GcmSha384 => &hkdf::HKDF_SHA384,
            _ => &hkdf::HKDF_SHA256,
        }
    }

    /// Packets one key may protect before it must be updated (RFC 9001 section 6.6).
    pub const fn confidentiality_limit(self) -> u64 {
        match self {
            Self::ChaCha20Poly1305Sha256 => u64::MAX,
            _ => 1 << 23,
        }
    }

    /// Forged packets that may fail authentication before the connection must close
    /// (RFC 9001 section 6.6).
    pub const fn integrity_limit(self) -> u64 {
        match self {
            Self::ChaCha20Poly1305Sha256 => 1 << 36,
            _ => 1 << 52,
        }
    }
}
