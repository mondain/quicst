use crate::hkdf::{expand_label, extract};
use crate::{HeaderKey, PacketKey, Secret, Suite};

/// RFC 9001 section 5.2: salt for QUIC version 1 Initial secrets.
const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// Which end of the connection a key set protects for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The endpoint that sent the first Initial.
    Client,
    /// The endpoint that received it.
    Server,
}

/// Everything needed for one direction of one encryption level.
#[derive(Debug)]
pub struct Keys {
    /// Packet protection.
    pub packet: PacketKey,
    /// Header protection.
    pub header: HeaderKey,
    /// The traffic secret these keys came from, kept for key update.
    pub secret: Secret,
}

/// Derive the packet and header keys from a traffic secret
/// (`quic key`, `quic iv`, `quic hp`; RFC 9001 section 5.1).
pub fn keys_from_secret(suite: Suite, secret: Secret) -> Keys {
    keys_with_header(suite, secret, None)
}

impl Keys {
    /// Keys for the next key phase (RFC 9001 section 6). The header protection key does not
    /// change on a key update, so it is carried over from `self`.
    pub fn next_generation(&self) -> Keys {
        let suite = self.packet.suite();
        keys_with_header(
            suite,
            self.secret.next_generation(suite),
            Some(self.header.clone()),
        )
    }
}

pub(crate) fn keys_with_header(suite: Suite, secret: Secret, header: Option<HeaderKey>) -> Keys {
    let mut key = [0u8; 32];
    let mut iv = [0u8; 12];
    secret.expand_label(suite, b"quic key", &mut key[..suite.key_len()]);
    secret.expand_label(suite, b"quic iv", &mut iv);
    let header = header.unwrap_or_else(|| {
        let mut hp = [0u8; 32];
        secret.expand_label(suite, b"quic hp", &mut hp[..suite.key_len()]);
        HeaderKey::new(suite, &hp[..suite.key_len()])
    });
    let packet = PacketKey::new(suite, &key[..suite.key_len()], iv);
    Keys {
        packet,
        header,
        secret,
    }
}

/// Derive the Initial keys from the client's first destination connection ID
/// (RFC 9001 section 5.2). Returns `(keys to send with, keys to receive with)` for `side`.
pub fn initial_keys(dcid: &[u8], side: Side) -> (Keys, Keys) {
    let suite = Suite::Aes128GcmSha256;
    let initial = extract(suite.hkdf(), &INITIAL_SALT_V1, dcid);
    let mut client = [0u8; 32];
    let mut server = [0u8; 32];
    expand_label(&initial, b"client in", &mut client);
    expand_label(&initial, b"server in", &mut server);
    let client = keys_from_secret(suite, Secret::new(&client));
    let server = keys_from_secret(suite, Secret::new(&server));
    match side {
        Side::Client => (client, server),
        Side::Server => (server, client),
    }
}
