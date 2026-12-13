//! The TLS 1.3 handshake, behind the rustls QUIC API.

use rustls::pki_types::ServerName;
use rustls::quic::{ClientConnection, Connection, KeyChange, ServerConnection, Space, Version};
use rustls::{ClientConfig, ServerConfig};
use std::sync::Arc;

pub struct Tls {
    conn: Connection,
}

impl Tls {
    pub fn client(
        cfg: Arc<ClientConfig>,
        name: ServerName<'static>,
        params: Vec<u8>,
    ) -> Result<Self, rustls::Error> {
        Ok(Self {
            conn: Connection::Client(ClientConnection::new(cfg, Version::V1, name, params)?),
        })
    }

    pub fn server(cfg: Arc<ServerConfig>, params: Vec<u8>) -> Result<Self, rustls::Error> {
        Ok(Self {
            conn: Connection::Server(ServerConnection::new(cfg, Version::V1, params)?),
        })
    }

    /// Feed handshake bytes received in order at the current level.
    pub fn read(&mut self, level: usize, data: &[u8]) -> Result<(), rustls::Error> {
        let space = match level {
            0 => Space::Initial,
            1 => Space::Handshake,
            _ => Space::ApplicationData,
        };
        self.conn.read_hs_in_space(data, space)
    }

    /// Collect handshake bytes to send at the current write level. A returned key change means
    /// the bytes belong to the old level and subsequent bytes to the new one.
    pub fn write(&mut self, out: &mut Vec<u8>) -> Option<KeyChange> {
        self.conn.write_hs(out)
    }

    pub fn is_handshaking(&self) -> bool {
        self.conn.is_handshaking()
    }

    /// Name of the key exchange group the handshake used, once it is known (for example
    /// `X25519MLKEM768` for the hybrid post-quantum group).
    pub fn kx_group(&self) -> Option<String> {
        let g = match &self.conn {
            Connection::Client(c) => c.negotiated_key_exchange_group(),
            Connection::Server(c) => c.negotiated_key_exchange_group(),
        };
        g.map(|g| format!("{:?}", g.name()))
    }

    pub fn peer_params(&self) -> Option<&[u8]> {
        self.conn.quic_transport_parameters()
    }

    pub fn alpn(&self) -> Option<&[u8]> {
        self.conn.alpn_protocol()
    }

    /// TLS alert code to close with, if the handshake failed.
    pub fn alert(&self) -> Option<u8> {
        self.conn.alert().map(u8::from)
    }

    /// Keys for 0-RTT packets, once TLS has them: the client after it wrote a ClientHello that
    /// resumes a session with early data, the server after it accepted one.
    pub fn zero_rtt_keys(&self) -> Option<rustls::quic::DirectionalKeys> {
        self.conn.zero_rtt_keys()
    }

    /// Client: did the server accept the early data we sent?
    pub fn early_data_accepted(&self) -> bool {
        match &self.conn {
            Connection::Client(c) => c.is_early_data_accepted(),
            Connection::Server(_) => false,
        }
    }
}
