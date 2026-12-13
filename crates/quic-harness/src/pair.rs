use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use kio::clock::Instant;
use kuic::endpoint::ConnectionHandle;
use kuic::{ConfigError, client, server};

use crate::Node;
use crate::certs::Identity;

pub const SERVER_NAME: &str = "localhost";

/// A client and a server [`Node`] joined by a lossless in-memory link.
pub struct Pair {
    pub client: Node,
    pub server: Node,
    pub client_addr: SocketAddr,
    pub server_addr: SocketAddr,
    client_config: client::Config,
}

impl Pair {
    /// A pair whose server presents a fresh self-signed certificate the client trusts.
    pub fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let identity = Identity::self_signed(&[SERVER_NAME])?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(identity.cert.clone())?;
        let client_config = client::Config::with_root_certificates(roots.into())?;
        let server_config = server::Config::with_single_cert(vec![identity.cert], identity.key)?;
        Self::with_configs(client_config, server_config).map_err(Into::into)
    }

    pub fn with_configs(
        client_config: client::Config,
        server_config: server::Config,
    ) -> Result<Self, ConfigError> {
        Ok(Self {
            client: Node::client()?,
            server: Node::server(server_config)?,
            client_addr: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 44433),
            server_addr: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 4433),
            client_config,
        })
    }

    /// Dial the server and run the link until nothing more is in flight.
    pub fn connect(
        &mut self,
    ) -> Result<(ConnectionHandle, ConnectionHandle), Box<dyn std::error::Error>> {
        let client = self.client.connect(
            Instant::now(),
            &self.client_config,
            self.server_addr,
            SERVER_NAME,
        )?;
        self.pump();
        let server = self
            .server
            .take_accepted()
            .into_iter()
            .next()
            .ok_or("server did not accept the connection")?;
        Ok((client, server))
    }

    /// Move datagrams both ways until a round moves none. Returns how many moved.
    ///
    /// Time is the real clock; a lossless in-memory link needs no timers to finish a handshake.
    pub fn pump(&mut self) -> usize {
        let mut moved = 0;
        for _ in 0..10_000 {
            let now = Instant::now();
            let from_client = self.client.drive(now);
            let from_server = self.server.drive(now);
            if from_client.is_empty() && from_server.is_empty() {
                break;
            }
            moved += from_client.len() + from_server.len();
            for datagram in from_client {
                self.server
                    .handle_datagram(now, self.client_addr, datagram.ecn, &datagram.data);
            }
            for datagram in from_server {
                self.client
                    .handle_datagram(now, self.server_addr, datagram.ecn, &datagram.data);
            }
        }
        moved
    }

    /// Pump until `done` is true or `limit` of real time passes, sleeping to the next timer
    /// when the link is quiet (paced sends wait on timers). Returns whether `done` held.
    pub fn run_until(&mut self, limit: Duration, mut done: impl FnMut(&mut Self) -> bool) -> bool {
        let deadline = std::time::Instant::now() + limit;
        loop {
            self.pump();
            if done(self) {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            let now = Instant::now();
            let wake = [self.client.next_timeout(), self.server.next_timeout()]
                .into_iter()
                .flatten()
                .min();
            let nap = wake
                .map(|t| t.saturating_duration_since(now))
                .unwrap_or(Duration::from_millis(1))
                .clamp(Duration::from_micros(50), Duration::from_millis(5));
            std::thread::sleep(nap);
        }
    }
}
