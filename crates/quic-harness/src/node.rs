use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::task::Poll;

use bytes::{Bytes, BytesMut};
use kio::clock::Instant;
use kuic::EcnCodepoint;
use kuic::connection::Connection;
use kuic::endpoint::{
    self, ConnectError, ConnectionHandle, DatagramEvent, Dial, Endpoint, Received,
};
use kuic::{ConfigError, client, server};

/// Datagrams a single `poll_transmit` call may produce (a GSO train).
const MAX_DATAGRAMS: usize = 10;

/// One UDP datagram a [`Node`] wants sent.
#[derive(Debug)]
pub struct Outgoing {
    pub remote: SocketAddr,
    pub ecn: Option<EcnCodepoint>,
    pub data: Bytes,
    /// When `data` holds several datagrams (a GSO train), their size; the last may be shorter.
    pub segment: Option<usize>,
}

/// A kuic endpoint plus its connections, driven entirely by the caller.
///
/// The caller feeds received datagrams to [`Node::handle_datagram`], calls [`Node::drive`]
/// to collect datagrams to send, and wakes the node at [`Node::next_timeout`].
pub struct Node {
    payload: usize,
    endpoint: Endpoint,
    connections: BTreeMap<ConnectionHandle, Connection>,
    accepted: Vec<ConnectionHandle>,
    outbound: Vec<Outgoing>,
    /// Where the endpoint writes its stateless replies; kept to spare an allocation per datagram.
    scratch: Vec<u8>,
}

impl Node {
    /// A client-only node.
    pub fn client() -> Result<Self, ConfigError> {
        Self::new(endpoint::Config::default())
    }

    /// A node that accepts connections with `server` and can also dial.
    pub fn server(server: server::Config) -> Result<Self, ConfigError> {
        let mut config = endpoint::Config::default();
        config.server = Some(server);
        Self::new(config)
    }

    fn new(config: endpoint::Config) -> Result<Self, ConfigError> {
        let payload = usize::from(config.max_udp_payload_size);
        Ok(Self {
            payload,
            endpoint: Endpoint::new(config, true)?,
            connections: BTreeMap::new(),
            accepted: Vec::new(),
            outbound: Vec::new(),
            scratch: Vec::with_capacity(payload),
        })
    }

    /// Start dialing `remote`.
    pub fn connect(
        &mut self,
        now: Instant,
        config: &client::Config,
        remote: SocketAddr,
        server_name: &str,
    ) -> Result<ConnectionHandle, ConnectError> {
        let (handle, conn) = self.endpoint.connect(
            now,
            Dial {
                config,
                remote,
                server_name,
            },
        )?;
        self.connections.insert(handle, conn);
        Ok(handle)
    }

    /// Feed one received UDP datagram to the endpoint.
    pub fn handle_datagram(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        ecn: Option<EcnCodepoint>,
        data: &[u8],
    ) {
        self.handle_datagram_bytes(now, remote, ecn, BytesMut::from(data));
    }

    /// [`Node::handle_datagram`] without the copy, for a driver that owns the buffer.
    pub fn handle_datagram_bytes(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        ecn: Option<EcnCodepoint>,
        data: BytesMut,
    ) {
        let mut scratch = std::mem::take(&mut self.scratch);
        scratch.clear();
        let received = Received {
            remote,
            local_ip: None,
            ecn,
            data,
            arrival: Some(now),
        };
        match self.endpoint.handle(now, received, &mut scratch) {
            None => {}
            Some(DatagramEvent::ConnectionEvent(handle, event)) => {
                if let Some(conn) = self.connections.get_mut(&handle) {
                    conn.handle_event(event);
                }
            }
            Some(DatagramEvent::Response(transmit)) => {
                self.outbound.push(Outgoing {
                    remote: transmit.remote,
                    ecn: transmit.ecn,
                    data: Bytes::copy_from_slice(&scratch[..transmit.size]),
                    segment: None,
                });
            }
            Some(DatagramEvent::NewConnection(incoming)) => {
                let mut buf = Vec::new();
                match self.endpoint.accept(incoming, now, &mut buf) {
                    Ok((handle, conn)) => {
                        self.connections.insert(handle, conn);
                        self.accepted.push(handle);
                    }
                    Err(error) => {
                        if let Some(transmit) = error.response {
                            self.outbound.push(Outgoing {
                                remote: transmit.remote,
                                ecn: transmit.ecn,
                                data: Bytes::copy_from_slice(&buf[..transmit.size]),
                                segment: None,
                            });
                        }
                    }
                }
            }
        }
        self.scratch = scratch;
    }

    /// Run timers and connection/endpoint event exchange, then return every datagram to send.
    ///
    /// GSO trains are split into single datagrams here; [`Node::drive_trains`] keeps them.
    pub fn drive(&mut self, now: Instant) -> Vec<Outgoing> {
        self.drive_with(now, MAX_DATAGRAMS, true)
    }

    /// [`Node::drive`], keeping each train of up to `max_datagrams` whole for a GSO send.
    pub fn drive_trains(&mut self, now: Instant, max_datagrams: usize) -> Vec<Outgoing> {
        self.drive_with(now, max_datagrams.max(1), false)
    }

    fn drive_with(&mut self, now: Instant, max_datagrams: usize, split: bool) -> Vec<Outgoing> {
        let waiter = kio::Waiter::noop();
        let mut buf = Vec::with_capacity(self.payload);
        loop {
            let mut endpoint_events = Vec::new();
            for (&handle, conn) in self.connections.iter_mut() {
                if conn.poll_timeout().is_some_and(|t| t <= now) {
                    conn.handle_timeout(now);
                }
                while let Some(event) = conn.poll_endpoint_events() {
                    endpoint_events.push((handle, event));
                }
                while let Poll::Ready(transmit) =
                    conn.poll_transmit(&waiter, now, max_datagrams, &mut buf)
                {
                    let mut data = Bytes::copy_from_slice(&buf[..transmit.size]);
                    buf.clear();
                    if !split {
                        self.outbound.push(Outgoing {
                            remote: transmit.remote,
                            ecn: transmit.ecn,
                            segment: transmit.segment_size.filter(|&s| s < data.len()),
                            data,
                        });
                        continue;
                    }
                    let segment = transmit.segment_size.unwrap_or(data.len()).max(1);
                    while !data.is_empty() {
                        let n = segment.min(data.len());
                        self.outbound.push(Outgoing {
                            remote: transmit.remote,
                            ecn: transmit.ecn,
                            data: data.split_to(n),
                            segment: None,
                        });
                    }
                }
            }
            if endpoint_events.is_empty() {
                break;
            }
            for (handle, event) in endpoint_events {
                if let Some(reply) = self.endpoint.handle_event(handle, event)
                    && let Some(conn) = self.connections.get_mut(&handle)
                {
                    conn.handle_event(reply);
                }
            }
        }
        std::mem::take(&mut self.outbound)
    }

    /// The earliest time any connection needs [`Node::drive`] called again.
    pub fn next_timeout(&self) -> Option<Instant> {
        self.connections
            .values()
            .filter_map(|c| c.poll_timeout())
            .min()
    }

    /// Connections accepted since the last call.
    pub fn take_accepted(&mut self) -> Vec<ConnectionHandle> {
        std::mem::take(&mut self.accepted)
    }

    /// Handles of every live connection.
    pub fn handles(&self) -> Vec<ConnectionHandle> {
        self.connections.keys().copied().collect()
    }

    pub fn connection(&mut self, handle: ConnectionHandle) -> Option<&mut Connection> {
        self.connections.get_mut(&handle)
    }
}
