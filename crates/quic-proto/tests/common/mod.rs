#![allow(dead_code, deprecated)]
use quicst_harness::certs::Identity;
use quicst_proto::default_provider;
use quicst_proto::{Config, Connection, Event, Instant};
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

pub mod multi;

pub const ALPN: &[u8] = b"test";

pub fn configs() -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
    configs_with(default_provider(), default_provider())
}

/// [`configs`] with a chosen provider on each side.
pub fn configs_with(
    client_provider: Arc<rustls::crypto::CryptoProvider>,
    server_provider: Arc<rustls::crypto::CryptoProvider>,
) -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
    let id = Identity::self_signed(&["localhost"]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(id.cert.clone()).unwrap();
    let mut server = rustls::ServerConfig::builder_with_provider(server_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![id.cert], id.key)
        .unwrap();
    server.alpn_protocols = vec![ALPN.to_vec()];
    let mut client = rustls::ClientConfig::builder_with_provider(client_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![ALPN.to_vec()];
    (Arc::new(client), Arc::new(server))
}

/// Two connections joined by a virtual-time network with fixed delay and optional loss.
pub struct Net {
    pub now: Instant,
    pub client: Connection,
    pub server: Option<Connection>,
    server_cfg: Config,
    server_tls: Arc<rustls::ServerConfig>,
    c2s: VecDeque<(Instant, Vec<u8>, u8)>,
    s2c: VecDeque<(Instant, Vec<u8>, u8)>,
    pub delay: Duration,
    pub loss: Box<dyn FnMut(bool, usize) -> bool>,
    pub client_events: Vec<Event>,
    pub server_events: Vec<Event>,
    /// Merge all server datagrams due at the same instant into one (coalescing).
    pub coalesce_s2c: bool,
    /// What the path does to the ECN bits: `(from_client, codepoint sent, index)` gives the
    /// codepoint delivered, or `None` to drop the datagram. Default: leave them alone.
    pub ecn_path: Box<dyn FnMut(bool, u8, usize) -> Option<u8>>,
    /// Datagrams larger than this are silently dropped (a path with a smaller MTU).
    pub link_mtu: usize,
    pub sent_c2s: u64,
    pub sent_s2c: u64,
}

impl Net {
    pub fn new() -> Self {
        Self::with_config(Config::default(), Config::default())
    }

    pub fn with_providers(
        client: Arc<rustls::crypto::CryptoProvider>,
        server: Arc<rustls::crypto::CryptoProvider>,
    ) -> Self {
        let (c, s) = configs_with(client, server);
        Self::with_tls(Config::default(), Config::default(), c, s)
    }

    pub fn with_config(ccfg: Config, scfg: Config) -> Self {
        let (c, s) = configs();
        Self::with_tls(ccfg, scfg, c, s)
    }

    /// With explicit TLS configs, so two networks can share a session cache and the second
    /// connection can resume the first.
    pub fn with_tls(
        ccfg: Config,
        scfg: Config,
        c: Arc<rustls::ClientConfig>,
        s: Arc<rustls::ServerConfig>,
    ) -> Self {
        let now = Instant::from_micros(1_000_000);
        let client =
            Connection::client(ccfg, c, ServerName::try_from("localhost").unwrap(), now).unwrap();
        Self {
            now,
            client,
            server: None,
            server_cfg: scfg,
            server_tls: s,
            c2s: VecDeque::new(),
            s2c: VecDeque::new(),
            delay: Duration::from_millis(10),
            loss: Box::new(|_, _| false),
            client_events: vec![],
            server_events: vec![],
            coalesce_s2c: false,
            ecn_path: Box::new(|_, e, _| Some(e)),
            link_mtu: usize::MAX,
            sent_c2s: 0,
            sent_s2c: 0,
        }
    }
}

impl Net {
    fn flush(&mut self) {
        let mut buf = vec![0u8; 2048];
        while let Some(n) = self.client.poll_transmit(self.now, &mut buf) {
            self.sent_c2s += 1;
            let idx = self.sent_c2s as usize;
            let sent_ecn = self.client.tx_ecn();
            if n <= self.link_mtu
                && !(self.loss)(true, idx)
                && let Some(e) = (self.ecn_path)(true, sent_ecn, idx)
            {
                self.c2s
                    .push_back((self.now + self.delay, buf[..n].to_vec(), e));
            }
        }
        if let Some(s) = self.server.as_mut() {
            while let Some(n) = s.poll_transmit(self.now, &mut buf) {
                self.sent_s2c += 1;
                let idx = self.sent_s2c as usize;
                let sent_ecn = s.tx_ecn();
                if n <= self.link_mtu
                    && !(self.loss)(false, idx)
                    && let Some(e) = (self.ecn_path)(false, sent_ecn, idx)
                {
                    self.s2c
                        .push_back((self.now + self.delay, buf[..n].to_vec(), e));
                }
            }
        }
    }

    fn drain_events(&mut self) {
        while let Some(e) = self.client.poll_event() {
            self.client_events.push(e);
        }
        if let Some(s) = self.server.as_mut() {
            while let Some(e) = s.poll_event() {
                self.server_events.push(e);
            }
        }
    }

    /// Advance to the next point where something happens. Returns false when idle forever.
    pub fn step(&mut self) -> bool {
        self.flush();
        self.drain_events();
        let mut next: Option<Instant> = None;
        let mut consider = |t: Option<Instant>| {
            if let Some(t) = t {
                next = Some(next.map_or(t, |n: Instant| n.min(t)));
            }
        };
        consider(self.c2s.front().map(|x| x.0));
        consider(self.s2c.front().map(|x| x.0));
        consider(self.client.poll_timeout());
        consider(self.server.as_ref().and_then(|s| s.poll_timeout()));
        let Some(t) = next else { return false };
        self.now = self.now.max(t);
        while self.c2s.front().is_some_and(|x| x.0 <= self.now) {
            let (_, mut d, e) = self.c2s.pop_front().unwrap();
            if self.server.is_none() {
                self.server = Connection::server(
                    self.server_cfg.clone(),
                    self.server_tls.clone(),
                    &d,
                    self.now,
                )
                .ok();
            }
            if let Some(s) = self.server.as_mut() {
                s.handle_datagram_ecn(self.now, e, &mut d);
            }
        }
        while self.s2c.front().is_some_and(|x| x.0 <= self.now) {
            let (_, mut d, e) = self.s2c.pop_front().unwrap();
            while self.coalesce_s2c && self.s2c.front().is_some_and(|x| x.0 <= self.now) {
                d.extend_from_slice(&self.s2c.pop_front().unwrap().1);
            }
            self.client.handle_datagram_ecn(self.now, e, &mut d);
        }
        if self.client.poll_timeout().is_some_and(|t| t <= self.now) {
            self.client.handle_timeout(self.now);
        }
        if let Some(s) = self.server.as_mut()
            && s.poll_timeout().is_some_and(|t| t <= self.now)
        {
            s.handle_timeout(self.now);
        }
        self.flush();
        self.drain_events();
        true
    }

    /// Run until `done` holds or `limit` of virtual time passes. Returns whether `done` held.
    pub fn run_until(&mut self, limit: Duration, mut done: impl FnMut(&mut Net) -> bool) -> bool {
        let deadline = self.now + limit;
        loop {
            if done(self) {
                return true;
            }
            if self.now > deadline || !self.step() {
                return done(self);
            }
        }
    }
}
