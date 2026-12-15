//! Two QUIC connections joined by a virtual-time network, each optionally driven by a Session.
#![allow(dead_code, deprecated)]

use quicst_harness::certs::Identity;
use quicst_proto::default_provider;
use quicst_proto::{Config, Connection, Dir, Event, Instant};
use quicst_wt::{ConnectRequest, Request, Session, Settings, WtError, WtEvent};
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

fn tls() -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
    let id = Identity::self_signed(&["localhost"]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(id.cert.clone()).unwrap();
    let provider = default_provider();
    let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![id.cert], id.key)
        .unwrap();
    server.alpn_protocols = vec![b"h3".to_vec()];
    let mut client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"h3".to_vec()];
    (Arc::new(client), Arc::new(server))
}

pub struct Peer {
    pub conn: Connection,
    pub session: Option<Session>,
    /// Engine events of a side without a session.
    pub raw: Vec<Event>,
    pub events: Vec<WtEvent>,
}

impl Peer {
    fn new(conn: Connection, session: Option<Session>) -> Self {
        Self {
            conn,
            session,
            raw: vec![],
            events: vec![],
        }
    }

    fn pump(&mut self, now: Instant) {
        while let Some(e) = self.conn.poll_event() {
            match &mut self.session {
                Some(s) => s.on_event(&mut self.conn, now, e),
                None => self.raw.push(e),
            }
        }
        if let Some(s) = &mut self.session {
            s.drive(&mut self.conn, now);
            while let Some(e) = s.poll_event() {
                self.events.push(e);
            }
        }
    }

    pub fn has(&self, want: &WtEvent) -> bool {
        self.events.contains(want)
    }
}

pub struct Net {
    pub now: Instant,
    pub client: Peer,
    pub server: Option<Peer>,
    server_session: Option<Option<Session>>,
    server_cfg: Config,
    server_tls: Arc<rustls::ServerConfig>,
    c2s: VecDeque<(Instant, Vec<u8>)>,
    s2c: VecDeque<(Instant, Vec<u8>)>,
    /// `(from_client)` -> drop the datagram.
    pub loss: Box<dyn FnMut(bool) -> bool>,
}

pub fn connect_request() -> ConnectRequest {
    {
        let mut c = ConnectRequest::default();
        c.authority = "localhost".into();
        c.path = "/moq".into();
        c.origin = Some("https://player.example".into());
        c.protocols = vec!["moqt-18".into(), "moqt-16".into()];
        c
    }
}

impl Net {
    /// `client` / `server`: the session driving that side, or `None` for a hand-driven peer.
    pub fn new(client: Option<Session>, server: Option<Session>) -> Self {
        Self::with_config(Config::default(), Config::default(), client, server)
    }

    pub fn with_config(
        ccfg: Config,
        scfg: Config,
        client: Option<Session>,
        server: Option<Session>,
    ) -> Self {
        let (c, s) = tls();
        let now = Instant::from_micros(1_000_000);
        let name = ServerName::try_from("localhost").unwrap();
        let conn = Connection::client(ccfg, c, name, now).unwrap();
        Self {
            now,
            client: Peer::new(conn, client),
            server: None,
            server_session: Some(server),
            server_cfg: scfg,
            server_tls: s,
            c2s: VecDeque::new(),
            s2c: VecDeque::new(),
            loss: Box::new(|_| false),
        }
    }

    /// Both sides driven by sessions.
    pub fn pair() -> Self {
        Self::new(
            Some(Session::client(connect_request())),
            Some(Session::server()),
        )
    }

    /// A hand-driven client talking to a server session, handshake done.
    pub fn raw_client() -> Self {
        let mut n = Self::new(None, Some(Session::server()));
        assert!(n.until(|n| n.client.raw.contains(&Event::Connected) && n.server.is_some()));
        n
    }

    pub fn server(&mut self) -> &mut Peer {
        self.server.as_mut().expect("server connection")
    }

    fn flush(&mut self) {
        let mut buf = vec![0u8; 2048];
        let at = self.now + Duration::from_millis(10);
        while let Some(n) = self.client.conn.poll_transmit(self.now, &mut buf) {
            if !(self.loss)(true) {
                self.c2s.push_back((at, buf[..n].to_vec()));
            }
        }
        if let Some(s) = &mut self.server {
            while let Some(n) = s.conn.poll_transmit(self.now, &mut buf) {
                if !(self.loss)(false) {
                    self.s2c.push_back((at, buf[..n].to_vec()));
                }
            }
        }
    }

    fn pump(&mut self) {
        self.client.pump(self.now);
        if let Some(s) = &mut self.server {
            s.pump(self.now);
        }
    }

    fn next_timer(&self) -> Option<Instant> {
        [
            self.c2s.front().map(|x| x.0),
            self.s2c.front().map(|x| x.0),
            self.client.conn.poll_timeout(),
            self.client.session.as_ref().and_then(|s| s.poll_timeout()),
            self.server.as_ref().and_then(|s| s.conn.poll_timeout()),
            self.server
                .as_ref()
                .and_then(|s| s.session.as_ref()?.poll_timeout()),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Advance to the next thing that happens. False when nothing ever will.
    pub fn step(&mut self) -> bool {
        self.pump();
        self.flush();
        let Some(t) = self.next_timer() else {
            return false;
        };
        self.now = self.now.max(t);
        while self.c2s.front().is_some_and(|x| x.0 <= self.now) {
            let (_, mut d) = self.c2s.pop_front().unwrap();
            if self.server.is_none()
                && let Ok(c) = Connection::server(
                    self.server_cfg.clone(),
                    self.server_tls.clone(),
                    &d,
                    self.now,
                )
            {
                self.server = Some(Peer::new(c, self.server_session.take().flatten()));
            }
            if let Some(s) = &mut self.server {
                s.conn.handle_datagram(self.now, &mut d);
            }
        }
        while self.s2c.front().is_some_and(|x| x.0 <= self.now) {
            let (_, mut d) = self.s2c.pop_front().unwrap();
            self.client.conn.handle_datagram(self.now, &mut d);
        }
        if self
            .client
            .conn
            .poll_timeout()
            .is_some_and(|t| t <= self.now)
        {
            self.client.conn.handle_timeout(self.now);
        }
        if let Some(s) = &mut self.server
            && s.conn.poll_timeout().is_some_and(|t| t <= self.now)
        {
            s.conn.handle_timeout(self.now);
        }
        self.pump();
        self.flush();
        true
    }

    /// Run until `done`, or for 10 s of virtual time. Returns whether `done` held.
    pub fn until(&mut self, mut done: impl FnMut(&mut Net) -> bool) -> bool {
        let deadline = self.now + Duration::from_secs(10);
        loop {
            if done(self) {
                return true;
            }
            if self.now > deadline || !self.step() {
                return done(self);
            }
        }
    }

    /// Let everything in flight arrive: 500 ms of virtual time.
    pub fn settle(&mut self) {
        let end = self.now + Duration::from_millis(500);
        loop {
            self.pump();
            self.flush();
            if self.next_timer().is_none_or(|t| t > end) {
                break;
            }
            self.step();
        }
        self.now = end;
    }

    /// Open a stream on the hand-driven client and write `bytes`.
    pub fn raw_stream(&mut self, dir: Dir, bytes: &[u8]) -> u64 {
        let id = self.client.conn.open_stream(dir).unwrap();
        assert_eq!(
            self.client.conn.stream_write(id, bytes).unwrap(),
            bytes.len()
        );
        id
    }

    /// The hand-driven client sends `settings` on a control stream.
    pub fn raw_control(&mut self, settings: Settings) -> u64 {
        let mut b = Vec::new();
        settings.encode(&mut b);
        self.raw_stream(Dir::Uni, &b)
    }

    /// The hand-driven client sends a CONNECT with `:protocol = protocol`.
    pub fn raw_connect(&mut self, protocol: &str) -> u64 {
        self.raw_stream(Dir::Bi, &connect_bytes(protocol))
    }
}

pub fn connect_bytes(protocol: &str) -> Vec<u8> {
    let mut b = Vec::new();
    {
        let mut c = Request::default();
        c.protocol = protocol.into();
        c.scheme = "https".into();
        c.authority = "localhost".into();
        c.path = "/moq".into();
        c.origin = None;
        c.protocols = vec!["moqt-18".into()];
        c
    }
    .encode(&mut b);
    b
}

pub fn only(d02: bool, d16: bool, d17: bool) -> Settings {
    {
        let mut c = Settings::default();
        c.connect_protocol = false;
        c.h3_datagram = true;
        c.wt_d02 = d02;
        c.wt_d16 = d16;
        c.wt_d17 = d17;
        c
    }
}

/// Run until the session is established on both sides of a pair.
pub fn establish(net: &mut Net) {
    assert!(net.until(|n| {
        n.server
            .as_ref()
            .is_some_and(|s| s.has(&WtEvent::Requested))
    }));
    let s = net.server();
    let (session, conn) = (s.session.as_mut().unwrap(), &mut s.conn);
    session.accept(conn, Some("moqt-18")).unwrap();
    assert!(net.until(|n| n.client.has(&WtEvent::Established)));
}

impl Peer {
    pub fn wt(&mut self) -> (&mut Session, &mut Connection) {
        (self.session.as_mut().expect("a session"), &mut self.conn)
    }

    /// Everything readable on a session stream now, and how it ended.
    pub fn read_all(&mut self, id: u64) -> (Vec<u8>, Result<bool, WtError>) {
        let (s, c) = self.wt();
        let mut got = Vec::new();
        let mut buf = [0u8; 700];
        loop {
            match s.stream_read(c, id, &mut buf) {
                Ok((n, fin)) => {
                    got.extend_from_slice(&buf[..n]);
                    if fin || n == 0 {
                        return (got, Ok(fin));
                    }
                }
                Err(e) => return (got, Err(WtError::Stream(e))),
            }
        }
    }

    pub fn opened(&self) -> Vec<u64> {
        self.events
            .iter()
            .filter_map(|e| match e {
                WtEvent::StreamOpened(id) => Some(*id),
                _ => None,
            })
            .collect()
    }
}
