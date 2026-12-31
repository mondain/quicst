//! Routes datagrams to connections by connection ID and accepts new ones. Sans-I/O like the
//! connections it owns: the caller supplies datagrams, remote addresses and time.

use crate::connection::{Config, Connection, Event, ServerOrigin, reset_token};
use quicst_recovery::Instant;
use quicst_wire::{
    ConnectionId, Header, PacketType, VERSION_1, Writer, parse_invariants, write_retry,
    write_version_negotiation,
};
use rind::{aead, hmac, rand};
use rustls::pki_types::ServerName;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;

/// Identifies a connection inside an [`Endpoint`]. Never reused while the endpoint lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Handle(u64);

impl Handle {
    /// The number behind the handle, for C callers and logs.
    pub const fn to_u64(self) -> u64 {
        self.0
    }

    /// A handle from a number given by [`Handle::to_u64`]. A number that was never issued, or
    /// whose connection is gone, simply finds no connection.
    pub const fn from_u64(v: u64) -> Self {
        Self(v)
    }
}

struct Entry {
    conn: Connection,
    remote: SocketAddr,
    cids: Vec<ConnectionId>,
    /// Reset tokens the peer gave us, indexed in `reset_tokens`.
    tokens: Vec<[u8; 16]>,
    first_token_indexed: bool,
    /// NEW_TOKEN tokens have been offered to this connection's client.
    token_issued: bool,
    /// Timer last recorded in `Endpoint::timers`.
    timer: Option<Instant>,
}

impl Entry {
    /// Whether [`Endpoint::sync_ids`] has anything to do.
    #[inline]
    fn ids_changed(&self) -> bool {
        self.conn.ids_changed()
            || !self.first_token_indexed && self.conn.peer_stateless_reset_token().is_some()
    }
}

/// How long a Retry token stays valid.
const RETRY_TOKEN_LIFETIME_US: u64 = 10_000_000;
/// How long a NEW_TOKEN token stays valid (24 hours).
const NEW_TOKEN_LIFETIME_US: u64 = 24 * 3600 * 1_000_000;
/// Stateless packets (Retry, Version Negotiation, Stateless Reset) waiting to be sent; beyond
/// this they are dropped, so a flood of junk cannot make us a reflector.
const MAX_STATELESS_QUEUE: usize = 32;

/// A set of connections sharing one UDP socket.
/// Datagrams one connection may send in a row before the next connection gets a turn.
const BURST: u32 = 64;

/// Accepts and dials connections on one local address: it routes incoming datagrams to their
/// connection, answers Retry, Version Negotiation and Stateless Reset, and hands out what each
/// connection wants to send. Like the connections, it does no I/O and reads no clock.
pub struct Endpoint {
    cfg: Config,
    server_tls: Option<Arc<rustls::ServerConfig>>,
    conns: HashMap<Handle, Entry, crate::connection::CountBuild>,
    by_cid: HashMap<ConnectionId, Handle>,
    accepted: VecDeque<Handle>,
    /// Server connections that have not finished their handshake.
    pending_hs: BTreeSet<Handle>,
    next: u64,
    rr: u64,
    /// The connection being drained for a burst and how many more datagrams it may give before
    /// the round robin moves on, so a driver can batch them into one GSO send.
    sticky: Option<(Handle, u32)>,
    rx_ecn: u8,
    tx_ecn: u8,
    /// Our address the datagram being processed arrived at, and the one to send from.
    rx_local: Option<SocketAddr>,
    tx_local: Option<SocketAddr>,
    /// Secret for stateless reset tokens and Retry tokens.
    secret: [u8; 32],
    /// Answer first Initial packets with a Retry so the client proves its address.
    retry: bool,
    stateless: VecDeque<(SocketAddr, Vec<u8>)>,
    reset_tokens: HashMap<[u8; 16], Handle>,
    /// Connections that may have something to send.
    touched: BTreeSet<Handle>,
    /// Connections that may have events waiting.
    event_ready: BTreeSet<Handle>,
    /// Connections that may have closed since `reap_closed` last looked.
    candidates: BTreeSet<Handle>,
    /// Recorded timers, ordered; entries can be stale (see `Entry::timer`).
    timers: BTreeSet<(Instant, Handle)>,
}

impl Endpoint {
    /// A client-only endpoint (`server_tls` is `None`) or a server that also accepts.
    pub fn new(cfg: Config, server_tls: Option<Arc<rustls::ServerConfig>>) -> Self {
        Self {
            cfg,
            server_tls,
            conns: HashMap::default(),
            by_cid: HashMap::new(),
            accepted: VecDeque::new(),
            pending_hs: BTreeSet::new(),
            next: 0,
            rr: 0,
            sticky: None,
            rx_ecn: 0,
            tx_ecn: 0,
            rx_local: None,
            tx_local: None,
            secret: {
                let mut k = [0u8; 32];
                rand::fill(&mut k).expect("system randomness");
                k
            },
            retry: false,
            stateless: VecDeque::new(),
            reset_tokens: HashMap::new(),
            touched: BTreeSet::new(),
            event_ready: BTreeSet::new(),
            candidates: BTreeSet::new(),
            timers: BTreeSet::new(),
        }
    }

    /// Use a fixed secret for stateless reset tokens, so that after a restart this endpoint can
    /// still reset the connections of its previous life. Keep it private and stable.
    pub fn set_secret(&mut self, secret: [u8; 32]) {
        self.secret = secret;
    }

    /// Replace the server TLS configuration (certificate rotation). Connections already
    /// established keep the one they started with; new ones use this.
    pub fn set_server_tls(&mut self, tls: Arc<rustls::ServerConfig>) {
        if self.server_tls.is_some() {
            self.server_tls = Some(tls);
        }
    }

    /// Put worker index `shard` in the first byte of every connection ID this endpoint issues
    /// from now on (see `Config::cid_shard`). Call before any connection exists.
    pub fn set_cid_shard(&mut self, shard: Option<u8>) {
        self.cfg.cid_shard = shard;
    }

    /// Require clients to prove their address with a Retry round trip before a connection is
    /// created (costs one round trip, protects against spoofed-source floods).
    pub fn set_retry(&mut self, on: bool) {
        self.retry = on;
    }

    fn retry_key(&self) -> aead::Key {
        self.token_key(b"quicst retry token")
    }

    fn token_key(&self, label: &[u8]) -> aead::Key {
        let k = hmac::Key::new(&hmac::HMAC_SHA256, &self.secret);
        let d = hmac::sign(&k, label);
        aead::Key::new(&aead::CHACHA20_POLY1305, d.as_ref()).expect("32-byte key")
    }

    fn addr_bytes(a: &SocketAddr) -> Vec<u8> {
        let mut v = Vec::with_capacity(19);
        match a.ip() {
            std::net::IpAddr::V4(ip) => {
                v.push(4);
                v.extend_from_slice(&ip.octets());
            }
            std::net::IpAddr::V6(ip) => {
                v.push(6);
                v.extend_from_slice(&ip.octets());
            }
        }
        v.extend_from_slice(&a.port().to_be_bytes());
        v
    }

    /// A token binding the client's address, its original destination ID and the time.
    fn make_token(&self, now: Instant, remote: &SocketAddr, odcid: &ConnectionId) -> Vec<u8> {
        let mut plain = Self::addr_bytes(remote);
        plain.push(odcid.len() as u8);
        plain.extend_from_slice(odcid.as_slice());
        plain.extend_from_slice(&now.as_micros().to_be_bytes());
        let mut nonce = [0u8; 12];
        rand::fill(&mut nonce).expect("system randomness");
        let mut out = nonce.to_vec();
        let mut body = plain;
        self.retry_key()
            .seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), &[], &mut body)
            .expect("sealing a short token");
        out.extend_from_slice(&body);
        out
    }

    /// A token for the client's later connections (NEW_TOKEN): binds its IP address, not the
    /// port, which a NAT may change.
    fn make_new_token(&self, now: Instant, remote: &SocketAddr) -> Vec<u8> {
        let mut plain = Self::addr_bytes(remote);
        plain.truncate(plain.len() - 2);
        plain.extend_from_slice(&(now.as_micros() + NEW_TOKEN_LIFETIME_US).to_be_bytes());
        let mut nonce = [0u8; 12];
        rand::fill(&mut nonce).expect("system randomness");
        let mut out = nonce.to_vec();
        let mut body = plain;
        self.token_key(b"quicst new token")
            .seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), &[], &mut body)
            .expect("sealing a short token");
        out.extend_from_slice(&body);
        out
    }

    /// Whether `token` is an authentic, unexpired NEW_TOKEN token issued to this IP address.
    fn check_new_token(&self, now: Instant, remote: &SocketAddr, token: &[u8]) -> bool {
        if token.len() < 12 + aead::CHACHA20_POLY1305.tag_len() {
            return false;
        }
        let (nonce, ct) = token.split_at(12);
        let mut body = ct.to_vec();
        let Ok(nonce) = <[u8; 12]>::try_from(nonce).map(aead::Nonce::assume_unique_for_key) else {
            return false;
        };
        let Ok(plain) = self
            .token_key(b"quicst new token")
            .open_in_place(nonce, &[], &mut body)
        else {
            return false;
        };
        let mut addr = Self::addr_bytes(remote);
        addr.truncate(addr.len() - 2);
        let Some(rest) = plain.strip_prefix(addr.as_slice()) else {
            return false;
        };
        let Ok(expiry) = <[u8; 8]>::try_from(rest) else {
            return false;
        };
        now.as_micros() <= u64::from_be_bytes(expiry)
    }

    /// Offer a server connection's client a token for next time, once its handshake is done.
    fn issue_tokens(&mut self, h: Handle, now: Instant) {
        let Some(e) = self.conns.get(&h) else { return };
        if e.token_issued || !e.conn.is_server() || e.conn.is_handshaking() {
            return;
        }
        let remote = e.remote;
        let tokens = [
            self.make_new_token(now, &remote),
            self.make_new_token(now, &remote),
        ];
        if let Some(e) = self.conns.get_mut(&h) {
            e.token_issued = true;
            for t in tokens {
                e.conn.queue_new_token(t);
            }
        }
    }

    /// The original destination ID inside a token that is authentic, fresh and was issued to
    /// this address.
    fn check_token(&self, now: Instant, remote: &SocketAddr, token: &[u8]) -> Option<ConnectionId> {
        if token.len() < 12 + aead::CHACHA20_POLY1305.tag_len() {
            return None;
        }
        let (nonce, ct) = token.split_at(12);
        let mut body = ct.to_vec();
        let plain = self
            .retry_key()
            .open_in_place(
                <[u8; 12]>::try_from(nonce)
                    .map(aead::Nonce::assume_unique_for_key)
                    .ok()?,
                &[],
                &mut body,
            )
            .ok()?;
        let addr = Self::addr_bytes(remote);
        let rest = plain.strip_prefix(addr.as_slice())?;
        let (&len, rest) = rest.split_first()?;
        let len = usize::from(len);
        if rest.len() != len + 8 {
            return None;
        }
        let issued = u64::from_be_bytes(rest[len..].try_into().ok()?);
        if now.as_micros().checked_sub(issued)? > RETRY_TOKEN_LIFETIME_US {
            return None;
        }
        ConnectionId::new(&rest[..len]).ok()
    }

    /// If `data` ends in the reset token of one of our connections, that connection's peer has
    /// lost its state: tell the connection. Returns whether it was a reset.
    fn check_reset(&mut self, now: Instant, data: &[u8]) -> bool {
        if data.len() < 22 || data[0] & 0x80 != 0 {
            return false;
        }
        let Ok(t) = <[u8; 16]>::try_from(&data[data.len() - 16..]) else {
            return false;
        };
        let Some(&victim) = self.reset_tokens.get(&t) else {
            return false;
        };
        if let Some(e) = self.conns.get_mut(&victim) {
            e.conn.on_stateless_reset(now);
        }
        true
    }

    fn queue_stateless(&mut self, to: SocketAddr, packet: Vec<u8>) {
        // Stateless resets (the cheapest thing for a flood to trigger) may take only half the
        // queue, so they cannot starve Retry and Version Negotiation.
        let limit = if packet.first().is_some_and(|b| b & 0x80 == 0) {
            MAX_STATELESS_QUEUE / 2
        } else {
            MAX_STATELESS_QUEUE
        };
        if self.stateless.len() < limit {
            self.stateless.push_back((to, packet));
        }
    }

    fn send_version_negotiation(&mut self, remote: SocketAddr, dcid: &[u8], scid: &[u8]) {
        let mut buf = [0u8; 600];
        let mut w = Writer::new(&mut buf);
        let mut rnd = [0u8; 1];
        let _ = rand::fill(&mut rnd);
        // Our answer swaps the client's IDs, and lists the one version we speak.
        if write_version_negotiation(&mut w, scid, dcid, &[VERSION_1], rnd[0]).is_ok() {
            let p = w.written().to_vec();
            self.queue_stateless(remote, p);
        }
    }

    fn send_retry(&mut self, now: Instant, remote: SocketAddr, h: &Header<'_>) {
        let mut cid = [0u8; 20];
        let len = self.cfg.cid_len.clamp(4, 20);
        rand::fill(&mut cid[..len]).expect("system randomness");
        if let Some(shard) = self.cfg.cid_shard {
            cid[0] = shard;
        }
        let (Ok(new_cid), token) = (
            ConnectionId::new(&cid[..len]),
            self.make_token(now, &remote, &h.dcid),
        ) else {
            return;
        };
        let mut buf = [0u8; 256];
        let mut w = Writer::new(&mut buf);
        let mut rnd = [0u8; 1];
        let _ = rand::fill(&mut rnd);
        if write_retry(&mut w, VERSION_1, &h.scid, &new_cid, &token, rnd[0]).is_err() {
            return;
        }
        let mut pkt = w.written().to_vec();
        let Ok(tag) = quicst_crypto::retry_integrity_tag(h.dcid.as_slice(), &pkt) else {
            return;
        };
        pkt.extend_from_slice(&tag);
        self.queue_stateless(remote, pkt);
    }

    /// Answer a short-header packet for a connection we do not know with a Stateless Reset:
    /// unpredictable bytes ending in the token the peer was given for that connection ID, and
    /// always smaller than the packet that triggered it so two endpoints cannot loop.
    fn send_stateless_reset(&mut self, remote: SocketAddr, dcid: &ConnectionId, incoming: usize) {
        const MIN: usize = 22;
        if incoming <= MIN {
            return;
        }
        let mut rnd = [0u8; 2];
        let _ = rand::fill(&mut rnd);
        // Around 43 bytes or more, like a small real packet, but always below the trigger.
        let len = (43 + usize::from(rnd[0]) % 20).min(incoming - 1);
        let mut pkt = vec![0u8; len];
        let _ = rand::fill(&mut pkt);
        pkt[0] = 0x40 | (pkt[0] & 0x3f); // looks like a short header packet
        let token = reset_token(&self.secret, dcid.as_slice());
        pkt[len - 16..].copy_from_slice(&token);
        self.queue_stateless(remote, pkt);
    }

    fn insert(
        &mut self,
        mut conn: Connection,
        remote: SocketAddr,
        extra: &[ConnectionId],
    ) -> Handle {
        conn.set_peer_addr(remote);
        let h = Handle(self.next);
        self.next += 1;
        let mut cids = vec![conn.local_cid()];
        cids.extend_from_slice(extra);
        for c in &cids {
            self.by_cid.insert(*c, h);
        }
        self.conns.insert(
            h,
            Entry {
                conn,
                remote,
                cids,
                tokens: Vec::new(),
                first_token_indexed: false,
                token_issued: false,
                timer: None,
            },
        );
        self.touch(h);
        h
    }

    /// Note that `h` may now have something to send, a new timer, or have closed. Work per call
    /// of the polling functions is proportional to the connections touched since they last ran,
    /// not to the number of connections.
    fn touch(&mut self, h: Handle) {
        self.touched.insert(h);
        self.event_ready.insert(h);
        self.candidates.insert(h);
    }

    /// Record the timer of `h` in the ordered timer set.
    fn refresh_timer(&mut self, h: Handle) {
        let Some(e) = self.conns.get_mut(&h) else {
            return;
        };
        let new = e.conn.poll_timeout();
        if e.timer == new {
            return;
        }
        if let Some(old) = e.timer {
            self.timers.remove(&(old, h));
        }
        if let Some(t) = new {
            self.timers.insert((t, h));
        }
        e.timer = new;
    }

    /// Start a client connection to `remote`.
    pub fn connect(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        tls: Arc<rustls::ClientConfig>,
        server_name: ServerName<'static>,
    ) -> Result<Handle, rustls::Error> {
        let conn = Connection::client(self.cfg.clone(), tls, server_name, now)?;
        Ok(self.insert(conn, remote, &[]))
    }

    /// Like [`Endpoint::connect`], presenting a token the server gave out earlier (see
    /// [`Connection::poll_new_token`]) so it can skip a Retry round trip.
    pub fn connect_with_token(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        tls: Arc<rustls::ClientConfig>,
        server_name: ServerName<'static>,
        token: Vec<u8>,
    ) -> Result<Handle, rustls::Error> {
        let conn = Connection::client_with_token(self.cfg.clone(), tls, server_name, now, token)?;
        Ok(self.insert(conn, remote, &[]))
    }

    /// Process a datagram received from `remote` with ECN codepoint `ecn_bits` (the low two
    /// bits of its TOS or traffic class byte).
    pub fn handle_datagram_ecn(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        ecn_bits: u8,
        data: &mut [u8],
    ) {
        self.rx_ecn = ecn_bits & 3;
        self.handle_datagram(now, remote, data);
        self.rx_ecn = 0;
    }

    /// Like [`Endpoint::handle_datagram_ecn`], also giving the local address the datagram arrived
    /// at, as a client with several paths needs.
    pub fn handle_datagram_on(
        &mut self,
        now: Instant,
        local: Option<SocketAddr>,
        remote: SocketAddr,
        ecn_bits: u8,
        data: &mut [u8],
    ) {
        self.rx_local = local;
        self.handle_datagram_ecn(now, remote, ecn_bits, data);
        self.rx_local = None;
    }

    /// Local address to send the datagram the last [`Endpoint::poll_transmit`] returned from.
    /// `None`: there is only one, or nobody named any.
    pub fn tx_local(&self) -> Option<SocketAddr> {
        self.tx_local
    }

    /// The system refuses to send from `local` to `remote`, for example because an interface is
    /// down: move every connection with another usable path off this one. Returns false if there
    /// was none, so the error concerns more than one path. Looks at every connection.
    pub fn path_send_failed(
        &mut self,
        now: Instant,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> bool {
        let moved: Vec<Handle> = (self.conns.iter_mut())
            .filter_map(|(h, e)| e.conn.send_failed(now, local, remote).then_some(*h))
            .collect();
        for &h in &moved {
            self.touch(h);
        }
        !moved.is_empty()
    }

    /// ECN codepoint for the datagram the last [`Endpoint::poll_transmit`] returned.
    pub fn tx_ecn(&self) -> u8 {
        self.tx_ecn
    }

    /// Process a datagram received from `remote`.
    pub fn handle_datagram(&mut self, now: Instant, remote: SocketAddr, data: &mut [u8]) {
        if data.is_empty() {
            return;
        }
        // A long header with a version we do not speak: Version Negotiation (RFC 9000 section
        // 6), but only to datagrams big enough to be a real client Initial, and never to a
        // Version Negotiation packet.
        if data[0] & 0x80 != 0
            && let Ok(inv) = parse_invariants(data)
            && inv.version != VERSION_1
        {
            if inv.version != 0 && data.len() >= 1200 && self.server_tls.is_some() {
                let (d, s) = (inv.dcid.to_vec(), inv.scid.to_vec());
                self.send_version_negotiation(remote, &d, &s);
            } else if inv.version == 0 {
                // Possibly an answer to one of our client connections.
                if let Ok(cid) = ConnectionId::new(inv.dcid)
                    && let Some(&h) = self.by_cid.get(&cid)
                    && let Some(e) = self.conns.get_mut(&h)
                {
                    e.conn.handle_datagram(now, data);
                }
            }
            return;
        }
        let Ok(h) = Header::parse(data, self.cfg.cid_len) else {
            // A Stateless Reset can be shorter than a valid short header packet.
            self.check_reset(now, data);
            return;
        };
        let (dcid, ty) = (h.dcid, h.packet_type);
        let handle = match self.by_cid.get(&dcid) {
            Some(&h) => h,
            None => {
                if ty == PacketType::Short {
                    if !self.check_reset(now, data) {
                        self.send_stateless_reset(remote, &dcid, data.len());
                    }
                    return;
                }
                if ty != PacketType::Initial {
                    return;
                }
                let Some(tls) = self.server_tls.clone() else {
                    return;
                };
                if self.conns.len() >= self.cfg.max_connections {
                    return;
                }
                let mut origin = ServerOrigin::default();
                origin.reset_key = Some(self.secret);
                // Under a handshake flood every new Initial must prove its address first.
                let known = !h.token.is_empty() && self.check_new_token(now, &remote, h.token);
                if known {
                    // A token we issued to this address earlier: no need to prove it again.
                    origin.address_validated = true;
                } else if self.retry || self.pending_hs.len() >= self.cfg.max_pending_handshakes {
                    if data.len() < 1200 {
                        return;
                    }
                    match self.check_token(now, &remote, h.token) {
                        Some(original) => origin.original_dcid = Some(original),
                        None => {
                            self.send_retry(now, remote, &h);
                            return;
                        }
                    }
                }
                // Initial keys come from the public destination ID, so this proves nothing about
                // the sender, but random or corrupted datagrams no longer cost a TLS connection.
                if !initial_authentic(data) {
                    return;
                }
                let Ok(conn) = Connection::server_with(self.cfg.clone(), tls, data, now, origin)
                else {
                    return;
                };
                let initial = conn.initial_cid();
                let h = self.insert(conn, remote, &[initial]);
                self.pending_hs.insert(h);
                self.accepted.push_back(h);
                h
            }
        };
        // The address a connection sends to is decided by the connection, from authenticated
        // packets only: a forged datagram carrying a valid connection ID must not redirect it.
        if let Some(e) = self.conns.get_mut(&handle) {
            e.conn
                .handle_datagram_on(now, self.rx_local, remote, self.rx_ecn, data);
            if !e.conn.is_handshaking() {
                self.pending_hs.remove(&handle);
            }
        }
        if self.conns.get(&handle).is_some_and(Entry::ids_changed) {
            self.sync_ids(handle);
        }
        self.issue_tokens(handle, now);
        self.touch(handle);
    }

    /// Mirror the connection's issued and retired connection IDs and the peer's reset tokens
    /// into the routing tables.
    fn sync_ids(&mut self, h: Handle) {
        let Self {
            conns,
            by_cid,
            reset_tokens,
            ..
        } = self;
        let Some(e) = conns.get_mut(&h) else {
            return;
        };
        while let Some(c) = e.conn.poll_new_local_cid() {
            e.cids.push(c);
            by_cid.insert(c, h);
        }
        while let Some(c) = e.conn.poll_retired_local_cid() {
            by_cid.remove(&c);
            e.cids.retain(|x| *x != c);
        }
        if !e.first_token_indexed
            && let Some(t) = e.conn.peer_stateless_reset_token()
        {
            e.first_token_indexed = true;
            e.tokens.push(t);
            reset_tokens.insert(t, h);
        }
        while let Some(t) = e.conn.poll_new_peer_token() {
            e.tokens.push(t);
            reset_tokens.insert(t, h);
        }
        while let Some(t) = e.conn.poll_retired_peer_token() {
            reset_tokens.remove(&t);
            e.tokens.retain(|x| *x != t);
        }
    }

    /// Move a client connection to a new path on purpose: it switches to the peer's next
    /// connection ID and challenges the path. Start sending from the new local address or port
    /// at the same time. Returns false when it cannot (no spare ID yet, handshake unfinished).
    pub fn migrate(&mut self, h: Handle, now: Instant) -> bool {
        let moved = self.conns.get_mut(&h).is_some_and(|e| e.conn.migrate(now));
        self.sync_ids(h);
        moved
    }

    /// Next datagram to send, with its destination.
    pub fn poll_transmit(&mut self, now: Instant, buf: &mut [u8]) -> Option<(SocketAddr, usize)> {
        self.tx_ecn = 0;
        self.tx_local = None;
        if let Some((to, p)) = self.stateless.pop_front()
            && p.len() <= buf.len()
        {
            buf[..p.len()].copy_from_slice(&p);
            return Some((to, p.len()));
        }
        // Keep draining the connection served last for a burst (up to `BURST` datagrams in a
        // row), so consecutive datagrams share a destination and the driver can send them with
        // one GSO call. Then the round robin moves on.
        if let Some((h, left)) = self.sticky.take()
            && let Some(e) = self.conns.get_mut(&h)
            && let Some(n) = e.conn.poll_transmit(now, buf)
        {
            if left > 1 {
                self.sticky = Some((h, left - 1));
            }
            self.tx_ecn = e.conn.tx_ecn();
            self.tx_local = e.conn.tx_local();
            return Some((e.conn.tx_dest().unwrap_or(e.remote), n));
        }
        // Round robin over the connections that may have something to send, starting after the
        // one served last. One that has nothing left drops out until it is touched again.
        loop {
            let h = *self
                .touched
                .range(Handle(self.rr)..)
                .next()
                .or_else(|| self.touched.iter().next())?;
            let Some(e) = self.conns.get_mut(&h) else {
                self.touched.remove(&h);
                continue;
            };
            if let Some(n) = e.conn.poll_transmit(now, buf) {
                self.rr = h.0 + 1;
                self.sticky = Some((h, BURST - 1));
                self.tx_ecn = e.conn.tx_ecn();
                self.tx_local = e.conn.tx_local();
                return Some((e.conn.tx_dest().unwrap_or(e.remote), n));
            }
            self.touched.remove(&h);
            self.refresh_timer(h);
        }
    }

    /// Earliest time any connection needs `handle_timeout`.
    pub fn poll_timeout(&self) -> Option<Instant> {
        let recorded = self.timers.first().map(|(t, _)| *t);
        let fresh = self
            .touched
            .iter()
            .filter_map(|h| self.conns.get(h).and_then(|e| e.conn.poll_timeout()))
            .min();
        match (recorded, fresh) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Run the timers of every connection that is due.
    pub fn handle_timeout(&mut self, now: Instant) {
        let mut due: Vec<Handle> = self
            .timers
            .iter()
            .take_while(|(t, _)| *t <= now)
            .map(|(_, h)| *h)
            .collect();
        due.extend(self.touched.iter().copied());
        for h in due {
            if let Some(e) = self.conns.get_mut(&h)
                && e.conn.poll_timeout().is_some_and(|t| t <= now)
            {
                e.conn.handle_timeout(now);
                self.sync_ids(h);
                self.touch(h);
            }
            self.refresh_timer(h);
        }
    }

    /// The next event of any connection. Cost follows the connections that changed, not the
    /// number of connections.
    pub fn poll_event(&mut self) -> Option<(Handle, Event)> {
        loop {
            let h = *self.event_ready.iter().next()?;
            match self.conns.get_mut(&h).and_then(|e| e.conn.poll_event()) {
                Some(ev) => return Some((h, ev)),
                None => {
                    self.event_ready.remove(&h);
                }
            }
        }
    }

    /// A connection accepted since the last call.
    pub fn accept(&mut self) -> Option<Handle> {
        self.accepted.pop_front()
    }

    /// The connection for `h`, if it still exists.
    pub fn connection(&mut self, h: Handle) -> Option<&mut Connection> {
        if self.conns.contains_key(&h) {
            self.touch(h);
        }
        self.conns.get_mut(&h).map(|e| &mut e.conn)
    }

    /// Handles of all live connections.
    pub fn handles(&self) -> Vec<Handle> {
        let mut v: Vec<Handle> = self.conns.keys().copied().collect();
        v.sort();
        v
    }

    /// Remove connections that finished closing; returns their handles.
    pub fn reap_closed(&mut self) -> Vec<Handle> {
        let checked = std::mem::take(&mut self.candidates);
        let dead: Vec<Handle> = checked
            .into_iter()
            .filter(|h| self.conns.get(h).is_some_and(|e| e.conn.is_closed()))
            .collect();
        for h in &dead {
            self.touched.remove(h);
            self.event_ready.remove(h);
            self.pending_hs.remove(h);
            if let Some(e) = self.conns.remove(h) {
                if let Some(t) = e.timer {
                    self.timers.remove(&(t, *h));
                }
                for c in e.cids {
                    self.by_cid.remove(&c);
                }
                for t in e.tokens {
                    self.reset_tokens.remove(&t);
                }
            }
        }
        dead
    }

    /// Number of live connections.
    pub fn len(&self) -> usize {
        self.conns.len()
    }

    /// True when there are no connections.
    pub fn is_empty(&self) -> bool {
        self.conns.is_empty()
    }
}

/// Whether the first packet of `datagram` is an Initial that decrypts under the Initial keys for
/// its destination connection ID (RFC 9001 section 5.2).
fn initial_authentic(datagram: &[u8]) -> bool {
    let Ok(h) = Header::parse(datagram, 0) else {
        return false;
    };
    if h.packet_type != PacketType::Initial || h.packet_len > datagram.len() {
        return false;
    }
    let (_, recv) = quicst_crypto::initial_keys(h.dcid.as_slice(), quicst_crypto::Side::Server);
    let mut pkt = datagram[..h.packet_len].to_vec();
    let Ok(pn_len) = recv.header.unprotect(&mut pkt, h.pn_offset) else {
        return false;
    };
    let trunc = pkt[h.pn_offset..h.pn_offset + pn_len]
        .iter()
        .fold(0u64, |a, b| (a << 8) | u64::from(*b));
    let pn = quicst_wire::decode_packet_number(None, trunc, pn_len);
    recv.packet
        .open_in_place(pn, &mut pkt, h.pn_offset + pn_len)
        .is_ok()
}
