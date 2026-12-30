//! C API for the quicst QUIC engine.
//!
//! Polling style, no callbacks: the application calls `qs_poll` (or feeds datagrams itself with
//! `qs_input` / `qs_output`), then drains events with `qs_next_event` and reads and writes
//! streams. One endpoint is not thread safe; use one per thread or lock around it.
//!
//! Every function catches panics and reports them as `QS_ERR_INTERNAL`; none unwinds into C.
//! Connections are named by non-zero 64-bit ids, never by pointers.
#![warn(missing_docs)]
#![allow(clippy::missing_safety_doc)]

use quicst_driver::Driver;
use quicst_proto::default_provider;
use quicst_proto::{Config, Dir, Endpoint, Event, Handle, Instant, SharedBytes, StreamError};
use rind::{aead, rand};
use rustls::RootCertStore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{CStr, c_char, c_int, c_void};
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::{Duration, Instant as Wall};

/// Success.
pub const QS_OK: c_int = 0;
/// An argument is null, out of range or malformed.
pub const QS_ERR_ARG: c_int = -1;
/// No such connection or stream.
pub const QS_ERR_NOT_FOUND: c_int = -2;
/// The call is not allowed in this state.
pub const QS_ERR_STATE: c_int = -3;
/// A socket error.
pub const QS_ERR_IO: c_int = -4;
/// Nothing to do right now (a full send buffer, or nothing to receive).
pub const QS_ERR_AGAIN: c_int = -5;
/// The stream's send side is finished or reset.
pub const QS_ERR_STREAM_CLOSED: c_int = -6;
/// The peer reset the stream.
pub const QS_ERR_RESET: c_int = -7;
/// A TLS or certificate error.
pub const QS_ERR_TLS: c_int = -8;
/// A bug in the library (a panic it caught). The call may have taken partial effect.
pub const QS_ERR_INTERNAL: c_int = -9;
/// The output buffer was too small.
pub const QS_ERR_TOO_SMALL: c_int = -10;

/// No event.
pub const QS_EV_NONE: u32 = 0;
/// Server: a new connection arrived (its handshake may still be running).
pub const QS_EV_ACCEPTED: u32 = 1;
/// The handshake finished.
pub const QS_EV_CONNECTED: u32 = 2;
/// The peer opened a stream (`stream`).
pub const QS_EV_STREAM_OPENED: u32 = 3;
/// Data or the end of a stream is readable (`stream`).
pub const QS_EV_STREAM_READABLE: u32 = 4;
/// The peer reset a stream (`stream`, `code`).
pub const QS_EV_STREAM_RESET: u32 = 5;
/// The peer asked us to stop sending on a stream (`stream`, `code`).
pub const QS_EV_STREAM_STOPPED: u32 = 6;
/// A datagram can be fetched with `qs_datagram_recv`.
pub const QS_EV_DATAGRAM: u32 = 7;
/// The connection is over (`code`; flags tell who and what kind).
pub const QS_EV_CLOSED: u32 = 8;
/// Everything sent on `stream`, and its FIN, was acknowledged by the peer.
pub const QS_EV_STREAM_COMMITTED: u32 = 9;
/// `stream` is finished in both directions and forgotten.
pub const QS_EV_STREAM_CLOSED: u32 = 10;
/// The send queue of `stream` emptied (only with `report_drained`).
pub const QS_EV_STREAM_DRAINED: u32 = 11;
/// Server: a WebTransport session request awaits `qs_wt_accept` or `qs_wt_reject`.
pub const QS_EV_WT_REQUEST: u32 = 12;
/// The network path `stream` was validated and can carry data.
pub const QS_EV_PATH_USABLE: u32 = 13;
/// The network path `stream` does not deliver; it is used again once it does.
pub const QS_EV_PATH_FAILED: u32 = 14;
/// The network path `stream` is gone: abandoned by either side with `code`, or never validated.
pub const QS_EV_PATH_CLOSED: u32 = 15;

/// What `qs_wt_get` reads.
pub const QS_WT_PATH: c_int = 1;
/// The `:authority` of the request.
pub const QS_WT_AUTHORITY: c_int = 2;
/// The `Origin` header; empty if the client sent none.
pub const QS_WT_ORIGIN: c_int = 3;
/// The protocols the client offered, comma separated.
pub const QS_WT_OFFERED: c_int = 4;
/// The protocol accepted; empty if none.
pub const QS_WT_PROTOCOL: c_int = 5;

/// `congestion_control` values.
pub const QS_CC_NEWRENO: u32 = 0;
/// CUBIC (RFC 9438).
pub const QS_CC_CUBIC: u32 = 1;
/// BBR (v1 state machine).
pub const QS_CC_BBR: u32 = 2;
/// `flags` of a closed event: the code is an application code.
pub const QS_FLAG_APP: u32 = 1;
/// `flags` of a closed event: the peer closed (or reset) the connection.
pub const QS_FLAG_REMOTE: u32 = 2;

/// Settings. Start from `qs_config_default`; `struct_size` lets newer headers talk to older
/// libraries and the other way round.
#[repr(C)]
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct QsConfig {
    /// Size of the struct the caller was built with; set by `qs_config_default`.
    pub struct_size: usize,
    /// Application protocols, comma separated, e.g. "moq-00". Required.
    pub alpn: *const c_char,
    /// Server: PEM certificate chain.
    pub cert_path: *const c_char,
    /// Server: PEM private key.
    pub key_path: *const c_char,
    /// Client: PEM bundle of trusted CAs. If null, `$SSL_CERT_FILE` and then the usual system
    /// locations are tried.
    pub ca_path: *const c_char,
    /// Client: accept any certificate. For local testing only.
    pub insecure_skip_verify: c_int,
    /// Server: make clients prove their address with a Retry first.
    pub retry: c_int,
    /// 0 keeps the default (30 s).
    pub idle_timeout_ms: u32,
    /// 0 keeps the defaults.
    pub max_streams_bidi: u64,
    /// Unidirectional streams the peer may open.
    pub max_streams_uni: u64,
    /// Connection flow control window we offer.
    pub initial_max_data: u64,
    /// Stream flow control window we offer.
    pub initial_max_stream_data: u64,
    /// Largest DATAGRAM frame we accept; 0 turns datagrams off.
    pub max_datagram_size: u32,
    /// Ping after this long without hearing from the peer; 0 = never.
    pub keep_alive_ms: u32,
    /// `QS_CC_NEWRENO` (0, default), `QS_CC_CUBIC` or `QS_CC_BBR`.
    pub congestion_control: u32,
    /// Server: 32-byte key that encrypts session tickets, shared by every node that should
    /// accept each other's tickets (NULL: tickets stay per process).
    pub ticket_key: *const u8,
    /// Length of `ticket_key`; must be 32 when the key is set.
    pub ticket_key_len: usize,
    /// Allow 0-RTT: a server accepts early data, a client sends it when it resumes a session.
    pub enable_0rtt: c_int,
    /// Server: "ip:port" clients may move to after the handshake (the endpoint must receive
    /// datagrams there, for example a second address on a wildcard-bound socket). NULL: none.
    pub preferred_addr: *const c_char,
    /// Client: 0 stays on the address dialled even if the server prefers another; default 1.
    pub use_preferred_addr: c_int,
    /// Report `QS_EV_STREAM_DRAINED` when a stream's send queue empties (default 0).
    pub report_drained: c_int,
    /// Send the datagram bursts of each `qs_poll` pass to all their peers with one `sendmmsg`
    /// (default 0). Helps an endpoint that talks to many peers at once; no effect with one.
    pub send_many: c_int,
    /// Receive up to 8 reads per syscall with `recvmmsg` (default 0); uses 512 KiB of buffer.
    pub recv_many: c_int,
    /// Server: treat connections that negotiate the `h3` ALPN as WebTransport (default 0).
    /// Needs `h3` in `alpn`; datagrams and reliable reset are then on.
    pub enable_webtransport: c_int,
    /// Unused. It lies where older versions of the struct had padding, which may hold anything.
    #[doc(hidden)]
    pub reserved: u32,
    /// Network paths a connection may use at once (RFC 10069) if the peer offers multipath too;
    /// 0 and 1 (default) turn it off, the most is 8.
    pub max_paths: u32,
    /// Client: ping a path that stands by after this long without hearing from it (default
    /// 15000); 0 = never.
    pub path_keep_alive_ms: u32,
}

/// Bytes of `QsConfig` that version 0.5.1 had. Programs built with a header up to that version
/// have room for no more when they call [`qs_config_default`].
const CONFIG_0_5_1: usize = {
    let end = std::mem::offset_of!(QsConfig, enable_webtransport) + size_of::<c_int>();
    end.next_multiple_of(align_of::<usize>())
};

/// One event from `qs_next_event`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
#[non_exhaustive]
pub struct QsEvent {
    /// A `QS_EV_*` value.
    pub kind: u32,
    /// `QS_FLAG_*` bits of a closed event.
    pub flags: u32,
    /// The connection.
    pub conn: u64,
    /// The stream, for stream events.
    pub stream: u64,
    /// The error code, for reset, stop and closed events.
    pub code: u64,
}

/// Statistics of one connection (`qs_conn_stats` in C).
#[repr(C)]
#[derive(Clone, Copy, Default)]
#[non_exhaustive]
pub struct QsConnInfo {
    /// Size of the struct the caller was built with; 0 asks for everything.
    pub struct_size: usize,
    /// Non-zero once the handshake is complete.
    pub established: c_int,
    /// Smoothed round-trip time, microseconds.
    pub rtt_us: u64,
    /// Congestion window, bytes.
    pub congestion_window: u64,
    /// Largest UDP payload sent on this path, bytes.
    pub max_datagram_size: u64,
    /// Packets sent.
    pub packets_sent: u64,
    /// Packets declared lost.
    pub packets_lost: u64,
    /// Key updates completed.
    pub key_updates: u64,
    /// Largest datagram payload `qs_datagram_send` takes now; 0 if the peer takes none.
    pub max_datagram_payload: u64,
    /// Bytes sent and not yet acknowledged or lost.
    pub bytes_in_flight: u64,
    /// Bytes per second; 0 until there is an RTT sample.
    pub pacing_rate: u64,
    /// Connection flow control credit left for new data.
    pub send_credit: u64,
    /// The largest DATAGRAM frame the peer accepts; 0 if none.
    pub peer_max_datagram_frame_size: u64,
}

/// Opaque endpoint.
pub struct QsEndpoint {
    ep: Endpoint,
    enable_wt: bool,
    /// Connections that are WebTransport, and those of them with a deadline running.
    wt: HashMap<u64, wt::Wt>,
    wt_timers: HashSet<u64>,
    client_tls: Option<Arc<rustls::ClientConfig>>,
    alpns: Vec<Vec<u8>>,
    driver: Option<Driver>,
    send_many: bool,
    recv_many: bool,
    /// Sockets made for further paths, by connection and path ID.
    path_sockets: HashMap<(u64, u32), SocketAddr>,
    /// Those of paths that are gone, to be closed at the end of `qs_poll`.
    unused_sockets: Vec<SocketAddr>,
    start: Wall,
    events: VecDeque<QsEvent>,
    closed: HashMap<u64, String>,
    last_error: String,
    /// Client: NEW_TOKEN tokens by server name, and which name each connection went to.
    tokens: HashMap<String, Vec<u8>>,
    names: HashMap<u64, String>,
    /// Server TLS settings a certificate reload must keep.
    early_data: bool,
    ticket_key: Option<[u8; 32]>,
}

#[derive(Debug)]
struct AcceptAny(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// The TLS provider this library was built with: "rind", or "rind+mlkem"
/// when the hybrid post-quantum key exchange is offered.
#[unsafe(no_mangle)]
pub extern "C" fn qs_tls_provider() -> *const c_char {
    #[cfg(feature = "post-quantum")]
    return c"rind+mlkem".as_ptr();
    #[cfg(not(feature = "post-quantum"))]
    return c"rind".as_ptr();
}

unsafe fn cstr<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(p) }.to_str().ok()
}

fn alpn_list(s: &str) -> Vec<Vec<u8>> {
    s.split(',')
        .map(|a| a.trim().as_bytes().to_vec())
        .filter(|a| !a.is_empty())
        .collect()
}

fn ca_roots(path: Option<&str>) -> Result<RootCertStore, String> {
    let mut candidates: Vec<String> = Vec::new();
    match path {
        Some(p) => candidates.push(p.to_string()),
        None => {
            if let Ok(p) = std::env::var("SSL_CERT_FILE") {
                candidates.push(p);
            }
            for p in [
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/pki/tls/certs/ca-bundle.crt",
                "/etc/ssl/cert.pem",
            ] {
                candidates.push(p.to_string());
            }
        }
    }
    for c in &candidates {
        let Ok(iter) = CertificateDer::pem_file_iter(c) else {
            continue;
        };
        let mut roots = RootCertStore::empty();
        let certs: Vec<CertificateDer<'static>> = iter.filter_map(Result::ok).collect();
        let (added, _) = roots.add_parsable_certificates(certs);
        if added > 0 {
            return Ok(roots);
        }
    }
    Err(match path {
        Some(p) => format!("no usable CA certificates in {p}"),
        None => "no CA bundle found; set ca_path or SSL_CERT_FILE, or insecure_skip_verify".into(),
    })
}

/// Session tickets sealed with a key the operator supplies, so that tickets survive a restart
/// and work across nodes sharing the key.
#[derive(Debug)]
struct KeyedTicketer {
    key: aead::Key,
}

impl KeyedTicketer {
    fn new(key: &[u8]) -> Result<Self, String> {
        let key = aead::Key::new(&aead::CHACHA20_POLY1305, key)
            .map_err(|_| "ticket key must be 32 bytes".to_string())?;
        Ok(Self { key })
    }
}

impl rustls::server::ProducesTickets for KeyedTicketer {
    fn enabled(&self) -> bool {
        true
    }
    fn lifetime(&self) -> u32 {
        6 * 60 * 60
    }
    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        let mut nonce = [0u8; 12];
        rand::fill(&mut nonce).ok()?;
        let mut out = nonce.to_vec();
        let mut body = plain.to_vec();
        self.key
            .seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), &[], &mut body)
            .ok()?;
        out.extend_from_slice(&body);
        Some(out)
    }
    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        if cipher.len() < 12 + 16 {
            return None;
        }
        let (nonce, ct) = cipher.split_at(12);
        let mut body = ct.to_vec();
        let plain = self
            .key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce.try_into().ok()?),
                &[],
                &mut body,
            )
            .ok()?;
        Some(plain.to_vec())
    }
}

fn server_config(
    cert: &str,
    key: &str,
    alpns: Vec<Vec<u8>>,
    early_data: bool,
    ticket_key: Option<&[u8]>,
) -> Result<Arc<rustls::ServerConfig>, String> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("{cert}: {e}"))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{cert}: {e}"))?;
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{key}: {e}"))?;
    let mut tls = rustls::ServerConfig::builder_with_provider(default_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| e.to_string())?;
    tls.alpn_protocols = alpns;
    if early_data {
        // QUIC requires exactly this value (RFC 9001 section 4.6.1).
        tls.max_early_data_size = u32::MAX;
    }
    if let Some(k) = ticket_key {
        tls.ticketer = Arc::new(KeyedTicketer::new(k)?);
    }
    Ok(Arc::new(tls))
}

fn build(cfg: &QsConfig, server: bool) -> Result<QsEndpoint, String> {
    let alpn = unsafe { cstr(cfg.alpn) }.ok_or("alpn is required")?;
    let alpns = alpn_list(alpn);
    if alpns.is_empty() {
        return Err("alpn is empty".into());
    }
    let mut pcfg = Config::default();
    if cfg.idle_timeout_ms != 0 {
        pcfg.max_idle_timeout = Duration::from_millis(u64::from(cfg.idle_timeout_ms));
    }
    if cfg.max_streams_bidi != 0 {
        pcfg.initial_max_streams_bidi = cfg.max_streams_bidi;
    }
    if cfg.max_streams_uni != 0 {
        pcfg.initial_max_streams_uni = cfg.max_streams_uni;
    }
    if cfg.initial_max_data != 0 {
        pcfg.initial_max_data = cfg.initial_max_data;
    }
    if cfg.initial_max_stream_data != 0 {
        pcfg.initial_max_stream_data = cfg.initial_max_stream_data;
    }
    pcfg.keep_alive_interval = Duration::from_millis(u64::from(cfg.keep_alive_ms));
    pcfg.max_paths = cfg.max_paths.max(1);
    pcfg.path_keep_alive = Duration::from_millis(u64::from(cfg.path_keep_alive_ms));
    pcfg.congestion_control = match cfg.congestion_control {
        1 => quicst_proto::CongestionControl::Cubic,
        2 => quicst_proto::CongestionControl::Bbr,
        _ => quicst_proto::CongestionControl::NewReno,
    };
    if let Some(a) = unsafe { cstr(cfg.preferred_addr) } {
        pcfg.preferred_address = Some(a.parse().map_err(|_| "preferred_addr is not ip:port")?);
    }
    pcfg.use_preferred_address = cfg.use_preferred_addr != 0;
    pcfg.stream_drained_events = cfg.report_drained != 0;
    pcfg.max_datagram_frame_size =
        (cfg.max_datagram_size != 0).then_some(u64::from(cfg.max_datagram_size));
    let enable_wt = server && cfg.enable_webtransport != 0;
    if enable_wt && !alpns.iter().any(|a| a == b"h3") {
        return Err("enable_webtransport needs h3 in alpn".into());
    }
    // A client that offers h3 may be asked for a session with qs_wt_connect.
    if enable_wt || (!server && alpns.iter().any(|a| a == b"h3")) {
        pcfg.max_datagram_frame_size.get_or_insert(1200);
        pcfg.reliable_reset = true;
    }
    let keep_alpns = alpns.clone();
    let (server_tls, client_tls) = if server {
        let cert = unsafe { cstr(cfg.cert_path) }.ok_or("cert_path is required for a server")?;
        let key = unsafe { cstr(cfg.key_path) }.ok_or("key_path is required for a server")?;
        let tkey = if cfg.ticket_key.is_null() {
            None
        } else if cfg.ticket_key_len == 32 {
            // SAFETY: the caller gave a pointer and a length it says are valid.
            Some(unsafe { std::slice::from_raw_parts(cfg.ticket_key, 32) })
        } else {
            return Err("ticket_key_len must be 32".into());
        };
        (
            Some(server_config(cert, key, alpns, cfg.enable_0rtt != 0, tkey)?),
            None,
        )
    } else {
        let builder = rustls::ClientConfig::builder_with_provider(default_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?;
        let mut tls = if cfg.insecure_skip_verify != 0 {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAny(default_provider())))
                .with_no_client_auth()
        } else {
            builder
                .with_root_certificates(ca_roots(unsafe { cstr(cfg.ca_path) })?)
                .with_no_client_auth()
        };
        tls.alpn_protocols = alpns;
        tls.enable_early_data = cfg.enable_0rtt != 0;
        (None, Some(Arc::new(tls)))
    };
    let mut ep = Endpoint::new(pcfg, server_tls);
    if server && cfg.retry != 0 {
        ep.set_retry(true);
    }
    Ok(QsEndpoint {
        ep,
        enable_wt,
        wt: HashMap::new(),
        wt_timers: HashSet::new(),
        client_tls,
        alpns: keep_alpns,
        driver: None,
        send_many: cfg.send_many != 0,
        recv_many: cfg.recv_many != 0,
        path_sockets: HashMap::new(),
        unused_sockets: Vec::new(),
        start: Wall::now(),
        events: VecDeque::new(),
        closed: HashMap::new(),
        last_error: String::new(),
        tokens: HashMap::new(),
        names: HashMap::new(),
        early_data: cfg.enable_0rtt != 0,
        ticket_key: if cfg.ticket_key.is_null() || cfg.ticket_key_len != 32 {
            None
        } else {
            // SAFETY: checked above that 32 bytes were promised at this pointer.
            let mut k = [0u8; 32];
            k.copy_from_slice(unsafe { std::slice::from_raw_parts(cfg.ticket_key, 32) });
            Some(k)
        },
    })
}

impl QsEndpoint {
    fn now(&self) -> Instant {
        match &self.driver {
            Some(d) => d.now(),
            None => Instant::from_micros(1_000_000 + self.start.elapsed().as_micros() as u64),
        }
    }

    fn handle(&mut self, conn: u64) -> Option<Handle> {
        let h = Handle::from_u64(conn.checked_sub(1)?);
        self.ep.connection(h).map(|_| h)
    }

    /// Turn what the engine reports into C events and drop connections that are finished.
    fn collect(&mut self) {
        // Remember address-validation tokens the server offered, for the next connection to it.
        if !self.names.is_empty() {
            let known: Vec<u64> = self.names.keys().copied().collect();
            for conn in known {
                let Some(h) = self.handle(conn) else { continue };
                let Some(label) = self.names.get(&conn).cloned() else {
                    continue;
                };
                if let Some(c) = self.ep.connection(h) {
                    while let Some(t) = c.poll_new_token() {
                        self.tokens.insert(label.clone(), t);
                    }
                }
            }
        }
        while let Some(h) = self.ep.accept() {
            self.events.push_back(QsEvent {
                kind: QS_EV_ACCEPTED,
                conn: h.to_u64() + 1,
                ..QsEvent::default()
            });
        }
        let mut touched = Vec::new();
        while let Some((h, ev)) = self.ep.poll_event() {
            let conn = h.to_u64() + 1;
            if let Some(e) = self.path_event(conn, &ev) {
                self.events.push_back(e);
                continue;
            }
            if matches!(ev, Event::Closed(_)) {
                self.release_sockets(conn);
            }
            if self.enable_wt || self.wt.contains_key(&conn) {
                let now = self.now();
                if let Some(c) = self.ep.connection(h) {
                    if self.enable_wt && !self.wt.contains_key(&conn) && c.alpn() == Some(b"h3") {
                        self.wt.insert(conn, wt::Wt::server());
                    }
                    if let Some(w) = self.wt.get_mut(&conn) {
                        if let Event::Closed(reason) = ev {
                            w.session.on_event(c, now, Event::Closed(reason.clone()));
                            self.close_wt(conn, reason);
                        } else {
                            // Driven after the batch: a stream's reset follows its closing.
                            w.session.on_event(c, now, ev);
                            touched.push(conn);
                        }
                        continue;
                    }
                }
            }
            let e = match ev {
                Event::Connected => QsEvent {
                    kind: QS_EV_CONNECTED,
                    conn,
                    ..QsEvent::default()
                },
                Event::StreamOpened(s) => QsEvent {
                    kind: QS_EV_STREAM_OPENED,
                    conn,
                    stream: s,
                    ..QsEvent::default()
                },
                Event::StreamReadable(s) => QsEvent {
                    kind: QS_EV_STREAM_READABLE,
                    conn,
                    stream: s,
                    ..QsEvent::default()
                },
                Event::StreamReset(s, c) => QsEvent {
                    kind: QS_EV_STREAM_RESET,
                    conn,
                    stream: s,
                    code: c,
                    ..QsEvent::default()
                },
                Event::StreamStopped(s, c) => QsEvent {
                    kind: QS_EV_STREAM_STOPPED,
                    conn,
                    stream: s,
                    code: c,
                    ..QsEvent::default()
                },
                Event::StreamCommitted(s) => QsEvent {
                    kind: QS_EV_STREAM_COMMITTED,
                    conn,
                    stream: s,
                    ..QsEvent::default()
                },
                Event::StreamClosed(s) => QsEvent {
                    kind: QS_EV_STREAM_CLOSED,
                    conn,
                    stream: s,
                    ..QsEvent::default()
                },
                Event::StreamDrained(s) => QsEvent {
                    kind: QS_EV_STREAM_DRAINED,
                    conn,
                    stream: s,
                    ..QsEvent::default()
                },
                Event::DatagramReceived => QsEvent {
                    kind: QS_EV_DATAGRAM,
                    conn,
                    ..QsEvent::default()
                },
                Event::Closed(r) => {
                    let flags = closed_flags(r.app, r.remote);
                    self.closed.insert(conn, r.reason.clone());
                    QsEvent {
                        kind: QS_EV_CLOSED,
                        flags,
                        conn,
                        code: r.code,
                        ..QsEvent::default()
                    }
                }
                _ => continue,
            };
            self.events.push_back(e);
        }
        touched.extend(self.wt_timers.iter().copied());
        touched.sort_unstable();
        touched.dedup();
        for conn in touched {
            self.drive_wt(conn);
        }
        self.ep.reap_closed();
    }
}

fn closed_flags(app: bool, remote: bool) -> u32 {
    let mut flags = 0;
    if app {
        flags |= QS_FLAG_APP;
    }
    if remote {
        flags |= QS_FLAG_REMOTE;
    }
    flags
}

macro_rules! guard {
    ($default:expr, $body:expr) => {
        catch_unwind(AssertUnwindSafe(|| $body)).unwrap_or($default)
    };
}

unsafe fn ep<'a>(p: *mut QsEndpoint) -> Option<&'a mut QsEndpoint> {
    unsafe { p.as_mut() }
}

fn stream_err(e: StreamError) -> c_int {
    match e {
        StreamError::Unknown => QS_ERR_NOT_FOUND,
        StreamError::Closed => QS_ERR_STREAM_CLOSED,
        StreamError::Reset => QS_ERR_RESET,
        _ => QS_ERR_INTERNAL,
    }
}

fn put_str(s: &str, out: *mut c_char, cap: usize) -> c_int {
    if out.is_null() || cap == 0 {
        return QS_ERR_ARG;
    }
    let b = s.as_bytes();
    if b.len() + 1 > cap {
        return QS_ERR_TOO_SMALL;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(b.as_ptr(), out.cast::<u8>(), b.len());
        *out.add(b.len()) = 0;
    }
    b.len() as c_int
}

// ---- configuration and lifetime -------------------------------------------------------------

impl Default for QsConfig {
    /// What [`qs_config_default`] fills in.
    fn default() -> Self {
        let mut cfg = std::mem::MaybeUninit::<Self>::uninit();
        // SAFETY: `qs_config_init` writes the whole struct through a non-null pointer.
        unsafe {
            qs_config_init(cfg.as_mut_ptr(), size_of::<Self>());
            cfg.assume_init()
        }
    }
}

/// Fill `cfg` with defaults for a caller built with a header of version 0.5.1 or before, whose
/// struct ends with `enable_webtransport`. Newer headers define the name as a macro for
/// [`qs_config_init`], and Rust callers use `QsConfig::default()`.
///
/// # Safety
/// `cfg` must be null or have room for the struct of version 0.5.1.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_config_default(cfg: *mut QsConfig) {
    unsafe { qs_config_init(cfg, CONFIG_0_5_1) }
}

/// Fill the first `size` bytes of `cfg`, the size of the struct the caller knows, with defaults
/// and set its `struct_size`.
///
/// # Safety
/// `cfg` must be null or valid for writing `size` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_config_init(cfg: *mut QsConfig, size: usize) {
    if cfg.is_null() {
        return;
    }
    let d = Config::default();
    let full = QsConfig {
        struct_size: size.min(size_of::<QsConfig>()),
        alpn: std::ptr::null(),
        cert_path: std::ptr::null(),
        key_path: std::ptr::null(),
        ca_path: std::ptr::null(),
        insecure_skip_verify: 0,
        retry: 0,
        idle_timeout_ms: d.max_idle_timeout.as_millis() as u32,
        max_streams_bidi: d.initial_max_streams_bidi,
        max_streams_uni: d.initial_max_streams_uni,
        initial_max_data: d.initial_max_data,
        initial_max_stream_data: d.initial_max_stream_data,
        max_datagram_size: d.max_datagram_frame_size.unwrap_or(0) as u32,
        keep_alive_ms: 0,
        congestion_control: 0,
        ticket_key: std::ptr::null(),
        ticket_key_len: 0,
        enable_0rtt: 0,
        preferred_addr: std::ptr::null(),
        use_preferred_addr: 1,
        report_drained: 0,
        send_many: 0,
        recv_many: 0,
        enable_webtransport: 0,
        reserved: 0,
        max_paths: d.max_paths,
        path_keep_alive_ms: d.path_keep_alive.as_millis() as u32,
    };
    let n = size.min(size_of::<QsConfig>());
    // SAFETY: the caller has room for `size` bytes, and `full` is at least `n` long.
    unsafe {
        std::ptr::copy_nonoverlapping((&raw const full).cast::<u8>(), cfg.cast::<u8>(), n);
    }
}

/// Create an endpoint. On failure returns null and, if `err` is not null, writes a message.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_endpoint_new(
    cfg: *const QsConfig,
    is_server: c_int,
    err: *mut c_char,
    err_cap: usize,
) -> *mut QsEndpoint {
    guard!(std::ptr::null_mut(), {
        if cfg.is_null() {
            put_str("config is null", err, err_cap);
            return std::ptr::null_mut();
        }
        // Accept a config from an older or newer header: copy what both sides know.
        let mut local = QsConfig {
            struct_size: 0,
            alpn: std::ptr::null(),
            cert_path: std::ptr::null(),
            key_path: std::ptr::null(),
            ca_path: std::ptr::null(),
            insecure_skip_verify: 0,
            retry: 0,
            idle_timeout_ms: 0,
            max_streams_bidi: 0,
            max_streams_uni: 0,
            initial_max_data: 0,
            initial_max_stream_data: 0,
            max_datagram_size: 0,
            keep_alive_ms: 0,
            congestion_control: 0,
            ticket_key: std::ptr::null(),
            ticket_key_len: 0,
            enable_0rtt: 0,
            preferred_addr: std::ptr::null(),
            use_preferred_addr: 1,
            report_drained: 0,
            send_many: 0,
            recv_many: 0,
            enable_webtransport: 0,
            reserved: 0,
            max_paths: 0,
            path_keep_alive_ms: Config::default().path_keep_alive.as_millis() as u32,
        };
        let theirs = unsafe { (*cfg).struct_size };
        let n = theirs.min(std::mem::size_of::<QsConfig>());
        unsafe {
            std::ptr::copy_nonoverlapping(
                cfg.cast::<u8>(),
                (&mut local as *mut QsConfig).cast::<u8>(),
                n,
            );
        }
        match build(&local, is_server != 0) {
            Ok(e) => Box::into_raw(Box::new(e)),
            Err(m) => {
                put_str(&m, err, err_cap);
                std::ptr::null_mut()
            }
        }
    })
}

/// Free an endpoint and close its socket.
///
/// # Safety
/// `e` must be null or a pointer from `qs_endpoint_new` that was not freed before.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_endpoint_free(e: *mut QsEndpoint) {
    if !e.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| drop(unsafe { Box::from_raw(e) })));
    }
}

/// The last error message of this endpoint, written to `buf`. Returns its length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_last_error(e: *mut QsEndpoint, buf: *mut c_char, cap: usize) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let Some(e) = (unsafe { ep(e) }) else {
            return QS_ERR_ARG;
        };
        put_str(&e.last_error, buf, cap)
    })
}

// ---- built-in UDP driver --------------------------------------------------------------------

/// Bind a UDP socket (`"0.0.0.0:4433"`, `"[::]:0"`) and let `qs_poll` do the I/O.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_bind(e: *mut QsEndpoint, addr: *const c_char) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let Some(e) = (unsafe { ep(e) }) else {
            return QS_ERR_ARG;
        };
        e.bind(unsafe { cstr(addr) }, None)
    })
}

impl QsEndpoint {
    fn bind(&mut self, addr: Option<&str>, interface: Option<&str>) -> c_int {
        let Some(a) = addr.and_then(|s| s.parse::<SocketAddr>().ok()) else {
            self.last_error = "bad address".into();
            return QS_ERR_ARG;
        };
        match Driver::bind_on(a, interface) {
            Ok(mut d) => {
                if self.send_many {
                    d.set_send_many(true);
                }
                if self.recv_many {
                    d.set_recv_many(true);
                }
                self.driver = Some(d);
                self.path_sockets.clear();
                self.unused_sockets.clear();
                QS_OK
            }
            Err(x) => {
                self.last_error = x.to_string();
                QS_ERR_IO
            }
        }
    }
}

/// Bind `n` server endpoints to one address for `n` worker threads (`SO_REUSEPORT`, Linux only):
/// `eps[i]` becomes worker `i`. The group is steered by connection ID, so every packet of a
/// connection, including after the client changes address, reaches the endpoint that owns it;
/// each endpoint issues connection IDs that carry its index. Create the endpoints with the same
/// config, bind them all with this one call, then run `qs_poll` on each from its own thread.
/// With port 0 the first socket's port is used for the rest. Returns `QS_OK`, `QS_ERR_ARG`
/// (null or duplicate endpoint, `n` not in 1..=256, bad address), or `QS_ERR_IO` (including
/// non-Linux platforms); on error no endpoint is changed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_bind_group(
    eps: *const *mut QsEndpoint,
    n: usize,
    addr: *const c_char,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        if eps.is_null() || n == 0 || n > 256 {
            return QS_ERR_ARG;
        }
        // SAFETY: the caller gave an array of `n` endpoint pointers.
        let list = unsafe { std::slice::from_raw_parts(eps, n) };
        let mut seen = std::collections::HashSet::new();
        for p in list {
            if p.is_null() || !seen.insert(*p as usize) {
                return QS_ERR_ARG;
            }
        }
        let Some(a) = unsafe { cstr(addr) }.and_then(|s| s.parse::<SocketAddr>().ok()) else {
            return QS_ERR_ARG;
        };
        let drivers = match Driver::bind_group(a, n) {
            Ok(d) => d,
            Err(x) => {
                if let Some(e) = unsafe { ep(list[0]) } {
                    e.last_error = x.to_string();
                }
                return QS_ERR_IO;
            }
        };
        for (i, (p, mut d)) in list.iter().zip(drivers).enumerate() {
            let Some(e) = (unsafe { ep(*p) }) else {
                return QS_ERR_ARG;
            };
            if e.send_many {
                d.set_send_many(true);
            }
            if e.recv_many {
                d.set_recv_many(true);
            }
            e.ep.set_cid_shard(Some(i as u8));
            e.driver = Some(d);
        }
        QS_OK
    })
}

/// Bind one member of a `SO_REUSEPORT` worker group, for callers that create their workers one at
/// a time (a server object or listener per thread). Call with `index` 0, 1, ... `count - 1` in
/// that order, each after the previous returned, with the same `addr`; if member 0 used port 0,
/// pass the port it got (`qs_local_addr`) to the others. Member 0 installs the steering. The
/// endpoint issues connection IDs that carry `index`. Returns `QS_OK`, `QS_ERR_ARG` (index not
/// below count, count over 256, bad address) or `QS_ERR_IO` (also non-Linux).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_bind_reuseport(
    e: *mut QsEndpoint,
    addr: *const c_char,
    index: u32,
    count: u32,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let Some(en) = (unsafe { ep(e) }) else {
            return QS_ERR_ARG;
        };
        if count == 0 || count > 256 || index >= count {
            return QS_ERR_ARG;
        }
        let Some(a) = unsafe { cstr(addr) }.and_then(|s| s.parse::<SocketAddr>().ok()) else {
            return QS_ERR_ARG;
        };
        match Driver::bind_member(a, index as usize, count as usize) {
            Ok(mut d) => {
                if en.send_many {
                    d.set_send_many(true);
                }
                if en.recv_many {
                    d.set_recv_many(true);
                }
                en.ep.set_cid_shard(Some(index as u8));
                en.driver = Some(d);
                QS_OK
            }
            Err(x) => {
                en.last_error = x.to_string();
                QS_ERR_IO
            }
        }
    })
}

/// The bound address as text, e.g. to learn an ephemeral port.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_local_addr(e: *mut QsEndpoint, buf: *mut c_char, cap: usize) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let Some(e) = (unsafe { ep(e) }) else {
            return QS_ERR_ARG;
        };
        match e.driver.as_ref().map(Driver::local_addr) {
            Some(Ok(a)) => put_str(&a.to_string(), buf, cap),
            _ => QS_ERR_STATE,
        }
    })
}

/// Do I/O: wait up to `timeout_ms` (negative: until something happens) for a datagram or the
/// next timer, process what arrived, send what is ready. Then read events with
/// `qs_next_event`. Returns 0, or a negative error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_poll(e: *mut QsEndpoint, timeout_ms: c_int) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let Some(e) = (unsafe { ep(e) }) else {
            return QS_ERR_ARG;
        };
        let Some(mut d) = e.driver.take() else {
            e.last_error = "qs_poll needs qs_bind".into();
            return QS_ERR_STATE;
        };
        // A panic inside the driver must not lose it (and with it the socket): catch it here,
        // put the driver back, and report an internal error.
        let res = catch_unwind(AssertUnwindSafe(|| {
            // Output queued by the application since the last call goes out first.
            let mut res = d.pump(&mut e.ep);
            e.collect();
            // Events already waiting: do not sleep on top of them.
            if res.is_ok() && e.events.is_empty() {
                let mut max = u64::try_from(timeout_ms).ok().map(Duration::from_millis);
                if let Some(t) = e.wt_timeout() {
                    let left = t.as_micros().saturating_sub(d.now().as_micros());
                    let left = Duration::from_micros(left);
                    max = Some(max.map_or(left, |m| m.min(left)));
                }
                if d.wait(&e.ep, max).is_ok() {
                    res = d.pump(&mut e.ep);
                }
            }
            res
        }));
        e.driver = Some(d);
        e.collect();
        e.close_unused_sockets();
        match res {
            Ok(Ok(_)) => QS_OK,
            Ok(Err(x)) => {
                e.last_error = x.to_string();
                QS_ERR_IO
            }
            Err(_) => {
                e.last_error = "internal error in the driver".into();
                QS_ERR_INTERNAL
            }
        }
    })
}

// ---- sans-I/O interface ---------------------------------------------------------------------

/// Hand the endpoint a datagram received from `from` (`"ip:port"`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_input(
    e: *mut QsEndpoint,
    from: *const c_char,
    data: *mut u8,
    len: usize,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let Some(e) = (unsafe { ep(e) }) else {
            return QS_ERR_ARG;
        };
        let Some(a) = unsafe { cstr(from) }.and_then(|s| s.parse::<SocketAddr>().ok()) else {
            return QS_ERR_ARG;
        };
        if data.is_null() || len > isize::MAX as usize {
            return QS_ERR_ARG;
        }
        let buf = unsafe { std::slice::from_raw_parts_mut(data, len) };
        let now = e.now();
        e.ep.handle_datagram(now, a, buf);
        e.collect();
        QS_OK
    })
}

/// Produce the next datagram to send: bytes into `buf`, destination as text into `to`.
/// Returns its length, 0 if there is nothing to send, or a negative error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_output(
    e: *mut QsEndpoint,
    buf: *mut u8,
    cap: usize,
    to: *mut c_char,
    to_cap: usize,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let Some(e) = (unsafe { ep(e) }) else {
            return QS_ERR_ARG;
        };
        if buf.is_null() || cap > isize::MAX as usize {
            return QS_ERR_ARG;
        }
        let out = unsafe { std::slice::from_raw_parts_mut(buf, cap) };
        let now = e.now();
        match e.ep.poll_transmit(now, out) {
            Some((dest, n)) => {
                let r = put_str(&dest.to_string(), to, to_cap);
                if r < 0 {
                    return r;
                }
                n as c_int
            }
            None => 0,
        }
    })
}

/// Milliseconds until `qs_on_timeout` should be called (0 means now), or -1 for never.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_timeout_ms(e: *mut QsEndpoint) -> i64 {
    guard!(-1, {
        let Some(e) = (unsafe { ep(e) }) else {
            return -1;
        };
        let now = e.now();
        let next = e.ep.poll_timeout().into_iter().chain(e.wt_timeout()).min();
        next.map_or(-1, |t| {
            t.as_micros().saturating_sub(now.as_micros()).div_ceil(1000) as i64
        })
    })
}

/// Run the timers that are due.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_on_timeout(e: *mut QsEndpoint) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let Some(e) = (unsafe { ep(e) }) else {
            return QS_ERR_ARG;
        };
        let now = e.now();
        e.ep.handle_timeout(now);
        e.collect();
        QS_OK
    })
}

// ---- connections and events -----------------------------------------------------------------

/// Start a client connection to `addr` (`"ip:port"`), verifying the certificate against
/// `server_name`. Returns the connection id, or 0 on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_connect(
    e: *mut QsEndpoint,
    addr: *const c_char,
    server_name: *const c_char,
) -> u64 {
    guard!(0, {
        let Some(e) = (unsafe { ep(e) }) else {
            return 0;
        };
        let Some(tls) = e.client_tls.clone() else {
            e.last_error = "not a client endpoint".into();
            return 0;
        };
        let Some(a) = unsafe { cstr(addr) }.and_then(|s| s.parse::<SocketAddr>().ok()) else {
            e.last_error = "bad address".into();
            return 0;
        };
        let Some(Ok(name)) =
            unsafe { cstr(server_name) }.map(|s| ServerName::try_from(s.to_string()))
        else {
            e.last_error = "bad server name".into();
            return 0;
        };
        e.connect_to(a, name, tls)
    })
}

impl QsEndpoint {
    /// Start a client connection; its id, or 0 with `last_error` set.
    fn connect_to(
        &mut self,
        addr: SocketAddr,
        name: ServerName<'static>,
        tls: Arc<rustls::ClientConfig>,
    ) -> u64 {
        let now = self.now();
        let label = format!("{name:?}");
        let result = match self.tokens.get(&label).cloned() {
            Some(t) => self.ep.connect_with_token(now, addr, tls, name, t),
            None => self.ep.connect(now, addr, tls, name),
        };
        match result {
            Ok(h) => {
                self.names.insert(h.to_u64() + 1, label);
                h.to_u64() + 1
            }
            Err(x) => {
                self.last_error = x.to_string();
                0
            }
        }
    }
}

/// Next event, if any. Returns 1 and fills `out`, or 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_next_event(e: *mut QsEndpoint, out: *mut QsEvent) -> c_int {
    guard!(0, {
        let Some(e) = (unsafe { ep(e) }) else {
            return 0;
        };
        if out.is_null() {
            return 0;
        }
        e.collect();
        match e.events.pop_front() {
            Some(ev) => {
                unsafe { *out = ev };
                1
            }
            None => 0,
        }
    })
}

/// Close a connection with an application error code and a short reason.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_conn_close(
    e: *mut QsEndpoint,
    conn: u64,
    code: u64,
    reason: *const c_char,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let Some(e) = (unsafe { ep(e) }) else {
            return QS_ERR_ARG;
        };
        let Some(h) = e.handle(conn) else {
            return QS_ERR_NOT_FOUND;
        };
        let now = e.now();
        let why = unsafe { cstr(reason) }.unwrap_or("");
        if let Some(c) = e.ep.connection(h) {
            match e.wt.get_mut(&conn) {
                Some(w) => w.session.close(c, now, code as u32, why),
                None => c.close(now, code, why),
            }
        }
        e.drive_wt(conn);
        QS_OK
    })
}

/// The reason text of a connection that has closed (valid until `qs_conn_release`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_conn_close_reason(
    e: *mut QsEndpoint,
    conn: u64,
    buf: *mut c_char,
    cap: usize,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let Some(e) = (unsafe { ep(e) }) else {
            return QS_ERR_ARG;
        };
        match e.closed.get(&conn) {
            Some(r) => put_str(r, buf, cap),
            None => QS_ERR_NOT_FOUND,
        }
    })
}

/// Forget what is kept about a closed connection.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_conn_release(e: *mut QsEndpoint, conn: u64) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(e) = unsafe { ep(e) } {
            e.closed.remove(&conn);
        }
    }));
}

/// The negotiated application protocol.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_conn_alpn(
    e: *mut QsEndpoint,
    conn: u64,
    buf: *mut c_char,
    cap: usize,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let Some(e) = (unsafe { ep(e) }) else {
            return QS_ERR_ARG;
        };
        let Some(h) = e.handle(conn) else {
            return QS_ERR_NOT_FOUND;
        };
        let alpn =
            e.ep.connection(h)
                .and_then(|c| c.alpn().map(<[u8]>::to_vec));
        match alpn {
            Some(a) => put_str(&String::from_utf8_lossy(&a), buf, cap),
            None => QS_ERR_STATE,
        }
    })
}

/// Fill `out` with the statistics of a connection, up to its `struct_size`.
///
/// # Safety
/// `e` must be a live endpoint and `out` null or writable for its `struct_size` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_conn_get_stats(
    e: *mut QsEndpoint,
    conn: u64,
    out: *mut QsConnInfo,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let Some(e) = (unsafe { ep(e) }) else {
            return QS_ERR_ARG;
        };
        if out.is_null() {
            return QS_ERR_ARG;
        }
        let Some(h) = e.handle(conn) else {
            return QS_ERR_NOT_FOUND;
        };
        let Some(c) = e.ep.connection(h) else {
            return QS_ERR_NOT_FOUND;
        };
        let st = c.stats();
        let info = QsConnInfo {
            struct_size: std::mem::size_of::<QsConnInfo>(),
            established: c32(!c.is_handshaking()),
            rtt_us: c.rtt().as_micros() as u64,
            congestion_window: c.congestion_window(),
            max_datagram_size: c.max_datagram_size() as u64,
            packets_sent: st.packets_sent,
            packets_lost: st.packets_lost,
            key_updates: st.key_updates,
            max_datagram_payload: match e.wt.get(&conn) {
                Some(w) => w.session.max_datagram_payload(c),
                None => c.max_datagram_payload(),
            }
            .map_or(0, |n| n as u64),
            bytes_in_flight: c.bytes_in_flight(),
            pacing_rate: c.pacing_rate_bytes_per_sec().unwrap_or(0),
            send_credit: c.send_credit(),
            peer_max_datagram_frame_size: c.peer_max_datagram_frame_size().unwrap_or(0),
        };
        // A caller built against an older header passes a smaller struct: fill only that much.
        let theirs = unsafe { (*out).struct_size };
        let n = if theirs == 0 {
            std::mem::size_of::<QsConnInfo>()
        } else {
            theirs.min(std::mem::size_of::<QsConnInfo>())
        };
        unsafe {
            std::ptr::copy_nonoverlapping(
                (&info as *const QsConnInfo).cast::<u8>(),
                out.cast::<u8>(),
                n,
            );
        }
        QS_OK
    })
}

fn c32(b: bool) -> c_int {
    c_int::from(b)
}

// ---- streams --------------------------------------------------------------------------------

macro_rules! conn_or {
    ($e:expr, $conn:expr) => {{
        let Some(e) = (unsafe { ep($e) }) else {
            return QS_ERR_ARG as _;
        };
        let Some(h) = e.handle($conn) else {
            return QS_ERR_NOT_FOUND as _;
        };
        (e, h)
    }};
}

/// 1 when no stream of the connection holds send-side work (everything written, every FIN and
/// every reset acknowledged), 0 when some does, or a negative error. Datagrams are not counted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_conn_flushed(e: *mut QsEndpoint, conn: u64) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let Some(e) = (unsafe { ep(e) }) else {
            return QS_ERR_ARG;
        };
        let Some(h) = e.handle(conn) else {
            return QS_ERR_NOT_FOUND;
        };
        match e.ep.connection(h) {
            Some(c) => c_int::from(c.send_flushed()),
            None => QS_ERR_NOT_FOUND,
        }
    })
}

/// The key exchange group the handshake used, as text (`X25519MLKEM768` for the hybrid
/// post-quantum group, `X25519`, `secp256r1`, ...), once the handshake has progressed far enough.
/// Returns the length, or `QS_ERR_STATE` while unknown.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_conn_kx_group(
    e: *mut QsEndpoint,
    conn: u64,
    buf: *mut c_char,
    cap: usize,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let (e, h) = conn_or!(e, conn);
        let Some(name) = e.ep.connection(h).and_then(|c| c.key_exchange_group()) else {
            return QS_ERR_STATE;
        };
        put_str(&name, buf, cap)
    })
}

/// Whether early (0-RTT) data was involved. Client: 1 if the server accepted what was sent
/// early, 0 if nothing was sent early or it was refused (and sent again), -1 while undecided.
/// Server: 1 if any 0-RTT packet was accepted on this connection (that data is replayable).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_conn_early_data(e: *mut QsEndpoint, conn: u64) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let (e, h) = conn_or!(e, conn);
        let Some(c) = e.ep.connection(h) else {
            return QS_ERR_NOT_FOUND;
        };
        if c.is_server() {
            return c_int::from(c.early_packets_received() > 0);
        }
        match c.early_data_accepted() {
            Some(true) => 1,
            Some(false) => 0,
            None if c.can_send_early_data() => -1,
            None => 0,
        }
    })
}

/// Open a stream (`bidi` non-zero for bidirectional). Returns 0 and the id in `*stream`, or
/// `QS_ERR_AGAIN` if the peer's stream limit is reached.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_stream_open(
    e: *mut QsEndpoint,
    conn: u64,
    bidi: c_int,
    stream: *mut u64,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let (e, h) = conn_or!(e, conn);
        if stream.is_null() {
            return QS_ERR_ARG;
        }
        let dir = if bidi != 0 { Dir::Bi } else { Dir::Uni };
        let opened = e.ep.connection(h).and_then(|c| match e.wt.get_mut(&conn) {
            Some(w) => w.session.open_stream(c, dir),
            None => c.open_stream(dir),
        });
        match opened {
            Some(id) => {
                unsafe { *stream = id };
                QS_OK
            }
            None => QS_ERR_AGAIN,
        }
    })
}

mod paths;
mod wt;

pub use paths::*;
pub use wt::{qs_wt_accept, qs_wt_draft, qs_wt_get, qs_wt_reject};

/// Queue bytes. Returns how many were accepted (possibly fewer than `len`, or 0 when the
/// stream is flow-control blocked: wait for the next poll), or a negative error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_stream_write(
    e: *mut QsEndpoint,
    conn: u64,
    stream: u64,
    data: *const u8,
    len: usize,
) -> i64 {
    guard!(i64::from(QS_ERR_INTERNAL), {
        let (e, h) = conn_or!(e, conn);
        if (data.is_null() && len > 0) || len > isize::MAX as usize {
            return i64::from(QS_ERR_ARG);
        }
        let buf = if len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(data, len) }
        };
        let res = e.ep.connection(h).map(|c| match e.wt.get_mut(&conn) {
            Some(w) => w.session.stream_write(c, stream, buf),
            None => c.stream_write(stream, buf),
        });
        match res {
            Some(Ok(n)) => n as i64,
            Some(Err(x)) => i64::from(stream_err(x)),
            None => i64::from(QS_ERR_NOT_FOUND),
        }
    })
}

// ---- shared buffers -------------------------------------------------------------------------

/// An immutable byte buffer that many streams can send without copying it per stream. Opaque.
pub struct QsBuf(pub SharedBytes);

/// Called once, when the last reference to a wrapped buffer goes.
pub type QsReleaseFn = unsafe extern "C" fn(ctx: *mut c_void, data: *const u8, len: usize);

/// Memory the caller owns, handed back through `release`.
struct Foreign {
    data: *const u8,
    len: usize,
    release: Option<QsReleaseFn>,
    ctx: *mut c_void,
}

// SAFETY: the C contract of `qs_buf_wrap`: the bytes are immutable until `release` runs, and
// `release` may be called from whichever thread drops the last reference.
unsafe impl Send for Foreign {}
unsafe impl Sync for Foreign {}

impl AsRef<[u8]> for Foreign {
    fn as_ref(&self) -> &[u8] {
        if self.len == 0 {
            &[]
        } else {
            // SAFETY: the caller of `qs_buf_wrap` keeps `len` bytes at `data` valid and
            // unchanged until `release`.
            unsafe { std::slice::from_raw_parts(self.data, self.len) }
        }
    }
}

impl Drop for Foreign {
    fn drop(&mut self) {
        if let Some(f) = self.release {
            // SAFETY: the function and context the caller registered, called exactly once.
            unsafe { f(self.ctx, self.data, self.len) };
        }
    }
}

/// A shared buffer holding a copy of `len` bytes at `data`. Null if `data` is null with `len`
/// above 0, or `len` is absurd. Free with `qs_buf_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_buf_new(data: *const u8, len: usize) -> *mut QsBuf {
    guard!(std::ptr::null_mut(), {
        if (data.is_null() && len > 0) || len > isize::MAX as usize {
            return std::ptr::null_mut();
        }
        let v = if len == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(data, len) }.to_vec()
        };
        Box::into_raw(Box::new(QsBuf(Arc::new(v))))
    })
}

/// A shared buffer over the caller's own bytes, without copying. They must stay valid and
/// unchanged until `release(ctx, data, len)` runs: that happens once, after `qs_buf_free` and
/// after every stream that was given the buffer has had its bytes acknowledged (or was reset, or
/// its connection went away). `release` runs on the thread that drops the last reference (inside
/// `qs_buf_free`, `qs_poll`, a stream call or `qs_endpoint_free`) and must not call back into an
/// endpoint. Null (and `release` is not called) for a null `data` with `len` above 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_buf_wrap(
    data: *const u8,
    len: usize,
    release: Option<QsReleaseFn>,
    ctx: *mut c_void,
) -> *mut QsBuf {
    guard!(std::ptr::null_mut(), {
        if (data.is_null() && len > 0) || len > isize::MAX as usize {
            return std::ptr::null_mut();
        }
        Box::into_raw(Box::new(QsBuf(Arc::new(Foreign {
            data,
            len,
            release,
            ctx,
        }))))
    })
}

/// Drop the caller's reference. Streams that were given the buffer keep theirs. Null is fine.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_buf_free(buf: *mut QsBuf) {
    guard!((), {
        if !buf.is_null() {
            // SAFETY: a pointer from qs_buf_new or qs_buf_wrap, freed once by contract.
            drop(unsafe { Box::from_raw(buf) });
        }
    })
}

/// Length in bytes; 0 for null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_buf_len(buf: *const QsBuf) -> usize {
    guard!(0, {
        // SAFETY: null or a live buffer by contract.
        unsafe { buf.as_ref() }.map_or(0, |b| (*b.0).as_ref().len())
    })
}

/// Like `qs_stream_write` for `len` bytes at `offset` of a shared buffer, without copying them.
/// Returns how many were accepted (from `offset`; 0 when the stream's buffer is full), or a
/// negative error. `len` is clamped to the buffer's end. The caller keeps its reference.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_stream_write_shared(
    e: *mut QsEndpoint,
    conn: u64,
    stream: u64,
    buf: *const QsBuf,
    offset: usize,
    len: usize,
) -> i64 {
    guard!(i64::from(QS_ERR_INTERNAL), {
        let (e, h) = conn_or!(e, conn);
        // SAFETY: null or a live buffer by contract.
        let Some(b) = (unsafe { buf.as_ref() }) else {
            return i64::from(QS_ERR_ARG);
        };
        let end = offset.saturating_add(len);
        let res = e.ep.connection(h).map(|c| match e.wt.get_mut(&conn) {
            Some(w) => w.session.stream_write_shared(c, stream, &b.0, offset, end),
            None => c.stream_write_shared(stream, &b.0, offset, end),
        });
        match res {
            Some(Ok(n)) => n as i64,
            Some(Err(x)) => i64::from(stream_err(x)),
            None => i64::from(QS_ERR_NOT_FOUND),
        }
    })
}

/// Set a stream's send priority key: lower keys are sent first, equal keys take turns. A new
/// stream starts at 0x80000000.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_stream_set_priority(
    e: *mut QsEndpoint,
    conn: u64,
    stream: u64,
    key: u32,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let (e, h) = conn_or!(e, conn);
        let res = e.ep.connection(h).map(|c| match e.wt.get_mut(&conn) {
            Some(w) => w.session.stream_set_priority(c, stream, key),
            None => c.stream_set_priority(stream, key),
        });
        match res {
            Some(Ok(())) => QS_OK,
            Some(Err(x)) => stream_err(x),
            None => QS_ERR_NOT_FOUND,
        }
    })
}

/// Finish the send side of a stream (FIN).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_stream_finish(e: *mut QsEndpoint, conn: u64, stream: u64) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let (e, h) = conn_or!(e, conn);
        let res = e.ep.connection(h).map(|c| match e.wt.get_mut(&conn) {
            Some(w) => w.session.stream_finish(c, stream),
            None => c.stream_finish(stream),
        });
        match res {
            Some(Ok(())) => QS_OK,
            Some(Err(x)) => stream_err(x),
            None => QS_ERR_NOT_FOUND,
        }
    })
}

/// Abandon the send side with an application error code (RESET_STREAM).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_stream_reset(
    e: *mut QsEndpoint,
    conn: u64,
    stream: u64,
    code: u64,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let (e, h) = conn_or!(e, conn);
        let res = e.ep.connection(h).map(|c| match e.wt.get_mut(&conn) {
            Some(w) => w.session.stream_reset(c, stream, code as u32),
            None => c.stream_reset(stream, code),
        });
        match res {
            Some(Ok(())) => QS_OK,
            Some(Err(x)) => stream_err(x),
            None => QS_ERR_NOT_FOUND,
        }
    })
}

/// Reliable reset (RESET_STREAM_AT): abandon the send side with `code`, but still deliver the first
/// `reliable_size` bytes written so far. `QS_ERR_STATE` (nothing done) when the peer did not offer
/// the extension: use `qs_stream_reset` then. `reliable_size` 0 is a plain reset; more than has
/// been written is `QS_ERR_ARG`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_stream_reset_at(
    e: *mut QsEndpoint,
    conn: u64,
    stream: u64,
    code: u64,
    reliable_size: u64,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let (e, h) = conn_or!(e, conn);
        let res = e.ep.connection(h).map(|c| match e.wt.get_mut(&conn) {
            Some(w) => w
                .session
                .stream_reset_at(c, stream, code as u32, reliable_size),
            None => c.stream_reset_at(stream, code, reliable_size),
        });
        match res {
            Some(Ok(true)) => QS_OK,
            Some(Ok(false)) => QS_ERR_STATE,
            Some(Err(quicst_proto::StreamError::Unknown)) => QS_ERR_ARG,
            Some(Err(x)) => stream_err(x),
            None => QS_ERR_NOT_FOUND,
        }
    })
}

/// Ask the peer to stop sending on a stream (STOP_SENDING).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_stream_stop_sending(
    e: *mut QsEndpoint,
    conn: u64,
    stream: u64,
    code: u64,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let (e, h) = conn_or!(e, conn);
        let res = e.ep.connection(h).map(|c| match e.wt.get_mut(&conn) {
            Some(w) => w.session.stream_stop_sending(c, stream, code as u32),
            None => c.stream_stop_sending(stream, code),
        });
        match res {
            Some(Ok(())) => QS_OK,
            Some(Err(x)) => stream_err(x),
            None => QS_ERR_NOT_FOUND,
        }
    })
}

/// Read bytes in order. Returns the count (0 if nothing is readable now) and sets `*fin` to 1
/// when the stream has ended. A reset stream returns `QS_ERR_RESET`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_stream_read(
    e: *mut QsEndpoint,
    conn: u64,
    stream: u64,
    buf: *mut u8,
    cap: usize,
    fin: *mut c_int,
) -> i64 {
    guard!(i64::from(QS_ERR_INTERNAL), {
        let (e, h) = conn_or!(e, conn);
        if (buf.is_null() && cap > 0) || cap > isize::MAX as usize {
            return i64::from(QS_ERR_ARG);
        }
        let out = if cap == 0 {
            &mut [][..]
        } else {
            unsafe { std::slice::from_raw_parts_mut(buf, cap) }
        };
        let res = e.ep.connection(h).map(|c| match e.wt.get_mut(&conn) {
            Some(w) => w.session.stream_read(c, stream, out),
            None => c.stream_read(stream, out),
        });
        match res {
            Some(Ok((n, f))) => {
                if !fin.is_null() {
                    unsafe { *fin = c32(f) };
                }
                n as i64
            }
            Some(Err(x)) => i64::from(stream_err(x)),
            None => i64::from(QS_ERR_NOT_FOUND),
        }
    })
}

// ---- datagrams ------------------------------------------------------------------------------

/// Send an unreliable datagram. `QS_ERR_ARG` if it is too big or the peer does not take them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_datagram_send(
    e: *mut QsEndpoint,
    conn: u64,
    data: *const u8,
    len: usize,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let (e, h) = conn_or!(e, conn);
        if (data.is_null() && len > 0) || len > isize::MAX as usize {
            return QS_ERR_ARG;
        }
        let v = if len == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(data, len) }.to_vec()
        };
        let res = e.ep.connection(h).map(|c| match e.wt.get_mut(&conn) {
            Some(w) => w.session.send_datagram(c, &v),
            None => c.send_datagram(v),
        });
        match res {
            Some(true) => QS_OK,
            Some(false) => QS_ERR_ARG,
            None => QS_ERR_NOT_FOUND,
        }
    })
}

/// Receive a datagram: its length, or `QS_ERR_AGAIN` if none is waiting, or `QS_ERR_TOO_SMALL`
/// (the datagram is dropped).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_datagram_recv(
    e: *mut QsEndpoint,
    conn: u64,
    buf: *mut u8,
    cap: usize,
) -> i64 {
    guard!(i64::from(QS_ERR_INTERNAL), {
        let (e, h) = conn_or!(e, conn);
        let got = e.ep.connection(h).and_then(|c| match e.wt.get_mut(&conn) {
            Some(w) => w.session.recv_datagram(),
            None => c.recv_datagram(),
        });
        match got {
            Some(d) if d.len() <= cap && !buf.is_null() => {
                unsafe { std::ptr::copy_nonoverlapping(d.as_ptr(), buf, d.len()) };
                d.len() as i64
            }
            Some(_) => i64::from(QS_ERR_TOO_SMALL),
            None => i64::from(QS_ERR_AGAIN),
        }
    })
}

/// The peer's address as "ip:port" (the address packets last came from).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_conn_peer_addr(
    e: *mut QsEndpoint,
    conn: u64,
    buf: *mut c_char,
    cap: usize,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let (e, h) = conn_or!(e, conn);
        match e.ep.connection(h).and_then(|c| c.peer_addr()) {
            Some(a) => put_str(&a.to_string(), buf, cap),
            None => QS_ERR_STATE,
        }
    })
}

/// Ping this connection after `ms` without hearing from the peer; 0 turns keepalive off.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_conn_set_keep_alive(e: *mut QsEndpoint, conn: u64, ms: u32) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let (e, h) = conn_or!(e, conn);
        if let Some(c) = e.ep.connection(h) {
            c.set_keep_alive(Duration::from_millis(u64::from(ms)));
        }
        QS_OK
    })
}

/// Use a fixed 32-byte secret for stateless reset tokens (shared by a pool of servers, or kept
/// across restarts), so a reset from any of them is valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_endpoint_set_secret(e: *mut QsEndpoint, secret: *const u8) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let Some(e) = (unsafe { ep(e) }) else {
            return QS_ERR_ARG;
        };
        if secret.is_null() {
            return QS_ERR_ARG;
        }
        let mut k = [0u8; 32];
        unsafe { std::ptr::copy_nonoverlapping(secret, k.as_mut_ptr(), 32) };
        e.ep.set_secret(k);
        QS_OK
    })
}

/// Server: load a new certificate chain and key for connections accepted from now on. On error
/// the old ones stay in use.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_endpoint_reload_certs(
    e: *mut QsEndpoint,
    cert_path: *const c_char,
    key_path: *const c_char,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let Some(e) = (unsafe { ep(e) }) else {
            return QS_ERR_ARG;
        };
        let (Some(cert), Some(key)) = (unsafe { cstr(cert_path) }, unsafe { cstr(key_path) })
        else {
            return QS_ERR_ARG;
        };
        match server_config(
            cert,
            key,
            e.alpns.clone(),
            e.early_data,
            e.ticket_key.as_ref().map(|k| &k[..]),
        ) {
            Ok(tls) => {
                e.ep.set_server_tls(tls);
                QS_OK
            }
            Err(m) => {
                e.last_error = m;
                QS_ERR_TLS
            }
        }
    })
}

/// Library version as "major.minor.patch".
#[unsafe(no_mangle)]
pub extern "C" fn qs_version() -> *const c_char {
    // The workspace version, so a release changes it in one place.
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

// ---- cross-thread wake ----------------------------------------------------------------------

/// Lets another thread cut a `qs_poll` wait short. Unlike every other object here it may be
/// used from any thread while the endpoint is busy.
pub struct QsWaker(quicst_udp::Waker);

/// A waker for the endpoint's driver (after `qs_bind`); null if there is none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_waker_new(e: *mut QsEndpoint) -> *mut QsWaker {
    guard!(std::ptr::null_mut(), {
        match unsafe { ep(e) }.and_then(|e| e.driver.as_ref()) {
            Some(d) => Box::into_raw(Box::new(QsWaker(d.waker()))),
            None => std::ptr::null_mut(),
        }
    })
}

/// Make the current or next `qs_poll` return promptly. Thread safe.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_waker_wake(w: *const QsWaker) {
    guard!((), {
        if let Some(w) = unsafe { w.as_ref() } {
            w.0.wake();
        }
    })
}

/// Free a waker.
///
/// # Safety
/// `w` must be null or a pointer from `qs_waker_new` that was not freed before.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_waker_free(w: *mut QsWaker) {
    guard!((), {
        if !w.is_null() {
            drop(unsafe { Box::from_raw(w) });
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::server::ProducesTickets;

    /// Computed independently (ChaCha20-Poly1305, 12-byte nonce then ciphertext and tag): tickets
    /// must survive a move to another crypto library when nodes share the key.
    #[test]
    fn a_ticket_sealed_elsewhere_with_the_same_key_opens() {
        let hex = "000102030405060708090a0b3da2c496d87f51a570b9f3406fe83a36e1cd46b371cd411f3baff4670aaedcb2a3cfc5a0b5df46cb";
        let sealed: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let t = KeyedTicketer::new(&[0x22; 32]).unwrap();
        assert_eq!(
            t.decrypt(&sealed).as_deref(),
            Some(&b"ticket from a ring build"[..])
        );
    }
}
