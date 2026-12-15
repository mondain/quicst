//! One WebTransport session on one QUIC connection whose ALPN is `h3`.
//!
//! The session is fed the connection's events and is then asked for its own. Call
//! [`Session::drive`] after each batch of events and whenever [`Session::poll_timeout`] passes.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Duration;

use quicst_proto::{Connection, Dir, Event, Instant, SharedBytes, StreamError};
use quicst_wire::VarInt;

use crate::code::*;
use crate::wire::{get_varint, put_varint};
use crate::{Capsule, Draft, H3Error, Request, Response, Settings};

const STREAM_CONTROL: u64 = 0x00;
const STREAM_QPACK_ENCODER: u64 = 0x02;
const STREAM_QPACK_DECODER: u64 = 0x03;
const STREAM_WT_UNI: u64 = 0x54;
const FRAME_WT_BIDI: u64 = 0x41;
const FRAME_DATA: u64 = 0x00;
const FRAME_HEADERS: u64 = 0x01;
const FRAME_CANCEL_PUSH: u64 = 0x03;
const FRAME_SETTINGS: u64 = 0x04;
const FRAME_PUSH_PROMISE: u64 = 0x05;
const H3_STREAM_CREATION_ERROR: u64 = 0x103;
/// Largest SETTINGS or HEADERS payload we buffer.
const MAX_FRAME: u64 = 16 * 1024;
const H3_DATAGRAM_ERROR: u64 = 0x33;
/// What we keep for a session the application has not accepted yet.
const MAX_HELD_STREAMS: usize = 16;
const MAX_HELD_DATAGRAMS: usize = 32;
const MAX_HELD_DATAGRAM_BYTES: usize = 64 * 1024;
/// Datagrams waiting for the application.
const MAX_DATAGRAMS: usize = 1024;
const MAX_DATAGRAM_BYTES: usize = 1 << 20;

/// What a client asks for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConnectRequest {
    /// Host and port of the server.
    pub authority: String,
    /// Path of the session.
    pub path: String,
    /// The `Origin` header to send, if any.
    pub origin: Option<String>,
    /// Application protocols to offer, most wanted first.
    pub protocols: Vec<String>,
}

/// Things the application should react to.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum WtEvent {
    /// Server: a session request waits for [`Session::accept`] or [`Session::reject`].
    Requested,
    /// The session is open.
    Established,
    /// The peer opened a stream of the session.
    StreamOpened(u64),
    /// Data or the end of a stream is readable.
    StreamReadable(u64),
    /// The peer reset a stream, with an application code.
    StreamReset(u64, u32),
    /// The peer asked us to stop sending on a stream, with an application code.
    StreamStopped(u64, u32),
    /// Everything sent on a stream, and its end, was acknowledged.
    StreamCommitted(u64),
    /// A stream is finished in both directions and forgotten.
    StreamClosed(u64),
    /// A stream's send queue emptied.
    StreamDrained(u64),
    /// A datagram can be taken with [`Session::recv_datagram`].
    DatagramReceived,
    /// The session is over. `app`: `code` is the application's close code.
    Closed {
        /// The close code: the application's if `app`, otherwise an HTTP/3 or QUIC connection
        /// error code cut to 32 bits.
        code: u32,
        /// The reason, for logs.
        reason: String,
        /// Whether `code` is the application's own close code.
        app: bool,
        /// Whether the peer ended the session.
        remote: bool,
    },
}

/// Why a call on a session failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WtError {
    /// The session is not in a state that allows the call.
    State,
    /// The protocol was not among those offered.
    Protocol,
    /// The underlying QUIC stream refused it.
    Stream(StreamError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// No request yet.
    Opening,
    /// Server: waiting for the application. Client: CONNECT sent.
    Requested,
    Established,
    /// Over, or about to be: nothing more for the application.
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A peer stream whose first bytes have not said what it is.
    Typing,
    Control,
    QpackEncoder,
    QpackDecoder,
    /// Server: a client bidirectional stream carrying HTTP frames.
    Request,
    /// The CONNECT stream of the session.
    Connect,
    /// Not for us: read and discard.
    Ignored,
    /// A stream of the session, the application's.
    App,
    /// A stream of a session the application has not accepted yet: left unread.
    Held,
}

#[derive(Debug)]
struct Rec {
    kind: Kind,
    /// Bytes read and not yet parsed.
    buf: Vec<u8>,
    /// Bytes of a frame we skip that have not arrived.
    skip: u64,
    /// Bytes of a DATA frame on the CONNECT stream that have not arrived.
    data: u64,
    /// Bytes of our WebTransport prefix, on a stream we opened.
    prefix: u64,
}

impl Rec {
    fn new(kind: Kind) -> Self {
        Self {
            kind,
            buf: Vec::new(),
            skip: 0,
            data: 0,
            prefix: 0,
        }
    }
}

/// A bounded queue of datagram payloads; what does not fit is dropped.
#[derive(Debug, Default)]
struct Datagrams {
    queue: VecDeque<Vec<u8>>,
    bytes: usize,
}

impl Datagrams {
    fn push(&mut self, d: Vec<u8>, max: usize, max_bytes: usize) -> bool {
        if self.queue.len() >= max || self.bytes + d.len() > max_bytes {
            return false;
        }
        self.bytes += d.len();
        self.queue.push_back(d);
        true
    }

    fn pop(&mut self) -> Option<Vec<u8>> {
        let d = self.queue.pop_front()?;
        self.bytes -= d.len();
        Some(d)
    }
}

/// One WebTransport session over one QUIC connection, server or client. It does no I/O: the
/// caller passes it the connection and the connection's events.
pub struct Session {
    server: bool,
    want: Option<ConnectRequest>,
    local: Settings,
    peer: Option<Settings>,
    phase: Phase,
    started: bool,
    connected: bool,
    control_out: Option<u64>,
    /// The CONNECT stream, which names the session.
    session_id: Option<u64>,
    request: Option<Request>,
    /// Server: a request that arrived before the client's SETTINGS.
    early_request: Option<Vec<u8>>,
    draft: Option<Draft>,
    protocol: Option<String>,
    streams: HashMap<u64, Rec>,
    /// Streams the engine reports closed, forgotten on the next [`Session::drive`]: it
    /// reports "closed" before the reset that closed a stream.
    closed: Vec<u64>,
    /// Peer streams whose FIN came with the prefix: the engine has forgotten them.
    ended: HashSet<u64>,
    datagrams: Datagrams,
    held_datagrams: Datagrams,
    events: VecDeque<WtEvent>,
    /// Capsule bytes taken out of the CONNECT stream's DATA frames and not yet parsed.
    capsules: Vec<u8>,
    /// The peer sent its close capsule: nothing may follow it.
    peer_closed: bool,
    /// We ended the session, so we close the connection as soon as our last bytes are acked.
    ours_to_close: bool,
    /// The session is over and the connection is to be closed once our last bytes are out.
    linger: bool,
    close_at: Option<Instant>,
}

impl Session {
    /// A server session, waiting for a request.
    pub fn server() -> Self {
        Self::new(true, None, Settings::server())
    }

    /// A client session that sends `req` once the connection is up.
    pub fn client(req: ConnectRequest) -> Self {
        Self::new(false, Some(req), Settings::client())
    }

    fn new(server: bool, want: Option<ConnectRequest>, local: Settings) -> Self {
        Self {
            server,
            want,
            local,
            peer: None,
            phase: Phase::Opening,
            started: false,
            connected: false,
            control_out: None,
            session_id: None,
            request: None,
            early_request: None,
            draft: None,
            protocol: None,
            streams: HashMap::new(),
            closed: Vec::new(),
            ended: HashSet::new(),
            datagrams: Datagrams::default(),
            held_datagrams: Datagrams::default(),
            events: VecDeque::new(),
            capsules: Vec::new(),
            peer_closed: false,
            ours_to_close: false,
            linger: false,
            close_at: None,
        }
    }

    /// The next thing the application should react to.
    pub fn poll_event(&mut self) -> Option<WtEvent> {
        self.events.pop_front()
    }

    /// Server: the client's request, once it has arrived.
    pub fn request(&self) -> Option<&Request> {
        self.request.as_ref()
    }

    /// The draft in use, once negotiated.
    pub fn draft(&self) -> Option<Draft> {
        self.draft
    }

    /// The application protocol in use, if any.
    pub fn protocol(&self) -> Option<&str> {
        self.protocol.as_deref()
    }

    /// Server: accept the request, choosing one of the offered protocols or none.
    pub fn accept(&mut self, conn: &mut Connection, protocol: Option<&str>) -> Result<(), WtError> {
        let (id, request) = self.pending_request()?;
        if let Some(p) = protocol
            && !request.protocols.iter().any(|o| o == p)
        {
            return Err(WtError::Protocol);
        }
        let response = Response {
            status: 200,
            protocol: protocol.map(str::to_string),
            d02: self.draft == Some(Draft::D02),
        };
        let mut b = Vec::new();
        response.encode(&mut b);
        self.protocol = response.protocol;
        send(conn, id, &b, false);
        self.established();
        Ok(())
    }

    /// End the session with an application code and reason (cut to 1024 bytes). The
    /// connection closes once the peer has it, or after a deadline.
    pub fn close(&mut self, conn: &mut Connection, now: Instant, code: u32, reason: &str) {
        match (self.phase, self.session_id) {
            (Phase::Closed, _) => {}
            (Phase::Established, Some(id)) => {
                let mut capsule = Vec::new();
                Capsule::Close {
                    code,
                    reason: reason.to_string(),
                }
                .encode(&mut capsule);
                let mut frame = Vec::new();
                put_varint(&mut frame, FRAME_DATA);
                put_varint(&mut frame, capsule.len() as u64);
                frame.extend_from_slice(&capsule);
                send(conn, id, &frame, false);
                self.ours_to_close = true;
                self.close_at = Some(now + linger_time(conn));
                self.terminate(conn, code, reason.to_string(), true, false);
            }
            // No session yet: there is nothing to say it on.
            _ => {
                self.over(code, reason.to_string(), true, false);
                conn.close(now, H3_NO_ERROR, reason);
            }
        }
    }

    /// The session is over while the connection is still up.
    fn terminate(
        &mut self,
        conn: &mut Connection,
        code: u32,
        reason: String,
        app: bool,
        remote: bool,
    ) {
        if self.phase == Phase::Closed {
            return;
        }
        self.over(code, reason, app, remote);
        let gone: Vec<u64> = self
            .streams
            .iter()
            .filter(|(_, r)| matches!(r.kind, Kind::App | Kind::Held))
            .map(|(id, _)| *id)
            .collect();
        for id in gone {
            let _ = conn.stream_stop_sending(id, WT_SESSION_GONE);
            let _ = conn.stream_reset(id, WT_SESSION_GONE);
            self.streams.remove(&id);
        }
        self.ended.clear();
        self.datagrams = Datagrams::default();
        self.held_datagrams = Datagrams::default();
        if let Some(id) = self.session_id {
            let _ = conn.stream_finish(id);
        }
        self.linger = true;
    }

    /// Server: refuse the request with an HTTP status. The connection closes once the response
    /// is out (on a later [`Session::drive`]).
    pub fn reject(&mut self, conn: &mut Connection, status: u16) -> Result<(), WtError> {
        let (id, _) = self.pending_request()?;
        if !(300..600).contains(&status) {
            return Err(WtError::Protocol);
        }
        let mut b = Vec::new();
        Response {
            status,
            protocol: None,
            d02: false,
        }
        .encode(&mut b);
        self.phase = Phase::Closed;
        self.linger = true;
        self.ours_to_close = true;
        send(conn, id, &b, true);
        let _ = conn.stream_stop_sending(id, H3_NO_ERROR);
        for id in self.held() {
            self.refuse(conn, id, WT_SESSION_GONE);
        }
        self.held_datagrams = Datagrams::default();
        Ok(())
    }

    fn pending_request(&self) -> Result<(u64, &Request), WtError> {
        match (self.server, self.phase, self.session_id, &self.request) {
            (true, Phase::Requested, Some(id), Some(r)) => Ok((id, r)),
            _ => Err(WtError::State),
        }
    }

    // ---- the application's streams and datagrams ----------------------------------------------

    /// Open a stream of the session; `None` before it is established or without stream credit.
    pub fn open_stream(&mut self, conn: &mut Connection, dir: Dir) -> Option<u64> {
        if self.phase != Phase::Established {
            return None;
        }
        let session = self.session_id?;
        let id = conn.open_stream(dir)?;
        let mut prefix = Vec::with_capacity(16);
        let signal = if dir == Dir::Bi {
            FRAME_WT_BIDI
        } else {
            STREAM_WT_UNI
        };
        put_varint(&mut prefix, signal);
        put_varint(&mut prefix, session);
        send(conn, id, &prefix, false);
        let mut rec = Rec::new(Kind::App);
        rec.prefix = prefix.len() as u64;
        self.streams.insert(id, rec);
        Some(id)
    }

    fn app(&self, id: u64) -> Result<&Rec, StreamError> {
        self.streams
            .get(&id)
            .filter(|r| r.kind == Kind::App)
            .ok_or(StreamError::Unknown)
    }

    /// Read from a stream into `out`: the bytes read, and whether the stream ended.
    pub fn stream_read(
        &mut self,
        conn: &mut Connection,
        id: u64,
        out: &mut [u8],
    ) -> Result<(usize, bool), StreamError> {
        if self.ended.remove(&id) {
            return Ok((0, true));
        }
        self.app(id)?;
        conn.stream_read(id, out)
    }

    /// Write to a stream; returns how much was taken.
    pub fn stream_write(
        &mut self,
        conn: &mut Connection,
        id: u64,
        data: &[u8],
    ) -> Result<usize, StreamError> {
        self.app(id)?;
        conn.stream_write(id, data)
    }

    /// Write part of a shared buffer without copying it; returns how much was taken.
    pub fn stream_write_shared(
        &mut self,
        conn: &mut Connection,
        id: u64,
        buf: &SharedBytes,
        start: usize,
        end: usize,
    ) -> Result<usize, StreamError> {
        self.app(id)?;
        conn.stream_write_shared(id, buf, start, end)
    }

    /// Set the send priority of a stream: lower keys are sent first.
    pub fn stream_set_priority(
        &mut self,
        conn: &mut Connection,
        id: u64,
        key: u32,
    ) -> Result<(), StreamError> {
        self.app(id)?;
        conn.stream_set_priority(id, key)
    }

    /// End the send side of a stream.
    pub fn stream_finish(&mut self, conn: &mut Connection, id: u64) -> Result<(), StreamError> {
        self.app(id)?;
        conn.stream_finish(id)
    }

    /// Reset with an application error code. With drafts 16 and 17 our prefix is still
    /// delivered, so the peer can tell which session the stream belonged to.
    pub fn stream_reset(
        &mut self,
        conn: &mut Connection,
        id: u64,
        code: u32,
    ) -> Result<(), StreamError> {
        let prefix = self.app(id)?.prefix;
        let draft = self.draft.ok_or(StreamError::Unknown)?;
        let code = app_to_h3(draft, code);
        if draft != Draft::D02 && prefix > 0 && conn.stream_reset_at(id, code, prefix)? {
            return Ok(());
        }
        conn.stream_reset(id, code)
    }

    /// Reset, but still deliver the first `reliable` application bytes written so far.
    /// `Ok(false)` (nothing done) when the peer does not take reliable resets.
    pub fn stream_reset_at(
        &mut self,
        conn: &mut Connection,
        id: u64,
        code: u32,
        reliable: u64,
    ) -> Result<bool, StreamError> {
        let prefix = self.app(id)?.prefix;
        let draft = self.draft.ok_or(StreamError::Unknown)?;
        conn.stream_reset_at(id, app_to_h3(draft, code), prefix.saturating_add(reliable))
    }

    /// Ask the peer to stop sending on a stream, with application code `code`.
    pub fn stream_stop_sending(
        &mut self,
        conn: &mut Connection,
        id: u64,
        code: u32,
    ) -> Result<(), StreamError> {
        self.app(id)?;
        let draft = self.draft.ok_or(StreamError::Unknown)?;
        conn.stream_stop_sending(id, app_to_h3(draft, code))
    }

    /// Stream records held, the session's own included.
    pub fn tracked_streams(&self) -> usize {
        self.streams.len()
    }

    /// Send an unreliable datagram; false if it cannot be sent now.
    pub fn send_datagram(&mut self, conn: &mut Connection, data: &[u8]) -> bool {
        let (Phase::Established, Some(session)) = (self.phase, self.session_id) else {
            return false;
        };
        if self
            .max_datagram_payload(conn)
            .is_none_or(|max| data.len() > max)
        {
            return false;
        }
        let mut d = Vec::with_capacity(data.len() + 8);
        put_varint(&mut d, session / 4);
        d.extend_from_slice(data);
        conn.send_datagram(d)
    }

    /// The next received datagram, oldest first.
    pub fn recv_datagram(&mut self) -> Option<Vec<u8>> {
        self.datagrams.pop()
    }

    /// The largest payload [`Session::send_datagram`] takes now.
    pub fn max_datagram_payload(&self, conn: &Connection) -> Option<usize> {
        let id_len = VarInt::new(self.session_id? / 4)?.size();
        conn.max_datagram_payload()?.checked_sub(id_len)
    }

    /// Feed the session an event of its connection.
    pub fn on_event(&mut self, conn: &mut Connection, now: Instant, ev: Event) {
        let result = match ev {
            Event::Connected => {
                self.connected = true;
                self.start(conn);
                Ok(())
            }
            Event::StreamOpened(id) => {
                self.streams.insert(id, Rec::new(Kind::Typing));
                Ok(())
            }
            Event::StreamReadable(id) => self.read(conn, now, id),
            Event::StreamReset(id, code) => self.on_reset(conn, id, code),
            Event::StreamStopped(id, code) => self.on_stopped(conn, id, code),
            Event::StreamClosed(id) => {
                self.closed.push(id);
                Ok(())
            }
            Event::StreamCommitted(id) => {
                if self.linger && self.ours_to_close && Some(id) == self.session_id {
                    self.close_at = Some(now);
                }
                if self.is_app(id) {
                    self.events.push_back(WtEvent::StreamCommitted(id));
                }
                Ok(())
            }
            Event::Closed(r) => {
                if self.phase != Phase::Closed {
                    // A connection-level code is HTTP/3's or QUIC's, not the application's.
                    let code = match (r.app, r.code) {
                        (true, H3_NO_ERROR) => 0,
                        (_, code) => code as u32,
                    };
                    self.over(code, r.reason, false, r.remote);
                }
                self.linger = false;
                self.close_at = None;
                Ok(())
            }
            Event::StreamDrained(id) => {
                if self.is_app(id) {
                    self.events.push_back(WtEvent::StreamDrained(id));
                }
                Ok(())
            }
            Event::DatagramReceived => self.on_datagrams(conn),
            // An event added to the engine later means nothing to the session yet.
            _ => Ok(()),
        };
        if let Err(e) = result {
            self.fail(conn, now, e);
        }
    }

    /// Open what is waiting for stream credit and act on deadlines.
    pub fn drive(&mut self, conn: &mut Connection, now: Instant) {
        if self.connected {
            self.start(conn);
        }
        for id in std::mem::take(&mut self.closed) {
            if self
                .streams
                .remove(&id)
                .is_some_and(|r| r.kind == Kind::App)
            {
                self.events.push_back(WtEvent::StreamClosed(id));
            }
        }
        if let Err(e) = self.client_connect(conn) {
            self.fail(conn, now, e);
        }
        if self.linger {
            let at = *self.close_at.get_or_insert(now + linger_time(conn));
            if now >= at {
                self.linger = false;
                self.close_at = None;
                conn.close(now, H3_NO_ERROR, "session over");
            }
        }
    }

    /// When the session next wants to be called for a timeout, if ever.
    pub fn poll_timeout(&self) -> Option<Instant> {
        self.close_at
    }

    /// Open the control and QPACK streams.
    fn start(&mut self, conn: &mut Connection) {
        if self.started {
            return;
        }
        let mut settings = Vec::new();
        self.local.encode(&mut settings);
        for (bytes, control) in [
            (settings, true),
            (vec![STREAM_QPACK_ENCODER as u8], false),
            (vec![STREAM_QPACK_DECODER as u8], false),
        ] {
            let Some(id) = conn.open_stream(Dir::Uni) else {
                return; // the peer allows no streams: it can only give up
            };
            self.started = true;
            if control {
                self.control_out = Some(id);
            }
            send(conn, id, &bytes, false);
        }
    }

    fn over(&mut self, code: u32, reason: String, app: bool, remote: bool) {
        self.phase = Phase::Closed;
        self.events.push_back(WtEvent::Closed {
            code,
            reason,
            app,
            remote,
        });
    }

    /// The peer broke the protocol: close the connection.
    fn fail(&mut self, conn: &mut Connection, now: Instant, e: H3Error) {
        if self.phase != Phase::Closed {
            self.over(e.code as u32, e.reason.to_string(), false, false);
        }
        self.linger = false;
        self.close_at = None;
        conn.close(now, e.code, e.reason);
    }

    fn is_app(&self, id: u64) -> bool {
        self.streams.get(&id).is_some_and(|r| r.kind == Kind::App)
    }

    /// The application's error code in an HTTP/3 one; 0 if it carries none.
    fn app_code(&self, code: u64) -> u32 {
        self.draft.and_then(|d| h3_to_app(d, code)).unwrap_or(0)
    }

    /// A client still waiting for the answer to its request, which lives on stream `id`.
    fn unanswered(&self, id: u64) -> bool {
        !self.server && self.phase != Phase::Established && self.session_id == Some(id)
    }

    /// No answer is coming: the session never starts.
    fn refused(&mut self, conn: &mut Connection, id: u64) {
        self.streams.remove(&id);
        let reason = "server refused the session: request stream reset or stopped";
        self.terminate(conn, 0, reason.to_string(), false, true);
    }

    fn on_reset(&mut self, conn: &mut Connection, id: u64, code: u64) -> Result<(), H3Error> {
        // The stream has no record until the server's first byte arrives.
        if self.unanswered(id) {
            self.refused(conn, id);
            return Ok(());
        }
        match self.streams.get(&id).map(|r| r.kind) {
            Some(Kind::Control | Kind::QpackEncoder | Kind::QpackDecoder) => {
                return Err(H3Error::new(
                    H3_CLOSED_CRITICAL_STREAM,
                    "critical stream reset",
                ));
            }
            Some(Kind::App) => {
                let code = self.app_code(code);
                self.events.push_back(WtEvent::StreamReset(id, code));
            }
            Some(Kind::Connect) => {
                self.streams.remove(&id);
                self.terminate(conn, 0, "CONNECT stream reset".to_string(), false, true);
            }
            // The application never saw it: forget it.
            _ => {
                self.streams.remove(&id);
            }
        }
        Ok(())
    }

    fn on_stopped(&mut self, conn: &mut Connection, id: u64, code: u64) -> Result<(), H3Error> {
        // With H3_NO_ERROR a response may still be on its way (RFC 9114 section 4.1.1).
        if code != H3_NO_ERROR && self.unanswered(id) {
            self.refused(conn, id);
            return Ok(());
        }
        if Some(id) == self.control_out {
            return Err(H3Error::new(
                H3_CLOSED_CRITICAL_STREAM,
                "control stream stopped",
            ));
        }
        if self.is_app(id) {
            let code = self.app_code(code);
            self.events.push_back(WtEvent::StreamStopped(id, code));
        }
        Ok(())
    }

    fn read(&mut self, conn: &mut Connection, now: Instant, id: u64) -> Result<(), H3Error> {
        // A stream we opened and the peer now writes on: only the client's CONNECT stream.
        if !self.streams.contains_key(&id) {
            if Some(id) != self.session_id {
                return Ok(());
            }
            self.streams.insert(id, Rec::new(Kind::Connect));
        }
        while self
            .streams
            .get(&id)
            .is_some_and(|r| r.kind == Kind::Typing)
        {
            if !self.type_stream(conn, id)? {
                return Ok(());
            }
        }
        match self.streams.get(&id).map(|r| r.kind) {
            Some(Kind::App) => {
                self.events.push_back(WtEvent::StreamReadable(id));
                return Ok(());
            }
            Some(Kind::Held) => return Ok(()),
            _ => {}
        }
        let mut chunk = [0u8; 2048];
        loop {
            let (n, fin) = match conn.stream_read(id, &mut chunk) {
                Ok(x) => x,
                Err(_) => return Ok(()), // reset: its event follows
            };
            if n > 0 && self.peer_closed && Some(id) == self.session_id {
                self.refuse(conn, id, H3_MESSAGE_ERROR);
                return Ok(());
            }
            let Some(rec) = self.streams.get_mut(&id) else {
                return Ok(());
            };
            if rec.kind != Kind::Ignored {
                rec.buf.extend_from_slice(&chunk[..n]);
                self.parse(conn, now, id)?;
            }
            if fin {
                if matches!(
                    self.streams.get(&id).map(|r| r.kind),
                    Some(Kind::Control | Kind::QpackEncoder | Kind::QpackDecoder)
                ) {
                    return Err(H3Error::new(
                        H3_CLOSED_CRITICAL_STREAM,
                        "critical stream closed",
                    ));
                }
                if Some(id) == self.session_id {
                    // A clean end without a capsule is code 0 (draft-17 section 6).
                    self.terminate(conn, 0, String::new(), true, true);
                }
                return Ok(());
            }
            if n == 0 {
                return Ok(());
            }
        }
    }

    /// Read the first bytes of a peer stream, no further than what says what it is.
    /// False when more bytes are needed.
    fn type_stream(&mut self, conn: &mut Connection, id: u64) -> Result<bool, H3Error> {
        let bidi = id & 2 == 0;
        let has_control = self.streams.values().any(|r| r.kind == Kind::Control);
        let Some(rec) = self.streams.get_mut(&id) else {
            return Ok(false);
        };
        let mut fin = false;
        let Some((kind, len)) = read_varint(conn, id, &mut rec.buf, 0, &mut fin) else {
            return Ok(false);
        };
        let signal = if bidi { FRAME_WT_BIDI } else { STREAM_WT_UNI };
        if kind == signal {
            let Some((session, _)) = read_varint(conn, id, &mut rec.buf, len, &mut fin) else {
                return Ok(false);
            };
            rec.buf = Vec::new();
            self.associate(conn, id, session, fin)?;
            return Ok(true);
        }
        if bidi {
            if !self.server {
                return Err(H3Error::new(
                    H3_STREAM_CREATION_ERROR,
                    "server bidirectional stream",
                ));
            }
            // The bytes read begin the first frame; keep them.
            rec.kind = Kind::Request;
            return Ok(true);
        }
        rec.buf.clear();
        rec.kind = match kind {
            STREAM_CONTROL => {
                if has_control {
                    return Err(H3Error::new(
                        H3_STREAM_CREATION_ERROR,
                        "second control stream",
                    ));
                }
                Kind::Control
            }
            STREAM_QPACK_ENCODER => Kind::QpackEncoder,
            STREAM_QPACK_DECODER => Kind::QpackDecoder,
            _ => {
                let _ = conn.stream_stop_sending(id, H3_STREAM_CREATION_ERROR);
                Kind::Ignored
            }
        };
        Ok(true)
    }

    /// A peer stream says it belongs to session `session`.
    fn associate(
        &mut self,
        conn: &mut Connection,
        id: u64,
        session: u64,
        fin: bool,
    ) -> Result<(), H3Error> {
        // A session id is a client-initiated bidirectional stream id.
        if !session.is_multiple_of(4) {
            return Err(H3Error::new(H3_ID_ERROR, "not a session id"));
        }
        if self.phase == Phase::Closed || self.session_id.is_some_and(|ours| ours != session) {
            self.refuse(conn, id, WT_SESSION_GONE);
            return Ok(());
        }
        let established = self.phase == Phase::Established;
        if !established && self.held().len() >= MAX_HELD_STREAMS {
            self.refuse(conn, id, WT_BUFFERED_STREAM_REJECTED);
            return Ok(());
        }
        if fin {
            self.ended.insert(id);
        }
        if let Some(r) = self.streams.get_mut(&id) {
            r.kind = if established { Kind::App } else { Kind::Held };
        }
        if established {
            self.opened(id);
        }
        Ok(())
    }

    fn opened(&mut self, id: u64) {
        self.events.push_back(WtEvent::StreamOpened(id));
        // There may be bytes already, for which the engine will not report again.
        self.events.push_back(WtEvent::StreamReadable(id));
    }

    fn held(&self) -> Vec<u64> {
        let mut ids: Vec<u64> = self
            .streams
            .iter()
            .filter(|(_, r)| r.kind == Kind::Held)
            .map(|(id, _)| *id)
            .collect();
        ids.sort_unstable();
        ids
    }

    fn refuse(&mut self, conn: &mut Connection, id: u64, code: u64) {
        let _ = conn.stream_stop_sending(id, code);
        if id & 2 == 0 {
            let _ = conn.stream_reset(id, code);
        }
        if let Some(r) = self.streams.get_mut(&id) {
            r.kind = Kind::Ignored;
        }
    }

    /// The session is up: hand over what was held for it.
    fn established(&mut self) {
        self.phase = Phase::Established;
        self.events.push_back(WtEvent::Established);
        for id in self.held() {
            if let Some(r) = self.streams.get_mut(&id) {
                r.kind = Kind::App;
            }
            self.opened(id);
        }
        while let Some(d) = self.held_datagrams.pop() {
            self.datagrams.push(d, MAX_DATAGRAMS, MAX_DATAGRAM_BYTES);
            self.events.push_back(WtEvent::DatagramReceived);
        }
    }

    fn on_datagrams(&mut self, conn: &mut Connection) -> Result<(), H3Error> {
        while let Some(mut d) = conn.recv_datagram() {
            let Some((quarter, n)) = get_varint(&d) else {
                return Err(H3Error::new(
                    H3_DATAGRAM_ERROR,
                    "datagram without a stream id",
                ));
            };
            let Some(session) = quarter.checked_mul(4) else {
                return Err(H3Error::new(H3_DATAGRAM_ERROR, "stream id out of range"));
            };
            if self.phase == Phase::Closed || self.session_id.is_some_and(|ours| ours != session) {
                continue;
            }
            d.drain(..n);
            if self.phase == Phase::Established {
                if self.datagrams.push(d, MAX_DATAGRAMS, MAX_DATAGRAM_BYTES) {
                    self.events.push_back(WtEvent::DatagramReceived);
                }
            } else {
                self.held_datagrams
                    .push(d, MAX_HELD_DATAGRAMS, MAX_HELD_DATAGRAM_BYTES);
            }
        }
        Ok(())
    }

    /// Consume what can be consumed of a stream's buffered bytes.
    fn parse(&mut self, conn: &mut Connection, now: Instant, id: u64) -> Result<(), H3Error> {
        loop {
            let Some(rec) = self.streams.get_mut(&id) else {
                return Ok(());
            };
            match rec.kind {
                // We advertise no dynamic table, so there is nothing to act on.
                Kind::QpackEncoder | Kind::QpackDecoder | Kind::Ignored => {
                    rec.buf.clear();
                    return Ok(());
                }
                _ => {}
            }
            if rec.data > 0 {
                let n = rec.data.min(rec.buf.len() as u64) as usize;
                if n == 0 {
                    return Ok(());
                }
                self.capsules.extend(rec.buf.drain(..n));
                rec.data -= n as u64;
                self.on_capsules(conn, id)?;
                continue;
            }
            if rec.skip > 0 {
                let n = rec.skip.min(rec.buf.len() as u64) as usize;
                rec.buf.drain(..n);
                rec.skip -= n as u64;
                if rec.skip > 0 {
                    return Ok(());
                }
            }
            let kind = rec.kind;
            let Some((frame, a)) = get_varint(&rec.buf) else {
                return Ok(());
            };
            let Some((len, b)) = get_varint(&rec.buf[a..]) else {
                return Ok(());
            };
            if frame == FRAME_WT_BIDI {
                return Err(H3Error::new(
                    H3_FRAME_UNEXPECTED,
                    "WT_STREAM after the start",
                ));
            }
            let first_on_control = kind == Kind::Control && self.peer.is_none();
            if first_on_control && frame != FRAME_SETTINGS {
                return Err(H3Error::new(
                    H3_MISSING_SETTINGS,
                    "control stream without SETTINGS",
                ));
            }
            if kind == Kind::Connect && frame == FRAME_DATA && self.phase != Phase::Requested {
                rec.buf.drain(..a + b);
                rec.data = len;
                continue;
            }
            let wanted = match kind {
                Kind::Control => match frame {
                    FRAME_SETTINGS if first_on_control => true,
                    FRAME_DATA | FRAME_HEADERS | FRAME_SETTINGS | FRAME_PUSH_PROMISE => {
                        return Err(H3Error::new(H3_FRAME_UNEXPECTED, "frame on control stream"));
                    }
                    _ => false,
                },
                _ => match frame {
                    FRAME_HEADERS => true,
                    FRAME_DATA if kind == Kind::Request => {
                        return Err(H3Error::new(H3_FRAME_UNEXPECTED, "DATA before HEADERS"));
                    }
                    FRAME_SETTINGS | FRAME_CANCEL_PUSH | FRAME_PUSH_PROMISE => {
                        return Err(H3Error::new(H3_FRAME_UNEXPECTED, "frame on request stream"));
                    }
                    _ => false,
                },
            };
            if !wanted {
                rec.buf.drain(..a + b);
                rec.skip = len;
                continue;
            }
            if len > MAX_FRAME {
                return Err(H3Error::new(H3_EXCESSIVE_LOAD, "frame too large"));
            }
            let end = a + b + len as usize;
            if rec.buf.len() < end {
                return Ok(());
            }
            let payload = rec.buf[a + b..end].to_vec();
            rec.buf.drain(..end);
            match kind {
                Kind::Control => self.on_settings(conn, now, &payload)?,
                Kind::Request => self.on_request(conn, id, payload)?,
                Kind::Connect if !self.server && self.phase == Phase::Requested => {
                    self.on_response(conn, now, &payload)?;
                }
                _ => {} // trailers
            }
        }
    }

    fn on_capsules(&mut self, conn: &mut Connection, id: u64) -> Result<(), H3Error> {
        while !self.peer_closed {
            let Some((capsule, used)) = Capsule::decode(&self.capsules)? else {
                return Ok(());
            };
            self.capsules.drain(..used);
            if let Capsule::Close { code, reason } = capsule {
                self.peer_closed = true;
                self.terminate(conn, code, reason, true, true);
            }
        }
        if !self.capsules.is_empty() {
            self.capsules.clear();
            self.refuse(conn, id, H3_MESSAGE_ERROR);
        }
        Ok(())
    }

    fn on_settings(
        &mut self,
        conn: &mut Connection,
        now: Instant,
        payload: &[u8],
    ) -> Result<(), H3Error> {
        let peer = Settings::decode(payload)?;
        self.peer = Some(peer);
        if self.server {
            if let Some(block) = self.early_request.take() {
                self.on_headers(conn, &block)?;
            }
        } else {
            let datagrams = conn.peer_max_datagram_frame_size().is_some_and(|n| n > 0);
            if !(peer.connect_protocol
                && peer.h3_datagram
                && (peer.wt_d16 || peer.wt_d17)
                && datagrams
                && conn.peer_reliable_reset())
            {
                self.fail(
                    conn,
                    now,
                    H3Error::new(
                        WT_REQUIREMENTS_NOT_MET,
                        "the server does not offer WebTransport draft-16 or 17",
                    ),
                );
                return Ok(());
            }
            self.draft = Some(if peer.wt_d17 { Draft::D17 } else { Draft::D16 });
            self.client_connect(conn)?;
        }
        Ok(())
    }

    /// Send our CONNECT once the server's SETTINGS have said it can take it.
    fn client_connect(&mut self, conn: &mut Connection) -> Result<(), H3Error> {
        if self.server || self.phase != Phase::Opening || self.draft.is_none() {
            return Ok(());
        }
        let Some(want) = &self.want else {
            return Ok(());
        };
        let Some(id) = conn.open_stream(Dir::Bi) else {
            return Ok(()); // wait for stream credit
        };
        let request = Request {
            protocol: "webtransport-h3".into(),
            scheme: "https".into(),
            authority: want.authority.clone(),
            path: want.path.clone(),
            origin: want.origin.clone(),
            protocols: want.protocols.clone(),
        };
        let mut b = Vec::new();
        request.encode(&mut b);
        self.session_id = Some(id);
        self.phase = Phase::Requested;
        send(conn, id, &b, false);
        Ok(())
    }

    fn on_request(
        &mut self,
        conn: &mut Connection,
        id: u64,
        block: Vec<u8>,
    ) -> Result<(), H3Error> {
        if self.session_id == Some(id) {
            return Ok(()); // trailers
        }
        if self.session_id.is_some() {
            // One session per connection.
            let _ = conn.stream_reset(id, H3_REQUEST_REJECTED);
            let _ = conn.stream_stop_sending(id, H3_REQUEST_REJECTED);
            if let Some(r) = self.streams.get_mut(&id) {
                r.kind = Kind::Ignored;
            }
            return Ok(());
        }
        self.session_id = Some(id);
        if let Some(r) = self.streams.get_mut(&id) {
            r.kind = Kind::Connect;
        }
        if self.peer.is_none() {
            self.early_request = Some(block);
            return Ok(());
        }
        self.on_headers(conn, &block)
    }

    /// Server: the request and the client's SETTINGS are both here.
    fn on_headers(&mut self, conn: &mut Connection, block: &[u8]) -> Result<(), H3Error> {
        let (Some(id), Some(peer)) = (self.session_id, self.peer) else {
            return Ok(());
        };
        let request = Request::decode(block)?;
        let draft = peer.select(&request.protocol)?;
        if draft != Draft::D02
            && !(peer.h3_datagram
                && conn.peer_max_datagram_frame_size().is_some_and(|n| n > 0)
                && conn.peer_reliable_reset())
        {
            return Err(H3Error::new(
                WT_REQUIREMENTS_NOT_MET,
                "the client lacks datagrams or reliable reset",
            ));
        }
        self.session_id = Some(id);
        self.draft = Some(draft);
        self.request = Some(request);
        self.phase = Phase::Requested;
        self.events.push_back(WtEvent::Requested);
        Ok(())
    }

    fn on_response(
        &mut self,
        conn: &mut Connection,
        now: Instant,
        block: &[u8],
    ) -> Result<(), H3Error> {
        let response = Response::decode(block)?;
        if (100..200).contains(&response.status) {
            return Ok(());
        }
        if !(200..300).contains(&response.status) {
            let reason = format!("server refused the session: {}", response.status);
            conn.close(now, H3_NO_ERROR, &reason);
            self.over(0, reason, false, true);
            return Ok(());
        }
        if let Some(p) = &response.protocol
            && !self.want.as_ref().is_some_and(|w| w.protocols.contains(p))
        {
            return Err(H3Error::new(
                0x0817_b3dd,
                "the server chose an unoffered protocol",
            ));
        }
        self.protocol = response.protocol;
        self.established();
        Ok(())
    }
}

/// How long to wait for the peer to take our last bytes before closing anyway.
fn linger_time(conn: &Connection) -> Duration {
    (conn.rtt() * 3).max(Duration::from_secs(1))
}

/// Queue bytes of our own on a stream we have just been given; the engine buffers megabytes,
/// so they are taken whole.
fn send(conn: &mut Connection, id: u64, bytes: &[u8], fin: bool) {
    // An error means the stream is already gone.
    let _ = conn.stream_write(id, bytes);
    if fin {
        let _ = conn.stream_finish(id);
    }
}

/// Read, and keep in `buf`, the varint that starts at `buf[at]`: only its own bytes are taken
/// from the stream. Returns it and the offset after it, or `None` until it is all there.
/// `fin` is set if the stream ended with the bytes read.
fn read_varint(
    conn: &mut Connection,
    id: u64,
    buf: &mut Vec<u8>,
    at: usize,
    fin: &mut bool,
) -> Option<(u64, usize)> {
    loop {
        let need = match buf.get(at) {
            Some(b) => at + (1 << (b >> 6)),
            None => at + 1,
        };
        if buf.len() >= need {
            return get_varint(&buf[at..]).map(|(v, n)| (v, at + n));
        }
        let mut byte = [0u8; 8];
        match conn.stream_read(id, &mut byte[..need - buf.len()]) {
            Ok((n, end)) if n > 0 => {
                buf.extend_from_slice(&byte[..n]);
                *fin |= end;
            }
            _ => return None,
        }
    }
}
