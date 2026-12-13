//! One WebTransport session on one QUIC connection whose ALPN is `h3`.
//!
//! The session is fed the connection's events and is then asked for its own. Call
//! [`Session::drive`] after each batch of events and whenever [`Session::poll_timeout`] passes.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::Duration;

use quic_proto::{Connection, Dir, Event, Instant, StreamError};

use crate::code::*;
use crate::wire::get_varint;
use crate::{Draft, H3Error, Request, Response, Settings};

const STREAM_CONTROL: u64 = 0x00;
const STREAM_QPACK_ENCODER: u64 = 0x02;
const STREAM_QPACK_DECODER: u64 = 0x03;
const FRAME_WT_BIDI: u64 = 0x41;
const FRAME_DATA: u64 = 0x00;
const FRAME_HEADERS: u64 = 0x01;
const FRAME_CANCEL_PUSH: u64 = 0x03;
const FRAME_SETTINGS: u64 = 0x04;
const FRAME_PUSH_PROMISE: u64 = 0x05;
const H3_STREAM_CREATION_ERROR: u64 = 0x103;
/// Largest SETTINGS or HEADERS payload we buffer.
const MAX_FRAME: u64 = 16 * 1024;

/// What a client asks for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectRequest {
    pub authority: String,
    pub path: String,
    pub origin: Option<String>,
    /// Application protocols to offer, most wanted first.
    pub protocols: Vec<String>,
}

/// Things the application should react to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WtEvent {
    /// Server: a session request waits for [`Session::accept`] or [`Session::reject`].
    Requested,
    Established,
    StreamOpened(u64),
    StreamReadable(u64),
    StreamReset(u64, u32),
    StreamStopped(u64, u32),
    StreamCommitted(u64),
    StreamClosed(u64),
    StreamDrained(u64),
    DatagramReceived,
    /// The session is over. `app`: `code` is the application's close code.
    Closed {
        code: u32,
        reason: String,
        app: bool,
        remote: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WtError {
    /// The session is not in a state that allows the call.
    State,
    /// The protocol was not among those offered.
    Protocol,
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
}

#[derive(Debug)]
struct Rec {
    kind: Kind,
    /// Bytes read and not yet parsed.
    buf: Vec<u8>,
    /// Bytes of a frame we skip that have not arrived.
    skip: u64,
}

impl Rec {
    fn new(kind: Kind) -> Self {
        Self {
            kind,
            buf: Vec::new(),
            skip: 0,
        }
    }
}

/// Our own bytes on a stream that flow control has not taken yet.
#[derive(Debug, Default)]
struct Outgoing {
    buf: Vec<u8>,
    fin: bool,
}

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
    out: BTreeMap<u64, Outgoing>,
    events: VecDeque<WtEvent>,
    /// The session is over and the connection is to be closed once our last bytes are out.
    linger: bool,
    close_at: Option<Instant>,
}

impl Session {
    pub fn server() -> Self {
        Self::new(true, None, Settings::server())
    }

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
            out: BTreeMap::new(),
            events: VecDeque::new(),
            linger: false,
            close_at: None,
        }
    }

    pub fn poll_event(&mut self) -> Option<WtEvent> {
        self.events.pop_front()
    }

    /// Server: the client's request, once it has arrived.
    pub fn request(&self) -> Option<&Request> {
        self.request.as_ref()
    }

    pub fn draft(&self) -> Option<Draft> {
        self.draft
    }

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
        self.phase = Phase::Established;
        self.send(conn, id, &b, false);
        self.events.push_back(WtEvent::Established);
        Ok(())
    }

    /// Server: refuse the request with an HTTP status. The connection closes once the response
    /// is out (on a later [`Session::drive`]).
    pub fn reject(&mut self, conn: &mut Connection, status: u16) -> Result<(), WtError> {
        let (id, _) = self.pending_request()?;
        let mut b = Vec::new();
        Response {
            status,
            protocol: None,
            d02: false,
        }
        .encode(&mut b);
        self.phase = Phase::Closed;
        self.linger = true;
        self.send(conn, id, &b, true);
        let _ = conn.stream_stop_sending(id, H3_NO_ERROR);
        Ok(())
    }

    fn pending_request(&self) -> Result<(u64, &Request), WtError> {
        match (self.server, self.phase, self.session_id, &self.request) {
            (true, Phase::Requested, Some(id), Some(r)) => Ok((id, r)),
            _ => Err(WtError::State),
        }
    }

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
            Event::StreamReset(id, _) => self.on_reset(id),
            Event::StreamStopped(id, _) => {
                if Some(id) == self.control_out {
                    Err(H3Error::new(
                        H3_CLOSED_CRITICAL_STREAM,
                        "control stream stopped",
                    ))
                } else {
                    self.out.remove(&id);
                    Ok(())
                }
            }
            Event::StreamClosed(id) => {
                self.streams.remove(&id);
                self.out.remove(&id);
                Ok(())
            }
            Event::StreamCommitted(id) => {
                if self.linger && Some(id) == self.session_id {
                    self.close_at = Some(now);
                }
                Ok(())
            }
            Event::Closed(r) => {
                if self.phase != Phase::Closed {
                    self.over(r.code as u32, r.reason, r.app, r.remote);
                }
                self.linger = false;
                self.close_at = None;
                Ok(())
            }
            Event::StreamDrained(_) | Event::DatagramReceived => Ok(()),
        };
        if let Err(e) = result {
            self.fail(conn, now, e);
        }
    }

    /// Flush what flow control held back and act on deadlines.
    pub fn drive(&mut self, conn: &mut Connection, now: Instant) {
        if self.connected {
            self.start(conn);
        }
        if let Err(e) = self.client_connect(conn) {
            self.fail(conn, now, e);
        }
        let ids: Vec<u64> = self.out.keys().copied().collect();
        for id in ids {
            self.flush(conn, id);
        }
        if self.linger {
            let wait = (conn.rtt() * 3).max(Duration::from_secs(1));
            let at = *self.close_at.get_or_insert(now + wait);
            if now >= at {
                self.linger = false;
                self.close_at = None;
                conn.close(now, H3_NO_ERROR, "session over");
            }
        }
    }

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
            self.send(conn, id, &bytes, false);
        }
    }

    fn send(&mut self, conn: &mut Connection, id: u64, bytes: &[u8], fin: bool) {
        let o = self.out.entry(id).or_default();
        o.buf.extend_from_slice(bytes);
        o.fin |= fin;
        self.flush(conn, id);
    }

    /// Hand the engine what it will take; true once nothing of ours is pending on the stream.
    fn flush(&mut self, conn: &mut Connection, id: u64) -> bool {
        let Some(o) = self.out.get_mut(&id) else {
            return true;
        };
        // An error means the stream is gone; drop what was pending on it.
        if let Ok(n) = conn.stream_write(id, &o.buf) {
            o.buf.drain(..n);
            if !o.buf.is_empty() {
                return false;
            }
            if o.fin {
                let _ = conn.stream_finish(id);
            }
        }
        self.out.remove(&id);
        true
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

    fn on_reset(&mut self, id: u64) -> Result<(), H3Error> {
        match self.streams.get(&id).map(|r| r.kind) {
            Some(Kind::Control | Kind::QpackEncoder | Kind::QpackDecoder) => Err(H3Error::new(
                H3_CLOSED_CRITICAL_STREAM,
                "critical stream reset",
            )),
            _ => {
                self.streams.remove(&id);
                Ok(())
            }
        }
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
        let mut chunk = [0u8; 2048];
        loop {
            let (n, fin) = match conn.stream_read(id, &mut chunk) {
                Ok(x) => x,
                Err(_) => return Ok(()), // reset: its event follows
            };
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
        let Some(kind) = read_varint(conn, id, &mut rec.buf, 0) else {
            return Ok(false);
        };
        if bidi {
            if !self.server {
                return Err(H3Error::new(
                    H3_STREAM_CREATION_ERROR,
                    "server bidirectional stream",
                ));
            }
            // The bytes read begin the first frame; keep them.
            rec.kind = Kind::Request;
            let _ = kind;
            return Ok(true);
        }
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
        if let Some(rec) = self.streams.get_mut(&id) {
            rec.buf.clear();
        }
        Ok(true)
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
        self.send(conn, id, &b, false);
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
        self.phase = Phase::Established;
        self.events.push_back(WtEvent::Established);
        Ok(())
    }
}

/// Read, and keep in `buf`, the varint that starts at `buf[at]`: only its own bytes are taken
/// from the stream. `None` until it is all there.
fn read_varint(conn: &mut Connection, id: u64, buf: &mut Vec<u8>, at: usize) -> Option<u64> {
    loop {
        let need = match buf.get(at) {
            Some(b) => at + (1 << (b >> 6)),
            None => at + 1,
        };
        if buf.len() >= need {
            return get_varint(&buf[at..]).map(|(v, _)| v);
        }
        let mut byte = [0u8; 8];
        match conn.stream_read(id, &mut byte[..need - buf.len()]) {
            Ok((n, _)) if n > 0 => buf.extend_from_slice(&byte[..n]),
            _ => return None,
        }
    }
}
