//! WebTransport in the C API: a [`Session`] for each connection that negotiated `h3`. Its events
//! become the ordinary `QS_EV_*` events, and the stream and datagram functions go through it.

use super::*;
use quicst_wt::{ConnectRequest, Session, WtError, WtEvent};

/// The C API's state of one WebTransport connection.
pub(crate) struct Wt {
    pub session: Session,
    /// How the session ended: what `QS_EV_CLOSED` will say once the connection is gone.
    closed: Option<(u64, u32, String)>,
    established: bool,
}

impl Wt {
    pub fn server() -> Self {
        Self::new(Session::server())
    }

    fn client(request: ConnectRequest) -> Self {
        Self::new(Session::client(request))
    }

    fn new(session: Session) -> Self {
        Self {
            session,
            closed: None,
            established: false,
        }
    }
}

/// A request value that can go on the wire as it is.
fn visible(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_graphic())
}

/// Connect to `addr` and ask for a WebTransport session at `path` on `server_name`, offering h3
/// only. `origin` and `protocols` (comma separated, most wanted first) may be null. The
/// endpoint's `alpn` must contain h3. Returns the connection id, or 0 on error.
/// `QS_EV_CONNECTED` says the server accepted; a refusal is `QS_EV_CLOSED`, its status in the
/// close reason.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_wt_connect(
    e: *mut QsEndpoint,
    addr: *const c_char,
    server_name: *const c_char,
    path: *const c_char,
    origin: *const c_char,
    protocols: *const c_char,
) -> u64 {
    guard!(0, {
        let Some(e) = (unsafe { ep(e) }) else {
            return 0;
        };
        let Some(tls) = e.client_tls.clone() else {
            e.last_error = "not a client endpoint".into();
            return 0;
        };
        if !e.alpns.iter().any(|a| a == b"h3") {
            e.last_error = "qs_wt_connect needs h3 in alpn".into();
            return 0;
        }
        let Some(addr) = unsafe { cstr(addr) }.and_then(|s| s.parse::<SocketAddr>().ok()) else {
            e.last_error = "bad address".into();
            return 0;
        };
        let host = unsafe { cstr(server_name) }.unwrap_or_default();
        let Ok(name) = ServerName::try_from(host.to_string()) else {
            e.last_error = "bad server name".into();
            return 0;
        };
        let Some(path) = unsafe { cstr(path) }.filter(|p| p.starts_with('/') && visible(p)) else {
            e.last_error = "path must start with / and be visible ASCII".into();
            return 0;
        };
        let origin = unsafe { cstr(origin) };
        let offered: Vec<String> = unsafe { cstr(protocols) }
            .unwrap_or_default()
            .split(',')
            .filter(|p| !p.is_empty())
            .map(String::from)
            .collect();
        if !origin.is_none_or(visible) || !offered.iter().all(|p| visible(p)) {
            e.last_error = "origin and protocols must be visible ASCII".into();
            return 0;
        }
        let authority = if host.contains(':') {
            format!("[{host}]:{}", addr.port())
        } else {
            format!("{host}:{}", addr.port())
        };
        let request = {
            let mut c = ConnectRequest::default();
            c.authority = authority;
            c.path = path.into();
            c.origin = origin.map(String::from);
            c.protocols = offered;
            c
        };
        let mut tls = (*tls).clone();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let conn = e.connect_to(addr, name, Arc::new(tls));
        if conn != 0 {
            e.wt.insert(conn, Wt::client(request));
        }
        conn
    })
}

impl QsEndpoint {
    /// Let a session act (timers, closed streams) and queue what it has to report.
    pub(crate) fn drive_wt(&mut self, conn: u64) {
        let now = self.now();
        let h = Handle::from_u64(conn - 1);
        let (Some(w), Some(c)) = (self.wt.get_mut(&conn), self.ep.connection(h)) else {
            self.wt_timers.remove(&conn);
            return;
        };
        w.session.drive(c, now);
        while let Some(ev) = w.session.poll_event() {
            let (kind, stream, code) = match ev {
                WtEvent::Requested => (QS_EV_WT_REQUEST, 0, 0),
                WtEvent::Established => {
                    w.established = true;
                    (QS_EV_CONNECTED, 0, 0)
                }
                WtEvent::StreamOpened(s) => (QS_EV_STREAM_OPENED, s, 0),
                WtEvent::StreamReadable(s) => (QS_EV_STREAM_READABLE, s, 0),
                WtEvent::StreamReset(s, c) => (QS_EV_STREAM_RESET, s, u64::from(c)),
                WtEvent::StreamStopped(s, c) => (QS_EV_STREAM_STOPPED, s, u64::from(c)),
                WtEvent::StreamCommitted(s) => (QS_EV_STREAM_COMMITTED, s, 0),
                WtEvent::StreamClosed(s) => (QS_EV_STREAM_CLOSED, s, 0),
                WtEvent::StreamDrained(s) => (QS_EV_STREAM_DRAINED, s, 0),
                WtEvent::DatagramReceived => (QS_EV_DATAGRAM, 0, 0),
                WtEvent::Closed {
                    code,
                    reason,
                    app,
                    remote,
                } => {
                    let flags = closed_flags(app, remote);
                    w.closed = Some((u64::from(code), flags, reason));
                    continue;
                }
                _ => continue,
            };
            self.events.push_back(QsEvent {
                kind,
                conn,
                stream,
                code,
                ..QsEvent::default()
            });
        }
        if w.session.poll_timeout().is_some() {
            self.wt_timers.insert(conn);
        } else {
            self.wt_timers.remove(&conn);
        }
    }

    /// The connection of a session is gone: report the end of it, once.
    pub(crate) fn close_wt(&mut self, conn: u64, reason: quicst_proto::CloseReason) {
        self.drive_wt(conn);
        let session_end = self.wt.remove(&conn).and_then(|w| w.closed);
        self.wt_timers.remove(&conn);
        let (code, flags, text) = session_end.unwrap_or_else(|| {
            (
                reason.code,
                closed_flags(reason.app, reason.remote),
                reason.reason,
            )
        });
        self.closed.insert(conn, text);
        self.events.push_back(QsEvent {
            kind: QS_EV_CLOSED,
            flags,
            conn,
            code,
            ..QsEvent::default()
        });
    }

    /// The earliest deadline of a session.
    pub(crate) fn wt_timeout(&self) -> Option<Instant> {
        self.wt_timers
            .iter()
            .filter_map(|c| self.wt.get(c)?.session.poll_timeout())
            .min()
    }
}

fn wt_err(e: WtError) -> c_int {
    match e {
        WtError::State => QS_ERR_STATE,
        WtError::Protocol => QS_ERR_ARG,
        WtError::Stream(e) => stream_err(e),
        _ => QS_ERR_INTERNAL,
    }
}

/// The draft version of a WebTransport connection (2, 16 or 17), or 0 if it is not one or has
/// not asked for a session yet.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_wt_draft(e: *mut QsEndpoint, conn: u64) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let (e, _) = conn_or!(e, conn);
        e.wt.get(&conn)
            .and_then(|w| w.session.draft())
            .map_or(0, |d| d as c_int)
    })
}

/// Something about the session request (`QS_WT_*`) as text; returns its length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_wt_get(
    e: *mut QsEndpoint,
    conn: u64,
    field: c_int,
    buf: *mut c_char,
    cap: usize,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let (e, _) = conn_or!(e, conn);
        let Some(w) = e.wt.get(&conn) else {
            return QS_ERR_STATE;
        };
        let request = w.session.request();
        let value = match field {
            QS_WT_PROTOCOL => w.session.protocol().map(String::from),
            QS_WT_PATH => request.map(|r| r.path.clone()),
            QS_WT_AUTHORITY => request.map(|r| r.authority.clone()),
            QS_WT_ORIGIN => request.map(|r| r.origin.clone().unwrap_or_default()),
            QS_WT_OFFERED => request.map(|r| r.protocols.join(",")),
            _ => return QS_ERR_ARG,
        };
        // A client has no request to read back, and no protocol before the server answers.
        let Some(value) = value.or_else(|| {
            (field == QS_WT_PROTOCOL && (request.is_some() || w.established)).then(String::new)
        }) else {
            return QS_ERR_STATE;
        };
        put_str(&value, buf, cap)
    })
}

/// Accept the session, naming one of the offered protocols or NULL for none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_wt_accept(
    e: *mut QsEndpoint,
    conn: u64,
    protocol: *const c_char,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let (e, h) = conn_or!(e, conn);
        let protocol = unsafe { cstr(protocol) };
        let (Some(w), Some(c)) = (e.wt.get_mut(&conn), e.ep.connection(h)) else {
            return QS_ERR_STATE;
        };
        let res = w.session.accept(c, protocol);
        e.drive_wt(conn);
        res.map_or_else(wt_err, |()| QS_OK)
    })
}

/// Refuse the session with an HTTP status; the connection then closes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_wt_reject(e: *mut QsEndpoint, conn: u64, status: u16) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let (e, h) = conn_or!(e, conn);
        let (Some(w), Some(c)) = (e.wt.get_mut(&conn), e.ep.connection(h)) else {
            return QS_ERR_STATE;
        };
        let res = w.session.reject(c, status);
        e.drive_wt(conn);
        res.map_or_else(wt_err, |()| QS_OK)
    })
}
