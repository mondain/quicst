//! JNI bridge between the red5 MoQ relay (Java) and the quicst QUIC server.
//!
//! The relay talks to its QUIC stack through `QuicTransportOperations` (calls in) and
//! `QuicTransportCallback` (events out). This crate implements the native half for quicst:
//! raw QUIC with MoQT ALPNs ("native MoQ"). WebTransport is not offered.
//!
//! One network thread per server owns the quicst endpoint. Java threads never touch the
//! endpoint: they queue commands and wake the thread. A call made from the network thread
//! itself (a Java callback that sends in reply) runs at once instead of queueing, so it cannot
//! deadlock. Writes the engine cannot take yet wait in a per-stream backlog, so the Java side
//! sees the all-or-nothing `sendStreamData` it expects.
#![allow(clippy::missing_safety_doc)]

mod dial;

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{CStr, CString, c_char, c_int};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle, ThreadId};
use std::time::{Duration, Instant};

use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JObjectArray, JString, JValue};
use jni::sys::{JNI_FALSE, JNI_TRUE, jboolean, jint, jlong, jlongArray};
use jni::{JNIEnv, JavaVM};
use quicst_capi::*;

const READ_BUF: usize = 64 * 1024;
const CWIN_LOW: u64 = 8192;
const CWIN_CRITICAL: u64 = 4096;

// ---- settings -------------------------------------------------------------------------------

struct Settings {
    alpn: String,
    max_datagram: u32,
    keep_alive_ms: u32,
    idle_ms: u32,
    max_data: u64,
    max_stream_data: u64,
    max_streams: u64,
    reset_secret: Option<[u8; 32]>,
    ticket_key: Option<[u8; 32]>,
    zero_rtt: bool,
    pacing_delta: i64,
    rtt_delta: i64,
    /// "ip:port" servers tell clients to move to after the handshake.
    preferred_addr: Option<String>,
    /// What WebTransport session requests to accept (with `h3` in `alpn`).
    wt_paths: Vec<String>,
    wt_origins: Vec<String>,
    /// (index, count) of the next server in a `SO_REUSEPORT` worker group; consumed by the next create.
    worker: Option<(u32, u32)>,
    /// Network paths per connection, for servers and clients; 0 and 1 turn multipath off.
    max_paths: u32,
    /// Where outbound clients bind their first socket.
    client_local: dial::Local,
}

static SETTINGS: Mutex<Settings> = Mutex::new(Settings {
    alpn: String::new(),
    max_datagram: 0,
    keep_alive_ms: 0,
    idle_ms: 0,
    max_data: 0,
    max_stream_data: 0,
    max_streams: 0,
    reset_secret: None,
    ticket_key: None,
    zero_rtt: false,
    pacing_delta: 0,
    rtt_delta: 0,
    preferred_addr: None,
    wt_paths: Vec::new(),
    wt_origins: Vec::new(),
    worker: None,
    max_paths: 0,
    client_local: dial::Local {
        addr: None,
        interface: None,
    },
});

// ---- WebTransport requests ------------------------------------------------------------------

/// The requests a server takes, as configured when it was created.
#[derive(Default)]
struct WtPolicy {
    paths: Vec<String>,
    origins: Vec<String>,
    /// The server's ALPN list: the application protocols it speaks, and `h3`.
    supported: Vec<String>,
}

/// Whether to accept a session request: the protocol to name, or the HTTP status to refuse with.
/// `origin` is empty when the client sent none (not a browser); `offered` is comma separated.
fn decide(
    path: &str,
    origin: &str,
    offered: &str,
    paths: &[String],
    origins: &[String],
    supported: &[String],
) -> Result<Option<String>, u16> {
    let path = path.split('?').next().unwrap_or(path);
    if !paths.iter().any(|p| p == path) {
        return Err(404);
    }
    if !origin.is_empty() && !origins.iter().any(|o| o == "*" || o == origin) {
        return Err(403);
    }
    if offered.is_empty() {
        return Ok(None);
    }
    offered
        .split(',')
        .find(|p| *p != "h3" && supported.iter().any(|s| s == p))
        .map(|p| Some(p.to_string()))
        .ok_or(400)
}

// ---- shared state ---------------------------------------------------------------------------

struct SendPtr<T>(*mut T);
unsafe impl<T> Send for SendPtr<T> {}
unsafe impl<T> Sync for SendPtr<T> {}

/// Where a blocking caller waits for a command's result, and a flag it raises when it gives up
/// (timeout) so the network thread does not run the command later.
type Reply = (mpsc::Sender<i64>, Arc<AtomicBool>);

fn cancelled(reply: &Option<Reply>) -> bool {
    reply
        .as_ref()
        .is_some_and(|(_, c)| c.load(Ordering::Acquire))
}

enum Cmd {
    Send {
        sid: i64,
        stream: u64,
        data: Vec<u8>,
    },
    SendShared {
        sid: i64,
        stream: u64,
        head: Vec<u8>,
        buf: Arc<QsBuf>,
    },
    Finish {
        sid: i64,
        stream: u64,
    },
    Datagram {
        sid: i64,
        data: Vec<u8>,
    },
    Open {
        sid: i64,
        bidi: bool,
        data: Vec<u8>,
        /// A shared buffer to send after `data`.
        tail: Option<Arc<QsBuf>>,
        reply: Option<Reply>,
    },
    Reset {
        sid: i64,
        stream: u64,
        code: u64,
    },
    StopSending {
        sid: i64,
        stream: u64,
        code: u64,
    },
    Close {
        sid: i64,
        code: u64,
        reason: String,
    },
    KeepAlive {
        sid: i64,
        ms: u32,
    },
    Reload {
        cert: String,
        key: String,
        reply: Option<Reply>,
    },
    OpenPath {
        sid: i64,
        local: dial::Local,
        remote: Option<std::net::SocketAddr>,
        backup: bool,
        reply: Option<Reply>,
    },
    AbandonPath {
        sid: i64,
        path: u64,
        reply: Option<Reply>,
    },
}

struct Server {
    id: i64,
    cmds: Mutex<VecDeque<Cmd>>,
    stop: AtomicBool,
    /// Unset while a client connection is still being dialled.
    waker: OnceLock<SendPtr<QsWaker>>,
    thread: Mutex<Option<JoinHandle<()>>>,
    net_thread: OnceLock<ThreadId>,
    /// An outbound client endpoint with a single connection: the thread ends with it.
    oneshot: bool,
    wt: WtPolicy,
}

impl Drop for Server {
    fn drop(&mut self) {
        // The waker is an independent handle: it outlives the endpoint, and every clone of this
        // Arc (sessions hold one) may still call `qs_waker_wake`, so it is freed only here.
        if let Some(w) = self.waker.get() {
            unsafe { qs_waker_free(w.0) };
        }
    }
}

impl Server {
    /// The owner of one outbound connection, still to be dialled.
    fn outbound(id: i64) -> Arc<Self> {
        Arc::new(Self {
            id,
            cmds: Mutex::new(VecDeque::new()),
            stop: AtomicBool::new(false),
            waker: OnceLock::new(),
            thread: Mutex::new(None),
            net_thread: OnceLock::new(),
            oneshot: true,
            wt: WtPolicy::default(),
        })
    }

    fn wake(&self) {
        if let Some(w) = self.waker.get() {
            unsafe { qs_waker_wake(w.0) };
        }
    }

    /// Take a queued close of `sid`: the only command that applies before a dial has finished.
    fn take_close(&self, sid: i64) -> Option<(u64, String)> {
        let mut q = self.cmds.lock().unwrap_or_else(|e| e.into_inner());
        let i = q
            .iter()
            .position(|c| matches!(c, Cmd::Close { sid: s, .. } if *s == sid))?;
        match q.remove(i) {
            Some(Cmd::Close { code, reason, .. }) => Some((code, reason)),
            _ => None,
        }
    }
}

/// Most commands that may wait for the network thread; beyond it senders are refused instead of
/// growing the queue without bound.
const MAX_QUEUED_CMDS: usize = 100_000;

struct Session {
    id: i64,
    conn: u64,
    server: Arc<Server>,
    /// Bytes accepted from Java but not yet taken by the engine.
    queued: AtomicI64,
    /// rtt_us, cwin, bytes_sent, bytes_lost, packets_sent, packets_lost, pacing_rate, state,
    /// bytes_in_flight, send_credit.
    stats: Mutex<[i64; 10]>,
    datagram_max: AtomicI64,
    peer_frame_max: AtomicI64,
    /// rtt and pacing rate at the last path-quality report, and its congestion state.
    reported: Mutex<[i64; 3]>,
}

impl Session {
    fn new(id: i64, conn: u64, server: Arc<Server>) -> Arc<Self> {
        Arc::new(Self {
            id,
            conn,
            server,
            queued: AtomicI64::new(0),
            stats: Mutex::new([0; 10]),
            datagram_max: AtomicI64::new(0),
            peer_frame_max: AtomicI64::new(-1),
            reported: Mutex::new([0; 3]),
        })
    }
}

static NEXT_ID: AtomicI64 = AtomicI64::new(1);
static SERVERS: Mutex<Option<HashMap<i64, Arc<Server>>>> = Mutex::new(None);
static SESSIONS: Mutex<Option<HashMap<i64, Arc<Session>>>> = Mutex::new(None);

fn servers<R>(f: impl FnOnce(&mut HashMap<i64, Arc<Server>>) -> R) -> R {
    let mut g = SERVERS.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(HashMap::new))
}

fn sessions<R>(f: impl FnOnce(&mut HashMap<i64, Arc<Session>>) -> R) -> R {
    let mut g = SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(HashMap::new))
}

fn session(sid: i64) -> Option<Arc<Session>> {
    sessions(|m| m.get(&sid).cloned())
}

// ---- network thread state -------------------------------------------------------------------

/// A queued write: bytes of its own, or a shared buffer the Java side created.
enum Chunk {
    Own(Vec<u8>),
    Shared(Arc<QsBuf>),
}

impl Chunk {
    fn len(&self) -> usize {
        match self {
            Chunk::Own(v) => v.len(),
            // SAFETY: a live reference.
            Chunk::Shared(b) => unsafe { qs_buf_len(Arc::as_ptr(b)) },
        }
    }
}

/// Shared buffers Java holds a handle to. A handle is only a key here, so a stale or made-up one is
/// simply not found. Streams take their own reference, so releasing a handle is always safe.
static BUFFERS: Mutex<Option<HashMap<i64, Arc<QsBuf>>>> = Mutex::new(None);

fn buffers<R>(f: impl FnOnce(&mut HashMap<i64, Arc<QsBuf>>) -> R) -> R {
    let mut g = BUFFERS.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(HashMap::new))
}

#[derive(Default)]
struct SendState {
    chunks: VecDeque<Chunk>,
    off: usize,
    fin: bool,
}

struct Net {
    ep: *mut QsEndpoint,
    server: Arc<Server>,
    by_conn: HashMap<u64, Arc<Session>>,
    sends: HashMap<(u64, u64), SendState>,
    fin_seen: HashSet<(u64, u64)>,
    notified: HashSet<u64>,
    /// Send failures to report to Java: (session, stream, code).
    send_errors: Vec<(i64, u64, i32)>,
}

thread_local! {
    static NET: RefCell<Option<Net>> = const { RefCell::new(None) };
}

/// Run `f` on this thread's network state, if this thread is a server's network thread.
fn with_net<R>(f: impl FnOnce(&mut Net) -> R) -> Option<R> {
    NET.with(|n| n.borrow_mut().as_mut().map(f))
}

fn on_net_thread(server: &Server) -> bool {
    server.net_thread.get() == Some(&thread::current().id())
}

impl Net {
    fn session_for(&self, sid: i64) -> Option<Arc<Session>> {
        session(sid).filter(|s| Arc::ptr_eq(&s.server, &self.server))
    }

    fn new(ep: *mut QsEndpoint, server: Arc<Server>, seed: Option<Arc<Session>>) -> Self {
        Self {
            ep,
            server,
            by_conn: seed.map(|s| (s.conn, s)).into_iter().collect(),
            sends: HashMap::new(),
            fin_seen: HashSet::new(),
            notified: HashSet::new(),
            send_errors: Vec::new(),
        }
    }

    /// The path ID or a negative `QS_ERR_*`.
    fn open_path(
        &mut self,
        sid: i64,
        local: &dial::Local,
        remote: Option<std::net::SocketAddr>,
        backup: bool,
    ) -> i64 {
        let Some(s) = self.session_for(sid) else {
            return i64::from(QS_ERR_NOT_FOUND);
        };
        let mut peer = [0 as c_char; 64];
        // SAFETY: the endpoint lives as long as `self`; every string outlives its call.
        unsafe {
            let to = match remote {
                Some(r) => r,
                None => {
                    qs_conn_peer_addr(self.ep, s.conn, peer.as_mut_ptr(), peer.len());
                    match CStr::from_ptr(peer.as_ptr()).to_string_lossy().parse() {
                        Ok(a) => a,
                        Err(_) => return i64::from(QS_ERR_NOT_FOUND),
                    }
                }
            };
            let from = match local.bind_address(to).map(|a| CString::new(a.to_string())) {
                Ok(Ok(a)) => a,
                _ => return i64::from(QS_ERR_ARG),
            };
            let Ok(to) = CString::new(to.to_string()) else {
                return i64::from(QS_ERR_ARG);
            };
            let interface = local.interface_ptr();
            qs_path_open(
                self.ep,
                s.conn,
                from.as_ptr(),
                interface,
                to.as_ptr(),
                c_int::from(backup),
            )
        }
    }

    fn exec(&mut self, cmd: Cmd) -> i64 {
        match cmd {
            Cmd::Send { sid, stream, data } => {
                let Some(s) = self.session_for(sid) else {
                    return 0;
                };
                s.queued.fetch_add(data.len() as i64, Ordering::Relaxed);
                self.sends
                    .entry((s.conn, stream))
                    .or_default()
                    .chunks
                    .push_back(Chunk::Own(data));
                self.flush(&s, stream);
                1
            }
            Cmd::SendShared {
                sid,
                stream,
                head,
                buf,
            } => {
                let Some(s) = self.session_for(sid) else {
                    return 0;
                };
                self.queue(&s, stream, head, Some(buf));
                1
            }
            Cmd::Finish { sid, stream } => {
                let Some(s) = self.session_for(sid) else {
                    return 0;
                };
                self.sends.entry((s.conn, stream)).or_default().fin = true;
                self.flush(&s, stream);
                1
            }
            Cmd::Datagram { sid, data } => {
                let Some(s) = self.session_for(sid) else {
                    return 0;
                };
                let rc = unsafe { qs_datagram_send(self.ep, s.conn, data.as_ptr(), data.len()) };
                i64::from(rc == QS_OK)
            }
            Cmd::Open {
                sid,
                bidi,
                data,
                tail,
                reply,
            } => {
                if cancelled(&reply) {
                    return -1;
                }
                let id = self.open(sid, bidi, data, tail);
                if let Some((r, _)) = reply {
                    let _ = r.send(id);
                }
                id
            }
            Cmd::Reset { sid, stream, code } => {
                let Some(s) = self.session_for(sid) else {
                    return 0;
                };
                self.drop_backlog(&s, stream);
                i64::from(unsafe { qs_stream_reset(self.ep, s.conn, stream, code) } == QS_OK)
            }
            Cmd::StopSending { sid, stream, code } => {
                let Some(s) = self.session_for(sid) else {
                    return 0;
                };
                i64::from(unsafe { qs_stream_stop_sending(self.ep, s.conn, stream, code) } == QS_OK)
            }
            Cmd::KeepAlive { sid, ms } => {
                let Some(s) = self.session_for(sid) else {
                    return 0;
                };
                i64::from(unsafe { qs_conn_set_keep_alive(self.ep, s.conn, ms) } == QS_OK)
            }
            Cmd::Reload { cert, key, reply } => {
                if cancelled(&reply) {
                    return 0;
                }
                let ok = match (CString::new(cert), CString::new(key)) {
                    (Ok(c), Ok(k)) => {
                        let rc =
                            unsafe { qs_endpoint_reload_certs(self.ep, c.as_ptr(), k.as_ptr()) };
                        if rc != QS_OK {
                            eprintln!(
                                "quicst-jni: certificate reload failed ({rc}); the old certificate stays in use"
                            );
                        }
                        rc == QS_OK
                    }
                    _ => false,
                };
                if let Some((r, _)) = reply {
                    let _ = r.send(i64::from(ok));
                }
                i64::from(ok)
            }
            Cmd::OpenPath {
                sid,
                local,
                remote,
                backup,
                reply,
            } => {
                if cancelled(&reply) {
                    return i64::from(QS_ERR_AGAIN);
                }
                let r = self.open_path(sid, &local, remote, backup);
                if let Some((tx, _)) = reply {
                    let _ = tx.send(r);
                }
                r
            }
            Cmd::AbandonPath { sid, path, reply } => {
                if cancelled(&reply) {
                    return i64::from(QS_ERR_AGAIN);
                }
                let r = self.session_for(sid).map_or(QS_ERR_NOT_FOUND, |s| {
                    // SAFETY: the endpoint lives as long as `self`.
                    unsafe { qs_path_abandon(self.ep, s.conn, path) }
                });
                if let Some((tx, _)) = reply {
                    let _ = tx.send(i64::from(r));
                }
                i64::from(r)
            }
            Cmd::Close { sid, code, reason } => {
                let Some(s) = self.session_for(sid) else {
                    return 0;
                };
                let r = CString::new(reason.replace('\0', " ")).unwrap_or_default();
                i64::from(unsafe { qs_conn_close(self.ep, s.conn, code, r.as_ptr()) } == QS_OK)
            }
        }
    }

    fn open(&mut self, sid: i64, bidi: bool, data: Vec<u8>, tail: Option<Arc<QsBuf>>) -> i64 {
        let Some(s) = self.session_for(sid) else {
            return -1;
        };
        let mut stream = 0u64;
        let rc = unsafe { qs_stream_open(self.ep, s.conn, c_int::from(bidi), &mut stream) };
        if rc != QS_OK {
            return -1;
        }
        if !data.is_empty() || tail.is_some() {
            self.queue(&s, stream, data, tail);
        }
        stream as i64
    }

    /// Add to a stream's backlog, `head` then `tail`, and hand on what the engine takes.
    fn queue(&mut self, s: &Session, stream: u64, head: Vec<u8>, tail: Option<Arc<QsBuf>>) {
        let st = self.sends.entry((s.conn, stream)).or_default();
        let head = (!head.is_empty()).then(|| Chunk::Own(head));
        for chunk in head.into_iter().chain(tail.map(Chunk::Shared)) {
            s.queued.fetch_add(chunk.len() as i64, Ordering::Relaxed);
            st.chunks.push_back(chunk);
        }
        self.flush(s, stream);
    }

    fn drop_backlog(&mut self, s: &Session, stream: u64) {
        if let Some(st) = self.sends.remove(&(s.conn, stream)) {
            let left: usize = st.chunks.iter().map(Chunk::len).sum::<usize>()
                - st.off.min(st.chunks.front().map_or(0, Chunk::len));
            s.queued.fetch_sub(left as i64, Ordering::Relaxed);
        }
    }

    /// Hand as much of a stream's backlog to the engine as it takes.
    fn flush(&mut self, s: &Session, stream: u64) {
        let key = (s.conn, stream);
        let Some(st) = self.sends.get_mut(&key) else {
            return;
        };
        let mut failed = false;
        while let Some(front) = st.chunks.front() {
            let total = front.len();
            if st.off >= total {
                st.chunks.pop_front();
                st.off = 0;
                continue;
            }
            let n = match front {
                Chunk::Own(v) => {
                    let rest = &v[st.off..];
                    unsafe { qs_stream_write(self.ep, s.conn, stream, rest.as_ptr(), rest.len()) }
                }
                Chunk::Shared(b) => unsafe {
                    qs_stream_write_shared(
                        self.ep,
                        s.conn,
                        stream,
                        Arc::as_ptr(b),
                        st.off,
                        total - st.off,
                    )
                },
            };
            if n < 0 {
                failed = true;
                break;
            }
            let n = n as usize;
            s.queued.fetch_sub(n as i64, Ordering::Relaxed);
            st.off += n;
            if st.off >= total {
                st.chunks.pop_front();
                st.off = 0;
            } else {
                return; // blocked by flow control; retried on the next pass
            }
        }
        if failed {
            self.drop_backlog(s, stream);
            self.send_errors.push((s.id, stream, QS_ERR_STREAM_CLOSED));
            return;
        }
        let fin = st.fin;
        self.sends.remove(&key);
        if fin {
            unsafe { qs_stream_finish(self.ep, s.conn, stream) };
        }
    }

    fn flush_all(&mut self) {
        let keys: Vec<(u64, u64)> = self.sends.keys().copied().collect();
        for (conn, stream) in keys {
            if let Some(s) = self.by_conn.get(&conn).cloned() {
                self.flush(&s, stream);
            }
        }
    }

    /// Refresh each session's cached numbers; returns the sessions whose path quality moved
    /// past the configured thresholds (or changed congestion state) since the last report.
    fn refresh_stats(&mut self) -> Vec<(Arc<Session>, [i64; 8])> {
        let (pacing_delta, rtt_delta) = {
            let g = SETTINGS.lock().unwrap_or_else(|e| e.into_inner());
            (g.pacing_delta, g.rtt_delta)
        };
        let mut reports = Vec::new();
        for s in self.by_conn.values() {
            let mut info = QsConnInfo::default();
            info.struct_size = std::mem::size_of::<QsConnInfo>();
            if unsafe { qs_conn_get_stats(self.ep, s.conn, &mut info) } != QS_OK {
                continue;
            }
            let cwin = info.congestion_window;
            let state = if cwin < CWIN_CRITICAL {
                2
            } else if cwin < CWIN_LOW {
                1
            } else {
                0
            };
            let pacing = info.pacing_rate as i64;
            let mtu = info.max_datagram_size.max(1200);
            let v = [
                info.rtt_us as i64,
                cwin as i64,
                info.packets_sent.saturating_mul(mtu) as i64,
                info.packets_lost.saturating_mul(mtu) as i64,
                info.packets_sent as i64,
                info.packets_lost as i64,
                pacing,
                state,
                info.bytes_in_flight as i64,
                info.send_credit as i64,
            ];
            *s.stats.lock().unwrap_or_else(|e| e.into_inner()) = v;
            s.datagram_max
                .store(info.max_datagram_payload as i64, Ordering::Relaxed);
            let peer = if info.peer_max_datagram_frame_size > 0 {
                info.peer_max_datagram_frame_size as i64
            } else {
                -1
            };
            s.peer_frame_max.store(peer, Ordering::Relaxed);
            if info.established != 0 && (pacing_delta > 0 || rtt_delta > 0) {
                let mut last = s.reported.lock().unwrap_or_else(|e| e.into_inner());
                let moved = (pacing_delta > 0 && (pacing - last[1]).abs() >= pacing_delta)
                    || (rtt_delta > 0 && (v[0] - last[0]).abs() >= rtt_delta)
                    || state != last[2];
                if moved {
                    *last = [v[0], pacing, state];
                    reports.push((s.clone(), [v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]]));
                }
            }
        }
        reports
    }
}

// ---- callbacks into Java --------------------------------------------------------------------

fn clear_exception(env: &mut JNIEnv) {
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_describe();
        let _ = env.exception_clear();
    }
}

fn cb_established(
    env: &mut JNIEnv,
    cb: &GlobalRef,
    sid: i64,
    (kind, path): (&str, &str),
    alpn: &str,
    remote: Option<&str>,
) {
    let _ = env.with_local_frame(16, |env| -> jni::errors::Result<()> {
        let ty = env.new_string(kind)?;
        let path = env.new_string(path)?;
        let a = env.new_string(alpn)?;
        let r = match remote {
            Some(r) => JObject::from(env.new_string(r)?),
            None => JObject::null(),
        };
        let _ = env.call_method(
            cb,
            "onSessionEstablished",
            "(JLjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V",
            &[
                JValue::Long(sid),
                JValue::Object(&ty),
                JValue::Object(&path),
                JValue::Object(&a),
                JValue::Object(&r),
            ],
        );
        Ok(())
    });
    clear_exception(env);
}

fn cb_data(env: &mut JNIEnv, cb: &GlobalRef, sid: i64, stream: u64, data: &[u8], bidi: bool) {
    let _ = env.with_local_frame(8, |env| -> jni::errors::Result<()> {
        let arr = env.byte_array_from_slice(data)?;
        let _ = env.call_method(
            cb,
            "onStreamData",
            "(JJ[BZ)V",
            &[
                JValue::Long(sid),
                JValue::Long(stream as i64),
                JValue::Object(&arr),
                JValue::Bool(u8::from(bidi)),
            ],
        );
        Ok(())
    });
    clear_exception(env);
}

fn cb_simple(env: &mut JNIEnv, cb: &GlobalRef, name: &str, sig: &str, args: &[JValue]) {
    let _ = env.with_local_frame(8, |env| -> jni::errors::Result<()> {
        let _ = env.call_method(cb, name, sig, args);
        Ok(())
    });
    clear_exception(env);
}

fn cb_quality(env: &mut JNIEnv, cb: &GlobalRef, sid: i64, m: &[i64; 8]) {
    let _ = env.with_local_frame(8, |env| -> jni::errors::Result<()> {
        let arr = env.new_long_array(8)?;
        env.set_long_array_region(&arr, 0, m)?;
        let _ = env.call_method(
            cb,
            "onPathQualityChanged",
            "(J[J)V",
            &[JValue::Long(sid), JValue::Object(&arr)],
        );
        Ok(())
    });
    clear_exception(env);
}

fn cb_datagram(env: &mut JNIEnv, cb: &GlobalRef, sid: i64, data: &[u8]) {
    let _ = env.with_local_frame(8, |env| -> jni::errors::Result<()> {
        let arr = env.byte_array_from_slice(data)?;
        let _ = env.call_method(
            cb,
            "onDatagram",
            "(J[B)V",
            &[JValue::Long(sid), JValue::Object(&arr)],
        );
        Ok(())
    });
    clear_exception(env);
}

fn cb_closed(env: &mut JNIEnv, cb: &GlobalRef, sid: i64, code: u64, reason: &str) {
    let _ = env.with_local_frame(8, |env| -> jni::errors::Result<()> {
        let r = env.new_string(reason)?;
        let _ = env.call_method(
            cb,
            "onSessionClosed",
            "(JJLjava/lang/String;)V",
            &[
                JValue::Long(sid),
                JValue::Long(code as i64),
                JValue::Object(&r),
            ],
        );
        Ok(())
    });
    clear_exception(env);
}

// ---- the network thread ---------------------------------------------------------------------

fn read_stream(env: &mut JNIEnv, cb: &GlobalRef, s: &Session, stream: u64, buf: &mut [u8]) {
    let bidi = stream & 2 == 0;
    loop {
        let mut fin: c_int = 0;
        let n = with_net(|net| unsafe {
            qs_stream_read(
                net.ep,
                s.conn,
                stream,
                buf.as_mut_ptr(),
                buf.len(),
                &mut fin,
            )
        })
        .unwrap_or(-1);
        if n < 0 {
            return; // reset or gone: the RESET event reports it
        }
        if n > 0 {
            cb_data(env, cb, s.id, stream, &buf[..n as usize], bidi);
        }
        if fin != 0 {
            let first = with_net(|net| net.fin_seen.insert((s.conn, stream))).unwrap_or(false);
            if first {
                cb_simple(
                    env,
                    cb,
                    "onStreamFin",
                    "(JJ)V",
                    &[JValue::Long(s.id), JValue::Long(stream as i64)],
                );
            }
            return;
        }
        if n == 0 {
            return;
        }
    }
}

fn wt_text(ep: *mut QsEndpoint, conn: u64, field: c_int) -> Option<String> {
    // A request's headers fit in one 16 KiB HTTP/3 frame.
    let mut b = vec![0 as c_char; 16 * 1024 + 1];
    if unsafe { qs_wt_get(ep, conn, field, b.as_mut_ptr(), b.len()) } < 0 {
        return None;
    }
    Some(
        unsafe { CStr::from_ptr(b.as_ptr()) }
            .to_string_lossy()
            .into_owned(),
    )
}

/// Accept or refuse a session request by the server's policy.
fn answer_wt(ep: *mut QsEndpoint, conn: u64, policy: &WtPolicy) {
    let text = |field| wt_text(ep, conn, field);
    let (Some(path), Some(origin), Some(offered)) =
        (text(QS_WT_PATH), text(QS_WT_ORIGIN), text(QS_WT_OFFERED))
    else {
        // The client is gone.
        return;
    };
    let verdict = decide(
        &path,
        &origin,
        &offered,
        &policy.paths,
        &policy.origins,
        &policy.supported,
    );
    match verdict {
        Ok(protocol) => {
            let protocol = protocol.and_then(|p| CString::new(p).ok());
            let p = protocol.as_ref().map_or(std::ptr::null(), |p| p.as_ptr());
            let draft = unsafe { qs_wt_draft(ep, conn) };
            eprintln!("quicst-jni: WebTransport session (draft-{draft:02}) on {path:?}");
            unsafe { qs_wt_accept(ep, conn, p) };
        }
        Err(status) => {
            eprintln!(
                "quicst-jni: refused a WebTransport request ({status}): path {path:?}, origin {origin:?}"
            );
            unsafe { qs_wt_reject(ep, conn, status) };
        }
    }
}

fn handle_event(env: &mut JNIEnv, cb: &GlobalRef, ev: QsEvent, buf: &mut [u8]) {
    match ev.kind {
        QS_EV_ACCEPTED => {
            let Some(server) = with_net(|n| n.server.clone()) else {
                return;
            };
            let s = Session::new(NEXT_ID.fetch_add(1, Ordering::Relaxed), ev.conn, server);
            sessions(|m| m.insert(s.id, s.clone()));
            with_net(|n| n.by_conn.insert(ev.conn, s));
        }
        QS_EV_CONNECTED => {
            let Some((s, ep, first)) = with_net(|n| {
                let s = n.by_conn.get(&ev.conn).cloned();
                let first = n.notified.insert(ev.conn);
                s.map(|s| (s, n.ep, first))
            })
            .flatten() else {
                return;
            };
            if !first {
                return;
            }
            // A WebTransport session is named by its path and the protocol chosen for it; a
            // raw QUIC connection by its ALPN.
            let (kind, path, alpn) = if unsafe { qs_wt_draft(ep, ev.conn) } > 0 {
                (
                    "webtransport",
                    wt_text(ep, ev.conn, QS_WT_PATH).unwrap_or_default(),
                    wt_text(ep, ev.conn, QS_WT_PROTOCOL).unwrap_or_default(),
                )
            } else {
                let mut a = [0 as c_char; 64];
                let rc = unsafe { qs_conn_alpn(ep, ev.conn, a.as_mut_ptr(), a.len()) };
                let alpn = if rc >= 0 {
                    unsafe { CStr::from_ptr(a.as_ptr()) }
                        .to_string_lossy()
                        .into_owned()
                } else {
                    String::new()
                };
                ("native", "/".to_string(), alpn)
            };
            let mut pa = [0 as c_char; 64];
            let remote =
                if unsafe { qs_conn_peer_addr(ep, ev.conn, pa.as_mut_ptr(), pa.len()) } >= 0 {
                    Some(
                        unsafe { CStr::from_ptr(pa.as_ptr()) }
                            .to_string_lossy()
                            .into_owned(),
                    )
                } else {
                    None
                };
            cb_established(env, cb, s.id, (kind, &path), &alpn, remote.as_deref());
        }
        QS_EV_WT_REQUEST => {
            if let Some((ep, server)) = with_net(|n| (n.ep, n.server.clone())) {
                answer_wt(ep, ev.conn, &server.wt);
            }
        }
        QS_EV_STREAM_OPENED | QS_EV_STREAM_READABLE => {
            if let Some(s) = with_net(|n| n.by_conn.get(&ev.conn).cloned()).flatten() {
                read_stream(env, cb, &s, ev.stream, buf);
            }
        }
        QS_EV_STREAM_RESET | QS_EV_STREAM_STOPPED => {
            if let Some(s) = with_net(|n| n.by_conn.get(&ev.conn).cloned()).flatten() {
                let name = if ev.kind == QS_EV_STREAM_RESET {
                    with_net(|n| n.fin_seen.remove(&(ev.conn, ev.stream)));
                    "onStreamReset"
                } else {
                    with_net(|n| {
                        if let Some(st) = n.sends.get(&(ev.conn, ev.stream)) {
                            let left = st.chunks.iter().map(Chunk::len).sum::<usize>() as i64;
                            s.queued.fetch_sub(left, Ordering::Relaxed);
                        }
                        n.sends.remove(&(ev.conn, ev.stream));
                    });
                    "onStreamStopSending"
                };
                cb_simple(
                    env,
                    cb,
                    name,
                    "(JJJ)V",
                    &[
                        JValue::Long(s.id),
                        JValue::Long(ev.stream as i64),
                        JValue::Long(ev.code as i64),
                    ],
                );
            }
        }
        QS_EV_DATAGRAM => {
            let Some((s, ep)) =
                with_net(|n| n.by_conn.get(&ev.conn).cloned().map(|s| (s, n.ep))).flatten()
            else {
                return;
            };
            loop {
                let n = unsafe { qs_datagram_recv(ep, ev.conn, buf.as_mut_ptr(), buf.len()) };
                if n < 0 {
                    if n == i64::from(QS_ERR_TOO_SMALL) {
                        continue;
                    }
                    break;
                }
                cb_datagram(env, cb, s.id, &buf[..n as usize]);
            }
        }
        QS_EV_CLOSED => {
            let Some((s, ep)) = with_net(|n| {
                n.sends.retain(|(c, _), _| *c != ev.conn);
                n.fin_seen.retain(|(c, _)| *c != ev.conn);
                n.notified.remove(&ev.conn);
                n.by_conn.remove(&ev.conn).map(|s| (s, n.ep))
            })
            .flatten() else {
                return;
            };
            let mut r = [0 as c_char; 256];
            let reason =
                if unsafe { qs_conn_close_reason(ep, ev.conn, r.as_mut_ptr(), r.len()) } >= 0 {
                    unsafe { CStr::from_ptr(r.as_ptr()) }
                        .to_string_lossy()
                        .into_owned()
                } else {
                    String::new()
                };
            sessions(|m| m.remove(&s.id));
            cb_closed(env, cb, s.id, ev.code, &reason);
            unsafe { qs_conn_release(ep, ev.conn) };
        }
        QS_EV_PATH_USABLE | QS_EV_PATH_FAILED | QS_EV_PATH_CLOSED => {
            let Some(sid) = with_net(|n| n.by_conn.get(&ev.conn).map(|s| s.id)).flatten() else {
                return;
            };
            let what = match ev.kind {
                QS_EV_PATH_USABLE => "can carry data".to_string(),
                QS_EV_PATH_FAILED => "does not deliver".to_string(),
                _ => format!("is closed (code {:#x})", ev.code),
            };
            eprintln!(
                "quicst-jni: session {sid}: network path {} {what}",
                ev.stream
            );
        }
        _ => {}
    }
}

fn network_thread(
    server: Arc<Server>,
    ep: SendPtr<QsEndpoint>,
    vm: JavaVM,
    cb: GlobalRef,
    seed: Option<Arc<Session>>,
    first: Vec<QsEvent>,
) {
    let Ok(mut env) = vm.attach_current_thread_permanently() else {
        eprintln!("quicst-jni: cannot attach the network thread to the JVM");
        server.stop.store(true, Ordering::Release);
        servers(|m| m.remove(&server.id));
        unsafe { qs_endpoint_free(ep.0) };
        return;
    };
    let _ = server.net_thread.set(thread::current().id());
    NET.with(|n| {
        *n.borrow_mut() = Some(Net::new(ep.0, server.clone(), seed));
    });
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_loop(&server, ep.0, &mut env, &cb, first)
    }));
    if ran.is_err() {
        eprintln!("quicst-jni: the network thread panicked; closing the server");
        server.stop.store(true, Ordering::Release);
        servers(|m| m.remove(&server.id));
    }
    // Tell every live session goodbye, report the closes to Java, and release the endpoint.
    let live: Vec<Arc<Session>> =
        with_net(|n| n.by_conn.values().cloned().collect()).unwrap_or_default();
    if let Ok(why) = CString::new("server stopping") {
        for s in &live {
            unsafe { qs_conn_close(ep.0, s.conn, 0, why.as_ptr()) };
        }
        for _ in 0..5 {
            unsafe { qs_poll(ep.0, 10) };
        }
    }
    sessions(|m| {
        for s in &live {
            m.remove(&s.id);
        }
    });
    for s in &live {
        cb_closed(&mut env, &cb, s.id, 0, "server stopped");
    }
    // Anything still queued is dropped; dropping a reply sender wakes its waiting caller now.
    server
        .cmds
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    NET.with(|n| *n.borrow_mut() = None);
    servers(|m| m.remove(&server.id));
    unsafe {
        qs_endpoint_free(ep.0);
    }
}

/// `first` are events raised before this thread took the endpoint over.
fn run_loop(
    server: &Arc<Server>,
    ep: *mut QsEndpoint,
    env: &mut JNIEnv,
    cb: &GlobalRef,
    first: Vec<QsEvent>,
) {
    let mut buf = vec![0u8; READ_BUF];
    for ev in first {
        handle_event(env, cb, ev, &mut buf);
    }
    let mut next_stats = Instant::now();
    while !server.stop.load(Ordering::Acquire) {
        let cmds: Vec<Cmd> = server
            .cmds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .collect();
        let backlog = with_net(|n| {
            for c in cmds {
                n.exec(c);
            }
            n.flush_all();
            !n.sends.is_empty()
        })
        .unwrap_or(false);
        if unsafe { qs_poll(ep, if backlog { 2 } else { 50 }) } != QS_OK {
            // A failing poll must not turn this thread into a busy loop.
            thread::sleep(Duration::from_millis(5));
        }
        let mut events = Vec::new();
        loop {
            let mut ev = QsEvent::default();
            if unsafe { qs_next_event(ep, &mut ev) } == 0 {
                break;
            }
            events.push(ev);
        }
        for ev in events {
            handle_event(env, cb, ev, &mut buf);
        }
        if server.oneshot && with_net(|n| n.by_conn.is_empty()).unwrap_or(true) {
            break;
        }
        for (sid, stream, code) in
            with_net(|n| std::mem::take(&mut n.send_errors)).unwrap_or_default()
        {
            cb_simple(
                env,
                cb,
                "onStreamSendError",
                "(JJI)V",
                &[
                    JValue::Long(sid),
                    JValue::Long(stream as i64),
                    JValue::Int(code),
                ],
            );
        }
        if Instant::now() >= next_stats {
            for (s, m) in with_net(Net::refresh_stats).unwrap_or_default() {
                cb_quality(env, cb, s.id, &m);
            }
            next_stats = Instant::now() + Duration::from_millis(200);
        }
    }
}

// ---- JNI entry points -----------------------------------------------------------------------

/// Dial a client connection, then become its network thread. `sid` is already registered, so
/// Java may close it while the handshake is still running.
fn client_thread(
    server: Arc<Server>,
    sid: i64,
    attempts: Vec<dial::Attempt>,
    name: CString,
    vm: JavaVM,
    cb: GlobalRef,
) {
    let mut closed = (0, "server stopped".to_string());
    let dialed = dial::race(attempts, &name, dial::STAGGER, || {
        if server.stop.load(Ordering::Acquire) {
            return true;
        }
        match server.take_close(sid) {
            Some(c) => {
                closed = c;
                true
            }
            None => false,
        }
    });
    let (code, reason) = match dialed {
        Ok(d) => {
            let waker = unsafe { qs_waker_new(d.ep) };
            if waker.is_null() {
                unsafe { qs_endpoint_free(d.ep) };
                (0, "cannot create the client waker".to_string())
            } else {
                let _ = server.waker.set(SendPtr(waker));
                let sess = Session::new(sid, d.conn, server.clone());
                sessions(|m| m.insert(sid, sess.clone()));
                network_thread(server, SendPtr(d.ep), vm, cb, Some(sess), d.events);
                return;
            }
        }
        Err(dial::DialError::Aborted) => closed,
        Err(dial::DialError::Failed { code, reason }) => (code, reason),
    };
    sessions(|m| m.remove(&sid));
    servers(|m| m.remove(&server.id));
    match vm.attach_current_thread_permanently() {
        Ok(mut env) => cb_closed(&mut env, &cb, sid, code, &reason),
        Err(_) => eprintln!("quicst-jni: cannot attach the network thread to the JVM"),
    }
}

fn jstr(env: &mut JNIEnv, s: &JString) -> Option<String> {
    env.get_string(s).ok().map(Into::into)
}

/// `None` for null.
fn jstr_or_null(env: &mut JNIEnv, s: &JString) -> Option<String> {
    (!s.is_null()).then(|| jstr(env, s)).flatten()
}

/// A Java `String[]` without its nulls.
fn jstrings(env: &mut JNIEnv, a: &JObjectArray) -> Option<Vec<String>> {
    if a.is_null() {
        return Some(Vec::new());
    }
    let n = env.get_array_length(a).ok()?;
    let mut out = Vec::new();
    for i in 0..n {
        let item = JString::from(env.get_object_array_element(a, i).ok()?);
        if !item.is_null() {
            out.push(jstr(env, &item)?);
            env.delete_local_ref(item).ok()?;
        }
    }
    Some(out)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_initRuntimeNative(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| JNI_TRUE)).unwrap_or(JNI_FALSE)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_shutdownRuntimeNative(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| JNI_TRUE)).unwrap_or(JNI_FALSE)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_configureNative(
    mut env: JNIEnv,
    _class: JClass,
    alpn: JString,
    max_datagram: jint,
    keep_alive_ms: jint,
    idle_ms: jint,
    max_data: jlong,
    max_stream_data: jlong,
    max_streams: jlong,
) -> jboolean {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(alpn) = jstr(&mut env, &alpn) else {
            return JNI_FALSE;
        };
        let mut s = SETTINGS.lock().unwrap_or_else(|e| e.into_inner());
        s.alpn = alpn;
        s.max_datagram = max_datagram.max(0) as u32;
        s.keep_alive_ms = keep_alive_ms.max(0) as u32;
        s.idle_ms = idle_ms.max(0) as u32;
        s.max_data = max_data.max(0) as u64;
        s.max_stream_data = max_stream_data.max(0) as u64;
        s.max_streams = max_streams.max(0) as u64;
        JNI_TRUE
    }))
    .unwrap_or(JNI_FALSE)
}

/// Which WebTransport session requests the next server accepts: the paths (without query) and
/// the `Origin` values, `*` allowing any. A request without `Origin` is allowed.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_configureWebTransportNative(
    mut env: JNIEnv,
    _class: JClass,
    accepted_paths: JObjectArray,
    allowed_origins: JObjectArray,
) -> jboolean {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (Some(paths), Some(origins)) = (
            jstrings(&mut env, &accepted_paths),
            jstrings(&mut env, &allowed_origins),
        ) else {
            return JNI_FALSE;
        };
        let mut s = SETTINGS.lock().unwrap_or_else(|e| e.into_inner());
        s.wt_paths = paths;
        s.wt_origins = origins;
        JNI_TRUE
    }))
    .unwrap_or(JNI_FALSE)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_createServerNative(
    mut env: JNIEnv,
    _class: JClass,
    host: JString,
    port: jint,
    cert: JString,
    key: JString,
    callback: JObject,
) -> jlong {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (Some(host), Some(cert), Some(key)) = (
            jstr(&mut env, &host),
            jstr(&mut env, &cert),
            jstr(&mut env, &key),
        ) else {
            return -1;
        };
        let Ok(vm) = env.get_java_vm() else { return -1 };
        let Ok(cb) = env.new_global_ref(&callback) else {
            return -1;
        };
        let set = SETTINGS.lock().unwrap_or_else(|e| e.into_inner());
        let (Ok(alpn), Ok(cert_c), Ok(key_c), Ok(addr)) = (
            CString::new(set.alpn.clone()),
            CString::new(cert),
            CString::new(key),
            CString::new(if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            }),
        ) else {
            return -1;
        };
        let pref_c = set
            .preferred_addr
            .clone()
            .and_then(|a| CString::new(a).ok());
        let mut cfg = QsConfig::default();
        let policy = WtPolicy {
            paths: set.wt_paths.clone(),
            origins: set.wt_origins.clone(),
            supported: set.alpn.split(',').map(|p| p.trim().to_string()).collect(),
        };
        cfg.enable_webtransport = c_int::from(policy.supported.iter().any(|p| p == "h3"));
        cfg.preferred_addr = pref_c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr());
        // QUICST_CONGESTION_CONTROL=newreno|cubic|bbr picks the algorithm for every connection
        // this server accepts (the Java settings do not carry it yet).
        cfg.congestion_control = match std::env::var("QUICST_CONGESTION_CONTROL").as_deref() {
            Ok("cubic") => 1,
            Ok("bbr") => 2,
            _ => 0,
        };
        cfg.alpn = alpn.as_ptr();
        cfg.cert_path = cert_c.as_ptr();
        cfg.key_path = key_c.as_ptr();
        if set.idle_ms > 0 {
            cfg.idle_timeout_ms = set.idle_ms;
        }
        if set.max_streams > 0 {
            cfg.max_streams_bidi = set.max_streams;
            cfg.max_streams_uni = set.max_streams;
        }
        if set.max_data > 0 {
            cfg.initial_max_data = set.max_data;
        }
        if set.max_stream_data > 0 {
            cfg.initial_max_stream_data = set.max_stream_data;
        }
        cfg.max_datagram_size = set.max_datagram;
        cfg.keep_alive_ms = set.keep_alive_ms;
        cfg.max_paths = set.max_paths;
        let set_secret_snapshot = set.reset_secret;
        let ticket_key = set.ticket_key;
        cfg.enable_0rtt = c_int::from(set.zero_rtt);
        if let Some(k) = ticket_key.as_ref() {
            cfg.ticket_key = k.as_ptr();
            cfg.ticket_key_len = k.len();
        }
        drop(set);

        let mut err = [0 as c_char; 256];
        let ep = unsafe { qs_endpoint_new(&cfg, 1, err.as_mut_ptr(), err.len()) };
        if ep.is_null() {
            let m = unsafe { CStr::from_ptr(err.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            eprintln!("quicst-jni: cannot create the endpoint: {m}");
            return -1;
        }
        if let Some(k) = set_secret_snapshot {
            unsafe { qs_endpoint_set_secret(ep, k.as_ptr()) };
        }
        let worker = SETTINGS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .worker
            .take();
        let bound = match worker {
            Some((i, n)) => unsafe { qs_bind_reuseport(ep, addr.as_ptr(), i, n) },
            None => unsafe { qs_bind(ep, addr.as_ptr()) },
        };
        if bound != QS_OK {
            let mut m = [0 as c_char; 256];
            unsafe { qs_last_error(ep, m.as_mut_ptr(), m.len()) };
            let m = unsafe { CStr::from_ptr(m.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            eprintln!("quicst-jni: cannot bind {host}:{port}: {m}");
            unsafe { qs_endpoint_free(ep) };
            return -1;
        }
        let waker = unsafe { qs_waker_new(ep) };
        if waker.is_null() {
            unsafe { qs_endpoint_free(ep) };
            return -1;
        }
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let server = Arc::new(Server {
            id,
            cmds: Mutex::new(VecDeque::new()),
            stop: AtomicBool::new(false),
            waker: OnceLock::from(SendPtr(waker)),
            thread: Mutex::new(None),
            net_thread: OnceLock::new(),
            oneshot: false,
            wt: policy,
        });
        servers(|m| m.insert(id, server.clone()));
        let s2 = server.clone();
        let ep_ptr = SendPtr(ep);
        match thread::Builder::new()
            .name(format!("quicst-net-{id}"))
            .spawn(move || network_thread(s2, ep_ptr, vm, cb, None, Vec::new()))
        {
            Ok(h) => {
                *server.thread.lock().unwrap_or_else(|e| e.into_inner()) = Some(h);
                id
            }
            Err(_) => {
                servers(|m| m.remove(&id));
                unsafe { qs_endpoint_free(ep) };
                -1
            }
        }
    }))
    .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_stopServerNative(
    _env: JNIEnv,
    _class: JClass,
    server_id: jlong,
) -> jboolean {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(server) = servers(|m| m.remove(&server_id)) else {
            return JNI_FALSE;
        };
        server.stop.store(true, Ordering::Release);
        server.wake();
        let handle = server
            .thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(h) = handle
            && !on_net_thread(&server)
        {
            let _ = h.join();
        }
        JNI_TRUE
    }))
    .unwrap_or(JNI_FALSE)
}

/// Queue (or, on the network thread, run) a command. Returns the command's result.
fn submit(sid: i64, cmd: Cmd) -> i64 {
    let Some(s) = session(sid) else { return 0 };
    let server = s.server.clone();
    if on_net_thread(&server) {
        return with_net(|n| n.exec(cmd)).unwrap_or(0);
    }
    if server.stop.load(Ordering::Acquire) {
        return 0;
    }
    {
        let mut q = server.cmds.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() >= MAX_QUEUED_CMDS {
            return 0;
        }
        q.push_back(cmd);
    }
    server.wake();
    1
}

fn bytes(env: &JNIEnv, a: &JByteArray) -> Vec<u8> {
    if a.is_null() {
        Vec::new()
    } else {
        env.convert_byte_array(a).unwrap_or_default()
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_sendStreamDataNative(
    env: JNIEnv,
    _class: JClass,
    sid: jlong,
    stream: jlong,
    data: JByteArray,
) -> jboolean {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let data = bytes(&env, &data);
        jboolean::from(
            submit(
                sid,
                Cmd::Send {
                    sid,
                    stream: stream as u64,
                    data,
                },
            ) != 0,
        )
    }))
    .unwrap_or(JNI_FALSE)
}

/// Copy `data` once into a buffer that can be sent on many streams without further copies.
/// Returns a handle (never 0 on success) to give to `sendStreamSharedNative` and, when no more
/// sends will use it, to `releaseSharedBufferNative`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_createSharedBufferNative(
    env: JNIEnv,
    _class: JClass,
    data: JByteArray,
) -> jlong {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let data = bytes(&env, &data);
        // SAFETY: pointer and length of a live vector; qs_buf_new copies them.
        let raw = unsafe { qs_buf_new(data.as_ptr(), data.len()) };
        if raw.is_null() {
            return 0;
        }
        // SAFETY: a fresh buffer this function owns.
        let buf = Arc::new(unsafe { *Box::from_raw(raw) });
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        buffers(|b| b.insert(id, buf));
        id
    }))
    .unwrap_or(0)
}

/// Drop a handle. Streams still sending the buffer keep it until the bytes are acknowledged.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_releaseSharedBufferNative(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jboolean {
    std::panic::catch_unwind(|| jboolean::from(buffers(|b| b.remove(&handle)).is_some()))
        .unwrap_or(JNI_FALSE)
}

/// Send `head` (may be empty) and then the whole of a shared buffer on a stream, without copying
/// the buffer.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_sendStreamSharedNative(
    env: JNIEnv,
    _class: JClass,
    sid: jlong,
    stream: jlong,
    head: JByteArray,
    handle: jlong,
) -> jboolean {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(buf) = buffers(|b| b.get(&handle).cloned()) else {
            return JNI_FALSE;
        };
        let cmd = Cmd::SendShared {
            sid,
            stream: stream as u64,
            head: bytes(&env, &head),
            buf,
        };
        jboolean::from(submit(sid, cmd) != 0)
    }))
    .unwrap_or(JNI_FALSE)
}

/// `createUnidirectionalStreamNative` with a shared buffer sent after `head`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_createUnidirectionalStreamSharedNative(
    env: JNIEnv,
    _class: JClass,
    sid: jlong,
    head: JByteArray,
    handle: jlong,
) -> jlong {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        match buffers(|b| b.get(&handle).cloned()) {
            Some(buf) => open_stream(&env, sid, false, &head, Some(buf)),
            None => -1,
        }
    }))
    .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_finishStreamNative(
    _env: JNIEnv,
    _class: JClass,
    sid: jlong,
    stream: jlong,
) -> jboolean {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        jboolean::from(
            submit(
                sid,
                Cmd::Finish {
                    sid,
                    stream: stream as u64,
                },
            ) != 0,
        )
    }))
    .unwrap_or(JNI_FALSE)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_sendDatagramNative(
    env: JNIEnv,
    _class: JClass,
    sid: jlong,
    data: JByteArray,
) -> jboolean {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let data = bytes(&env, &data);
        // Refuse what can never fit; a full queue drops silently, as datagrams may.
        if let Some(s) = session(sid) {
            let max = s.datagram_max.load(Ordering::Relaxed);
            if max > 0 && data.len() as i64 > max {
                return JNI_FALSE;
            }
        }
        jboolean::from(submit(sid, Cmd::Datagram { sid, data }) != 0)
    }))
    .unwrap_or(JNI_FALSE)
}

fn open_stream(
    env: &JNIEnv,
    sid: i64,
    bidi: bool,
    data: &JByteArray,
    tail: Option<Arc<QsBuf>>,
) -> jlong {
    let data = bytes(env, data);
    let open = |reply| Cmd::Open {
        sid,
        bidi,
        data,
        tail,
        reply,
    };
    ask(sid, open).unwrap_or(-1)
}

/// Run a command on the network thread of `sid` and wait for its result; `None` if the session is
/// gone or the thread does not get to it in time, and then it will not run it later.
fn ask(sid: i64, cmd: impl FnOnce(Option<Reply>) -> Cmd) -> Option<i64> {
    let s = session(sid)?;
    if on_net_thread(&s.server) {
        return with_net(|n| n.exec(cmd(None)));
    }
    if s.server.stop.load(Ordering::Acquire) {
        return None;
    }
    let (tx, rx) = mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    s.server
        .cmds
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push_back(cmd(Some((tx, cancel.clone()))));
    s.server.wake();
    let r = rx.recv_timeout(Duration::from_secs(5)).ok();
    if r.is_none() {
        cancel.store(true, Ordering::Release);
    }
    r
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_createUnidirectionalStreamNative(
    env: JNIEnv,
    _class: JClass,
    sid: jlong,
    data: JByteArray,
) -> jlong {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        open_stream(&env, sid, false, &data, None)
    }))
    .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_createBidirectionalStreamNative(
    env: JNIEnv,
    _class: JClass,
    sid: jlong,
    data: JByteArray,
) -> jlong {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        open_stream(&env, sid, true, &data, None)
    }))
    .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_resetStreamNative(
    _env: JNIEnv,
    _class: JClass,
    sid: jlong,
    stream: jlong,
    code: jlong,
) -> jboolean {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        jboolean::from(
            submit(
                sid,
                Cmd::Reset {
                    sid,
                    stream: stream as u64,
                    code: code as u64,
                },
            ) != 0,
        )
    }))
    .unwrap_or(JNI_FALSE)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_stopSendingNative(
    _env: JNIEnv,
    _class: JClass,
    sid: jlong,
    stream: jlong,
    code: jlong,
) -> jboolean {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        jboolean::from(
            submit(
                sid,
                Cmd::StopSending {
                    sid,
                    stream: stream as u64,
                    code: code as u64,
                },
            ) != 0,
        )
    }))
    .unwrap_or(JNI_FALSE)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_closeSessionNative(
    mut env: JNIEnv,
    _class: JClass,
    sid: jlong,
    code: jlong,
    reason: JString,
) -> jboolean {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let reason = jstr(&mut env, &reason).unwrap_or_default();
        jboolean::from(
            submit(
                sid,
                Cmd::Close {
                    sid,
                    code: code as u64,
                    reason,
                },
            ) != 0,
        )
    }))
    .unwrap_or(JNI_FALSE)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_getPathQualityNative(
    env: JNIEnv,
    _class: JClass,
    sid: jlong,
) -> jlongArray {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(s) = session(sid) else {
            return std::ptr::null_mut();
        };
        let v = *s.stats.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(arr) = env.new_long_array(8) else {
            return std::ptr::null_mut();
        };
        if env.set_long_array_region(&arr, 0, &v[..8]).is_err() {
            return std::ptr::null_mut();
        }
        arr.into_raw()
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_getCongestionStateNative(
    _env: JNIEnv,
    _class: JClass,
    sid: jlong,
) -> jint {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        session(sid).map_or(0, |s| {
            s.stats.lock().unwrap_or_else(|e| e.into_inner())[7] as jint
        })
    }))
    .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_getQueuedSendBytesNative(
    _env: JNIEnv,
    _class: JClass,
    sid: jlong,
) -> jlong {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        session(sid).map_or(-1, |s| s.queued.load(Ordering::Relaxed).max(0))
    }))
    .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_getPeerMaxDatagramFrameSizeNative(
    _env: JNIEnv,
    _class: JClass,
    sid: jlong,
) -> jlong {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        session(sid).map_or(-1, |s| s.peer_frame_max.load(Ordering::Relaxed))
    }))
    .unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_getSendDiagnosticsNative(
    env: JNIEnv,
    _class: JClass,
    sid: jlong,
) -> jlongArray {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(s) = session(sid) else {
            return std::ptr::null_mut();
        };
        let v = *s.stats.lock().unwrap_or_else(|e| e.into_inner());
        // cwin, bytes in flight, rtt, pacing rate, connection credit left, streams blocked by peer
        // credit (not tracked: 0).
        let d = [v[1], v[8], v[0], v[6], v[9], 0];
        let Ok(arr) = env.new_long_array(6) else {
            return std::ptr::null_mut();
        };
        if env.set_long_array_region(&arr, 0, &d).is_err() {
            return std::ptr::null_mut();
        }
        arr.into_raw()
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_enableKeepAliveNative(
    _env: JNIEnv,
    _class: JClass,
    sid: jlong,
    interval_ms: jlong,
) -> jboolean {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let ms = interval_ms.clamp(0, i64::from(u32::MAX)) as u32;
        jboolean::from(submit(sid, Cmd::KeepAlive { sid, ms }) != 0)
    }))
    .unwrap_or(JNI_FALSE)
}

/// Stateless reset secret shared across a pool of relays (picoquic's reset seed). At least 16
/// bytes; it is repeated to fill the 32 the engine uses.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_configureSecretsNative(
    env: JNIEnv,
    _class: JClass,
    reset_seed: JByteArray,
) -> jboolean {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let b = bytes(&env, &reset_seed);
        let mut s = SETTINGS.lock().unwrap_or_else(|e| e.into_inner());
        if b.is_empty() {
            s.reset_secret = None;
            return JNI_TRUE;
        }
        if b.len() < 16 {
            return JNI_FALSE;
        }
        let mut k = [0u8; 32];
        for (i, o) in k.iter_mut().enumerate() {
            *o = b[i % b.len()];
        }
        s.reset_secret = Some(k);
        JNI_TRUE
    }))
    .unwrap_or(JNI_FALSE)
}

/// Session ticket key (32 bytes; 16 or more are accepted and repeated to 32) shared across a
/// pool of relays, and whether to accept 0-RTT. Both apply to servers created afterwards. An
/// empty key leaves tickets per process.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_configureTicketsNative(
    env: JNIEnv,
    _class: JClass,
    ticket_key: JByteArray,
    zero_rtt: jboolean,
) -> jboolean {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let b = bytes(&env, &ticket_key);
        let mut s = SETTINGS.lock().unwrap_or_else(|e| e.into_inner());
        s.zero_rtt = zero_rtt != JNI_FALSE;
        if b.is_empty() {
            s.ticket_key = None;
            return JNI_TRUE;
        }
        if b.len() < 16 {
            return JNI_FALSE;
        }
        let mut k = [0u8; 32];
        for (i, o) in k.iter_mut().enumerate() {
            *o = b[i % b.len()];
        }
        s.ticket_key = Some(k);
        JNI_TRUE
    }))
    .unwrap_or(JNI_FALSE)
}

/// The address servers created afterwards offer to clients as their preferred address (RFC 9000
/// section 9.6), "ip:port"; null or empty clears it. The listening socket must receive datagrams
/// there, for example a second address on a wildcard-bound socket. False if it does not parse.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_configurePreferredAddressNative(
    mut env: JNIEnv,
    _class: JClass,
    addr: JString,
) -> jboolean {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let a = if addr.is_null() {
            None
        } else {
            jstr(&mut env, &addr).filter(|a| !a.is_empty())
        };
        if let Some(a) = &a
            && a.parse::<std::net::SocketAddr>().is_err()
        {
            return JNI_FALSE;
        }
        let mut s = SETTINGS.lock().unwrap_or_else(|e| e.into_inner());
        s.preferred_addr = a;
        JNI_TRUE
    }))
    .unwrap_or(JNI_FALSE)
}

/// Make the next `createServerNative` member `index` of `count` servers sharing one UDP port
/// (`SO_REUSEPORT`, Linux), steered by connection ID so a connection stays on its server even
/// when the client changes address. Create the servers one after another with index 0, 1, ... and
/// the same concrete port (member 0 may use port 0 if the others then use the port it got).
/// `count` 0 or 1 clears it. False if `index` is not below `count` or `count` exceeds 256.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_configureWorkerNative(
    _env: JNIEnv,
    _class: JClass,
    index: jint,
    count: jint,
) -> jboolean {
    std::panic::catch_unwind(|| {
        let mut s = SETTINGS.lock().unwrap_or_else(|e| e.into_inner());
        if count <= 1 {
            s.worker = None;
            return JNI_TRUE;
        }
        if count > 256 || index < 0 || index >= count {
            return JNI_FALSE;
        }
        s.worker = Some((index as u32, count as u32));
        JNI_TRUE
    })
    .unwrap_or(JNI_FALSE)
}

/// Let connections of servers and clients created afterwards use up to `max_paths` network paths
/// at once (RFC 10069), if the peer allows it too; 0 or 1 turns this off. False if it is not in
/// 0..=8.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_configureMultipathNative(
    _env: JNIEnv,
    _class: JClass,
    max_paths: jint,
) -> jboolean {
    std::panic::catch_unwind(|| {
        let Some(n) = u32::try_from(max_paths).ok().filter(|n| *n <= 8) else {
            return JNI_FALSE;
        };
        SETTINGS.lock().unwrap_or_else(|e| e.into_inner()).max_paths = n;
        JNI_TRUE
    })
    .unwrap_or(JNI_FALSE)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_configurePathQualityThresholdsNative(
    _env: JNIEnv,
    _class: JClass,
    pacing_delta_bps: jlong,
    rtt_delta_us: jlong,
) {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut s = SETTINGS.lock().unwrap_or_else(|e| e.into_inner());
        s.pacing_delta = pacing_delta_bps.max(0);
        s.rtt_delta = rtt_delta_us.max(0);
    }))
    .unwrap_or(())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstServer_reloadCertificatesNative(
    mut env: JNIEnv,
    _class: JClass,
    server_id: jlong,
    cert_path: JString,
    key_path: JString,
) -> jboolean {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (Some(cert), Some(key)) = (jstr(&mut env, &cert_path), jstr(&mut env, &key_path))
        else {
            return JNI_FALSE;
        };
        let Some(server) = servers(|m| m.get(&server_id).cloned()) else {
            return JNI_FALSE;
        };
        if on_net_thread(&server) {
            return jboolean::from(
                with_net(|n| {
                    n.exec(Cmd::Reload {
                        cert,
                        key,
                        reply: None,
                    })
                })
                .unwrap_or(0)
                    != 0,
            );
        }
        // Synchronous: the caller may delete the files as soon as this returns.
        let (tx, rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        server
            .cmds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_back(Cmd::Reload {
                cert,
                key,
                reply: Some((tx, cancel.clone())),
            });
        server.wake();
        jboolean::from(
            rx.recv_timeout(Duration::from_secs(5)).unwrap_or_else(|_| {
                cancel.store(true, Ordering::Release);
                0
            }) != 0,
        )
    }))
    .unwrap_or(JNI_FALSE)
}

/// Dial a peer relay: one client endpoint and network thread per connection (peer links are few
/// and long-lived). Returns the session id at once; `onEstablished` follows the handshake.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstClient_connectNative(
    mut env: JNIEnv,
    _class: JClass,
    host: JString,
    port: jint,
    alpn: JString,
    insecure: jboolean,
    ca_file: JString,
    callback: JObject,
) -> jlong {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (Some(host), Some(alpn)) = (jstr(&mut env, &host), jstr(&mut env, &alpn)) else {
            return -1;
        };
        let ca = if ca_file.as_raw().is_null() {
            None
        } else {
            jstr(&mut env, &ca_file).filter(|c| !c.is_empty())
        };
        let Ok(vm) = env.get_java_vm() else { return -1 };
        let Ok(cb) = env.new_global_ref(&callback) else {
            return -1;
        };
        // Resolve here: the engine dials an address and takes the name for certificate checks.
        let targets = std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port as u16))
            .map(|a| dial::order(a.collect()))
            .unwrap_or_default();
        if targets.is_empty() {
            eprintln!("quicst-jni: cannot resolve {host}");
            return -1;
        }
        let (Ok(alpn_c), Ok(name_c), Ok(ca_c)) = (
            CString::new(alpn),
            CString::new(host.clone()),
            CString::new(ca.unwrap_or_default()),
        ) else {
            return -1;
        };
        let mut cfg = QsConfig::default();
        cfg.congestion_control = match std::env::var("QUICST_CONGESTION_CONTROL").as_deref() {
            Ok("cubic") => 1,
            Ok("bbr") => 2,
            _ => 0,
        };
        cfg.alpn = alpn_c.as_ptr();
        if !ca_c.as_bytes().is_empty() {
            cfg.ca_path = ca_c.as_ptr();
        }
        cfg.insecure_skip_verify = c_int::from(insecure != JNI_FALSE);
        let local;
        {
            let set = SETTINGS.lock().unwrap_or_else(|e| e.into_inner());
            if set.idle_ms > 0 {
                cfg.idle_timeout_ms = set.idle_ms;
            }
            if set.max_streams > 0 {
                cfg.max_streams_bidi = set.max_streams;
                cfg.max_streams_uni = set.max_streams;
            }
            if set.max_data > 0 {
                cfg.initial_max_data = set.max_data;
            }
            if set.max_stream_data > 0 {
                cfg.initial_max_stream_data = set.max_stream_data;
            }
            cfg.max_datagram_size = set.max_datagram;
            cfg.keep_alive_ms = set.keep_alive_ms;
            cfg.max_paths = set.max_paths;
            local = set.client_local.clone();
        }
        let mut attempts = Vec::new();
        for target in targets {
            match dial::Attempt::new(&cfg, target, &local) {
                Ok(a) => attempts.push(a),
                Err(e) => eprintln!("quicst-jni: cannot create the client endpoint: {e}"),
            }
        }
        if attempts.is_empty() {
            return -1;
        }
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let server = Server::outbound(id);
        let sid = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        servers(|m| m.insert(id, server.clone()));
        sessions(|m| m.insert(sid, Session::new(sid, 0, server.clone())));
        let s2 = server.clone();
        match thread::Builder::new()
            .name(format!("quicst-client-{id}"))
            .spawn(move || client_thread(s2, sid, attempts, name_c, vm, cb))
        {
            Ok(h) => {
                *server.thread.lock().unwrap_or_else(|e| e.into_inner()) = Some(h);
                sid
            }
            Err(_) => {
                servers(|m| m.remove(&id));
                sessions(|m| m.remove(&sid));
                -1
            }
        }
    }))
    .unwrap_or(-1)
}

/// Where clients created afterwards bind: an IP address of this machine, the name of a network
/// interface (Linux), or both; null or empty means any. One of them is needed for
/// `openPathNative`. False if the address does not parse.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstClient_configureInterfaceNative(
    mut env: JNIEnv,
    _class: JClass,
    local_address: JString,
    interface_name: JString,
) -> jboolean {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (a, i) = (
            jstr_or_null(&mut env, &local_address),
            jstr_or_null(&mut env, &interface_name),
        );
        let Some(l) = dial::Local::parse(a, i) else {
            return JNI_FALSE;
        };
        SETTINGS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .client_local = l;
        JNI_TRUE
    }))
    .unwrap_or(JNI_FALSE)
}

/// Open another network path for a client connection: from an IP address and/or interface of this
/// machine, to `remote` ("ip:port"; null or empty: the peer's address in use). A backup path
/// carries data only while no other works. Returns the path ID or a negative `QS_ERR_*`:
/// `QS_ERR_STATE` (-3) until the handshake is confirmed or if the peer does not allow it,
/// `QS_ERR_AGAIN` (-5) while no path is free, `QS_ERR_IO` (-4) for the socket.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstClient_openPathNative(
    mut env: JNIEnv,
    _class: JClass,
    client: jlong,
    local: JString,
    interface_name: JString,
    remote: JString,
    backup: jboolean,
) -> jlong {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (a, i) = (
            jstr_or_null(&mut env, &local),
            jstr_or_null(&mut env, &interface_name),
        );
        let remote = jstr_or_null(&mut env, &remote).filter(|r| !r.is_empty());
        let (Some(local), Ok(remote)) = (
            dial::Local::parse(a, i),
            remote.map(|r| r.parse()).transpose(),
        ) else {
            return i64::from(QS_ERR_ARG);
        };
        let open = |reply| Cmd::OpenPath {
            sid: client,
            local,
            remote,
            backup: backup != JNI_FALSE,
            reply,
        };
        ask(client, open).unwrap_or(i64::from(QS_ERR_NOT_FOUND))
    }))
    .unwrap_or(i64::from(QS_ERR_INTERNAL))
}

/// Stop using a network path of a client connection. 0, or a negative `QS_ERR_*`: `QS_ERR_STATE`
/// (-3) if no other path would remain.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_red5_server_net_quicst_QuicstClient_abandonPathNative(
    _env: JNIEnv,
    _class: JClass,
    client: jlong,
    path: jlong,
) -> jint {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Ok(path) = u64::try_from(path) else {
            return QS_ERR_NOT_FOUND;
        };
        let abandon = |reply| Cmd::AbandonPath {
            sid: client,
            path,
            reply,
        };
        ask(client, abandon).map_or(QS_ERR_NOT_FOUND, |r| r as jint)
    }))
    .unwrap_or(QS_ERR_INTERNAL)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(path: &str, origin: Option<&str>, protocols: &[&str]) -> (String, String, String) {
        (
            path.into(),
            origin.unwrap_or("").into(),
            protocols.join(","),
        )
    }

    fn list(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn run(
        r: (String, String, String),
        paths: &[&str],
        origins: &[&str],
    ) -> Result<Option<String>, u16> {
        let supported = list(&["h3", "moqt-18", "moqt-17"]);
        decide(&r.0, &r.1, &r.2, &list(paths), &list(origins), &supported)
    }

    #[test]
    fn an_unknown_path_is_404() {
        assert_eq!(run(req("/other", None, &[]), &["/moq"], &[]), Err(404));
        // Nothing configured accepts nothing.
        assert_eq!(run(req("/moq", None, &[]), &[], &[]), Err(404));
    }

    #[test]
    fn the_query_is_not_part_of_the_path() {
        assert_eq!(
            run(req("/moq?token=a", None, &[]), &["/moq"], &[]),
            Ok(None)
        );
    }

    #[test]
    fn an_origin_must_be_allowed_and_none_is_allowed() {
        let bad = Some("https://evil.test");
        let good = Some("https://app.test");
        let origins = ["https://app.test"];
        assert_eq!(run(req("/moq", bad, &[]), &["/moq"], &origins), Err(403));
        assert_eq!(run(req("/moq", good, &[]), &["/moq"], &origins), Ok(None));
        assert_eq!(run(req("/moq", bad, &[]), &["/moq"], &["*"]), Ok(None));
        assert_eq!(run(req("/moq", bad, &[]), &["/moq"], &[]), Err(403));
        assert_eq!(run(req("/moq", None, &[]), &["/moq"], &origins), Ok(None));
    }

    #[test]
    fn the_first_offered_protocol_we_speak_is_chosen() {
        let r = req("/moq", None, &["moqt-99", "moqt-17", "moqt-18"]);
        assert_eq!(run(r, &["/moq"], &[]), Ok(Some("moqt-17".into())));
    }

    #[test]
    fn offers_with_nothing_in_common_are_400() {
        assert_eq!(
            run(req("/moq", None, &["moqt-99"]), &["/moq"], &[]),
            Err(400)
        );
        // The HTTP/3 ALPN is not an application protocol.
        assert_eq!(run(req("/moq", None, &["h3"]), &["/moq"], &[]), Err(400));
    }
}
