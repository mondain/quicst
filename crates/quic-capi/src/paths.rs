//! Several network paths in the C API (RFC 10069).

use super::*;
use quicst_proto::{PathError, PathState};

/// `state` of a path: its address is being validated.
pub const QS_PATH_STATE_VALIDATING: u32 = 0;
/// The path delivers.
pub const QS_PATH_STATE_USABLE: u32 = 1;
/// Nothing was acknowledged for a while; traffic has moved if it could.
pub const QS_PATH_STATE_SUSPECT: u32 = 2;
/// The path does not deliver. It is tried again now and then.
pub const QS_PATH_STATE_FAILED: u32 = 3;
/// Abandoned; its state goes away soon.
pub const QS_PATH_STATE_CLOSING: u32 = 4;

/// Room for an address as text, with its terminating zero.
const ADDR_TEXT: usize = 64;

/// One network path of a connection (`qs_path_info` in C).
#[repr(C)]
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct QsPathInfo {
    /// Size of the struct the caller was built with; 0 asks for everything.
    pub struct_size: usize,
    /// The path ID; a connection starts on path 0.
    pub id: u64,
    /// A `QS_PATH_STATE_*` value.
    pub state: u32,
    /// Non-zero for the path that carries the data.
    pub selected: c_int,
    /// Non-zero if we marked it as a backup.
    pub backup: c_int,
    /// Non-zero if the peer asks us to treat it as a backup.
    pub peer_backup: c_int,
    /// Smoothed round-trip time, microseconds.
    pub rtt_us: u64,
    /// Congestion window, bytes.
    pub congestion_window: u64,
    /// Bytes sent and not yet acknowledged or lost.
    pub bytes_in_flight: u64,
    /// Largest UDP payload sent on this path, bytes.
    pub max_datagram_size: u64,
    /// Packets sent.
    pub packets_sent: u64,
    /// Packets declared lost.
    pub packets_lost: u64,
    /// Our address as text; empty if unknown.
    pub local: [c_char; ADDR_TEXT],
    /// The peer's address as text.
    pub remote: [c_char; ADDR_TEXT],
}

fn text(a: Option<SocketAddr>) -> [c_char; ADDR_TEXT] {
    let mut out = [0; ADDR_TEXT];
    if let Some(a) = a {
        // The longest address, IPv6 with a scope, takes 59 bytes.
        put_str(&a.to_string(), out.as_mut_ptr(), ADDR_TEXT);
    }
    out
}

/// An optional address argument: `Err` if there is text that is not an address.
///
/// # Safety
/// `p` must be null or a C string.
unsafe fn addr_arg(p: *const c_char) -> Result<Option<SocketAddr>, c_int> {
    if p.is_null() {
        return Ok(None);
    }
    // SAFETY: the caller's promise.
    let a = unsafe { cstr(p) }.and_then(|s| s.parse().ok());
    a.map(Some).ok_or(QS_ERR_ARG)
}

fn path_err(e: PathError) -> c_int {
    match e {
        PathError::NoPathId | PathError::NoConnectionId => QS_ERR_AGAIN,
        PathError::NotFound => QS_ERR_NOT_FOUND,
        _ => QS_ERR_STATE,
    }
}

impl QsEndpoint {
    /// The C event for a path event of the engine; `None` if `ev` is something else.
    pub(crate) fn path_event(&mut self, conn: u64, ev: &Event) -> Option<QsEvent> {
        let (kind, path, code) = match *ev {
            Event::PathUsable(id) => (QS_EV_PATH_USABLE, id, 0),
            Event::PathFailed(id) => (QS_EV_PATH_FAILED, id, 0),
            Event::PathClosed(id, code) => {
                self.release_socket(conn, id);
                (QS_EV_PATH_CLOSED, id, code)
            }
            _ => return None,
        };
        Some(QsEvent {
            kind,
            conn,
            stream: u64::from(path),
            code,
            ..QsEvent::default()
        })
    }

    /// Path `id` no longer needs its socket.
    fn release_socket(&mut self, conn: u64, id: u32) {
        if let Some(local) = self.path_sockets.remove(&(conn, id)) {
            self.unused_sockets.push(local);
        }
    }

    /// Close the sockets no path uses any more. `collect` cannot: during `qs_poll` it runs
    /// without the driver.
    pub(crate) fn close_unused_sockets(&mut self) {
        let Some(d) = &mut self.driver else { return };
        for local in self.unused_sockets.drain(..) {
            if !self.path_sockets.values().any(|a| *a == local) {
                d.remove_path_socket(local);
            }
        }
    }

    /// The connection is gone, and with it the need for the sockets of its paths.
    pub(crate) fn release_sockets(&mut self, conn: u64) {
        let paths = self.path_sockets.keys().filter(|(c, _)| *c == conn);
        for (_, id) in paths.copied().collect::<Vec<_>>() {
            self.release_socket(conn, id);
        }
    }

    fn open_path(
        &mut self,
        conn: u64,
        h: Handle,
        local: Option<SocketAddr>,
        interface: Option<&str>,
        remote: Option<SocketAddr>,
        backup: bool,
    ) -> Result<u32, c_int> {
        let mut from = local;
        let mut own = false;
        if let Some(d) = &mut self.driver {
            if let Some(want) = local
                && !self.path_sockets.values().any(|a| *a == want)
            {
                match d.add_path_socket(want, interface) {
                    Ok(a) => from = Some(a),
                    Err(x) => {
                        self.last_error = x.to_string();
                        return Err(QS_ERR_IO);
                    }
                }
            }
            own = local.is_some();
            // Without an address of its own the path uses the first socket.
            from = from.or_else(|| d.local_addr().ok());
        }
        if interface.is_some() && !own {
            self.last_error = "an interface needs qs_bind and a local address".into();
            return Err(QS_ERR_ARG);
        }
        let now = self.now();
        let c = self.ep.connection(h).ok_or(QS_ERR_NOT_FOUND)?;
        match c.open_path(now, from, remote, backup) {
            Ok(id) => {
                if own && let Some(a) = from {
                    self.path_sockets.insert((conn, id), a);
                }
                Ok(id)
            }
            Err(x) => {
                self.last_error = x.to_string();
                if own {
                    self.unused_sockets.extend(from);
                    self.close_unused_sockets();
                }
                Err(path_err(x))
            }
        }
    }
}

/// Like `qs_bind`, and use only the network interface `interface_name` (such as `"wlan0"`; Linux
/// only; null: any). A client that will open more paths needs an interface or a specific address
/// here, or `qs_path_open` returns `QS_ERR_IO`.
///
/// # Safety
/// `e` must be a live endpoint, and `addr` and `interface_name` null or C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_bind_interface(
    e: *mut QsEndpoint,
    addr: *const c_char,
    interface_name: *const c_char,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let Some(e) = (unsafe { ep(e) }) else {
            return QS_ERR_ARG;
        };
        // SAFETY: the caller's promise about both strings.
        let (addr, interface) = unsafe { (cstr(addr), cstr(interface_name)) };
        e.bind(addr, interface)
    })
}

/// Client: open another network path. With `qs_bind`, `local` (`"ip:0"`) and, on Linux,
/// `interface_name` say where from, and a socket is made for it; null for both uses the first
/// socket. Without sockets of ours `local` is what `qs_output_to` will name. `remote` is the
/// peer's address, or null for the one in use. A `backup` path is used only while no other works.
///
/// Returns the path ID, and `QS_EV_PATH_USABLE` follows once data can go there. `QS_ERR_STATE`:
/// multipath is not in force (yet), or the server forbids it; `QS_ERR_AGAIN`: no path or
/// connection ID is free yet; `QS_ERR_IO`: the socket.
///
/// # Safety
/// `e` must be a live endpoint, and the texts null or C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_path_open(
    e: *mut QsEndpoint,
    conn: u64,
    local: *const c_char,
    interface_name: *const c_char,
    remote: *const c_char,
    backup: c_int,
) -> i64 {
    guard!(i64::from(QS_ERR_INTERNAL), {
        let (e, h) = conn_or!(e, conn);
        // SAFETY: the caller's promise about the texts.
        let (local, remote) = match unsafe { (addr_arg(local), addr_arg(remote)) } {
            (Ok(l), Ok(r)) => (l, r),
            _ => {
                e.last_error = "bad address".into();
                return i64::from(QS_ERR_ARG);
            }
        };
        let interface = unsafe { cstr(interface_name) };
        match e.open_path(conn, h, local, interface, remote, backup != 0) {
            Ok(id) => i64::from(id),
            Err(code) => i64::from(code),
        }
    })
}

/// Run `f` on a path of a connection.
///
/// # Safety
/// `e` must be null or a live endpoint.
unsafe fn on_path(
    e: *mut QsEndpoint,
    conn: u64,
    path: u64,
    f: impl FnOnce(&mut quicst_proto::Connection, Instant, u32) -> Result<(), PathError>,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let (e, h) = conn_or!(e, conn);
        let now = e.now();
        let (Ok(path), Some(c)) = (u32::try_from(path), e.ep.connection(h)) else {
            return QS_ERR_NOT_FOUND;
        };
        match f(c, now, path) {
            Ok(()) => QS_OK,
            Err(x) => {
                e.last_error = x.to_string();
                path_err(x)
            }
        }
    })
}

/// Stop using a path; its ID is never used again. `QS_EV_PATH_CLOSED` follows, and its socket is
/// closed. `QS_ERR_STATE` if no other path would remain: close the connection instead.
///
/// # Safety
/// `e` must be null or a live endpoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_path_abandon(e: *mut QsEndpoint, conn: u64, path: u64) -> c_int {
    unsafe { on_path(e, conn, path, |c, now, id| c.abandon_path(now, id, 0)) }
}

/// Mark a path as a backup, used only while no other works, or take the mark away. The peer is
/// told and does the same for what it sends.
///
/// # Safety
/// `e` must be null or a live endpoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_path_set_backup(
    e: *mut QsEndpoint,
    conn: u64,
    path: u64,
    backup: c_int,
) -> c_int {
    unsafe { on_path(e, conn, path, |c, _, id| c.set_path_backup(id, backup != 0)) }
}

/// Say that a path does not deliver, for example because the system reports its interface down,
/// instead of waiting for the library to notice. It is used again once it answers.
///
/// # Safety
/// `e` must be null or a live endpoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_path_down(e: *mut QsEndpoint, conn: u64, path: u64) -> c_int {
    unsafe { on_path(e, conn, path, |c, now, id| c.path_down(now, id)) }
}

/// How many paths a connection has, closing ones included.
///
/// # Safety
/// `e` must be null or a live endpoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_path_count(e: *mut QsEndpoint, conn: u64) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let (e, h) = conn_or!(e, conn);
        e.ep.connection(h)
            .map_or(QS_ERR_NOT_FOUND, |c| c.paths().len() as c_int)
    })
}

/// Fill `out` with what is known of path number `index` (0 to `qs_path_count` - 1, in no
/// particular order), up to its `struct_size`. `QS_ERR_NOT_FOUND` past the last.
///
/// # Safety
/// `e` must be null or a live endpoint, and `out` null or writable for its `struct_size` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_path_get_info(
    e: *mut QsEndpoint,
    conn: u64,
    index: c_int,
    out: *mut QsPathInfo,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        let (e, h) = conn_or!(e, conn);
        let Ok(index) = usize::try_from(index) else {
            return QS_ERR_ARG;
        };
        if out.is_null() {
            return QS_ERR_ARG;
        }
        let Some(c) = e.ep.connection(h) else {
            return QS_ERR_NOT_FOUND;
        };
        let selected = c.selected_path();
        let Some(p) = c.paths().into_iter().nth(index) else {
            return QS_ERR_NOT_FOUND;
        };
        let info = QsPathInfo {
            struct_size: std::mem::size_of::<QsPathInfo>(),
            id: u64::from(p.id),
            state: match p.state {
                PathState::Validating => QS_PATH_STATE_VALIDATING,
                PathState::Usable => QS_PATH_STATE_USABLE,
                PathState::Suspect => QS_PATH_STATE_SUSPECT,
                PathState::Closing => QS_PATH_STATE_CLOSING,
                _ => QS_PATH_STATE_FAILED,
            },
            selected: c32(p.id == selected),
            backup: c32(p.backup),
            peer_backup: c32(p.peer_backup),
            rtt_us: p.rtt.as_micros() as u64,
            congestion_window: p.congestion_window,
            bytes_in_flight: p.bytes_in_flight,
            max_datagram_size: p.max_datagram_size as u64,
            packets_sent: p.packets_sent,
            packets_lost: p.packets_lost,
            local: text(p.local),
            remote: text(p.remote),
        };
        // SAFETY: `out` is writable for the size it states, or for the whole struct.
        unsafe {
            let n = match (*out).struct_size {
                0 => std::mem::size_of::<QsPathInfo>(),
                theirs => theirs.min(std::mem::size_of::<QsPathInfo>()),
            };
            std::ptr::copy_nonoverlapping((&raw const info).cast::<u8>(), out.cast::<u8>(), n);
        }
        QS_OK
    })
}

/// Like `qs_input`, also naming our address the datagram arrived at (null: unknown).
///
/// # Safety
/// `e` must be null or a live endpoint, `local` and `from` null or C strings, and `data` null or
/// valid for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_input_from(
    e: *mut QsEndpoint,
    local: *const c_char,
    from: *const c_char,
    data: *mut u8,
    len: usize,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        // SAFETY: the caller's promises.
        let (Some(e), Ok(local), Ok(Some(from))) =
            (unsafe { (ep(e), addr_arg(local), addr_arg(from)) })
        else {
            return QS_ERR_ARG;
        };
        if data.is_null() || len > isize::MAX as usize {
            return QS_ERR_ARG;
        }
        // SAFETY: checked above, and the caller's promise.
        let buf = unsafe { std::slice::from_raw_parts_mut(data, len) };
        let now = e.now();
        e.ep.handle_datagram_on(now, local, from, 0, buf);
        e.collect();
        QS_OK
    })
}

/// Like `qs_output`, also writing our address to send from into `local`: empty text if it does
/// not matter, which is so until a second path is opened or `qs_input_from` named one.
///
/// # Safety
/// `e` must be null or a live endpoint, and each buffer null or writable for its capacity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qs_output_to(
    e: *mut QsEndpoint,
    buf: *mut u8,
    cap: usize,
    local: *mut c_char,
    local_cap: usize,
    to: *mut c_char,
    to_cap: usize,
) -> c_int {
    guard!(QS_ERR_INTERNAL, {
        // SAFETY: the caller's promises.
        let Some(en) = (unsafe { ep(e) }) else {
            return QS_ERR_ARG;
        };
        // Checked first: once the datagram is taken it would be lost.
        if local.is_null() || local_cap < ADDR_TEXT || to.is_null() || to_cap < ADDR_TEXT {
            return QS_ERR_TOO_SMALL;
        }
        // SAFETY: as above.
        let n = unsafe { qs_output(en, buf, cap, to, to_cap) };
        if n > 0 {
            let from = en.ep.tx_local().map(|a| a.to_string()).unwrap_or_default();
            put_str(&from, local, local_cap);
        }
        n
    })
}
