/*
 * quicst C API: a QUIC engine you poll.
 *
 * Typical use with the built-in UDP driver:
 *
 *   qs_config cfg; qs_config_default(&cfg);
 *   cfg.alpn = "moq-00"; cfg.cert_path = "cert.pem"; cfg.key_path = "key.pem";
 *   qs_endpoint *ep = qs_endpoint_new(&cfg, 1, err, sizeof err);
 *   qs_bind(ep, "0.0.0.0:4433");
 *   for (;;) {
 *       qs_poll(ep, 100);                       // I/O and timers
 *       qs_event ev;
 *       while (qs_next_event(ep, &ev)) { ... }  // react
 *   }
 *
 * Applications that own their sockets use qs_input / qs_output / qs_timeout_ms /
 * qs_on_timeout instead of qs_bind / qs_poll.
 *
 * Not thread safe: one endpoint per thread, or serialize calls. Addresses are text,
 * "ip:port" or "[v6]:port". Connections are named by non-zero 64-bit ids.
 * Functions returning int give 0 or a positive count on success and a negative QS_ERR_*
 * on failure.
 */
#ifndef QUICST_H
#define QUICST_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define QS_OK 0
#define QS_ERR_ARG (-1)
#define QS_ERR_NOT_FOUND (-2)
#define QS_ERR_STATE (-3)
#define QS_ERR_IO (-4)
#define QS_ERR_AGAIN (-5)         /* nothing to do right now / stream limit reached */
#define QS_ERR_STREAM_CLOSED (-6) /* the send side is finished or reset */
#define QS_ERR_RESET (-7)         /* the peer reset the stream */
#define QS_ERR_TLS (-8)
#define QS_ERR_INTERNAL (-9)
#define QS_ERR_TOO_SMALL (-10)    /* output buffer too small */

enum qs_event_kind {
    QS_EV_NONE = 0,
    QS_EV_ACCEPTED = 1,        /* server: a new connection arrived */
    QS_EV_CONNECTED = 2,       /* handshake finished */
    QS_EV_STREAM_OPENED = 3,   /* peer opened `stream` */
    QS_EV_STREAM_READABLE = 4, /* data or FIN readable on `stream` */
    QS_EV_STREAM_RESET = 5,    /* peer reset `stream` with `code` */
    QS_EV_STREAM_STOPPED = 6,  /* peer sent STOP_SENDING for `stream` with `code` */
    QS_EV_DATAGRAM = 7,        /* fetch with qs_datagram_recv */
    QS_EV_CLOSED = 8,          /* connection over; `code`, `flags` */
    QS_EV_STREAM_COMMITTED = 9, /* the peer acknowledged every byte sent on `stream`, FIN included */
    QS_EV_STREAM_CLOSED = 10,  /* `stream` is finished in both directions; its id is forgotten */
    QS_EV_STREAM_DRAINED = 11, /* the send queue of `stream` emptied: everything written and its FIN are in packets, none waits for retransmission (not an acknowledgment; can fire again after a write or a loss) */
    QS_EV_WT_REQUEST = 12,     /* server: a WebTransport session request awaits qs_wt_accept or qs_wt_reject */
    QS_EV_PATH_USABLE = 13,    /* network path `stream` was validated and can carry data */
    QS_EV_PATH_FAILED = 14,    /* network path `stream` does not deliver; it is used again once it does */
    QS_EV_PATH_CLOSED = 15     /* network path `stream` is gone: either side abandoned it with `code`, or it was never validated */
};

#define QS_FLAG_APP 1    /* closed event: `code` is an application error code */
#define QS_FLAG_REMOTE 2 /* closed event: the peer closed or reset the connection */

typedef struct qs_endpoint qs_endpoint;

typedef struct qs_config {
    size_t struct_size;            /* set by qs_config_default */
    const char *alpn;              /* comma separated, required: "moq-00" */
    const char *cert_path;         /* server: PEM chain */
    const char *key_path;          /* server: PEM key */
    const char *ca_path;           /* client: PEM CA bundle; NULL = SSL_CERT_FILE / system */
    int insecure_skip_verify;      /* client: accept any certificate (testing only) */
    int retry;                     /* server: require a Retry round trip first */
    uint32_t idle_timeout_ms;
    uint64_t max_streams_bidi;
    uint64_t max_streams_uni;
    uint64_t initial_max_data;
    uint64_t initial_max_stream_data;
    uint32_t max_datagram_size;    /* 0 disables datagrams */
    uint32_t keep_alive_ms;        /* ping after this much silence; 0 = never */
    uint32_t congestion_control;   /* QS_CC_NEWRENO (default), QS_CC_CUBIC, QS_CC_BBR */
    const uint8_t *ticket_key;     /* server: 32-byte key for session tickets, shared by nodes; NULL = per process.
                                      With a shared key rustls refuses 0-RTT (stateless tickets cannot stop replays). */
    size_t ticket_key_len;         /* 32 when ticket_key is set */
    int enable_0rtt;               /* server accepts early data; client sends it when resuming (replayable!) */
    const char *preferred_addr;    /* server: \"ip:port\" clients may move to after the handshake; NULL = none */
    int use_preferred_addr;        /* client: 0 = stay on the dialled address (default 1) */
    int report_drained;            /* 1 = emit QS_EV_STREAM_DRAINED when a stream's send queue empties (default 0) */
    int send_many;                 /* 1 = send the datagram bursts of each qs_poll pass to all peers with one sendmmsg (default 0) */
    int recv_many;                 /* 1 = receive up to 8 reads per syscall with recvmmsg (default 0; uses 512 KiB of buffer) */
    int enable_webtransport;       /* server: connections that negotiate "h3" are WebTransport (default 0); needs "h3" in alpn */
    uint32_t reserved;             /* leave as it is */
    uint32_t max_paths;            /* network paths a connection may use at once, if the peer offers multipath too (RFC 10069);
                                      1 = off (default), at most 8. See qs_path_open. */
    uint32_t path_keep_alive_ms;   /* client: ping a path that stands by after this much silence (default 15000); 0 = never */
} qs_config;

#define QS_CC_NEWRENO 0
#define QS_CC_CUBIC   1
#define QS_CC_BBR     2

typedef struct qs_event {
    uint32_t kind;
    uint32_t flags;
    uint64_t conn;
    uint64_t stream;
    uint64_t code;
} qs_event;

typedef struct qs_conn_stats {
    size_t struct_size;
    int established;
    uint64_t rtt_us;
    uint64_t congestion_window;
    uint64_t max_datagram_size;
    uint64_t packets_sent;
    uint64_t packets_lost;
    uint64_t key_updates;
    uint64_t max_datagram_payload; /* what qs_datagram_send takes now; 0 = peer takes none */
    uint64_t bytes_in_flight;
    uint64_t pacing_rate;          /* bytes per second; 0 until there is an RTT sample */
    uint64_t send_credit;          /* connection flow control credit left for new data */
    uint64_t peer_max_datagram_frame_size; /* 0 = the peer takes no datagrams */
} qs_conn_stats;
/* qs_conn_get_stats fills only struct_size bytes of the struct when struct_size is set (so a
 * caller built against an older header is safe); a zeroed struct gets everything. */

const char *qs_version(void);
/* The TLS provider the library was built with: "rind", or "rind+mlkem" when the hybrid
 * post-quantum key exchange X25519MLKEM768 is offered (cargo feature `post-quantum`). */
const char *qs_tls_provider(void);

/* Fills the struct with defaults. Call it as qs_config_default(&cfg): the macro passes the size of
 * the struct this header knows, so that the library writes no more than that. The function of the
 * same name is for programs built with the header of 0.5.1 or before. */
void qs_config_init(qs_config *cfg, size_t size);
#define qs_config_default(cfg) qs_config_init((cfg), sizeof *(cfg))
qs_endpoint *qs_endpoint_new(const qs_config *cfg, int is_server, char *err, size_t err_cap);
void qs_endpoint_free(qs_endpoint *ep);
int qs_last_error(qs_endpoint *ep, char *buf, size_t cap);

/* Built-in UDP driver. */
int qs_bind(qs_endpoint *ep, const char *addr);
int qs_local_addr(qs_endpoint *ep, char *buf, size_t cap);
int qs_poll(qs_endpoint *ep, int timeout_ms); /* negative timeout: wait for something */

/* Cross-thread wake: the one object usable from another thread while qs_poll runs. */
typedef struct qs_waker qs_waker;
qs_waker *qs_waker_new(qs_endpoint *ep); /* after qs_bind; NULL if none */
void qs_waker_wake(const qs_waker *w);   /* thread safe: makes qs_poll return promptly */
void qs_waker_free(qs_waker *w);

/* Sans-I/O interface. */
int qs_input(qs_endpoint *ep, const char *from, uint8_t *data, size_t len);
int qs_output(qs_endpoint *ep, uint8_t *buf, size_t cap, char *to, size_t to_cap); /* length, 0 = none */
int64_t qs_timeout_ms(qs_endpoint *ep); /* -1 = no timer */
int qs_on_timeout(qs_endpoint *ep);

/* Connections and events. */
uint64_t qs_connect(qs_endpoint *ep, const char *addr, const char *server_name); /* 0 = error */
int qs_next_event(qs_endpoint *ep, qs_event *out); /* 1 = filled, 0 = none */
int qs_conn_close(qs_endpoint *ep, uint64_t conn, uint64_t code, const char *reason);
int qs_conn_close_reason(qs_endpoint *ep, uint64_t conn, char *buf, size_t cap);
void qs_conn_release(qs_endpoint *ep, uint64_t conn);
int qs_conn_alpn(qs_endpoint *ep, uint64_t conn, char *buf, size_t cap);
int qs_conn_get_stats(qs_endpoint *ep, uint64_t conn, qs_conn_stats *out);
/* The peer's address as "ip:port". */
int qs_conn_peer_addr(qs_endpoint *ep, uint64_t conn, char *buf, size_t cap);

/* Several network paths (RFC 10069), with qs_config.max_paths above 1 on both sides. One path carries
 * the data and the others stand by; when it stops delivering, the data moves within about a probe
 * timeout. A connection starts on path 0. The path calls take a path id, as path events have in
 * `stream`, and return QS_ERR_NOT_FOUND for one that is not open. */
#define QS_PATH_STATE_VALIDATING 0
#define QS_PATH_STATE_USABLE 1
#define QS_PATH_STATE_SUSPECT 2 /* nothing acknowledged for a while; traffic has moved if it could */
#define QS_PATH_STATE_FAILED 3  /* does not deliver; tried again now and then */
#define QS_PATH_STATE_CLOSING 4
typedef struct qs_path_info {
    size_t struct_size;            /* as in qs_conn_stats: 0 = everything */
    uint64_t id;
    uint32_t state;                /* QS_PATH_STATE_* */
    int selected;                  /* 1 = carries the data */
    int backup;                    /* 1 = we marked it as a backup */
    int peer_backup;               /* 1 = the peer asks us to treat it as one */
    uint64_t rtt_us;
    uint64_t congestion_window;
    uint64_t bytes_in_flight;
    uint64_t max_datagram_size;
    uint64_t packets_sent;
    uint64_t packets_lost;
    char local[64];                /* our address; empty if unknown */
    char remote[64];
} qs_path_info;
/* qs_bind through one network interface only ("wlan0"; Linux; NULL = any). A client that opens more
 * paths must bind its first socket to an interface or a specific address: from a wildcard address the
 * system may send path 0 through the interface of the second path. */
int qs_bind_interface(qs_endpoint *ep, const char *addr, const char *interface_name);
/* Client: open a path from local ("ip:0", or a wildcard with an interface) to remote (NULL = the
 * peer's address in use). With qs_bind a socket is made for it, and closed with the path; local NULL
 * uses the first one. Without, local is what qs_output_to names. A backup path is used only while no
 * other works. Returns the path id; QS_EV_PATH_USABLE follows. QS_ERR_STATE: multipath is not in
 * force (wait for QS_EV_CONNECTED) or the server forbids it; QS_ERR_AGAIN: no path or connection id
 * free yet; QS_ERR_IO: the socket (see qs_last_error). */
int64_t qs_path_open(qs_endpoint *ep, uint64_t conn, const char *local, const char *interface_name,
                     const char *remote, int backup);
/* Close a path for good. QS_ERR_STATE if no other would remain: close the connection instead. */
int qs_path_abandon(qs_endpoint *ep, uint64_t conn, uint64_t path);
int qs_path_set_backup(qs_endpoint *ep, uint64_t conn, uint64_t path, int backup);
/* The path does not deliver, as you know from the system: move now. It is used again once it answers. */
int qs_path_down(qs_endpoint *ep, uint64_t conn, uint64_t path);
int qs_path_count(qs_endpoint *ep, uint64_t conn);
/* Path number index, 0 to qs_path_count - 1, in no particular order. */
int qs_path_get_info(qs_endpoint *ep, uint64_t conn, int index, qs_path_info *out);
/* qs_input and qs_output with our own address: the one a datagram arrived at (NULL = unknown), and the
 * one to send from (empty text = any). Both text buffers need 64 bytes, else QS_ERR_TOO_SMALL. */
int qs_input_from(qs_endpoint *ep, const char *local, const char *from, uint8_t *data, size_t len);
int qs_output_to(qs_endpoint *ep, uint8_t *buf, size_t cap, char *local, size_t local_cap,
                 char *to, size_t to_cap);

/* Bind n server endpoints to one address for n worker threads (SO_REUSEPORT, Linux only): eps[i]
 * becomes worker i. Steered by connection ID, so every packet of a connection, even after the client
 * changes address, reaches the endpoint that owns it. Create the endpoints with the same config, bind
 * them all with this one call, then run qs_poll on each from its own thread. Port 0: the first
 * socket's port is used for the rest. QS_OK, QS_ERR_ARG (null/duplicate endpoint, n not 1..256, bad
 * address) or QS_ERR_IO (also non-Linux); on error no endpoint is changed. */
int qs_bind_group(qs_endpoint *const *eps, size_t n, const char *addr);
/* Bind one member of a SO_REUSEPORT group for callers that create workers one at a time. Call with
 * index 0, 1, ... count-1 in that order, each after the previous returned, same addr (if member 0 used
 * port 0, pass the port it got to the others). Member 0 installs the steering; the endpoint issues
 * connection IDs that carry index. QS_OK, QS_ERR_ARG or QS_ERR_IO (also non-Linux). */
int qs_bind_reuseport(qs_endpoint *ep, const char *addr, uint32_t index, uint32_t count);
/* WebTransport (over HTTP/3, drafts 02, 16 and 17), with qs_config.enable_webtransport. Such a
 * connection first raises QS_EV_WT_REQUEST; QS_EV_CONNECTED follows qs_wt_accept. From then on
 * the qs_stream_*, qs_datagram_* and qs_conn_close functions work on the session: stream ids are
 * the QUIC ones, data and datagrams come without the session prefix, error codes are the
 * application's, and QS_EV_CLOSED carries the session's close code with QS_FLAG_APP. */
#define QS_WT_PATH 1
#define QS_WT_AUTHORITY 2
#define QS_WT_ORIGIN 3   /* empty if the client sent none */
#define QS_WT_OFFERED 4  /* offered protocols, comma separated */
#define QS_WT_PROTOCOL 5 /* accepted protocol; empty if none */
/* 2, 16 or 17; 0 if the connection is not WebTransport or has not asked for a session. */
int qs_wt_draft(qs_endpoint *ep, uint64_t conn);
/* One of the QS_WT_* texts; its length, or QS_ERR_STATE when there is no request. */
int qs_wt_get(qs_endpoint *ep, uint64_t conn, int field, char *buf, size_t cap);
/* `protocol` is one of those offered, or NULL for none. */
int qs_wt_accept(qs_endpoint *ep, uint64_t conn, const char *protocol);
/* Refuse with an HTTP status (300 to 599, else QS_ERR_ARG); the connection then closes. */
int qs_wt_reject(qs_endpoint *ep, uint64_t conn, uint16_t status);
/* Client: connect and ask for a session at `path`, offering h3 only; `origin` and `protocols`
 * (comma separated, most wanted first) may be NULL. The endpoint's "alpn" must contain "h3".
 * Returns the connection id, or 0 (see qs_last_error). QS_EV_CONNECTED says the server accepted;
 * a refusal is QS_EV_CLOSED with the HTTP status in the close reason. QS_WT_PROTOCOL reads the
 * protocol the server chose; the other QS_WT_* texts are the server's only. Speaks 16 and 17. */
uint64_t qs_wt_connect(qs_endpoint *ep, const char *addr, const char *server_name,
                       const char *path, const char *origin, const char *protocols);

/* 1 when no stream holds send-side work (every written byte, FIN and reset acknowledged), 0 when
 * some does, negative on error. Datagrams are not counted. Walks the streams: for occasional use. */
int qs_conn_flushed(qs_endpoint *ep, uint64_t conn);
/* The key exchange group the handshake used as text ("X25519MLKEM768", "X25519", ...); length, or
 * QS_ERR_STATE while unknown. */
int qs_conn_kx_group(qs_endpoint *ep, uint64_t conn, char *buf, size_t cap);
/* Early data (0-RTT). Client: 1 = the server accepted what was sent early, 0 = none sent or it was
 * refused and sent again, -1 = not decided yet. Server: 1 = 0-RTT packets were accepted on this
 * connection; that data can be replayed by an attacker, so only act on it if repeating it is safe. */
int qs_conn_early_data(qs_endpoint *ep, uint64_t conn);
/* Ping the connection after ms without hearing from the peer; 0 turns keepalive off. */
int qs_conn_set_keep_alive(qs_endpoint *ep, uint64_t conn, uint32_t ms);
/* Server: a fixed 32-byte secret for stateless reset tokens (shared across a pool or restarts). */
int qs_endpoint_set_secret(qs_endpoint *ep, const uint8_t *secret32);
/* Server: new certificate and key for connections accepted from now on. */
int qs_endpoint_reload_certs(qs_endpoint *ep, const char *cert_path, const char *key_path);

/* Streams. */
int qs_stream_open(qs_endpoint *ep, uint64_t conn, int bidi, uint64_t *stream);
int64_t qs_stream_write(qs_endpoint *ep, uint64_t conn, uint64_t stream, const uint8_t *data, size_t len);

/* A shared, immutable buffer that many streams (on any connection or endpoint) can send without a
 * per-stream copy. qs_buf_new copies once. qs_buf_wrap does not copy: data must stay valid and
 * unchanged until release(ctx, data, len) runs, which happens once, after qs_buf_free and after
 * every stream given the buffer has had the bytes acknowledged (or was reset or its connection went
 * away). release runs on the thread that drops the last reference (qs_buf_free, qs_poll, a stream
 * call or qs_endpoint_free) and must not call back into an endpoint. */
typedef struct qs_buf qs_buf;
typedef void (*qs_release_fn)(void *ctx, const uint8_t *data, size_t len);
qs_buf *qs_buf_new(const uint8_t *data, size_t len);
qs_buf *qs_buf_wrap(const uint8_t *data, size_t len, qs_release_fn release, void *ctx);
void qs_buf_free(qs_buf *buf);                 /* drops the caller's reference; NULL is fine */
size_t qs_buf_len(const qs_buf *buf);
/* qs_stream_write for len bytes at offset of buf, without copying. Returns the count accepted
 * from offset (0 when the stream's buffer is full) or a negative error. len is clamped to the end. */
int64_t qs_stream_write_shared(qs_endpoint *ep, uint64_t conn, uint64_t stream, const qs_buf *buf,
                               size_t offset, size_t len);
/* Lower key = sent first; equal keys take turns. New streams start at 0x80000000. */
int qs_stream_set_priority(qs_endpoint *ep, uint64_t conn, uint64_t stream, uint32_t key);
int qs_stream_finish(qs_endpoint *ep, uint64_t conn, uint64_t stream);
int qs_stream_reset(qs_endpoint *ep, uint64_t conn, uint64_t stream, uint64_t code);
/* Reliable reset (RESET_STREAM_AT): reset with `code` but still deliver the first `reliable_size` bytes
 * written so far; the peer reads them, then sees the reset. QS_ERR_STATE (nothing done) if the peer did
 * not offer the extension: fall back to qs_stream_reset. 0 is a plain reset; more than was written is
 * QS_ERR_ARG. */
int qs_stream_reset_at(qs_endpoint *ep, uint64_t conn, uint64_t stream, uint64_t code, uint64_t reliable_size);
int qs_stream_stop_sending(qs_endpoint *ep, uint64_t conn, uint64_t stream, uint64_t code);
int64_t qs_stream_read(qs_endpoint *ep, uint64_t conn, uint64_t stream, uint8_t *buf, size_t cap, int *fin);

/* Datagrams. */
int qs_datagram_send(qs_endpoint *ep, uint64_t conn, const uint8_t *data, size_t len);
int64_t qs_datagram_recv(qs_endpoint *ep, uint64_t conn, uint8_t *buf, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* QUICST_H */
