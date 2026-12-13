/* WebTransport through the C API: a server and a client endpoint in one process. A session with a
 * negotiated protocol, a stream round trip, a datagram, a close code, and a refused request. */
#include "quicst.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)

static const char *get(qs_endpoint *e, uint64_t conn, int field, char *buf, size_t cap) {
    return qs_wt_get(e, conn, field, buf, cap) >= 0 ? buf : "(none)";
}

int main(int argc, char **argv) {
    CHECK(argc == 3);
    char err[256] = "";
    qs_config sc, cc;
    qs_config_default(&sc);
    sc.alpn = "h3"; sc.cert_path = argv[1]; sc.key_path = argv[2];
    sc.enable_webtransport = 1;
    qs_endpoint *srv = qs_endpoint_new(&sc, 1, err, sizeof err);
    if (!srv) { fprintf(stderr, "server: %s\n", err); return 1; }
    qs_config_default(&cc);
    /* A client may offer raw protocols too; a session request still goes over h3. */
    cc.alpn = "moq-00,h3"; cc.ca_path = argv[1];
    qs_endpoint *cli = qs_endpoint_new(&cc, 0, err, sizeof err);
    if (!cli) { fprintf(stderr, "client: %s\n", err); return 1; }
    CHECK(qs_bind(srv, "127.0.0.1:0") == 0);
    CHECK(qs_bind(cli, "127.0.0.1:0") == 0);
    char addr[64], buf[256];
    CHECK(qs_local_addr(srv, addr, sizeof addr) > 0);

    CHECK(qs_wt_connect(cli, addr, "localhost", "no-slash", NULL, NULL) == 0);
    CHECK(qs_wt_connect(cli, addr, "localhost", NULL, NULL, NULL) == 0);
    CHECK(qs_wt_connect(cli, "nonsense", "localhost", "/moq", NULL, NULL) == 0);
    CHECK(qs_wt_connect(srv, addr, "localhost", "/moq", NULL, NULL) == 0);

    uint64_t good = qs_wt_connect(cli, addr, "localhost", "/moq", "https://example.org", "moqt-18,moqt-16");
    uint64_t bad = qs_wt_connect(cli, addr, "localhost", "/nowhere", NULL, NULL);
    CHECK(good != 0 && bad != 0 && good != bad);

    int up = 0, refused = 0, done = 0, sent = 0, echoed = 0, dgram = 0, asked = 0;
    uint64_t stream = 0;
    char reply[32] = ""; size_t reply_len = 0;
    char req[32]; size_t req_len = 0;

    for (int i = 0; i < 3000 && !(done && refused); i++) {
        CHECK(qs_poll(srv, 2) == 0);
        CHECK(qs_poll(cli, 2) == 0);
        qs_event ev;
        while (qs_next_event(srv, &ev)) {
            if (ev.kind == QS_EV_WT_REQUEST) {
                asked++;
                get(srv, ev.conn, QS_WT_PATH, buf, sizeof buf);
                if (strcmp(buf, "/moq") != 0) {
                    CHECK(strcmp(buf, "/nowhere") == 0);
                    CHECK(qs_wt_reject(srv, ev.conn, 404) == 0);
                    continue;
                }
                CHECK(strncmp(get(srv, ev.conn, QS_WT_AUTHORITY, buf, sizeof buf), "localhost:", 10) == 0);
                CHECK(strcmp(get(srv, ev.conn, QS_WT_ORIGIN, buf, sizeof buf), "https://example.org") == 0);
                CHECK(strcmp(get(srv, ev.conn, QS_WT_OFFERED, buf, sizeof buf), "moqt-18,moqt-16") == 0);
                CHECK(qs_wt_draft(srv, ev.conn) == 17);
                CHECK(qs_wt_accept(srv, ev.conn, "moqt-16") == 0);
            }
            if (ev.kind == QS_EV_STREAM_READABLE) {
                uint8_t b[32]; int fin = 0;
                for (;;) {
                    int64_t n = qs_stream_read(srv, ev.conn, ev.stream, b, sizeof b, &fin);
                    if (n > 0) { CHECK(req_len + (size_t)n <= sizeof req); memcpy(req + req_len, b, (size_t)n); req_len += (size_t)n; }
                    if (n <= 0 || fin) break;
                }
                if (fin && req_len == 5) {
                    CHECK(qs_stream_write(srv, ev.conn, ev.stream, (const uint8_t *)req, req_len) == 5);
                    CHECK(qs_stream_finish(srv, ev.conn, ev.stream) == 0);
                    req_len = 0;
                }
            }
            if (ev.kind == QS_EV_DATAGRAM) {
                uint8_t d[64]; int64_t n = qs_datagram_recv(srv, ev.conn, d, sizeof d);
                if (n > 0) CHECK(qs_datagram_send(srv, ev.conn, d, (size_t)n) == 0);
            }
            if (ev.kind == QS_EV_CLOSED && ev.code == 77) {
                CHECK((ev.flags & QS_FLAG_REMOTE) && (ev.flags & QS_FLAG_APP));
                CHECK(qs_conn_close_reason(srv, ev.conn, buf, sizeof buf) >= 0);
                CHECK(strcmp(buf, "done here") == 0);
                done = 1;
            }
        }
        while (qs_next_event(cli, &ev)) {
            if (ev.kind == QS_EV_CONNECTED) {
                CHECK(ev.conn == good);
                CHECK(strcmp(get(cli, good, QS_WT_PROTOCOL, buf, sizeof buf), "moqt-16") == 0);
                CHECK(qs_wt_get(cli, good, QS_WT_PATH, buf, sizeof buf) == QS_ERR_STATE);
                CHECK(qs_wt_draft(cli, good) == 17);
                CHECK(qs_conn_alpn(cli, good, buf, sizeof buf) == 2 && strcmp(buf, "h3") == 0);
                up = 1;
            }
            if (ev.kind == QS_EV_DATAGRAM && ev.conn == good) {
                uint8_t d[64]; int64_t n = qs_datagram_recv(cli, good, d, sizeof d);
                CHECK(n == 4 && memcmp(d, "ping", 4) == 0);
                dgram = 1;
            }
            if (ev.kind == QS_EV_CLOSED && ev.conn == bad) {
                CHECK(qs_conn_close_reason(cli, bad, buf, sizeof buf) >= 0);
                CHECK(strstr(buf, "404") != NULL);
                refused = 1;
            }
            if (ev.kind == QS_EV_CLOSED && ev.conn == good) CHECK(sent);
        }
        if (up && !sent) {
            CHECK(qs_stream_open(cli, good, 1, &stream) == 0);
            CHECK(qs_stream_write(cli, good, stream, (const uint8_t *)"hello", 5) == 5);
            CHECK(qs_stream_finish(cli, good, stream) == 0);
            CHECK(qs_datagram_send(cli, good, (const uint8_t *)"ping", 4) == 0);
            sent = 1;
        }
        if (sent && !echoed) {
            uint8_t b[32]; int fin = 0;
            int64_t n = qs_stream_read(cli, good, stream, b, sizeof b, &fin);
            if (n > 0) { memcpy(reply + reply_len, b, (size_t)n); reply_len += (size_t)n; }
            if (n >= 0 && fin) echoed = 1;
        }
        if (echoed && dgram && sent == 1) {
            CHECK(qs_conn_close(cli, good, 77, "done here") == 0);
            sent = 2;
        }
    }
    CHECK(asked == 2);
    CHECK(up && echoed && dgram && done && refused);
    CHECK(reply_len == 5 && memcmp(reply, "hello", 5) == 0);
    qs_endpoint_free(cli);
    qs_endpoint_free(srv);
    printf("ok webtransport\n");
    return 0;
}
