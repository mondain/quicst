/* Smoke test of the C API from C: a server and a client endpoint in one process talk over
 * loopback UDP; a stream round trip, a datagram, and a close with a reason. */
#include "quicst.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)

int main(int argc, char **argv) {
    CHECK(argc == 3);
    char err[256] = "";
    qs_config sc, cc;
    qs_config_default(&sc);
    sc.alpn = "moq-00"; sc.cert_path = argv[1]; sc.key_path = argv[2];
    qs_endpoint *srv = qs_endpoint_new(&sc, 1, err, sizeof err);
    if (!srv) { fprintf(stderr, "server: %s\n", err); return 1; }
    qs_config_default(&cc);
    cc.alpn = "moq-00"; cc.ca_path = argv[1];
    qs_endpoint *cli = qs_endpoint_new(&cc, 0, err, sizeof err);
    if (!cli) { fprintf(stderr, "client: %s\n", err); return 1; }
    CHECK(qs_bind(srv, "127.0.0.1:0") == 0);
    CHECK(qs_bind(cli, "127.0.0.1:0") == 0);
    char addr[64];
    CHECK(qs_local_addr(srv, addr, sizeof addr) > 0);

    uint64_t cconn = qs_connect(cli, addr, "localhost");
    CHECK(cconn != 0);

    uint64_t sconn = 0, cstream = 0;
    int connected = 0, sconnected = 0, sent = 0, answered = 0, got_dgram = 0, closed = 0;
    char reply[64] = ""; size_t reply_len = 0;
    int server_done = 0;
    char req[64]; size_t req_len = 0;

    for (int i = 0; i < 2000 && !closed; i++) {
        CHECK(qs_poll(srv, 2) == 0);
        CHECK(qs_poll(cli, 2) == 0);
        qs_event ev;
        while (qs_next_event(srv, &ev)) {
            if (ev.kind == QS_EV_ACCEPTED) sconn = ev.conn;
            if (ev.kind == QS_EV_CONNECTED) sconnected = 1;
            if (ev.kind == QS_EV_DATAGRAM) {
                uint8_t d[64]; int64_t n = qs_datagram_recv(srv, ev.conn, d, sizeof d);
                CHECK(n > 0);
                CHECK(qs_datagram_send(srv, ev.conn, d, (size_t)n) == 0); /* echo */
            }
            if (ev.kind == QS_EV_CLOSED) {
                char why[256];
                CHECK(qs_conn_close_reason(srv, ev.conn, why, sizeof why) >= 0);
                CHECK((ev.flags & QS_FLAG_REMOTE) && (ev.flags & QS_FLAG_APP));
                CHECK(ev.code == 77);
                CHECK(strcmp(why, "done here") == 0);
                closed = 1;
            }
        }
        /* serve every stream the peer opened: read to FIN, answer with the bytes reversed */
        if (sconn && !server_done) {
            uint8_t b[64]; int fin = 0;
            int64_t n = qs_stream_read(srv, sconn, 0, b, sizeof b, &fin);
            if (n > 0) { memcpy(req + req_len, b, (size_t)n); req_len += (size_t)n; }
            if (n >= 0 && fin) {
                for (size_t k = 0; k < req_len; k++) b[k] = (uint8_t)req[req_len - 1 - k];
                CHECK(qs_stream_write(srv, sconn, 0, b, req_len) == (int64_t)req_len);
                CHECK(qs_stream_finish(srv, sconn, 0) == 0);
                server_done = 1;
            }
        }
        while (qs_next_event(cli, &ev)) {
            if (ev.kind == QS_EV_CONNECTED) connected = 1;
            if (ev.kind == QS_EV_DATAGRAM) {
                uint8_t d[64]; int64_t n = qs_datagram_recv(cli, ev.conn, d, sizeof d);
                CHECK(n == 5 && memcmp(d, "ping!", 5) == 0);
                got_dgram = 1;
            }
        }
        if (connected && !sent) {
            qs_conn_stats st;
            memset(&st, 0, sizeof st);
            CHECK(qs_conn_get_stats(cli, cconn, &st) == 0);
            CHECK(st.established && st.max_datagram_size >= 1200 && st.packets_sent > 0 && st.max_datagram_payload > 1000);
            char alpn[16];
            CHECK(qs_conn_alpn(cli, cconn, alpn, sizeof alpn) == 6 && strcmp(alpn, "moq-00") == 0);
            char kx[32];
            CHECK(qs_conn_kx_group(cli, cconn, kx, sizeof kx) > 0);
            CHECK(strcmp(qs_tls_provider(), "aws-lc-rs") == 0 || strcmp(qs_tls_provider(), "aws-lc-rs+mlkem") == 0);
            if (strcmp(qs_tls_provider(), "aws-lc-rs+mlkem") == 0)
                CHECK(strcmp(kx, "X25519MLKEM768") == 0);
            else
                CHECK(strcmp(kx, "X25519MLKEM768") != 0);
            printf("tls %s, group %s\n", qs_tls_provider(), kx);
            CHECK(qs_stream_open(cli, cconn, 1, &cstream) == 0);
            CHECK(cstream == 0);
            CHECK(qs_stream_write(cli, cconn, cstream, (const uint8_t *)"hello quicst", 12) == 12);
            CHECK(qs_stream_finish(cli, cconn, cstream) == 0);
            CHECK(qs_datagram_send(cli, cconn, (const uint8_t *)"ping!", 5) == 0);
            sent = 1;
        }
        if (sent && !answered) {
            uint8_t b[64]; int fin = 0;
            int64_t n = qs_stream_read(cli, cconn, cstream, b, sizeof b, &fin);
            if (n > 0) { memcpy(reply + reply_len, b, (size_t)n); reply_len += (size_t)n; }
            if (n >= 0 && fin) answered = 1;
        }
        if (answered && got_dgram && !closed && i > 0) {
            static int once = 0;
            if (!once) { CHECK(qs_conn_close(cli, cconn, 77, "done here") == 0); once = 1; }
        }
    }
    CHECK(sconnected && connected);
    CHECK(reply_len == 12 && memcmp(reply, "tsciuq olleh", 12) == 0);
    CHECK(closed);
    qs_endpoint_free(cli);
    qs_endpoint_free(srv);
    printf("ok %s\n", qs_version());
    return 0;
}
