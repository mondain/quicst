/* Session resumption with 0-RTT through the C API: a first connection earns a ticket, the
 * second one sends a request in its first flight. */
#include "quicst.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)

static qs_endpoint *srv, *cli;

/* One connection: send `msg` on a bidi stream, return what the server read. `early` says the
 * request is written before the client has connected. */
static void one(const char *addr, const char *msg, int early, uint64_t *sconn_out, uint64_t *cconn_out) {
    uint64_t cconn = qs_connect(cli, addr, "localhost");
    CHECK(cconn != 0);
    uint64_t stream = 0, sconn = 0;
    int connected = 0, got_fin = 0;
    char got[64]; size_t got_len = 0;
    int sent = 0;
    if (early) {
        CHECK(qs_stream_open(cli, cconn, 1, &stream) == 0);
        CHECK(qs_stream_write(cli, cconn, stream, (const uint8_t *)msg, strlen(msg)) == (int64_t)strlen(msg));
        CHECK(qs_stream_finish(cli, cconn, stream) == 0);
        sent = 1;
    }
    for (int i = 0; i < 2000 && !(got_fin && connected); i++) {
        CHECK(qs_poll(srv, 2) == 0);
        CHECK(qs_poll(cli, 2) == 0);
        qs_event ev;
        while (qs_next_event(srv, &ev)) if (ev.kind == QS_EV_ACCEPTED) sconn = ev.conn;
        while (qs_next_event(cli, &ev)) if (ev.kind == QS_EV_CONNECTED) connected = 1;
        if (connected && !sent) {
            CHECK(qs_stream_open(cli, cconn, 1, &stream) == 0);
            CHECK(qs_stream_write(cli, cconn, stream, (const uint8_t *)msg, strlen(msg)) == (int64_t)strlen(msg));
            CHECK(qs_stream_finish(cli, cconn, stream) == 0);
            sent = 1;
        }
        if (sconn && !got_fin) {
            uint8_t b[64]; int fin = 0;
            int64_t n = qs_stream_read(srv, sconn, 0, b, sizeof b, &fin);
            if (n > 0) { memcpy(got + got_len, b, (size_t)n); got_len += (size_t)n; }
            if (n >= 0 && fin) got_fin = 1;
        }
    }
    CHECK(connected && got_fin);
    CHECK(got_len == strlen(msg) && memcmp(got, msg, got_len) == 0);
    *sconn_out = sconn;
    *cconn_out = cconn;
}

int main(int argc, char **argv) {
    /* argv[3] "shared": tickets sealed with a shared key. rustls refuses 0-RTT with stateless
     * tickets (no replay protection), so the second connection resumes but sends nothing early. */
    CHECK(argc == 3 || argc == 4);
    int shared = argc == 4 && strcmp(argv[3], "shared") == 0;
    char err[256] = "";
    uint8_t key[32];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)(i * 7 + 1);
    qs_config sc, cc;
    qs_config_default(&sc);
    sc.alpn = "moq-00"; sc.cert_path = argv[1]; sc.key_path = argv[2];
    sc.enable_0rtt = 1;
    if (shared) { sc.ticket_key = key; sc.ticket_key_len = 32; }
    srv = qs_endpoint_new(&sc, 1, err, sizeof err);
    if (!srv) { fprintf(stderr, "server: %s\n", err); return 1; }
    qs_config_default(&cc);
    cc.alpn = "moq-00"; cc.ca_path = argv[1]; cc.enable_0rtt = 1;
    cli = qs_endpoint_new(&cc, 0, err, sizeof err);
    if (!cli) { fprintf(stderr, "client: %s\n", err); return 1; }
    CHECK(qs_bind(srv, "127.0.0.1:0") == 0);
    CHECK(qs_bind(cli, "127.0.0.1:0") == 0);
    char addr[64];
    CHECK(qs_local_addr(srv, addr, sizeof addr) > 0);

    uint64_t s1, c1, s2, c2;
    one(addr, "first", 0, &s1, &c1);
    CHECK(qs_conn_early_data(cli, c1) == 0);
    CHECK(qs_conn_early_data(srv, s1) == 0);
    /* give the ticket time to arrive, then drop the first connection */
    int never = 0;
    for (int i = 0; i < 50; i++) { qs_poll(srv, 2); qs_poll(cli, 2); }
    (void)never;
    CHECK(qs_conn_close(cli, c1, 0, "bye") == 0);
    for (int i = 0; i < 50; i++) { qs_poll(srv, 2); qs_poll(cli, 2); }

    if (shared) {
        one(addr, "second", 0, &s2, &c2);
        CHECK(qs_conn_early_data(cli, c2) == 0);
        CHECK(qs_conn_early_data(srv, s2) == 0);
    } else {
        one(addr, "second", 1, &s2, &c2);
        CHECK(qs_conn_early_data(cli, c2) == 1);
        CHECK(qs_conn_early_data(srv, s2) == 1);
    }
    qs_endpoint_free(cli);
    qs_endpoint_free(srv);
    printf("ok resume%s %s\n", shared ? " (shared ticket key)" : "", qs_version());
    return 0;
}
