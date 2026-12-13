/* Reliable reset and per-stream reports through the C API: a stream reset at 1000 bytes delivers
 * those 1000 bytes and then reads as reset; a finished stream is reported committed and closed. */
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
    CHECK(srv);
    qs_config_default(&cc);
    cc.alpn = "moq-00"; cc.ca_path = argv[1]; cc.report_drained = 1;
    qs_endpoint *cli = qs_endpoint_new(&cc, 0, err, sizeof err);
    CHECK(cli);
    CHECK(qs_bind(srv, "127.0.0.1:0") == 0);
    CHECK(qs_bind(cli, "127.0.0.1:0") == 0);
    char addr[64];
    CHECK(qs_local_addr(srv, addr, sizeof addr) > 0);
    uint64_t cconn = qs_connect(cli, addr, "localhost");
    CHECK(cconn != 0);

    uint64_t sconn = 0, reset_stream = 0, done_stream = 0;
    int connected = 0, started = 0, reset_seen = 0, committed = 0, closed = 0, drained = 0, flushed = 0;
    uint64_t reset_code = 0;
    size_t got = 0;
    uint8_t data[3000];
    for (size_t i = 0; i < sizeof data; i++) data[i] = (uint8_t)(i % 251);

    for (int i = 0; i < 2000 && !(reset_seen && committed && closed && flushed); i++) {
        CHECK(qs_poll(srv, 2) == 0);
        CHECK(qs_poll(cli, 2) == 0);
        qs_event ev;
        while (qs_next_event(srv, &ev)) {
            if (ev.kind == QS_EV_ACCEPTED) sconn = ev.conn;
            if (ev.kind == QS_EV_STREAM_RESET && ev.stream == reset_stream) { reset_seen = 1; reset_code = ev.code; }
        }
        while (qs_next_event(cli, &ev)) {
            if (ev.kind == QS_EV_CONNECTED) connected = 1;
            if (ev.kind == QS_EV_STREAM_COMMITTED && ev.stream == done_stream) committed = 1;
            if (ev.kind == QS_EV_STREAM_CLOSED && ev.stream == done_stream) closed = 1;
            if (ev.kind == QS_EV_STREAM_DRAINED && ev.stream == done_stream) drained = 1;
        }
        if (connected && !started) {
            CHECK(qs_stream_open(cli, cconn, 0, &reset_stream) == 0);
            CHECK(qs_stream_write(cli, cconn, reset_stream, data, sizeof data) == (int64_t)sizeof data);
            CHECK(qs_stream_reset_at(cli, cconn, reset_stream, 42, 1000) == 0);
            CHECK(qs_stream_reset_at(cli, cconn, reset_stream, 42, 1) != 0); /* already reset */
            CHECK(qs_stream_open(cli, cconn, 0, &done_stream) == 0);
            CHECK(qs_stream_write(cli, cconn, done_stream, data, 10) == 10);
            CHECK(qs_stream_finish(cli, cconn, done_stream) == 0);
            CHECK(qs_conn_flushed(cli, cconn) == 0); /* bytes written, nothing acknowledged */
            started = 1;
        }
        if (started && !flushed && qs_conn_flushed(cli, cconn) == 1) flushed = 1;
        if (sconn && started && !reset_seen) {
            uint8_t b[512]; int fin = 0;
            int64_t n;
            while ((n = qs_stream_read(srv, sconn, reset_stream, b, sizeof b, &fin)) > 0) {
                CHECK(memcmp(b, data + got, (size_t)n) == 0);
                got += (size_t)n;
            }
        }
        if (sconn && started) { /* drain the finished stream so it can close */
            uint8_t b[64]; int fin = 0;
            (void)qs_stream_read(srv, sconn, done_stream, b, sizeof b, &fin);
        }
    }
    CHECK(reset_seen && reset_code == 42);
    CHECK(got == 1000);
    CHECK(committed && closed && drained && flushed);
    CHECK(qs_conn_flushed(cli, 0) < 0);
    qs_endpoint_free(cli);
    qs_endpoint_free(srv);
    printf("ok reset_at %s\n", qs_version());
    return 0;
}
