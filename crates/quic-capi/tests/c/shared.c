/* qs_buf through the C API: one wrapped buffer and one copied buffer written to several streams of
 * a connection, received intact; the wrapped buffer's release runs exactly once, only after the
 * caller has let go and the peer has acknowledged everything. */
#include "quicst.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)
#define STREAMS 4
#define SIZE 200000

static int releases;
static const uint8_t *released_data;
static void release(void *ctx, const uint8_t *data, size_t len) {
    (void)ctx;
    CHECK(len == SIZE);
    released_data = data;
    releases++;
}

int main(int argc, char **argv) {
    CHECK(argc == 3);
    static uint8_t payload[SIZE];
    for (size_t i = 0; i < SIZE; i++) payload[i] = (uint8_t)(i * 13 + i / 251);
    char err[256] = "", addr[64];
    qs_config sc, cc;
    qs_config_default(&sc);
    sc.alpn = "moq-00"; sc.cert_path = argv[1]; sc.key_path = argv[2];
    qs_config_default(&cc);
    cc.alpn = "moq-00"; cc.ca_path = argv[1];
    qs_endpoint *s = qs_endpoint_new(&sc, 1, err, sizeof err), *c = qs_endpoint_new(&cc, 0, err, sizeof err);
    CHECK(s && c && qs_bind(s, "127.0.0.1:0") == 0 && qs_bind(c, "127.0.0.1:0") == 0);
    CHECK(qs_local_addr(s, addr, sizeof addr) > 0);

    CHECK(qs_buf_new(NULL, 5) == NULL && qs_buf_wrap(NULL, 5, release, NULL) == NULL);
    CHECK(releases == 0);
    qs_buf_free(NULL);
    CHECK(qs_buf_len(NULL) == 0);

    uint64_t conn = qs_connect(c, addr, "localhost");
    CHECK(conn != 0);
    uint64_t sconn = 0;
    int connected = 0;
    for (int i = 0; i < 2000 && !(connected && sconn); i++) {
        qs_poll(c, 1); qs_poll(s, 1);
        qs_event ev;
        while (qs_next_event(c, &ev)) if (ev.kind == QS_EV_CONNECTED) connected = 1;
        while (qs_next_event(s, &ev)) if (ev.kind == QS_EV_ACCEPTED) sconn = ev.conn;
    }
    CHECK(connected && sconn);

    qs_buf *wrapped = qs_buf_wrap(payload, SIZE, release, NULL);
    qs_buf *copied = qs_buf_new(payload, SIZE);
    CHECK(wrapped && copied && qs_buf_len(wrapped) == SIZE && qs_buf_len(copied) == SIZE);
    uint64_t id[STREAMS];
    for (int k = 0; k < STREAMS; k++) {
        CHECK(qs_stream_open(c, conn, 0, &id[k]) == 0);
        qs_buf *b = (k % 2) ? copied : wrapped;
        /* a header written the ordinary way, then the shared bytes, then an offset slice */
        CHECK(qs_stream_write(c, conn, id[k], (const uint8_t *)"HDR", 3) == 3);
        CHECK(qs_stream_write_shared(c, conn, id[k], b, 0, SIZE) == SIZE);
        CHECK(qs_stream_write_shared(c, conn, id[k], b, 100, 50) == 50);
        CHECK(qs_stream_write_shared(c, conn, id[k], b, SIZE + 10, 5) == 0);
        CHECK(qs_stream_finish(c, conn, id[k]) == 0);
    }
    CHECK(qs_stream_write_shared(c, conn, 999999, wrapped, 0, 1) < 0);
    CHECK(qs_stream_write_shared(c, conn, id[0], NULL, 0, 1) == QS_ERR_ARG);
    qs_buf_free(wrapped);
    qs_buf_free(copied);
    CHECK(releases == 0); /* the streams still hold it */

    static uint8_t got[STREAMS][SIZE + 100];
    size_t have[STREAMS] = {0};
    int fins = 0, done[STREAMS] = {0};
    for (int i = 0; i < 5000 && (fins < STREAMS || releases == 0); i++) {
        qs_poll(c, 1); qs_poll(s, 1);
        qs_event ev;
        while (qs_next_event(c, &ev)) {}
        while (qs_next_event(s, &ev)) {}
        for (int k = 0; k < STREAMS; k++) {
            int fin = 0; int64_t n;
            if (done[k]) continue;
            while ((n = qs_stream_read(s, sconn, id[k], got[k] + have[k], sizeof got[k] - have[k], &fin)) > 0)
                have[k] += (size_t)n;
            if (fin) { done[k] = 1; fins++; }
        }
    }
    CHECK(fins == STREAMS);
    for (int k = 0; k < STREAMS; k++) {
        CHECK(have[k] == 3 + SIZE + 50);
        CHECK(memcmp(got[k], "HDR", 3) == 0);
        CHECK(memcmp(got[k] + 3, payload, SIZE) == 0);
        CHECK(memcmp(got[k] + 3 + SIZE, payload + 100, 50) == 0);
    }
    CHECK(releases == 1 && released_data == payload);

    uint64_t conn2 = qs_connect(c, addr, "localhost");
    CHECK(conn2 != 0);
    int up = 0;
    for (int i = 0; i < 2000 && !up; i++) {
        qs_poll(c, 1); qs_poll(s, 1);
        qs_event ev;
        while (qs_next_event(c, &ev)) if (ev.kind == QS_EV_CONNECTED && ev.conn == conn2) up = 1;
        while (qs_next_event(s, &ev)) {}
    }
    CHECK(up);

    /* a reset lets go of the buffer at once: nothing more will be sent from it */
    qs_buf *atreset = qs_buf_wrap(payload, SIZE, release, NULL);
    uint64_t rid = 0;
    CHECK(qs_stream_open(c, conn, 0, &rid) == 0);
    CHECK(qs_stream_write_shared(c, conn, rid, atreset, 0, SIZE) == SIZE);
    qs_buf_free(atreset);
    CHECK(releases == 1);
    CHECK(qs_stream_reset(c, conn, rid, 7) == 0);
    CHECK(releases == 2);

    /* closing the connection releases at once, on the closing thread (nothing is polled between
     * the write and the close, so no acknowledgement can have released it first) */
    qs_buf *atclose = qs_buf_wrap(payload, SIZE, release, NULL);
    uint64_t cid = 0;
    CHECK(qs_stream_open(c, conn, 0, &cid) == 0);
    CHECK(qs_stream_write_shared(c, conn, cid, atclose, 0, SIZE) == SIZE);
    qs_buf_free(atclose);
    CHECK(releases == 2);
    CHECK(qs_conn_close(c, conn, 0, "done") == 0);
    CHECK(releases == 3);

    /* an endpoint freed with unacknowledged data releases too */
    qs_buf *last = qs_buf_wrap(payload, SIZE, release, NULL);
    uint64_t sid = 0;
    CHECK(qs_stream_open(c, conn2, 0, &sid) == 0);
    CHECK(qs_stream_write_shared(c, conn2, sid, last, 0, SIZE) == SIZE);
    qs_buf_free(last);
    CHECK(releases == 3);
    qs_endpoint_free(c);
    CHECK(releases == 4);
    qs_endpoint_free(s);
    printf("ok shared %s\n", qs_version());
    return 0;
}
