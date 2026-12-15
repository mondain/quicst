/* Echo benchmark on the quicst C API: the same client against any QUIC echo server.
 *
 *   echo_bench server <bind-addr> <cert.pem> <key.pem> <alpn>
 *   echo_bench client <server-addr> <alpn> <megabytes> [streams]
 *
 * The client opens one bidirectional stream (or `streams` of them, megabytes each), writes the
 * bytes, finishes the stream and reads everything back, then prints
 *   ECHO <seconds> <Mbit/s>
 * where the rate is megabytes * 8 over the wall time from the first write to the last echoed
 * byte (so each direction carries that rate at once). The server echoes every stream until its
 * end. imquic's imquic-echo-server does the same over raw QUIC, so one client drives both.
 *
 * Built by tools/echo-bench.sh. Not a test of correctness beyond "the bytes came back".
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "quicst.h"

#define CHUNK (64 * 1024)

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

/* ---- server -------------------------------------------------------------------------------- */

typedef struct {
    uint64_t conn, stream;
    uint8_t buf[CHUNK];
    size_t len, off; /* bytes read and not yet written back */
    int fin;         /* the peer finished; finish ours once everything is written */
    int done;
} sstate;

static sstate *states;
static size_t nstates, capstates;

static sstate *find(uint64_t conn, uint64_t stream) {
    for (size_t i = 0; i < nstates; i++)
        if (states[i].conn == conn && states[i].stream == stream && !states[i].done) return &states[i];
    if (nstates == capstates) {
        capstates = capstates ? capstates * 2 : 64;
        states = realloc(states, capstates * sizeof *states);
        if (!states) exit(1);
    }
    sstate *s = &states[nstates++];
    memset(s, 0, sizeof *s);
    s->conn = conn;
    s->stream = stream;
    return s;
}

/* Move bytes through one stream as far as it goes; returns whether it made progress. */
static int pump(qs_endpoint *ep, sstate *s) {
    int progress = 0;
    for (;;) {
        if (s->off < s->len) {
            int64_t w = qs_stream_write(ep, s->conn, s->stream, s->buf + s->off, s->len - s->off);
            if (w <= 0) return progress;
            s->off += (size_t)w;
            progress = 1;
            if (s->off < s->len) return progress;
        }
        s->len = s->off = 0;
        if (s->fin) {
            qs_stream_finish(ep, s->conn, s->stream);
            s->done = 1;
            return 1;
        }
        int fin = 0;
        int64_t n = qs_stream_read(ep, s->conn, s->stream, s->buf, sizeof s->buf, &fin);
        if (n < 0) { s->done = 1; return progress; }
        if (n == 0 && !fin) return progress;
        s->len = (size_t)n;
        s->fin = fin;
        progress = 1;
    }
}

static int server(const char *bind, const char *cert, const char *key, const char *alpn) {
    char err[256] = "";
    qs_config cfg;
    qs_config_default(&cfg);
    cfg.alpn = alpn;
    cfg.cert_path = cert;
    cfg.key_path = key;
    qs_endpoint *ep = qs_endpoint_new(&cfg, 1, err, sizeof err);
    if (!ep) { fprintf(stderr, "server: %s\n", err); return 1; }
    if (qs_bind(ep, bind) != 0) { fprintf(stderr, "bind failed\n"); return 1; }
    for (;;) {
        qs_poll(ep, 50);
        qs_event ev;
        while (qs_next_event(ep, &ev)) {
            if ((ev.kind == QS_EV_STREAM_OPENED || ev.kind == QS_EV_STREAM_READABLE)) find(ev.conn, ev.stream);
        }
        for (size_t i = 0; i < nstates; i++)
            if (!states[i].done) pump(ep, &states[i]);
        /* forget finished streams so the table does not grow without end */
        size_t k = 0;
        for (size_t i = 0; i < nstates; i++)
            if (!states[i].done) states[k++] = states[i];
        nstates = k;
    }
}

/* ---- client -------------------------------------------------------------------------------- */

static int client(const char *addr, const char *alpn, long mb, int streams) {
    char err[256] = "";
    qs_config cfg;
    qs_config_default(&cfg);
    cfg.alpn = alpn;
    cfg.insecure_skip_verify = 1;
    qs_endpoint *ep = qs_endpoint_new(&cfg, 0, err, sizeof err);
    if (!ep) { fprintf(stderr, "client: %s\n", err); return 1; }
    if (qs_bind(ep, "127.0.0.1:0") != 0) { fprintf(stderr, "bind failed\n"); return 1; }
    uint64_t conn = qs_connect(ep, addr, "localhost");
    if (!conn) { fprintf(stderr, "connect failed\n"); return 1; }

    uint64_t total = (uint64_t)mb * 1000000;
    uint64_t *sid = calloc((size_t)streams, sizeof *sid);
    uint64_t *sent = calloc((size_t)streams, sizeof *sent), *got = calloc((size_t)streams, sizeof *got);
    int *finished = calloc((size_t)streams, sizeof *finished), *echoed = calloc((size_t)streams, sizeof *echoed);
    uint8_t *out = malloc(CHUNK), *in = malloc(CHUNK);
    memset(out, 0x5a, CHUNK);
    int connected = 0, open = 0, complete = 0;
    double t0 = 0, deadline = now() + 120;
    while (complete < streams) {
        if (now() > deadline) { fprintf(stderr, "timed out\n"); return 1; }
        qs_poll(ep, 20);
        qs_event ev;
        while (qs_next_event(ep, &ev)) {
            if (ev.kind == QS_EV_CONNECTED) connected = 1;
            if (ev.kind == QS_EV_CLOSED) { fprintf(stderr, "connection closed (code %llu)\n", (unsigned long long)ev.code); return 1; }
        }
        if (!connected) continue;
        if (!open) {
            for (int i = 0; i < streams; i++)
                if (qs_stream_open(ep, conn, 1, &sid[i]) != 0) { fprintf(stderr, "stream open failed\n"); return 1; }
            open = 1;
            t0 = now();
        }
        for (int i = 0; i < streams; i++) {
            while (sent[i] < total) {
                size_t want = total - sent[i] < CHUNK ? (size_t)(total - sent[i]) : CHUNK;
                int64_t w = qs_stream_write(ep, conn, sid[i], out, want);
                if (w <= 0) break;
                sent[i] += (uint64_t)w;
            }
            if (sent[i] == total && !finished[i]) { qs_stream_finish(ep, conn, sid[i]); finished[i] = 1; }
            while (!echoed[i]) {
                int fin = 0;
                int64_t n = qs_stream_read(ep, conn, sid[i], in, CHUNK, &fin);
                if (n < 0) { fprintf(stderr, "read error %lld\n", (long long)n); return 1; }
                got[i] += (uint64_t)n;
                if (fin) { echoed[i] = 1; complete++; }
                if (n == 0) break;
            }
        }
    }
    double secs = now() - t0;
    for (int i = 0; i < streams; i++)
        if (got[i] != total) { fprintf(stderr, "stream %d echoed %llu of %llu bytes\n", i, (unsigned long long)got[i], (unsigned long long)total); return 1; }
    printf("ECHO %.3f %.0f\n", secs, (double)total * 8 * (double)streams / 1e6 / secs);
    qs_conn_close(ep, conn, 0, "done");
    qs_poll(ep, 20);
    qs_endpoint_free(ep);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 6 && !strcmp(argv[1], "server")) return server(argv[2], argv[3], argv[4], argv[5]);
    if ((argc == 5 || argc == 6) && !strcmp(argv[1], "client"))
        return client(argv[2], argv[3], atol(argv[4]), argc == 6 ? atoi(argv[5]) : 1);
    fprintf(stderr, "usage: echo_bench server <addr> <cert> <key> <alpn> | client <addr> <alpn> <MB> [streams]\n");
    return 2;
}
