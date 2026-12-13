/* A SO_REUSEPORT worker group through the C API: four server endpoints bound with qs_bind_group,
 * each polled from its own thread, sixteen clients each echoing a stream through the shared
 * address. Every connection must work (a packet delivered to the wrong worker would stall it), and
 * the connections must spread over more than one worker. Also a server with send_many set. */
#define _DEFAULT_SOURCE
#include "quicst.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)
#define WORKERS 4
#define CLIENTS 16

typedef struct { qs_endpoint *ep; atomic_int stop; atomic_int accepted; } worker;

static void *serve(void *arg) {
    worker *w = arg;
    while (!atomic_load(&w->stop)) {
        qs_poll(w->ep, 5);
        qs_event ev;
        while (qs_next_event(w->ep, &ev)) {
            if (ev.kind == QS_EV_ACCEPTED) atomic_fetch_add(&w->accepted, 1);
            if (ev.kind == QS_EV_STREAM_READABLE) {
                uint8_t b[2048]; int fin = 0; int64_t n;
                while ((n = qs_stream_read(w->ep, ev.conn, ev.stream, b, sizeof b, &fin)) > 0)
                    CHECK(qs_stream_write(w->ep, ev.conn, ev.stream, b, (size_t)n) == n);
                if (fin) CHECK(qs_stream_finish(w->ep, ev.conn, ev.stream) == 0);
            }
        }
    }
    return NULL;
}

static void run(const char *cert, const char *key, int send_many, int members) {
    char err[256] = "", addr[64];
    worker w[WORKERS];
    qs_endpoint *eps[WORKERS];
    qs_config sc;
    qs_config_default(&sc);
    sc.alpn = "moq-00"; sc.cert_path = cert; sc.key_path = key; sc.send_many = send_many; sc.recv_many = send_many;
    for (int i = 0; i < WORKERS; i++) {
        w[i].ep = eps[i] = qs_endpoint_new(&sc, 1, err, sizeof err);
        CHECK(w[i].ep);
        atomic_init(&w[i].stop, 0); atomic_init(&w[i].accepted, 0);
    }
    CHECK(qs_bind_group(NULL, 1, "127.0.0.1:0") == QS_ERR_ARG);
    CHECK(qs_bind_group(eps, 0, "127.0.0.1:0") == QS_ERR_ARG);
    qs_endpoint *dup[2] = { eps[0], eps[0] };
    CHECK(qs_bind_group(dup, 2, "127.0.0.1:0") == QS_ERR_ARG);
    if (members) {
        CHECK(qs_bind_reuseport(eps[0], "127.0.0.1:0", 4, 4) == QS_ERR_ARG);
        CHECK(qs_bind_reuseport(eps[0], "127.0.0.1:0", 0, 4) == QS_OK);
        CHECK(qs_local_addr(eps[0], addr, sizeof addr) > 0);
        for (int i = 1; i < WORKERS; i++) CHECK(qs_bind_reuseport(eps[i], addr, (uint32_t)i, WORKERS) == QS_OK);
    } else {
        CHECK(qs_bind_group(eps, WORKERS, "127.0.0.1:0") == QS_OK);
    }
    CHECK(qs_local_addr(eps[0], addr, sizeof addr) > 0);
    for (int i = 1; i < WORKERS; i++) {
        char a[64];
        CHECK(qs_local_addr(eps[i], a, sizeof a) > 0 && strcmp(a, addr) == 0);
    }
    pthread_t th[WORKERS];
    for (int i = 0; i < WORKERS; i++) CHECK(pthread_create(&th[i], NULL, serve, &w[i]) == 0);

    qs_config cc;
    qs_config_default(&cc);
    cc.alpn = "moq-00"; cc.ca_path = cert;
    qs_endpoint *cl[CLIENTS];
    uint64_t conn[CLIENTS], stream[CLIENTS];
    int started[CLIENTS] = {0}, done[CLIENTS] = {0};
    size_t got[CLIENTS] = {0};
    uint8_t msg[1500];
    for (size_t i = 0; i < sizeof msg; i++) msg[i] = (uint8_t)(i * 7);
    for (int i = 0; i < CLIENTS; i++) {
        cl[i] = qs_endpoint_new(&cc, 0, err, sizeof err);
        CHECK(cl[i] && qs_bind(cl[i], "127.0.0.1:0") == 0);
        conn[i] = qs_connect(cl[i], addr, "localhost");
        CHECK(conn[i] != 0);
    }
    int finished = 0;
    for (int tick = 0; tick < 4000 && finished < CLIENTS; tick++) {
        for (int i = 0; i < CLIENTS; i++) {
            if (done[i]) continue;
            qs_poll(cl[i], 1);
            qs_event ev;
            while (qs_next_event(cl[i], &ev))
                if (ev.kind == QS_EV_CONNECTED && !started[i]) {
                    CHECK(qs_stream_open(cl[i], conn[i], 1, &stream[i]) == 0);
                    CHECK(qs_stream_write(cl[i], conn[i], stream[i], msg, sizeof msg) == (int64_t)sizeof msg);
                    CHECK(qs_stream_finish(cl[i], conn[i], stream[i]) == 0);
                    started[i] = 1;
                }
            if (started[i]) {
                uint8_t b[2048]; int fin = 0; int64_t n;
                while ((n = qs_stream_read(cl[i], conn[i], stream[i], b, sizeof b, &fin)) > 0) {
                    CHECK(got[i] + (size_t)n <= sizeof msg && memcmp(b, msg + got[i], (size_t)n) == 0);
                    got[i] += (size_t)n;
                }
                if (fin) { CHECK(got[i] == sizeof msg); done[i] = 1; finished++; }
            }
        }
    }
    CHECK(finished == CLIENTS);
    int total = 0, used = 0;
    for (int i = 0; i < WORKERS; i++) {
        int a = atomic_load(&w[i].accepted);
        total += a; used += a > 0;
    }
    CHECK(total == CLIENTS);
    CHECK(used >= 2);
    for (int i = 0; i < WORKERS; i++) atomic_store(&w[i].stop, 1);
    for (int i = 0; i < WORKERS; i++) pthread_join(th[i], NULL);
    for (int i = 0; i < CLIENTS; i++) qs_endpoint_free(cl[i]);
    for (int i = 0; i < WORKERS; i++) qs_endpoint_free(eps[i]);
}

int main(int argc, char **argv) {
    CHECK(argc == 3);
    run(argv[1], argv[2], 0, 0);
    printf("ok group %s\n", qs_version());
    run(argv[1], argv[2], 0, 1);
    printf("ok group (members) %s\n", qs_version());
    run(argv[1], argv[2], 1, 0);
    printf("ok group (send_many, recv_many) %s\n", qs_version());
    return 0;
}
