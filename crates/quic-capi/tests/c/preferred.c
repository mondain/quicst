/* Server preferred address over real sockets: the server is bound to the wildcard address and
 * tells clients to move to 127.0.0.2 (same port). The client dials 127.0.0.1, completes the
 * handshake, moves to the preferred address, and a stream echoes over the new path. A client
 * with use_preferred_addr = 0 stays where it dialled. */
#define _DEFAULT_SOURCE
#include "quicst.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)

static int free_udp_port(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {0};
    socklen_t l = sizeof a;
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    CHECK(fd >= 0 && bind(fd, (struct sockaddr *)&a, sizeof a) == 0);
    CHECK(getsockname(fd, (struct sockaddr *)&a, &l) == 0);
    close(fd);
    return ntohs(a.sin_port);
}

static void run(const char *cert, const char *key, int use_preferred, int port) {
    char err[256] = "", pref[64], bind_addr[64], dial[64], peer[64];
    qs_config sc, cc;
    snprintf(pref, sizeof pref, "127.0.0.2:%d", port);
    snprintf(bind_addr, sizeof bind_addr, "0.0.0.0:%d", port);
    snprintf(dial, sizeof dial, "127.0.0.1:%d", port);
    qs_config_default(&sc);
    sc.alpn = "moq-00"; sc.cert_path = cert; sc.key_path = key; sc.preferred_addr = pref;
    qs_endpoint *srv = qs_endpoint_new(&sc, 1, err, sizeof err);
    CHECK(srv);
    qs_config_default(&cc);
    cc.alpn = "moq-00"; cc.ca_path = cert; cc.use_preferred_addr = use_preferred;
    qs_endpoint *cli = qs_endpoint_new(&cc, 0, err, sizeof err);
    CHECK(cli);
    CHECK(qs_bind(srv, bind_addr) == 0);
    CHECK(qs_bind(cli, "127.0.0.1:0") == 0);
    uint64_t cconn = qs_connect(cli, dial, "localhost");
    CHECK(cconn != 0);

    uint64_t sconn = 0, cs = 0;
    int connected = 0, moved = 0, sent = 0, echoed = 0;
    uint8_t msg[] = "over the preferred address";
    size_t got = 0;
    uint8_t back[64];
    for (int i = 0; i < 3000 && !echoed; i++) {
        CHECK(qs_poll(srv, 2) == 0);
        CHECK(qs_poll(cli, 2) == 0);
        qs_event ev;
        while (qs_next_event(srv, &ev))
            if (ev.kind == QS_EV_ACCEPTED) sconn = ev.conn;
        while (qs_next_event(cli, &ev))
            if (ev.kind == QS_EV_CONNECTED) connected = 1;
        if (connected && qs_conn_peer_addr(cli, cconn, peer, sizeof peer) > 0 && strcmp(peer, pref) == 0)
            moved = 1;
        /* with the move allowed, wait for it (or give up on the old address) before the data */
        if (connected && sconn && !sent && (moved || (!use_preferred && i > 300))) {
            CHECK(qs_stream_open(cli, cconn, 1, &cs) == 0);
            CHECK(qs_stream_write(cli, cconn, cs, msg, sizeof msg) == (int64_t)sizeof msg);
            CHECK(qs_stream_finish(cli, cconn, cs) == 0);
            sent = 1;
        }
        if (sent && sconn) { /* echo on the server */
            uint8_t b[64]; int fin = 0;
            int64_t n = qs_stream_read(srv, sconn, cs, b, sizeof b, &fin);
            if (n > 0) CHECK(qs_stream_write(srv, sconn, cs, b, (size_t)n) == n);
            if (fin) CHECK(qs_stream_finish(srv, sconn, cs) == 0);
        }
        if (sent) {
            int fin = 0;
            int64_t n = qs_stream_read(cli, cconn, cs, back + got, sizeof back - got, &fin);
            if (n > 0) got += (size_t)n;
            if (fin) echoed = 1;
        }
    }
    CHECK(connected && sent && echoed);
    CHECK(got == sizeof msg && memcmp(back, msg, got) == 0);
    CHECK(qs_conn_peer_addr(cli, cconn, peer, sizeof peer) > 0);
    if (use_preferred) CHECK(strcmp(peer, pref) == 0);
    else CHECK(strcmp(peer, dial) == 0);
    qs_endpoint_free(cli);
    qs_endpoint_free(srv);
}

int main(int argc, char **argv) {
    CHECK(argc == 3);
    run(argv[1], argv[2], 1, free_udp_port());
    printf("ok preferred (moved) %s\n", qs_version());
    run(argv[1], argv[2], 0, free_udp_port());
    printf("ok preferred (stayed) %s\n", qs_version());
    return 0;
}
