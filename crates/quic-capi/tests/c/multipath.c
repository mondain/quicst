/* Two network paths over real sockets: the client dials from 127.0.0.1, opens a backup path from
 * 127.0.0.2, echoes, loses the first path, echoes over the second, and abandons the first. A
 * second part does the same without sockets, through qs_input_from and qs_output_to. */
#include "quicst.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)

#define CLIENT_A "10.0.0.1:5000"
#define CLIENT_B "10.0.1.1:5000"
#define SERVER_ADDR "10.9.0.1:443"

typedef struct {
    qs_endpoint *srv, *cli;
    uint64_t sconn, cconn;
    int sockets, connected, from_b;
    int usable, failed, closed;     /* path events of the client: path id + 1 */
    uint64_t close_code;
    int peer_left;                  /* the server saw the client close */
} net;

static void turn(net *n) {
    qs_event ev;
    if (n->sockets) {
        CHECK(qs_poll(n->srv, 1) == 0);
        CHECK(qs_poll(n->cli, 1) == 0);
    } else {
        uint8_t buf[2048];
        char local[64], to[64];
        int len;
        while ((len = qs_output_to(n->cli, buf, sizeof buf, local, sizeof local, to, sizeof to)) > 0) {
            CHECK(strcmp(to, SERVER_ADDR) == 0);
            const char *from = local[0] ? local : CLIENT_A; /* empty: any, there is only one yet */
            n->from_b += strcmp(from, CLIENT_B) == 0;
            CHECK(qs_input_from(n->srv, SERVER_ADDR, from, buf, (size_t)len) == 0);
        }
        CHECK(len == 0);
        while ((len = qs_output_to(n->srv, buf, sizeof buf, local, sizeof local, to, sizeof to)) > 0) {
            CHECK(strcmp(local, SERVER_ADDR) == 0);
            CHECK(qs_input_from(n->cli, to, SERVER_ADDR, buf, (size_t)len) == 0);
        }
        CHECK(len == 0);
        CHECK(qs_on_timeout(n->cli) == 0 && qs_on_timeout(n->srv) == 0);
    }
    while (qs_next_event(n->srv, &ev))
    {
        if (ev.kind == QS_EV_ACCEPTED) n->sconn = ev.conn;
        if (ev.kind == QS_EV_CLOSED && (ev.flags & QS_FLAG_REMOTE)) n->peer_left = (int)ev.code;
    }
    while (qs_next_event(n->cli, &ev)) {
        if (ev.kind == QS_EV_CONNECTED) n->connected = 1;
        if (ev.kind == QS_EV_PATH_USABLE) n->usable = (int)ev.stream + 1;
        if (ev.kind == QS_EV_PATH_FAILED) n->failed = (int)ev.stream + 1;
        if (ev.kind == QS_EV_PATH_CLOSED) { n->closed = (int)ev.stream + 1; n->close_code = ev.code; }
    }
}

static void echo(net *n) {
    uint8_t msg[] = "over whichever path works", back[64], b[64];
    uint64_t s;
    size_t got = 0;
    int fin = 0, answered = 0;
    CHECK(qs_stream_open(n->cli, n->cconn, 1, &s) == 0);
    CHECK(qs_stream_write(n->cli, n->cconn, s, msg, sizeof msg) == (int64_t)sizeof msg);
    CHECK(qs_stream_finish(n->cli, n->cconn, s) == 0);
    for (long i = 0; i < 2000000 && !fin; i++) {
        turn(n);
        int sfin = 0;
        int64_t r = answered ? 0 : qs_stream_read(n->srv, n->sconn, s, b, sizeof b, &sfin);
        if (r > 0) CHECK(qs_stream_write(n->srv, n->sconn, s, b, (size_t)r) == r);
        if (sfin) { CHECK(qs_stream_finish(n->srv, n->sconn, s) == 0); answered = 1; }
        r = qs_stream_read(n->cli, n->cconn, s, back + got, sizeof back - got, &fin);
        if (r > 0) got += (size_t)r;
    }
    CHECK(got == sizeof msg && memcmp(msg, back, got) == 0);
}

static qs_path_info info(net *n, uint64_t id) {
    qs_path_info p;
    int count = qs_path_count(n->cli, n->cconn);
    CHECK(count > 0);
    for (int i = 0; i < count; i++) {
        memset(&p, 0, sizeof p);
        CHECK(qs_path_get_info(n->cli, n->cconn, i, &p) == 0);
        CHECK(p.struct_size == sizeof p);
        if (p.id == id) return p;
    }
    CHECK(!"path not found");
    return p;
}

/* Open files of this process, where /proc tells. */
static int open_files(void) {
    int n = 0;
    DIR *d = opendir("/proc/self/fd");
    if (!d) return 0;
    while (readdir(d)) n++;
    closedir(d);
    return n;
}

static void run(const char *cert, const char *key, int sockets) {
    char err[256] = "", addr[64], small[4];
    qs_config sc, cc;
    net n = {0};
    n.sockets = sockets;
    qs_config_default(&sc);
    CHECK(sc.struct_size == sizeof sc && sc.max_paths == 1 && sc.path_keep_alive_ms == 15000);
    sc.alpn = "moq-00"; sc.cert_path = cert; sc.key_path = key; sc.max_paths = 2;
    CHECK((n.srv = qs_endpoint_new(&sc, 1, err, sizeof err)));
    qs_config_default(&cc);
    cc.alpn = "moq-00"; cc.ca_path = cert; cc.max_paths = 2;
    CHECK((n.cli = qs_endpoint_new(&cc, 0, err, sizeof err)));
    if (sockets) {
        CHECK(qs_bind(n.srv, "127.0.0.1:0") == 0);
        CHECK(qs_bind_interface(n.cli, "127.0.0.1:0", NULL) == 0);
        CHECK(qs_local_addr(n.srv, addr, sizeof addr) > 0);
    } else {
        strcpy(addr, SERVER_ADDR);
    }
    CHECK((n.cconn = qs_connect(n.cli, addr, "localhost")) != 0);
    CHECK(qs_path_open(n.cli, n.cconn, sockets ? "127.0.0.2:0" : CLIENT_B, NULL, NULL, 1) == QS_ERR_STATE);
    int64_t path = QS_ERR_STATE;
    for (long i = 0; i < 2000000 && (!n.connected || path < 0); i++) {
        turn(&n);
        if (!n.connected) continue;
        path = qs_path_open(n.cli, n.cconn, sockets ? "127.0.0.2:0" : CLIENT_B, NULL, NULL, 1);
        CHECK(path > 0 || path == QS_ERR_STATE || path == QS_ERR_AGAIN);
    }
    CHECK(path == 1);
    for (long i = 0; i < 2000000 && !n.usable; i++) turn(&n);
    CHECK(n.usable == 2);
    CHECK(qs_path_open(n.cli, n.cconn, sockets ? "127.0.0.3:0" : "10.0.2.1:1", NULL, NULL, 1) == QS_ERR_AGAIN);
    echo(&n);

    qs_path_info a = info(&n, 0), b = info(&n, 1);
    CHECK(qs_path_count(n.cli, n.cconn) == 2);
    CHECK(a.selected && !a.backup && a.state == QS_PATH_STATE_USABLE);
    CHECK(!b.selected && b.backup && b.state == QS_PATH_STATE_USABLE);
    CHECK(strcmp(a.remote, addr) == 0 && strcmp(b.remote, addr) == 0);
    if (sockets) CHECK(strncmp(a.local, "127.0.0.1:", 10) == 0 && strncmp(b.local, "127.0.0.2:", 10) == 0);
    else CHECK(strcmp(b.local, CLIENT_B) == 0);
    CHECK(b.packets_sent > 0 && b.max_datagram_size >= 1200 && b.congestion_window > 0);
    CHECK(qs_path_get_info(n.cli, n.cconn, 2, &a) == QS_ERR_NOT_FOUND);
    CHECK(qs_path_get_info(n.cli, n.cconn, -1, &a) == QS_ERR_ARG);

    int before = n.from_b;
    CHECK(qs_path_down(n.cli, n.cconn, 0) == 0);
    echo(&n);
    CHECK(n.failed == 1);
    CHECK(sockets || n.from_b > before);
    CHECK(info(&n, 1).selected);

    CHECK(qs_path_set_backup(n.cli, n.cconn, 1, 0) == 0);
    CHECK(!info(&n, 1).backup);
    CHECK(qs_path_abandon(n.cli, n.cconn, 0) == 0);
    for (long i = 0; i < 2000000 && !n.closed; i++) turn(&n);
    CHECK(n.closed == 1 && n.close_code == 0);
    CHECK(qs_path_abandon(n.cli, n.cconn, 1) == QS_ERR_STATE); /* the last one */
    CHECK(qs_path_abandon(n.cli, n.cconn, 7) == QS_ERR_NOT_FOUND);
    CHECK(qs_path_abandon(n.cli, n.cconn, (uint64_t)1 << 40) == QS_ERR_NOT_FOUND);
    echo(&n);

    /* a third path takes the place of the first; its socket goes with it */
    int files = open_files();
    n.usable = n.closed = 0;
    path = QS_ERR_AGAIN;
    for (long i = 0; i < 2000000 && path == QS_ERR_AGAIN; i++) {
        turn(&n);
        path = qs_path_open(n.cli, n.cconn, sockets ? "127.0.0.3:0" : "10.0.2.1:5000", NULL, NULL, 1);
    }
    CHECK(path == 2);
    if (sockets && files) CHECK(open_files() > files);
    for (long i = 0; i < 2000000 && !n.usable; i++) turn(&n);
    CHECK(n.usable == 3);
    CHECK(qs_path_abandon(n.cli, n.cconn, 2) == 0);
    for (long i = 0; i < 2000000 && !n.closed; i++) turn(&n);
    CHECK(n.closed == 3);
    CHECK(open_files() == files);
    echo(&n);

    CHECK(qs_path_open(n.srv, n.sconn, NULL, NULL, NULL, 0) == QS_ERR_STATE); /* clients only */
    CHECK(qs_path_open(n.cli, n.cconn, "nonsense", NULL, NULL, 0) == QS_ERR_ARG);
    if (!sockets) {
        CHECK(qs_path_open(n.cli, n.cconn, CLIENT_B, "eth0", NULL, 0) == QS_ERR_ARG);
        CHECK(qs_stream_open(n.cli, n.cconn, 1, &(uint64_t){0}) == 0);
        CHECK(qs_input_from(n.cli, "bad", SERVER_ADDR, (uint8_t *)small, 1) == QS_ERR_ARG);
    }
    CHECK(qs_conn_close(n.cli, n.cconn, 42, "done") == 0);
    for (long i = 0; i < 2000000 && !n.peer_left; i++) turn(&n);
    CHECK(n.peer_left == 42); /* said over path 1, whose socket is closed after that */
    qs_endpoint_free(n.cli);
    qs_endpoint_free(n.srv);
}

int main(int argc, char **argv) {
    CHECK(argc == 3);
    run(argv[1], argv[2], 1);
    run(argv[1], argv[2], 0);
    puts("multipath: ok");
    return 0;
}
