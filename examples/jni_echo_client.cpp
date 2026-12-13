// Test client for the Java relay's quicst transport (QuicstServerIntegrationTest).
//
//   jni_echo_client host:port server-name ca.pem [hold-ms]
//
// Connects with ALPN "moqt-22", verifying the server against ca.pem, opens one bidirectional
// stream and writes "hello", sends one datagram "dg1", and expects "echo:hello!" on the stream
// and "dg:dg1" as a datagram back. Holds the connection open for hold-ms afterwards so the
// server can sample its statistics. Exit status 0 only if both echoes arrived.
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include "quicst.h"
int main(int argc, char** argv) {
    qs_config cfg; qs_config_default(&cfg);
    cfg.alpn = "moqt-22"; cfg.ca_path = argv[3]; cfg.max_datagram_size = 1200;
    char err[256] = "";
    qs_endpoint* ep = qs_endpoint_new(&cfg, 0, err, sizeof err);
    if (!ep) { std::fprintf(stderr, "endpoint: %s\n", err); return 1; }
    qs_bind(ep, "0.0.0.0:0");
    uint64_t conn = qs_connect(ep, argv[1], argv[2]);
    if (!conn) return 1;
    auto end = std::chrono::steady_clock::now() + std::chrono::seconds(4);
    uint64_t sid = 0; bool sent = false, closed = false;
    std::string got; bool dg = false;
    while (std::chrono::steady_clock::now() < end && !(dg && got.size() >= 11)) {
        qs_poll(ep, 20);
        qs_event ev;
        while (qs_next_event(ep, &ev)) {
            if (ev.kind == QS_EV_CLOSED) { closed = true; std::fprintf(stderr, "closed code=%llu\n", (unsigned long long)ev.code); }
            if (ev.kind == QS_EV_CONNECTED && !sent) {
                qs_stream_open(ep, conn, 1, &sid);
                qs_stream_write(ep, conn, sid, (const uint8_t*)"hello", 5);
                qs_datagram_send(ep, conn, (const uint8_t*)"dg1", 3);
                sent = true;
            }
            if (ev.kind == QS_EV_DATAGRAM) {
                uint8_t b[64]; int64_t n = qs_datagram_recv(ep, conn, b, sizeof b);
                if (n > 0) { dg = true; std::printf("datagram: %.*s\n", (int)n, b); }
            }
        }
        if (sent) { uint8_t b[64]; int fin = 0; int64_t n = qs_stream_read(ep, conn, sid, b, sizeof b, &fin); if (n > 0) got.append((char*)b, n); }
        if (closed) break;
    }
    std::printf("stream: %s\n", got.c_str());
    // hold the connection so the server can sample stats / keepalive
    auto hold = std::chrono::steady_clock::now() + std::chrono::milliseconds(argc > 4 ? atoi(argv[4]) : 0);
    while (std::chrono::steady_clock::now() < hold) qs_poll(ep, 20);
    char peer[96] = "";
    if (qs_conn_peer_addr(ep, conn, peer, sizeof peer) > 0) std::printf("peer: %s\n", peer);
    std::fflush(stdout);
    qs_conn_close(ep, conn, 0, "done");
    for (int i = 0; i < 5; i++) qs_poll(ep, 10);
    qs_endpoint_free(ep);
    return (dg && got.size() >= 11) ? 0 : 1;
}
