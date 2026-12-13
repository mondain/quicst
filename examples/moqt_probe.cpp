// Spike: speak the start of MoQ Transport (raw QUIC) through the quicst C API.
// Connects, opens its unidirectional control stream, sends an empty SETUP (draft-22: type 0x2F00, length 0)
// and waits for the relay's SETUP on the control stream it opens, then closes. Exit 0 means the relay answered with SETUP.
//
//   moqt_probe <host:port> <server-name> [ca.pem|--insecure] [alpn]
#include "quicst.h"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

int main(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr, "usage: %s host:port server-name [ca.pem|--insecure] [alpn]\n", argv[0]);
        return 2;
    }
    qs_config cfg;
    qs_config_default(&cfg);
    const std::string alpn = argc > 4 ? argv[4] : "moqt-22";
    cfg.alpn = alpn.c_str();
    if (argc > 3 && std::strcmp(argv[3], "--insecure") == 0) {
        cfg.insecure_skip_verify = 1;
    } else if (argc > 3) {
        cfg.ca_path = argv[3];
    }
    char err[256] = "";
    qs_endpoint* ep = qs_endpoint_new(&cfg, 0, err, sizeof err);
    if (!ep) {
        std::fprintf(stderr, "endpoint: %s\n", err);
        return 1;
    }
    if (qs_bind(ep, "0.0.0.0:0") != 0) {
        std::fprintf(stderr, "bind failed\n");
        return 1;
    }
    const uint64_t conn = qs_connect(ep, argv[1], argv[2]);
    if (conn == 0) {
        qs_last_error(ep, err, sizeof err);
        std::fprintf(stderr, "connect: %s\n", err);
        return 1;
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    uint64_t control = 0, peer_control = 0;
    bool have_peer = false;
    bool closed = false;
    std::vector<uint8_t> reply;
    while (std::chrono::steady_clock::now() < deadline && !closed && reply.size() < 4) {
        qs_poll(ep, 20);
        qs_event ev;
        while (qs_next_event(ep, &ev)) {
            if (ev.kind == QS_EV_CLOSED) {
                char why[128] = "";
                qs_conn_close_reason(ep, ev.conn, why, sizeof why);
                std::fprintf(stderr, "closed: code=%llu flags=%u reason=%s\n",
                             static_cast<unsigned long long>(ev.code), ev.flags, why);
                closed = true;
            }
            if (ev.kind == QS_EV_STREAM_OPENED && !have_peer) {
                peer_control = ev.stream;  // the relay's control stream is the first it opens
                have_peer = true;
            }
            if (ev.kind == QS_EV_CONNECTED) {
                char negotiated[32] = "";
                qs_conn_alpn(ep, conn, negotiated, sizeof negotiated);
                std::printf("connected, alpn=%s\n", negotiated);
                if (qs_stream_open(ep, conn, 0, &control) != 0) {
                    std::fprintf(stderr, "stream open failed\n");
                    return 1;
                }
                const uint8_t setup[] = {0xAF, 0x00, 0x00, 0x00};  // vi64 0x2F00 (2-byte form 10xxxxxx), length 0
                if (qs_stream_write(ep, conn, control, setup, sizeof setup) != sizeof setup) {
                    std::fprintf(stderr, "short write\n");
                    return 1;
                }
            }
        }
        if (have_peer) {
            uint8_t buf[256];
            int fin = 0;
            const int64_t n = qs_stream_read(ep, conn, peer_control, buf, sizeof buf, &fin);
            if (n > 0) reply.insert(reply.end(), buf, buf + n);
        }
    }
    int rc = 1;
    if (reply.size() >= 2 && reply[0] == 0xAF && reply[1] == 0x00) {
        std::printf("relay SETUP received (%zu bytes)\n", reply.size());
        rc = 0;
    } else {
        std::fprintf(stderr, "no SETUP from relay (got %zu bytes):", reply.size());
        for (uint8_t b : reply) std::fprintf(stderr, " %02x", b);
        std::fprintf(stderr, "\n");
    }
    qs_conn_close(ep, conn, 0, "probe done");
    for (int i = 0; i < 5; i++) qs_poll(ep, 10);
    qs_endpoint_free(ep);
    return rc;
}
