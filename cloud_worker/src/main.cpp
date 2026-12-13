#include "worker/oqs_verifier.hpp"
#include "worker/server.hpp"

#include <algorithm>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <string_view>
#include <thread>

namespace {

volatile std::sig_atomic_t g_shutdown_signal = 0;

void on_shutdown_signal(int) {
    g_shutdown_signal = 1;
}

}  // namespace

int main() {
    std::signal(SIGINT, on_shutdown_signal);
    std::signal(SIGTERM, on_shutdown_signal);

    pqc::worker::WorkerConfig cfg;
    cfg.host = "0.0.0.0";
    if (const char* port_env = std::getenv("PORT")) {
        cfg.port = std::atoi(port_env);
        if (cfg.port <= 0) cfg.port = 8080;
    }
    if (const char* tok = std::getenv("PQC_BEARER_TOKEN")) {
        cfg.bearer_token = tok;
    }
    if (const char* encaps_env = std::getenv("PQC_ENABLE_KEM_ENCAPS")) {
        const std::string_view val(encaps_env);
        cfg.enable_kem_encaps = (val == "1" || val == "true" || val == "TRUE");
    }
    const unsigned hc = std::thread::hardware_concurrency();
    cfg.threads = static_cast<int>(std::max(2u, hc));

    auto verifier = std::make_shared<pqc::worker::OqsVerifier>(cfg.enable_kem_encaps);
    std::cerr << "pqc_worker starting on " << cfg.host << ":" << cfg.port
              << " liboqs=" << verifier->liboqs_version()
              << " avx2=" << (verifier->avx2_supported() ? "true" : "false")
              << " threads=" << cfg.threads << "\n";

    pqc::worker::WorkerServer server(cfg, verifier);
    std::jthread signal_watcher([&](std::stop_token st) {
        while (!st.stop_requested()) {
            if (g_shutdown_signal != 0) {
                server.stop();
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    });

    if (!server.start_blocking()) {
        if (g_shutdown_signal != 0) {
            return 0;
        }
        std::cerr << "Failed to bind HTTP server on port " << cfg.port << "\n";
        return 1;
    }
    return 0;
}
