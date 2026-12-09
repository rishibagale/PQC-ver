#include "worker/oqs_verifier.hpp"
#include "worker/server.hpp"

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <thread>

int main() {
    pqc::worker::WorkerConfig cfg;
    cfg.host = "0.0.0.0";
    if (const char* port_env = std::getenv("PORT")) {
        cfg.port = std::atoi(port_env);
        if (cfg.port <= 0) cfg.port = 8080;
    }
    if (const char* tok = std::getenv("PQC_BEARER_TOKEN")) {
        cfg.bearer_token = tok;
    }
    const unsigned hc = std::thread::hardware_concurrency();
    cfg.threads = static_cast<int>(std::max(2u, hc));

    auto verifier = std::make_shared<pqc::worker::OqsVerifier>();
    std::cerr << "pqc_worker starting on " << cfg.host << ":" << cfg.port
              << " liboqs=" << verifier->liboqs_version()
              << " avx2=" << (verifier->avx2_supported() ? "true" : "false")
              << " threads=" << cfg.threads << "\n";

    pqc::worker::WorkerServer server(cfg, verifier);
    if (!server.start_blocking()) {
        std::cerr << "Failed to bind HTTP server on port " << cfg.port << "\n";
        return 1;
    }
    return 0;
}
