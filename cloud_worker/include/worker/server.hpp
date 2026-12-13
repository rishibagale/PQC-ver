#pragma once

#include "worker/oqs_verifier.hpp"

#include <memory>
#include <string>

namespace pqc::worker {

struct WorkerConfig {
    std::string host{"0.0.0.0"};
    int port{8080};
    int threads{4};
    std::string bearer_token;
    bool enable_kem_encaps{false};
};

class WorkerServer {
public:
    WorkerServer(WorkerConfig cfg, std::shared_ptr<OqsVerifier> verifier);
    ~WorkerServer();

    bool start_blocking();
    int bind_any_port();
    bool listen_after_bind();
    void wait_until_ready() const;
    void stop();

    // Direct batch processor exposed for unit testing without network sockets
    BatchResponse process_batch(const BatchRequest& req) const;

private:
    void configure_routes();

    struct Impl;
    WorkerConfig cfg_;
    std::shared_ptr<OqsVerifier> verifier_;
    std::unique_ptr<Impl> impl_;
};

}  // namespace pqc::worker
