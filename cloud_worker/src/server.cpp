#include "worker/server.hpp"
#include "pqc/constants.hpp"
#include "pqc/gzip.hpp"
#include "worker/classifier.hpp"

#include <httplib.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <future>
#include <iostream>
#include <thread>
#include <vector>

namespace pqc::worker {
namespace {

bool constant_time_equal(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    }
    return diff == 0;
}

}  // namespace

struct WorkerServer::Impl {
    httplib::Server svr;
};

WorkerServer::WorkerServer(WorkerConfig cfg, std::shared_ptr<OqsVerifier> verifier)
    : cfg_(std::move(cfg)), verifier_(std::move(verifier)), impl_(std::make_unique<Impl>()) {}

WorkerServer::~WorkerServer() {
    stop();
}

BatchResponse WorkerServer::process_batch(const BatchRequest& req) const {
    const auto t0 = std::chrono::steady_clock::now();

    BatchResponse resp;
    resp.batch_id = req.batch_id;
    resp.worker_liboqs_version = verifier_->liboqs_version();
    resp.avx2_accelerated = verifier_->avx2_supported();

    const size_t n = req.artifacts.size();
    resp.verdicts.resize(n);

    const size_t workers = std::min<size_t>(
        std::max<size_t>(1, static_cast<size_t>(cfg_.threads)),
        std::max<size_t>(1, n));

    if (n <= 1 || workers == 1) {
        for (size_t i = 0; i < n; ++i) {
            auto oqs_val = verifier_->verify_artifact(req.artifacts[i]);
            resp.verdicts[i] = classify_handshake(req.artifacts[i], oqs_val);
        }
    } else {
        std::atomic<size_t> next_idx{0};
        std::vector<std::future<void>> futs;
        futs.reserve(workers);
        for (size_t w = 0; w < workers; ++w) {
            futs.push_back(std::async(std::launch::async, [&]() {
                while (true) {
                    const size_t idx = next_idx.fetch_add(1, std::memory_order_relaxed);
                    if (idx >= n) break;
                    auto oqs_val = verifier_->verify_artifact(req.artifacts[idx]);
                    resp.verdicts[idx] = classify_handshake(req.artifacts[idx], oqs_val);
                }
            }));
        }
        for (auto& f : futs) f.get();
    }

    resp.cyclonedx_cbom = build_cyclonedx_cbom(req.batch_id, resp.verdicts);

    const auto t1 = std::chrono::steady_clock::now();
    resp.processing_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    return resp;
}

bool WorkerServer::start_blocking() {
    auto& svr = impl_->svr;
    svr.set_payload_max_length(kMaxBatchDecompressedBytes);

    svr.Get("/healthz", [this](const httplib::Request&, httplib::Response& res) {
        nlohmann::json j = {
            {"status", "ok"},
            {"liboqs_version", verifier_->liboqs_version()},
            {"avx2_supported", verifier_->avx2_supported()},
            {"enabled_kems", verifier_->enabled_kems()},
            {"enabled_sigs", verifier_->enabled_sigs()},
        };
        res.set_content(j.dump(), "application/json");
    });

    svr.Post("/v1/verify-batch", [this](const httplib::Request& req, httplib::Response& res) {
        if (!cfg_.bearer_token.empty()) {
            const std::string auth = req.get_header_value("Authorization");
            const std::string expected = "Bearer " + cfg_.bearer_token;
            if (!constant_time_equal(auth, expected)) {
                res.status = 401;
                res.set_content(R"({"error":"unauthorized"})", "application/json");
                return;
            }
        }

        std::string json_body = req.body;
        const std::string enc = req.get_header_value("Content-Encoding");
        const bool looks_gzip =
            req.body.size() >= 2 &&
            static_cast<uint8_t>(req.body[0]) == 0x1Fu &&
            static_cast<uint8_t>(req.body[1]) == 0x8Bu;
        if (enc == "gzip" && looks_gzip) {
            auto raw_opt = gzip_decompress(
                std::span<const uint8_t>(
                    reinterpret_cast<const uint8_t*>(req.body.data()), req.body.size()),
                kMaxBatchDecompressedBytes);
            if (!raw_opt.has_value()) {
                res.status = 400;
                res.set_content(R"({"error":"invalid or oversized gzip payload"})", "application/json");
                return;
            }
            json_body.assign(raw_opt->begin(), raw_opt->end());
        }

        BatchRequest batch_req;
        try {
            batch_req = nlohmann::json::parse(json_body).get<BatchRequest>();
        } catch (const std::exception& e) {
            res.status = 400;
            nlohmann::json err = {{"error", std::string("invalid JSON batch: ") + e.what()}};
            res.set_content(err.dump(), "application/json");
            return;
        }

        BatchResponse resp = process_batch(batch_req);

        // Emit structured Cloud Logging line per batch
        nlohmann::json log_line = {
            {"severity", "INFO"},
            {"event", "pqc_batch_verified"},
            {"sensor_id", batch_req.sensor_id},
            {"batch_id", batch_req.batch_id},
            {"count", resp.verdicts.size()},
            {"processing_ms", resp.processing_ms},
            {"avx2", resp.avx2_accelerated},
        };
        std::cout << log_line.dump() << "\n" << std::flush;

        res.set_content(nlohmann::json(resp).dump(), "application/json");
    });

    return svr.listen(cfg_.host, cfg_.port);
}

void WorkerServer::stop() {
    if (impl_) {
        impl_->svr.stop();
    }
}

}  // namespace pqc::worker
