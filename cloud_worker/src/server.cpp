#include "worker/server.hpp"
#include "pqc/constants.hpp"
#include "pqc/gzip.hpp"
#include "worker/classifier.hpp"

#include <httplib.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <iostream>
#include <mutex>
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

// Persistent pool keeps thread-local OQS_KEM/OQS_SIG caches warm across batches.
class BatchThreadPool {
public:
    explicit BatchThreadPool(size_t num_threads) {
        const size_t n = std::max<size_t>(2, num_threads);
        workers_.reserve(n);
        for (size_t i = 0; i < n; ++i) {
            workers_.emplace_back([this] { worker_main(); });
        }
    }

    ~BatchThreadPool() {
        {
            std::lock_guard<std::mutex> lk(mu_);
            stop_ = true;
        }
        cv_.notify_all();
        for (auto& w : workers_) {
            if (w.joinable()) w.join();
        }
    }

    template <typename Fn>
    void parallel_for(size_t count, Fn&& fn) {
        if (count == 0) return;
        const size_t runners = std::min(count, workers_.size());
        if (runners <= 1 || count <= 2) {
            for (size_t i = 0; i < count; ++i) fn(i);
            return;
        }

        size_t pending = runners;
        std::atomic<size_t> next_idx{0};
        std::mutex done_mu;
        std::condition_variable done_cv;

        {
            std::lock_guard<std::mutex> lk(mu_);
            for (size_t r = 0; r < runners; ++r) {
                tasks_.emplace_back([&]() {
                    while (true) {
                        const size_t idx = next_idx.fetch_add(1, std::memory_order_relaxed);
                        if (idx >= count) break;
                        fn(idx);
                    }
                    std::lock_guard<std::mutex> dlk(done_mu);
                    if (--pending == 0) {
                        done_cv.notify_one();
                    }
                });
            }
        }
        cv_.notify_all();

        std::unique_lock<std::mutex> dlk(done_mu);
        done_cv.wait(dlk, [&] { return pending == 0; });
    }

private:
    void worker_main() {
        while (true) {
            std::function<void()> task;
            {
                std::unique_lock<std::mutex> lk(mu_);
                cv_.wait(lk, [&] { return stop_ || !tasks_.empty(); });
                if (stop_ && tasks_.empty()) return;
                task = std::move(tasks_.front());
                tasks_.pop_front();
            }
            task();
        }
    }

    std::mutex mu_;
    std::condition_variable cv_;
    std::deque<std::function<void()>> tasks_;
    bool stop_{false};
    std::vector<std::thread> workers_;
};

}  // namespace

struct WorkerServer::Impl {
    explicit Impl(int threads) : pool(static_cast<size_t>(std::max(2, threads))) {}
    httplib::Server svr;
    BatchThreadPool pool;
    std::mutex log_mu;
    bool routes_configured{false};
};

WorkerServer::WorkerServer(WorkerConfig cfg, std::shared_ptr<OqsVerifier> verifier)
    : cfg_(std::move(cfg)),
      verifier_(std::move(verifier)),
      impl_(std::make_unique<Impl>(cfg_.threads)) {}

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

    if (cfg_.threads <= 1 || n <= 2) {
        for (size_t i = 0; i < n; ++i) {
            auto oqs_val = verifier_->verify_artifact(req.artifacts[i]);
            resp.verdicts[i] = classify_handshake(req.artifacts[i], oqs_val);
        }
    } else {
        impl_->pool.parallel_for(n, [&](size_t idx) {
            auto oqs_val = verifier_->verify_artifact(req.artifacts[idx]);
            resp.verdicts[idx] = classify_handshake(req.artifacts[idx], oqs_val);
        });
    }

    resp.cyclonedx_cbom = build_cyclonedx_cbom(req.batch_id, resp.verdicts);

    const auto t1 = std::chrono::steady_clock::now();
    resp.processing_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    return resp;
}

void WorkerServer::configure_routes() {
    auto& svr = impl_->svr;
    if (impl_->routes_configured) return;
    impl_->routes_configured = true;
    svr.set_payload_max_length(kMaxBatchDecompressedBytes);

    svr.Get("/healthz", [this](const httplib::Request&, httplib::Response& res) {
        nlohmann::json j = {
            {"status", "ok"},
            {"liboqs_version", verifier_->liboqs_version()},
            {"avx2_supported", verifier_->avx2_supported()},
            {"enabled_kems", verifier_->enabled_kems()},
            {"enabled_sigs", verifier_->enabled_sigs()},
        };
        res.set_content(pqc::safe_json_dump(j), "application/json");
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
        // cpp-httplib inflates Content-Encoding: gzip upstream when CPPHTTPLIB_ZLIB_SUPPORT is enabled;
        // guard on gzip magic bytes so already-inflated bodies are not gunzipped twice.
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
            res.set_content(pqc::safe_json_dump(err), "application/json");
            return;
        }

        BatchResponse resp = process_batch(batch_req);

        nlohmann::json log_line = {
            {"severity", "INFO"},
            {"event", "pqc_batch_verified"},
            {"sensor_id", batch_req.sensor_id},
            {"batch_id", batch_req.batch_id},
            {"count", resp.verdicts.size()},
            {"processing_ms", resp.processing_ms},
            {"avx2", resp.avx2_accelerated},
        };
        {
            std::lock_guard<std::mutex> lk(impl_->log_mu);
            std::cout << pqc::safe_json_dump(log_line) << "\n" << std::flush;
        }

        res.set_content(pqc::safe_json_dump(nlohmann::json(resp)), "application/json");
    });
}

bool WorkerServer::start_blocking() {
    configure_routes();
    return impl_->svr.listen(cfg_.host, cfg_.port);
}

int WorkerServer::bind_any_port() {
    configure_routes();
    return impl_->svr.bind_to_any_port(cfg_.host);
}

bool WorkerServer::listen_after_bind() {
    return impl_->svr.listen_after_bind();
}

void WorkerServer::wait_until_ready() const {
    impl_->svr.wait_until_ready();
}

void WorkerServer::stop() {
    if (impl_) {
        impl_->svr.stop();
    }
}

}  // namespace pqc::worker
