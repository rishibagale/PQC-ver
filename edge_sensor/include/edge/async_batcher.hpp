#pragma once

#include "edge/config.hpp"
#include "pqc/wire_models.hpp"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

struct sqlite3;

namespace pqc::edge {

struct HttpResponse {
    long status_code{0};
    std::string body;
    std::string error;
};

enum class SendOutcome {
    Sent,
    PermanentDrop,
    RetrySpool
};

class ITransportClient {
public:
    virtual ~ITransportClient() = default;
    virtual HttpResponse post_batch(const std::string& url,
                                    const std::vector<uint8_t>& body,
                                    const std::map<std::string, std::string>& headers) = 0;
};

class CurlTransportClient final : public ITransportClient {
public:
    explicit CurlTransportClient(const EdgeConfig& cfg);
    ~CurlTransportClient() override;

    CurlTransportClient(const CurlTransportClient&) = delete;
    CurlTransportClient& operator=(const CurlTransportClient&) = delete;

    HttpResponse post_batch(const std::string& url,
                            const std::vector<uint8_t>& body,
                            const std::map<std::string, std::string>& headers) override;

private:
    EdgeConfig cfg_;
    void* curl_handle_{nullptr};
    std::mutex curl_mu_;
};

struct BatcherMetrics {
    uint64_t enqueued{0};
    uint64_t dropped_queue_full{0};
    uint64_t batches_sent{0};
    uint64_t batches_spooled{0};
    uint64_t batches_replayed{0};
    uint64_t responses_received{0};
};

class AsyncBatcher {
public:
    using VerdictCallback = std::function<void(const BatchResponse&)>;

    AsyncBatcher(EdgeConfig cfg,
                 std::shared_ptr<ITransportClient> transport,
                 VerdictCallback on_response = nullptr);
    ~AsyncBatcher();

    AsyncBatcher(const AsyncBatcher&) = delete;
    AsyncBatcher& operator=(const AsyncBatcher&) = delete;

    void start();
    void stop();
    bool enqueue(HandshakeArtifact artifact);
    BatcherMetrics metrics() const;
    size_t spooled_batch_count() const;

private:
    void worker_loop(std::stop_token stoken);
    bool send_with_retries(const BatchRequest& req);
    SendOutcome send_raw_json(const std::string& batch_id, const std::string& json_payload);
    bool try_refresh_iam_token();
    void init_spool_db();
    void close_spool_db();
    void save_to_spool(const std::string& batch_id, const std::string& json_payload);
    void drain_spool_step();

    EdgeConfig cfg_;
    std::shared_ptr<ITransportClient> transport_;
    VerdictCallback on_response_;

    mutable std::mutex queue_mu_;
    std::condition_variable cv_;
    std::deque<HandshakeArtifact> queue_;
    bool stopping_{false};

    mutable std::mutex spool_mu_;
    sqlite3* db_{nullptr};

    std::atomic<uint64_t> enqueued_{0};
    std::atomic<uint64_t> dropped_{0};
    std::atomic<uint64_t> batches_sent_{0};
    std::atomic<uint64_t> batches_spooled_{0};
    std::atomic<uint64_t> batches_replayed_{0};
    std::atomic<uint64_t> responses_received_{0};
    std::atomic<uint64_t> batch_seq_{0};

    std::jthread worker_;
};

}  // namespace pqc::edge
