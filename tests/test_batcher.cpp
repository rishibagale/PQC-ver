#include "edge/async_batcher.hpp"
#include "pqc/constants.hpp"
#include "pqc/gzip.hpp"

#include <gtest/gtest.h>

#include <atomic>
#include <cstdio>
#include <mutex>
#include <vector>

namespace {

class MockTransportClient final : public pqc::edge::ITransportClient {
public:
    std::atomic<int> fail_count{0};
    std::mutex mu;
    std::vector<std::vector<uint8_t>> received_bodies;

    pqc::edge::HttpResponse post_batch(
        const std::string&,
        const std::vector<uint8_t>& body,
        const std::map<std::string, std::string>&) override {
        if (fail_count.load() > 0) {
            --fail_count;
            return {503, "", "transient outage"};
        }
        {
            std::lock_guard<std::mutex> lk(mu);
            received_bodies.push_back(body);
        }
        pqc::BatchResponse resp;
        resp.batch_id = "mock";
        resp.worker_liboqs_version = "0.16.0";
        return {200, nlohmann::json(resp).dump(), ""};
    }
};

}  // namespace

TEST(AsyncBatcherTest, CompressesBatchesAndSpoolsOnOutageThenReplays) {
    const std::string db_path = "test_spool_batcher.db";
    std::remove(db_path.c_str());

    pqc::edge::EdgeConfig cfg;
    cfg.sensor_id = "sensor-test";
    cfg.batch_size = 2;
    cfg.flush_interval_ms = 50;
    cfg.max_retries = 1;
    cfg.spool_db_path = db_path;
    cfg.enable_gzip = true;

    auto mock = std::make_shared<MockTransportClient>();
    mock->fail_count = 100;  // force outage -> spool

    {
        pqc::edge::AsyncBatcher batcher(cfg, mock);
        batcher.start();

        pqc::HandshakeArtifact a1, a2;
        a1.flow_id = "flow-1";
        a2.flow_id = "flow-2";
        EXPECT_TRUE(batcher.enqueue(a1));
        EXPECT_TRUE(batcher.enqueue(a2));
        batcher.stop();

        EXPECT_GE(batcher.spooled_batch_count(), 1u);
    }

    // Recover and send a new batch; verify spooled batch is replayed
    mock->fail_count = 0;
    {
        pqc::edge::AsyncBatcher batcher(cfg, mock);
        batcher.start();
        pqc::HandshakeArtifact a3;
        a3.flow_id = "flow-3";
        batcher.enqueue(a3);
        batcher.stop();

        EXPECT_EQ(batcher.spooled_batch_count(), 0u);
        const auto m = batcher.metrics();
        EXPECT_GE(m.batches_replayed, 1u);
        EXPECT_GE(m.batches_sent, 2u);
    }

    std::lock_guard<std::mutex> lk(mock->mu);
    ASSERT_GE(mock->received_bodies.size(), 2u);
    auto raw = pqc::gzip_decompress(mock->received_bodies[0], pqc::kMaxBatchDecompressedBytes);
    ASSERT_TRUE(raw.has_value());
    auto req = nlohmann::json::parse(raw->begin(), raw->end()).get<pqc::BatchRequest>();
    EXPECT_EQ(req.sensor_id, "sensor-test");

    std::remove(db_path.c_str());
}

namespace {

class PoisonAndAuthMockTransport final : public pqc::edge::ITransportClient {
public:
    std::atomic<int> calls{0};
    std::mutex mu;
    std::vector<std::string> seen_auth_headers;

    pqc::edge::HttpResponse post_batch(
        const std::string&,
        const std::vector<uint8_t>&,
        const std::map<std::string, std::string>& headers) override {
        const int c = ++calls;
        {
            std::lock_guard<std::mutex> lk(mu);
            auto it = headers.find("Authorization");
            seen_auth_headers.push_back(it != headers.end() ? it->second : "");
        }
        if (c == 1) {
            return {400, R"({"error":"bad request"})", "poison pill"};
        }
        if (c == 2) {
            return {401, R"({"error":"expired"})", "unauthorized"};
        }
        pqc::BatchResponse resp;
        resp.batch_id = "ok";
        return {200, nlohmann::json(resp).dump(), ""};
    }
};

}  // namespace

TEST(AsyncBatcherTest, ClampsZeroBatchSizeDropsPoison400AndRefreshes401Token) {
    const std::string db_path = "test_poison_spool.db";
    const std::string tok_path = "test_iam_token.txt";
    std::remove(db_path.c_str());
    std::remove(tok_path.c_str());

    {
        FILE* f = std::fopen(tok_path.c_str(), "w");
        ASSERT_NE(f, nullptr);
        std::fputs("fresh-iam-token\n", f);
        std::fclose(f);
    }

    pqc::edge::EdgeConfig cfg;
    cfg.sensor_id = "clamp-test";
    cfg.batch_size = 0;  // Must clamp to >= 1 instead of busy-spinning/deadlocking stop().
    cfg.flush_interval_ms = 5;
    cfg.max_retries = 1;
    cfg.spool_db_path = db_path;
    cfg.iam_identity_token = "stale-iam-token";
    cfg.iam_token_file = tok_path;

    auto mock = std::make_shared<PoisonAndAuthMockTransport>();
    {
        pqc::edge::AsyncBatcher batcher(cfg, mock);
        batcher.start();

        pqc::HandshakeArtifact poison;
        poison.flow_id = "poison-1";
        EXPECT_TRUE(batcher.enqueue(poison));

        pqc::HandshakeArtifact second;
        second.flow_id = "valid-2";
        EXPECT_TRUE(batcher.enqueue(second));

        batcher.stop();
        // 400 poison pill must NOT go to SQLite spool; second batch refreshes token on 401 -> 200
        EXPECT_EQ(batcher.spooled_batch_count(), 0u);
        const auto m = batcher.metrics();
        EXPECT_EQ(m.batches_spooled, 0u);
        EXPECT_GE(m.batches_sent, 1u);
    }

    {
        std::lock_guard<std::mutex> lk(mock->mu);
        ASSERT_GE(mock->seen_auth_headers.size(), 3u);
        EXPECT_EQ(mock->seen_auth_headers[1], "Bearer stale-iam-token");
        EXPECT_EQ(mock->seen_auth_headers[2], "Bearer fresh-iam-token");
    }

    std::remove(db_path.c_str());
    std::remove(tok_path.c_str());
}
