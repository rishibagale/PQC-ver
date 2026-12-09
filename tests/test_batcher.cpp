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
