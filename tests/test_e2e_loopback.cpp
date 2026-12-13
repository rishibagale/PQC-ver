#include "edge/async_batcher.hpp"
#include "pqc/constants.hpp"
#include "worker/oqs_verifier.hpp"
#include "worker/server.hpp"

#include <gtest/gtest.h>
#include <oqs/oqs.h>

#include <cstdio>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

pqc::HandshakeArtifact make_real_mlkem768_artifact(const std::string& flow_id, bool corrupt_ek) {
    std::unique_ptr<OQS_KEM, decltype(&OQS_KEM_free)> kem(
        OQS_KEM_new(OQS_KEM_alg_ml_kem_768), OQS_KEM_free);
    std::vector<uint8_t> ek(kem->length_public_key);
    std::vector<uint8_t> dk(kem->length_secret_key);
    OQS_KEM_keypair(kem.get(), ek.data(), dk.data());
    if (corrupt_ek) {
        ek[0] = 0xFF;
        ek[1] = 0xFF;
    }

    std::vector<uint8_t> hybrid_ch = ek;
    hybrid_ch.insert(hybrid_ch.end(), 32, 0x33);
    std::vector<uint8_t> hybrid_sh(1120, 0x44);

    pqc::HandshakeArtifact art;
    art.flow_id = flow_id;
    art.dst_ip = "203.0.113.10";
    art.dst_port = 443;
    art.client_hello.sni = flow_id + ".example.org";
    art.client_hello.supported_groups = {0x11EC, 0x001D};
    art.client_hello.key_shares.push_back(
        {0x11EC, "X25519MLKEM768", hybrid_ch.size(), pqc::base64_encode(hybrid_ch)});
    art.server_hello = pqc::ServerHelloMeta{
        pqc::kTlsVersion12,
        pqc::kTlsVersion13,
        pqc::kCipherAes256GcmSha384,
        0x11EC,
        pqc::KeyShareEntry{0x11EC, "X25519MLKEM768", hybrid_sh.size(), pqc::base64_encode(hybrid_sh)},
        false,
        "NONE"};
    return art;
}

}  // namespace

TEST(LoopbackIntegrationTest, CurlTransportAndWorkerGzipRoundTripAndAuth) {
    const std::string db_path = "test_loopback_spool.db";
    std::remove(db_path.c_str());

    pqc::worker::WorkerConfig wcfg;
    wcfg.host = "127.0.0.1";
    wcfg.port = 0;
    wcfg.threads = 4;
    wcfg.bearer_token = "loopback-secret";

    auto verifier = std::make_shared<pqc::worker::OqsVerifier>();
    pqc::worker::WorkerServer server(wcfg, verifier);
    const int port = server.bind_any_port();
    ASSERT_GT(port, 0);

    std::thread srv_thread([&] { server.listen_after_bind(); });
    server.wait_until_ready();

    const std::string endpoint = "http://127.0.0.1:" + std::to_string(port) + "/v1/verify-batch";

    std::mutex mu;
    std::map<std::string, std::string> tiers;
    {
        pqc::edge::EdgeConfig ecfg;
        ecfg.sensor_id = "loopback-sensor";
        ecfg.cloud_endpoint = endpoint;
        ecfg.bearer_token = "loopback-secret";
        ecfg.spool_db_path = db_path;
        ecfg.batch_size = 4;
        ecfg.flush_interval_ms = 50;
        ecfg.enable_gzip = true;

        auto transport = std::make_shared<pqc::edge::CurlTransportClient>(ecfg);
        pqc::edge::AsyncBatcher batcher(ecfg, transport, [&](const pqc::BatchResponse& resp) {
            std::lock_guard<std::mutex> lk(mu);
            EXPECT_TRUE(resp.cyclonedx_cbom.contains("components"));
            for (const auto& comp : resp.cyclonedx_cbom.at("components")) {
                if (comp.at("cryptoProperties").at("assetType") == "protocol") {
                    const auto& cs = comp.at("cryptoProperties").at("protocolProperties").at("cipherSuites").at(0);
                    if (cs.contains("algorithms") && !cs.at("algorithms").empty()) {
                        EXPECT_TRUE(cs.at("algorithms").at(0).is_string());
                    }
                }
            }
            for (const auto& v : resp.verdicts) {
                tiers[v.flow_id] = v.posture_tier;
            }
        });
        batcher.start();

        // 4 artifacts exercise gzip HTTP POST, BatchThreadPool parallel dispatch, and ThreadOqsCache
        EXPECT_TRUE(batcher.enqueue(make_real_mlkem768_artifact("f-hybrid", false)));
        EXPECT_TRUE(batcher.enqueue(make_real_mlkem768_artifact("f-bad-ek", true)));

        pqc::HandshakeArtifact draft;
        draft.flow_id = "f-draft";
        draft.client_hello.supported_groups = {0x6399};
        draft.server_hello = pqc::ServerHelloMeta{
            pqc::kTlsVersion12, pqc::kTlsVersion13, pqc::kCipherAes128GcmSha256,
            0x6399, std::nullopt, false, "NONE"};
        EXPECT_TRUE(batcher.enqueue(std::move(draft)));

        pqc::HandshakeArtifact dg;
        dg.flow_id = "f-downgrade";
        dg.client_hello.supported_groups = {0x11EC, 0x001D};
        dg.server_hello = pqc::ServerHelloMeta{
            pqc::kTlsVersion12, pqc::kTlsVersion12, 0xC02F,
            std::nullopt, std::nullopt, false, "TLS12"};
        EXPECT_TRUE(batcher.enqueue(std::move(dg)));

        batcher.stop();
        const auto m = batcher.metrics();
        EXPECT_GE(m.batches_sent, 1u);
        EXPECT_GE(m.responses_received, 1u);
        EXPECT_EQ(m.batches_spooled, 0u);
    }

    {
        std::lock_guard<std::mutex> lk(mu);
        EXPECT_EQ(tiers["f-hybrid"], "HYBRID_PQC_READY");
        EXPECT_EQ(tiers["f-bad-ek"], "CRYPTO_VALIDATION_FAILED");
        EXPECT_EQ(tiers["f-draft"], "DRAFT_PQC_DEPRECATED");
        EXPECT_EQ(tiers["f-downgrade"], "DOWNGRADE_DETECTED");
    }

    // Wrong bearer token must fail with 401 and spool locally instead of silently dropping
    {
        pqc::edge::EdgeConfig bad_cfg;
        bad_cfg.cloud_endpoint = endpoint;
        bad_cfg.bearer_token = "wrong-token";
        bad_cfg.spool_db_path = db_path;
        bad_cfg.max_retries = 0;
        bad_cfg.enable_gzip = true;

        auto transport = std::make_shared<pqc::edge::CurlTransportClient>(bad_cfg);
        pqc::edge::AsyncBatcher batcher(bad_cfg, transport);
        batcher.start();
        EXPECT_TRUE(batcher.enqueue(make_real_mlkem768_artifact("f-unauth", false)));
        batcher.stop();
        EXPECT_GE(batcher.spooled_batch_count(), 1u);
    }

    server.stop();
    if (srv_thread.joinable()) srv_thread.join();
    std::remove(db_path.c_str());
    std::remove((db_path + "-wal").c_str());
    std::remove((db_path + "-shm").c_str());
}
