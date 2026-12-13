#include "pqc/constants.hpp"
#include "worker/classifier.hpp"

#include <gtest/gtest.h>

TEST(ClassifierTest, ClassifiesCnsa20AndHybridAndDraftAndDowngrade) {
    // 1. CNSA 2.0 Compliant
    {
        pqc::HandshakeArtifact art;
        art.flow_id = "f1";
        art.dst_ip = "10.0.0.10";
        art.dst_port = 443;
        art.client_hello.sni = "nss.example.gov";
        art.client_hello.supported_groups = {0x0202};
        art.server_hello = pqc::ServerHelloMeta{
            pqc::kTlsVersion12, pqc::kTlsVersion13, pqc::kCipherAes256GcmSha384,
            0x0202, std::nullopt, false, "NONE"};
        art.certificate.source = "ACTIVE_SNI_PROBE";
        art.certificate.leaf_sig_oid = "2.16.840.1.101.3.4.3.19";
        art.certificate.leaf_spki_oid = "2.16.840.1.101.3.4.3.19";

        pqc::OqsValidationResult ok;
        ok.attempted = true;
        ok.kem_alg = "ML-KEM-1024";
        ok.kem_length_ok = ok.kem_modulus_ok = ok.kem_encaps_ok = true;
        ok.sig_alg = "ML-DSA-87";
        ok.sig_length_ok = ok.sig_verify_ok = true;

        auto v = pqc::worker::classify_handshake(art, ok);
        EXPECT_EQ(v.posture_tier, "CNSA_2_0_COMPLIANT");
        EXPECT_TRUE(v.cnsa_2_0_compliant);
        EXPECT_EQ(v.harvest_now_decrypt_later, "no");

        // Reject CNSA_2_0_COMPLIANT if leaf SPKI OID is RSA instead of ML-DSA-87
        art.certificate.leaf_spki_oid = "1.2.840.113549.1.1.1";
        auto spoof = pqc::worker::classify_handshake(art, ok);
        EXPECT_EQ(spoof.posture_tier, "PQC_KEM_READY");
        EXPECT_FALSE(spoof.cnsa_2_0_compliant);

        auto cbom = pqc::worker::build_cyclonedx_cbom("b1", {v});
        EXPECT_EQ(cbom.at("bomFormat"), "CycloneDX");
        EXPECT_EQ(cbom.at("specVersion"), "1.6");
        EXPECT_GE(cbom.at("components").size(), 2u);
    }

    // 2. Deprecated Draft Kyber 0x6399
    {
        pqc::HandshakeArtifact art;
        art.flow_id = "f2";
        art.client_hello.supported_groups = {0x6399};
        art.server_hello = pqc::ServerHelloMeta{
            pqc::kTlsVersion12, pqc::kTlsVersion13, pqc::kCipherAes128GcmSha256,
            0x6399, std::nullopt, false, "NONE"};
        auto v = pqc::worker::classify_handshake(art, {});
        EXPECT_EQ(v.posture_tier, "DRAFT_PQC_DEPRECATED");
    }

    // 3. Ordinary classical server when client offered 0x11EC must NOT trigger false MitM alert;
    // real downgrade signals (DOWNGRD, HRR strip, cross-flow PQC retry fallback) DO trigger it.
    {
        pqc::HandshakeArtifact art;
        art.flow_id = "f3-classical";
        art.client_hello.supported_groups = {0x11EC, 0x001D};
        art.server_hello = pqc::ServerHelloMeta{
            pqc::kTlsVersion12, pqc::kTlsVersion13, pqc::kCipherAes256GcmSha384,
            0x001D, std::nullopt, false, "NONE"};
        auto v = pqc::worker::classify_handshake(art, {});
        EXPECT_EQ(v.posture_tier, "CLASSICAL_ONLY");
        EXPECT_FALSE(v.downgrade_detected);
        EXPECT_TRUE(v.client_offered_pqc);
        EXPECT_EQ(v.harvest_now_decrypt_later, "yes");

        art.hrr_dropped_pqc = true;
        auto hrr_dg = pqc::worker::classify_handshake(art, {});
        EXPECT_EQ(hrr_dg.posture_tier, "DOWNGRADE_DETECTED");
        EXPECT_TRUE(hrr_dg.downgrade_detected);

        pqc::HandshakeArtifact retry_art;
        retry_art.flow_id = "f3-retry";
        retry_art.client_hello.supported_groups = {0x001D};
        retry_art.pqc_retry_fallback = true;
        retry_art.server_hello = pqc::ServerHelloMeta{
            pqc::kTlsVersion12, pqc::kTlsVersion12, 0xC02F,
            std::nullopt, std::nullopt, false, "NONE"};
        auto retry_dg = pqc::worker::classify_handshake(retry_art, {});
        EXPECT_EQ(retry_dg.posture_tier, "DOWNGRADE_DETECTED");
        EXPECT_TRUE(retry_dg.downgrade_detected);
    }

    // 4. Classical-only HNDL exposure
    {
        pqc::HandshakeArtifact art;
        art.flow_id = "f4";
        art.client_hello.supported_groups = {0x001D};
        art.server_hello = pqc::ServerHelloMeta{
            pqc::kTlsVersion12, pqc::kTlsVersion13, pqc::kCipherAes256GcmSha384,
            0x001D, std::nullopt, false, "NONE"};
        auto v = pqc::worker::classify_handshake(art, {});
        EXPECT_EQ(v.posture_tier, "CLASSICAL_ONLY");
        EXPECT_EQ(v.quantum_status, "vulnerable");
        EXPECT_EQ(v.harvest_now_decrypt_later, "yes");
    }

    // 5. CycloneDX CBOM accurate FIPS 204 sig level/OID + valid UUIDv4 serialNumber
    {
        pqc::HandshakeArtifact art;
        art.flow_id = "f5";
        art.dst_ip = "10.0.0.55";
        art.dst_port = 443;
        art.client_hello.sni = "sig65.example.com";
        art.client_hello.supported_groups = {0x11EC};
        art.server_hello = pqc::ServerHelloMeta{
            pqc::kTlsVersion12, pqc::kTlsVersion13, pqc::kCipherAes256GcmSha384,
            0x11EC, std::nullopt, false, "NONE"};

        pqc::OqsValidationResult val;
        val.attempted = true;
        val.kem_alg = "ML-KEM-768";
        val.kem_length_ok = val.kem_modulus_ok = val.kem_encaps_ok = true;
        val.sig_alg = "ML-DSA-65";
        val.sig_length_ok = val.sig_verify_ok = true;

        auto v = pqc::worker::classify_handshake(art, val);
        auto cbom = pqc::worker::build_cyclonedx_cbom("b5", {v});
        const std::string serial = cbom.at("serialNumber").get<std::string>();
        ASSERT_EQ(serial.rfind("urn:uuid:", 0), 0u);
        ASSERT_EQ(serial.size(), 45u);
        EXPECT_EQ(serial[9 + 14], '4');

        bool found_sig = false;
        bool found_proto = false;
        for (const auto& comp : cbom.at("components")) {
            if (comp.at("bom-ref") == "crypto-sig-ML-DSA-65") {
                found_sig = true;
                EXPECT_EQ(comp.at("cryptoProperties").at("oid"), "2.16.840.1.101.3.4.3.18");
                const auto& alg_props = comp.at("cryptoProperties").at("algorithmProperties");
                EXPECT_EQ(alg_props.at("nistQuantumSecurityLevel"), 3);
                EXPECT_FALSE(alg_props.contains("algorithmFamily"));
            }
            if (comp.at("bom-ref").get<std::string>().rfind("tls-flow-", 0) == 0) {
                found_proto = true;
                EXPECT_EQ(comp.at("bom-ref"), "tls-flow-f5");
                const auto& cs = comp.at("cryptoProperties")
                                     .at("protocolProperties")
                                     .at("cipherSuites")
                                     .at(0);
                ASSERT_FALSE(cs.at("algorithms").empty());
                EXPECT_TRUE(cs.at("algorithms").at(0).is_string());
            }
        }
        EXPECT_TRUE(found_sig);
        EXPECT_TRUE(found_proto);
    }

    // 6. Pure non-CNSA MLKEM768 classifies cleanly as PQC_KEM_READY (not HYBRID_PQC_READY)
    {
        pqc::HandshakeArtifact art;
        art.flow_id = "f6";
        art.client_hello.supported_groups = {0x0201};
        art.server_hello = pqc::ServerHelloMeta{
            pqc::kTlsVersion12, pqc::kTlsVersion13, pqc::kCipherAes128GcmSha256,
            0x0201, std::nullopt, false, "NONE"};
        pqc::OqsValidationResult ok;
        ok.attempted = true;
        ok.kem_alg = "ML-KEM-768";
        ok.kem_length_ok = ok.kem_modulus_ok = true;
        auto v = pqc::worker::classify_handshake(art, ok);
        EXPECT_EQ(v.posture_tier, "PQC_KEM_READY");
    }
}
