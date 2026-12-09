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

    // 3. Downgrade when client offered 0x11EC but server picked classical x25519
    {
        pqc::HandshakeArtifact art;
        art.flow_id = "f3";
        art.client_hello.supported_groups = {0x11EC, 0x001D};
        art.server_hello = pqc::ServerHelloMeta{
            pqc::kTlsVersion12, pqc::kTlsVersion13, pqc::kCipherAes256GcmSha384,
            0x001D, std::nullopt, false, "NONE"};
        auto v = pqc::worker::classify_handshake(art, {});
        EXPECT_EQ(v.posture_tier, "DOWNGRADE_DETECTED");
        EXPECT_TRUE(v.downgrade_detected);
        EXPECT_EQ(v.harvest_now_decrypt_later, "yes");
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
        for (const auto& comp : cbom.at("components")) {
            if (comp.at("bom-ref") == "crypto-sig-ML-DSA-65") {
                found_sig = true;
                EXPECT_EQ(comp.at("cryptoProperties").at("oid"), "2.16.840.1.101.3.4.3.18");
                EXPECT_EQ(comp.at("cryptoProperties").at("algorithmProperties").at("nistQuantumSecurityLevel"), 3);
            }
        }
        EXPECT_TRUE(found_sig);
    }
}
