#include "pqc/constants.hpp"
#include "worker/oqs_verifier.hpp"

#include <gtest/gtest.h>
#include <oqs/oqs.h>

#include <atomic>
#include <memory>
#include <thread>
#include <vector>

namespace {

pqc::HandshakeArtifact make_mlkem768_hybrid_artifact() {
    std::unique_ptr<OQS_KEM, decltype(&OQS_KEM_free)> kem(
        OQS_KEM_new(OQS_KEM_alg_ml_kem_768), OQS_KEM_free);
    std::vector<uint8_t> ek(kem->length_public_key);
    std::vector<uint8_t> dk(kem->length_secret_key);
    OQS_KEM_keypair(kem.get(), ek.data(), dk.data());

    // RFC 10024 X25519MLKEM768: ML-KEM-768 ek (1184) || X25519 (32) = 1216 B
    std::vector<uint8_t> hybrid_ch = ek;
    hybrid_ch.insert(hybrid_ch.end(), 32, 0x33);

    std::vector<uint8_t> ct(kem->length_ciphertext);
    std::vector<uint8_t> ss(kem->length_shared_secret);
    OQS_KEM_encaps(kem.get(), ct.data(), ss.data(), ek.data());
    std::vector<uint8_t> hybrid_sh = ct;
    hybrid_sh.insert(hybrid_sh.end(), 32, 0x44);

    pqc::HandshakeArtifact art;
    art.flow_id = "oqs-mlkem768-test";
    art.dst_ip = "93.184.216.34";
    art.dst_port = 443;
    art.client_hello.sni = "oqs.example.com";
    art.client_hello.supported_groups = {0x11EC};
    art.client_hello.key_shares.push_back(
        {0x11EC, "X25519MLKEM768", hybrid_ch.size(), pqc::base64_encode(hybrid_ch)});

    pqc::ServerHelloMeta sh;
    sh.negotiated_version = pqc::kTlsVersion13;
    sh.cipher_suite = pqc::kCipherAes256GcmSha384;
    sh.selected_group = 0x11EC;
    sh.key_share = pqc::KeyShareEntry{
        0x11EC, "X25519MLKEM768", hybrid_sh.size(), pqc::base64_encode(hybrid_sh)};
    art.server_hello = sh;
    return art;
}

}  // namespace

TEST(OqsVerifierTest, VerifiesRealMlKem768AndMlDsa87Vectors) {
    pqc::worker::OqsVerifier verifier;
    EXPECT_FALSE(verifier.liboqs_version().empty());

    auto art = make_mlkem768_hybrid_artifact();

    // Also attach a genuine ML-DSA-87 signature over synthetic TBS cert bytes
    std::unique_ptr<OQS_SIG, decltype(&OQS_SIG_free)> sig(
        OQS_SIG_new(OQS_SIG_alg_ml_dsa_87), OQS_SIG_free);
    ASSERT_NE(sig, nullptr);
    std::vector<uint8_t> pk(sig->length_public_key);
    std::vector<uint8_t> sk(sig->length_secret_key);
    ASSERT_EQ(OQS_SIG_keypair(sig.get(), pk.data(), sk.data()), OQS_SUCCESS);

    std::vector<uint8_t> tbs = {'T', 'B', 'S', '-', 'C', 'E', 'R', 'T', '-', '1'};
    std::vector<uint8_t> signature(sig->length_signature);
    size_t sig_len = 0;
    ASSERT_EQ(OQS_SIG_sign(sig.get(), signature.data(), &sig_len, tbs.data(), tbs.size(), sk.data()),
              OQS_SUCCESS);
    signature.resize(sig_len);

    art.certificate.source = "ACTIVE_SNI_PROBE";
    art.certificate.leaf_sig_oid = "2.16.840.1.101.3.4.3.19";
    art.certificate.leaf_spki_oid = "2.16.840.1.101.3.4.3.19";
    art.certificate.tbs_cert_b64 = pqc::base64_encode(tbs);
    art.certificate.signature_b64 = pqc::base64_encode(signature);
    art.certificate.issuer_spki_b64 = pqc::base64_encode(pk);

    auto passive_res = verifier.verify_artifact(art);
    EXPECT_TRUE(passive_res.attempted);
    EXPECT_TRUE(passive_res.kem_length_ok);
    EXPECT_TRUE(passive_res.kem_modulus_ok);
    EXPECT_FALSE(passive_res.kem_encaps_ok);
    EXPECT_TRUE(passive_res.ecdh_attempted);
    EXPECT_TRUE(passive_res.ecdh_key_ok);
    EXPECT_TRUE(passive_res.sig_length_ok);
    EXPECT_TRUE(passive_res.sig_verify_ok);

    pqc::worker::OqsVerifier active_verifier(true);
    auto res = active_verifier.verify_artifact(art);
    EXPECT_TRUE(res.attempted);
    EXPECT_TRUE(res.kem_length_ok);
    EXPECT_TRUE(res.kem_modulus_ok);
    EXPECT_TRUE(res.kem_encaps_ok);
    EXPECT_TRUE(res.ecdh_attempted);
    EXPECT_TRUE(res.ecdh_key_ok);
    EXPECT_TRUE(res.sig_length_ok);
    EXPECT_TRUE(res.sig_verify_ok);
}

TEST(OqsVerifierTest, RejectsInvalidFips203ModulusAndCorruptedSignature) {
    pqc::worker::OqsVerifier verifier;
    auto art = make_mlkem768_hybrid_artifact();

    // Corrupt first 3 bytes of ek so d1 = 0xFFF >= 3329
    auto raw = pqc::base64_decode(art.client_hello.key_shares[0].key_exchange_b64).value();
    raw[0] = 0xFF;
    raw[1] = 0xFF;
    art.client_hello.key_shares[0].key_exchange_b64 = pqc::base64_encode(raw);

    auto res = verifier.verify_artifact(art);
    EXPECT_TRUE(res.attempted);
    EXPECT_TRUE(res.kem_length_ok);
    EXPECT_FALSE(res.kem_modulus_ok);
    EXPECT_FALSE(res.kem_encaps_ok);

    // Tampered ML-DSA-87 signature
    std::unique_ptr<OQS_SIG, decltype(&OQS_SIG_free)> sig(
        OQS_SIG_new(OQS_SIG_alg_ml_dsa_87), OQS_SIG_free);
    std::vector<uint8_t> pk(sig->length_public_key);
    std::vector<uint8_t> sk(sig->length_secret_key);
    ASSERT_EQ(OQS_SIG_keypair(sig.get(), pk.data(), sk.data()), OQS_SUCCESS);
    std::vector<uint8_t> tbs = {'m', 's', 'g'};
    std::vector<uint8_t> signature(sig->length_signature);
    size_t sig_len = 0;
    ASSERT_EQ(OQS_SIG_sign(sig.get(), signature.data(), &sig_len, tbs.data(), tbs.size(), sk.data()),
              OQS_SUCCESS);
    signature.resize(sig_len);
    signature[0] ^= 0x01;  // flip 1 bit

    std::string detail;
    EXPECT_FALSE(verifier.verify_mldsa_signature("ML-DSA-87", tbs, signature, pk, detail));
}

TEST(OqsVerifierTest, SixteenThreadsConcurrentVerificationSafe) {
    pqc::worker::OqsVerifier verifier(true);
    auto art = make_mlkem768_hybrid_artifact();

    std::vector<std::thread> threads;
    std::atomic<int> passed{0};
    for (int t = 0; t < 16; ++t) {
        threads.emplace_back([&]() {
            for (int iter = 0; iter < 5; ++iter) {
                auto res = verifier.verify_artifact(art);
                if (res.kem_length_ok && res.kem_modulus_ok && res.kem_encaps_ok && res.ecdh_key_ok) {
                    ++passed;
                }
            }
        });
    }
    for (auto& th : threads) th.join();
    EXPECT_EQ(passed.load(), 80);
}

TEST(OqsVerifierTest, RejectsMissingServerKeyShareAndInvalidEcdhHalves) {
    pqc::worker::OqsVerifier verifier;

    // 1. ServerHello picks 0x11EC without an attached ServerHello key_share (bypass check)
    {
        auto art = make_mlkem768_hybrid_artifact();
        art.server_hello->key_share.reset();
        auto res = verifier.verify_artifact(art);
        EXPECT_TRUE(res.attempted);
        EXPECT_FALSE(res.kem_length_ok);
    }

    // 2. ClientHello absent with valid ServerHello clears stale kem_alg
    {
        auto art = make_mlkem768_hybrid_artifact();
        art.client_hello.key_shares.clear();
        auto res = verifier.verify_artifact(art);
        EXPECT_FALSE(res.attempted);
        EXPECT_TRUE(res.kem_alg.empty());
    }

    // 3. Valid ML-KEM-768 ek paired with all-zero small-order X25519 point
    {
        auto art = make_mlkem768_hybrid_artifact();
        auto raw = pqc::base64_decode(art.client_hello.key_shares[0].key_exchange_b64).value();
        std::fill(raw.begin() + 1184, raw.end(), 0x00);
        art.client_hello.key_shares[0].key_exchange_b64 = pqc::base64_encode(raw);
        auto res = verifier.verify_artifact(art);
        EXPECT_TRUE(res.kem_modulus_ok);
        EXPECT_TRUE(res.ecdh_attempted);
        EXPECT_FALSE(res.ecdh_key_ok);
    }

    // 4. SecP256r1MLKEM768 with off-curve SEC1 point (0x04 || 0x01 * 64)
    {
        std::unique_ptr<OQS_KEM, decltype(&OQS_KEM_free)> kem(
            OQS_KEM_new(OQS_KEM_alg_ml_kem_768), OQS_KEM_free);
        std::vector<uint8_t> ek(kem->length_public_key);
        std::vector<uint8_t> dk(kem->length_secret_key);
        ASSERT_EQ(OQS_KEM_keypair(kem.get(), ek.data(), dk.data()), OQS_SUCCESS);

        std::vector<uint8_t> ch_kx(65, 0x01);
        ch_kx[0] = 0x04;
        ch_kx.insert(ch_kx.end(), ek.begin(), ek.end());

        pqc::HandshakeArtifact art;
        art.flow_id = "bad-p256";
        art.client_hello.supported_groups = {0x11EB};
        art.client_hello.key_shares.push_back(
            {0x11EB, "SecP256r1MLKEM768", ch_kx.size(), pqc::base64_encode(ch_kx)});
        auto res = verifier.verify_artifact(art);
        EXPECT_TRUE(res.kem_modulus_ok);
        EXPECT_TRUE(res.ecdh_attempted);
        EXPECT_FALSE(res.ecdh_key_ok);
    }
}
