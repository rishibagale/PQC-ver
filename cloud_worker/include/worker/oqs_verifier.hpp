#pragma once

#include "pqc/wire_models.hpp"

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace pqc::worker {

// Checks FIPS 203 ByteDecode_12 invariant: all 12-bit polynomial coefficients in t_hat < 3329.
bool validate_fips203_ek_modulus(std::span<const uint8_t> ek, size_t kem_ek_len);

// Validates classical / hybrid ECDH public keys (X25519/X448 small-order rejection, NIST P-256/P-384/P-521 curve checks).
bool validate_ecdh_public_key(uint16_t group_id, std::span<const uint8_t> pk);

class OqsVerifier {
public:
    explicit OqsVerifier(bool enable_kem_encaps = false);
    ~OqsVerifier();

    OqsVerifier(const OqsVerifier&) = delete;
    OqsVerifier& operator=(const OqsVerifier&) = delete;

    [[nodiscard]] bool kem_encaps_enabled() const noexcept { return enable_kem_encaps_; }
    std::string liboqs_version() const;
    bool avx2_supported() const;
    std::vector<std::string> enabled_kems() const;
    std::vector<std::string> enabled_sigs() const;

    // Thread-safe verification using per-thread cached OQS_KEM / OQS_SIG handles.
    OqsValidationResult verify_artifact(const HandshakeArtifact& artifact) const;

    // Runs OQS_KEM_encaps on an extracted ML-KEM encapsulation key (ek).
    bool verify_mlkem_encaps(const std::string& kem_alg,
                             std::span<const uint8_t> ek,
                             std::string& detail_out) const;

    // Runs OQS_SIG_verify on raw TBS bytes, signature, and issuer public key.
    bool verify_mldsa_signature(const std::string& sig_alg,
                                std::span<const uint8_t> message,
                                std::span<const uint8_t> signature,
                                std::span<const uint8_t> public_key,
                                std::string& detail_out) const;

private:
    bool enable_kem_encaps_{false};
};

}  // namespace pqc::worker
