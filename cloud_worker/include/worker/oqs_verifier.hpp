#pragma once

#include "pqc/wire_models.hpp"

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace pqc::worker {

// Checks FIPS 203 ByteDecode_12 invariant: all 12-bit polynomial coefficients in t_hat < 3329.
bool validate_fips203_ek_modulus(std::span<const uint8_t> ek, size_t kem_ek_len);

class OqsVerifier {
public:
    OqsVerifier();
    ~OqsVerifier();

    OqsVerifier(const OqsVerifier&) = delete;
    OqsVerifier& operator=(const OqsVerifier&) = delete;

    std::string liboqs_version() const;
    bool avx2_supported() const;
    std::vector<std::string> enabled_kems() const;
    std::vector<std::string> enabled_sigs() const;

    // Thread-safe verification: creates isolated OQS_KEM / OQS_SIG handles per invocation.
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
};

}  // namespace pqc::worker
