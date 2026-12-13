#include "worker/oqs_verifier.hpp"
#include "pqc/constants.hpp"

#include <oqs/oqs.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <memory>
#include <mutex>
#include <unordered_map>

namespace pqc::worker {
namespace {

std::once_flag g_oqs_init_once;

struct OqsKemDeleter {
    void operator()(OQS_KEM* ptr) const noexcept {
        if (ptr) OQS_KEM_free(ptr);
    }
};

struct OqsSigDeleter {
    void operator()(OQS_SIG* ptr) const noexcept {
        if (ptr) OQS_SIG_free(ptr);
    }
};

struct ThreadOqsCache {
    bool touched{false};
    std::unordered_map<std::string, std::unique_ptr<OQS_KEM, OqsKemDeleter>> kems;
    std::unordered_map<std::string, std::unique_ptr<OQS_SIG, OqsSigDeleter>> sigs;

    ~ThreadOqsCache() {
        // Algorithm handles must be destroyed before OQS_thread_stop() tears down per-thread OQS/OpenSSL state.
        kems.clear();
        sigs.clear();
        if (touched) {
            OQS_thread_stop();
        }
    }

    OQS_KEM* get_kem(const std::string& alg) {
        touched = true;
        if (auto it = kems.find(alg); it != kems.end()) {
            return it->second.get();
        }
        std::unique_ptr<OQS_KEM, OqsKemDeleter> handle(OQS_KEM_new(alg.c_str()));
        OQS_KEM* raw = handle.get();
        if (raw) {
            kems.emplace(alg, std::move(handle));
        }
        return raw;
    }

    OQS_SIG* get_sig(const std::string& alg) {
        touched = true;
        if (auto it = sigs.find(alg); it != sigs.end()) {
            return it->second.get();
        }
        std::unique_ptr<OQS_SIG, OqsSigDeleter> handle(OQS_SIG_new(alg.c_str()));
        OQS_SIG* raw = handle.get();
        if (raw) {
            sigs.emplace(alg, std::move(handle));
        }
        return raw;
    }
};

thread_local ThreadOqsCache tl_oqs_cache;

const KeyShareEntry* find_pqc_client_share(const ClientHelloMeta& ch, uint16_t target_group) {
    for (const auto& ks : ch.key_shares) {
        if (ks.group_id == target_group) return &ks;
    }
    return nullptr;
}

std::optional<uint16_t> pick_target_group(const HandshakeArtifact& art) {
    if (art.server_hello.has_value() && art.server_hello->selected_group.has_value()) {
        return art.server_hello->selected_group;
    }
    for (const auto& ks : art.client_hello.key_shares) {
        if (auto spec = lookup_named_group(ks.group_id); spec && !spec->kem_alg.empty()) {
            return ks.group_id;
        }
    }
    if (!art.client_hello.key_shares.empty()) {
        return art.client_hello.key_shares.front().group_id;
    }
    return std::nullopt;
}

struct EcdhSliceSpec {
    uint16_t ecdh_group{};
    size_t client_offset{};
    size_t server_offset{};
    size_t key_len{};
};

std::optional<EcdhSliceSpec> ecdh_slice_for_group(uint16_t group_id) {
    switch (group_id) {
        case 0x11EC: return EcdhSliceSpec{0x001Du, 1184u, 1088u, 32u};  // X25519MLKEM768
        case 0x11EB: return EcdhSliceSpec{0x0017u, 0u, 0u, 65u};        // SecP256r1MLKEM768
        case 0x11ED: return EcdhSliceSpec{0x0018u, 0u, 0u, 97u};        // SecP384r1MLKEM1024
        case 0x6399: return EcdhSliceSpec{0x001Du, 0u, 0u, 32u};        // X25519Kyber768Draft00
        case 0x001D: return EcdhSliceSpec{0x001Du, 0u, 0u, 32u};        // x25519
        case 0x001E: return EcdhSliceSpec{0x001Eu, 0u, 0u, 56u};        // x448
        case 0x0017: return EcdhSliceSpec{0x0017u, 0u, 0u, 65u};        // secp256r1
        case 0x0018: return EcdhSliceSpec{0x0018u, 0u, 0u, 97u};        // secp384r1
        case 0x0019: return EcdhSliceSpec{0x0019u, 0u, 0u, 133u};       // secp521r1
        default: return std::nullopt;
    }
}

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};
struct EvpPkeyCtxDeleter {
    void operator()(EVP_PKEY_CTX* p) const noexcept { EVP_PKEY_CTX_free(p); }
};
struct OsslParamBldDeleter {
    void operator()(OSSL_PARAM_BLD* p) const noexcept { OSSL_PARAM_BLD_free(p); }
};
struct OsslParamDeleter {
    void operator()(OSSL_PARAM* p) const noexcept { OSSL_PARAM_free(p); }
};

bool validate_montgomery_pk(int evp_type, size_t key_len, std::span<const uint8_t> pk) {
    if (pk.size() != key_len) return false;
    bool all_zero = true;
    for (size_t i = 0; i < key_len; ++i) {
        const uint8_t byte_val = (evp_type == EVP_PKEY_X25519 && i == key_len - 1)
                                     ? static_cast<uint8_t>(pk[i] & 0x7Fu)
                                     : pk[i];
        if (byte_val != 0) {
            all_zero = false;
            break;
        }
    }
    if (all_zero) return false;

    std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> peer(
        EVP_PKEY_new_raw_public_key(evp_type, nullptr, pk.data(), pk.size()));
    if (!peer) return false;

    // Derive with a deterministic cofactor-cleared scalar (divisible by 8): any small-order point
    // yields an all-zero shared secret, which OpenSSL rejects under RFC 7748 section 6.1.
    std::array<uint8_t, 56> scalar{};
    for (size_t i = 0; i < key_len; ++i) {
        scalar[i] = static_cast<uint8_t>(0x21u + i);
    }
    if (evp_type == EVP_PKEY_X25519) {
        scalar[0] &= 248u;
        scalar[31] = static_cast<uint8_t>((scalar[31] & 127u) | 64u);
    } else {
        scalar[0] &= 252u;
        scalar[55] |= 0x80u;
    }

    std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> priv(
        EVP_PKEY_new_raw_private_key(evp_type, nullptr, scalar.data(), key_len));
    OQS_MEM_cleanse(scalar.data(), scalar.size());
    if (!priv) return false;

    std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter> ctx(EVP_PKEY_CTX_new(priv.get(), nullptr));
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) <= 0 ||
        EVP_PKEY_derive_set_peer(ctx.get(), peer.get()) <= 0) {
        return false;
    }

    std::array<uint8_t, 56> shared{};
    size_t shared_len = key_len;
    const int rc = EVP_PKEY_derive(ctx.get(), shared.data(), &shared_len);
    const bool non_zero_ss = std::any_of(shared.begin(), shared.begin() + static_cast<ptrdiff_t>(key_len),
                                         [](uint8_t b) { return b != 0; });
    OQS_MEM_cleanse(shared.data(), shared.size());
    return rc == 1 && shared_len == key_len && non_zero_ss;
}

bool validate_nist_ec_pk(const char* curve_name, size_t expected_len, std::span<const uint8_t> pk) {
    if (pk.size() != expected_len || pk.empty() || pk[0] != 0x04u) return false;

    std::unique_ptr<OSSL_PARAM_BLD, OsslParamBldDeleter> bld(OSSL_PARAM_BLD_new());
    if (!bld) return false;
    if (!OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, curve_name, 0) ||
        !OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY, pk.data(), pk.size())) {
        return false;
    }
    std::unique_ptr<OSSL_PARAM, OsslParamDeleter> params(OSSL_PARAM_BLD_to_param(bld.get()));
    if (!params) return false;

    std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter> from_ctx(
        EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    if (!from_ctx || EVP_PKEY_fromdata_init(from_ctx.get()) <= 0) return false;

    EVP_PKEY* raw_pkey = nullptr;
    if (EVP_PKEY_fromdata(from_ctx.get(), &raw_pkey, EVP_PKEY_PUBLIC_KEY, params.get()) <= 0) {
        return false;
    }
    std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(raw_pkey);

    std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter> chk_ctx(
        EVP_PKEY_CTX_new_from_pkey(nullptr, pkey.get(), nullptr));
    return chk_ctx && EVP_PKEY_public_check(chk_ctx.get()) == 1;
}

}  // namespace

bool validate_fips203_ek_modulus(std::span<const uint8_t> ek, size_t kem_ek_len) {
    // FIPS 203 section 7.2: ek = ByteEncode_12(t_hat) [384*k bytes] || rho [32 bytes]; reject any 12-bit coeff >= q=3329.
    if (ek.size() != kem_ek_len || kem_ek_len <= 32) return false;
    const size_t t_bytes = kem_ek_len - 32;
    if ((t_bytes % 3) != 0) return false;

    for (size_t i = 0; i < t_bytes; i += 3) {
        const uint16_t b0 = ek[i];
        const uint16_t b1 = ek[i + 1];
        const uint16_t b2 = ek[i + 2];
        const uint16_t d1 = static_cast<uint16_t>(b0 | ((b1 & 0x0Fu) << 8));
        const uint16_t d2 = static_cast<uint16_t>((b1 >> 4) | (b2 << 4));
        if (d1 >= kFips203ModulusQ || d2 >= kFips203ModulusQ) {
            return false;
        }
    }
    return true;
}

bool validate_ecdh_public_key(uint16_t group_id, std::span<const uint8_t> pk) {
    switch (group_id) {
        case 0x001Du: return validate_montgomery_pk(EVP_PKEY_X25519, 32u, pk);
        case 0x001Eu: return validate_montgomery_pk(EVP_PKEY_X448, 56u, pk);
        case 0x0017u: return validate_nist_ec_pk("prime256v1", 65u, pk);
        case 0x0018u: return validate_nist_ec_pk("secp384r1", 97u, pk);
        case 0x0019u: return validate_nist_ec_pk("secp521r1", 133u, pk);
        default: return false;
    }
}

OqsVerifier::OqsVerifier(bool enable_kem_encaps) : enable_kem_encaps_(enable_kem_encaps) {
    std::call_once(g_oqs_init_once, []() { OQS_init(); });
}

OqsVerifier::~OqsVerifier() = default;

std::string OqsVerifier::liboqs_version() const {
    const char* ver = OQS_version();
    return ver ? std::string(ver) : "unknown";
}

bool OqsVerifier::avx2_supported() const {
    return OQS_CPU_has_extension(OQS_CPU_EXT_AVX2) == 1;
}

std::vector<std::string> OqsVerifier::enabled_kems() const {
    static constexpr const char* kCandidates[] = {
        OQS_KEM_alg_ml_kem_512,
        OQS_KEM_alg_ml_kem_768,
        OQS_KEM_alg_ml_kem_1024,
    };
    std::vector<std::string> out;
    for (const char* alg : kCandidates) {
        if (OQS_KEM_alg_is_enabled(alg) == 1) {
            out.emplace_back(alg);
        }
    }
    return out;
}

std::vector<std::string> OqsVerifier::enabled_sigs() const {
    static constexpr const char* kCandidates[] = {
        OQS_SIG_alg_ml_dsa_44,
        OQS_SIG_alg_ml_dsa_65,
        OQS_SIG_alg_ml_dsa_87,
    };
    std::vector<std::string> out;
    for (const char* alg : kCandidates) {
        if (OQS_SIG_alg_is_enabled(alg) == 1) {
            out.emplace_back(alg);
        }
    }
    return out;
}

bool OqsVerifier::verify_mlkem_encaps(const std::string& kem_alg,
                                      std::span<const uint8_t> ek,
                                      std::string& detail_out) const {
    OQS_KEM* kem = tl_oqs_cache.get_kem(kem_alg);
    if (!kem) {
        detail_out = "KEM algorithm disabled in liboqs: " + kem_alg;
        return false;
    }
    if (ek.size() != kem->length_public_key) {
        detail_out = "Encapsulation key length mismatch for " + kem_alg;
        return false;
    }

    std::vector<uint8_t> ct(kem->length_ciphertext);
    std::vector<uint8_t> ss(kem->length_shared_secret);
    const OQS_STATUS rc = OQS_KEM_encaps(kem, ct.data(), ss.data(), ek.data());
    OQS_MEM_cleanse(ss.data(), ss.size());
    if (rc != OQS_SUCCESS) {
        detail_out = "OQS_KEM_encaps failed for " + kem_alg;
        return false;
    }
    detail_out = "FIPS 203 modulus + liboqs encaps verified (" + kem_alg + ")";
    return true;
}

bool OqsVerifier::verify_mldsa_signature(const std::string& sig_alg,
                                         std::span<const uint8_t> message,
                                         std::span<const uint8_t> signature,
                                         std::span<const uint8_t> public_key,
                                         std::string& detail_out) const {
    OQS_SIG* sig = tl_oqs_cache.get_sig(sig_alg);
    if (!sig) {
        detail_out = "SIG algorithm disabled in liboqs: " + sig_alg;
        return false;
    }
    if (public_key.size() != sig->length_public_key || signature.size() > sig->length_signature) {
        detail_out = "ML-DSA key or signature length mismatch for " + sig_alg;
        return false;
    }
    const OQS_STATUS rc = OQS_SIG_verify(
        sig, message.data(), message.size(),
        signature.data(), signature.size(), public_key.data());
    if (rc != OQS_SUCCESS) {
        detail_out = "OQS_SIG_verify failed for " + sig_alg;
        return false;
    }
    detail_out = "ML-DSA certificate signature verified (" + sig_alg + ")";
    return true;
}

OqsValidationResult OqsVerifier::verify_artifact(const HandshakeArtifact& artifact) const {
    OqsValidationResult res;

    if (auto group_opt = pick_target_group(artifact)) {
        auto spec = lookup_named_group(*group_opt);
        const auto ecdh_spec = ecdh_slice_for_group(*group_opt);

        auto validate_server_ecdh = [&](const EcdhSliceSpec& es) -> bool {
            if (!artifact.server_hello.has_value() || !artifact.server_hello->key_share.has_value() ||
                artifact.server_hello->key_share->group_id != *group_opt ||
                artifact.server_hello->key_share->key_exchange_b64.empty()) {
                return true;
            }
            auto sh_raw = base64_decode(artifact.server_hello->key_share->key_exchange_b64);
            if (!sh_raw.has_value() || es.server_offset + es.key_len > sh_raw->size()) {
                return false;
            }
            return validate_ecdh_public_key(
                es.ecdh_group, std::span<const uint8_t>(*sh_raw).subspan(es.server_offset, es.key_len));
        };

        if (spec.has_value() && !spec->kem_alg.empty()) {
            res.attempted = true;
            res.kem_alg = std::string(spec->kem_alg);

            bool server_len_ok = true;
            if (artifact.server_hello.has_value() &&
                !artifact.server_hello->is_hello_retry_request &&
                artifact.server_hello->selected_group == *group_opt) {
                if (!artifact.server_hello->key_share.has_value() ||
                    artifact.server_hello->key_share->group_id != *group_opt) {
                    server_len_ok = false;
                } else {
                    server_len_ok =
                        (artifact.server_hello->key_share->byte_length == spec->server_kx_len);
                }
            }

            const KeyShareEntry* ch_share = find_pqc_client_share(artifact.client_hello, *group_opt);
            if (!ch_share) {
                res.kem_length_ok = server_len_ok;
                if (server_len_ok) {
                    res.attempted = false;
                    res.kem_alg.clear();
                    res.detail = "Server PQC key_share length valid; ClientHello key_share absent";
                } else {
                    res.kem_length_ok = false;
                    res.detail = "ServerHello PQC key_share missing or byte length mismatch";
                }
            } else {
                auto raw_opt = base64_decode(ch_share->key_exchange_b64);
                if (!raw_opt.has_value() || raw_opt->size() != spec->client_kx_len || !server_len_ok) {
                    res.kem_length_ok = false;
                    res.detail = "Invalid RFC 10024 / FIPS 203 key_share byte length";
                } else {
                    res.kem_length_ok = true;
                    auto ek_span = std::span<const uint8_t>(*raw_opt).subspan(
                        spec->kem_ek_offset, spec->kem_ek_len);
                    res.kem_modulus_ok = validate_fips203_ek_modulus(ek_span, spec->kem_ek_len);
                    if (!res.kem_modulus_ok) {
                        res.detail = "FIPS 203 ByteDecode_12 modulus check failed (coeff >= 3329)";
                    } else {
                        bool ecdh_ok = true;
                        if (ecdh_spec.has_value()) {
                            res.ecdh_attempted = true;
                            if (ecdh_spec->client_offset + ecdh_spec->key_len > raw_opt->size()) {
                                ecdh_ok = false;
                            } else {
                                auto ch_ecdh = std::span<const uint8_t>(*raw_opt).subspan(
                                    ecdh_spec->client_offset, ecdh_spec->key_len);
                                ecdh_ok = validate_ecdh_public_key(ecdh_spec->ecdh_group, ch_ecdh) &&
                                          validate_server_ecdh(*ecdh_spec);
                            }
                            res.ecdh_key_ok = ecdh_ok;
                        }

                        if (!ecdh_ok) {
                            res.detail = "Hybrid classical ECDH public key failed curve/small-order validation";
                        } else if (enable_kem_encaps_) {
                            res.kem_encaps_ok = verify_mlkem_encaps(res.kem_alg, ek_span, res.detail);
                        } else {
                            res.detail = "FIPS 203 ByteDecode_12 modulus";
                            if (res.ecdh_attempted) res.detail += " + ECDH curve";
                            res.detail += " validated (" + res.kem_alg + ")";
                        }
                    }
                }
            }
        } else if (ecdh_spec.has_value()) {
            const KeyShareEntry* ch_share = find_pqc_client_share(artifact.client_hello, *group_opt);
            if (ch_share && !ch_share->key_exchange_b64.empty()) {
                auto raw_opt = base64_decode(ch_share->key_exchange_b64);
                res.attempted = true;
                res.ecdh_attempted = true;
                if (!raw_opt.has_value() ||
                    ecdh_spec->client_offset + ecdh_spec->key_len > raw_opt->size()) {
                    res.ecdh_key_ok = false;
                    res.detail = "Classical/draft ECDH key_share byte length mismatch";
                } else {
                    auto ch_ecdh = std::span<const uint8_t>(*raw_opt).subspan(
                        ecdh_spec->client_offset, ecdh_spec->key_len);
                    res.ecdh_key_ok =
                        validate_ecdh_public_key(ecdh_spec->ecdh_group, ch_ecdh) &&
                        validate_server_ecdh(*ecdh_spec);
                    res.detail = res.ecdh_key_ok
                                     ? "ECDH public key curve check passed"
                                     : "ECDH public key failed curve/small-order validation";
                }
            }
        }
    }

    if (!artifact.certificate.leaf_sig_oid.empty()) {
        auto sig_spec = lookup_sig_oid(artifact.certificate.leaf_sig_oid);
        if (sig_spec.has_value() && sig_spec->is_post_quantum) {
            res.attempted = true;
            res.sig_alg = std::string(sig_spec->oqs_alg);
            auto tbs = base64_decode(artifact.certificate.tbs_cert_b64);
            auto sig_bytes = base64_decode(artifact.certificate.signature_b64);
            auto pub = base64_decode(artifact.certificate.issuer_spki_b64);
            if (!tbs.has_value() || !sig_bytes.has_value() || !pub.has_value() ||
                tbs->empty() || sig_bytes->size() > sig_spec->signature_bytes ||
                sig_bytes->empty() || pub->size() != sig_spec->public_key_bytes) {
                res.sig_length_ok = false;
                if (!res.detail.empty()) res.detail += "; ";
                res.detail += "ML-DSA certificate field/length invalid";
            } else {
                res.sig_length_ok = true;
                std::string sig_msg;
                res.sig_verify_ok = verify_mldsa_signature(
                    res.sig_alg, *tbs, *sig_bytes, *pub, sig_msg);
                if (!artifact.certificate.leaf_spki_oid.empty() &&
                    artifact.certificate.leaf_spki_oid != sig_spec->oid) {
                    sig_msg += " (note: leaf SPKI OID " + artifact.certificate.leaf_spki_oid +
                               " differs from " + std::string(sig_spec->oid) + ")";
                }
                if (!res.detail.empty()) res.detail += "; ";
                res.detail += sig_msg;
            }
        }
    }

    return res;
}

}  // namespace pqc::worker
