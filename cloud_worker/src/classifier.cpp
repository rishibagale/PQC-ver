#include "worker/classifier.hpp"
#include "pqc/constants.hpp"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <unordered_set>

namespace pqc::worker {
namespace {

bool is_pqc_or_hybrid(NamedGroupCategory cat) {
    return cat == NamedGroupCategory::Hybrid || cat == NamedGroupCategory::PostQuantum;
}

bool client_offered_pqc(const ClientHelloMeta& ch) {
    for (uint16_t g : ch.supported_groups) {
        if (auto spec = lookup_named_group(g); spec && is_pqc_or_hybrid(spec->category)) {
            return true;
        }
    }
    for (const auto& ks : ch.key_shares) {
        if (auto spec = lookup_named_group(ks.group_id); spec && is_pqc_or_hybrid(spec->category)) {
            return true;
        }
    }
    return false;
}

std::string utc_now_iso() {
    std::time_t now = std::time(nullptr);
    std::tm tm_utc{};
#ifdef _WIN32
    gmtime_s(&tm_utc, &now);
#else
    gmtime_r(&now, &tm_utc);
#endif
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
    return std::string(buf);
}

}  // namespace

PostureVerdict classify_handshake(const HandshakeArtifact& artifact,
                                  const OqsValidationResult& oqs_val) {
    PostureVerdict v;
    v.flow_id = artifact.flow_id;
    v.sni = artifact.client_hello.sni;
    v.dst_ip = artifact.dst_ip;
    v.dst_port = artifact.dst_port;
    v.oqs_validation = oqs_val;

    const bool ch_pqc = client_offered_pqc(artifact.client_hello);
    v.client_offered_pqc = ch_pqc;

    if (!artifact.server_hello.has_value()) {
        if (artifact.pqc_retry_fallback) {
            v.downgrade_detected = true;
            v.downgrade_reason =
                "Prior PQC handshake failed without ServerHello and client retried classical-only";
        }
        v.posture_tier = ch_pqc ? "CLIENT_OFFER_PQC_NO_SERVERHELLO" : "CLIENT_OFFER_CLASSICAL_ONLY";
        v.quantum_status = ch_pqc ? "unknown" : "vulnerable";
        v.harvest_now_decrypt_later = "unknown";
        v.recommendations.emplace_back(
            "ServerHello missing in capture; ensure full bidirectional TCP stream is captured.");
        return v;
    }

    const auto& sh = *artifact.server_hello;
    const uint16_t ver = sh.negotiated_version.value_or(sh.legacy_version);
    v.negotiated_tls_version = tls_version_label(ver);
    v.negotiated_cipher_suite = cipher_suite_label(sh.cipher_suite);
    v.selected_group_id = sh.selected_group;
    if (sh.selected_group.has_value()) {
        v.selected_group_name = named_group_label(*sh.selected_group);
    }

    std::optional<NamedGroupSpec> group_spec;
    if (sh.selected_group.has_value()) {
        group_spec = lookup_named_group(*sh.selected_group);
    }

    // 1. Downgrade checks: only fire on explicit downgrade signals (RFC 8446 sentinel, HRR strip,
    // or cross-flow PQC failure -> classical retry) rather than ordinary non-PQC servers.
    if (sh.downgrade_sentinel != "NONE") {
        v.downgrade_detected = true;
        v.downgrade_reason = "RFC 8446 ServerHello.random downgrade sentinel (" + sh.downgrade_sentinel + ")";
    } else if (artifact.hrr_dropped_pqc) {
        v.downgrade_detected = true;
        v.downgrade_reason = "HelloRetryRequest rejected client PQC key share in favor of classical group";
    } else if (artifact.pqc_retry_fallback) {
        v.downgrade_detected = true;
        v.downgrade_reason =
            "PQC-offering handshake failed without ServerHello and client immediately fell back to classical";
    }

    if (v.downgrade_detected) {
        v.posture_tier = "DOWNGRADE_DETECTED";
        v.quantum_status = "vulnerable";
        v.harvest_now_decrypt_later = "yes";
        v.recommendations.emplace_back(
            "Investigate active MitM downgrade or middlebox TLS 1.3/PQC stripping; enforce X25519MLKEM768 or MLKEM1024.");
        return v;
    }

    // 2. Cryptographic math & curve validation failures
    const bool ecdh_failed = oqs_val.ecdh_attempted && !oqs_val.ecdh_key_ok;
    const bool kem_failed = !oqs_val.kem_alg.empty() && oqs_val.attempted &&
                            (!oqs_val.kem_length_ok || !oqs_val.kem_modulus_ok);
    const bool sig_failed = !oqs_val.sig_alg.empty() && oqs_val.attempted &&
                            (!oqs_val.sig_length_ok || !oqs_val.sig_verify_ok);
    if (ecdh_failed || kem_failed || sig_failed) {
        v.posture_tier = "CRYPTO_VALIDATION_FAILED";
        v.quantum_status = "unknown";
        v.harvest_now_decrypt_later = "yes";
        v.recommendations.emplace_back(
            "PQC/ECDH wire payload failed validation: " + oqs_val.detail);
        return v;
    }

    // 3. Classify valid handshake posture
    if (group_spec.has_value()) {
        if (group_spec->category == NamedGroupCategory::PostQuantum) {
            v.quantum_status = "post_quantum";
            v.harvest_now_decrypt_later = "no";
            if (group_spec->id == 0x0202 && ver == kTlsVersion13 &&
                sh.cipher_suite == kCipherAes256GcmSha384) {
                const bool mldsa87_ok =
                    (artifact.certificate.leaf_sig_oid == "2.16.840.1.101.3.4.3.19" &&
                     artifact.certificate.leaf_spki_oid == "2.16.840.1.101.3.4.3.19" &&
                     oqs_val.sig_verify_ok);
                if (mldsa87_ok) {
                    v.posture_tier = "CNSA_2_0_COMPLIANT";
                    v.cnsa_2_0_compliant = true;
                } else if (artifact.certificate.source == "ENCRYPTED_TLS13" ||
                           artifact.certificate.source == "UNOBSERVED") {
                    v.posture_tier = "CNSA_2_0_KEM_ONLY";
                    v.recommendations.emplace_back(
                        "KEM and AES-256-GCM-SHA384 satisfy CNSA 2.0, but TLS 1.3 encrypted Certificate; verify ML-DSA-87 cert via SSLKEYLOG or active SNI probe.");
                } else {
                    v.posture_tier = "PQC_KEM_READY";
                    v.recommendations.emplace_back(
                        "Upgrade X.509 certificate signature and SPKI key to ML-DSA-87 (2.16.840.1.101.3.4.3.19) for full CNSA 2.0 compliance.");
                }
            } else {
                v.posture_tier = "PQC_KEM_READY";
                if (sh.cipher_suite != kCipherAes256GcmSha384) {
                    v.recommendations.emplace_back(
                        "Switch cipher suite to TLS_AES_256_GCM_SHA384 (0x1302) for CNSA 2.0 alignment.");
                }
                if (group_spec->id != 0x0202) {
                    v.recommendations.emplace_back(
                        "Upgrade group to MLKEM1024 (0x0202) if CNSA 2.0 compliance is mandated.");
                }
            }
            return v;
        }

        if (group_spec->category == NamedGroupCategory::Hybrid) {
            v.posture_tier = "HYBRID_PQC_READY";
            v.quantum_status = "hybrid";
            v.harvest_now_decrypt_later = "no";
            if (artifact.certificate.leaf_sig_oid.empty() ||
                lookup_sig_oid(artifact.certificate.leaf_sig_oid).value_or(SigAlgSpec{}).is_post_quantum == false) {
                v.recommendations.emplace_back(
                    "Key exchange is quantum-resistant (NIST transition hybrid); plan ML-DSA certificate migration per NIST IR 8547.");
            }
            return v;
        }

        if (group_spec->category == NamedGroupCategory::DraftDeprecated) {
            v.posture_tier = "DRAFT_PQC_DEPRECATED";
            v.quantum_status = "hybrid";
            v.harvest_now_decrypt_later = "unknown";
            v.recommendations.emplace_back(
                "Deprecated pre-standard draft X25519Kyber768Draft00 (0x6399) detected; upgrade to RFC 10024 X25519MLKEM768 (0x11EC).");
            return v;
        }
    }

    // Classical-only fallback
    v.posture_tier = "CLASSICAL_ONLY";
    v.quantum_status = "vulnerable";
    v.harvest_now_decrypt_later = "yes";
    if (ver < kTlsVersion13) {
        v.recommendations.emplace_back(
            "Upgrade from TLS " + v.negotiated_tls_version + " to TLS 1.3 and enable X25519MLKEM768 (0x11EC).");
    } else {
        v.recommendations.emplace_back(
            "Enable hybrid post-quantum key exchange X25519MLKEM768 (0x11EC) to mitigate Harvest-Now-Decrypt-Later.");
    }
    return v;
}

nlohmann::json build_cyclonedx_cbom(const std::string& batch_id,
                                    const std::vector<PostureVerdict>& verdicts) {
    nlohmann::json components = nlohmann::json::array();
    nlohmann::json deps = nlohmann::json::array();
    std::unordered_set<std::string> seen_alg_refs;
    std::unordered_set<std::string> seen_flow_refs;

    auto ensure_algo = [&](const std::string& ref, const std::string& name,
                           const std::string& primitive, const std::string& param_set,
                           int nist_level, const std::string& oid) {
        if (!seen_alg_refs.insert(ref).second) return;
        nlohmann::json alg_props = {
            {"primitive", primitive},
            {"nistQuantumSecurityLevel", std::clamp(nist_level, 0, 6)},
        };
        if (!param_set.empty()) {
            alg_props["parameterSetIdentifier"] = param_set;
        }
        nlohmann::json cp = {
            {"assetType", "algorithm"},
            {"algorithmProperties", alg_props},
        };
        if (!oid.empty()) cp["oid"] = oid;
        components.push_back({
            {"type", "cryptographic-asset"},
            {"bom-ref", ref},
            {"name", name},
            {"cryptoProperties", cp},
        });
    };

    for (size_t i = 0; i < verdicts.size(); ++i) {
        const auto& v = verdicts[i];
        std::string proto_ref = "tls-flow-";
        if (!v.flow_id.empty()) {
            proto_ref += v.flow_id;
        } else if (!batch_id.empty()) {
            proto_ref += batch_id + "-" + std::to_string(i);
        } else {
            proto_ref += std::to_string(i);
        }
        if (!seen_flow_refs.insert(proto_ref).second) {
            proto_ref += "-" + std::to_string(i);
            seen_flow_refs.insert(proto_ref);
        }
        std::vector<std::string> flow_deps;

        if (v.selected_group_id.has_value()) {
            auto spec = lookup_named_group(*v.selected_group_id);
            const std::string alg_name = spec ? std::string(spec->name) : v.selected_group_name;
            const std::string alg_ref = "crypto-kem-" + alg_name;
            const int q_level = spec ? spec->nist_quantum_level : 0;
            const std::string oid = spec ? std::string(spec->oid) : std::string{};
            const std::string primitive =
                (spec && !spec->kem_alg.empty()) ? "kem" : "key-agree";
            const std::string param_set =
                (spec && !spec->kem_alg.empty()) ? std::string(spec->kem_alg) : alg_name;
            ensure_algo(alg_ref, alg_name, primitive, param_set, q_level, oid);
            flow_deps.push_back(alg_ref);
        }

        if (!v.oqs_validation.sig_alg.empty()) {
            const std::string sig_ref = "crypto-sig-" + v.oqs_validation.sig_alg;
            const auto sig_spec = lookup_sig_by_oqs_alg(v.oqs_validation.sig_alg);
            const int sig_level = sig_spec ? sig_spec->nist_quantum_level : 0;
            const std::string sig_oid = sig_spec ? std::string(sig_spec->oid) : std::string{};
            ensure_algo(sig_ref, v.oqs_validation.sig_alg, "signature", v.oqs_validation.sig_alg,
                        sig_level, sig_oid);
            flow_deps.push_back(sig_ref);
        }

        const std::string endpoint = v.sni.empty() ? (v.dst_ip + ":" + std::to_string(v.dst_port)) : v.sni;
        nlohmann::json proto_props = {
            {"type", "tls"},
        };
        if (!v.negotiated_tls_version.empty()) {
            proto_props["version"] = v.negotiated_tls_version;
        }
        if (!v.negotiated_cipher_suite.empty()) {
            nlohmann::json cs_obj = {
                {"name", v.negotiated_cipher_suite},
            };
            if (!flow_deps.empty()) {
                cs_obj["algorithms"] = flow_deps;
            }
            proto_props["cipherSuites"] = nlohmann::json::array({cs_obj});
        }
        const std::string proto_label = v.negotiated_tls_version.empty()
                                            ? ("TLS Handshake Probe (" + endpoint + ")")
                                            : (v.negotiated_tls_version + " (" + endpoint + ")");

        components.push_back({
            {"type", "cryptographic-asset"},
            {"bom-ref", proto_ref},
            {"name", proto_label},
            {"cryptoProperties", {
                {"assetType", "protocol"},
                {"protocolProperties", proto_props},
            }},
        });

        nlohmann::json dep_entry = {{"ref", proto_ref}};
        if (!flow_deps.empty()) {
            dep_entry["dependsOn"] = flow_deps;
        }
        deps.push_back(dep_entry);
    }

    (void)batch_id;
    return nlohmann::json{
        {"$schema", "http://cyclonedx.org/schema/bom-1.6.schema.json"},
        {"bomFormat", "CycloneDX"},
        {"specVersion", "1.6"},
        {"serialNumber", "urn:uuid:" + make_rfc4122_uuid_v4()},
        {"version", 1},
        {"metadata", {
            {"timestamp", utc_now_iso()},
            {"component", {
                {"type", "application"},
                {"bom-ref", "pqc-network-scanner"},
                {"name", "PQC Readiness Network Scanner"},
                {"version", "0.1.0"},
            }},
        }},
        {"components", components},
        {"dependencies", deps},
    };
}

}  // namespace pqc::worker
