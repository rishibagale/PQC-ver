#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace pqc {

struct KeyShareEntry {
    uint16_t group_id{};
    std::string group_name;
    size_t byte_length{};
    std::string key_exchange_b64;
};

struct ClientHelloMeta {
    uint16_t legacy_version{};
    std::vector<uint16_t> supported_versions;
    std::vector<uint16_t> cipher_suites;
    std::vector<uint16_t> supported_groups;
    std::vector<KeyShareEntry> key_shares;
    std::vector<uint16_t> signature_algorithms;
    std::vector<uint16_t> signature_algorithms_cert;
    std::string sni;
};

struct ServerHelloMeta {
    uint16_t legacy_version{};
    std::optional<uint16_t> negotiated_version;
    uint16_t cipher_suite{};
    std::optional<uint16_t> selected_group;
    std::optional<KeyShareEntry> key_share;
    bool is_hello_retry_request{false};
    std::string downgrade_sentinel{"NONE"};  // NONE | TLS12 | TLS11_OR_LOWER
};

struct CertificateMeta {
    std::string source{"ENCRYPTED_TLS13"};  // TLS12_CLEARTEXT | SSLKEYLOG_DECRYPTED | ACTIVE_SNI_PROBE | ENCRYPTED_TLS13
    std::string subject_cn;
    std::string leaf_sig_oid;
    std::string leaf_spki_oid;
    std::string tbs_cert_b64;
    std::string signature_b64;
    std::string issuer_spki_b64;
    std::vector<std::string> chain_oids;
};

struct HandshakeArtifact {
    std::string flow_id;
    std::string timestamp_utc;
    std::string src_ip;
    uint16_t src_port{};
    std::string dst_ip;
    uint16_t dst_port{};
    ClientHelloMeta client_hello;
    std::optional<ServerHelloMeta> server_hello;
    CertificateMeta certificate;
    bool had_hello_retry_request{false};
    bool hrr_dropped_pqc{false};
    bool pqc_retry_fallback{false};
};

struct BatchRequest {
    std::string sensor_id;
    std::string batch_id;
    std::vector<HandshakeArtifact> artifacts;
};

struct OqsValidationResult {
    bool attempted{false};
    std::string kem_alg;
    bool kem_length_ok{false};
    bool kem_modulus_ok{false};
    bool kem_encaps_ok{false};
    bool ecdh_attempted{false};
    bool ecdh_key_ok{false};
    std::string sig_alg;
    bool sig_length_ok{false};
    bool sig_verify_ok{false};
    std::string detail;
};

struct PostureVerdict {
    std::string flow_id;
    std::string sni;
    std::string dst_ip;
    uint16_t dst_port{};
    std::string posture_tier;
    std::string quantum_status;  // post_quantum | hybrid | vulnerable | unknown
    std::string harvest_now_decrypt_later;  // yes | no | unknown
    bool client_offered_pqc{false};
    bool cnsa_2_0_compliant{false};
    bool downgrade_detected{false};
    std::string downgrade_reason;
    std::string negotiated_tls_version;
    std::string negotiated_cipher_suite;
    std::optional<uint16_t> selected_group_id;
    std::string selected_group_name;
    OqsValidationResult oqs_validation;
    std::vector<std::string> recommendations;
};

struct BatchResponse {
    std::string batch_id;
    std::string worker_liboqs_version;
    bool avx2_accelerated{false};
    double processing_ms{0.0};
    std::vector<PostureVerdict> verdicts;
    nlohmann::json cyclonedx_cbom;
};

void to_json(nlohmann::json& j, const KeyShareEntry& v);
void from_json(const nlohmann::json& j, KeyShareEntry& v);

void to_json(nlohmann::json& j, const ClientHelloMeta& v);
void from_json(const nlohmann::json& j, ClientHelloMeta& v);

void to_json(nlohmann::json& j, const ServerHelloMeta& v);
void from_json(const nlohmann::json& j, ServerHelloMeta& v);

void to_json(nlohmann::json& j, const CertificateMeta& v);
void from_json(const nlohmann::json& j, CertificateMeta& v);

void to_json(nlohmann::json& j, const HandshakeArtifact& v);
void from_json(const nlohmann::json& j, HandshakeArtifact& v);

void to_json(nlohmann::json& j, const BatchRequest& v);
void from_json(const nlohmann::json& j, BatchRequest& v);

void to_json(nlohmann::json& j, const OqsValidationResult& v);
void from_json(const nlohmann::json& j, OqsValidationResult& v);

void to_json(nlohmann::json& j, const PostureVerdict& v);
void from_json(const nlohmann::json& j, PostureVerdict& v);

void to_json(nlohmann::json& j, const BatchResponse& v);
void from_json(const nlohmann::json& j, BatchResponse& v);

[[nodiscard]] std::string safe_json_dump(const nlohmann::json& j);

}  // namespace pqc
