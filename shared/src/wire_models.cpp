#include "pqc/wire_models.hpp"

namespace pqc {

void to_json(nlohmann::json& j, const KeyShareEntry& v) {
    j = nlohmann::json{
        {"group_id", v.group_id},
        {"group_name", v.group_name},
        {"byte_length", v.byte_length},
        {"key_exchange_b64", v.key_exchange_b64},
    };
}

void from_json(const nlohmann::json& j, KeyShareEntry& v) {
    j.at("group_id").get_to(v.group_id);
    v.group_name = j.value("group_name", std::string{});
    v.byte_length = j.value("byte_length", size_t{0});
    v.key_exchange_b64 = j.value("key_exchange_b64", std::string{});
}

void to_json(nlohmann::json& j, const ClientHelloMeta& v) {
    j = nlohmann::json{
        {"legacy_version", v.legacy_version},
        {"supported_versions", v.supported_versions},
        {"cipher_suites", v.cipher_suites},
        {"supported_groups", v.supported_groups},
        {"key_shares", v.key_shares},
        {"signature_algorithms", v.signature_algorithms},
        {"signature_algorithms_cert", v.signature_algorithms_cert},
        {"sni", v.sni},
    };
}

void from_json(const nlohmann::json& j, ClientHelloMeta& v) {
    v.legacy_version = j.value("legacy_version", uint16_t{0});
    v.supported_versions = j.value("supported_versions", std::vector<uint16_t>{});
    v.cipher_suites = j.value("cipher_suites", std::vector<uint16_t>{});
    v.supported_groups = j.value("supported_groups", std::vector<uint16_t>{});
    v.key_shares = j.value("key_shares", std::vector<KeyShareEntry>{});
    v.signature_algorithms = j.value("signature_algorithms", std::vector<uint16_t>{});
    v.signature_algorithms_cert = j.value("signature_algorithms_cert", std::vector<uint16_t>{});
    v.sni = j.value("sni", std::string{});
}

void to_json(nlohmann::json& j, const ServerHelloMeta& v) {
    j = nlohmann::json{
        {"legacy_version", v.legacy_version},
        {"negotiated_version", v.negotiated_version.has_value() ? nlohmann::json(*v.negotiated_version) : nlohmann::json(nullptr)},
        {"cipher_suite", v.cipher_suite},
        {"selected_group", v.selected_group.has_value() ? nlohmann::json(*v.selected_group) : nlohmann::json(nullptr)},
        {"key_share", v.key_share.has_value() ? nlohmann::json(*v.key_share) : nlohmann::json(nullptr)},
        {"is_hello_retry_request", v.is_hello_retry_request},
        {"downgrade_sentinel", v.downgrade_sentinel},
    };
}

void from_json(const nlohmann::json& j, ServerHelloMeta& v) {
    v.legacy_version = j.value("legacy_version", uint16_t{0});
    if (j.contains("negotiated_version") && !j.at("negotiated_version").is_null()) {
        v.negotiated_version = j.at("negotiated_version").get<uint16_t>();
    } else {
        v.negotiated_version = std::nullopt;
    }
    v.cipher_suite = j.value("cipher_suite", uint16_t{0});
    if (j.contains("selected_group") && !j.at("selected_group").is_null()) {
        v.selected_group = j.at("selected_group").get<uint16_t>();
    } else {
        v.selected_group = std::nullopt;
    }
    if (j.contains("key_share") && !j.at("key_share").is_null()) {
        v.key_share = j.at("key_share").get<KeyShareEntry>();
    } else {
        v.key_share = std::nullopt;
    }
    v.is_hello_retry_request = j.value("is_hello_retry_request", false);
    v.downgrade_sentinel = j.value("downgrade_sentinel", std::string{"NONE"});
}

void to_json(nlohmann::json& j, const CertificateMeta& v) {
    j = nlohmann::json{
        {"source", v.source},
        {"subject_cn", v.subject_cn},
        {"leaf_sig_oid", v.leaf_sig_oid},
        {"leaf_spki_oid", v.leaf_spki_oid},
        {"tbs_cert_b64", v.tbs_cert_b64},
        {"signature_b64", v.signature_b64},
        {"issuer_spki_b64", v.issuer_spki_b64},
        {"chain_oids", v.chain_oids},
    };
}

void from_json(const nlohmann::json& j, CertificateMeta& v) {
    v.source = j.value("source", std::string{"ENCRYPTED_TLS13"});
    v.subject_cn = j.value("subject_cn", std::string{});
    v.leaf_sig_oid = j.value("leaf_sig_oid", std::string{});
    v.leaf_spki_oid = j.value("leaf_spki_oid", std::string{});
    v.tbs_cert_b64 = j.value("tbs_cert_b64", std::string{});
    v.signature_b64 = j.value("signature_b64", std::string{});
    v.issuer_spki_b64 = j.value("issuer_spki_b64", std::string{});
    v.chain_oids = j.value("chain_oids", std::vector<std::string>{});
}

void to_json(nlohmann::json& j, const HandshakeArtifact& v) {
    j = nlohmann::json{
        {"flow_id", v.flow_id},
        {"timestamp_utc", v.timestamp_utc},
        {"src_ip", v.src_ip},
        {"src_port", v.src_port},
        {"dst_ip", v.dst_ip},
        {"dst_port", v.dst_port},
        {"client_hello", v.client_hello},
        {"server_hello", v.server_hello.has_value() ? nlohmann::json(*v.server_hello) : nlohmann::json(nullptr)},
        {"certificate", v.certificate},
        {"had_hello_retry_request", v.had_hello_retry_request},
        {"hrr_dropped_pqc", v.hrr_dropped_pqc},
    };
}

void from_json(const nlohmann::json& j, HandshakeArtifact& v) {
    j.at("flow_id").get_to(v.flow_id);
    v.timestamp_utc = j.value("timestamp_utc", std::string{});
    v.src_ip = j.value("src_ip", std::string{});
    v.src_port = j.value("src_port", uint16_t{0});
    v.dst_ip = j.value("dst_ip", std::string{});
    v.dst_port = j.value("dst_port", uint16_t{0});
    v.client_hello = j.at("client_hello").get<ClientHelloMeta>();
    if (j.contains("server_hello") && !j.at("server_hello").is_null()) {
        v.server_hello = j.at("server_hello").get<ServerHelloMeta>();
    } else {
        v.server_hello = std::nullopt;
    }
    if (j.contains("certificate") && !j.at("certificate").is_null()) {
        v.certificate = j.at("certificate").get<CertificateMeta>();
    }
    v.had_hello_retry_request = j.value("had_hello_retry_request", false);
    v.hrr_dropped_pqc = j.value("hrr_dropped_pqc", false);
}

void to_json(nlohmann::json& j, const BatchRequest& v) {
    j = nlohmann::json{
        {"sensor_id", v.sensor_id},
        {"batch_id", v.batch_id},
        {"artifacts", v.artifacts},
    };
}

void from_json(const nlohmann::json& j, BatchRequest& v) {
    v.sensor_id = j.value("sensor_id", std::string{});
    v.batch_id = j.value("batch_id", std::string{});
    v.artifacts = j.at("artifacts").get<std::vector<HandshakeArtifact>>();
}

void to_json(nlohmann::json& j, const OqsValidationResult& v) {
    j = nlohmann::json{
        {"attempted", v.attempted},
        {"kem_alg", v.kem_alg},
        {"kem_length_ok", v.kem_length_ok},
        {"kem_modulus_ok", v.kem_modulus_ok},
        {"kem_encaps_ok", v.kem_encaps_ok},
        {"sig_alg", v.sig_alg},
        {"sig_length_ok", v.sig_length_ok},
        {"sig_verify_ok", v.sig_verify_ok},
        {"detail", v.detail},
    };
}

void from_json(const nlohmann::json& j, OqsValidationResult& v) {
    v.attempted = j.value("attempted", false);
    v.kem_alg = j.value("kem_alg", std::string{});
    v.kem_length_ok = j.value("kem_length_ok", false);
    v.kem_modulus_ok = j.value("kem_modulus_ok", false);
    v.kem_encaps_ok = j.value("kem_encaps_ok", false);
    v.sig_alg = j.value("sig_alg", std::string{});
    v.sig_length_ok = j.value("sig_length_ok", false);
    v.sig_verify_ok = j.value("sig_verify_ok", false);
    v.detail = j.value("detail", std::string{});
}

void to_json(nlohmann::json& j, const PostureVerdict& v) {
    j = nlohmann::json{
        {"flow_id", v.flow_id},
        {"sni", v.sni},
        {"dst_ip", v.dst_ip},
        {"dst_port", v.dst_port},
        {"posture_tier", v.posture_tier},
        {"quantum_status", v.quantum_status},
        {"harvest_now_decrypt_later", v.harvest_now_decrypt_later},
        {"cnsa_2_0_compliant", v.cnsa_2_0_compliant},
        {"downgrade_detected", v.downgrade_detected},
        {"downgrade_reason", v.downgrade_reason},
        {"negotiated_tls_version", v.negotiated_tls_version},
        {"negotiated_cipher_suite", v.negotiated_cipher_suite},
        {"selected_group_id", v.selected_group_id.has_value() ? nlohmann::json(*v.selected_group_id) : nlohmann::json(nullptr)},
        {"selected_group_name", v.selected_group_name},
        {"oqs_validation", v.oqs_validation},
        {"recommendations", v.recommendations},
    };
}

void from_json(const nlohmann::json& j, PostureVerdict& v) {
    v.flow_id = j.value("flow_id", std::string{});
    v.sni = j.value("sni", std::string{});
    v.dst_ip = j.value("dst_ip", std::string{});
    v.dst_port = j.value("dst_port", uint16_t{0});
    v.posture_tier = j.value("posture_tier", std::string{});
    v.quantum_status = j.value("quantum_status", std::string{});
    v.harvest_now_decrypt_later = j.value("harvest_now_decrypt_later", std::string{});
    v.cnsa_2_0_compliant = j.value("cnsa_2_0_compliant", false);
    v.downgrade_detected = j.value("downgrade_detected", false);
    v.downgrade_reason = j.value("downgrade_reason", std::string{});
    v.negotiated_tls_version = j.value("negotiated_tls_version", std::string{});
    v.negotiated_cipher_suite = j.value("negotiated_cipher_suite", std::string{});
    if (j.contains("selected_group_id") && !j.at("selected_group_id").is_null()) {
        v.selected_group_id = j.at("selected_group_id").get<uint16_t>();
    } else {
        v.selected_group_id = std::nullopt;
    }
    v.selected_group_name = j.value("selected_group_name", std::string{});
    if (j.contains("oqs_validation")) {
        v.oqs_validation = j.at("oqs_validation").get<OqsValidationResult>();
    }
    v.recommendations = j.value("recommendations", std::vector<std::string>{});
}

void to_json(nlohmann::json& j, const BatchResponse& v) {
    j = nlohmann::json{
        {"batch_id", v.batch_id},
        {"worker_liboqs_version", v.worker_liboqs_version},
        {"avx2_accelerated", v.avx2_accelerated},
        {"processing_ms", v.processing_ms},
        {"verdicts", v.verdicts},
        {"cyclonedx_cbom", v.cyclonedx_cbom},
    };
}

void from_json(const nlohmann::json& j, BatchResponse& v) {
    v.batch_id = j.value("batch_id", std::string{});
    v.worker_liboqs_version = j.value("worker_liboqs_version", std::string{});
    v.avx2_accelerated = j.value("avx2_accelerated", false);
    v.processing_ms = j.value("processing_ms", 0.0);
    v.verdicts = j.value("verdicts", std::vector<PostureVerdict>{});
    if (j.contains("cyclonedx_cbom")) {
        v.cyclonedx_cbom = j.at("cyclonedx_cbom");
    }
}

}  // namespace pqc
