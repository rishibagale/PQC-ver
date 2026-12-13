#pragma once

#include "pqc/wire_models.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace pqc::edge {

struct ParsedHandshakeMsg {
    uint8_t msg_type{};
    std::optional<ClientHelloMeta> client_hello;
    std::optional<ServerHelloMeta> server_hello;
    std::optional<CertificateMeta> certificate;
};

struct TlsStreamParseResult {
    size_t bytes_consumed{};
    bool saw_application_data{false};
    bool parse_error{false};
    bool saw_tls_record_header{false};
    std::vector<ParsedHandshakeMsg> messages;
};

// Parses as many complete TLS records as available from a reassembled TCP stream buffer.
// Performs zero cryptographic verification math.
TlsStreamParseResult parse_tls_stream(std::span<const uint8_t> stream_bytes);

// Pure ASN.1 DER X.509 metadata extractor (TBS bytes, signature OID, signature bytes, SPKI).
std::optional<CertificateMeta> parse_der_certificate_chain(
    const std::vector<std::vector<uint8_t>>& der_certs,
    std::string_view source = "TLS12_CLEARTEXT");

}  // namespace pqc::edge
