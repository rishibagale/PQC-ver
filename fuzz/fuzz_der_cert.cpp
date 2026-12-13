#include "edge/tls_parser.hpp"
#include "pqc/wire_models.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!data || size == 0 || size > 65536u) return 0;

    // Single DER certificate
    std::vector<std::vector<uint8_t>> single = {{data, data + size}};
    if (auto meta = pqc::edge::parse_der_certificate_chain(single, "TLS12_CLEARTEXT")) {
        (void)pqc::safe_json_dump(nlohmann::json(*meta));
    }

    // Two-cert chain split by leading selector byte
    if (size >= 4) {
        const size_t split = std::min<size_t>(size - 1u, static_cast<size_t>(data[0]) + 1u);
        std::vector<std::vector<uint8_t>> chain = {
            {data + 1u, data + split},
            {data + split, data + size},
        };
        if (auto meta = pqc::edge::parse_der_certificate_chain(chain, "ACTIVE_SNI_PROBE")) {
            (void)pqc::safe_json_dump(nlohmann::json(*meta));
        }
    }
    return 0;
}
