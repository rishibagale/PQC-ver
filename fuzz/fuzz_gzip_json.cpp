#include "pqc/constants.hpp"
#include "pqc/gzip.hpp"
#include "pqc/wire_models.hpp"

#include <nlohmann/json.hpp>

#include <cstddef>
#include <cstdint>
#include <exception>
#include <span>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!data || size == 0 || size > 262144u) return 0;

    const std::span<const uint8_t> raw(data, size);

    // 1. Bounded gzip decompression (must reject bombs > kMaxBatchDecompressedBytes)
    if (auto inflated = pqc::gzip_decompress(raw, pqc::kMaxBatchDecompressedBytes)) {
        try {
            auto j = nlohmann::json::parse(inflated->begin(), inflated->end(), nullptr, false);
            if (!j.is_discarded() && j.is_object()) {
                auto req = j.get<pqc::BatchRequest>();
                (void)pqc::safe_json_dump(nlohmann::json(req));
            }
        } catch (const std::exception&) {
        }
    }

    // 2. Direct JSON BatchRequest / HandshakeArtifact parsing
    try {
        auto j = nlohmann::json::parse(reinterpret_cast<const char*>(data),
                                       reinterpret_cast<const char*>(data) + size,
                                       nullptr, false);
        if (!j.is_discarded() && j.is_object()) {
            auto req = j.get<pqc::BatchRequest>();
            (void)pqc::safe_json_dump(nlohmann::json(req));
        }
    } catch (const std::exception&) {
    }
    return 0;
}
