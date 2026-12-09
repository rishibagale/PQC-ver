#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace pqc {

std::optional<std::vector<uint8_t>> gzip_compress(std::span<const uint8_t> input);
std::optional<std::vector<uint8_t>> gzip_decompress(std::span<const uint8_t> input,
                                                    size_t max_output_bytes);

}  // namespace pqc
