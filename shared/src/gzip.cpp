#include "pqc/gzip.hpp"

#include <zlib.h>

#include <array>

namespace pqc {

std::optional<std::vector<uint8_t>> gzip_compress(std::span<const uint8_t> input) {
    z_stream zs{};
    if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        return std::nullopt;
    }

    zs.next_in = reinterpret_cast<Bytef*>(const_cast<uint8_t*>(input.data()));
    zs.avail_in = static_cast<uInt>(input.size());

    std::vector<uint8_t> out;
    std::array<uint8_t, 16384> buf{};
    int ret = Z_OK;
    do {
        zs.next_out = buf.data();
        zs.avail_out = static_cast<uInt>(buf.size());
        ret = deflate(&zs, Z_FINISH);
        if (ret == Z_STREAM_ERROR) {
            deflateEnd(&zs);
            return std::nullopt;
        }
        const size_t produced = buf.size() - zs.avail_out;
        out.insert(out.end(), buf.begin(), buf.begin() + static_cast<ptrdiff_t>(produced));
    } while (zs.avail_out == 0);

    deflateEnd(&zs);
    if (ret != Z_STREAM_END) return std::nullopt;
    return out;
}

std::optional<std::vector<uint8_t>> gzip_decompress(std::span<const uint8_t> input,
                                                    size_t max_output_bytes) {
    if (input.empty()) return std::vector<uint8_t>{};

    z_stream zs{};
    if (inflateInit2(&zs, 15 + 32) != Z_OK) {
        return std::nullopt;
    }

    zs.next_in = reinterpret_cast<Bytef*>(const_cast<uint8_t*>(input.data()));
    zs.avail_in = static_cast<uInt>(input.size());

    std::vector<uint8_t> out;
    std::array<uint8_t, 16384> buf{};
    int ret = Z_OK;
    do {
        zs.next_out = buf.data();
        zs.avail_out = static_cast<uInt>(buf.size());
        ret = inflate(&zs, Z_NO_FLUSH);
        if (ret == Z_NEED_DICT || ret == Z_DATA_ERROR || ret == Z_MEM_ERROR || ret == Z_STREAM_ERROR) {
            inflateEnd(&zs);
            return std::nullopt;
        }
        const size_t produced = buf.size() - zs.avail_out;
        if (out.size() + produced > max_output_bytes) {
            inflateEnd(&zs);
            return std::nullopt;
        }
        out.insert(out.end(), buf.begin(), buf.begin() + static_cast<ptrdiff_t>(produced));
    } while (ret != Z_STREAM_END && zs.avail_out == 0);

    inflateEnd(&zs);
    if (ret != Z_STREAM_END) return std::nullopt;
    return out;
}

}  // namespace pqc
