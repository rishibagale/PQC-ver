#include "edge/tcp_reassembler.hpp"
#include "edge/tls_parser.hpp"
#include "pqc/wire_models.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!data || size == 0 || size > 131072u) return 0;

    const std::span<const uint8_t> raw(data, size);

    // 1. Direct TLS stream record parser
    auto parsed = pqc::edge::parse_tls_stream(raw);
    for (const auto& msg : parsed.messages) {
        if (msg.client_hello) (void)pqc::safe_json_dump(nlohmann::json(*msg.client_hello));
        if (msg.server_hello) (void)pqc::safe_json_dump(nlohmann::json(*msg.server_hello));
        if (msg.certificate) (void)pqc::safe_json_dump(nlohmann::json(*msg.certificate));
    }

    // 2. TCP reassembler across multi-packet out-of-order and fragmented frames
    std::vector<pqc::HandshakeArtifact> emitted;
    pqc::edge::TcpReassembler reasm(
        [&](pqc::HandshakeArtifact&& art) {
            (void)pqc::safe_json_dump(nlohmann::json(art));
            emitted.push_back(std::move(art));
        },
        16u,
        1000000ULL);

    // Treat first byte as frame split selector (either raw link-layer or wrapped IPv4/TCP segments).
    reasm.ingest_packet({1000ULL, 1u, raw});

    size_t offset = 0;
    uint32_t seq_c = 1000u;
    uint32_t seq_s = 5000u;
    for (size_t seg = 0; seg < 6 && offset + 4 < size; ++seg) {
        const uint8_t ctrl = data[offset++];
        const size_t len_hint = static_cast<size_t>(data[offset++]) + 1u;
        const size_t chunk_len = std::min<size_t>(size - offset, len_hint);
        const bool from_client = (ctrl & 0x01u) == 0;
        const uint8_t tcp_flags = (ctrl & 0x02u) ? 0x02u : ((ctrl & 0x04u) ? 0x01u : 0x18u);

        std::vector<uint8_t> frame(54u + chunk_len, 0u);
        frame[12] = 0x08u;  // IPv4
        frame[14] = 0x45u;
        const uint16_t tot_len = static_cast<uint16_t>(40u + chunk_len);
        frame[16] = static_cast<uint8_t>(tot_len >> 8);
        frame[17] = static_cast<uint8_t>(tot_len & 0xFFu);
        frame[20] = (ctrl & 0x08u) ? 0x20u : 0x40u;  // Exercise MF fragment filter vs DF=1
        frame[23] = 6u;                              // TCP
        frame[26] = from_client ? 10u : 1u;
        frame[30] = from_client ? 1u : 10u;

        const uint16_t sp = from_client ? 41000u : 443u;
        const uint16_t dp = from_client ? 443u : 41000u;
        frame[34] = static_cast<uint8_t>(sp >> 8);
        frame[35] = static_cast<uint8_t>(sp & 0xFFu);
        frame[36] = static_cast<uint8_t>(dp >> 8);
        frame[37] = static_cast<uint8_t>(dp & 0xFFu);

        uint32_t& seq = from_client ? seq_c : seq_s;
        const uint32_t seg_seq = (ctrl & 0x10u) ? (seq + 10u) : seq;
        frame[38] = static_cast<uint8_t>((seg_seq >> 24) & 0xFFu);
        frame[39] = static_cast<uint8_t>((seg_seq >> 16) & 0xFFu);
        frame[40] = static_cast<uint8_t>((seg_seq >> 8) & 0xFFu);
        frame[41] = static_cast<uint8_t>(seg_seq & 0xFFu);
        frame[46] = 0x50u;
        frame[47] = tcp_flags;
        std::copy_n(data + offset, chunk_len, frame.begin() + 54);
        seq += static_cast<uint32_t>(chunk_len + ((tcp_flags & 0x02u) ? 1u : 0u));
        offset += chunk_len;

        reasm.ingest_packet({1000ULL + seg * 1000ULL, 1u, frame});
    }
    reasm.flush_all();
    return 0;
}
