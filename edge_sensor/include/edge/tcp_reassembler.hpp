#pragma once

#include "pqc/wire_models.hpp"

#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace pqc::edge {

struct PacketView {
    uint64_t timestamp_us{};
    uint32_t link_type{1};  // DLT_EN10MB=1, DLT_RAW=12/101, DLT_LINUX_SLL=113, DLT_LINUX_SLL2=276
    std::span<const uint8_t> frame;
};

struct FlowTuple {
    uint8_t af{4};
    std::array<uint8_t, 16> ip_lo{};
    std::array<uint8_t, 16> ip_hi{};
    uint16_t port_lo{};
    uint16_t port_hi{};

    bool operator==(const FlowTuple&) const noexcept = default;
};

struct FlowTupleHash {
    size_t operator()(const FlowTuple& key) const noexcept;
};

struct TcpSegmentSlot {
    uint32_t seq{};
    std::vector<uint8_t> data;
};

struct TcpDirectionBuffer {
    bool initialized{false};
    bool saw_syn{false};
    bool saw_tls_alignment{false};
    uint32_t initial_seq{};
    uint32_t next_seq{};
    std::vector<uint8_t> stream_bytes;
    // Small unsorted slot vector avoids per-segment RB-tree allocations and handles 32-bit seq wrap cleanly.
    std::vector<TcpSegmentSlot> ooo_segments;
    size_t buffered_ooo_bytes{};
    bool closed_or_done{false};
};

struct RetryEndpointKey {
    uint8_t af{4};
    uint16_t server_port{};
    std::array<uint8_t, 16> client_ip{};
    std::array<uint8_t, 16> server_ip{};

    bool operator==(const RetryEndpointKey&) const noexcept = default;
};

struct RetryEndpointKeyHash {
    size_t operator()(const RetryEndpointKey& key) const noexcept;
};

struct FlowContext {
    std::string flow_id;
    std::array<uint8_t, 16> client_ip_bytes{};
    std::array<uint8_t, 16> server_ip_bytes{};
    uint8_t af{4};
    std::string client_ip;
    uint16_t client_port{};
    std::string server_ip;
    uint16_t server_port{};
    uint64_t first_seen_us{};
    uint64_t last_seen_us{};

    TcpDirectionBuffer c2s;
    TcpDirectionBuffer s2c;

    std::optional<ClientHelloMeta> client_hello;
    std::optional<ServerHelloMeta> server_hello;
    std::optional<CertificateMeta> certificate;
    std::vector<uint16_t> hrr_selected_groups;
    bool direction_confirmed{false};
    bool had_hello_retry_request{false};
    bool hrr_dropped_pqc{false};
    bool emitted{false};
};

class TcpReassembler {
public:
    using ArtifactCallback = std::function<void(HandshakeArtifact&&)>;

    TcpReassembler(ArtifactCallback on_artifact,
                   size_t max_flows = 10000,
                   uint64_t flow_ttl_us = 15ULL * 1000ULL * 1000ULL);

    void ingest_packet(const PacketView& pkt);
    void flush_expired(uint64_t now_us);
    void flush_all();

    [[nodiscard]] size_t active_flow_count() const noexcept { return flows_.size(); }
    [[nodiscard]] uint64_t dropped_flows_count() const noexcept { return dropped_flows_; }

private:
    struct ParsedEndpoint {
        uint8_t af{4};
        std::array<uint8_t, 16> ip{};
        uint16_t port{};
    };

    static FlowTuple make_canonical_tuple(const ParsedEndpoint& a, const ParsedEndpoint& b);
    static std::string format_ip(uint8_t af, const std::array<uint8_t, 16>& bytes);

    void process_tcp_segment(const ParsedEndpoint& src, const ParsedEndpoint& dst,
                             uint32_t seq, uint8_t tcp_flags,
                             std::span<const uint8_t> payload, uint64_t ts_us);
    void append_tcp_bytes(TcpDirectionBuffer& dir, uint32_t seq,
                          std::span<const uint8_t> payload);
    void drain_ooo(TcpDirectionBuffer& dir);
    void parse_flow_tls(FlowContext& flow, bool from_client);
    void maybe_emit(FlowContext& flow, bool force);
    void reap_capacity(uint64_t now_us);

    ArtifactCallback on_artifact_;
    size_t max_flows_;
    uint64_t flow_ttl_us_;
    std::unordered_map<FlowTuple, FlowContext, FlowTupleHash> flows_;
    std::unordered_map<RetryEndpointKey, uint64_t, RetryEndpointKeyHash> recent_pqc_failures_;
    uint64_t dropped_flows_{0};
};

}  // namespace pqc::edge
