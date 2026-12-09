#pragma once

#include "pqc/wire_models.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace pqc::edge {

struct PacketView {
    uint64_t timestamp_us{};
    uint32_t link_type{1};  // DLT_EN10MB = 1, DLT_RAW = 101/12, DLT_LINUX_SLL = 113
    std::span<const uint8_t> frame;
};

struct TcpDirectionBuffer {
    bool initialized{false};
    uint32_t next_seq{};
    std::vector<uint8_t> stream_bytes;
    std::map<uint32_t, std::vector<uint8_t>> ooo_segments;
    size_t buffered_ooo_bytes{};
    bool closed_or_done{false};
};

struct FlowContext {
    std::string flow_id;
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

    size_t active_flow_count() const { return flows_.size(); }
    uint64_t dropped_flows_count() const { return dropped_flows_; }

private:
    static std::string make_canonical_key(std::string_view ip_a, uint16_t port_a,
                                          std::string_view ip_b, uint16_t port_b,
                                          bool& a_is_first);
    void process_tcp_segment(std::string_view src_ip, uint16_t src_port,
                             std::string_view dst_ip, uint16_t dst_port,
                             uint32_t seq, uint8_t tcp_flags,
                             std::span<const uint8_t> payload, uint64_t ts_us);
    void append_tcp_bytes(TcpDirectionBuffer& dir, uint32_t seq,
                          std::span<const uint8_t> payload);
    void parse_flow_tls(FlowContext& flow, bool from_client);
    void maybe_emit(FlowContext& flow, bool force);

    ArtifactCallback on_artifact_;
    size_t max_flows_;
    uint64_t flow_ttl_us_;
    std::unordered_map<std::string, FlowContext> flows_;
    uint64_t dropped_flows_{0};
};

}  // namespace pqc::edge
