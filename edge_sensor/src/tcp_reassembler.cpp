#include "edge/tcp_reassembler.hpp"
#include "edge/tls_parser.hpp"
#include "pqc/constants.hpp"

#include <algorithm>
#include <cstdio>
#include <ctime>

namespace pqc::edge {
namespace {

uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((uint16_t(p[0]) << 8) | p[1]);
}

uint32_t read_be32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

std::string format_ipv4(const uint8_t* p) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
    return std::string(buf);
}

std::string format_ipv6(const uint8_t* p) {
    char buf[64];
    std::snprintf(buf, sizeof(buf),
                  "%x:%x:%x:%x:%x:%x:%x:%x",
                  read_be16(p), read_be16(p + 2), read_be16(p + 4), read_be16(p + 6),
                  read_be16(p + 8), read_be16(p + 10), read_be16(p + 12), read_be16(p + 14));
    return std::string(buf);
}

std::string format_utc_timestamp(uint64_t ts_us) {
    std::time_t sec = static_cast<std::time_t>(ts_us / 1000000ULL);
    if (sec == 0) {
        sec = std::time(nullptr);
    }
    std::tm tm_utc{};
#ifdef _WIN32
    gmtime_s(&tm_utc, &sec);
#else
    gmtime_r(&sec, &tm_utc);
#endif
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
    return std::string(buf);
}

bool group_is_pqc_or_hybrid(uint16_t group_id) {
    auto spec = lookup_named_group(group_id);
    if (!spec.has_value()) return false;
    return spec->category == NamedGroupCategory::Hybrid ||
           spec->category == NamedGroupCategory::PostQuantum;
}

bool client_offered_pqc(const ClientHelloMeta& ch) {
    for (uint16_t g : ch.supported_groups) {
        if (group_is_pqc_or_hybrid(g)) return true;
    }
    for (const auto& ks : ch.key_shares) {
        if (group_is_pqc_or_hybrid(ks.group_id)) return true;
    }
    return false;
}

}  // namespace

TcpReassembler::TcpReassembler(ArtifactCallback on_artifact,
                               size_t max_flows,
                               uint64_t flow_ttl_us)
    : on_artifact_(std::move(on_artifact)),
      max_flows_(max_flows),
      flow_ttl_us_(flow_ttl_us) {}

std::string TcpReassembler::make_canonical_key(std::string_view ip_a, uint16_t port_a,
                                               std::string_view ip_b, uint16_t port_b,
                                               bool& a_is_first) {
    if (ip_a < ip_b || (ip_a == ip_b && port_a <= port_b)) {
        a_is_first = true;
        return std::string(ip_a) + ":" + std::to_string(port_a) + "<->" +
               std::string(ip_b) + ":" + std::to_string(port_b);
    }
    a_is_first = false;
    return std::string(ip_b) + ":" + std::to_string(port_b) + "<->" +
           std::string(ip_a) + ":" + std::to_string(port_a);
}

void TcpReassembler::ingest_packet(const PacketView& pkt) {
    auto s = pkt.frame;
    size_t l3_offset = 0;
    uint16_t ethertype = 0;

    if (pkt.link_type == 1) {  // DLT_EN10MB
        if (s.size() < 14) return;
        ethertype = read_be16(s.data() + 12);
        l3_offset = 14;
        for (int vlan_hops = 0; vlan_hops < 2 && (ethertype == 0x8100 || ethertype == 0x88A8); ++vlan_hops) {
            if (l3_offset + 4 > s.size()) return;
            ethertype = read_be16(s.data() + l3_offset + 2);
            l3_offset += 4;
        }
    } else if (pkt.link_type == 113) {  // DLT_LINUX_SLL
        if (s.size() < 16) return;
        ethertype = read_be16(s.data() + 14);
        l3_offset = 16;
    } else if (pkt.link_type == 101 || pkt.link_type == 12) {  // DLT_RAW
        if (s.empty()) return;
        const uint8_t ver = (s[0] >> 4) & 0x0Fu;
        ethertype = (ver == 6) ? 0x86DD : 0x0800;
        l3_offset = 0;
    } else {
        return;
    }

    std::string src_ip;
    std::string dst_ip;
    size_t l4_offset = 0;
    size_t ip_end = s.size();

    if (ethertype == 0x0800) {  // IPv4
        if (l3_offset + 20 > s.size()) return;
        const uint8_t* ip = s.data() + l3_offset;
        if (((ip[0] >> 4) & 0x0Fu) != 4) return;
        const size_t ihl = static_cast<size_t>(ip[0] & 0x0Fu) * 4u;
        const uint16_t total_len = read_be16(ip + 2);
        if (ihl < 20 || total_len < ihl || l3_offset + total_len > s.size()) return;
        if (ip[9] != 6) return;  // Not TCP
        src_ip = format_ipv4(ip + 12);
        dst_ip = format_ipv4(ip + 16);
        l4_offset = l3_offset + ihl;
        ip_end = l3_offset + total_len;
    } else if (ethertype == 0x86DD) {  // IPv6
        if (l3_offset + 40 > s.size()) return;
        const uint8_t* ip6 = s.data() + l3_offset;
        if (((ip6[0] >> 4) & 0x0Fu) != 6) return;
        const uint16_t payload_len = read_be16(ip6 + 4);
        if (l3_offset + 40 + payload_len > s.size()) return;
        src_ip = format_ipv6(ip6 + 8);
        dst_ip = format_ipv6(ip6 + 24);
        ip_end = l3_offset + 40 + payload_len;
        uint8_t next_hdr = ip6[6];
        l4_offset = l3_offset + 40;
        for (int ext = 0; ext < 4 && (next_hdr == 0 || next_hdr == 43 || next_hdr == 60); ++ext) {
            if (l4_offset + 2 > ip_end) return;
            next_hdr = s[l4_offset];
            const size_t ext_len = (static_cast<size_t>(s[l4_offset + 1]) + 1u) * 8u;
            if (l4_offset + ext_len > ip_end) return;
            l4_offset += ext_len;
        }
        if (next_hdr != 6) return;
    } else {
        return;
    }

    if (l4_offset + 20 > ip_end) return;
    const uint8_t* tcp = s.data() + l4_offset;
    const uint16_t src_port = read_be16(tcp);
    const uint16_t dst_port = read_be16(tcp + 2);
    const uint32_t seq = read_be32(tcp + 4);
    const size_t data_off = static_cast<size_t>((tcp[12] >> 4) & 0x0Fu) * 4u;
    const uint8_t tcp_flags = tcp[13];
    if (data_off < 20 || l4_offset + data_off > ip_end) return;

    auto payload = s.subspan(l4_offset + data_off, ip_end - (l4_offset + data_off));
    process_tcp_segment(src_ip, src_port, dst_ip, dst_port, seq, tcp_flags, payload, pkt.timestamp_us);
}

void TcpReassembler::process_tcp_segment(std::string_view src_ip, uint16_t src_port,
                                         std::string_view dst_ip, uint16_t dst_port,
                                         uint32_t seq, uint8_t tcp_flags,
                                         std::span<const uint8_t> payload, uint64_t ts_us) {
    bool a_is_first = true;
    const std::string key = make_canonical_key(src_ip, src_port, dst_ip, dst_port, a_is_first);

    auto it = flows_.find(key);
    if (it == flows_.end()) {
        if (flows_.size() >= max_flows_) {
            flush_expired(ts_us);
        }
        if (flows_.size() >= max_flows_) {
            ++dropped_flows_;
            return;
        }
        FlowContext ctx;
        ctx.flow_id = key + "@" + std::to_string(ts_us);
        ctx.first_seen_us = ts_us;
        ctx.last_seen_us = ts_us;
        // Assume initiator if SYN without ACK, or dst_port == 443
        const bool is_syn_only = (tcp_flags & 0x02u) && !(tcp_flags & 0x10u);
        if (is_syn_only || dst_port == 443 || (!payload.empty() && payload[0] == kTlsContentHandshake && src_port != 443)) {
            ctx.client_ip = std::string(src_ip);
            ctx.client_port = src_port;
            ctx.server_ip = std::string(dst_ip);
            ctx.server_port = dst_port;
        } else {
            ctx.client_ip = std::string(dst_ip);
            ctx.client_port = dst_port;
            ctx.server_ip = std::string(src_ip);
            ctx.server_port = src_port;
        }
        it = flows_.emplace(key, std::move(ctx)).first;
    }

    FlowContext& flow = it->second;
    flow.last_seen_us = ts_us;

    if (flow.emitted) {
        if ((tcp_flags & 0x02u) && !(tcp_flags & 0x10u)) {
            // Port reuse: reset flow context for new connection
            flows_.erase(it);
            process_tcp_segment(src_ip, src_port, dst_ip, dst_port, seq, tcp_flags, payload, ts_us);
        }
        return;
    }

    const bool from_client = (src_ip == flow.client_ip && src_port == flow.client_port);
    TcpDirectionBuffer& dir = from_client ? flow.c2s : flow.s2c;

    if (!dir.initialized) {
        if (tcp_flags & 0x02u) {  // SYN consumes 1 seq number
            dir.next_seq = seq + 1u;
            dir.initialized = true;
        } else if (!payload.empty()) {
            dir.next_seq = seq;
            dir.initialized = true;
        }
    }

    if (!payload.empty() && !dir.closed_or_done) {
        append_tcp_bytes(dir, seq, payload);
        parse_flow_tls(flow, from_client);
    }

    if ((tcp_flags & 0x01u) || (tcp_flags & 0x04u)) {  // FIN or RST
        dir.closed_or_done = true;
        maybe_emit(flow, true);
    }
}

void TcpReassembler::append_tcp_bytes(TcpDirectionBuffer& dir, uint32_t seq,
                                      std::span<const uint8_t> payload) {
    if (dir.stream_bytes.size() >= kMaxTlsHandshakeBytes) {
        dir.closed_or_done = true;
        return;
    }

    const int32_t diff = static_cast<int32_t>(seq - dir.next_seq);
    if (diff <= 0) {
        const uint32_t overlap = static_cast<uint32_t>(-diff);
        if (overlap >= payload.size()) return;  // Duplicate / retransmission
        auto fresh = payload.subspan(overlap);
        const size_t room = kMaxTlsHandshakeBytes - dir.stream_bytes.size();
        const size_t to_copy = std::min(room, fresh.size());
        dir.stream_bytes.insert(dir.stream_bytes.end(), fresh.begin(),
                                fresh.begin() + static_cast<ptrdiff_t>(to_copy));
        dir.next_seq += static_cast<uint32_t>(to_copy);

        // Drain contiguous out-of-order buffered segments
        while (!dir.ooo_segments.empty()) {
            auto first = dir.ooo_segments.begin();
            const int32_t ooo_diff = static_cast<int32_t>(first->first - dir.next_seq);
            if (ooo_diff > 0) break;

            const uint32_t ooo_overlap = static_cast<uint32_t>(-ooo_diff);
            if (ooo_overlap < first->second.size()) {
                const size_t avail = first->second.size() - ooo_overlap;
                const size_t r = kMaxTlsHandshakeBytes - dir.stream_bytes.size();
                const size_t copy_n = std::min(r, avail);
                dir.stream_bytes.insert(
                    dir.stream_bytes.end(),
                    first->second.begin() + static_cast<ptrdiff_t>(ooo_overlap),
                    first->second.begin() + static_cast<ptrdiff_t>(ooo_overlap + copy_n));
                dir.next_seq += static_cast<uint32_t>(copy_n);
            }
            dir.buffered_ooo_bytes -= first->second.size();
            dir.ooo_segments.erase(first);
        }
    } else {
        if (dir.buffered_ooo_bytes + payload.size() <= kMaxTlsHandshakeBytes) {
            auto [it, inserted] = dir.ooo_segments.emplace(
                seq, std::vector<uint8_t>(payload.begin(), payload.end()));
            if (inserted) {
                dir.buffered_ooo_bytes += payload.size();
            }
        }
    }
}

void TcpReassembler::parse_flow_tls(FlowContext& flow, bool from_client) {
    TcpDirectionBuffer& dir = from_client ? flow.c2s : flow.s2c;
    if (dir.stream_bytes.empty()) return;

    auto parsed = parse_tls_stream(dir.stream_bytes);
    if (parsed.bytes_consumed > 0) {
        dir.stream_bytes.erase(
            dir.stream_bytes.begin(),
            dir.stream_bytes.begin() + static_cast<ptrdiff_t>(parsed.bytes_consumed));
    }
    if (parsed.saw_application_data || parsed.parse_error) {
        dir.closed_or_done = true;
    }

    for (auto& msg : parsed.messages) {
        if (msg.client_hello.has_value()) {
            flow.client_hello = std::move(msg.client_hello);
        }
        if (msg.server_hello.has_value()) {
            if (msg.server_hello->is_hello_retry_request) {
                flow.had_hello_retry_request = true;
                if (flow.client_hello.has_value() && client_offered_pqc(*flow.client_hello) &&
                    msg.server_hello->selected_group.has_value() &&
                    !group_is_pqc_or_hybrid(*msg.server_hello->selected_group)) {
                    flow.hrr_dropped_pqc = true;
                }
            } else {
                flow.server_hello = std::move(msg.server_hello);
            }
        }
        if (msg.certificate.has_value()) {
            flow.certificate = std::move(msg.certificate);
        }
    }

    maybe_emit(flow, false);
}

void TcpReassembler::maybe_emit(FlowContext& flow, bool force) {
    if (flow.emitted || !flow.client_hello.has_value()) return;

    bool ready = force;
    if (!ready && flow.server_hello.has_value()) {
        const uint16_t ver = flow.server_hello->negotiated_version.value_or(flow.server_hello->legacy_version);
        if (ver == kTlsVersion13) {
            // TLS 1.3 Certificate is encrypted; emit immediately upon ServerHello
            ready = true;
        } else if (flow.certificate.has_value() || flow.s2c.closed_or_done) {
            // TLS 1.2 or older: emit once cleartext Certificate arrives or stream advances
            ready = true;
        }
    }
    if (!ready) return;

    HandshakeArtifact art;
    art.flow_id = flow.flow_id;
    art.timestamp_utc = format_utc_timestamp(flow.first_seen_us);
    art.src_ip = flow.client_ip;
    art.src_port = flow.client_port;
    art.dst_ip = flow.server_ip;
    art.dst_port = flow.server_port;
    art.client_hello = *flow.client_hello;
    art.server_hello = flow.server_hello;
    if (flow.certificate.has_value()) {
        art.certificate = *flow.certificate;
    } else if (flow.server_hello.has_value()) {
        const uint16_t ver = flow.server_hello->negotiated_version.value_or(flow.server_hello->legacy_version);
        art.certificate.source = (ver == kTlsVersion13) ? "ENCRYPTED_TLS13" : "UNOBSERVED";
    }
    art.had_hello_retry_request = flow.had_hello_retry_request;
    art.hrr_dropped_pqc = flow.hrr_dropped_pqc;

    flow.emitted = true;
    flow.c2s.closed_or_done = true;
    flow.s2c.closed_or_done = true;
    if (on_artifact_) {
        on_artifact_(std::move(art));
    }
}

void TcpReassembler::flush_expired(uint64_t now_us) {
    for (auto it = flows_.begin(); it != flows_.end();) {
        const uint64_t age = (now_us >= it->second.last_seen_us)
                                 ? (now_us - it->second.last_seen_us)
                                 : 0;
        if (it->second.emitted || age >= flow_ttl_us_) {
            if (!it->second.emitted) {
                maybe_emit(it->second, true);
            }
            it = flows_.erase(it);
        } else {
            ++it;
        }
    }
}

void TcpReassembler::flush_all() {
    for (auto& [_, flow] : flows_) {
        if (!flow.emitted) {
            maybe_emit(flow, true);
        }
    }
    flows_.clear();
}

}  // namespace pqc::edge
