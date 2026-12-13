#include "edge/tcp_reassembler.hpp"
#include "edge/tls_parser.hpp"
#include "pqc/constants.hpp"
#include "pqc/wire_cursor.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <limits>
#include <tuple>
#include <utility>

namespace pqc::edge {
namespace {

constexpr size_t kMaxOooSegmentsPerDir = 64;

uint64_t splitmix64(uint64_t x) noexcept {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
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
    if (auto spec = lookup_named_group(group_id)) {
        return spec->category == NamedGroupCategory::Hybrid ||
               spec->category == NamedGroupCategory::PostQuantum;
    }
    return false;
}

bool client_offered_pqc(const ClientHelloMeta& ch) {
    return std::any_of(ch.supported_groups.begin(), ch.supported_groups.end(), group_is_pqc_or_hybrid) ||
           std::any_of(ch.key_shares.begin(), ch.key_shares.end(),
                       [](const KeyShareEntry& ks) { return group_is_pqc_or_hybrid(ks.group_id); });
}

void release_flow_buffers(FlowContext& flow) {
    std::vector<uint8_t>().swap(flow.c2s.stream_bytes);
    std::vector<TcpSegmentSlot>().swap(flow.c2s.ooo_segments);
    flow.c2s.buffered_ooo_bytes = 0;

    std::vector<uint8_t>().swap(flow.s2c.stream_bytes);
    std::vector<TcpSegmentSlot>().swap(flow.s2c.ooo_segments);
    flow.s2c.buffered_ooo_bytes = 0;

    flow.client_hello.reset();
    flow.server_hello.reset();
    flow.certificate.reset();
}

bool detect_tls_initiator(uint16_t src_port, uint16_t dst_port,
                          uint8_t tcp_flags, std::span<const uint8_t> payload,
                          bool& direction_confirmed_out) {
    const bool syn = (tcp_flags & 0x02u) != 0;
    const bool ack = (tcp_flags & 0x10u) != 0;
    if (syn && !ack) {
        direction_confirmed_out = true;
        return true;
    }
    if (syn && ack) {
        direction_confirmed_out = true;
        return false;
    }

    if (payload.size() >= 6 && payload[0] == kTlsContentHandshake) {
        const uint8_t hs_type = payload[5];
        if (hs_type == kTlsHandshakeClientHello) {
            direction_confirmed_out = true;
            return true;
        }
        if (hs_type == kTlsHandshakeServerHello || hs_type == kTlsHandshakeCertificate) {
            direction_confirmed_out = true;
            return false;
        }
    }

    direction_confirmed_out = false;
    if (dst_port == 443 && src_port != 443) return true;
    if (src_port == 443 && dst_port != 443) return false;
    return true;
}

bool unwrap_link_layer(uint32_t link_type, WireCursor& cur, uint16_t& ethertype_out) {
    if (link_type == 1) {  // DLT_EN10MB
        if (!cur.skip(12)) return false;
        auto et = cur.be16();
        if (!et) return false;
        ethertype_out = *et;
    } else if (link_type == 113) {  // DLT_LINUX_SLL (16B)
        if (!cur.skip(14)) return false;
        auto et = cur.be16();
        if (!et) return false;
        ethertype_out = *et;
    } else if (link_type == 276) {  // DLT_LINUX_SLL2 (20B: protocol at [0..1])
        auto et = cur.be16();
        if (!et || !cur.skip(18)) return false;
        ethertype_out = *et;
    } else if (link_type == 101 || link_type == 12) {  // DLT_RAW
        if (cur.empty()) return false;
        const uint8_t ver = (cur.tail()[0] >> 4) & 0x0Fu;
        ethertype_out = (ver == 6) ? 0x86DDu : 0x0800u;
        return true;
    } else {
        return false;
    }

    for (int hops = 0; hops < 2 && (ethertype_out == 0x8100u || ethertype_out == 0x88A8u); ++hops) {
        if (!cur.skip(2)) return false;
        auto inner = cur.be16();
        if (!inner) return false;
        ethertype_out = *inner;
    }
    return true;
}

}  // namespace

size_t FlowTupleHash::operator()(const FlowTuple& k) const noexcept {
    uint64_t h = splitmix64(static_cast<uint64_t>(k.af) |
                            (static_cast<uint64_t>(k.port_lo) << 8) |
                            (static_cast<uint64_t>(k.port_hi) << 24));
    const size_t words = (k.af == 6) ? 2u : 1u;
    for (size_t w = 0; w < words; ++w) {
        uint64_t a = 0;
        uint64_t b = 0;
        std::memcpy(&a, k.ip_lo.data() + w * 8, 8);
        std::memcpy(&b, k.ip_hi.data() + w * 8, 8);
        h ^= splitmix64(a + 0x517cc1b727220a95ULL * (w + 1));
        h = splitmix64(h ^ b);
    }
    return static_cast<size_t>(h);
}

size_t RetryEndpointKeyHash::operator()(const RetryEndpointKey& k) const noexcept {
    uint64_t h = splitmix64(static_cast<uint64_t>(k.af) | (static_cast<uint64_t>(k.server_port) << 8));
    const size_t words = (k.af == 6) ? 2u : 1u;
    for (size_t w = 0; w < words; ++w) {
        uint64_t a = 0;
        uint64_t b = 0;
        std::memcpy(&a, k.client_ip.data() + w * 8, 8);
        std::memcpy(&b, k.server_ip.data() + w * 8, 8);
        h ^= splitmix64(a + 0x9e3779b97f4a7c15ULL * (w + 1));
        h = splitmix64(h ^ b);
    }
    return static_cast<size_t>(h);
}

TcpReassembler::TcpReassembler(ArtifactCallback on_artifact,
                               size_t max_flows,
                               uint64_t flow_ttl_us)
    : on_artifact_(std::move(on_artifact)),
      max_flows_(max_flows),
      flow_ttl_us_(flow_ttl_us) {}

FlowTuple TcpReassembler::make_canonical_tuple(const ParsedEndpoint& a, const ParsedEndpoint& b) {
    FlowTuple t;
    t.af = a.af;
    const bool a_first = std::tie(a.ip, a.port) <= std::tie(b.ip, b.port);
    const auto& lo = a_first ? a : b;
    const auto& hi = a_first ? b : a;
    t.ip_lo = lo.ip;
    t.port_lo = lo.port;
    t.ip_hi = hi.ip;
    t.port_hi = hi.port;
    return t;
}

std::string TcpReassembler::format_ip(uint8_t af, const std::array<uint8_t, 16>& p) {
    char buf[64];
    if (af == 4) {
        std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
    } else {
        auto w = [&](size_t idx) -> unsigned {
            return (static_cast<unsigned>(p[idx]) << 8) | p[idx + 1];
        };
        std::snprintf(buf, sizeof(buf), "%x:%x:%x:%x:%x:%x:%x:%x",
                      w(0), w(2), w(4), w(6), w(8), w(10), w(12), w(14));
    }
    return std::string(buf);
}

void TcpReassembler::ingest_packet(const PacketView& pkt) {
    WireCursor frame_cur(pkt.frame);
    uint16_t ethertype = 0;
    if (!unwrap_link_layer(pkt.link_type, frame_cur, ethertype)) return;

    const auto ip_span = frame_cur.tail();

    ParsedEndpoint src{};
    ParsedEndpoint dst{};
    std::span<const uint8_t> tcp_packet;

    if (ethertype == 0x0800u) {
        if (ip_span.size() < 20) return;
        const uint8_t v_ihl = ip_span[0];
        if (((v_ihl >> 4) & 0x0Fu) != 4) return;
        const size_t ihl = static_cast<size_t>(v_ihl & 0x0Fu) * 4u;
        const uint16_t total_len = static_cast<uint16_t>((uint16_t(ip_span[2]) << 8) | ip_span[3]);
        if (ihl < 20 || total_len < ihl || total_len > ip_span.size()) return;
        if (ip_span[9] != 6) return;
        // Skip IPv4 fragments (MF flag 0x20 or 13-bit fragment offset != 0) rather than misparsing body as TCP.
        if ((ip_span[6] & 0x3Fu) != 0 || ip_span[7] != 0) return;

        src.af = dst.af = 4;
        std::memcpy(src.ip.data(), ip_span.data() + 12, 4);
        std::memcpy(dst.ip.data(), ip_span.data() + 16, 4);
        tcp_packet = ip_span.subspan(ihl, total_len - ihl);
    } else if (ethertype == 0x86DDu) {
        if (ip_span.size() < 40) return;
        if (((ip_span[0] >> 4) & 0x0Fu) != 6) return;
        const uint16_t payload_len = static_cast<uint16_t>((uint16_t(ip_span[4]) << 8) | ip_span[5]);
        if (40u + payload_len > ip_span.size()) return;

        src.af = dst.af = 6;
        std::memcpy(src.ip.data(), ip_span.data() + 8, 16);
        std::memcpy(dst.ip.data(), ip_span.data() + 24, 16);

        uint8_t next_hdr = ip_span[6];
        size_t off = 40;
        const size_t ip_end = 40u + payload_len;
        for (int ext = 0; ext < 4 && (next_hdr == 0 || next_hdr == 43 || next_hdr == 60); ++ext) {
            if (off + 2 > ip_end) return;
            next_hdr = ip_span[off];
            const size_t ext_len = (static_cast<size_t>(ip_span[off + 1]) + 1u) * 8u;
            if (off + ext_len > ip_end) return;
            off += ext_len;
        }
        if (next_hdr != 6) return;
        tcp_packet = ip_span.subspan(off, ip_end - off);
    } else {
        return;
    }

    WireCursor l4_cur(tcp_packet);
    auto sp = l4_cur.be16();
    auto dp = l4_cur.be16();
    auto seq = l4_cur.be32();
    if (!sp || !dp || !seq || !l4_cur.skip(4)) return;
    auto doff_byte = l4_cur.u8();
    auto flags_byte = l4_cur.u8();
    if (!doff_byte || !flags_byte) return;

    const size_t data_off = static_cast<size_t>((*doff_byte >> 4) & 0x0Fu) * 4u;
    if (data_off < 20 || data_off > tcp_packet.size()) return;

    src.port = *sp;
    dst.port = *dp;
    process_tcp_segment(src, dst, *seq, *flags_byte, tcp_packet.subspan(data_off), pkt.timestamp_us);
}

void TcpReassembler::reap_capacity(uint64_t now_us) {
    flush_expired(now_us);
    if (flows_.size() < max_flows_) return;

    for (auto it = flows_.begin(); it != flows_.end() && flows_.size() >= max_flows_;) {
        if (it->second.emitted) {
            it = flows_.erase(it);
        } else {
            ++it;
        }
    }
    while (flows_.size() >= max_flows_ && !flows_.empty()) {
        auto oldest = flows_.begin();
        for (auto it = flows_.begin(); it != flows_.end(); ++it) {
            if (it->second.last_seen_us < oldest->second.last_seen_us) {
                oldest = it;
            }
        }
        if (!oldest->second.emitted) {
            maybe_emit(oldest->second, true);
        }
        flows_.erase(oldest);
    }
}

void TcpReassembler::process_tcp_segment(const ParsedEndpoint& src, const ParsedEndpoint& dst,
                                         uint32_t seq, uint8_t tcp_flags,
                                         std::span<const uint8_t> payload, uint64_t ts_us) {
    const FlowTuple key = make_canonical_tuple(src, dst);
    auto it = flows_.find(key);
    if (it == flows_.end()) {
        if (flows_.size() >= max_flows_) {
            reap_capacity(ts_us);
        }
        if (flows_.size() >= max_flows_) {
            ++dropped_flows_;
            return;
        }
        bool dir_confirmed = false;
        const bool src_client = detect_tls_initiator(src.port, dst.port, tcp_flags, payload, dir_confirmed);
        const ParsedEndpoint& cli = src_client ? src : dst;
        const ParsedEndpoint& srv = src_client ? dst : src;

        FlowContext ctx;
        ctx.af = cli.af;
        ctx.client_ip_bytes = cli.ip;
        ctx.server_ip_bytes = srv.ip;
        ctx.client_ip = format_ip(cli.af, cli.ip);
        ctx.client_port = cli.port;
        ctx.server_ip = format_ip(srv.af, srv.ip);
        ctx.server_port = srv.port;
        ctx.direction_confirmed = dir_confirmed;
        ctx.first_seen_us = ts_us;
        ctx.last_seen_us = ts_us;
        ctx.flow_id = format_ip(key.af, key.ip_lo) + ":" + std::to_string(key.port_lo) + "<->" +
                      format_ip(key.af, key.ip_hi) + ":" + std::to_string(key.port_hi) + "@" +
                      std::to_string(ts_us);
        it = flows_.emplace(key, std::move(ctx)).first;
    }

    FlowContext& flow = it->second;
    flow.last_seen_us = ts_us;

    if (flow.emitted) {
        if ((tcp_flags & 0x02u) && !(tcp_flags & 0x10u)) {
            flows_.erase(it);
            process_tcp_segment(src, dst, seq, tcp_flags, payload, ts_us);
        }
        return;
    }

    const bool from_client = (src.port == flow.client_port && src.ip == flow.client_ip_bytes);
    TcpDirectionBuffer& dir = from_client ? flow.c2s : flow.s2c;

    if (!dir.initialized) {
        if (tcp_flags & 0x02u) {
            dir.next_seq = seq + 1u;
            dir.initial_seq = dir.next_seq;
            dir.saw_syn = true;
            dir.initialized = true;
        } else if (!payload.empty()) {
            dir.next_seq = seq;
            dir.initial_seq = seq;
            dir.saw_syn = false;
            dir.initialized = true;
        }
    } else if ((tcp_flags & 0x02u) && !dir.saw_syn && !dir.saw_tls_alignment) {
        dir.saw_syn = true;
        dir.initial_seq = seq + 1u;
        dir.next_seq = dir.initial_seq;
        dir.stream_bytes.clear();
        drain_ooo(dir);
    }

    if (!payload.empty() && !dir.closed_or_done) {
        append_tcp_bytes(dir, seq, payload);
        parse_flow_tls(flow, from_client);
    }

    if ((tcp_flags & 0x01u) || (tcp_flags & 0x04u)) {
        dir.closed_or_done = true;
        maybe_emit(flow, true);
    }
}

void TcpReassembler::drain_ooo(TcpDirectionBuffer& dir) {
    while (!dir.ooo_segments.empty() && dir.stream_bytes.size() < kMaxTlsHandshakeBytes) {
        // Select queued segment closest at or behind next_seq under 32-bit modular arithmetic.
        auto best = dir.ooo_segments.end();
        int32_t best_diff = std::numeric_limits<int32_t>::max();
        for (auto it = dir.ooo_segments.begin(); it != dir.ooo_segments.end(); ++it) {
            const int32_t d = static_cast<int32_t>(it->seq - dir.next_seq);
            if (d <= 0 && d < best_diff) {
                best_diff = d;
                best = it;
            }
        }
        if (best == dir.ooo_segments.end()) break;

        const uint32_t overlap = static_cast<uint32_t>(-best_diff);
        if (overlap < best->data.size()) {
            const size_t avail = best->data.size() - overlap;
            const size_t copy_n = std::min(kMaxTlsHandshakeBytes - dir.stream_bytes.size(), avail);
            dir.stream_bytes.insert(
                dir.stream_bytes.end(),
                best->data.begin() + static_cast<ptrdiff_t>(overlap),
                best->data.begin() + static_cast<ptrdiff_t>(overlap + copy_n));
            dir.next_seq += static_cast<uint32_t>(copy_n);
        }
        dir.buffered_ooo_bytes -= best->data.size();
        dir.ooo_segments.erase(best);
    }
}

void TcpReassembler::append_tcp_bytes(TcpDirectionBuffer& dir, uint32_t seq,
                                      std::span<const uint8_t> payload) {
    if (dir.stream_bytes.size() >= kMaxTlsHandshakeBytes) {
        dir.closed_or_done = true;
        return;
    }

    if (!dir.saw_syn && !dir.saw_tls_alignment && !payload.empty()) {
        const int32_t pre_diff = static_cast<int32_t>(seq - dir.initial_seq);
        if (pre_diff < 0) {
            const uint32_t gap_before = static_cast<uint32_t>(-pre_diff);
            if (gap_before <= kMaxTlsHandshakeBytes &&
                dir.buffered_ooo_bytes + dir.stream_bytes.size() + payload.size() <= kMaxTlsHandshakeBytes) {
                if (!dir.stream_bytes.empty() && dir.ooo_segments.size() < kMaxOooSegmentsPerDir) {
                    dir.buffered_ooo_bytes += dir.stream_bytes.size();
                    dir.ooo_segments.push_back(TcpSegmentSlot{dir.initial_seq, std::move(dir.stream_bytes)});
                    dir.stream_bytes.clear();
                }
                const size_t copy_n = std::min(kMaxTlsHandshakeBytes, payload.size());
                dir.stream_bytes.assign(payload.begin(), payload.begin() + static_cast<ptrdiff_t>(copy_n));
                dir.initial_seq = seq;
                dir.next_seq = seq + static_cast<uint32_t>(copy_n);
                drain_ooo(dir);
                return;
            }
        }
    }

    const int32_t diff = static_cast<int32_t>(seq - dir.next_seq);
    if (diff <= 0) {
        const uint32_t overlap = static_cast<uint32_t>(-diff);
        if (overlap >= payload.size()) return;
        auto fresh = payload.subspan(overlap);
        const size_t copy_n = std::min(kMaxTlsHandshakeBytes - dir.stream_bytes.size(), fresh.size());
        dir.stream_bytes.insert(dir.stream_bytes.end(), fresh.begin(),
                                fresh.begin() + static_cast<ptrdiff_t>(copy_n));
        dir.next_seq += static_cast<uint32_t>(copy_n);
        drain_ooo(dir);
    } else if (dir.ooo_segments.size() < kMaxOooSegmentsPerDir &&
               dir.buffered_ooo_bytes + payload.size() <= kMaxTlsHandshakeBytes) {
        const bool dup = std::any_of(dir.ooo_segments.begin(), dir.ooo_segments.end(),
                                     [seq](const TcpSegmentSlot& s) { return s.seq == seq; });
        if (!dup) {
            dir.buffered_ooo_bytes += payload.size();
            dir.ooo_segments.push_back(TcpSegmentSlot{seq, {payload.begin(), payload.end()}});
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
    if (parsed.saw_tls_record_header || parsed.bytes_consumed > 0 || !parsed.messages.empty()) {
        dir.saw_tls_alignment = true;
    }
    const bool allow_midstream_wait =
        (!dir.saw_syn && !dir.saw_tls_alignment && dir.stream_bytes.size() < kMaxTlsHandshakeBytes);
    if (parsed.saw_application_data || (parsed.parse_error && !allow_midstream_wait)) {
        dir.closed_or_done = true;
    }

    auto swap_flow_direction = [&]() {
        std::swap(flow.client_ip_bytes, flow.server_ip_bytes);
        std::swap(flow.client_ip, flow.server_ip);
        std::swap(flow.client_port, flow.server_port);
        std::swap(flow.c2s, flow.s2c);
    };

    for (auto& msg : parsed.messages) {
        if (msg.client_hello.has_value()) {
            if (!flow.direction_confirmed) {
                if (!from_client) {
                    swap_flow_direction();
                    from_client = true;
                }
                flow.direction_confirmed = true;
            }
            flow.client_hello = std::move(msg.client_hello);
        }
        if (msg.server_hello.has_value()) {
            if (!flow.direction_confirmed) {
                if (from_client) {
                    swap_flow_direction();
                    from_client = false;
                }
                flow.direction_confirmed = true;
            }
            if (msg.server_hello->is_hello_retry_request) {
                flow.had_hello_retry_request = true;
                if (msg.server_hello->selected_group.has_value()) {
                    flow.hrr_selected_groups.push_back(*msg.server_hello->selected_group);
                }
            } else {
                flow.server_hello = std::move(msg.server_hello);
            }
        }
        if (msg.certificate.has_value()) {
            if (!flow.direction_confirmed) {
                if (from_client) {
                    swap_flow_direction();
                    from_client = false;
                }
                flow.direction_confirmed = true;
            }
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
        if (ver == kTlsVersion13 || flow.certificate.has_value() || flow.s2c.closed_or_done) {
            ready = true;
        }
    }
    if (!ready) return;

    const bool ch_pqc = client_offered_pqc(*flow.client_hello);
    if (flow.had_hello_retry_request && ch_pqc) {
        for (uint16_t hrr_g : flow.hrr_selected_groups) {
            if (!group_is_pqc_or_hybrid(hrr_g)) {
                flow.hrr_dropped_pqc = true;
                break;
            }
        }
    }

    HandshakeArtifact art;
    art.flow_id = flow.flow_id;
    art.timestamp_utc = format_utc_timestamp(flow.first_seen_us);
    art.src_ip = flow.client_ip;
    art.src_port = flow.client_port;
    art.dst_ip = flow.server_ip;
    art.dst_port = flow.server_port;
    art.client_hello = std::move(*flow.client_hello);
    art.server_hello = std::move(flow.server_hello);
    if (flow.certificate.has_value()) {
        art.certificate = std::move(*flow.certificate);
    } else if (art.server_hello.has_value()) {
        const uint16_t ver = art.server_hello->negotiated_version.value_or(art.server_hello->legacy_version);
        art.certificate.source = (ver == kTlsVersion13) ? "ENCRYPTED_TLS13" : "UNOBSERVED";
    }
    art.had_hello_retry_request = flow.had_hello_retry_request;
    art.hrr_dropped_pqc = flow.hrr_dropped_pqc;

    const RetryEndpointKey rkey{flow.af, flow.server_port, flow.client_ip_bytes, flow.server_ip_bytes};
    constexpr uint64_t kRetryWindowUs = 5ULL * 1000ULL * 1000ULL;
    if (!art.server_hello.has_value() && ch_pqc) {
        if (recent_pqc_failures_.size() >= 4096u) {
            for (auto it = recent_pqc_failures_.begin(); it != recent_pqc_failures_.end();) {
                if (flow.last_seen_us >= it->second &&
                    (flow.last_seen_us - it->second) > kRetryWindowUs) {
                    it = recent_pqc_failures_.erase(it);
                } else {
                    ++it;
                }
            }
            if (recent_pqc_failures_.size() >= 4096u) {
                recent_pqc_failures_.erase(recent_pqc_failures_.begin());
            }
        }
        recent_pqc_failures_[rkey] = flow.last_seen_us;
    } else if (!ch_pqc) {
        if (auto rit = recent_pqc_failures_.find(rkey); rit != recent_pqc_failures_.end()) {
            if (flow.first_seen_us >= rit->second &&
                (flow.first_seen_us - rit->second) <= kRetryWindowUs) {
                art.pqc_retry_fallback = true;
            }
            recent_pqc_failures_.erase(rit);
        }
    }

    flow.emitted = true;
    flow.c2s.closed_or_done = true;
    flow.s2c.closed_or_done = true;
    release_flow_buffers(flow);

    if (on_artifact_) {
        on_artifact_(std::move(art));
    }
}

void TcpReassembler::flush_expired(uint64_t now_us) {
    for (auto it = flows_.begin(); it != flows_.end();) {
        const uint64_t age = (now_us >= it->second.last_seen_us)
                                 ? (now_us - it->second.last_seen_us)
                                 : 0;
        if (age >= flow_ttl_us_) {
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
