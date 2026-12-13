#include "edge/pcap_reader.hpp"

#include <array>
#include <chrono>
#include <cstring>
#include <fstream>
#include <vector>

#ifdef PQC_HAS_LIBPCAP
#include <pcap/pcap.h>
#endif

namespace pqc::edge {
namespace {

uint32_t swap32(uint32_t v) {
    return ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8) |
           ((v & 0x00FF0000u) >> 8) | ((v & 0xFF000000u) >> 24);
}

#ifdef PQC_HAS_LIBPCAP
struct LiveDispatchCtx {
    const PacketCallback* callback;
    uint32_t link_type;
};

void pcap_packet_handler(u_char* user, const struct pcap_pkthdr* hdr, const u_char* bytes) {
    auto* ctx = reinterpret_cast<LiveDispatchCtx*>(user);
    if (!ctx || !ctx->callback || !bytes || hdr->caplen == 0) return;
    PacketView pv;
    pv.timestamp_us = static_cast<uint64_t>(hdr->ts.tv_sec) * 1000000ULL +
                      static_cast<uint64_t>(hdr->ts.tv_usec);
    pv.link_type = ctx->link_type;
    pv.frame = std::span<const uint8_t>(bytes, hdr->caplen);
    (*ctx->callback)(pv);
}
#endif

}  // namespace

bool read_offline_pcap(const std::string& pcap_path,
                       const PacketCallback& on_packet,
                       std::string& error_out) {
    std::ifstream ifs(pcap_path, std::ios::binary);
    if (!ifs) {
        error_out = "Unable to open PCAP file: " + pcap_path;
        return false;
    }

    std::array<uint8_t, 24> ghdr{};
    if (!ifs.read(reinterpret_cast<char*>(ghdr.data()), static_cast<std::streamsize>(ghdr.size()))) {
        error_out = "Truncated PCAP global header";
        return false;
    }

    uint32_t magic = 0;
    std::memcpy(&magic, ghdr.data(), 4);

    bool need_swap = false;
    bool ns_res = false;
    if (magic == 0xa1b2c3d4u) {
        need_swap = false;
        ns_res = false;
    } else if (magic == 0xd4c3b2a1u) {
        need_swap = true;
        ns_res = false;
    } else if (magic == 0xa1b23c4du) {
        need_swap = false;
        ns_res = true;
    } else if (magic == 0x4d3cb2a1u) {
        need_swap = true;
        ns_res = true;
    } else {
        error_out = "Unsupported PCAP magic header (convert pcapng via editcap -F pcap)";
        return false;
    }

    uint32_t network = 0;
    std::memcpy(&network, ghdr.data() + 20, 4);
    if (need_swap) network = swap32(network);

    std::vector<uint8_t> pkt_buf;
    std::array<uint8_t, 16> phdr{};
    while (ifs.read(reinterpret_cast<char*>(phdr.data()), static_cast<std::streamsize>(phdr.size()))) {
        uint32_t ts_sec = 0, ts_sub = 0, incl_len = 0, orig_len = 0;
        std::memcpy(&ts_sec, phdr.data() + 0, 4);
        std::memcpy(&ts_sub, phdr.data() + 4, 4);
        std::memcpy(&incl_len, phdr.data() + 8, 4);
        std::memcpy(&orig_len, phdr.data() + 12, 4);
        if (need_swap) {
            ts_sec = swap32(ts_sec);
            ts_sub = swap32(ts_sub);
            incl_len = swap32(incl_len);
            orig_len = swap32(orig_len);
        }
        (void)orig_len;
        if (incl_len > 262144u) {
            error_out = "PCAP packet length exceeds 256 KiB bound";
            return false;
        }
        pkt_buf.resize(incl_len);
        if (incl_len > 0 &&
            !ifs.read(reinterpret_cast<char*>(pkt_buf.data()), static_cast<std::streamsize>(incl_len))) {
            break;
        }
        PacketView pv;
        pv.timestamp_us = static_cast<uint64_t>(ts_sec) * 1000000ULL +
                          (ns_res ? (ts_sub / 1000ULL) : static_cast<uint64_t>(ts_sub));
        pv.link_type = network;
        pv.frame = std::span<const uint8_t>(pkt_buf);
        if (on_packet) on_packet(pv);
    }

    return true;
}

bool capture_live_interface(const std::string& iface,
                            const std::string& bpf_filter,
                            const PacketCallback& on_packet,
                            std::atomic<bool>& stop_flag,
                            std::string& error_out,
                            const IdleTickCallback& on_idle_tick) {
#ifdef PQC_HAS_LIBPCAP
    char errbuf[PCAP_ERRBUF_SIZE]{};
    pcap_t* handle = pcap_open_live(iface.c_str(), 65535, 1, 200, errbuf);
    if (!handle) {
        error_out = std::string("pcap_open_live failed: ") + errbuf;
        return false;
    }

    struct bpf_program fp{};
    if (!bpf_filter.empty()) {
        if (pcap_compile(handle, &fp, bpf_filter.c_str(), 1, PCAP_NETMASK_UNKNOWN) != 0) {
            error_out = std::string("pcap_compile failed: ") + pcap_geterr(handle);
            pcap_close(handle);
            return false;
        }
        if (pcap_setfilter(handle, &fp) != 0) {
            error_out = std::string("pcap_setfilter failed: ") + pcap_geterr(handle);
            pcap_freecode(&fp);
            pcap_close(handle);
            return false;
        }
        pcap_freecode(&fp);
    }

    LiveDispatchCtx ctx{&on_packet, static_cast<uint32_t>(pcap_datalink(handle))};
    auto last_tick = std::chrono::steady_clock::now();
    while (!stop_flag.load(std::memory_order_relaxed)) {
        const int rc = pcap_dispatch(handle, 64, pcap_packet_handler, reinterpret_cast<u_char*>(&ctx));
        if (rc == -1) {
            error_out = std::string("pcap_dispatch error: ") + pcap_geterr(handle);
            pcap_close(handle);
            return false;
        }
        const auto now_steady = std::chrono::steady_clock::now();
        if (on_idle_tick && (rc == 0 || now_steady - last_tick >= std::chrono::milliseconds(500))) {
            last_tick = now_steady;
            const auto now_us = static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::microseconds>(
                    std::chrono::system_clock::now().time_since_epoch())
                    .count());
            on_idle_tick(now_us);
        }
    }
    pcap_close(handle);
    return true;
#else
    (void)iface;
    (void)bpf_filter;
    (void)on_packet;
    (void)stop_flag;
    (void)on_idle_tick;
    error_out = "Live capture unavailable: binary built without PQC_ENABLE_LIBPCAP=ON (use --pcap for offline mode)";
    return false;
#endif
}

}  // namespace pqc::edge
