#pragma once

#include "edge/tcp_reassembler.hpp"

#include <atomic>
#include <functional>
#include <string>

namespace pqc::edge {

using PacketCallback = std::function<void(const PacketView&)>;
using IdleTickCallback = std::function<void(uint64_t now_us)>;

// Reads standard .pcap files (microsecond or nanosecond, little or big endian) with zero external libs.
bool read_offline_pcap(const std::string& pcap_path,
                       const PacketCallback& on_packet,
                       std::string& error_out);

// Captures live TCP/443 packets when compiled with PQC_HAS_LIBPCAP=1.
bool capture_live_interface(const std::string& iface,
                            const std::string& bpf_filter,
                            const PacketCallback& on_packet,
                            std::atomic<bool>& stop_flag,
                            std::string& error_out,
                            const IdleTickCallback& on_idle_tick = nullptr);

}  // namespace pqc::edge
