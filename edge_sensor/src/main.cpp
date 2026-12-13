#include "edge/async_batcher.hpp"
#include "edge/config.hpp"
#include "edge/pcap_reader.hpp"
#include "edge/tcp_reassembler.hpp"

#include <atomic>
#include <charconv>
#include <csignal>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_set>

namespace {

std::atomic<bool> g_stop_requested{false};

void handle_signal(int) {
    g_stop_requested.store(true, std::memory_order_relaxed);
}

uint32_t parse_positive_u32(std::string_view val, uint32_t min_val, const char* flag) {
    uint32_t parsed = 0;
    const char* begin = val.data();
    const char* end = begin + val.size();
    auto [ptr, ec] = std::from_chars(begin, end, parsed);
    if (ec != std::errc{} || ptr != end || parsed < min_val) {
        std::cerr << "Invalid value for " << flag << ": '" << val
                  << "' (must be an integer >= " << min_val << ")\n";
        std::exit(2);
    }
    return parsed;
}

void print_usage() {
    std::cout
        << "pqc_edge — Zero-Crypto Passive PQC TLS Edge Sensor\n"
        << "Usage:\n"
        << "  pqc_edge --pcap <file.pcap> [options]\n"
        << "  pqc_edge --iface <eth0> [options]\n\n"
        << "Options:\n"
        << "  --sensor-id <id>        Sensor identifier (default: edge-sensor-01)\n"
        << "  --bpf <filter>          BPF capture filter (default: tcp port 443)\n"
        << "  --endpoint <url>        Cloud Run /v1/verify-batch URL\n"
        << "  --token <bearer>        Bearer / IAM Identity Token\n"
        << "  --iam-token-file <path> File holding refreshable Cloud Run IAM token\n"
        << "  --batch-size <n>        Batch flush size >= 1 (default: 32)\n"
        << "  --flush-ms <ms>         Batch interval ms >= 20 (default: 2000)\n"
        << "  --spool-db <path>       SQLite dead-letter spool path (default: spool.db)\n"
        << "  --output <verdicts.jsonl> Append Cloud Run verdicts JSONL\n"
        << "  --cbom-out <cbom.json>  Write aggregated CycloneDX 1.6 CBOM JSON\n"
        << "  --dry-run               Parse and batch locally without HTTP POST\n";
}

}  // namespace

int main(int argc, char** argv) {
    pqc::edge::EdgeConfig cfg;
    if (const char* ep = std::getenv("PQC_CLOUD_ENDPOINT")) cfg.cloud_endpoint = ep;
    if (const char* tok = std::getenv("PQC_BEARER_TOKEN")) cfg.bearer_token = tok;
    if (const char* iam = std::getenv("PQC_IAM_TOKEN")) cfg.iam_identity_token = iam;
    if (const char* iam_f = std::getenv("PQC_IAM_TOKEN_FILE")) cfg.iam_token_file = iam_f;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        auto need_val = [&](const char* flag) -> std::string {
            if (i + 1 >= argc) {
                std::cerr << "Missing value for " << flag << "\n";
                std::exit(2);
            }
            return argv[++i];
        };
        if (arg == "--help" || arg == "-h") {
            print_usage();
            return 0;
        } else if (arg == "--pcap") {
            cfg.pcap_path = need_val("--pcap");
        } else if (arg == "--iface") {
            cfg.iface = need_val("--iface");
        } else if (arg == "--sensor-id") {
            cfg.sensor_id = need_val("--sensor-id");
        } else if (arg == "--bpf") {
            cfg.bpf_filter = need_val("--bpf");
        } else if (arg == "--endpoint") {
            cfg.cloud_endpoint = need_val("--endpoint");
        } else if (arg == "--token") {
            cfg.bearer_token = need_val("--token");
        } else if (arg == "--iam-token-file") {
            cfg.iam_token_file = need_val("--iam-token-file");
        } else if (arg == "--batch-size") {
            cfg.batch_size = static_cast<size_t>(parse_positive_u32(need_val("--batch-size"), 1u, "--batch-size"));
        } else if (arg == "--flush-ms") {
            cfg.flush_interval_ms = parse_positive_u32(need_val("--flush-ms"), 20u, "--flush-ms");
        } else if (arg == "--spool-db") {
            cfg.spool_db_path = need_val("--spool-db");
        } else if (arg == "--output") {
            cfg.output_jsonl_path = need_val("--output");
        } else if (arg == "--cbom-out") {
            cfg.cbom_output_path = need_val("--cbom-out");
        } else if (arg == "--dry-run") {
            cfg.dry_run_local_only = true;
        } else {
            std::cerr << "Unknown argument: " << arg << "\n";
            print_usage();
            return 2;
        }
    }

    if (cfg.pcap_path.empty() && cfg.iface.empty()) {
        std::cerr << "Must specify either --pcap <file> or --iface <nic>\n";
        print_usage();
        return 2;
    }

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    std::mutex out_mu;
    std::ofstream out_file;
    if (!cfg.output_jsonl_path.empty()) {
        out_file.open(cfg.output_jsonl_path, std::ios::app);
    }
    nlohmann::json merged_cbom;
    std::unordered_set<std::string> seen_comp_refs;
    std::unordered_set<std::string> seen_dep_refs;

    auto transport = std::make_shared<pqc::edge::CurlTransportClient>(cfg);
    pqc::edge::AsyncBatcher batcher(
        cfg, transport,
        [&](const pqc::BatchResponse& resp) {
            std::lock_guard<std::mutex> lk(out_mu);
            for (const auto& v : resp.verdicts) {
                std::string line = pqc::safe_json_dump(nlohmann::json(v));
                if (out_file.is_open()) {
                    out_file << line << "\n";
                } else {
                    std::cout << line << "\n";
                }
            }
            if (out_file.is_open()) {
                out_file.flush();
            }
            if (!cfg.cbom_output_path.empty() && resp.cyclonedx_cbom.is_object() &&
                !resp.cyclonedx_cbom.empty()) {
                if (merged_cbom.is_null()) {
                    merged_cbom = resp.cyclonedx_cbom;
                    merged_cbom["components"] = nlohmann::json::array();
                    merged_cbom["dependencies"] = nlohmann::json::array();
                }
                auto merge_unique = [&](const char* key, const char* ref_field,
                                        std::unordered_set<std::string>& seen) {
                    if (!resp.cyclonedx_cbom.contains(key) || !resp.cyclonedx_cbom[key].is_array()) {
                        return;
                    }
                    if (!merged_cbom.contains(key) || !merged_cbom[key].is_array()) {
                        merged_cbom[key] = nlohmann::json::array();
                    }
                    for (const auto& item : resp.cyclonedx_cbom[key]) {
                        const std::string ref = item.is_object() ? item.value(ref_field, std::string{}) : std::string{};
                        if (ref.empty() || seen.insert(ref).second) {
                            merged_cbom[key].push_back(item);
                        }
                    }
                };
                merge_unique("components", "bom-ref", seen_comp_refs);
                merge_unique("dependencies", "ref", seen_dep_refs);
            }
        });
    batcher.start();

    pqc::edge::TcpReassembler reassembler([&](pqc::HandshakeArtifact&& art) {
        if (cfg.dry_run_local_only) {
            std::lock_guard<std::mutex> lk(out_mu);
            std::string line = pqc::safe_json_dump(nlohmann::json(art));
            if (out_file.is_open()) {
                out_file << line << "\n";
            } else {
                std::cout << line << "\n";
            }
        }
        batcher.enqueue(std::move(art));
    });

    std::string err;
    bool ok = false;
    if (!cfg.pcap_path.empty()) {
        ok = pqc::edge::read_offline_pcap(
            cfg.pcap_path,
            [&](const pqc::edge::PacketView& pv) { reassembler.ingest_packet(pv); },
            err);
    } else {
        ok = pqc::edge::capture_live_interface(
            cfg.iface, cfg.bpf_filter,
            [&](const pqc::edge::PacketView& pv) { reassembler.ingest_packet(pv); },
            g_stop_requested, err,
            [&](uint64_t now_us) { reassembler.flush_expired(now_us); });
    }

    reassembler.flush_all();
    batcher.stop();

    if (!cfg.cbom_output_path.empty() && merged_cbom.is_object()) {
        std::ofstream cbom_file(cfg.cbom_output_path, std::ios::trunc);
        if (cbom_file.is_open()) {
            cbom_file << merged_cbom.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
        }
    }

    if (!ok) {
        std::cerr << "Capture error: " << err << "\n";
        return 1;
    }

    const auto m = batcher.metrics();
    std::cerr << "Done: enqueued=" << m.enqueued
              << " dropped=" << m.dropped_queue_full
              << " batches_sent=" << m.batches_sent
              << " spooled=" << m.batches_spooled
              << " replayed=" << m.batches_replayed
              << " responses=" << m.responses_received << "\n";
    return 0;
}
