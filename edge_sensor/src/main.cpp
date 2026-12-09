#include "edge/async_batcher.hpp"
#include "edge/config.hpp"
#include "edge/pcap_reader.hpp"
#include "edge/tcp_reassembler.hpp"

#include <atomic>
#include <csignal>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <mutex>
#include <string>

namespace {

std::atomic<bool> g_stop_requested{false};

void handle_signal(int) {
    g_stop_requested.store(true, std::memory_order_relaxed);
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
        << "  --batch-size <n>        Batch flush size (default: 32)\n"
        << "  --flush-ms <ms>         Batch interval ms (default: 2000)\n"
        << "  --spool-db <path>       SQLite dead-letter spool path (default: spool.db)\n"
        << "  --output <verdicts.jsonl> Append Cloud Run verdicts JSONL\n"
        << "  --dry-run               Parse and batch locally without HTTP POST\n";
}

}  // namespace

int main(int argc, char** argv) {
    pqc::edge::EdgeConfig cfg;
    if (const char* ep = std::getenv("PQC_CLOUD_ENDPOINT")) cfg.cloud_endpoint = ep;
    if (const char* tok = std::getenv("PQC_BEARER_TOKEN")) cfg.bearer_token = tok;
    if (const char* iam = std::getenv("PQC_IAM_TOKEN")) cfg.iam_identity_token = iam;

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
        } else if (arg == "--batch-size") {
            cfg.batch_size = static_cast<size_t>(std::stoul(need_val("--batch-size")));
        } else if (arg == "--flush-ms") {
            cfg.flush_interval_ms = static_cast<uint32_t>(std::stoul(need_val("--flush-ms")));
        } else if (arg == "--spool-db") {
            cfg.spool_db_path = need_val("--spool-db");
        } else if (arg == "--output") {
            cfg.output_jsonl_path = need_val("--output");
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

    auto transport = std::make_shared<pqc::edge::CurlTransportClient>(cfg);
    pqc::edge::AsyncBatcher batcher(
        cfg, transport,
        [&](const pqc::BatchResponse& resp) {
            std::lock_guard<std::mutex> lk(out_mu);
            for (const auto& v : resp.verdicts) {
                std::string line = nlohmann::json(v).dump();
                if (out_file.is_open()) {
                    out_file << line << "\n";
                } else {
                    std::cout << line << "\n";
                }
            }
            if (out_file.is_open()) {
                out_file.flush();
            }
        });
    batcher.start();

    pqc::edge::TcpReassembler reassembler([&](pqc::HandshakeArtifact&& art) {
        if (cfg.dry_run_local_only) {
            std::lock_guard<std::mutex> lk(out_mu);
            std::string line = nlohmann::json(art).dump();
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
            g_stop_requested, err);
    }

    reassembler.flush_all();
    batcher.stop();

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
