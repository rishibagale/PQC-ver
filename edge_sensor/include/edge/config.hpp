#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace pqc::edge {

struct EdgeConfig {
    std::string sensor_id{"edge-sensor-01"};
    std::string iface;
    std::string pcap_path;
    std::string bpf_filter{"tcp port 443"};
    std::string cloud_endpoint{"http://127.0.0.1:8080/v1/verify-batch"};
    std::string bearer_token;
    std::string iam_identity_token;
    std::string iam_token_file;
    std::string client_cert_path;
    std::string client_key_path;
    std::string ca_cert_path;
    std::string output_jsonl_path;
    std::string cbom_output_path;
    std::string spool_db_path{"spool.db"};
    size_t batch_size{32};
    uint32_t flush_interval_ms{2000};
    size_t max_queue_items{2048};
    size_t max_spool_batches{1000};
    uint32_t max_retries{4};
    uint32_t request_timeout_ms{15000};
    bool enable_gzip{true};
    bool dry_run_local_only{false};
};

}  // namespace pqc::edge
