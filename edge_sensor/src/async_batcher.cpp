#include "edge/async_batcher.hpp"
#include "pqc/constants.hpp"
#include "pqc/gzip.hpp"

#include <curl/curl.h>
#include <sqlite3.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <iostream>
#include <limits>
#include <mutex>
#include <tuple>

namespace pqc::edge {
namespace {

std::once_flag g_curl_init_flag;

size_t curl_write_cb(char* ptr, size_t size, size_t nmemb, void* userdata) {
    auto* out = static_cast<std::string*>(userdata);
    if (size != 0 && nmemb > std::numeric_limits<size_t>::max() / size) {
        return 0;
    }
    const size_t total = size * nmemb;
    if (out->size() + total > pqc::kMaxBatchDecompressedBytes) {
        return 0;  // Abort transfer before unbounded memory growth on hostile responses.
    }
    out->append(ptr, total);
    return total;
}

}  // namespace

CurlTransportClient::CurlTransportClient(const EdgeConfig& cfg) : cfg_(cfg) {
    std::call_once(g_curl_init_flag, []() { curl_global_init(CURL_GLOBAL_DEFAULT); });
    curl_handle_ = curl_easy_init();
}

CurlTransportClient::~CurlTransportClient() {
    if (curl_handle_) {
        curl_easy_cleanup(static_cast<CURL*>(curl_handle_));
        curl_handle_ = nullptr;
    }
}

HttpResponse CurlTransportClient::post_batch(const std::string& url,
                                             const std::vector<uint8_t>& body,
                                             const std::map<std::string, std::string>& headers) {
    std::lock_guard<std::mutex> lk(curl_mu_);
    HttpResponse resp;
    CURL* curl = static_cast<CURL*>(curl_handle_);
    if (!curl) {
        resp.error = "CURL handle not initialized";
        return resp;
    }

    curl_easy_reset(curl);
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_POST, 1L);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.data());
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size()));
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, static_cast<long>(cfg_.request_timeout_ms));
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 5000L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp.body);
    curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_2TLS);

    if (!cfg_.ca_cert_path.empty()) {
        curl_easy_setopt(curl, CURLOPT_CAINFO, cfg_.ca_cert_path.c_str());
    }
    if (!cfg_.client_cert_path.empty()) {
        curl_easy_setopt(curl, CURLOPT_SSLCERT, cfg_.client_cert_path.c_str());
    }
    if (!cfg_.client_key_path.empty()) {
        curl_easy_setopt(curl, CURLOPT_SSLKEY, cfg_.client_key_path.c_str());
    }

    struct curl_slist* slist = nullptr;
    slist = curl_slist_append(slist, "Expect:");  // Prevent 1s Expect: 100-continue stalls on >1 KiB HTTP/1.1 POSTs
    for (const auto& [k, v] : headers) {
        std::string line = k + ": " + v;
        slist = curl_slist_append(slist, line.c_str());
    }
    if (slist) {
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, slist);
    }

    const CURLcode rc = curl_easy_perform(curl);
    if (rc != CURLE_OK) {
        resp.error = curl_easy_strerror(rc);
    } else {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &resp.status_code);
    }

    if (slist) {
        curl_slist_free_all(slist);
    }
    return resp;
}

AsyncBatcher::AsyncBatcher(EdgeConfig cfg,
                           std::shared_ptr<ITransportClient> transport,
                           VerdictCallback on_response)
    : cfg_(std::move(cfg)),
      transport_(std::move(transport)),
      on_response_(std::move(on_response)) {
    cfg_.batch_size = std::max<size_t>(1, cfg_.batch_size);
    cfg_.flush_interval_ms = std::max<uint32_t>(20u, cfg_.flush_interval_ms);
    init_spool_db();
}

AsyncBatcher::~AsyncBatcher() {
    stop();
    close_spool_db();
}

void AsyncBatcher::start() {
    if (worker_.joinable()) return;
    {
        std::lock_guard<std::mutex> lk(queue_mu_);
        stopping_ = false;
    }
    worker_ = std::jthread([this](std::stop_token st) { worker_loop(st); });
}

void AsyncBatcher::stop() {
    {
        std::lock_guard<std::mutex> lk(queue_mu_);
        stopping_ = true;
    }
    cv_.notify_all();
    if (worker_.joinable()) {
        worker_.request_stop();
        worker_.join();
    }
}

bool AsyncBatcher::enqueue(HandshakeArtifact artifact) {
    std::lock_guard<std::mutex> lk(queue_mu_);
    if (stopping_ || queue_.size() >= cfg_.max_queue_items) {
        ++dropped_;
        return false;
    }
    queue_.push_back(std::move(artifact));
    ++enqueued_;
    if (queue_.size() >= cfg_.batch_size) {
        cv_.notify_one();
    }
    return true;
}

BatcherMetrics AsyncBatcher::metrics() const {
    return BatcherMetrics{
        enqueued_.load(std::memory_order_relaxed),
        dropped_.load(std::memory_order_relaxed),
        batches_sent_.load(std::memory_order_relaxed),
        batches_spooled_.load(std::memory_order_relaxed),
        batches_replayed_.load(std::memory_order_relaxed),
        responses_received_.load(std::memory_order_relaxed),
    };
}

void AsyncBatcher::init_spool_db() {
    if (cfg_.spool_db_path.empty()) return;
    if (sqlite3_open(cfg_.spool_db_path.c_str(), &db_) != SQLITE_OK) {
        if (db_) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        return;
    }
    sqlite3_busy_timeout(db_, 2000);
    sqlite3_exec(db_, "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;", nullptr, nullptr, nullptr);
    const char* ddl =
        "CREATE TABLE IF NOT EXISTS pending_batches ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "batch_id TEXT NOT NULL, "
        "payload_json TEXT NOT NULL, "
        "created_at INTEGER NOT NULL);";
    sqlite3_exec(db_, ddl, nullptr, nullptr, nullptr);
}

void AsyncBatcher::close_spool_db() {
    std::lock_guard<std::mutex> lk(spool_mu_);
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

size_t AsyncBatcher::spooled_batch_count() const {
    std::lock_guard<std::mutex> lk(spool_mu_);
    if (!db_) return 0;
    sqlite3_stmt* stmt = nullptr;
    size_t count = 0;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM pending_batches;", -1, &stmt, nullptr) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            count = static_cast<size_t>(sqlite3_column_int64(stmt, 0));
        }
        sqlite3_finalize(stmt);
    }
    return count;
}

void AsyncBatcher::save_to_spool(const std::string& batch_id, const std::string& json_payload) {
    std::lock_guard<std::mutex> lk(spool_mu_);
    if (!db_) return;

    sqlite3_stmt* ins = nullptr;
    if (sqlite3_prepare_v2(
            db_,
            "INSERT INTO pending_batches (batch_id, payload_json, created_at) VALUES (?, ?, ?);",
            -1, &ins, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(ins, 1, batch_id.c_str(), static_cast<int>(batch_id.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(ins, 2, json_payload.c_str(), static_cast<int>(json_payload.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(ins, 3, static_cast<sqlite3_int64>(std::time(nullptr)));
        if (sqlite3_step(ins) == SQLITE_DONE) {
            ++batches_spooled_;
        }
        sqlite3_finalize(ins);
    }

    // Enforce bounded spool table size
    if (cfg_.max_spool_batches > 0) {
        std::string prune_sql =
            "DELETE FROM pending_batches WHERE id NOT IN ("
            "SELECT id FROM pending_batches ORDER BY id DESC LIMIT " +
            std::to_string(cfg_.max_spool_batches) + ");";
        sqlite3_exec(db_, prune_sql.c_str(), nullptr, nullptr, nullptr);
    }
}

void AsyncBatcher::drain_spool_step() {
    std::vector<std::tuple<int64_t, std::string, std::string>> rows;
    {
        std::lock_guard<std::mutex> lk(spool_mu_);
        if (!db_) return;
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(
                db_,
                "SELECT id, batch_id, payload_json FROM pending_batches ORDER BY id ASC LIMIT 4;",
                -1, &stmt, nullptr) == SQLITE_OK) {
            while (sqlite3_step(stmt) == SQLITE_ROW) {
                const int64_t id = sqlite3_column_int64(stmt, 0);
                const auto* bid = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 1));
                const auto* pl = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 2));
                if (bid && pl) {
                    rows.emplace_back(id, std::string(bid), std::string(pl));
                }
            }
            sqlite3_finalize(stmt);
        }
    }

    for (const auto& [row_id, batch_id, payload] : rows) {
        const SendOutcome outcome = send_raw_json(batch_id, payload);
        if (outcome == SendOutcome::RetrySpool) {
            break;
        }
        std::lock_guard<std::mutex> lk(spool_mu_);
        if (db_) {
            sqlite3_stmt* del = nullptr;
            if (sqlite3_prepare_v2(db_, "DELETE FROM pending_batches WHERE id = ?;", -1, &del, nullptr) == SQLITE_OK) {
                sqlite3_bind_int64(del, 1, row_id);
                if (sqlite3_step(del) == SQLITE_DONE && outcome == SendOutcome::Sent) {
                    ++batches_replayed_;
                }
                sqlite3_finalize(del);
            }
        }
    }
}

bool AsyncBatcher::try_refresh_iam_token() {
    if (!cfg_.iam_token_file.empty()) {
        std::ifstream ifs(cfg_.iam_token_file);
        std::string fresh;
        if (ifs && std::getline(ifs, fresh)) {
            while (!fresh.empty() && (fresh.back() == '\r' || fresh.back() == '\n' || fresh.back() == ' ')) {
                fresh.pop_back();
            }
            if (!fresh.empty() && fresh != cfg_.iam_identity_token) {
                cfg_.iam_identity_token = std::move(fresh);
                return true;
            }
        }
    }
    if (const char* env_tok = std::getenv("PQC_IAM_TOKEN")) {
        if (*env_tok != '\0' && cfg_.iam_identity_token != env_tok) {
            cfg_.iam_identity_token = env_tok;
            return true;
        }
    }
    return false;
}

SendOutcome AsyncBatcher::send_raw_json(const std::string& batch_id, const std::string& json_payload) {
    (void)batch_id;
    if (!transport_) return SendOutcome::RetrySpool;

    std::vector<uint8_t> body;
    std::map<std::string, std::string> headers;
    headers["Content-Type"] = "application/json";

    if (cfg_.enable_gzip) {
        auto gz = gzip_compress(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(json_payload.data()), json_payload.size()));
        if (!gz.has_value()) return SendOutcome::PermanentDrop;
        body = std::move(*gz);
        headers["Content-Encoding"] = "gzip";
    } else {
        body.assign(json_payload.begin(), json_payload.end());
    }

    auto apply_auth_header = [&]() {
        if (!cfg_.iam_identity_token.empty()) {
            headers["Authorization"] = "Bearer " + cfg_.iam_identity_token;
        } else if (!cfg_.bearer_token.empty()) {
            headers["Authorization"] = "Bearer " + cfg_.bearer_token;
        }
    };
    apply_auth_header();

    HttpResponse resp = transport_->post_batch(cfg_.cloud_endpoint, body, headers);
    if ((resp.status_code == 401 || resp.status_code == 403) && try_refresh_iam_token()) {
        apply_auth_header();
        resp = transport_->post_batch(cfg_.cloud_endpoint, body, headers);
    }

    if (resp.status_code >= 200 && resp.status_code < 300) {
        ++batches_sent_;
        if (!resp.body.empty()) {
            try {
                auto parsed = nlohmann::json::parse(resp.body).get<BatchResponse>();
                ++responses_received_;
                if (on_response_) {
                    on_response_(parsed);
                }
            } catch (const std::exception& e) {
                std::cerr << "[pqc_edge] BatchResponse parse error: " << e.what() << "\n";
            }
        }
        return SendOutcome::Sent;
    }
    std::cerr << "[pqc_edge] Batch POST failed: status=" << resp.status_code
              << " err=" << resp.error << "\n";
    if (resp.status_code == 400 || resp.status_code == 413 ||
        resp.status_code == 415 || resp.status_code == 422) {
        return SendOutcome::PermanentDrop;
    }
    return SendOutcome::RetrySpool;
}

bool AsyncBatcher::send_with_retries(const BatchRequest& req) {
    const std::string json_payload = pqc::safe_json_dump(nlohmann::json(req));
    if (cfg_.dry_run_local_only) {
        ++batches_sent_;
        return true;
    }

    for (uint32_t attempt = 0; attempt <= cfg_.max_retries; ++attempt) {
        const SendOutcome outcome = send_raw_json(req.batch_id, json_payload);
        if (outcome == SendOutcome::Sent) {
            drain_spool_step();
            return true;
        }
        if (outcome == SendOutcome::PermanentDrop) {
            return false;
        }
        if (attempt < cfg_.max_retries) {
            const uint32_t delay_ms = (100u << std::min(attempt, 5u)) +
                                      static_cast<uint32_t>((req.batch_id.size() * 17u) % 50u);
            std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms));
        }
    }

    save_to_spool(req.batch_id, json_payload);
    return false;
}

void AsyncBatcher::worker_loop(std::stop_token stoken) {
    const std::string boot_nonce = make_rfc4122_uuid_v4().substr(0, 8);
    const auto flush_wait = std::chrono::milliseconds(std::max<uint32_t>(cfg_.flush_interval_ms, 20u));
    while (!stoken.stop_requested()) {
        std::vector<HandshakeArtifact> batch;
        {
            std::unique_lock<std::mutex> lk(queue_mu_);
            cv_.wait_for(lk, flush_wait, [&]() {
                return stopping_ || queue_.size() >= cfg_.batch_size;
            });
            while (!queue_.empty() && batch.size() < cfg_.batch_size) {
                batch.push_back(std::move(queue_.front()));
                queue_.pop_front();
            }
            if (batch.empty() && stopping_) {
                break;
            }
        }

        if (!batch.empty()) {
            BatchRequest req;
            req.sensor_id = cfg_.sensor_id;
            req.batch_id = cfg_.sensor_id + "-" + boot_nonce + "-" + std::to_string(++batch_seq_);
            req.artifacts = std::move(batch);
            send_with_retries(req);
        }
    }

    while (true) {
        std::vector<HandshakeArtifact> tail;
        {
            std::lock_guard<std::mutex> lk(queue_mu_);
            while (!queue_.empty() && tail.size() < cfg_.batch_size) {
                tail.push_back(std::move(queue_.front()));
                queue_.pop_front();
            }
        }
        if (tail.empty()) break;
        BatchRequest req;
        req.sensor_id = cfg_.sensor_id;
        req.batch_id = cfg_.sensor_id + "-" + boot_nonce + "-" + std::to_string(++batch_seq_);
        req.artifacts = std::move(tail);
        send_with_retries(req);
    }
}

}  // namespace pqc::edge
