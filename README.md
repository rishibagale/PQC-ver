<div align="center">

<img src="docs/assets/hero-banner.jpg" alt="PQC Readiness Network Scanner Hero Banner" width="100%" />

# PQC Readiness Network Scanner

**Lightweight C++20 Zero-Crypto Edge Probe + Cloud AVX2 `liboqs` Post-Quantum Cryptographic Verification Worker**

[![PQC Scanner CI](https://github.com/rishibagale/PQC-ver/actions/workflows/ci.yml/badge.svg)](https://github.com/rishibagale/PQC-ver/actions/workflows/ci.yml)
![C++20](https://img.shields.io/badge/C%2B%2B-20%20Strict%20Warnings-00599C?logo=cplusplus&logoColor=white)
![liboqs](https://img.shields.io/badge/liboqs-0.16.0%20AVX2-10B981)
![Standards](https://img.shields.io/badge/NIST-FIPS%20203%20%7C%20204%20%7C%20RFC%2010024-6366F1)
![CBOM](https://img.shields.io/badge/CycloneDX-1.6%20CBOM-06B6D4)
![Sanitizers](https://img.shields.io/badge/Sanitizers-ASan%20%2B%20UBSan%20%2B%20LSan-22C55E)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue)](LICENSE)

[Why PQC Scanner](#why-this-scanner-exists--real-world-utility) ·
[Interactive Architecture](#interactive-system-structure) ·
[Quick Start](#quick-start--how-to-use-it) ·
[Posture Tiers](#posture-classification--protocol-coverage) ·
[CLI & API](#cli-api--configuration-reference) ·
[Deployment & CI](#continuous-verification--cloud-deployment) ·
[Troubleshooting](#troubleshooting--engineering-notes) ·
[License](#license)

</div>

---

## What Is This Project?

**PQC Readiness Network Scanner** is a split-plane **C++20** security telemetry system that passively inspects network **TLS 1.0–1.3** handshakes to evaluate **Post-Quantum Cryptography (PQC)** readiness across live interfaces or `.pcap` captures—without terminating TLS, decrypting traffic, installing server agents, or running lattice cryptography on resource-constrained edge hardware.

It splits inspection into two decoupled planes:

1. **Edge Sensor (`edge_sensor` -> `pqc_edge`)**: A **zero-crypto** passive C++20 probe (`libpcap` live NIC capture or built-in offline `.pcap` parser). It performs bounded 4-tuple TCP stream reassembly for multi-packet `>1,400 B` hybrid PQC `ClientHello`s (including mid-stream out-of-order recovery and IPv4/IPv6 fragment filtering), extracts sanitized UTF-8 TLS extensions and X.509 DER metadata (`T61String`, `BMPString`, `UTF8String`), compresses batches with `gzip`, and ships them asynchronously with a bounded SQLite dead-letter spool (`400`/`415` poison-pill drop + `401` IAM token refresh + `5xx` spool replay). **`pqc_edge` links zero `liboqs` or OpenSSL libraries** (enforced automatically in CI).
2. **Cloud Verification Worker (`cloud_worker` -> `pqc_worker`)**: A multi-threaded C++20 microservice compiled against **Open Quantum Safe `liboqs 0.16.0`** (`OQS_DIST_BUILD=ON`, `OQS_USE_AVX2_INSTRUCTIONS=ON`) and **OpenSSL `Crypto`**. It enforces FIPS 203 `ByteDecode_12` modulus verification (`coeff < 3329`), validates classical & hybrid ECDH public keys (`X25519`/`X448` RFC 7748 small-order rejection and `P-256`/`P-384`/`P-521` curve checks), verifies `ServerHello` key-share presence, runs optional `OQS_KEM_encaps` (`PQC_ENABLE_KEM_ENCAPS=1`) and `OQS_SIG_verify` for ML-DSA certificates, classifies every flow into 10 actionable posture tiers, and emits schema-validated **CycloneDX 1.6 Cryptographic Bill of Materials (CBOM)** telemetry.

---

## Why This Scanner Exists & Real-World Utility

Organizations migrating toward **NIST FIPS 203 (ML-KEM)**, **NIST FIPS 204 (ML-DSA)**, **NIST IR 8547**, and **NSA CNSA 2.0** face four hard operational problems that simple firewall rules or TLS extension grepping cannot solve:

| Operational Challenge | Why Naive Scanners Fail | How PQC Readiness Scanner Solves It |
| :--- | :--- | :--- |
| **Harvest-Now, Decrypt-Later (HNDL)** | Adversaries capture classical ECDHE/RSA TLS sessions today to decrypt later; endpoint owners often don't know which external APIs still negotiate classical-only key exchange. | Passively audits **all** bidirectional TLS flows (`443` or custom BPF filters) across subnets and labels exact HNDL exposure (`yes` / `no` / `unknown`). |
| **Fragmented `>1,400 B` Handshakes** | Hybrid `X25519MLKEM768` adds `1,216 B` client `key_share` payloads, pushing `ClientHello`s past 1500-byte Ethernet MTU and splitting TLS extensions across multiple TCP segments. | `TcpReassembler` performs bounded, out-of-order-capable 4-tuple stream reassembly (`64 KiB` / flow cap) before parsing TLS records. |
| **Constrained Edge Hardware** | Embedded routers, network TAPs, Raspberry Pis, or legacy edge VMs cannot spare CPU/RAM or deploy AVX2 lattice libraries safely in packet-capture loops. | Strictly isolates heavy polynomial math and `liboqs` execution inside the **Cloud Worker**, keeping `pqc_edge` lightweight with zero crypto dependencies. |
| **Middlebox Stripping & Draft Drift** | Corporate proxies and stale CDNs silently downgrade TLS 1.3 or keep obsolete `X25519Kyber768Draft00` (`0x6399`), breaking interoperability or leaving traffic exposed. | Detects RFC 8446 `DOWNGRD\x01`/`\x00` sentinels, `HelloRetryRequest` PQC-to-classical fallbacks, deprecated `0x6399` drafts, and malformed FIPS 203 keys via real `liboqs` encapsulation checks. |

### High-Impact Use Cases

- **Enterprise PQC Shadow-Discovery**: Tap mirror/SPAN traffic or replay gateway `.pcap` captures to inventory every TLS service communicating across cloud egress without touching production TLS certificates.
- **Compliance Auditing (NIST IR 8547 & CNSA 2.0)**: Continuously export **CycloneDX 1.6 CBOM** components and JSONL verdicts for security dashboards, CI/CD release gates, and automated AI remediation plans (`tools/gemini_advisor.py`).
- **Pre-Production Interoperability & Anti-Downgrade Testing**: Catch broken load balancers or firewalls that corrupt PQC `KeyShare` extensions, strip `0x11EC`, or trigger unexpected `HelloRetryRequest` classical fallbacks.

---

## Interactive System Structure

> [!TIP]
> All **Mermaid** diagrams below are interactive inside GitHub's README viewer (click to zoom/pan), and the **Repository Explorer** sections expand inline for zero-clutter navigation.

<div align="center">
<img src="docs/assets/split-plane-architecture.jpg" alt="Split-Plane PQC Inspection Architecture" width="100%" />
</div>

### 1. End-to-End Split-Plane Data Flow

```mermaid
flowchart LR
    subgraph EDGE["Edge Plane (pqc_edge — Zero liboqs)"]
        direction TB
        NIC["PCAP File or Live NIC (libpcap)"] --> REASM["4-Tuple TcpReassembler (64 KiB cap)"]
        REASM --> TLS["Zero-Copy std::span TLS & DER Parser"]
        TLS --> BATCH["AsyncBatcher (std::jthread + gzip)"]
        BATCH <--> SPOOL[("SQLite Dead-Letter Spool (pending_batches)")]
    end

    BATCH -->|"POST /v1/verify-batch (Content-Encoding: gzip)"| HTTP

    subgraph CLOUD["Cloud Plane (pqc_worker — liboqs 0.16.0 AVX2 + OpenSSL Crypto)"]
        direction TB
        HTTP["WorkerServer (cpp-httplib + zlib)"] --> POOL["Concurrent Batch Worker Pool"]
        POOL --> OQS["OqsVerifier (ByteDecode_12 + OpenSSL ECDH + OQS_SIG_verify)"]
        OQS --> CLASS["Posture Classifier (10 Tiers + Downgrade Detection)"]
        CLASS --> CBOM["CycloneDX 1.6 CBOM Builder"]
    end

    CBOM -->|"BatchResponse JSON"| VERDICTS["verdicts.jsonl + cbom.json"]
    VERDICTS -->|"Optional Remediation Brief"| GEMINI["Gemini API Advisor (gemini-4-hydrogen)"]
```

### 2. Packet Reassembly, Verification & Outage Resilience Sequence

```mermaid
sequenceDiagram
    autonumber
    participant Wire as Network / PCAP
    participant Edge as pqc_edge (TcpReassembler + AsyncBatcher)
    participant Spool as SQLite Spool
    participant Worker as pqc_worker (liboqs AVX2)

    Wire->>Edge: TCP Seg 1..3 (Fragmented ClientHello >1,400B, group 0x11EC)
    Edge->>Edge: Reassemble 4-tuple stream (seq + out-of-order drain)
    Wire->>Edge: ServerHello (TLS 1.3 0x0304 + selected_group 0x11EC)
    Edge->>Edge: Emit HandshakeArtifact immediately on TLS 1.3 ServerHello
    Edge->>Worker: POST /v1/verify-batch (gzip JSON + optional Bearer/IAM token)

    alt Cloud Worker Reachable (HTTP 200)
        Worker->>Worker: Validate FIPS 203 ByteDecode_12 (< 3329) & OpenSSL ECDH curves
        Worker->>Worker: Classify posture + generate CycloneDX 1.6 CBOM
        Worker-->>Edge: BatchResponse (PostureVerdict list + CBOM)
        Edge->>Edge: Write verdicts.jsonl & drain any older spooled batches
    else Network / Cloud Outage
        Edge->>Spool: Save failed JSON batch into pending_batches (max 1000)
        Note over Edge,Spool: Replayed automatically FIFO when next batch succeeds
    end
```

### 3. Interactive Repository & Module Explorer

<details>
<summary><strong>Click to expand full repository tree & module responsibilities</strong></summary>

```text
PQC_project/
├── CMakeLists.txt                       # Root C++20 build (nlohmann_json 3.12.0, zlib, strict -Werror)
├── cloudbuild.yaml                      # Remote Google Cloud Build -> Artifact Registry -> Cloud Run Gen2 deploy
├── .github/workflows/ci.yml             # 3-job CI: Release + E2E/Eval, ASan+UBSan+LSan, Clang libFuzzer
│
├── shared/                              # pqc_shared static library (protocol truth & wire schemas)
│   ├── include/pqc/
│   │   ├── constants.hpp                # Canonical TLS IDs, RFC 4122 UUIDv4, Base64, UTF-8 / ASN.1 decoders
│   │   ├── gzip.hpp                     # Bounded zlib compress/decompress API (zip-bomb defense)
│   │   ├── wire_cursor.hpp              # Zero-copy bounds-checked big-endian binary WireCursor
│   │   └── wire_models.hpp              # ClientHelloMeta, ServerHelloMeta, CertificateMeta, safe_json_dump
│   └── src/
│       ├── constants.cpp                # IANA NamedGroup table, FIPS 204 OIDs, UTF-8 / Latin-1 / UTF-16BE helpers
│       ├── gzip.cpp                     # zlib deflate/inflate implementation
│       └── wire_models.cpp              # JSON serialization/deserialization contracts
│
├── edge_sensor/                         # pqc_edge executable & pqc_edge_lib static library (ZERO liboqs/OpenSSL)
│   ├── include/edge/                    # config.hpp, pcap_reader.hpp, tcp_reassembler.hpp, tls_parser.hpp, async_batcher.hpp
│   └── src/
│       ├── main.cpp                     # Strict from_chars CLI, SIGINT/SIGTERM handling, CBOM dedup writer
│       ├── pcap_reader.cpp              # Built-in offline .pcap reader + periodic idle flush libpcap capture
│       ├── tcp_reassembler.cpp          # Bounded LRU 4-tuple stream reassembly, fragment filter, retry tracker
│       ├── tls_parser.cpp               # WireCursor TLS 1.0-1.3 handshake + T61/BMPString DER extractor
│       └── async_batcher.cpp            # jthread batch queue, CurlTransportClient, poison-pill & token refresh WAL
│
├── cloud_worker/                        # pqc_worker microservice & pqc_worker_lib (liboqs 0.16.0 AVX2)
│   ├── Dockerfile                       # Multi-stage debian:bookworm-slim build & non-root UID 10001 runtime
│   ├── CMakeLists.txt                   # Links liboqs, OpenSSL::Crypto, threads; enables CPPHTTPLIB_ZLIB_SUPPORT
│   ├── include/worker/                  # oqs_verifier.hpp, classifier.hpp, server.hpp
│   └── src/
│       ├── main.cpp                     # Worker entrypoint (0.0.0.0:${PORT:-8080}, PQC_ENABLE_KEM_ENCAPS)
│       ├── oqs_verifier.cpp             # Thread-local OQS cache, FIPS 203 modulus, OpenSSL ECDH curve & ML-DSA verify
│       ├── classifier.cpp               # 10-tier posture engine + CycloneDX 1.6 CBOM builder
│       └── server.cpp                   # Persistent BatchThreadPool + cpp-httplib /healthz & /v1/verify-batch
│
├── fuzz/                                # Clang LibFuzzer + ASan + UBSan harnesses (-DPQC_BUILD_FUZZERS=ON)
│   ├── CMakeLists.txt
│   ├── fuzz_tls_parser.cpp              # Fuzzes parse_tls_stream, TcpReassembler & UTF-8 JSON serialization
│   ├── fuzz_der_cert.cpp                # Fuzzes DER X.509 certificate chains & T61/BMPString CN decoding
│   └── fuzz_gzip_json.cpp               # Fuzzes bounded gzip inflation & BatchRequest JSON parsing
│
├── evals/                               # Immutable differential, schema, and NIST ACVP evaluation gate
│   ├── run_evals.py                     # pqc_edge vs tshark -T json parity, OpenSSL live TLS, CLI failure modes
│   ├── acvp_mlkem_vectors.json          # FIPS 203 ByteDecode_12 boundary (< 3329 vs >= 3329) vectors
│   ├── bom-1.6.schema.json              # Vendored official OWASP CycloneDX 1.6 JSON Schema validator
│   └── corpus/                          # Checked-in binary seeds for all 3 libFuzzer targets
│
├── tests/                               # GoogleTest v1.15.2 test suite (ctest)
│   ├── test_tls_parser.cpp              # Midstream OOO, wraparound, SLL2, T61/BMPString, IPv4 frag, LRU eviction
│   ├── test_oqs_verifier.cpp            # Real liboqs ML-KEM-768/ML-DSA-87, ECDH curve/small-order, missing SH share
│   ├── test_classifier.cpp              # CNSA 2.0 SPKI check, PQC_KEM_READY, downgrade precision, CycloneDX 1.6
│   ├── test_batcher.cpp                 # --batch-size 0 guard, gzip spool replay, 400 drop vs 401 token refresh
│   └── test_e2e_loopback.cpp            # Live CurlTransportClient <-> WorkerServer gzip & Bearer 401 integration test
│
├── tools/
│   ├── pcap_gen.py                      # Deterministic synthetic multi-flow PCAP generator for CI & Wireshark checks
│   ├── gemini_advisor.py                # Optional Google GenAI (gemini-4-hydrogen) JSON/JSONL remediation CLI
│   └── local_ci.ps1                     # Docker-based local CI runner (test, ASan/LSan, fuzzing)
│
└── infra/
    └── deploy_cloud_run.ps1             # PowerShell helper for Artifact Registry + Cloud Build + Cloud Run deployment
```

</details>

---

## Quick Start — How to Use It

Pick whichever workflow fits your environment. Zero heavy C++ toolchains are required if using Docker or GitHub Actions CI.

### Option A: Fast Containerized Worker + Local Edge / Docker Test

Build and start the AVX2 `pqc_worker` microservice locally in Docker (no host compiler required):

```bash
# 1. Build multi-stage worker image (compiles liboqs 0.16.0, builds & runs ctest inside Docker!)
docker build -f cloud_worker/Dockerfile -t pqc-worker:local .

# 2. Run worker on port 8080 (with optional shared bearer authentication)
docker run --rm -p 8080:8080 -e PQC_BEARER_TOKEN="change-me" pqc-worker:local

# 3. Verify health & active liboqs AVX2 capabilities
curl -s http://127.0.0.1:8080/healthz
```

<details>
<summary><strong>Expected <code>GET /healthz</code> response payload</strong></summary>

```json
{
  "status": "ok",
  "liboqs_version": "0.16.0",
  "avx2_supported": true,
  "enabled_kems": ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"],
  "enabled_sigs": ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
}
```

</details>

---

### Option B: Native Linux / WSL2 Build & Full E2E Demo

#### 1. Install dependencies (Ubuntu 24.04 / 26.04 or Debian Bookworm)

```bash
sudo apt-get update && sudo apt-get install -y \
  build-essential cmake ninja-build pkg-config git \
  libssl-dev libcurl4-openssl-dev libpcap-dev libsqlite3-dev zlib1g-dev tshark jq curl
```

#### 2. Build & install `liboqs 0.16.0` (AVX2 + runtime CPU dispatch)

```bash
git clone --depth=1 --branch 0.16.0 https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs-src
cmake -GNinja -S /tmp/liboqs-src -B /tmp/liboqs-build \
  -DBUILD_SHARED_LIBS=ON \
  -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_DIST_BUILD=ON \
  -DOQS_USE_AVX2_INSTRUCTIONS=ON \
  -DCMAKE_INSTALL_PREFIX=/tmp/liboqs-0.16.0
cmake --build /tmp/liboqs-build --parallel "$(nproc)"
cmake --install /tmp/liboqs-build

export CMAKE_PREFIX_PATH=/tmp/liboqs-0.16.0
export LD_LIBRARY_PATH="/tmp/liboqs-0.16.0/lib:${LD_LIBRARY_PATH:-}"
```

#### 3. Configure, compile, and test the C++20 scanner

```bash
cmake -GNinja -B build \
  -DCMAKE_BUILD_TYPE=Release \
  -DPQC_BUILD_EDGE=ON \
  -DPQC_ENABLE_LIBPCAP=ON \
  -DPQC_BUILD_WORKER=ON \
  -DPQC_BUILD_TESTS=ON
cmake --build build --parallel "$(nproc)"
ctest --test-dir build --output-on-failure
```

#### 4. Generate a realistic multi-flow PCAP and run end-to-end inspection

```bash
# Generate fragmented X25519MLKEM768, deprecated KyberDraft00 (0x6399), and DOWNGRD PCAP
python3 tools/pcap_gen.py --out tests/fixtures/sample_pqc.pcap

# Start cloud worker in background
./build/cloud_worker/pqc_worker &
WORKER_PID=$!

# Run edge sensor against the capture file and write JSONL verdicts
./build/edge_sensor/pqc_edge \
  --pcap tests/fixtures/sample_pqc.pcap \
  --endpoint http://127.0.0.1:8080/v1/verify-batch \
  --batch-size 2 \
  --flush-ms 200 \
  --spool-db /tmp/pqc_spool.db \
  --output verdicts.jsonl

cat verdicts.jsonl | jq .
kill "$WORKER_PID"
```

---

### Option C: Live Interface Sniffing, Local Dry-Run & AI Remediation

<details>
<summary><strong>Click to expand recipes for Live NIC Sniffing, Offline Dry-Run, Edge-Only Builds, and Gemini Advisor</strong></summary>

#### Live passive NIC capture (Linux gateway / mirror port)

Requires building with `-DPQC_ENABLE_LIBPCAP=ON` and packet-capture privileges (`sudo` or `setcap cap_net_raw,cap_net_admin=eip`):

```bash
sudo ./build/edge_sensor/pqc_edge \
  --iface eth0 \
  --bpf "tcp port 443" \
  --sensor-id gateway-us-east-01 \
  --endpoint https://your-pqc-worker-url.run.app/v1/verify-batch \
  --token "$PQC_IAM_TOKEN" \
  --batch-size 32 \
  --flush-ms 2000 \
  --spool-db /var/lib/pqc/spool.db \
  --output /var/log/pqc/verdicts.jsonl
```

#### Zero-worker local JSON extraction (`--dry-run`)

Extract `HandshakeArtifact` JSONL directly from any `.pcap` without connecting to `pqc_worker`:

```bash
./build/edge_sensor/pqc_edge \
  --pcap capture.pcap \
  --dry-run \
  --output artifacts.jsonl
```

#### Build ONLY the edge probe (no `liboqs` installed on edge host)

```bash
cmake -GNinja -B build-edge \
  -DCMAKE_BUILD_TYPE=Release \
  -DPQC_BUILD_EDGE=ON \
  -DPQC_ENABLE_LIBPCAP=ON \
  -DPQC_BUILD_WORKER=OFF \
  -DPQC_BUILD_TESTS=OFF
cmake --build build-edge --parallel "$(nproc)"
ldd build-edge/edge_sensor/pqc_edge   # Zero liboqs linkage
```

#### Generate prioritized CNSA 2.0 / NIST IR 8547 remediation plan via Gemini API

```bash
pip install -U google-genai
export GEMINI_API_KEY="your-google-ai-studio-key"
python3 tools/gemini_advisor.py --input verdicts.jsonl --model gemini-4-hydrogen
```

</details>

---

## Posture Classification & Protocol Coverage

<div align="center">
<img src="docs/assets/pqc-posture-tiers.jpg" alt="Post-Quantum TLS Posture Classification Tiers" width="100%" />
</div>

### Interactive Classifier Decision Tree

```mermaid
flowchart TD
    START["HandshakeArtifact + OqsValidationResult"] --> SH{"ServerHello Observed?"}
    SH -- No --> C_ONLY["CLIENT_OFFER_PQC_NO_SERVERHELLO / CLIENT_OFFER_CLASSICAL_ONLY"]
    SH -- Yes --> DG{"DOWNGRD Sentinel, HRR PQC Drop, or Cross-Flow Retry Fallback?"}
    DG -- Yes --> DOWN["DOWNGRADE_DETECTED (HNDL: yes, Status: vulnerable)"]
    DG -- No --> MATH{"FIPS 203 Modulus, ECDH Curve, or ML-DSA Failed?"}
    MATH -- Yes --> BAD["CRYPTO_VALIDATION_FAILED (HNDL: yes, Status: unknown)"]
    MATH -- No --> GRP{"Selected Key Exchange Category"}

    GRP -- "PostQuantum (0x0200..0x0202)" --> CNSA{"MLKEM1024 + TLS 1.3 + AES-256-GCM-SHA384?"}
    CNSA -- Yes --> CERT{"ML-DSA-87 Sig & SPKI Verified?"}
    CERT -- "Yes" --> C20["CNSA_2_0_COMPLIANT (cnsa_2_0_compliant: true)"]
    CERT -- "Encrypted / Unobserved" --> KEM["CNSA_2_0_KEM_ONLY"]
    CERT -- "Classical Cert / SPKI" --> PQC1["PQC_KEM_READY"]
    CNSA -- "No" --> PQC2["PQC_KEM_READY (Upgrade hints)"]

    GRP -- "Hybrid (0x11EC / 0x11EB / 0x11ED)" --> HYB["HYBRID_PQC_READY (HNDL: no, Status: hybrid)"]
    GRP -- "DraftDeprecated (0x6399)" --> DRFT["DRAFT_PQC_DEPRECATED (HNDL: unknown)"]
    GRP -- "Classical / Unknown" --> CLAS["CLASSICAL_ONLY (tracks client_offered_pqc)"]
```

### Complete 10-Tier Verdict Matrix

| `posture_tier` | `quantum_status` | `harvest_now_decrypt_later` | Meaning & Criteria |
| :--- | :--- | :--- | :--- |
| **`CNSA_2_0_COMPLIANT`** | `post_quantum` | `no` | `MLKEM1024` (`0x0202`) + TLS 1.3 + `TLS_AES_256_GCM_SHA384` (`0x1302`) + verified `ML-DSA-87` (`2.16.840.1.101.3.4.3.19`) on **both** `leaf_sig_oid` and `leaf_spki_oid`. |
| **`CNSA_2_0_KEM_ONLY`** | `post_quantum` | `no` | `MLKEM1024` + TLS 1.3 + `AES-256-GCM-SHA384` satisfied; Certificate encrypted under TLS 1.3 or unobserved cleanly. |
| **`PQC_KEM_READY`** | `post_quantum` | `no` | Pure FIPS 203 `MLKEM512`/`768`/`1024` verified, without full CNSA 2.0 `ML-DSA-87` + `AES-256-GCM-SHA384` compliance. |
| **`HYBRID_PQC_READY`** | `hybrid` | `no` | RFC 10024 hybrid (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) verified by `ByteDecode_12` + OpenSSL curve check. |
| **`DRAFT_PQC_DEPRECATED`** | `hybrid` | `unknown` | Obsolete `X25519Kyber768Draft00` (`0x6399`) negotiated; scheduled for upgrade to `0x11EC`. |
| **`CLASSICAL_ONLY`** | `vulnerable` | `yes` | Classical ECDHE/X25519/FFDHE or TLS `<= 1.2` negotiated cleanly (tags `client_offered_pqc: true` if client offered PQC, preventing false MitM alerts). |
| **`DOWNGRADE_DETECTED`** | `vulnerable` | `yes` | Explicit downgrade signal: RFC 8446 `DOWNGRD\x01`/`\x00` sentinel, `HelloRetryRequest` stripping PQC for classical, or cross-flow PQC failure -> classical retry within `5s`. |
| **`CRYPTO_VALIDATION_FAILED`** | `unknown` | `yes` | Wire key-share length/missing share error, FIPS 203 coeff `>= 3329`, invalid/small-order ECDH curve key, or `OQS_SIG_verify` failure. |
| **`CLIENT_OFFER_PQC_NO_SERVERHELLO`** | `unknown` | `unknown` | Client advertised PQC/hybrid groups or shares, but `ServerHello` was missing from capture. |
| **`CLIENT_OFFER_CLASSICAL_ONLY`** | `vulnerable` | `unknown` | Client offered classical groups only and `ServerHello` was not captured. |

<details>
<summary><strong>Supported IANA TLS Named Groups, RFC 10024 Offsets & FIPS 204 OIDs</strong></summary>

#### TLS Key Exchange Groups (`shared/src/constants.cpp`)

| ID | IANA / Standard Name | Category | OQS Algorithm | Client `key_share` | Server `key_share` | EK Offset / Len | NIST Level | OID |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| `0x11EC` | `X25519MLKEM768` | Hybrid | `ML-KEM-768` | `1216 B` | `1120 B` | `0` / `1184 B` | 3 | `2.16.840.1.101.3.4.4.2` |
| `0x11EB` | `SecP256r1MLKEM768` | Hybrid | `ML-KEM-768` | `1249 B` | `1153 B` | `65` / `1184 B` | 3 | `2.16.840.1.101.3.4.4.2` |
| `0x11ED` | `SecP384r1MLKEM1024` | Hybrid | `ML-KEM-1024` | `1665 B` | `1665 B` | `97` / `1568 B` | 5 | `2.16.840.1.101.3.4.4.3` |
| `0x0200` | `MLKEM512` | PostQuantum | `ML-KEM-512` | `800 B` | `768 B` | `0` / `800 B` | 1 | `2.16.840.1.101.3.4.4.1` |
| `0x0201` | `MLKEM768` | PostQuantum | `ML-KEM-768` | `1184 B` | `1088 B` | `0` / `1184 B` | 3 | `2.16.840.1.101.3.4.4.2` |
| `0x0202` | `MLKEM1024` | PostQuantum | `ML-KEM-1024` | `1568 B` | `1568 B` | `0` / `1568 B` | 5 | `2.16.840.1.101.3.4.4.3` |
| `0x6399` | `X25519Kyber768Draft00` | DraftDeprecated | — | `1216 B` | `1120 B` | — | 0 | — |
| `0x001D`–`0x0102` | `x25519`, `x448`, `secp256r1`/`384r1`/`521r1`, `ffdhe2048`/`3072`/`4096` | Classical | — | `32`–`512 B` | `32`–`512 B` | — | 0 | — |

#### Supported Signature Schemes & X.509 OIDs

- **Post-Quantum (FIPS 204)**:
  - `0x0904` `mldsa44` -> OID `2.16.840.1.101.3.4.3.17` (`ML-DSA-44`, SPKI `1312 B`, Sig `2420 B`, Level 2)
  - `0x0905` `mldsa65` -> OID `2.16.840.1.101.3.4.3.18` (`ML-DSA-65`, SPKI `1952 B`, Sig `3309 B`, Level 3)
  - `0x0906` `mldsa87` -> OID `2.16.840.1.101.3.4.3.19` (`ML-DSA-87`, SPKI `2592 B`, Sig `4627 B`, Level 5)
- **Classical Tracked**: `ecdsa_secp256r1/384r1/521r1`, `rsa_pss_rsae_sha256/384/512`, `ed25519`, `ed448`, `rsa_pkcs1_sha256/384/512`.

</details>

---

## CLI, API & Configuration Reference

<details>
<summary><strong>1. <code>pqc_edge</code> CLI Flags & Environment Variables</strong></summary>

| CLI Flag | Env Override | Default | Description |
| :--- | :--- | :--- | :--- |
| `--pcap <file.pcap>` | — | — | Read offline `.pcap` capture (dependency-free parser) |
| `--iface <eth0>` | — | — | Live capture NIC (requires `-DPQC_ENABLE_LIBPCAP=ON`) |
| `--sensor-id <id>` | — | `edge-sensor-01` | Identifier tagged onto every batch request |
| `--bpf <filter>` | — | `tcp port 443` | libpcap BPF filter expression for live capture |
| `--endpoint <url>` | `PQC_CLOUD_ENDPOINT` | `http://127.0.0.1:8080/v1/verify-batch` | Worker `/v1/verify-batch` URL |
| `--token <bearer>` | `PQC_BEARER_TOKEN` / `PQC_IAM_TOKEN` | `""` | Sent as `Authorization: Bearer <token>` |
| `--iam-token-file <path>` | `PQC_IAM_TOKEN_FILE` | `""` | Refreshable Cloud Run IAM token file polled on HTTP `401`/`403` |
| `--batch-size <n>` | — | `32` | Max artifacts batched per HTTP request (`>= 1`, validated via `from_chars`) |
| `--flush-ms <ms>` | — | `2000` | Max wait interval before partial batch flush (`>= 20`) |
| `--spool-db <path>` | — | `spool.db` | SQLite file for dead-letter batch persistence (`max_spool_batches = 1000`) |
| `--output <path>` | — | `stdout` | Append JSONL `PostureVerdict` lines (or `HandshakeArtifact` in `--dry-run`) |
| `--cbom-out <path>` | — | `""` | Write deduplicated CycloneDX 1.6 CBOM JSON document |
| `--dry-run` | — | `false` | Parse and emit artifacts locally without HTTP POST |

</details>

<details>
<summary><strong>2. <code>pqc_worker</code> Environment & HTTP Wire Contract</strong></summary>

- **Environment Variables**:
  - `PORT` (default `8080`): HTTP listen port (`0.0.0.0`).
  - `PQC_BEARER_TOKEN` (optional): Enforces constant-time `Authorization: Bearer <token>` check on `POST /v1/verify-batch` (returns HTTP `401` on mismatch).
  - `PQC_ENABLE_KEM_ENCAPS` (`1` / `true`, default off): Optionally runs `OQS_KEM_encaps` on top of FIPS 203 `ByteDecode_12` modulus + OpenSSL ECDH curve validation.
- **Concurrency & Bounds**:
  - `CPPHTTPLIB_THREAD_POOL_COUNT=8`, `CPPHTTPLIB_ZLIB_SUPPORT` enabled (`cpp-httplib v0.70.0`).
  - Worker verification pool scales dynamically to `std::max(2u, hardware_concurrency)`.
  - Decompressed request payload bounded at `kMaxBatchDecompressedBytes = 16 MiB`; thread-local `OQS_thread_stop()` cleanup + `OQS_MEM_cleanse()` on shared secrets.
- **HTTP Endpoints**:
  - `GET /healthz` -> JSON health, `liboqs` version, AVX2 support flag, enabled ML-KEM & ML-DSA algorithms.
  - `POST /v1/verify-batch` -> Accepts plain or `Content-Encoding: gzip` JSON `BatchRequest`; returns `BatchResponse` with verdicts and CycloneDX 1.6 CBOM.

</details>

<details>
<summary><strong>3. Sample JSONL Verdict & CycloneDX 1.6 CBOM Output</strong></summary>

#### Example `PostureVerdict` line (`verdicts.jsonl`)

```json
{
  "flow_id": "10.0.0.10:50001<->104.16.132.229:443@1796804240000000",
  "sni": "hybrid-pqc.example.com",
  "dst_ip": "104.16.132.229",
  "dst_port": 443,
  "posture_tier": "HYBRID_PQC_READY",
  "quantum_status": "hybrid",
  "harvest_now_decrypt_later": "no",
  "client_offered_pqc": true,
  "cnsa_2_0_compliant": false,
  "downgrade_detected": false,
  "downgrade_reason": "",
  "negotiated_tls_version": "1.3",
  "negotiated_cipher_suite": "TLS_AES_256_GCM_SHA384",
  "selected_group_id": 4588,
  "selected_group_name": "X25519MLKEM768",
  "oqs_validation": {
    "attempted": true,
    "kem_alg": "ML-KEM-768",
    "kem_length_ok": true,
    "kem_modulus_ok": true,
    "kem_encaps_ok": false,
    "ecdh_attempted": true,
    "ecdh_key_ok": true,
    "sig_alg": "",
    "sig_length_ok": false,
    "sig_verify_ok": false,
    "detail": "FIPS 203 ByteDecode_12 modulus + ECDH curve validated (ML-KEM-768)"
  },
  "recommendations": [
    "Key exchange is quantum-resistant (NIST transition hybrid); plan ML-DSA certificate migration per NIST IR 8547."
  ]
}
```

#### Example `cyclonedx_cbom` snippet (`--cbom-out cbom.json`)

```json
{
  "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:e4f0e8c0-2a1d-4d62-9f4e-8b3d1c9a2e10",
  "version": 1,
  "components": [
    {
      "type": "cryptographic-asset",
      "bom-ref": "crypto-kem-X25519MLKEM768",
      "name": "X25519MLKEM768",
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "kem",
          "parameterSetIdentifier": "ML-KEM-768",
          "nistQuantumSecurityLevel": 3
        },
        "oid": "2.16.840.1.101.3.4.4.2"
      }
    }
  ]
}
```

</details>

<details>
<summary><strong>4. CMake Build Options & Security Boundaries</strong></summary>

| CMake Option | Root Default | CI / Docker | Purpose |
| :--- | :---: | :---: | :--- |
| `PQC_BUILD_EDGE` | `ON` | `ON` | Build `pqc_edge_lib` + `pqc_edge` |
| `PQC_BUILD_WORKER` | `ON` | `ON` | Build `pqc_worker_lib` + `pqc_worker` (requires `liboqs`) |
| `PQC_ENABLE_LIBPCAP` | `OFF` | `ON` | Enable live NIC capture (`pcap_open_live`); offline `.pcap` works either way |
| `PQC_BUILD_TESTS` | `ON` | `ON` | Fetch/use GoogleTest `v1.15.2` and register `pqc_tests` in `ctest` |
| `PQC_BUILD_FUZZERS` | `OFF` | `ON` | Build Clang libFuzzer targets (`fuzz_tls_parser`, `fuzz_der_cert`, `fuzz_gzip_json`) |

Hardening limits enforced in source:
- `kMaxKeyShareBytes = 8192`, `kMaxTlsHandshakeBytes = 65536`, `kMaxBatchDecompressedBytes = 16 MiB`.
- `TcpReassembler` defaults: `max_flows = 10000`, `flow_ttl_us = 15s`, zero-alloc POD `FlowTuple` keys, wraparound-safe OOO buffering (`64` slots/dir).
- Strict compiler warnings on every target: `-Wall -Wextra -Wpedantic -Werror` (GCC/Clang) or `/W4 /WX` (MSVC).

</details>

---

## Continuous Verification & Cloud Deployment

### GitHub Actions CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml))

Every push to `main`, `sys/**`, `feat/**`, or `fix/**` (plus PRs to `main` and weekly Monday regression runs) executes three automated Ubuntu jobs (plus optional local Docker verification via [`tools/local_ci.ps1`](tools/local_ci.ps1)):

1. **`Build, ctest (AVX2 liboqs) & E2E PCAP Smoke Test`**:
   - Builds & caches `liboqs 0.16.0` (`-DOQS_DIST_BUILD=ON -DOQS_USE_AVX2_INSTRUCTIONS=ON`).
   - Compiles all C++20 targets with strict warnings and runs `ctest`.
   - Enforces `ldd build/edge_sensor/pqc_edge` contains zero `liboqs` references.
   - Generates `tests/fixtures/sample_pqc.pcap` via `tools/pcap_gen.py`, runs `pqc_edge` -> `pqc_worker` with `--cbom-out cbom.json`, and runs [`evals/run_evals.py`](evals/run_evals.py) (`tshark -r - -T json` differential parity, live OpenSSL TLS handshake capture, CycloneDX `bom-1.6.schema.json` validation, NIST ACVP ML-KEM modulus vectors, and CLI failure-mode checks).
2. **`ASan + UBSan + LSan Memory, Leak & UB Check`**:
   - Compiles and executes both `ctest` and [`evals/run_evals.py`](evals/run_evals.py) under `-fsanitize=address,undefined` with `ASAN_OPTIONS=detect_leaks=1`.
3. **`Clang libFuzzer Corpus & Exploration Gate`**:
   - Builds `fuzz_tls_parser`, `fuzz_der_cert`, and `fuzz_gzip_json` under `clang++ -fsanitize=fuzzer,address,undefined` and runs seeded exploration against [`evals/corpus/`](evals/corpus/).

### GoogleTest Suite (`tests/`)

| Test File | Verified Scenarios |
| :--- | :--- |
| [`test_tls_parser.cpp`](tests/test_tls_parser.cpp) | Fragmented OOO `ClientHello`, 32-bit TCP sequence wraparound, `DLT_LINUX_SLL2` (`276`), HRR/downgrade sentinels, X.690 `2.x` OIDs & Subject CN, offline `.pcap` read. |
| [`test_oqs_verifier.cpp`](tests/test_oqs_verifier.cpp) | Real `liboqs` ML-KEM-768 & ML-DSA-87 vectors, FIPS 203 modulus `>= 3329` rejection, corrupted signature rejection, 16-thread concurrent `OqsVerifier` safety. |
| [`test_classifier.cpp`](tests/test_classifier.cpp) | `CNSA_2_0_COMPLIANT`, `HYBRID_PQC_READY`, `DRAFT_PQC_DEPRECATED`, `DOWNGRADE_DETECTED`, and CycloneDX CBOM sig-level/UUIDv4 validation. |
| [`test_batcher.cpp`](tests/test_batcher.cpp) | Zlib batch compression, outage persistence into SQLite spool, and automatic FIFO replay upon recovery. |
| [`test_e2e_loopback.cpp`](tests/test_e2e_loopback.cpp) | Live loopback `CurlTransportClient` <-> `WorkerServer` `gzip` HTTP round-trip, `BatchThreadPool` dispatch, and `401` Bearer rejection spooling. |

### Repository Branch Topology

| Branch | Scope & Owned Files |
| :--- | :--- |
| `main` | Protected integration & release trunk (all CI & sanitizers green) |
| `sys/shared-wire` | `shared/` (`WireCursor`, IANA constants, gzip helpers, JSON wire contracts) |
| `sys/edge-sensor` | `edge_sensor/` (`pcap_reader`, `FlowTuple` reassembler, TLS/DER parser, WAL batcher) |
| `sys/cloud-worker` | `cloud_worker/` (`OqsVerifier`/`ThreadOqsCache`, `BatchThreadPool`, classifier, CycloneDX CBOM) |
| `sys/infra-ci-docs` | `.github/workflows/ci.yml`, `cloudbuild.yaml`, `infra/`, `tools/`, `README.md` |
| `feat/live-tls13-sslkeylog` | Roadmap: TLS 1.3 `SSLKEYLOGFILE` cert inspection for full `CNSA_2_0_COMPLIANT` audit |
| `feat/active-sni-probe` | Roadmap: Active out-of-band `ACTIVE_SNI_PROBE` TLS/X.509 metadata fallback |

### Google Cloud Run Gen2 Deployment ([`cloudbuild.yaml`](cloudbuild.yaml) & [`infra/deploy_cloud_run.ps1`](infra/deploy_cloud_run.ps1))

> [!NOTE]
> Remote Cloud Build and Cloud Run deployment require an authenticated `gcloud` CLI session and a **billing-enabled** Google Cloud project (`cloudbuild.yaml` uses `E2_HIGHCPU_8` to build `cloud_worker/Dockerfile` and deploys with `--min=0 --max=3 --cpu=2 --memory=2Gi --execution-environment=gen2 --cpu-throttling --no-allow-unauthenticated`).

```powershell
# 1. Authenticate & deploy Cloud Worker to Artifact Registry + Cloud Run Gen2
.\infra\deploy_cloud_run.ps1 -ProjectId "<YOUR_GCP_PROJECT_ID>" -Region us-central1

# 2. Point an edge sensor to Cloud Run with an IAM Identity Token
$env:PQC_IAM_TOKEN = gcloud auth print-identity-token --audiences="https://<CLOUD_RUN_URL>"
./pqc_edge --pcap capture.pcap --endpoint "https://<CLOUD_RUN_URL>/v1/verify-batch" --output verdicts.jsonl
```

---

## Troubleshooting & Engineering Notes

<details>
<summary><strong>Click to expand known platform quirks & operational tips</strong></summary>

- **`tshark` permission error (`exit code 3`) on Ubuntu 24.04+/26.04**: Modern Ubuntu ships an enforcing AppArmor profile on `/usr/bin/tshark` blocking workspace paths. Pipe captures via standard input instead: `tshark -r - -Y "tls.handshake.type == 1" < sample_pqc.pcap` (or inspect container metadata with `capinfos`).
- **HTTP `415 Unsupported Media Type` from custom `cpp-httplib` builds**: `cpp-httplib v0.70.0` `Server::read_content` validates `Content-Encoding: gzip` internally; keep `CPPHTTPLIB_ZLIB_SUPPORT` defined in `cloud_worker/CMakeLists.txt` (already configured by default).
- **Live capture error `"Live capture unavailable: binary built without PQC_ENABLE_LIBPCAP=ON"`**: Configure CMake with `-DPQC_ENABLE_LIBPCAP=ON` (and install `libpcap-dev`), or inspect `.pcap` files offline via `--pcap <file>`.
- **Why TLS 1.3 `MLKEM1024` yields `CNSA_2_0_KEM_ONLY`**: In TLS 1.3 (RFC 8446), the server `Certificate` handshake message is encrypted after `ServerHello`. Passive wire sensors classify `MLKEM1024 + AES-256-GCM-SHA384` as `CNSA_2_0_KEM_ONLY` unless certificate metadata is supplied via active probing or `SSLKEYLOG` decryption.
- **Standalone `.pcapng` files**: `pqc_edge`'s built-in offline reader targets standard `libpcap` magic (`0xa1b2c3d4`, `0xd4c3b2a1`, nanosecond `0xa1b23c4d`). Convert `pcapng` traces first using `editcap -F pcap input.pcapng output.pcap`.

</details>

---

## License

Licensed under the **Apache License, Version 2.0** ([`LICENSE`](LICENSE)) — `Copyright 2026 rishibagale`.

Key open-source dependencies retain their respective licenses (`liboqs`, `cpp-httplib`, `nlohmann/json`, `OpenSSL`, `libcurl`, `libpcap`, `zlib`, `SQLite3`, and `GoogleTest`).
