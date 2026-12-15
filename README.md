<div align="center">

<img src="docs/assets/hero-banner.jpg" alt="PQC Readiness Network Scanner Hero Banner" width="100%" />

# PQC Readiness Network Scanner

**Zero-Crypto C++20 Passive TLS Edge Sensor + AVX2 `liboqs` Post-Quantum Cryptographic Verification Worker**

[![PQC Scanner CI](https://github.com/rishibagale/PQC-ver/actions/workflows/ci.yml/badge.svg)](https://github.com/rishibagale/PQC-ver/actions/workflows/ci.yml)
![C++20](https://img.shields.io/badge/C%2B%2B-20%20Strict%20Warnings-00599C?logo=cplusplus&logoColor=white)
![liboqs](https://img.shields.io/badge/liboqs-0.16.0%20AVX2-10B981)
![Standards](https://img.shields.io/badge/NIST-FIPS%20203%20%7C%20204%20%7C%20RFC%2010024-6366F1)
![CBOM](https://img.shields.io/badge/CycloneDX-1.6%20CBOM-06B6D4)
![Sanitizers](https://img.shields.io/badge/Sanitizers-ASan%20%2B%20UBSan%20%2B%20LSan-22C55E)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue)](LICENSE)

[Overview](#overview) ·
[Architecture](#architecture) ·
[Quick Start](#quick-start) ·
[Posture Tiers](#posture-classification) ·
[CLI & API](#cli-api--build-reference) ·
[CI & Evals](#verification-branches--deployment) ·
[Troubleshooting](#troubleshooting) ·
[License](#license)

</div>

---

## Overview

**PQC Readiness Network Scanner** is a split-plane **C++20** passive telemetry system that audits **TLS 1.0–1.3** handshakes across live interfaces or `.pcap` files for **Post-Quantum Cryptography (PQC)** readiness—without terminating TLS, decrypting traffic, or deploying lattice math onto edge sensors.

- **Edge Sensor (`pqc_edge`)**: Dependency-light passive probe (built-in offline `.pcap` reader + optional `libpcap` live capture). Performs bounded 4-tuple TCP reassembly across fragmented `>1,400 B` `ClientHello`s, drops IPv4/IPv6 fragments cleanly, sanitizes UTF-8 and legacy X.509 ASN.1 strings (`T61String`, `BMPString`), and ships `gzip`-compressed batches over HTTP with a SQLite dead-letter spool (`400`/`413`/`415`/`422` drop, `401`/`403` IAM token refresh, `5xx`/network spool replay). **Links zero `liboqs` or OpenSSL libraries** (enforced by CI).
- **Cloud Worker (`pqc_worker`)**: Multi-threaded verification microservice built against **`liboqs 0.16.0`** (`OQS_DIST_BUILD=ON`, `OQS_USE_AVX2_INSTRUCTIONS=ON`) and **OpenSSL `Crypto`**. Enforces FIPS 203 `ByteDecode_12` modulus bounds (`coeff < 3329`), classical & hybrid ECDH public-key validation (`X25519`/`X448` cofactor small-order checks and NIST `P-256`/`P-384`/`P-521` curve validation), `ServerHello` key-share presence, optional `OQS_KEM_encaps` (`PQC_ENABLE_KEM_ENCAPS=1`), and `OQS_SIG_verify` for ML-DSA certificates. Emits 10-tier verdicts and schema-validated **OWASP CycloneDX 1.6 CBOM** manifests.

| Challenge | Why Simple Extension Grepping Fails | How This Scanner Resolves It |
| :--- | :--- | :--- |
| **Harvest-Now, Decrypt-Later (HNDL)** | Gateways rarely inventory which external endpoints negotiate classical key exchange in TLS 1.2/1.3. | Passively audits bidirectional handshakes and tags explicit `harvest_now_decrypt_later` status (`yes`/`no`/`unknown`) plus `client_offered_pqc`. |
| **MTU-Fragmented Hybrid Offers** | `X25519MLKEM768` (`1,216 B` `key_share`) pushes `ClientHello` across multiple TCP segments and mid-stream captures can arrive out of order. | `TcpReassembler` handles 32-bit wraparound, mid-stream OOO re-anchoring, ACK-first direction repair, and LRU flow eviction under a `64 KiB` / flow cap. |
| **Resource-Constrained Edge Hardware** | TAP appliances and edge VMs cannot run AVX2 lattice verification or manage ML-DSA keys in packet loops. | Isolates all `liboqs` and OpenSSL math inside `pqc_worker`, keeping `pqc_edge` free of heavy crypto libraries. |
| **Active Downgrade & Broken Middleboxes** | Stale proxies strip `0x11EC`, retain deprecated `X25519Kyber768Draft00` (`0x6399`), corrupt `key_share` lengths, or force classical retries. | Flags RFC 8446 `DOWNGRD\x01`/`\x00` sentinels, `HelloRetryRequest` PQC drops, and 5s cross-flow retry fallbacks—without false-alarming on ordinary non-PQC servers. |

---

## Architecture

<div align="center">
<img src="docs/assets/split-plane-architecture.jpg" alt="Split-Plane PQC Inspection Architecture" width="100%" />
</div>

### End-to-End Pipeline

```mermaid
flowchart LR
    subgraph EDGE["Edge Plane (pqc_edge — Zero liboqs / OpenSSL)"]
        direction TB
        NIC["Offline PCAP or Live NIC (libpcap)"] --> REASM["4-Tuple TcpReassembler (64 KiB cap, LRU)"]
        REASM --> TLS["Bounds-Checked WireCursor TLS & DER Parser"]
        TLS --> BATCH["AsyncBatcher (std::jthread + gzip)"]
        BATCH <--> SPOOL[("SQLite WAL Spool (pending_batches)")]
    end

    BATCH -->|"POST /v1/verify-batch (Content-Encoding: gzip)"| HTTP

    subgraph CLOUD["Cloud Plane (pqc_worker — liboqs 0.16.0 AVX2 + OpenSSL Crypto)"]
        direction TB
        HTTP["WorkerServer (cpp-httplib + zlib)"] --> POOL["Concurrent Batch Thread Pool"]
        POOL --> OQS["OqsVerifier (ByteDecode_12 + ECDH Curve + OQS_SIG_verify)"]
        OQS --> CLASS["10-Tier Posture Classifier"]
        CLASS --> CBOM["CycloneDX 1.6 CBOM Builder"]
    end

    CBOM -->|"BatchResponse JSON"| OUT["verdicts.jsonl + cbom.json"]
    OUT -->|"Optional Remediation Plan"| GEMINI["Gemini API Advisor (gemini-4-hydrogen)"]
```

### Reassembly, Verification & Spool Sequence

```mermaid
sequenceDiagram
    autonumber
    participant Wire as Network / PCAP
    participant Edge as pqc_edge (TcpReassembler + AsyncBatcher)
    participant Spool as SQLite Spool
    participant Worker as pqc_worker (liboqs AVX2)

    Wire->>Edge: TCP Seg 1..N (Fragmented ClientHello >1,400 B, group 0x11EC)
    Edge->>Edge: Reassemble stream, confirm direction & track HRR / 5s retry state
    Wire->>Edge: ServerHello (TLS 1.3 0x0304 + selected_group 0x11EC)
    Edge->>Worker: POST /v1/verify-batch (gzip JSON + optional Bearer / IAM token)

    alt Worker Healthy (HTTP 200)
        Worker->>Worker: Verify FIPS 203 ByteDecode_12 (< 3329), OpenSSL ECDH & optional encaps
        Worker->>Worker: Classify flow & build unique CycloneDX 1.6 CBOM refs
        Worker-->>Edge: BatchResponse (PostureVerdict list + CBOM)
        Edge->>Edge: Write verdicts.jsonl, merge cbom.json & replay spooled FIFO batches
    else Auth Expired (HTTP 401 / 403)
        Edge->>Edge: Poll --iam-token-file / PQC_IAM_TOKEN & retry; spool if still unauthorized
    else Transient / 5xx Outage
        Edge->>Spool: Persist batch in pending_batches (4xx poison pills dropped without spool)
    end
```

<details>
<summary><strong>Repository Module Tree</strong></summary>

```text
PQC_project/
├── CMakeLists.txt                       # C++20 build (nlohmann_json 3.12.0, zlib, -Wall -Wextra -Wpedantic -Werror)
├── .gitattributes                       # Normalized LF line endings (CRLF for PowerShell/Windows batch)
├── cloudbuild.yaml                      # Google Cloud Build -> Artifact Registry -> Cloud Run Gen2 deploy
├── .github/workflows/ci.yml             # 3-job CI: Release + Evals, ASan+UBSan+LSan, Clang libFuzzer
│
├── shared/                              # pqc_shared static library (protocol tables, UTF-8 & wire codecs)
│   ├── include/pqc/
│   │   ├── constants.hpp                # IANA group/sig specs, Base64, UUIDv4, UTF-8/Latin-1/UTF-16BE codecs
│   │   ├── gzip.hpp                     # Bounded zlib compress/decompress API (16 MiB cap)
│   │   ├── wire_cursor.hpp              # Non-owning big-endian bounds-checked binary cursor
│   │   └── wire_models.hpp              # ClientHelloMeta, ServerHelloMeta, PostureVerdict, safe_json_dump
│   └── src/
│
├── edge_sensor/                         # pqc_edge binary & pqc_edge_lib (zero liboqs/OpenSSL linkage)
│   ├── include/edge/                    # config.hpp, pcap_reader.hpp, tcp_reassembler.hpp, tls_parser.hpp, async_batcher.hpp
│   └── src/
│       ├── main.cpp                     # std::from_chars CLI, SIGINT/SIGTERM handling, deduped --cbom-out writer
│       ├── pcap_reader.cpp              # Offline .pcap reader + periodic flush_expired live libpcap loop
│       ├── tcp_reassembler.cpp          # 4-tuple stream reassembler, fragment guard, OOO recovery, LRU eviction
│       ├── tls_parser.cpp               # TLS 1.0–1.3 handshake + X.509 DER T61String/BMPString/OID parser
│       └── async_batcher.cpp            # jthread batch queue, CurlTransportClient, poison-pill/IAM WAL spooler
│
├── cloud_worker/                        # pqc_worker binary & pqc_worker_lib (liboqs 0.16.0 AVX2 + OpenSSL Crypto)
│   ├── Dockerfile                       # Multi-stage debian:bookworm-slim build & non-root runtime
│   ├── CMakeLists.txt                   # Links liboqs, OpenSSL::Crypto, Threads; defines CPPHTTPLIB_ZLIB_SUPPORT
│   ├── include/worker/                  # oqs_verifier.hpp, classifier.hpp, server.hpp
│   └── src/
│       ├── main.cpp                     # Server entrypoint (PORT, PQC_BEARER_TOKEN, PQC_ENABLE_KEM_ENCAPS)
│       ├── oqs_verifier.cpp             # ThreadOqsCache, FIPS 203 ByteDecode_12, OpenSSL ECDH, OQS_SIG_verify
│       ├── classifier.cpp               # 10-tier posture classifier & CycloneDX 1.6 CBOM builder
│       └── server.cpp                   # Persistent BatchThreadPool + cpp-httplib /healthz & /v1/verify-batch
│
├── fuzz/                                # Clang libFuzzer + ASan + UBSan targets (-DPQC_BUILD_FUZZERS=ON)
│   ├── CMakeLists.txt
│   ├── fuzz_tls_parser.cpp              # TLS stream parser, multi-segment TcpReassembler & UTF-8 JSON dump
│   ├── fuzz_der_cert.cpp                # DER X.509 certificate chains & legacy string decoding
│   └── fuzz_gzip_json.cpp               # Bounded gzip decompression & BatchRequest deserialization
│
├── evals/                               # Immutable differential, schema, NIST ACVP & failure-mode gate
│   ├── run_evals.py                     # pqc_edge vs tshark -T json, live OpenSSL TLS capture, CLI/advisor checks
│   ├── acvp_mlkem_vectors.json          # FIPS 203 ByteDecode_12 boundary (< 3329 vs >= 3329) vectors
│   ├── bom-1.6.schema.json              # Vendored official OWASP CycloneDX 1.6 JSON Schema
│   └── corpus/                          # Binary & JSON seed corpus for all 3 libFuzzer binaries
│
├── tests/                               # GoogleTest v1.15.2 regression & integration tests (ctest)
│   ├── test_tls_parser.cpp              # Wraparound OOO, SLL2, T61/BMPString, IPv4 frag, HRR/retry, LRU eviction
│   ├── test_oqs_verifier.cpp            # ML-KEM-768/ML-DSA-87, ECDH curve/small-order, missing SH key_share
│   ├── test_classifier.cpp              # CNSA 2.0 SPKI enforcement, PQC_KEM_READY, downgrade precision, CBOM
│   ├── test_batcher.cpp                 # --batch-size 0 clamp, gzip spool replay, 400 drop vs 401 refresh
│   └── test_e2e_loopback.cpp            # Live CurlTransportClient <-> WorkerServer gzip, Bearer 401 & CBOM checks
│
├── tools/
│   ├── pcap_gen.py                      # Deterministic synthetic multi-flow PCAP generator for CI & tshark
│   ├── gemini_advisor.py                # Optional Gemini API (gemini-4-hydrogen) JSON/JSONL remediation CLI
│   └── local_ci.ps1                     # Local Docker runner for release evals, ASan+LSan, and Clang fuzzers
│
└── infra/
    └── deploy_cloud_run.ps1             # Artifact Registry + Cloud Build + Cloud Run Gen2 deployment script
```

</details>

---

## Quick Start

### Option A: Containerized Worker via Docker

```bash
# Build worker image (compiles liboqs 0.16.0 AVX2 and executes ctest inside container)
docker build -f cloud_worker/Dockerfile -t pqc-worker:local .

# Start worker with optional bearer token auth
docker run --rm -p 8080:8080 -e PQC_BEARER_TOKEN="change-me" pqc-worker:local

# Check capabilities
curl -s http://127.0.0.1:8080/healthz
```

<details>
<summary><strong>Sample <code>GET /healthz</code> response</strong></summary>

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

### Option B: Native Linux / WSL2 Build & End-to-End Run

```bash
# 1. Install build & packet dependencies (Ubuntu 24.04 / 26.04 or Debian Bookworm)
sudo apt-get update && sudo apt-get install -y \
  build-essential cmake ninja-build pkg-config git \
  libssl-dev libcurl4-openssl-dev libpcap-dev libsqlite3-dev zlib1g-dev \
  python3-jsonschema tshark jq curl

# 2. Build & install liboqs 0.16.0 (runtime CPU dispatch + AVX2)
git clone --depth=1 --branch 0.16.0 https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs-src
cmake -GNinja -S /tmp/liboqs-src -B /tmp/liboqs-build \
  -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_DIST_BUILD=ON -DOQS_USE_AVX2_INSTRUCTIONS=ON \
  -DCMAKE_INSTALL_PREFIX=/tmp/liboqs-0.16.0
cmake --build /tmp/liboqs-build --parallel "$(nproc)"
cmake --install /tmp/liboqs-build

export CMAKE_PREFIX_PATH=/tmp/liboqs-0.16.0
export LD_LIBRARY_PATH="/tmp/liboqs-0.16.0/lib:${LD_LIBRARY_PATH:-}"

# 3. Configure, compile, and test
cmake -GNinja -B build \
  -DCMAKE_BUILD_TYPE=Release \
  -DPQC_BUILD_EDGE=ON -DPQC_ENABLE_LIBPCAP=ON \
  -DPQC_BUILD_WORKER=ON -DPQC_BUILD_TESTS=ON
cmake --build build --parallel "$(nproc)"
ctest --test-dir build --output-on-failure

# 4. Generate test traffic & run end-to-end verification + CBOM export
python3 tools/pcap_gen.py --out tests/fixtures/sample_pqc.pcap
./build/cloud_worker/pqc_worker &
WORKER_PID=$!

./build/edge_sensor/pqc_edge \
  --pcap tests/fixtures/sample_pqc.pcap \
  --endpoint http://127.0.0.1:8080/v1/verify-batch \
  --batch-size 2 --flush-ms 200 \
  --spool-db /tmp/pqc_spool.db \
  --output verdicts.jsonl \
  --cbom-out cbom.json

jq . verdicts.jsonl
kill "$WORKER_PID"
```

### Option C: Live Capture, Edge-Only Builds, Local CI & Gemini Advisor

<details>
<summary><strong>Expand CLI recipes for live sniffing, zero-liboqs edge builds, Docker CI & AI remediation</strong></summary>

#### Live passive NIC capture (gateway / mirror port)

Requires `-DPQC_ENABLE_LIBPCAP=ON` and packet-capture privileges (`sudo` or `setcap cap_net_raw,cap_net_admin=eip`):

```bash
sudo ./build/edge_sensor/pqc_edge \
  --iface eth0 --bpf "tcp port 443" \
  --sensor-id gateway-us-east-01 \
  --endpoint https://your-pqc-worker-url.run.app/v1/verify-batch \
  --iam-token-file /var/run/pqc/iam_token \
  --batch-size 32 --flush-ms 2000 \
  --spool-db /var/lib/pqc/spool.db \
  --output /var/log/pqc/verdicts.jsonl \
  --cbom-out /var/log/pqc/cbom.json
```

#### Local dry-run extraction (`--dry-run`)

```bash
./build/edge_sensor/pqc_edge --pcap capture.pcap --dry-run --output artifacts.jsonl
```

#### Edge-only build (zero `liboqs` on capture host)

```bash
cmake -GNinja -B build-edge -DCMAKE_BUILD_TYPE=Release \
  -DPQC_BUILD_EDGE=ON -DPQC_ENABLE_LIBPCAP=ON \
  -DPQC_BUILD_WORKER=OFF -DPQC_BUILD_TESTS=OFF
cmake --build build-edge --parallel "$(nproc)"
ldd build-edge/edge_sensor/pqc_edge
```

#### Local Docker CI runner (`tools/local_ci.ps1`)

```powershell
# Runs Release ctest + evals, ASan+UBSan+LSan, and Clang libFuzzer inside Ubuntu 24.04 Docker
.\tools\local_ci.ps1 -Mode all -FuzzSeconds 15
```

#### Optional Gemini remediation report (`tools/gemini_advisor.py`)

```bash
pip install -U google-genai
export GEMINI_API_KEY="your-google-ai-studio-key"
python3 tools/gemini_advisor.py --input verdicts.jsonl --model gemini-4-hydrogen
```

</details>

---

## Posture Classification

<div align="center">
<img src="docs/assets/pqc-posture-tiers.jpg" alt="Post-Quantum TLS Posture Classification Tiers" width="100%" />
</div>

### Classifier Decision Flow

```mermaid
flowchart TD
    START["HandshakeArtifact + OqsValidationResult"] --> SH{"ServerHello Observed?"}
    SH -- No --> C_ONLY["CLIENT_OFFER_PQC_NO_SERVERHELLO / CLIENT_OFFER_CLASSICAL_ONLY (flags pqc_retry_fallback)"]
    SH -- Yes --> DG{"DOWNGRD Sentinel, HRR PQC Drop, or 5s Retry Fallback?"}
    DG -- Yes --> DOWN["DOWNGRADE_DETECTED (HNDL: yes, Status: vulnerable)"]
    DG -- No --> MATH{"FIPS 203 Modulus, ECDH Curve, Key Share, or ML-DSA Failed?"}
    MATH -- Yes --> BAD["CRYPTO_VALIDATION_FAILED (HNDL: yes, Status: unknown)"]
    MATH -- No --> GRP{"Selected Key Exchange Category"}

    GRP -- "PostQuantum (0x0200..0x0202)" --> CNSA{"MLKEM1024 + TLS 1.3 + AES-256-GCM-SHA384?"}
    CNSA -- Yes --> CERT{"ML-DSA-87 Sig AND SPKI Verified?"}
    CERT -- "Yes" --> C20["CNSA_2_0_COMPLIANT (cnsa_2_0_compliant: true)"]
    CERT -- "Encrypted / Unobserved" --> KEM["CNSA_2_0_KEM_ONLY"]
    CERT -- "Classical Cert / SPKI" --> PQC1["PQC_KEM_READY"]
    CNSA -- "No" --> PQC2["PQC_KEM_READY (Upgrade hints)"]

    GRP -- "Hybrid (0x11EC / 0x11EB / 0x11ED)" --> HYB["HYBRID_PQC_READY (HNDL: no, Status: hybrid)"]
    GRP -- "DraftDeprecated (0x6399)" --> DRFT["DRAFT_PQC_DEPRECATED (HNDL: unknown)"]
    GRP -- "Classical / Unknown" --> CLAS["CLASSICAL_ONLY (tracks client_offered_pqc)"]
```

### 10-Tier Verdict Matrix

| `posture_tier` | `quantum_status` | `harvest_now_decrypt_later` | Criteria |
| :--- | :--- | :--- | :--- |
| **`CNSA_2_0_COMPLIANT`** | `post_quantum` | `no` | `MLKEM1024` (`0x0202`) + TLS 1.3 + `TLS_AES_256_GCM_SHA384` (`0x1302`) + verified `ML-DSA-87` (`2.16.840.1.101.3.4.3.19`) on both `leaf_sig_oid` and `leaf_spki_oid`. |
| **`CNSA_2_0_KEM_ONLY`** | `post_quantum` | `no` | `MLKEM1024` + TLS 1.3 + `AES-256-GCM-SHA384` met; Certificate encrypted under TLS 1.3 or unobserved cleanly. |
| **`PQC_KEM_READY`** | `post_quantum` | `no` | Pure FIPS 203 `MLKEM512`/`768`/`1024` verified, without full CNSA 2.0 `ML-DSA-87` + `AES-256-GCM-SHA384` compliance. |
| **`HYBRID_PQC_READY`** | `hybrid` | `no` | RFC 10024 hybrid (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) verified via `ByteDecode_12` + OpenSSL curve check. |
| **`DRAFT_PQC_DEPRECATED`** | `hybrid` | `unknown` | Deprecated `X25519Kyber768Draft00` (`0x6399`) negotiated; schedule migration to `0x11EC`. |
| **`CLASSICAL_ONLY`** | `vulnerable` | `yes` | Classical ECDHE/X25519/FFDHE or TLS `<= 1.2` negotiated cleanly (sets `client_offered_pqc: true` if client also offered PQC). |
| **`DOWNGRADE_DETECTED`** | `vulnerable` | `yes` | Explicit downgrade: RFC 8446 `DOWNGRD\x01`/`\x00` sentinel, `HelloRetryRequest` stripping PQC for classical, or 5s cross-flow PQC failure -> classical retry. |
| **`CRYPTO_VALIDATION_FAILED`** | `unknown` | `yes` | Missing/mismatched `key_share` length, FIPS 203 coeff `>= 3329`, invalid/small-order ECDH curve key, or `OQS_SIG_verify` failure. |
| **`CLIENT_OFFER_PQC_NO_SERVERHELLO`** | `unknown` | `unknown` | Client offered PQC/hybrid groups, but `ServerHello` was not captured. |
| **`CLIENT_OFFER_CLASSICAL_ONLY`** | `vulnerable` | `unknown` | Client offered classical groups only, and `ServerHello` was not captured. |

<details>
<summary><strong>Supported IANA TLS Named Groups, RFC 10024 Offsets & FIPS 204 OIDs</strong></summary>

#### TLS Key Exchange Groups (`shared/src/constants.cpp`)

| ID | Standard Name | Category | OQS Algorithm | Client `key_share` | Server `key_share` | EK Offset / Len | NIST Level | OID |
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

## CLI, API & Build Reference

<details>
<summary><strong>1. <code>pqc_edge</code> CLI Flags & Environment Variables</strong></summary>

| CLI Flag | Env Override | Default | Description |
| :--- | :--- | :--- | :--- |
| `--pcap <file.pcap>` | — | — | Offline `.pcap` file input |
| `--iface <eth0>` | — | — | Live capture NIC (`-DPQC_ENABLE_LIBPCAP=ON`) |
| `--sensor-id <id>` | — | `edge-sensor-01` | Identifier tagged on every batch |
| `--bpf <filter>` | — | `tcp port 443` | libpcap BPF filter expression |
| `--endpoint <url>` | `PQC_CLOUD_ENDPOINT` | `http://127.0.0.1:8080/v1/verify-batch` | Worker `/v1/verify-batch` URL |
| `--token <bearer>` | `PQC_BEARER_TOKEN` / `PQC_IAM_TOKEN` | `""` | Sent as `Authorization: Bearer <token>` |
| `--iam-token-file <path>` | `PQC_IAM_TOKEN_FILE` | `""` | Refreshable Cloud Run IAM token polled on `401`/`403` |
| `--batch-size <n>` | — | `32` | Max flows per batch (`>= 1`, validated via `from_chars`) |
| `--flush-ms <ms>` | — | `2000` | Max flush wait interval ms (`>= 20`) |
| `--spool-db <path>` | — | `spool.db` | SQLite spool path (`max_spool_batches = 1000`) |
| `--output <path>` | — | `stdout` | Append JSONL verdicts (or artifacts in `--dry-run`) |
| `--cbom-out <path>` | — | `""` | Write deduplicated OWASP CycloneDX 1.6 CBOM JSON |
| `--dry-run` | — | `false` | Parse locally without HTTP POST |

</details>

<details>
<summary><strong>2. <code>pqc_worker</code> Environment & Wire Contract</strong></summary>

- **Environment Variables**:
  - `PORT` (default `8080`): HTTP listen port (`0.0.0.0`).
  - `PQC_BEARER_TOKEN` (optional): Enforces constant-time Bearer token check on `POST /v1/verify-batch`.
  - `PQC_ENABLE_KEM_ENCAPS` (`1` / `true`, default off): Additionally executes `OQS_KEM_encaps` after `ByteDecode_12` modulus and OpenSSL ECDH curve validation.
- **Concurrency & Bounds**:
  - `CPPHTTPLIB_THREAD_POOL_COUNT=8`, `CPPHTTPLIB_ZLIB_SUPPORT` enabled (`cpp-httplib v0.70.0`).
  - Worker pool scales to `std::max(2u, hardware_concurrency)`; cleans up per-thread `liboqs` handles via `OQS_thread_stop()` and wipes buffers with `OQS_MEM_cleanse()`.
  - Decompressed request bodies capped at `kMaxBatchDecompressedBytes = 16 MiB`; responses read by `pqc_edge` capped at the same bound.
- **Endpoints**:
  - `GET /healthz` -> JSON health, `liboqs` version, AVX2 support flag, enabled algorithms.
  - `POST /v1/verify-batch` -> Accepts plain or `gzip` JSON `BatchRequest`; returns `BatchResponse` with verdicts and CycloneDX 1.6 CBOM.

</details>

<details>
<summary><strong>3. Sample JSONL Verdict & CycloneDX 1.6 CBOM</strong></summary>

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
<summary><strong>4. CMake Build Options & Protocol Bounds</strong></summary>

| CMake Option | Default | CI Release/ASan | CI Fuzz | Docker | Purpose |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `PQC_BUILD_EDGE` | `ON` | `ON` | `ON` | `ON` | Build `pqc_edge_lib` + `pqc_edge` |
| `PQC_BUILD_WORKER` | `ON` | `ON` | `OFF` | `ON` | Build `pqc_worker_lib` + `pqc_worker` |
| `PQC_ENABLE_LIBPCAP` | `OFF` | `ON` | `OFF` | `ON` | Enable live NIC capture (`pcap_open_live`) |
| `PQC_BUILD_TESTS` | `ON` | `ON` | `OFF` | `ON` | Register GoogleTest `pqc_tests` target |
| `PQC_BUILD_FUZZERS` | `OFF` | `OFF` | `ON` | `OFF` | Build Clang libFuzzer harnesses |

Compiled safety bounds: `kMaxKeyShareBytes = 8192`, `kMaxTlsHandshakeBytes = 65536`, `kMaxBatchDecompressedBytes = 16 MiB`, `TcpReassembler` `max_flows = 10000`, `flow_ttl_us = 15s`, `64` OOO slots per direction, `-Wall -Wextra -Wpedantic -Werror` (`/W4 /WX` on MSVC).

</details>

---

## Verification, Branches & Deployment

### GitHub Actions CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml))

Every push to `main`, `sys/**`, `feat/**`, or `fix/**` (plus PRs to `main` and weekly Monday checks) runs three jobs:

1. **`Build, ctest (AVX2 liboqs) & E2E PCAP Smoke Test`**: Builds cached `liboqs 0.16.0`, compiles with strict `-Werror`, runs `ctest`, verifies zero `liboqs` dependency on `pqc_edge` via `ldd`, executes `pqc_edge` -> `pqc_worker` on [`tools/pcap_gen.py`](tools/pcap_gen.py) output (`--cbom-out cbom.json`), and runs [`evals/run_evals.py`](evals/run_evals.py) (`tshark -r - -T json -e ...` differential parity, live OpenSSL TLS capture, [`evals/bom-1.6.schema.json`](evals/bom-1.6.schema.json) validation, [`evals/acvp_mlkem_vectors.json`](evals/acvp_mlkem_vectors.json) boundary checks, `--batch-size 0` CLI failure check, and multi-line JSONL advisor handling).
2. **`ASan + UBSan + LSan Memory, Leak & UB Check`**: Compiles and executes both `ctest` and [`evals/run_evals.py`](evals/run_evals.py) under `-fsanitize=address,undefined` with `ASAN_OPTIONS=detect_leaks=1`.
3. **`Clang libFuzzer Corpus & Exploration Gate`**: Compiles `fuzz_tls_parser`, `fuzz_der_cert`, and `fuzz_gzip_json` with `clang++ -fsanitize=fuzzer,address,undefined` and runs seeded exploration over [`evals/corpus/`](evals/corpus/).

### GoogleTest Suite (`tests/`)

| Test File | Coverage |
| :--- | :--- |
| [`test_tls_parser.cpp`](tests/test_tls_parser.cpp) | Non-UTF-8 SNI & `T61String`/`BMPString` DER CN sanitization, mid-stream OOO, 32-bit sequence wraparound, `DLT_LINUX_SLL2` (`276`), ACK-first non-443 repair, IPv4 fragment filtering, late-ClientHello HRR, 5s retry fallback, and LRU eviction. |
| [`test_oqs_verifier.cpp`](tests/test_oqs_verifier.cpp) | Passive vs active `OqsVerifier` (`enable_kem_encaps`), ML-KEM-768 & ML-DSA-87 vectors, FIPS 203 `>= 3329` rejection, OpenSSL `X25519` zero & `P-256` off-curve point rejection, missing `ServerHello` key-share check, and 16-thread safety. |
| [`test_classifier.cpp`](tests/test_classifier.cpp) | `CNSA_2_0_COMPLIANT` dual sig/SPKI OID gate, `PQC_KEM_READY`, non-false-positive `CLASSICAL_ONLY` (`client_offered_pqc`), `DOWNGRADE_DETECTED`, and CycloneDX 1.6 string `algorithms` validation. |
| [`test_batcher.cpp`](tests/test_batcher.cpp) | `--batch-size 0` clamp, zlib spool replay on `503` recovery, immediate drop of `400` poison pills, and `401` refresh via `--iam-token-file`. |
| [`test_e2e_loopback.cpp`](tests/test_e2e_loopback.cpp) | Loopback `CurlTransportClient` <-> `WorkerServer` gzip round-trip, `BatchThreadPool` dispatch, CBOM string refs, and `401` auth spooling. |

### Repository Branch Topology

| Branch | Scope |
| :--- | :--- |
| `main` | Integration & release trunk (all 3 CI, sanitizer & libFuzzer gates green) |
| `sys/shared-wire` | `shared/` (`WireCursor`, IANA specs, UTF-8 codecs, gzip, JSON wire contracts) |
| `sys/edge-sensor` | `edge_sensor/` (`pcap_reader`, `FlowTuple` reassembler, TLS/DER parser, WAL batcher) |
| `sys/cloud-worker` | `cloud_worker/` (`OqsVerifier`, OpenSSL ECDH checks, 10-tier classifier, CBOM builder) |
| `sys/infra-ci-docs` | `.github/workflows/ci.yml`, `cloudbuild.yaml`, `infra/`, `evals/`, `fuzz/`, `tools/`, `README.md` |
| `feat/live-tls13-sslkeylog` | Roadmap: TLS 1.3 `SSLKEYLOGFILE` decryption for `CNSA_2_0_COMPLIANT` audit |
| `feat/active-sni-probe` | Roadmap: Out-of-band `ACTIVE_SNI_PROBE` X.509 certificate collection |

### Google Cloud Run Gen2 Deployment ([`cloudbuild.yaml`](cloudbuild.yaml) & [`infra/deploy_cloud_run.ps1`](infra/deploy_cloud_run.ps1))

Requires an authenticated `gcloud` session and a billing-enabled project (`E2_HIGHCPU_8` remote build, deployed with `--min=0 --max=3 --cpu=2 --memory=2Gi --execution-environment=gen2 --cpu-throttling --no-allow-unauthenticated`).

```powershell
.\infra\deploy_cloud_run.ps1 -ProjectId "<YOUR_GCP_PROJECT_ID>" -Region us-central1

$env:PQC_IAM_TOKEN = gcloud auth print-identity-token --audiences="https://<CLOUD_RUN_URL>"
./pqc_edge --pcap capture.pcap --endpoint "https://<CLOUD_RUN_URL>/v1/verify-batch" --output verdicts.jsonl
```

---

## Troubleshooting

<details>
<summary><strong>Known platform quirks & operational tips</strong></summary>

- **`tshark` permission error (`exit code 3`) on Ubuntu 24.04+/26.04**: Ubuntu ships an AppArmor profile on `/usr/bin/tshark` blocking direct workspace opens; pipe PCAPs via stdin (`tshark -r - -Y "tls.handshake.type == 1" < sample_pqc.pcap`) or use `capinfos`.
- **HTTP `415 Unsupported Media Type` on custom `cpp-httplib` builds**: `cpp-httplib v0.70.0` decompresses `Content-Encoding: gzip` internally; keep `CPPHTTPLIB_ZLIB_SUPPORT` defined in [`cloud_worker/CMakeLists.txt`](cloud_worker/CMakeLists.txt).
- **`"Live capture unavailable: binary built without PQC_ENABLE_LIBPCAP=ON"`**: Rebuild with `-DPQC_ENABLE_LIBPCAP=ON` and `libpcap-dev`, or pass offline captures via `--pcap`.
- **TLS 1.3 `MLKEM1024` yields `CNSA_2_0_KEM_ONLY`**: Because TLS 1.3 encrypts the server `Certificate` message, passive capture verifies the KEM (`0x0202`) + cipher (`0x1302`); full `CNSA_2_0_COMPLIANT` requires plaintext cert OID/SPKI verification (TLS 1.2, `SSLKEYLOG`, or active probe).
- **`.pcapng` files**: Built-in offline reader supports standard `libpcap` (`0xa1b2c3d4`, `0xd4c3b2a1`, nanosecond `0xa1b23c4d`); convert via `editcap -F pcap input.pcapng output.pcap`.

</details>

---

## License

Licensed under the **Apache License, Version 2.0** ([`LICENSE`](LICENSE)) — `Copyright 2026 rishibagale`.

Third-party libraries retain their respective licenses (`liboqs`, `cpp-httplib`, `nlohmann/json`, `OpenSSL`, `libcurl`, `libpcap`, `zlib`, `SQLite3`, and `GoogleTest`).
