# PQC Readiness Network Scanner (C++20 Edge-to-Cloud)

Lightweight, split-plane Post-Quantum Cryptography (PQC) network readiness scanner:

- **`edge_sensor/` (`pqc_edge`)**: Zero-crypto C++20 passive TLS probe (`libpcap` live capture or dependency-free offline `.pcap` reader) with bounded 4-tuple TCP stream reassembly for fragmented `>1,400 B` `X25519MLKEM768` `ClientHello`s, RFC 8446 `HelloRetryRequest` / `DOWNGRD` detection, gzipped HTTP/2 batching, and SQLite dead-letter spooling.
- **`cloud_worker/` (`pqc_worker`)**: CPU-optimized C++20 microservice for Google Cloud Run Gen2 x86_64 compiled with **Open Quantum Safe `liboqs 0.16.0`** (`OQS_DIST_BUILD=ON`, `OQS_USE_AVX2_INSTRUCTIONS=ON`). Validates FIPS 203 `ByteDecode_12` modulus & `OQS_KEM_encaps`, verifies ML-DSA X.509 signatures via `OQS_SIG_verify`, classifies connections (`CNSA_2_0_COMPLIANT` -> `DOWNGRADE_DETECTED`), and exports **CycloneDX 1.6 CBOM** JSON.
- **`shared/` (`pqc_shared`)**: Canonical IANA TLS code points, RFC 10024 hybrid offsets, FIPS 203/204 constants, gzip helpers, and JSON wire contracts.
- **`tools/`**: Python PCAP fixture generator (`pcap_gen.py`) and optional Gemini API remediation advisor (`gemini_advisor.py`).

## Remote Build & Verification (Cloud Build)

All C++20 compilation (`liboqs`, `OpenSSL 3`, `libcurl`, `GoogleTest`) runs remotely inside Google Cloud Build (`cloudbuild.yaml`):

```powershell
# 1. Generate synthetic fragmented PQC test fixture locally
python tools/pcap_gen.py --out tests/fixtures/sample_pqc.pcap

# 2. Build, run ctest (including real AVX2 liboqs tests), and deploy to Cloud Run
.\infra\deploy_cloud_run.ps1 -ProjectId <YOUR_PROJECT_ID> -Region us-central1
```
