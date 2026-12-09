# PQC Readiness Scanner — Project Engineering Rules

## Split-Plane Boundary & Security Invariants
- Never link `liboqs` or OpenSSL into `edge_sensor/` (`pqc_edge`); cryptographic math (`OQS_KEM`, `OQS_SIG`) belongs exclusively in `cloud_worker/`.
- Enforce explicit byte bounds on all untrusted wire inputs (`WireCursor` / `std::span`), SQLite queues, and decompressed payloads (`kMaxBatchDecompressedBytes`).
- Any change to HTTP transport compression/headers (`AsyncBatcher` / `WorkerServer`) must preserve `CPPHTTPLIB_ZLIB_SUPPORT` alongside the `0x1F 0x8B` gzip magic guard and pass a real loopback `CurlTransportClient` <-> `WorkerServer` test (not mocks alone).

## Authentic Systems C++20 Style
- Avoid repetitive textbook boilerplate and obvious step-by-step narrating comments (`// Initialize...`, `// Memory cleanup`). Document *why* via protocol/concurrency invariants (RFC 8446, FIPS 203/204, X.690, thread lifetimes).
- Avoid heap-allocating strings per packet on hot paths (use POD `FlowTuple` keys, `WireCursor`, and `string_view`), per-handshake crypto handle churn (`thread_local` OQS caches tied to `OQS_thread_stop()`), and per-request `std::async` thread creation.

## Host Environment Constraints (Windows PowerShell 5.1)
- No local `gcc`/`clang`/`cmake`/`tshark` exists on this host; run all C++20 builds, `ctest`, and ASan/UBSan checks remotely via GitHub Actions (`.github/workflows/ci.yml`).
- Never use `&&` or `||` in PowerShell 5.1 commands. Do not append `2>&1` to `git push` (Git writes progress to stderr and triggers `NativeCommandError`).
- Keep external repository `README.md` links strictly relative (never `file:///` paths), and verify Mermaid labels have no embedded HTML tags.
