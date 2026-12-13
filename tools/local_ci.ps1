<#
.SYNOPSIS
Builds and runs the PQC Readiness Scanner test, sanitizer, differential eval, and libFuzzer suites in Docker.
Requires Docker Desktop Linux containers daemon running on Windows.
#>
param(
    [ValidateSet("all", "test", "asan", "fuzz")]
    [string]$Mode = "all",
    [int]$FuzzSeconds = 10
)

$ErrorActionPreference = "Stop"

docker info *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Error "Docker daemon is not running. Start Docker Desktop or push to GitHub Actions (.github/workflows/ci.yml)."
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

$ContainerScript = @'
set -euo pipefail
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
  build-essential clang cmake ninja-build pkg-config git \
  libssl-dev libcurl4-openssl-dev libpcap-dev libsqlite3-dev zlib1g-dev \
  python3-jsonschema tshark

if [ ! -f /opt/liboqs/lib/liboqs.so ]; then
  git clone --depth=1 --branch 0.16.0 https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs-src
  cmake -GNinja -S /tmp/liboqs-src -B /tmp/liboqs-build \
    -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DOQS_DIST_BUILD=ON \
    -DOQS_USE_AVX2_INSTRUCTIONS=ON -DCMAKE_INSTALL_PREFIX=/opt/liboqs
  cmake --build /tmp/liboqs-build --parallel "$(nproc)"
  cmake --install /tmp/liboqs-build
fi

export CMAKE_PREFIX_PATH=/opt/liboqs
export LD_LIBRARY_PATH=/opt/liboqs/lib:${LD_LIBRARY_PATH:-}

if [ "$MODE" = "all" ] || [ "$MODE" = "test" ]; then
  cmake -GNinja -S /workspace -B /tmp/build-rel -DCMAKE_BUILD_TYPE=Release \
    -DPQC_BUILD_EDGE=ON -DPQC_ENABLE_LIBPCAP=ON -DPQC_BUILD_WORKER=ON -DPQC_BUILD_TESTS=ON
  cmake --build /tmp/build-rel --parallel "$(nproc)"
  ctest --test-dir /tmp/build-rel --output-on-failure
  python3 /workspace/evals/run_evals.py \
    --edge-bin /tmp/build-rel/edge_sensor/pqc_edge \
    --worker-bin /tmp/build-rel/cloud_worker/pqc_worker
fi

if [ "$MODE" = "all" ] || [ "$MODE" = "asan" ]; then
  cmake -GNinja -S /workspace -B /tmp/build-asan -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" \
    -DPQC_BUILD_EDGE=ON -DPQC_ENABLE_LIBPCAP=ON -DPQC_BUILD_WORKER=ON -DPQC_BUILD_TESTS=ON
  cmake --build /tmp/build-asan --parallel "$(nproc)"
  ASAN_OPTIONS=detect_leaks=1 ctest --test-dir /tmp/build-asan --output-on-failure
fi

if [ "$MODE" = "all" ] || [ "$MODE" = "fuzz" ]; then
  cmake -GNinja -S /workspace -B /tmp/build-fuzz -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DCMAKE_CXX_COMPILER=clang++ \
    -DCMAKE_CXX_FLAGS="-fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer" \
    -DPQC_BUILD_EDGE=ON -DPQC_ENABLE_LIBPCAP=OFF -DPQC_BUILD_WORKER=OFF -DPQC_BUILD_TESTS=OFF -DPQC_BUILD_FUZZERS=ON
  cmake --build /tmp/build-fuzz --parallel "$(nproc)"
  /tmp/build-fuzz/fuzz/fuzz_tls_parser /workspace/evals/corpus/tls_parser -max_total_time="$FUZZ_SECS"
  /tmp/build-fuzz/fuzz/fuzz_der_cert /workspace/evals/corpus/der_cert -max_total_time="$FUZZ_SECS"
  /tmp/build-fuzz/fuzz/fuzz_gzip_json /workspace/evals/corpus/gzip_json -max_total_time="$FUZZ_SECS"
fi
'@

$ContainerScript = $ContainerScript -replace "`r`n", "`n"
docker run --rm -e MODE="$Mode" -e FUZZ_SECS="$FuzzSeconds" -v "${RepoRoot}:/workspace" ubuntu:24.04 bash -c $ContainerScript
