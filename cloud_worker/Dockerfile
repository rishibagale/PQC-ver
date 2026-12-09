FROM debian:bookworm-slim AS builder

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    cmake \
    git \
    libcurl4-openssl-dev \
    libpcap-dev \
    libsqlite3-dev \
    libssl-dev \
    ninja-build \
    pkg-config \
    zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

# Build liboqs 0.16.0 with runtime CPU dispatch + AVX2 acceleration (no -march=native)
RUN git clone --depth=1 --branch 0.16.0 https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs \
    && cmake -GNinja -S /tmp/liboqs -B /tmp/liboqs/build \
        -DBUILD_SHARED_LIBS=ON \
        -DOQS_BUILD_ONLY_LIB=ON \
        -DOQS_DIST_BUILD=ON \
        -DOQS_USE_AVX2_INSTRUCTIONS=ON \
        -DCMAKE_INSTALL_PREFIX=/usr/local \
    && cmake --build /tmp/liboqs/build --parallel "$(nproc)" \
    && cmake --install /tmp/liboqs/build \
    && ldconfig \
    && rm -rf /tmp/liboqs

WORKDIR /src
COPY CMakeLists.txt ./
COPY shared ./shared
COPY cloud_worker ./cloud_worker
COPY edge_sensor ./edge_sensor
COPY tests ./tests

RUN cmake -GNinja -B /src/build \
        -DCMAKE_BUILD_TYPE=Release \
        -DPQC_BUILD_EDGE=ON \
        -DPQC_ENABLE_LIBPCAP=ON \
        -DPQC_BUILD_WORKER=ON \
        -DPQC_BUILD_TESTS=ON \
    && cmake --build /src/build --parallel "$(nproc)" \
    && ctest --test-dir /src/build --output-on-failure

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    libssl3 \
    zlib1g \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --no-create-home pqcworker

COPY --from=builder /usr/local/lib/liboqs.so* /usr/local/lib/
COPY --from=builder /src/build/cloud_worker/pqc_worker /usr/local/bin/pqc_worker
RUN ldconfig

USER pqcworker
ENV PORT=8080
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/pqc_worker"]
