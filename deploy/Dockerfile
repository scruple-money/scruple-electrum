# Multi-stage production Dockerfile for scruple-electrum
#
# Because Cargo.toml references the local sibling `scruple` crate (`path = "../scruple"`),
# build from the parent directory containing both `scruple/` and `scruple-electrum/`:
#
#   docker build -f scruple-electrum/deploy/Dockerfile -t scruple-electrum:latest .

FROM rust:1.88-bookworm AS builder

# cmake + g++ are only needed in the builder stage for scruple's randomx-rs dependency;
# scruple-electrum itself adds only pure-Rust crates.
RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake \
    g++ \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Copy sibling workspace sources
COPY scruple /build/scruple
COPY scruple-electrum /build/scruple-electrum

WORKDIR /build/scruple-electrum
RUN cargo build --release --locked --bin scruple-electrum

# ---------------------------------------------------------------------------
# Minimal hardened non-root runtime image
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 scruple \
    && useradd --system --uid 10001 --gid scruple --home-dir /data --shell /usr/sbin/nologin scruple \
    && mkdir -p /data /node-data \
    && chown -R scruple:scruple /data

COPY --from=builder /build/scruple-electrum/target/release/scruple-electrum /usr/local/bin/scruple-electrum

USER scruple:scruple
WORKDIR /data

ENV SCRUPLE_ELECTRUM_LISTEN=0.0.0.0:50001 \
    SCRUPLE_ELECTRUM_DATA_DIR=/data \
    SCRUPLE_ELECTRUM_LOG_LEVEL=info

EXPOSE 50001

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:50001/health || exit 1

ENTRYPOINT ["/usr/local/bin/scruple-electrum"]
