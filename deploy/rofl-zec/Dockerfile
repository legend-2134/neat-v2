# syntax=docker/dockerfile:1.7
# Hardened Single-Container Intel TDX Enclave Image for `neat-zec-rofl` v4.0 (Zcash Ironwood NU8)
# Bundles:
#   1. `/app/neat-zec-rofl` (Rust supervisor + Axum PQ relay + Sapphire Deoxys-II + Jupiter/1Click driver)
#   2. `/usr/local/bin/zingolib-cli` (zingolib v9.0.0-rc.0 NU8 Ironwood + Halo 2 + ZIP-320 TEX, direct TLS)

FROM rust:slim-bookworm AS zingo-builder
WORKDIR /zingo
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates git pkg-config libssl-dev cmake clang build-essential protobuf-compiler; \
    rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 --branch zingolib_v9.0.0-rc.0 https://github.com/zingolabs/zingolib.git /zingo/src
WORKDIR /zingo/src
RUN cargo build --release -p zingolib-cli --no-default-features --features nakednet-test-mode && \
    strip /zingo/src/target/release/zingolib-cli

FROM rust:slim-bookworm AS rofl-builder
WORKDIR /src
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates pkg-config libssl-dev; \
    rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY .cargo .cargo
COPY crates crates
COPY apps apps
COPY programs/xmr-ptlc programs/xmr-ptlc
RUN cargo build --release --locked --bin neat-zec-rofl --target x86_64-unknown-linux-gnu && \
    strip /src/target/x86_64-unknown-linux-gnu/release/neat-zec-rofl

FROM debian:bookworm-slim AS runtime
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates; \
    rm -rf /var/lib/apt/lists/*; \
    mkdir -p /app /data && chmod 700 /data

COPY --from=zingo-builder /zingo/src/target/release/zingolib-cli /usr/local/bin/zingolib-cli
COPY --from=rofl-builder /src/target/x86_64-unknown-linux-gnu/release/neat-zec-rofl /app/neat-zec-rofl

WORKDIR /app
EXPOSE 8080
ENV RUST_BACKTRACE=0
ENTRYPOINT ["/app/neat-zec-rofl"]
