# syntax=docker/dockerfile:1.7
# Reproducible multi-stage linux/amd64 Oasis ROFL TDX enclave image for `neat-rofl`.
# Embeds Railgun's unmodified production `01x02.zkey`, `01x02.wasm`, and `01x02.vkey.json`
# with hard SHA-256 verification at build time (zero external runtime dependencies).

# Stage 1: Reproducible Rust release build (pinned Rust 1.100.1 slim-bookworm)
# Runs natively on $BUILDPLATFORM and always emits a stripped x86_64-unknown-linux-gnu ELF binary.
FROM --platform=$BUILDPLATFORM rust:slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a AS builder

ARG BUILDARCH
WORKDIR /src
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates curl brotli pkg-config gcc libc6-dev; \
    if [ "${BUILDARCH}" != "amd64" ]; then \
      apt-get install -y --no-install-recommends gcc-x86-64-linux-gnu libc6-dev-amd64-cross binutils-x86-64-linux-gnu; \
      rustup target add x86_64-unknown-linux-gnu; \
    fi; \
    rm -rf /var/lib/apt/lists/*

# Copy workspace manifests & Cargo members (.dockerignore excludes target/, apps/web/, spikes/, contracts/)
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY apps apps
COPY programs/xmr-ptlc programs/xmr-ptlc

# Build locked release binary targeting linux/amd64 (x86_64-unknown-linux-gnu)
ENV CARGO_TERM_COLOR=never
RUN set -eux; \
    if [ "${BUILDARCH}" = "amd64" ]; then \
      cargo build --release --locked --bin neat-rofl --target x86_64-unknown-linux-gnu; \
      strip /src/target/x86_64-unknown-linux-gnu/release/neat-rofl; \
    else \
      export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc; \
      export CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc; \
      export AR_x86_64_unknown_linux_gnu=x86_64-linux-gnu-ar; \
      cargo build --release --locked --bin neat-rofl --target x86_64-unknown-linux-gnu; \
      x86_64-linux-gnu-strip /src/target/x86_64-unknown-linux-gnu/release/neat-rofl; \
    fi

# Fetch & SHA-256 verify Railgun production 01x02 artifacts (IPFS QmUsmnK4PFc7zDp2cmC4wBZxYLjNyRgWfs5GNcJJ2uLcpU)
WORKDIR /artifacts
ARG RAILGUN_IPFS_BASE="https://ipfs-lb.com/ipfs/QmUsmnK4PFc7zDp2cmC4wBZxYLjNyRgWfs5GNcJJ2uLcpU"
RUN set -eu; \
    curl -fsSL "${RAILGUN_IPFS_BASE}/circuits/01x02/zkey.br" -o zkey.br && brotli -d zkey.br -o 01x02.zkey && rm zkey.br; \
    curl -fsSL "${RAILGUN_IPFS_BASE}/prover/snarkjs/01x02.wasm.br" -o wasm.br && brotli -d wasm.br -o 01x02.wasm && rm wasm.br; \
    curl -fsSL "${RAILGUN_IPFS_BASE}/circuits/01x02/vkey.json" -o 01x02.vkey.json; \
    printf '%s\n' \
      "8ef8e7abcfb5e60fb593d4d961657465f498435a0835adef05acc09534d7557b  01x02.zkey" \
      "6ce87ddb4e33cff9564338a8b1f58047b22809e5d198f243c777d1aa4eaaa1e3  01x02.wasm" \
      "9369fa6ad3d7a1becf4b10cf4bd6a7eb83725cfb5cf75a08b191c5bc2cd479f4  01x02.vkey.json" \
      | sha256sum -c -

# Stage 2: Minimal distroless-grade linux/amd64 runtime image (zero RUN drift, non-root, read-only friendly)
FROM --platform=linux/amd64 debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime

WORKDIR /app/artifacts
WORKDIR /app
COPY --from=builder --chmod=0444 /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder --chmod=0555 /src/target/x86_64-unknown-linux-gnu/release/neat-rofl /app/neat-rofl
COPY --from=builder --chmod=0444 /artifacts/01x02.zkey /app/artifacts/01x02.zkey
COPY --from=builder --chmod=0444 /artifacts/01x02.wasm /app/artifacts/01x02.wasm
COPY --from=builder --chmod=0444 /artifacts/01x02.vkey.json /app/artifacts/01x02.vkey.json

USER 10001:10001

EXPOSE 8080
ENTRYPOINT ["/app/neat-rofl"]
CMD ["--appd-socket", "/run/rofl-appd.sock", "--wasm-01x02", "/app/artifacts/01x02.wasm", "--zkey-01x02", "/app/artifacts/01x02.zkey"]
