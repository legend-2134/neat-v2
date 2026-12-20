# syntax=docker/dockerfile:1.7
# Reproducible multi-stage linux/amd64 Oasis ROFL TDX enclave image for `neat-rofl`.
# Embeds Railgun's unmodified production `01x02.zkey`, `01x02.wasm`, and `01x02.vkey.json`
# with hard SHA-256 verification at build time (zero external runtime dependencies).

# Stage 1: Reproducible Rust release build (pinned Debian Bookworm slim + Rust 1.96)
FROM --platform=linux/amd64 rust:1.96-slim-bookworm@sha256:6b2a6d4951404e714c475617843698836922d97149a01d074074896c0094d905 AS builder

WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl brotli pkg-config \
    && rm -rf /var/lib/apt/lists/*

# Copy workspace manifests + crates needed for neat-rofl
COPY Cargo.toml Cargo.lock ./
COPY crates/neat-coprover crates/neat-coprover
COPY crates/neat-rofl crates/neat-rofl

# Build static-friendly release binary with deterministic codegen
ENV CARGO_TERM_COLOR=never
RUN cargo build --release --locked --bin neat-rofl \
    && strip /src/target/release/neat-rofl

# Fetch & SHA-256 verify Railgun production 01x02 artifacts (IPFS QmUsmnK4PFc7zDp2cmC4wBZxYLjNyRgWfs5GNcJJ2uLcpU)
WORKDIR /artifacts
ARG RAILGUN_IPFS_BASE="https://ipfs-lb.com/ipfs/QmUsmnK4PFc7zDp2cmC4wBZxYLjNyRgWfs5GNcJJ2uLcpU"
RUN set -euo pipefail; \
    curl -fsSL "${RAILGUN_IPFS_BASE}/circuits/01x02/zkey.br" -o zkey.br && brotli -d zkey.br -o 01x02.zkey && rm zkey.br; \
    curl -fsSL "${RAILGUN_IPFS_BASE}/circuits/01x02/wasm.br" -o wasm.br && brotli -d wasm.br -o 01x02.wasm && rm wasm.br; \
    curl -fsSL "${RAILGUN_IPFS_BASE}/circuits/01x02/vkey.json" -o 01x02.vkey.json; \
    printf '%s\n' \
      "8ef8e7abcfb5e60fb593d4d961657465f498435a0835adef05acc09534d7557b  01x02.zkey" \
      "6ce87ddb4e33cff9564338a8b1f58047b22809e5d198f243c777d1aa4eaaa1e3  01x02.wasm" \
      "9369fa6ad3d7a1becf4b10cf4bd6a7eb83725cfb5cf75a08b191c5bc2cd479f4  01x02.vkey.json" \
      | sha256sum -c -

# Stage 2: Minimal distroless-grade runtime image (non-root, read-only friendly)
FROM --platform=linux/amd64 debian:bookworm-slim@sha256:98f4b71de414932439ac6ac690d7060df1f27161073c5036a7553723881bffbe AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -s /usr/sbin/nologin neat

WORKDIR /app
COPY --from=builder /src/target/release/neat-rofl /app/neat-rofl
COPY --from=builder /artifacts/01x02.zkey /app/artifacts/01x02.zkey
COPY --from=builder /artifacts/01x02.wasm /app/artifacts/01x02.wasm
COPY --from=builder /artifacts/01x02.vkey.json /app/artifacts/01x02.vkey.json

RUN chmod 0555 /app/neat-rofl && chmod 0444 /app/artifacts/01x02.*
USER 10001:10001

EXPOSE 8080
ENTRYPOINT ["/app/neat-rofl"]
CMD ["--appd-socket", "/run/rofl-appd.sock", "--wasm-01x02", "/app/artifacts/01x02.wasm", "--zkey-01x02", "/app/artifacts/01x02.zkey"]
