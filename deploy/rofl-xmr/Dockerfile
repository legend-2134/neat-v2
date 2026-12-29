# syntax=docker/dockerfile:1.7
# Reproducible multi-stage linux/amd64 Oasis ROFL TDX enclave image for `neat-xmr-rofl` (v3.3).

FROM --platform=$BUILDPLATFORM rust:slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a AS builder

ARG BUILDARCH
WORKDIR /src
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates pkg-config gcc libc6-dev; \
    if [ "${BUILDARCH}" != "amd64" ]; then \
      apt-get install -y --no-install-recommends gcc-x86-64-linux-gnu libc6-dev-amd64-cross binutils-x86-64-linux-gnu; \
      rustup target add x86_64-unknown-linux-gnu; \
    fi; \
    rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY apps apps
COPY programs/xmr-ptlc programs/xmr-ptlc

ENV CARGO_TERM_COLOR=never
RUN set -eux; \
    if [ "${BUILDARCH}" = "amd64" ]; then \
      cargo build --release --locked --bin neat-xmr-rofl --target x86_64-unknown-linux-gnu; \
      strip /src/target/x86_64-unknown-linux-gnu/release/neat-xmr-rofl; \
    else \
      export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc; \
      export CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc; \
      export AR_x86_64_unknown_linux_gnu=x86_64-linux-gnu-ar; \
      cargo build --release --locked --bin neat-xmr-rofl --target x86_64-unknown-linux-gnu; \
      x86_64-linux-gnu-strip /src/target/x86_64-unknown-linux-gnu/release/neat-xmr-rofl; \
    fi

FROM --platform=linux/amd64 debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime

WORKDIR /app
COPY --from=builder --chmod=0444 /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder --chmod=0555 /src/target/x86_64-unknown-linux-gnu/release/neat-xmr-rofl /app/neat-xmr-rofl

USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/app/neat-xmr-rofl"]
CMD ["--appd-socket", "/run/rofl-appd.sock", "--http-bind", "0.0.0.0:8080"]
