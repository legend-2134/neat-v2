# syntax=docker/dockerfile:1.7
# Unified reproducible linux/amd64 Oasis ROFL Intel TDX enclave image for `neat-xmr-rofl` (v3.4).
# Combines the stripped Rust supervisor + BasicSwap 0.19.7 --light inside ONE container so:
#   - BasicSwap's 24-word BIP-39 seed is derived strictly in RAM from `/run/rofl-appd.sock` (zero log leak).
#   - Loopback `127.0.0.1:12700` is guaranteed same-netns across restarts (zero Podman `network_mode: service:` bug).
#   - Read-only SQLite WAL extraction reads `/coindata/db.sqlite?mode=ro` locally inside TDX.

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
COPY .cargo .cargo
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

# Pinned immutable linux/amd64 BasicSwap 0.19.7 --light runtime base (GPG-verified Particl/BTC/LTC/Monero 0.18.5.5)
FROM --platform=linux/amd64 ghcr.io/legend-2134/neat-rofl@sha256:c8e2d9db79851df1a3f79ec2353142f189c5e6d193023134628f91672c775823 AS runtime

USER root
WORKDIR /app
# Patch BasicSwap 0.19.7 Electrum periodic full-scan (every 3rd cycle instead of 6th — avoids O(N) Fulcrum ban!)
# and assert the upstream rescan cursor.execute typo patch succeeds cleanly (fixes XMR-P1-4 & P2-3!).
RUN /opt/venv/bin/python - <<'PY'
btc_p = "/opt/venv/lib/python3.13/site-packages/basicswap/interface/btc/btc.py"
with open(btc_p, "r") as f:
    s = f.read()
old = "do_full_scan = scan_counter % 6 == 0"
assert old in s, "expected do_full_scan line in btc.py"
s = s.replace(old, "do_full_scan = scan_counter % 3 == 0", 1)
with open(btc_p, "w") as f:
    f.write(s)

bs_p = "/opt/venv/lib/python3.13/site-packages/basicswap/basicswap.py"
with open(bs_p, "r") as f:
    s2 = f.read()
old2 = 'self.execute(\n                    cursor,\n                    "DELETE FROM wallet_watch_only WHERE coin_type = ?",'
assert old2 in s2, "expected self.execute typo in basicswap.py"
s2 = s2.replace(
    old2,
    'cursor.execute(\n                    "DELETE FROM wallet_watch_only WHERE coin_type = ?",',
    1,
)
with open(bs_p, "w") as f:
    f.write(s2)
PY
COPY --from=builder --chmod=0555 /src/target/x86_64-unknown-linux-gnu/release/neat-xmr-rofl /app/neat-xmr-rofl
COPY --chmod=0555 deploy/rofl-xmr/entrypoint-xmr-tdx.sh /usr/local/bin/entrypoint-xmr-tdx.sh

ENV DATADIRS=/coindata
ENV STATE_DIR=/data
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/entrypoint-xmr-tdx.sh"]
CMD ["--appd-socket", "/run/rofl-appd.sock", "--http-bind", "0.0.0.0:8080"]
