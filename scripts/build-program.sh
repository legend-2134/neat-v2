#!/usr/bin/env bash
# Build the escrow for SBPFv3 with the final v3 ELF layout (platform-tools v1.59).
set -euo pipefail
cd "$(dirname "$0")/../programs/xmr-ptlc"
cargo build-sbf --tools-version v1.59 --arch v3 --sbf-out-dir ../../target/deploy
SO=../../target/deploy/xmr_ptlc.so
BYTES=$(wc -c < "$SO" | tr -d ' ')
RENT=$(( (BYTES + 173) * 2575 + 422300 ))
echo "xmr_ptlc.so: $BYTES bytes; SIMD-0437 step-3 deploy rent: $RENT lamports"
[ "$BYTES" -lt 25600 ] || { echo "FAIL: binary >= 25 KB budget" >&2; exit 1; }
if grep -qE '^name = "(curve25519-dalek|borsh)"' Cargo.lock; then
  echo "FAIL: curve25519-dalek or borsh in program lockfile" >&2; exit 1
fi
