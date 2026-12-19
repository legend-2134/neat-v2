#!/usr/bin/env bash
# GATE 5: everything, from scratch, with 0 failures and 0 warnings.
set -euo pipefail
cd "$(dirname "$0")/.."
echo "### 1. Lean proofs + axiom audit + vectors";  ./formal/check.sh | tail -3
if (cd formal && PATH="$HOME/.elan/bin:$PATH" lake build 2>&1 | grep -q "warning"); then echo "FAIL: Lean warnings" >&2; exit 1; fi
echo "### 2. SBPFv3 program";                       ./scripts/build-program.sh 2>&1 | tail -1
echo "### 3. program host unit tests";               (cd programs/xmr-ptlc && cargo test -q 2>&1 | grep "test result")
echo "### 4. workspace tests";                       cargo test --workspace -q 2>&1 | grep -E "test result|FAILED|panicked"
echo "### 5. wasm32 check (xmr-core)";               cargo check -q -p xmr-core --target wasm32-unknown-unknown
echo "### 6. warnings";
W=$(cargo clippy --workspace --all-targets 2>&1 | grep -c "^warning" || true)
[ "$W" = "0" ] || { echo "FAIL: $W clippy warnings" >&2; exit 1; }
echo "clippy: 0 warnings"
echo "ALL GATES GREEN"
