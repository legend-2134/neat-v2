#!/usr/bin/env bash
# Every gate, one command, 0 failures and 0 warnings.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$PATH"

echo "### Gate 1: Lean proofs + axiom audit + vectors"
./formal/check.sh | tail -3
if (cd formal && lake build 2>&1 | grep -q "warning"); then echo "FAIL: Lean warnings" >&2; exit 1; fi

echo "### Gate 2: SBPFv3 program (< 25 KB, no dalek/borsh) + host tests + Lean vector replay"
./scripts/build-program.sh 2>&1 | tail -1
OUT=$(cd programs/xmr-ptlc && cargo test -q 2>&1); echo "$OUT" | grep "test result: ok. 3"
cargo test -q -p swap-sim --test differential --test constants 2>&1 | grep -E "test result|FAILED|panicked"

echo "### Gate 3: xmr-core (incl. official Monero vectors) + wasm32"
cargo test -q -p xmr-core 2>&1 | grep -E "test result: ok. [1-9]|FAILED|panicked"
cargo check -q -p xmr-core --target wasm32-unknown-unknown

echo "### Gate 4: rfq-engine"
cargo test -q -p rfq-engine 2>&1 | grep -E "test result: ok. [1-9]|FAILED|panicked"

echo "### Gate 5: red team + e2e + split&sweep + wasm-binding cross-checks"
cargo test -q -p swap-sim --test redteam --test e2e --test split_sweep --test wasm_bindings 2>&1 | grep -E "test result|FAILED|panicked"

echo "### Gate 7: thorchain-router (unit + mocked THORNode + HybridRouter) + wasm32 core"
cargo test -q -p thorchain-router 2>&1 | grep -E "test result: ok. [1-9]|FAILED|panicked"
cargo check -q -p thorchain-router --target wasm32-unknown-unknown --no-default-features

echo "### Gate 10: xmr-signer-wasm (decoys fail-closed, CLSAG+BP+ signing) + wasm32 + memoless-relay guards"
cargo test -q -p xmr-signer-wasm 2>&1 | grep -E "test result: ok. [1-9]|FAILED|panicked"
cargo check -q -p xmr-signer-wasm --target wasm32-unknown-unknown
(cd apps/memoless-relay && [ -d node_modules ] || npm ci --no-fund --no-audit >/dev/null)
(cd apps/memoless-relay && npx tsc --noEmit && npx vitest run 2>&1 | grep -E "Tests ")

echo "### Gate 11: otc-board (anti-spam, secret rejection) + maker-daemon + ptlc-solver E2E on LiteSVM"
cargo test -q -p otc-board -p maker-daemon -p ptlc-solver 2>&1 | grep -E "test result: ok. [1-9]|FAILED|panicked"
echo "(smoke: real otc-board binary + web client, signed offer/take/R1/R2/reads)"
(cd apps/web && [ -d node_modules ] || npm ci --no-fund --no-audit >/dev/null)
(cd apps/web && npm run -s wasm >/dev/null 2>&1 && OTC_SMOKE=1 npx vitest run src/__tests__/otc.smoke.test.ts 2>&1 | grep -E "Tests ")

echo "### thor-bootstrap CLI (offline; dry-run default, 0.40 SOL cap)"
(cd scripts/thor-bootstrap && [ -d node_modules ] || npm ci --no-fund --no-audit >/dev/null)
(cd scripts/thor-bootstrap && npm run -s typecheck && npx vitest run 2>&1 | grep -E "Tests ")

echo "### Gate 8: xmr-wasm (native tests + wasm32) + apps/web (wasm-bindgen, typecheck, tests, build)"
cargo test -q -p xmr-wasm 2>&1 | grep -E "test result: ok. [1-9]|FAILED|panicked"
cargo check -q -p xmr-wasm --target wasm32-unknown-unknown
(cd apps/web && [ -d node_modules ] || npm ci --no-fund --no-audit >/dev/null)
(cd apps/web && npm run -s wasm >/dev/null 2>&1 && npm run -s signer-wasm >/dev/null 2>&1 && npm run -s typecheck && npx vitest run 2>&1 | grep -E "Tests " && npm run -s build 2>&1 | grep -E "built in|error")

echo "### Warnings"
W=$(cargo clippy --workspace --all-targets 2>&1 | grep -c "^warning" || true)
[ "$W" = "0" ] || { echo "FAIL: $W clippy warnings" >&2; exit 1; }
echo "clippy: 0 warnings"
echo "ALL GATES GREEN"
