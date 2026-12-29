#!/usr/bin/env bash
# Audit script for Neat v2 Lean 4 formal proofs: zero sorry, zero warnings, standard axioms only.
set -euo pipefail
cd "$(dirname "$0")"
export PATH="$HOME/.elan/bin:$PATH"

echo "== 1. Source audit (sorry / admit / axiom) =="
if grep -nE '\bsorry\b|\badmit\b|^\s*(private |protected )?axiom\b' NeatV2.lean NeatV2/*.lean; then
  echo "FAIL: forbidden keyword in Lean sources" >&2
  exit 1
fi
echo "clean (0 sorry, 0 admit, 0 custom axioms)"

echo "== 2. lake build (warnings as errors) =="
lake --wfail build 2>&1

echo "== 3. #print axioms audit (25 required theorems) =="
THEOREMS=(
  forwarder_tip_bounded
  forwarder_conserves_usdc
  emergency_refund_complete
  router_conserves_usdc
  fair_sol_1e8_monotone
  min_amount_out_bounded
  min_amount_out_positive
  no_uint256_overflow
  shield_fee_exact_split
  unshield_change_solvency
  ppoi_flagged_never_exits_to_router
  dwell_floor_and_key_isolation
  chained_unshield_solvency
  split_sum_exact_and_positive
  staggered_schedule_monotone_and_above_dwell
  multi_leg_ppoi_fail_closed
  multi_leg_eoa_and_nonce_isolation
  compact_100_wallet_payload_bounded
  proportional_any_amount_zero_dust_conservation
  auto_stagger_1to1_breaks_amount_match_and_conserves
  solana_origin_screen_fail_closed_blocks_shield
  compliance_refund_returns_to_solana_origin
  quantized_unshield_conservation_and_band_collision
  per_leg_recovery_eoa_isolation
  epoch_aligned_dwell_band_uniformity
)

# Keep the required list and the public declarations in sync.
diff -u <(printf '%s\n' "${THEOREMS[@]}" | LC_ALL=C sort) \
  <(awk '/^[[:space:]]*(theorem|lemma)[[:space:]]/ {print $2}' NeatV2.lean NeatV2/*.lean | LC_ALL=C sort)

AUDIT=$(mktemp .lake/AxiomAuditXXXXXX.lean)
trap 'rm -f "$AUDIT"' EXIT
{
  echo "import NeatV2"
  echo "open NeatV2"
  for t in "${THEOREMS[@]}"; do
    echo "#print axioms $t"
  done
} > "$AUDIT"

OUT=$(lake env lean -DwarningAsError=true "$AUDIT" 2>&1) || { echo "$OUT" >&2; exit 1; }
echo "$OUT"

COUNT=${#THEOREMS[@]}
REPORTED=$(echo "$OUT" | grep -cE "depends on axioms|does not depend on any axioms" || true)
if [ "$COUNT" != "$REPORTED" ]; then
  echo "FAIL: audited $REPORTED of $COUNT theorems" >&2
  exit 1
fi

# Reject unfamiliar output, including truncated or wrapped axiom lists.
standard='(propext|Classical\.choice|Quot\.sound)'
for t in "${THEOREMS[@]}"; do
  pattern="^'NeatV2[.]${t}' (does not depend on any axioms|depends on axioms: \[$standard(, $standard)*\])$"
  if ! grep -Eq "$pattern" <<< "$OUT"; then
    echo "FAIL: missing or unexpected axiom report for $t" >&2
    exit 1
  fi
done

echo "PASS: all $COUNT NeatV2 theorems verified with 0 sorry and standard axioms only."
