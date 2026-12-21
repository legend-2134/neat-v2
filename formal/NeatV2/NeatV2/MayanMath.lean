import NeatV2.Constants

namespace NeatV2

/-- Exact Solidity `fairSol1e8 = floor(usdcForMayan * 10^(feedDecimals + 2) / solUsdPrice)`
    matching `NeatExitRouter.computeMinAmountOut1e8`. -/
def fairSol1e8 (usdcForMayan solUsdPrice feedDecimals : Nat) : Nat :=
  (usdcForMayan * 10 ^ (feedDecimals + 2)) / solUsdPrice

/-- Exact Solidity `minAmountOut1e8 = floor(fairSol1e8 * (10000 - maxSlippageBps) / 10000)`
    matching `NeatExitRouter.computeMinAmountOut1e8`. -/
def minAmountOut1e8 (usdcForMayan solUsdPrice feedDecimals maxSlippageBps : Nat) : Nat :=
  (fairSol1e8 usdcForMayan solUsdPrice feedDecimals * (BPS_DENOM - maxSlippageBps)) / BPS_DENOM

/-- Theorem 5: `fairSol1e8` is monotone non-decreasing in `usdcForMayan` and
    monotone non-increasing in `solUsdPrice > 0`. -/
theorem fair_sol_1e8_monotone (u1 u2 p1 p2 feedDecimals : Nat)
    (hu : u1 ≤ u2) (hpPos : 0 < p1) (hp : p1 ≤ p2) :
    fairSol1e8 u1 p2 feedDecimals ≤ fairSol1e8 u2 p2 feedDecimals ∧
    fairSol1e8 u1 p2 feedDecimals ≤ fairSol1e8 u1 p1 feedDecimals := by
  unfold fairSol1e8
  constructor
  · exact Nat.div_le_div_right (Nat.mul_le_mul_right _ hu)
  · exact Nat.div_le_div_left hp hpPos

/-- Theorem 6: For all valid slippage tolerances `maxSlippageBps <= 1000`,
    `minAmountOut1e8 <= fairSol1e8`. -/
theorem min_amount_out_bounded (usdcForMayan solUsdPrice feedDecimals maxSlippageBps : Nat)
    (hSlip : maxSlippageBps ≤ MAX_SLIPPAGE_BPS) :
    minAmountOut1e8 usdcForMayan solUsdPrice feedDecimals maxSlippageBps ≤
    fairSol1e8 usdcForMayan solUsdPrice feedDecimals := by
  unfold minAmountOut1e8
  have hFactor : BPS_DENOM - maxSlippageBps ≤ BPS_DENOM := by
    unfold BPS_DENOM MAX_SLIPPAGE_BPS at *
    omega
  have hMul :
      fairSol1e8 usdcForMayan solUsdPrice feedDecimals * (BPS_DENOM - maxSlippageBps) ≤
      fairSol1e8 usdcForMayan solUsdPrice feedDecimals * BPS_DENOM :=
    Nat.mul_le_mul_left _ hFactor
  have hDiv :
      (fairSol1e8 usdcForMayan solUsdPrice feedDecimals * (BPS_DENOM - maxSlippageBps)) / BPS_DENOM ≤
      (fairSol1e8 usdcForMayan solUsdPrice feedDecimals * BPS_DENOM) / BPS_DENOM :=
    Nat.div_le_div_right hMul
  have hPos : 0 < BPS_DENOM := by decide
  rw [Nat.mul_div_cancel _ hPos] at hDiv
  exact hDiv

/-- Theorem 7: Positive output floor — for every valid ticket `usdcForMayan >= 1_000_000` ($1)
    and realistic Chainlink 8-decimal `SOL/USD` price up to $100,000/SOL (`10_000_000_000_000`),
    with `maxSlippageBps <= 1000`, `minAmountOut1e8` is strictly positive (`>= 900`). -/
theorem min_amount_out_positive (usdcForMayan solUsdPrice maxSlippageBps : Nat)
    (hUsdc : usdcForMayan ≥ 1000000)
    (hPricePos : 0 < solUsdPrice)
    (hPriceMax : solUsdPrice ≤ 10000000000000)
    (hSlip : maxSlippageBps ≤ MAX_SLIPPAGE_BPS) :
    minAmountOut1e8 usdcForMayan solUsdPrice 8 maxSlippageBps > 0 := by
  unfold minAmountOut1e8 fairSol1e8
  have hScale : 10 ^ (8 + 2) = 10000000000 := rfl
  rw [hScale]
  have hNum : 1000000 * 10000000000 ≤ usdcForMayan * 10000000000 :=
    Nat.mul_le_mul_right _ hUsdc
  have hFairGe : 1000 ≤ (usdcForMayan * 10000000000) / solUsdPrice := by
    have h1 : 1000 * solUsdPrice ≤ 1000 * 10000000000000 :=
      Nat.mul_le_mul_left 1000 hPriceMax
    have h2 : 1000 * 10000000000000 = 1000000 * 10000000000 := rfl
    have h3 : 1000 * solUsdPrice ≤ usdcForMayan * 10000000000 :=
      Nat.le_trans h1 (by rw [h2]; exact hNum)
    exact (Nat.le_div_iff_mul_le hPricePos).mpr h3
  have hSlipGe : 9000 ≤ BPS_DENOM - maxSlippageBps := by
    unfold BPS_DENOM MAX_SLIPPAGE_BPS at *
    omega
  have hProd :
      1000 * 9000 ≤ ((usdcForMayan * 10000000000) / solUsdPrice) * (BPS_DENOM - maxSlippageBps) :=
    Nat.mul_le_mul hFairGe hSlipGe
  have hRes :
      900 ≤ (((usdcForMayan * 10000000000) / solUsdPrice) * (BPS_DENOM - maxSlippageBps)) / BPS_DENOM := by
    have hDenPos : 0 < BPS_DENOM := by decide
    have h900 : 900 * BPS_DENOM = 1000 * 9000 := rfl
    exact (Nat.le_div_iff_mul_le hDenPos).mpr (by rw [h900]; exact hProd)
  omega

/-- Theorem 8: No uint256 overflow in `usdcForMayan * 10^(feedDecimals + 2)` across the entire
    beta tranche domain (`usdcForMayan <= $5,000`) and all valid Chainlink feed decimals (`<= 18`). -/
theorem no_uint256_overflow (usdcForMayan feedDecimals : Nat)
    (hUsdc : usdcForMayan ≤ MAX_BETA_TRANCHE_USDC)
    (hDec : feedDecimals ≤ 18) :
    usdcForMayan * 10 ^ (feedDecimals + 2) < 2 ^ 256 := by
  -- 10^20 < 2^80 (since 10 < 16 = 2^4 => 10^20 < 16^20 = 2^80)
  -- MAX_BETA_TRANCHE_USDC = 5_000_000_000 < 2^33
  -- Therefore product < 2^33 * 2^80 = 2^113 < 2^256.
  have hPowLe : 10 ^ (feedDecimals + 2) ≤ 10 ^ 20 :=
    Nat.pow_le_pow_right (by decide) (by omega)
  have hTenLt : 10 ^ 20 ≤ (2 ^ 4) ^ 20 :=
    Nat.pow_le_pow_left (by decide) 20
  have hPow20 : (2 ^ 4) ^ 20 = 2 ^ 80 := by
    rw [← Nat.pow_mul]
  have hUsdcLt : usdcForMayan < 2 ^ 33 := by
    unfold MAX_BETA_TRANCHE_USDC at hUsdc
    omega
  have hProdLt : usdcForMayan * 10 ^ (feedDecimals + 2) < 2 ^ 33 * 2 ^ 80 := by
    have h1 : usdcForMayan * 10 ^ (feedDecimals + 2) ≤ usdcForMayan * 2 ^ 80 :=
      Nat.mul_le_mul_left _ (by rw [← hPow20]; exact Nat.le_trans hPowLe hTenLt)
    have h2 : usdcForMayan * 2 ^ 80 < 2 ^ 33 * 2 ^ 80 :=
      Nat.mul_lt_mul_of_pos_right hUsdcLt (Nat.pow_pos (by decide))
    exact Nat.lt_of_le_of_lt h1 h2
  have hCombine : 2 ^ 33 * 2 ^ 80 = 2 ^ 113 := by
    rw [← Nat.pow_add]
  have h113Lt256 : 2 ^ 113 < 2 ^ 256 :=
    Nat.pow_lt_pow_right (by decide) (by decide)
  rw [hCombine] at hProdLt
  exact Nat.lt_trans hProdLt h113Lt256

end NeatV2
