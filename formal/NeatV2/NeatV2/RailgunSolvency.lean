import NeatV2.Constants

namespace NeatV2

/-- Exact Railgun 25 bps fee formula: `floor(amount * 25 / 10000)`. -/
def railgunFee (amount : Nat) : Nat :=
  (amount * RAILGUN_FEE_BPS) / BPS_DENOM

/-- Net value after Railgun 25 bps shield or unshield fee. -/
def railgunNetAfterFee (amount : Nat) : Nat :=
  amount - railgunFee amount

/-- Ceiling gross unshield required so `railgunNetAfterFee(gross) >= netTranche`:
    `ceil(netTranche * 10000 / 9975) = (netTranche * 10000 + 9974) / 9975`. -/
def grossUnshieldForTranche (netTranche : Nat) : Nat :=
  (netTranche * BPS_DENOM + (BPS_DENOM - RAILGUN_FEE_BPS - 1)) / (BPS_DENOM - RAILGUN_FEE_BPS)

private theorem railgun_fee_le (amount : Nat) : railgunFee amount ≤ amount := by
  unfold railgunFee RAILGUN_FEE_BPS BPS_DENOM
  omega

/-- Theorem 9: Railgun 25 bps shield fee splits `usdcToShield` exactly (`postShieldValue + shieldFee = usdcToShield`)
    and stays strictly inside Railgun's `uint120` commitment note domain (`< 2^120`). -/
theorem shield_fee_exact_split (usdcToShield : Nat) (hNote : usdcToShield < 2 ^ 120) :
    let shieldFee := railgunFee usdcToShield
    let postShieldValue := railgunNetAfterFee usdcToShield
    postShieldValue + shieldFee = usdcToShield ∧
    postShieldValue < 2 ^ 120 := by
  dsimp [railgunNetAfterFee]
  have hle : railgunFee usdcToShield ≤ usdcToShield := railgun_fee_le usdcToShield
  constructor
  · omega
  · omega

/-- Theorem 10: Given `postShieldValue >= grossUnshieldForTranche netTranche`, the Railgun `01x02`
    joinsplit preserves exact conservation (`netOut + unshieldFee + privateChange = postShieldValue`),
    guarantees `netOut >= netTranche` (the exact rounded USDC tranche arrives at `exitEOA`),
    and keeps `privateChange` non-negative. -/
theorem unshield_change_solvency (postShieldValue netTranche : Nat)
    (hSolvent : postShieldValue ≥ grossUnshieldForTranche netTranche) :
    let grossUnshield := grossUnshieldForTranche netTranche
    let unshieldFee := railgunFee grossUnshield
    let netOut := railgunNetAfterFee grossUnshield
    let privateChange := postShieldValue - grossUnshield
    netOut + unshieldFee + privateChange = postShieldValue ∧
    netOut ≥ netTranche := by
  dsimp [grossUnshieldForTranche, railgunFee, railgunNetAfterFee, RAILGUN_FEE_BPS, BPS_DENOM] at *
  constructor
  · omega
  · omega

end NeatV2
