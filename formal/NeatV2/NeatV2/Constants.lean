namespace NeatV2

/-- Railgun V2_PoseidonMerkle shield and unshield fee in basis points (0.25%). -/
def RAILGUN_FEE_BPS : Nat := 25

/-- Basis points denominator (100.00%). -/
def BPS_DENOM : Nat := 10000

/-- Keeper tip hard cap divisor: tip <= bal / 20 (5.00%). -/
def MAX_TIP_DIVISOR : Nat := 20

/-- NeatExitRouter.MAX_ALLOWED_SLIPPAGE_BPS (10.00%). -/
def MAX_SLIPPAGE_BPS : Nat := 1000

/-- Mandatory Railgun PPOI minimum dwell window in seconds (1 hour). -/
def MIN_DWELL_SECS : Nat := 3600

/-- Mode B stealth exit minimum jitter window in seconds (2 minutes). -/
def MIN_JITTER : Nat := 120

/-- Mode B stealth exit maximum jitter window in seconds (15 minutes). -/
def MAX_JITTER : Nat := 900

/-- Neat v2 beta tranche cap in 6-decimal Native USDC ($5,000.00). -/
def MAX_BETA_TRANCHE_USDC : Nat := 5000000000

/-- Neat v2 enclave maximum keeper tip in 6-decimal Native USDC ($5.00). -/
def MAX_KEEPER_TIP_USDC : Nat := 5000000

/-- 24-hour escape hatch delay for ShieldForwarderFactory.emergencyRefund. -/
def REFUND_DELAY_SECS : Nat := 86400

end NeatV2
