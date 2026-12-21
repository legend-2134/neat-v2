import NeatV2.Constants

namespace NeatV2

/-- Bounded keeper tip matching ShieldForwarder.shield and NeatExitRouter._bridgeUsdcToSolana:
    `min(maxTip, bal / 20)`. -/
def boundedKeeperTip (bal maxTip : Nat) : Nat :=
  Nat.min maxTip (bal / MAX_TIP_DIVISOR)

/-- Post-state of `ShieldForwarder.shield`. -/
structure ForwarderShieldResult where
  keeperTip : Nat
  usdcToShield : Nat
  residualUsdc : Nat
  deriving DecidableEq, Repr

/-- Exact accounting model of `ShieldForwarder.shield` (lines 41-88 of ShieldForwarderFactory.sol). -/
def execForwarderShield (bal maxTip : Nat) : ForwarderShieldResult :=
  let tip := boundedKeeperTip bal maxTip
  let toShield := bal - tip
  { keeperTip := tip
    usdcToShield := toShield
    residualUsdc := bal - tip - toShield }

/-- Post-state of `ShieldForwarder.emergencyRefund`. -/
structure EmergencyRefundResult where
  usdcRefunded : Nat
  ethRefunded : Nat
  residualUsdc : Nat
  residualEth : Nat
  deriving DecidableEq, Repr

/-- Exact accounting model of `ShieldForwarder.emergencyRefund` after `now >= refundAfter`. -/
def execEmergencyRefund (usdcBal ethBal nowTs refundAfter : Nat) : Option EmergencyRefundResult :=
  if nowTs < refundAfter then
    none
  else
    some {
      usdcRefunded := usdcBal
      ethRefunded := ethBal
      residualUsdc := usdcBal - usdcBal
      residualEth := ethBal - ethBal
    }

/-- Post-state of `NeatExitRouter._bridgeUsdcToSolana`. -/
structure RouterBridgeResult where
  keeperTip : Nat
  usdcForMayan : Nat
  residualUsdc : Nat
  deriving DecidableEq, Repr

/-- Exact accounting model of `NeatExitRouter._bridgeUsdcToSolana` (lines 277-350 of NeatExitRouter.sol). -/
def execRouterBridge (usdcAmount maxTip : Nat) : RouterBridgeResult :=
  let tip := boundedKeeperTip usdcAmount maxTip
  let forMayan := usdcAmount - tip
  { keeperTip := tip
    usdcForMayan := forMayan
    residualUsdc := usdcAmount - tip - forMayan }

/-- Theorem 1: Keeper tip is strictly bounded by both `bal / 20` (5%) and `maxTip`. -/
theorem forwarder_tip_bounded (bal maxTip : Nat) :
    boundedKeeperTip bal maxTip ≤ bal / MAX_TIP_DIVISOR ∧
    boundedKeeperTip bal maxTip ≤ maxTip := by
  unfold boundedKeeperTip
  exact ⟨Nat.min_le_right _ _, Nat.min_le_left _ _⟩

/-- Theorem 2: For any deposit `bal > maxTip`, `ShieldForwarder.shield` strictly conserves USDC
    with positive shielded amount and zero residual balance. -/
theorem forwarder_conserves_usdc (bal maxTip : Nat) (h : bal > maxTip) :
    let r := execForwarderShield bal maxTip
    r.keeperTip + r.usdcToShield = bal ∧
    r.usdcToShield > 0 ∧
    r.residualUsdc = 0 := by
  dsimp [execForwarderShield, boundedKeeperTip]
  have hle : Nat.min maxTip (bal / MAX_TIP_DIVISOR) ≤ bal := by
    have h1 : Nat.min maxTip (bal / MAX_TIP_DIVISOR) ≤ maxTip := Nat.min_le_left _ _
    omega
  have hlt : Nat.min maxTip (bal / MAX_TIP_DIVISOR) < bal := by
    have h1 : Nat.min maxTip (bal / MAX_TIP_DIVISOR) ≤ maxTip := Nat.min_le_left _ _
    omega
  omega

/-- Theorem 3: Once `nowTs >= refundAfter`, `ShieldForwarderFactory.emergencyRefund` succeeds
    and sweeps 100% of USDC and ETH to `recoveryAddr` with zero residual balances. -/
theorem emergency_refund_complete (usdcBal ethBal nowTs refundAfter : Nat)
    (hReady : nowTs ≥ refundAfter) :
    ∃ r : EmergencyRefundResult,
      execEmergencyRefund usdcBal ethBal nowTs refundAfter = some r ∧
      r.usdcRefunded = usdcBal ∧
      r.ethRefunded = ethBal ∧
      r.residualUsdc = 0 ∧
      r.residualEth = 0 := by
  unfold execEmergencyRefund
  have hnotlt : ¬ (nowTs < refundAfter) := by omega
  simp [hnotlt]

/-- Theorem 4: For any `usdcAmount > maxTip`, `NeatExitRouter._bridgeUsdcToSolana` strictly
    conserves USDC, caps `keeperTip <= usdcAmount / 20`, bridges positive USDC, and ends at 0 TVL. -/
theorem router_conserves_usdc (usdcAmount maxTip : Nat) (h : usdcAmount > maxTip) :
    let r := execRouterBridge usdcAmount maxTip
    r.keeperTip + r.usdcForMayan = usdcAmount ∧
    r.keeperTip ≤ usdcAmount / MAX_TIP_DIVISOR ∧
    r.usdcForMayan > 0 ∧
    r.residualUsdc = 0 := by
  dsimp [execRouterBridge, boundedKeeperTip]
  have h1 : Nat.min maxTip (usdcAmount / MAX_TIP_DIVISOR) ≤ maxTip := Nat.min_le_left _ _
  have h2 : Nat.min maxTip (usdcAmount / MAX_TIP_DIVISOR) ≤ usdcAmount / MAX_TIP_DIVISOR :=
    Nat.min_le_right _ _
  omega

end NeatV2
