import { describe, expect, it } from "vitest";
import { Interface } from "ethers";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  ENTRY_TRANSIT_PATH_PREFIX,
  EXIT_RECOVERY_PATH_PREFIX,
  PPOI_MIN_STANDBY_SECS,
  RAILGUN_SHIELD_FEE_BPS,
  RAILGUN_TOTAL_FEE_BPS,
  RAILGUN_UNSHIELD_FEE_BPS,
  RESIDUAL_MAX_PCT,
  RESIDUAL_MIN_PCT,
  ZK_CHAINS,
  recommendZkChain,
} from "../railgun/constants";
import {
  createOrImportZkVault,
  deriveEntryTransitWallet,
  deriveExitRecoveryWallet,
  deriveRouteKeyset,
  getUnlockedZkVault,
  loadEncryptedZkVault,
  lockZkVault,
  unlockZkVault,
} from "../railgun/vault";
import {
  buildDebridgeUrl,
  buildRelayAdaptMayanExitCalldata,
  computeRailgunMiddle,
  estimateZkMultiLegQuote,
  sampleZkResidualPct,
} from "../lib/zkRoute";

const TEST_MNEMONIC = "test test test test test test test test test test test junk";

describe("ZK Vault HD isolation & PIN encryption", () => {
  it("derives deterministic, strictly distinct entryEOA (m/44'/60'/0'/0/i) and exitRecoveryEOA (m/44'/60'/1'/0/i)", () => {
    const seen = new Set<string>();
    for (let i = 0; i < 12; i++) {
      const ks = deriveRouteKeyset(TEST_MNEMONIC, i);
      expect(ks.entryPath).toBe(`${ENTRY_TRANSIT_PATH_PREFIX}${i}`);
      expect(ks.exitRecoveryPath).toBe(`${EXIT_RECOVERY_PATH_PREFIX}${i}`);
      expect(ks.entryWallet.address).toBe(deriveEntryTransitWallet(TEST_MNEMONIC, i).address);
      expect(ks.exitRecoveryWallet.address).toBe(deriveExitRecoveryWallet(TEST_MNEMONIC, i).address);
      expect(ks.entryWallet.address.toLowerCase()).not.toBe(ks.exitRecoveryWallet.address.toLowerCase());
      expect(seen.has(ks.entryWallet.address.toLowerCase())).toBe(false);
      expect(seen.has(ks.exitRecoveryWallet.address.toLowerCase())).toBe(false);
      seen.add(ks.entryWallet.address.toLowerCase());
      seen.add(ks.exitRecoveryWallet.address.toLowerCase());
    }
  });

  it("encrypts BIP-39 mnemonic with PIN, rejects wrong PIN, and zeroizes on lock", async () => {
    const created = await createOrImportZkVault("987654", TEST_MNEMONIC);
    const expectedEncKey = created.railgunEncryptionKey;
    expect(created.mnemonic).toBe(TEST_MNEMONIC);
    expect(expectedEncKey).toMatch(/^[0-9a-f]{64}$/);

    // Stored record never contains plaintext mnemonic.
    const sealed = await loadEncryptedZkVault();
    expect(sealed).toBeDefined();
    expect(JSON.stringify(sealed)).not.toContain("junk");
    expect(JSON.stringify(sealed)).not.toContain("test test");

    lockZkVault();
    expect(getUnlockedZkVault()).toBeNull();
    expect(created.mnemonic).toBe("");
    expect(created.railgunEncryptionKey).toBe("");

    await expect(unlockZkVault("000000")).rejects.toThrow(/Wrong PIN/);
    const unlocked = await unlockZkVault("987654");
    expect(unlocked.mnemonic).toBe(TEST_MNEMONIC);
    expect(unlocked.railgunEncryptionKey).toBe(expectedEncKey);
    lockZkVault();
  });
});

describe("Railgun fee math, residual sizing & multi-leg quote aggregator", () => {
  it("computes exact 0.25% shield + 0.25% unshield (0.50%), gas reserve, residual hold, and broadcaster gas", () => {
    expect(RAILGUN_SHIELD_FEE_BPS).toBe(25n);
    expect(RAILGUN_UNSHIELD_FEE_BPS).toBe(25n);
    expect(RAILGUN_TOTAL_FEE_BPS).toBe(50n);

    // 1.0005 ETH landed on Arbitrum -> 0.0005 ETH kept in entryEOA -> 1.0 ETH shielded
    const ethLanded = 1_000_500_000_000_000_000n;
    const mid = computeRailgunMiddle("arbitrum", ethLanded, 10);
    expect(mid.gasReserveKeptWei).toBe(ZK_CHAINS.arbitrum.gasReserveWei);
    expect(mid.shieldableWei).toBe(1_000_000_000_000_000_000n);
    // 0.25% of 1 ETH = 0.0025 ETH
    expect(mid.shieldFeeWei).toBe(2_500_000_000_000_000n);
    expect(mid.netShieldedWethWei).toBe(997_500_000_000_000_000n);
    // 10% residual kept in 0zk vault
    expect(mid.residualWethWei).toBe(99_750_000_000_000_000n);
    expect(mid.unshieldGrossWethWei).toBe(897_750_000_000_000_000n);
    // 0.25% unshield fee on 0.89775 WETH
    expect(mid.unshieldFeeWei).toBe((897_750_000_000_000_000n * 25n) / 10_000n);
    expect(mid.netExitWethWei).toBe(
      mid.unshieldGrossWethWei - mid.unshieldFeeWei - ZK_CHAINS.arbitrum.estimatedBroadcasterGasWei,
    );
    expect(mid.totalProtocolFeeWei).toBe(mid.shieldFeeWei + mid.unshieldFeeWei);
    expect(mid.totalProtocolFeeBps).toBe(50);
  });

  it("enforces larger Ethereum recovery gas reserve (0.004 ETH) and rejects dust below reserve/gas", () => {
    expect(ZK_CHAINS.arbitrum.gasReserveWei).toBe(500_000_000_000_000n);
    expect(ZK_CHAINS.ethereum.gasReserveWei).toBe(4_000_000_000_000_000n);
    expect(() => computeRailgunMiddle("arbitrum", 500_000_000_000_000n, 0)).toThrow(/recovery gas reserve/);
    expect(() => computeRailgunMiddle("ethereum", 4_000_000_000_000_000n, 0)).toThrow(/recovery gas reserve/);
    expect(() => computeRailgunMiddle("ethereum", 8_000_000_000_000_000n, 10)).toThrow(/Broadcaster gas floor/);
  });

  it("samples CSPRNG residual holds strictly within [3%, 12%] and recommends Ethereum at >= $5,000", () => {
    for (let i = 0; i < 64; i++) {
      const pct = sampleZkResidualPct();
      expect(Number.isInteger(pct)).toBe(true);
      expect(pct).toBeGreaterThanOrEqual(RESIDUAL_MIN_PCT);
      expect(pct).toBeLessThanOrEqual(RESIDUAL_MAX_PCT);
    }
    expect(recommendZkChain(4999.99)).toBe("arbitrum");
    expect(recommendZkChain(5000)).toBe("ethereum");
    expect(recommendZkChain(25000)).toBe("ethereum");
  });

  it("builds valid deBridge DLN create-tx URLs with prependOperatingExpenses=true and aggregates multi-leg quotes", async () => {
    const ks = deriveRouteKeyset(TEST_MNEMONIC, 0);
    const url = buildDebridgeUrl({
      mode: "create-tx",
      chain: "arbitrum",
      srcLamports: 5_000_000_000n,
      dstRecipient: ks.entryWallet.address,
      srcOrderAuthority: "GJGhmhSAA3eyBzd5f4S4G2wJiHYDXTK4eMtsfHjTkZ5j",
      dstOrderAuthority: ks.entryWallet.address,
    });
    expect(url).toContain("https://dln.debridge.finance/v1.0/dln/order/create-tx?");
    expect(url).toContain("srcChainId=7565164");
    expect(url).toContain("dstChainId=42161");
    expect(url).toContain("prependOperatingExpenses=true");
    expect(url).toContain(`dstChainTokenOutRecipient=${ks.entryWallet.address}`);

    const quote = await estimateZkMultiLegQuote({
      chain: "arbitrum",
      solLamports: 60_000_000_000n,
      residualPct: 5,
      fetchDebridgeImpl: async () => ({
        chain: "arbitrum",
        srcLamportsIn: 60_050_000_000n,
        srcOperatingExpenseLamports: 50_000_000n,
        srcUsdValue: 6_200,
        dstEthOutWei: 2_500_000_000_000_000_000n,
        dstUsdValue: 6_180,
        recommendedSlippageBps: 50,
        etaSeconds: 18,
      }),
      fetchMayanImpl: async (p) => ({
        quoteType: "SWIFT",
        inputWethWei: p.amountInWei,
        expectedSolOut: 56.123456,
        minSolOut: 55.5,
        etaSeconds: 8,
        clientEta: "8s",
        rawQuote: {} as never,
      }),
    });

    expect(quote.recommendedChain).toBe("ethereum");
    expect(quote.warning).toMatch(/\$5,000/);
    expect(quote.minPpoiStandbySecs).toBe(PPOI_MIN_STANDBY_SECS);
    expect(quote.recommendedJitterSecs).toBeGreaterThanOrEqual(15 * 60);
    expect(quote.estimatedNetSolOut).toBeCloseTo(56.123456, 6);
    expect(quote.railgun.residualPct).toBe(5);
  });
});

describe("RelayAdapt Mayan Swift exit calldata builder & security invariants", () => {
  const ks = deriveRouteKeyset(TEST_MNEMONIC, 3);
  const mayanForwarder = "0x337685fdaB40D39bd02028545a4FfA7D287cC3E2";
  const dummyMayanCalldata = "0x123456780000000000000000000000000000000000000000000000000000000000000001";

  it("constructs exact unshield -> ERC20.approve -> MayanSwift calldata pinned to RelayAdapt and exitRecoveryEOA", () => {
    const amount = 250_000_000_000_000_000n;
    const plan = buildRelayAdaptMayanExitCalldata({
      chain: "arbitrum",
      ppoiStatus: "spendable",
      entryEoaAddress: ks.entryWallet.address,
      exitRecoveryEoaAddress: ks.exitRecoveryWallet.address,
      unshieldTokenAddress: ZK_CHAINS.arbitrum.wethAddress,
      unshieldAmountWei: amount,
      mayanForwarderAddress: mayanForwarder,
      mayanSwapCalldata: dummyMayanCalldata,
    });

    expect(plan.relayAdaptContract).toBe(ZK_CHAINS.arbitrum.relayAdapt);
    expect(plan.refundAddress).toBe(ks.exitRecoveryWallet.address);
    expect(plan.refundAddress.toLowerCase()).not.toBe(ks.entryWallet.address.toLowerCase());
    expect(plan.unshieldERC20Amounts).toEqual([
      { tokenAddress: ZK_CHAINS.arbitrum.wethAddress, amount },
    ]);
    expect(plan.crossContractCalls).toHaveLength(2);

    // Call 0: WETH.approve(mayanForwarder, amount)
    const approveCall = plan.crossContractCalls[0];
    expect(approveCall.to).toBe(ZK_CHAINS.arbitrum.wethAddress);
    const iface = new Interface(["function approve(address spender, uint256 amount) returns (bool)"]);
    const decoded = iface.decodeFunctionData("approve", approveCall.data!);
    expect(decoded[0]).toBe(mayanForwarder);
    expect(decoded[1]).toBe(amount);

    // Call 1: MayanSwift forwarder swap
    const swapCall = plan.crossContractCalls[1];
    expect(swapCall.to).toBe(mayanForwarder);
    expect(swapCall.data).toBe(dummyMayanCalldata);
  });

  it("hard-aborts if PPOI is not spendable or if exitRecoveryEOA collides with entryEOA", () => {
    for (const badPpoi of ["none", "pending_standby", "restricted"] as const) {
      expect(() =>
        buildRelayAdaptMayanExitCalldata({
          chain: "arbitrum",
          ppoiStatus: badPpoi,
          entryEoaAddress: ks.entryWallet.address,
          exitRecoveryEoaAddress: ks.exitRecoveryWallet.address,
          unshieldTokenAddress: ZK_CHAINS.arbitrum.wethAddress,
          unshieldAmountWei: 100_000_000_000_000_000n,
          mayanForwarderAddress: mayanForwarder,
          mayanSwapCalldata: dummyMayanCalldata,
        }),
      ).toThrow(/PPOI status/);
    }

    expect(() =>
      buildRelayAdaptMayanExitCalldata({
        chain: "arbitrum",
        ppoiStatus: "spendable",
        entryEoaAddress: ks.entryWallet.address,
        exitRecoveryEoaAddress: ks.entryWallet.address,
        unshieldTokenAddress: ZK_CHAINS.arbitrum.wethAddress,
        unshieldAmountWei: 100_000_000_000_000_000n,
        mayanForwarderAddress: mayanForwarder,
        mayanSwapCalldata: dummyMayanCalldata,
      }),
    ).toThrow(/exitRecoveryEOA must differ from entryEOA/);
  });

  it("contains zero innerHTML/outerHTML/insertAdjacentHTML/eval/Math.random sinks in all new ZK files", () => {
    const files = [
      "../railgun/constants.ts",
      "../railgun/vault.ts",
      "../railgun/engine.ts",
      "../railgun/ui.ts",
      "../lib/zkRoute.ts",
    ];
    for (const rel of files) {
      const src = readFileSync(resolve(__dirname, rel), "utf8");
      expect(src).not.toMatch(/\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b|\bdocument\.write\b|\beval\s*\(|\bMath\.random\s*\(/);
    }
  });
});
