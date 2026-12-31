import { describe, expect, it } from "vitest";
import { Interface } from "ethers";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  ARB_ENTRY_GAS_RESERVE_ETH,
  DEFAULT_ZK_RESIDUAL_PCT,
  ENTRY_TRANSIT_PATH_PREFIX,
  ETH_ENTRY_GAS_RESERVE_ETH,
  EXIT_RECOVERY_PATH_PREFIX,
  PPOI_MIN_STANDBY_SECS,
  RAILGUN_SHIELD_FEE_BPS,
  RAILGUN_TOTAL_FEE_BPS,
  RAILGUN_UNSHIELD_FEE_BPS,
  RESIDUAL_MAX_PCT,
  RESIDUAL_MIN_PCT,
  ZK_CHAINS,
  getNeatFeeTierBps,
  recommendZkChain,
  resolveNeatMayanFeeConfig,
} from "../railgun/constants";
import {
  createOrImportZkVault,
  deriveEntryTransitWallet,
  deriveExitRecoveryWallet,
  deriveRouteKeyset,
  getUnlockedZkVault,
  loadEncryptedZkVault,
  loadZkRoute,
  lockZkVault,
  saveZkRoute,
  unlockZkVault,
  type ZkRouteRecord,
} from "../railgun/vault";
import { normalizeSnarkProofForVerify } from "../railgun/engine";
import {
  assertBroadcasterSolvency,
  assertNoEntryEoaInLeg2,
  assertNonGaslessSwiftQuote,
  buildAtomicRelayAdaptMayanCalls,
  buildMayanExitCallParams,
  computeExactPostUnshieldWeth,
  computeZkQuoteClarity,
  generateUnevenChunkSplitsBps,
  planStaggeredExitChunks,
} from "../railgun/exit";
import {
  buildDebridgeUrl,
  buildLifiQuoteUrl,
  buildOneClickQuoteBody,
  buildRelayAdaptMayanExitCalldata,
  computeRailgunMiddle,
  estimateZkMultiLegQuote,
  fetchLifiLeg1,
  fetchOneClickLeg1,
  sampleZkResidualPct,
  selectBestLeg1Quote,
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
    expect(DEFAULT_ZK_RESIDUAL_PCT).toBe(0);

    // 1.0001 ETH landed on Arbitrum -> 0.0001 ETH kept in entryEOA -> 1.0 ETH shielded
    const ethLanded = 1_000_100_000_000_000_000n;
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
    expect(mid.broadcasterGasSource).toBe("estimated");
    expect(mid.totalProtocolFeeWei).toBe(mid.shieldFeeWei + mid.unshieldFeeWei);
    expect(mid.totalProtocolFeeBps).toBe(50);

    // Live Waku Broadcaster fee override marks broadcasterGasSource === "live_waku"
    const liveMid = computeRailgunMiddle("arbitrum", ethLanded, DEFAULT_ZK_RESIDUAL_PCT, 160_000_000_000_000n);
    expect(liveMid.residualWethWei).toBe(0n);
    expect(liveMid.broadcasterGasWei).toBe(160_000_000_000_000n);
    expect(liveMid.broadcasterGasSource).toBe("live_waku");
  });

  it("enforces trimmed Arbitrum reserve (0.0001 ETH), Arb broadcaster fallback (0.0001 ETH), Ethereum reserve (0.004 ETH), and rejects dust below reserve/gas", () => {
    expect(ARB_ENTRY_GAS_RESERVE_ETH).toBe("0.0001");
    expect(ETH_ENTRY_GAS_RESERVE_ETH).toBe("0.004");
    expect(ZK_CHAINS.arbitrum.gasReserveWei).toBe(100_000_000_000_000n);
    expect(ZK_CHAINS.arbitrum.estimatedBroadcasterGasWei).toBe(100_000_000_000_000n);
    expect(ZK_CHAINS.ethereum.gasReserveWei).toBe(4_000_000_000_000_000n);
    expect(() => computeRailgunMiddle("arbitrum", 100_000_000_000_000n, 0)).toThrow(/recovery gas reserve/);
    expect(() => computeRailgunMiddle("ethereum", 4_000_000_000_000_000n, 0)).toThrow(/recovery gas reserve/);
    expect(() => computeRailgunMiddle("ethereum", 8_000_000_000_000_000n, 10)).toThrow(/Broadcaster gas floor/);
  });

  it("races keyless LI.FI vs deBridge in parallel (1 SOL -> LI.FI, 10+ SOL -> deBridge) and strictly enforces denyBridges=mayan", async () => {
    const ks = deriveRouteKeyset(TEST_MNEMONIC, 1);
    const lifiUrl = buildLifiQuoteUrl({
      chain: "arbitrum",
      srcLamports: 1_000_000_000n,
      fromSolAddress: "GJGhmhSAA3eyBzd5f4S4G2wJiHYDXTK4eMtsfHjTkZ5j",
      toEvmAddress: ks.entryWallet.address,
    });
    expect(lifiUrl).toContain("https://li.quest/v1/quote?");
    expect(lifiUrl).toContain("fromChain=SOL");
    expect(lifiUrl).toContain("toChain=42161");
    expect(lifiUrl).toContain("fromToken=11111111111111111111111111111111");
    expect(lifiUrl).toContain("toToken=0x0000000000000000000000000000000000000000");
    expect(lifiUrl).toContain(`toAddress=${ks.entryWallet.address}`);
    expect(lifiUrl).toContain("denyBridges=mayan");
    expect(lifiUrl).toContain("denyBridges=mayanFastMCTP");

    // Client-side disjointness guard rejects any Mayan tool even if LI.FI ever returned one
    await expect(
      fetchLifiLeg1(
        { chain: "arbitrum", srcLamports: 1_000_000_000n },
        (async () =>
          new Response(
            JSON.stringify({
              tool: "mayanFastMCTP",
              toolDetails: { name: "CCTPv2 + Mayan" },
              estimate: { toAmount: "38200000000000000" },
            }),
            { status: 200 },
          )) as unknown as typeof fetch,
      ),
    ).rejects.toThrow(/Disjointness guard rejected/);

    // 1. 3-way parallel race on 1 SOL: NEAR 1Click beats both LI.FI and deBridge -> 1Click wins!
    const oneClickBody = buildOneClickQuoteBody(
      {
        chain: "arbitrum",
        srcLamports: 1_000_000_000n,
        dry: true,
        recipientEvmAddress: ks.entryWallet.address,
        refundSolAddress: "GJGhmhSAA3eyBzd5f4S4G2wJiHYDXTK4eMtsfHjTkZ5j",
      },
      { sol: "nep141:sol.omft.near", arbitrum: "nep141:arb.omft.near", ethereum: "nep141:eth.omft.near" },
      1_700_000_000_000,
    );
    expect(oneClickBody.dry).toBe(true);
    expect(oneClickBody.swapType).toBe("EXACT_INPUT");
    expect(oneClickBody.originAsset).toBe("nep141:sol.omft.near");
    expect(oneClickBody.destinationAsset).toBe("nep141:arb.omft.near");
    expect(oneClickBody.recipient).toBe(ks.entryWallet.address);
    expect(oneClickBody.refundTo).toBe("GJGhmhSAA3eyBzd5f4S4G2wJiHYDXTK4eMtsfHjTkZ5j");

    // 1Click dry:false rejects invalid depositAddress cleanly
    await expect(
      fetchOneClickLeg1(
        { chain: "arbitrum", srcLamports: 1_000_000_000n, dry: false },
        (async () =>
          new Response(
            JSON.stringify({ quote: { amountIn: "1000000000", amountOut: "38270000000000000", depositAddress: "not-base58!!!" } }),
            { status: 201 },
          )) as unknown as typeof fetch,
        { sol: "nep141:sol.omft.near", arbitrum: "nep141:arb.omft.near", ethereum: "nep141:eth.omft.near" },
      ),
    ).rejects.toThrow(/invalid Solana depositAddress/);

    const oneClickWinner = await selectBestLeg1Quote({
      mode: "quote",
      chain: "arbitrum",
      srcLamports: 1_000_000_000n,
      fetchOneClickImpl: async () => ({
        bridge: "oneclick",
        bridgeToolName: "Direct",
        chain: "arbitrum",
        srcLamportsIn: 1_000_000_000n,
        srcOperatingExpenseLamports: 0n,
        srcUsdValue: 59.36,
        dstEthOutWei: 38_270_000_000_000_000n,
        dstUsdValue: 59.13,
        recommendedSlippageBps: 100,
        etaSeconds: 21,
      }),
      fetchLifiImpl: async () => ({
        bridge: "lifi",
        bridgeToolName: "NearIntents",
        chain: "arbitrum",
        srcLamportsIn: 1_000_000_000n,
        srcOperatingExpenseLamports: 0n,
        srcUsdValue: 59.36,
        dstEthOutWei: 38_210_000_000_000_000n,
        dstUsdValue: 59.04,
        recommendedSlippageBps: 50,
        etaSeconds: 19,
      }),
      fetchDebridgeImpl: async () => ({
        bridge: "debridge",
        chain: "arbitrum",
        srcLamportsIn: 1_015_000_000n,
        srcOperatingExpenseLamports: 15_000_000n,
        srcUsdValue: 60.25,
        dstEthOutWei: 38_100_000_000_000_000n,
        dstUsdValue: 58.9,
        recommendedSlippageBps: 50,
        etaSeconds: 9,
      }),
    });
    expect(oneClickWinner.bridge).toBe("oneclick");

    // 2. 1 SOL where LI.FI wins (1Click fails or quotes lower) -> LI.FI wins!
    const smallPick = await selectBestLeg1Quote({
      mode: "quote",
      chain: "arbitrum",
      srcLamports: 1_000_000_000n,
      fetchOneClickImpl: async () => {
        throw new Error("1Click 503");
      },
      fetchLifiImpl: async () => ({
        bridge: "lifi",
        bridgeToolName: "Relay",
        chain: "arbitrum",
        srcLamportsIn: 1_000_000_000n,
        srcOperatingExpenseLamports: 0n,
        srcUsdValue: 60.1,
        dstEthOutWei: 38_220_000_000_000_000n,
        dstUsdValue: 59.8,
        recommendedSlippageBps: 50,
        etaSeconds: 15,
      }),
      fetchDebridgeImpl: async () => ({
        bridge: "debridge",
        chain: "arbitrum",
        srcLamportsIn: 1_015_000_000n, // +0.015 SOL flat operating expense
        srcOperatingExpenseLamports: 15_000_000n,
        srcUsdValue: 61.0,
        dstEthOutWei: 38_100_000_000_000_000n,
        dstUsdValue: 59.6,
        recommendedSlippageBps: 50,
        etaSeconds: 9,
      }),
    });
    expect(smallPick.bridge).toBe("lifi");
    expect(smallPick.bridgeToolName).toBe("Relay");

    // 3. 10+ SOL ($600+): deBridge's 0.04% beats 1Click & LI.FI -> deBridge wins!
    const largePick = await selectBestLeg1Quote({
      mode: "quote",
      chain: "arbitrum",
      srcLamports: 10_000_000_000n,
      fetchOneClickImpl: async () => ({
        bridge: "oneclick",
        bridgeToolName: "Direct",
        chain: "arbitrum",
        srcLamportsIn: 10_000_000_000n,
        srcOperatingExpenseLamports: 0n,
        srcUsdValue: 601,
        dstEthOutWei: 381_800_000_000_000_000n,
        dstUsdValue: 598,
        recommendedSlippageBps: 100,
        etaSeconds: 21,
      }),
      fetchLifiImpl: async () => ({
        bridge: "lifi",
        bridgeToolName: "Relay",
        chain: "arbitrum",
        srcLamportsIn: 10_000_000_000n,
        srcOperatingExpenseLamports: 0n,
        srcUsdValue: 601,
        dstEthOutWei: 381_500_000_000_000_000n,
        dstUsdValue: 597,
        recommendedSlippageBps: 50,
        etaSeconds: 2,
      }),
      fetchDebridgeImpl: async () => ({
        bridge: "debridge",
        chain: "arbitrum",
        srcLamportsIn: 10_015_000_000n,
        srcOperatingExpenseLamports: 15_000_000n,
        srcUsdValue: 601.9,
        dstEthOutWei: 383_200_000_000_000_000n,
        dstUsdValue: 600,
        recommendedSlippageBps: 50,
        etaSeconds: 9,
      }),
    });
    expect(largePick.bridge).toBe("debridge");

    // 4. Automatic resilience: if both 1Click and LI.FI error, deBridge wins cleanly
    const fallbackPick = await selectBestLeg1Quote({
      mode: "quote",
      chain: "arbitrum",
      srcLamports: 1_000_000_000n,
      fetchOneClickImpl: async () => {
        throw new Error("1Click 503");
      },
      fetchLifiImpl: async () => {
        throw new Error("LI.FI 503");
      },
      fetchDebridgeImpl: async () => ({
        bridge: "debridge",
        chain: "arbitrum",
        srcLamportsIn: 1_007_400_000n,
        srcOperatingExpenseLamports: 7_400_000n,
        srcUsdValue: 60.5,
        dstEthOutWei: 38_100_000_000_000_000n,
        dstUsdValue: 59.6,
        recommendedSlippageBps: 50,
        etaSeconds: 9,
      }),
    });
    expect(fallbackPick.bridge).toBe("debridge");
  });

  it("enforces tiered Neat fees ($60 -> 10 bps, $250 -> 20 bps, $1000 -> 25 bps), 0 bps when payout unset/invalid, and identical Mayan v16.2 referrers propagation", async () => {
    expect(getNeatFeeTierBps(60)).toBe(10);
    expect(getNeatFeeTierBps(249.99)).toBe(10);
    expect(getNeatFeeTierBps(250)).toBe(20);
    expect(getNeatFeeTierBps(999.99)).toBe(20);
    expect(getNeatFeeTierBps(1000)).toBe(25);
    expect(getNeatFeeTierBps(25_000)).toBe(25);

    // Graceful 0 bps when env vars are unset or invalid (never fails a quote or uses placeholders)
    const unsetCfg = resolveNeatMayanFeeConfig(1500, { evm: "", sol: "" });
    expect(unsetCfg.tierBps).toBe(25);
    expect(unsetCfg.effectiveBps).toBe(0);
    expect(unsetCfg.mayanReferrers).toBeUndefined();

    const invalidCfg = resolveNeatMayanFeeConfig(500, { evm: "0xNOT_VALID", sol: "bad-sol-addr!!!" });
    expect(invalidCfg.tierBps).toBe(20);
    expect(invalidCfg.effectiveBps).toBe(0);
    expect(invalidCfg.mayanReferrers).toBeUndefined();

    // Valid EVM + SOL payout addresses produce exact v16.2 ChainReferrers
    const ks = deriveRouteKeyset(TEST_MNEMONIC, 4);
    const feeEvm = ks.exitRecoveryWallet.address;
    const feeSol = "F8ohC8oHcvBHyqC6a46oKxWYX9bfBy8xzercBRnTLd2G";
    const callParams = buildMayanExitCallParams({
      chain: "arbitrum",
      exactNetWethWei: 500_000_000_000_000_000n,
      destinationSol: "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM",
      exitRecoveryEoaAddress: ks.exitRecoveryWallet.address,
      usdEstimate: 1200,
      neatFeeEnvOverride: { evm: feeEvm, sol: feeSol },
    });
    expect(callParams.neatFee.effectiveBps).toBe(25);
    expect(callParams.fetchQuoteOptions.referrers).toEqual({
      evm: [{ address: feeEvm, bps: 25 }],
      solana: [{ address: feeSol, bps: 25 }],
    });
    // Exact same referrers object passed to both fetchQuote and getSwapFromEvmTxPayload
    expect(callParams.txPayloadReferrers).toEqual(callParams.fetchQuoteOptions.referrers);

    // Quote aggregator propagates identical referrers to fetchMayanImpl
    let capturedReferrers: unknown;
    const quoted = await estimateZkMultiLegQuote({
      chain: "arbitrum",
      solLamports: 5_000_000_000n,
      residualPct: 0,
      neatFeeEnvOverride: { evm: feeEvm, sol: feeSol },
      fetchOneClickImpl: async () => ({
        bridge: "oneclick",
        bridgeToolName: "Direct",
        chain: "arbitrum",
        srcLamportsIn: 5_000_000_000n,
        srcOperatingExpenseLamports: 0n,
        srcUsdValue: 300,
        dstEthOutWei: 190_000_000_000_000_000n,
        dstUsdValue: 299,
        recommendedSlippageBps: 100,
        etaSeconds: 20,
      }),
      fetchLifiImpl: async () => {
        throw new Error("skip");
      },
      fetchDebridgeImpl: async () => {
        throw new Error("skip");
      },
      fetchMayanImpl: async (p) => {
        capturedReferrers = p.referrers;
        return {
          quoteType: "SWIFT",
          inputWethWei: p.amountInWei,
          expectedSolOut: 4.94,
          minSolOut: 4.9,
          etaSeconds: 6,
          clientEta: "6s",
          rawQuote: {} as never,
        };
      },
    });
    expect(quoted.neatFee.effectiveBps).toBe(20);
    expect(capturedReferrers).toEqual({
      evm: [{ address: feeEvm, bps: 20 }],
      solana: [{ address: feeSol, bps: 20 }],
    });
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

  it("constructs exact 3-call sequence: WETH.approve(exactNet) -> MayanForwarder -> WETH.approve(0)", () => {
    const grossAmount = 250_000_000_000_000_000n;
    const { unshieldFeeWei, exactNetWethWei } = computeExactPostUnshieldWeth(grossAmount);
    expect(unshieldFeeWei).toBe((grossAmount * 25n) / 10_000n);
    expect(exactNetWethWei).toBe(grossAmount - unshieldFeeWei);

    const plan = buildRelayAdaptMayanExitCalldata({
      chain: "arbitrum",
      ppoiStatus: "spendable",
      entryEoaAddress: ks.entryWallet.address,
      exitRecoveryEoaAddress: ks.exitRecoveryWallet.address,
      unshieldTokenAddress: ZK_CHAINS.arbitrum.wethAddress,
      unshieldAmountWei: grossAmount,
      mayanForwarderAddress: mayanForwarder,
      mayanSwapCalldata: dummyMayanCalldata,
    });

    expect(plan.relayAdaptContract).toBe(ZK_CHAINS.arbitrum.relayAdapt);
    expect(plan.refundAddress).toBe(ks.exitRecoveryWallet.address);
    expect(plan.refundAddress.toLowerCase()).not.toBe(ks.entryWallet.address.toLowerCase());
    expect(plan.grossUnshieldWethWei).toBe(grossAmount);
    expect(plan.exactNetWethWei).toBe(exactNetWethWei);
    expect(plan.unshieldERC20Amounts).toEqual([
      { tokenAddress: ZK_CHAINS.arbitrum.wethAddress, amount: grossAmount },
    ]);
    expect(plan.crossContractCalls).toHaveLength(3);

    const iface = new Interface(["function approve(address spender, uint256 amount) returns (bool)"]);

    // Call 0: WETH.approve(mayanForwarder, exactNetWethWei) — exact post-0.25%-unshield amount!
    const approveCall = plan.crossContractCalls[0];
    expect(approveCall.to).toBe(ZK_CHAINS.arbitrum.wethAddress);
    const decodedApprove = iface.decodeFunctionData("approve", approveCall.data!);
    expect(decodedApprove[0]).toBe(mayanForwarder);
    expect(decodedApprove[1]).toBe(exactNetWethWei);

    // Call 1: MayanSwift forwarder swap
    const swapCall = plan.crossContractCalls[1];
    expect(swapCall.to).toBe(mayanForwarder);
    expect(swapCall.data).toBe(dummyMayanCalldata);
    expect(swapCall.value).toBe(0n);

    // Call 2: WETH.approve(mayanForwarder, 0n) — leaves ZERO residual allowance on shared RelayAdapt!
    const revokeCall = plan.crossContractCalls[2];
    expect(revokeCall.to).toBe(ZK_CHAINS.arbitrum.wethAddress);
    const decodedRevoke = iface.decodeFunctionData("approve", revokeCall.data!);
    expect(decodedRevoke[0]).toBe(mayanForwarder);
    expect(decodedRevoke[1]).toBe(0n);
  });

  it("enforces Broadcaster fee solvency, rejects Blink/gasless quotes, and hard-bans entryEOA in any Leg 2 path", () => {
    // Broadcaster fee solvency check
    expect(() => assertBroadcasterSolvency(1_000n, 900n, 100n)).not.toThrow();
    expect(() => assertBroadcasterSolvency(1_000n, 900n, 101n)).toThrow(/Insufficient spendable 0zk WETH/);

    // Non-gasless SWIFT quote guard
    const relayAdapt = ZK_CHAINS.arbitrum.relayAdapt;
    expect(() =>
      assertNonGaslessSwiftQuote({ type: "SWIFT", gasless: false }, relayAdapt, ks.exitRecoveryWallet.address),
    ).not.toThrow();
    expect(() =>
      assertNonGaslessSwiftQuote({ type: "BLINK" }, relayAdapt, ks.exitRecoveryWallet.address),
    ).toThrow(/gasless\/Blink quotes are forbidden/);
    expect(() =>
      assertNonGaslessSwiftQuote({ type: "SWIFT", gasless: true }, relayAdapt, ks.exitRecoveryWallet.address),
    ).toThrow(/gasless\/Blink quotes are forbidden/);
    expect(() =>
      assertNonGaslessSwiftQuote({ type: "MCTP" }, relayAdapt, ks.exitRecoveryWallet.address),
    ).toThrow(/Expected non-gasless Mayan SWIFT/);

    // Hard ban on entryEOA in any Leg 2 role
    expect(() =>
      assertNoEntryEoaInLeg2(ks.entryWallet.address, {
        exitRecoveryEoa: ks.entryWallet.address,
      }),
    ).toThrow(/SECURITY ABORT: entryEOA/);
    expect(() =>
      assertNoEntryEoaInLeg2(ks.entryWallet.address, {
        mayanForwarder: ks.entryWallet.address.toLowerCase(),
      }),
    ).toThrow(/SECURITY ABORT: entryEOA/);
    expect(() =>
      buildAtomicRelayAdaptMayanCalls({
        chain: "arbitrum",
        ppoiStatus: "spendable",
        entryEoaAddress: ks.entryWallet.address,
        exitRecoveryEoaAddress: ks.entryWallet.address,
        grossUnshieldWethWei: 100_000_000_000_000_000n,
        mayanForwarderAddress: mayanForwarder,
        mayanSwapCalldata: dummyMayanCalldata,
      }),
    ).toThrow(/SECURITY ABORT: entryEOA/);
  });

  it("plans staggered multi-chunk exits with uneven CSPRNG splits, persists them cleanly, and separates Actual Fees vs Kept in Vault", async () => {
    for (let k = 0; k < 20; k++) {
      const s2 = generateUnevenChunkSplitsBps(2);
      expect(s2.reduce((a, b) => a + b, 0)).toBe(10_000);
      expect(s2[0]).not.toBe(5_000); // avoids exact 50/50 fingerprint
      const s3 = generateUnevenChunkSplitsBps(3);
      expect(s3.reduce((a, b) => a + b, 0)).toBe(10_000);
      expect(s3.every((v) => v >= 2_000)).toBe(true);
    }

    const ppoiUntil = 1_800_000_000;
    const totalWeth = 1_000_000_000_000_000_000n;
    const splits = generateUnevenChunkSplitsBps(3);
    const chunks = planStaggeredExitChunks(
      totalWeth,
      [
        { address: "F8ohC8oHcvBHyqC6a46oKxWYX9bfBy8xzercBRnTLd2G", shareBps: splits[0] },
        { address: "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM", shareBps: splits[1] },
        { address: "GJGhmhSAA3eyBzd5f4S4G2wJiHYDXTK4eMtsfHjTkZ5j", shareBps: splits[2] },
      ],
      ppoiUntil,
    );
    expect(chunks).toHaveLength(3);
    expect(chunks.reduce((acc, c) => acc + BigInt(c.grossUnshieldWethWei), 0n)).toBe(totalWeth);
    expect(chunks[0].releaseAfterUnix).toBeGreaterThanOrEqual(ppoiUntil);
    expect(chunks[1].releaseAfterUnix).toBeGreaterThanOrEqual(chunks[0].releaseAfterUnix + 25 * 60);
    expect(chunks[2].releaseAfterUnix).toBeGreaterThanOrEqual(chunks[1].releaseAfterUnix + 25 * 60);

    // Multi-chunk persistence round-trip
    const rec: ZkRouteRecord = {
      id: "zk_test_chunks_1",
      chain: "arbitrum",
      routeIndex: 3,
      createdAtUnix: ppoiUntil - 3600,
      updatedAtUnix: ppoiUntil - 3600,
      phase: "ppoi_standby",
      ppoiStatus: "pending_standby",
      ppoiStandbyUntilUnix: ppoiUntil,
      solSender: "GJGhmhSAA3eyBzd5f4S4G2wJiHYDXTK4eMtsfHjTkZ5j",
      solDestination: chunks[0].destinationSol,
      solAmountLamports: "10000000000",
      entryEoaAddress: ks.entryWallet.address,
      exitRecoveryEoaAddress: ks.exitRecoveryWallet.address,
      railgunAddress: "0zk1test",
      residualPct: 10,
      gasReserveWei: ZK_CHAINS.arbitrum.gasReserveWei.toString(),
      exitChunks: chunks,
    };
    await saveZkRoute(rec);
    const loaded = await loadZkRoute("zk_test_chunks_1");
    expect(loaded?.exitChunks).toHaveLength(3);
    expect(loaded?.exitChunks?.[1].grossUnshieldWethWei).toBe(chunks[1].grossUnshieldWethWei);

    // Fee vs Kept in Vault clarity math: 10% residual MUST NOT be counted as a fee!
    const quote = await estimateZkMultiLegQuote({
      chain: "arbitrum",
      solLamports: 10_000_000_000n, // 10 SOL (~$1,000)
      residualPct: 10,
      fetchDebridgeImpl: async () => ({
        chain: "arbitrum",
        srcLamportsIn: 10_010_000_000n,
        srcOperatingExpenseLamports: 10_000_000n,
        srcUsdValue: 1_000,
        dstEthOutWei: 400_500_000_000_000_000n, // 0.4005 ETH
        dstUsdValue: 998,
        recommendedSlippageBps: 50,
        etaSeconds: 10,
      }),
      fetchMayanImpl: async (p) => ({
        quoteType: "SWIFT",
        inputWethWei: p.amountInWei,
        // At 25 SOL/ETH, ~0.3578 WETH -> ~8.93 SOL
        expectedSolOut: (Number(p.amountInWei) / 1e18) * 24.95,
        minSolOut: (Number(p.amountInWei) / 1e18) * 24.7,
        etaSeconds: 6,
        clientEta: "6s",
        rawQuote: {} as never,
      }),
    });
    const clarity = computeZkQuoteClarity(quote);
    // Residual (10%) and entryEOA reserve (0.0001 ETH) are strictly separated — never double-counted!
    expect(clarity.keptInVault.residualSolValue).toBeGreaterThan(0.95);
    expect(clarity.keptInVault.residualSolValue).toBeLessThan(1.03);
    expect(clarity.keptInVault.entryReserveSolValue).toBeCloseTo(0.0001 * 24.95, 4);
    expect(clarity.keptInVault.approxSolValue).toBeCloseTo(
      clarity.keptInVault.residualSolValue + clarity.keptInVault.entryReserveSolValue,
      8,
    );
    // True actual fees should be ~0.8%-1.5% (NOT 11%!)
    expect(clarity.actualFees.effectiveFeePct).toBeGreaterThan(0.4);
    expect(clarity.actualFees.effectiveFeePct).toBeLessThan(2.0);
    expect(clarity.totalValuePreservedSol).toBeCloseTo(
      clarity.estimatedNetSolOut + clarity.keptInVault.approxSolValue,
      6,
    );

    // At 0% default residual, residualSolValue === 0 while entryReserveSolValue reflects only 0.0001 ETH
    const quoteZero = await estimateZkMultiLegQuote({
      chain: "arbitrum",
      solLamports: 1_000_000_000n, // 1 SOL
      residualPct: DEFAULT_ZK_RESIDUAL_PCT,
      broadcasterGasOverrideWei: 150_000_000_000_000n,
      fetchDebridgeImpl: async () => ({
        chain: "arbitrum",
        srcLamportsIn: 1_007_400_000n,
        srcOperatingExpenseLamports: 7_400_000n,
        srcUsdValue: 61,
        dstEthOutWei: 38_200_000_000_000_000n,
        dstUsdValue: 60.8,
        recommendedSlippageBps: 50,
        etaSeconds: 9,
      }),
      fetchMayanImpl: async (p) => ({
        quoteType: "SWIFT",
        inputWethWei: p.amountInWei,
        expectedSolOut: (Number(p.amountInWei) / 1e18) * 26.05,
        minSolOut: (Number(p.amountInWei) / 1e18) * 25.8,
        etaSeconds: 6,
        clientEta: "6s",
        rawQuote: {} as never,
      }),
    });
    const clarityZero = computeZkQuoteClarity(quoteZero);
    expect(clarityZero.keptInVault.residualSolValue).toBe(0);
    expect(clarityZero.keptInVault.residualUsdValue).toBe(0);
    expect(clarityZero.keptInVault.entryReserveEthWei).toBe(100_000_000_000_000n);
    expect(clarityZero.keptInVault.entryReserveSolValue).toBeCloseTo(0.0001 * 26.05, 4);
    expect(quoteZero.estimatedNetSolOut).toBeGreaterThan(0.97);
    expect(quoteZero.railgun.broadcasterGasSource).toBe("live_waku");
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
    ).toThrow(/SECURITY ABORT: entryEOA/);
  });

  it("keeps vault navigation pinned outside technical controls and all recovery controls inside the disclosure", () => {
    const html = readFileSync(resolve(__dirname, "../../legacy.html"), "utf8");
    const drawer = html.slice(html.indexOf('<dialog id="wallet-card"'), html.indexOf('<dialog id="zk-delivery"'));
    const start = drawer.indexOf('id="zk-advanced"');
    expect(start).toBeGreaterThan(0);
    const disclosure = drawer.slice(start, drawer.indexOf("</details>", start));
    expect(disclosure.split(">")[0]).not.toMatch(/\bopen\b/);
    for (const id of ["zk-vault-lock", "vault-tab-zk", "vault-tab-xmr", "zk-hero", "zk-transfer-cards", "zk-seed-reveal"]) {
      expect(drawer.slice(0, start)).toContain(`id="${id}"`);
    }
    for (const id of ["zk-entry-eoa", "zk-exit-eoa", "zk-address", "zk-sync-ppoi", "zk-rec-chain", "zk-rec-index",
      "zk-rec-dest", "zk-rec-shield-tx", "zk-rec-sweep-entry", "zk-rec-unshield-origin", "zk-rec-sweep-exit"]) {
      expect(disclosure).toContain(`id="${id}"`);
      expect(html.split(`id="${id}"`)).toHaveLength(2);
    }
  });

  it("normalizes Railgun 2-element affine POI proofs into snarkjs 0.8 3-element projective points", () => {
    const trimmed = {
      pi_a: ["111", "222"],
      pi_b: [["333", "444"], ["555", "666"]],
      pi_c: ["777", "888"],
    };
    const norm = normalizeSnarkProofForVerify(trimmed);
    expect(norm.pi_a).toEqual(["111", "222", "1"]);
    expect(norm.pi_b).toEqual([["333", "444"], ["555", "666"], ["1", "0"]]);
    expect(norm.pi_c).toEqual(["777", "888", "1"]);
    // Already-projective 3-element proofs remain unchanged
    expect(normalizeSnarkProofForVerify(norm)).toEqual(norm);
  });

  it("contains zero innerHTML/outerHTML/insertAdjacentHTML/eval/Math.random sinks in all new ZK files", () => {
    const files = [
      "../railgun/constants.ts",
      "../railgun/vault.ts",
      "../railgun/engine.ts",
      "../railgun/broadcaster.ts",
      "../railgun/exit.ts",
      "../railgun/ui.ts",
      "../lib/zkRoute.ts",
    ];
    for (const rel of files) {
      const src = readFileSync(resolve(__dirname, rel), "utf8");
      expect(src).not.toMatch(/\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b|\bdocument\.write\b|\beval\s*\(|\bMath\.random\s*\(/);
    }
  });
});
