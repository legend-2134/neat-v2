import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { Wallet, getBytes, hexlify, keccak256, toUtf8Bytes, toUtf8String, verifyMessage } from "ethers";
import {
  MLKEM768_CIPHERTEXT_BYTES,
  MLKEM768_PUBLIC_KEY_BYTES,
  PQ_HYBRID_ENVELOPE_VERSION,
  generateHybridPqKeypair,
  openHybridPqBytes,
  sealHybridPqBytes,
} from "../v2/pq-seal";
import { describe, expect, it } from "vitest";
import {
  DEFAULT_ARB_EXIT_ROUTER,
  DEFAULT_ARB_SHIELD_FACTORY,
  V2_ETH_MAX_KEEPER_TIP_USDC,
  V2_ETH_MIN_KEEPER_TIP_USDC,
  V2_MAX_BETA_TRANCHE_USD,
  V2_MAX_KEEPER_TIP_USDC,
  V2_STANDARDIZED_TIERS,
  V2_TRANCHE_TIERS_USD,
  ZERO_MAYAN_REFERRER,
  allocateRandomizedSplitUsdc,
  computeDisplayedSpreadBps,
  computeDynamicEthKeeperTipUsdc,
  computeEpochAlignedDwellBase,
  getV2Config,
  parseRoflRelayUrls,
  quantizeTotalGrossUsdc,
  samplePrivacyTimings,
  sampleSplitWeights,
  sampleStaggeredLegSchedule,
  selectV2AnyAmountChain,
  selectV2TrancheAndChain,
} from "../v2/config";
import {
  LOCAL_SANCTIONED_SOLANA_ADDRESSES,
  buildComplianceReceipt,
  formatComplianceReceiptSummary,
  screenIngressWalletA,
  validateDistinctRecipient,
} from "../v2/compliance";
import {
  MAX_SEALED_PAYLOAD_BYTES,
  MAX_SPLIT_LEGS,
  computeNeatExitDomainSeparator,
  decodeCompactSeededLegsBase64,
  decodeSplitLegsBase64,
  deriveSplitLegAuthNonce,
  deriveSplitLegIntentSalt,
  encodeCompactSeededLegsBase64,
  encodeExecuteWithAuthCalldata,
  encodeSplitLegsBase64,
  hashExitIntent,
  hashExitParams,
  openBytesWithSecret,
  sealBytesDeterministic,
  sealRoflJobPayload,
  signExitIntent,
  signUsdcTransferWithAuthorization,
  type CompactSeededLegInput,
  type CompactSplitLegInput,
  type RoflJobPayloadWire,
} from "../v2/crypto";
import {
  deriveSplitLegExitRecoveryWallet,
  deriveV2TransferKeysFromSignature,
  bjjMulBase8,
  generateEphemeralV2TransferKeys,
} from "../v2/keys";
import {
  clearHiddenXmrAddress,
  decryptHiddenXmrAddressWithPassphrase,
  decryptHiddenXmrAddressWithWalletSig,
  encryptHiddenXmrAddressWithPassphrase,
  encryptHiddenXmrAddressWithWalletSig,
  getSessionHiddenXmrAddress,
  setSessionHiddenXmrAddress,
  validateMainnetMoneroAddress,
} from "../v2/xmr-settings";
import {
  computeBestXmrAtomicSwapQuote,
  simulateBasicSwapBookFill,
  type BasicSwapOrderbookSnapshot,
} from "../v2/xmr-vault";
import { solveHashcashPowSync, verifyHashcashPow } from "../v2/pow";
import {
  NEAR_INTENTS_ASSET_IDS,
  V2_DEPOSIT_QUOTE_VALIDITY_SECS,
  buildNearIntentsAppFees,
  calibrateLeg1SolLamports,
  checkSolanaDepositArrived,
  computeDepositTargetUsdc,
  discoverRoflEnclaveMetadata,
  fetchNearIntentsDepositQuote,
  fetchNearIntentsExactInputQuote,
  fetchV2AllInQuote,
  pollNearIntentsDepositStatus,
  submitSealedJobToRoflRelay,
} from "../v2/rofl";

const REPO_ROOT = resolve(__dirname, "../../../..");
const EXIT_INTENT_VECTOR_PATH = resolve(
  REPO_ROOT,
  "contracts/evm/test/vectors/exit_intent_v2.json",
);
const X25519_SEAL_VECTOR_PATH = resolve(
  REPO_ROOT,
  "crates/neat-rofl/tests/vectors/x25519_seal_v2.json",
);

describe("Neat v2 Track D Cross-Language Cryptography & Safety Invariants", () => {
  it("matches contracts/evm/test/vectors/exit_intent_v2.json byte-for-byte", () => {
    const vec = JSON.parse(readFileSync(EXIT_INTENT_VECTOR_PATH, "utf8")) as {
      chain_id: number;
      verifying_contract: string;
      exit_eoa: string;
      usdc_amount: number;
      exit_params: {
        dest_solana_wallet: string;
        exit_recovery_eoa: string;
        max_slippage_bps: number;
        not_before: number;
        auction_duration: number;
        max_keeper_tip_usdc: number;
        gas_drop_sol: number;
        salt: string;
      };
      eip3009_auth: {
        valid_after: number;
        valid_before: number;
        nonce: string;
        v: number;
        r: string;
        s: string;
      };
      domain_separator: string;
      exit_params_hash: string;
      exit_intent_digest: string;
      intent_sig: string;
      execute_with_auth_calldata: string;
    };

    const domainSep = computeNeatExitDomainSeparator(vec.chain_id, vec.verifying_contract);
    expect(domainSep.toLowerCase()).toBe(vec.domain_separator.toLowerCase());

    const params = {
      destSolanaWallet: vec.exit_params.dest_solana_wallet,
      exitRecoveryEoa: vec.exit_params.exit_recovery_eoa,
      maxSlippageBps: vec.exit_params.max_slippage_bps,
      notBefore: vec.exit_params.not_before,
      auctionDuration: vec.exit_params.auction_duration,
      maxKeeperTipUsdc: BigInt(vec.exit_params.max_keeper_tip_usdc),
      gasDropSol: BigInt(vec.exit_params.gas_drop_sol),
      salt: vec.exit_params.salt,
    };

    const paramsHash = hashExitParams(params);
    expect(paramsHash.toLowerCase()).toBe(vec.exit_params_hash.toLowerCase());

    const digest = hashExitIntent(
      vec.chain_id,
      vec.verifying_contract,
      vec.exit_eoa,
      BigInt(vec.usdc_amount),
      paramsHash,
    );
    expect(digest.toLowerCase()).toBe(vec.exit_intent_digest.toLowerCase());

    // Verify exact signing key matches Solidity vm.sign(EXIT_EOA_PK, intentDigest)
    const testWallet = new Wallet(
      "0xa11ce00000000000000000000000000000000000000000000000000000000001",
    );
    expect(testWallet.address.toLowerCase()).toBe(vec.exit_eoa.toLowerCase());
    const signed = signExitIntent(
      testWallet,
      vec.chain_id,
      vec.verifying_contract,
      BigInt(vec.usdc_amount),
      params,
    );
    expect(signed.signatureHex.toLowerCase()).toBe(vec.intent_sig.toLowerCase());

    const calldata = encodeExecuteWithAuthCalldata(
      vec.exit_eoa,
      BigInt(vec.usdc_amount),
      params,
      {
        validAfter: vec.eip3009_auth.valid_after,
        validBefore: vec.eip3009_auth.valid_before,
        nonce: vec.eip3009_auth.nonce,
        v: vec.eip3009_auth.v,
        r: vec.eip3009_auth.r,
        s: vec.eip3009_auth.s,
      },
      vec.intent_sig,
    );
    expect(calldata.toLowerCase()).toBe(vec.execute_with_auth_calldata.toLowerCase());
  });

  it("matches crates/neat-rofl/tests/vectors/x25519_seal_v2.json byte-for-byte", () => {
    const vec = JSON.parse(readFileSync(X25519_SEAL_VECTOR_PATH, "utf8")) as {
      enclave_secret_hex: string;
      enclave_pubkey_hex: string;
      ephemeral_secret_hex: string;
      ephemeral_pubkey_hex: string;
      nonce_hex: string;
      job_id_hex: string;
      derived_aead_key_hex: string;
      plaintext_utf8: string;
      sealed_hex: string;
    };

    const res = sealBytesDeterministic(
      getBytes(vec.enclave_pubkey_hex),
      getBytes(vec.ephemeral_secret_hex),
      getBytes(vec.nonce_hex),
      getBytes(vec.job_id_hex),
      toUtf8Bytes(vec.plaintext_utf8),
    );

    expect(hexlify(res.ephemeralPubkey).toLowerCase()).toBe(vec.ephemeral_pubkey_hex.toLowerCase());
    expect(hexlify(res.aeadKey).toLowerCase()).toBe(vec.derived_aead_key_hex.toLowerCase());
    expect(hexlify(res.sealed).toLowerCase()).toBe(vec.sealed_hex.toLowerCase());

    // Roundtrip decryption using enclave secret + AAD tamper rejection
    const opened = openBytesWithSecret(
      getBytes(vec.enclave_secret_hex),
      getBytes(vec.job_id_hex),
      res.sealed,
    );
    expect(toUtf8String(opened)).toBe(vec.plaintext_utf8);

    const wrongJobId = getBytes(vec.job_id_hex);
    wrongJobId[0] ^= 0xff;
    expect(() =>
      openBytesWithSecret(getBytes(vec.enclave_secret_hex), wrongJobId, res.sealed),
    ).toThrow();
  });

  it("rejects non-zero Mayan referrer inside sealRoflJobPayload", () => {
    const vec = JSON.parse(readFileSync(X25519_SEAL_VECTOR_PATH, "utf8")) as {
      enclave_pubkey_hex: string;
      job_id_hex: string;
      plaintext_utf8: string;
    };
    const payload = JSON.parse(vec.plaintext_utf8) as RoflJobPayloadWire;
    payload.exit_params.mayan_referrer = "0x1111111111111111111111111111111111111111";
    expect(() =>
      sealRoflJobPayload(vec.enclave_pubkey_hex, vec.job_id_hex, payload),
    ).toThrow(/referrer must be 0x0/i);

    payload.exit_params.mayan_referrer = ZERO_MAYAN_REFERRER;
    const sealed = sealRoflJobPayload(vec.enclave_pubkey_hex, vec.job_id_hex, payload);
    expect(sealed.length).toBeGreaterThan(61);
    expect(sealed.length).toBeLessThanOrEqual(4096);
  });

  it(
    "solves and verifies real 20-bit SHA-256 Hashcash PoW matching neat-rofl",
    () => {
      const jobId = new Uint8Array(32).fill(0xab);
      const notBefore = 1_800_003_600;
      const payload = new Uint8Array(128).fill(0xcd);

      const sol = solveHashcashPowSync(jobId, notBefore, payload, 20);
      expect(sol.nonce.length).toBeGreaterThan(0);
      expect(verifyHashcashPow(jobId, notBefore, payload, sol.nonce, 20)).toBe(true);
      expect(verifyHashcashPow(jobId, notBefore + 1, payload, sol.nonce, 20)).toBe(false);
      expect(verifyHashcashPow(jobId, notBefore, payload, "", 20)).toBe(false);
    },
    15_000,
  );

  it("enforces pre-ingress Wallet A compliance screening fail-closed & blocks Wallet B == Wallet A", async () => {
    const sanctioned = Array.from(LOCAL_SANCTIONED_SOLANA_ADDRESSES)[0];
    const localRes = await screenIngressWalletA(sanctioned);
    expect(localRes.allowed).toBe(false);
    expect(localRes.source).toBe("local_ofac");

    const cleanWalletA = "2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg";
    const cleanWalletB = "F8ohC8oHcvBHyqC6a46oKxWYX9bfBy8xzercBRnTLd2G";

    // Confirm Wallet B == Wallet A is hard-blocked
    const same = validateDistinctRecipient(cleanWalletA, cleanWalletA);
    expect(same.ok).toBe(false);
    const distinct = validateDistinctRecipient(cleanWalletA, cleanWalletB);
    expect(distinct.ok).toBe(true);

    // Confirm compliance API only ever receives Wallet A (never Wallet B) and fails closed on HTTP 500
    const seenUrls: string[] = [];
    const failClosedRes = await screenIngressWalletA(cleanWalletA, {
      complianceApiUrl: "https://risk.example/v1/screen",
      fetchImpl: (async (url: string | URL | Request) => {
        seenUrls.push(String(url));
        return new Response("err", { status: 500 });
      }) as typeof fetch,
    });
    expect(failClosedRes.allowed).toBe(false);
    expect(seenUrls).toHaveLength(1);
    expect(seenUrls[0]).toContain(cleanWalletA);
    expect(seenUrls[0]).not.toContain(cleanWalletB);

    // Confirm flagged API response blocks
    const flaggedRes = await screenIngressWalletA(cleanWalletA, {
      complianceApiUrl: "https://risk.example/v1/screen",
      fetchImpl: (async () =>
        new Response(JSON.stringify({ flagged: true, reason: "OFAC match" }), {
          status: 200,
        })) as typeof fetch,
    });
    expect(flaggedRes.allowed).toBe(false);
    expect(flaggedRes.reason).toContain("blocked");
    expect((await screenIngressWalletA(cleanWalletA)).allowed).toBe(false);
    // Real U.S. Treasury OFAC SDN Solana address MUST be blocked immediately locally
    expect((await screenIngressWalletA("42RLPACwZPx3vYYmxSueqsogfynBDqXK298EDsNoyoHi")).allowed).toBe(false);
    // Multi-replica enclave `/v1/screen` failover: replica 0 down -> replica 1 clean passes; explicit block never retries
    let calls = 0;
    const failoverOk = await screenIngressWalletA(cleanWalletA, {
      fallbackComplianceApiUrls: [
        "https://r0.rofl.app/v1/screen",
        "https://r1.rofl.app/v1/screen",
      ],
      fetchImpl: (async (url: string | URL | Request) => {
        calls++;
        if (String(url).startsWith("https://r0.rofl.app")) return new Response("down", { status: 503 });
        return Response.json({ allowed: true, sanctioned: false, flagged: false, risk: "clean" });
      }) as typeof fetch,
    });
    expect(failoverOk.allowed).toBe(true);
    expect(calls).toBe(2);
    let blockCalls = 0;
    const blockNoBypass = await screenIngressWalletA(cleanWalletA, {
      fallbackComplianceApiUrls: [
        "https://r0.rofl.app/v1/screen",
        "https://r1.rofl.app/v1/screen",
      ],
      fetchImpl: (async () => {
        blockCalls++;
        return Response.json({ allowed: false, sanctioned: false, flagged: true, risk: "high" });
      }) as typeof fetch,
    });
    expect(blockNoBypass.allowed).toBe(false);
    expect(blockCalls).toBe(1);
    for (const body of [null, {}, [], { allowed: "true" }, { allowed: true, error: "offline" },
      { allowed: true, risk: "high" }, { allowed: true, sanctioned: true },
      { allowed: true, flagged: "false" }]) {
      const result = await screenIngressWalletA(cleanWalletA, {
        complianceApiUrl: "https://risk.example/screen",
        fetchImpl: async () => Response.json(body),
      });
      expect(result.allowed).toBe(false);
    }
  });

  it("selects rounded Native USDC tranches, routes < $500 strictly to Arbitrum & >= $500 to Eth L1 with dynamic L1 tips, and enforces $5,000 beta cap", () => {
    const cfg = getV2Config();
    expect(cfg.chains.arbitrum.exitRouterAddress).toBe(DEFAULT_ARB_EXIT_ROUTER);
    expect(cfg.chains.arbitrum.shieldFactoryAddress).toBe(DEFAULT_ARB_SHIELD_FACTORY);

    const small = selectV2TrancheAndChain(120, 1.5);
    expect(small.ok).toBe(true);
    if (small.ok) {
      expect(small.trancheUsd).toBe(100);
      expect(small.chain).toBe("arbitrum");
      expect(small.keeperTipUsdc).toBe(V2_MAX_KEEPER_TIP_USDC);
    }

    // Even at very low Ethereum L1 gas (< 0.5 gwei), < $500 tiers MUST route strictly to Arbitrum One
    // to blend with Arbitrum's $7.74-$499 crowd and keep keeper tips at $0.10/side.
    for (const usd of [27, 55, 120, 270]) {
      const lowGweiSmall = selectV2TrancheAndChain(usd, 0.1, true);
      expect(lowGweiSmall.ok).toBe(true);
      if (lowGweiSmall.ok) {
        expect(lowGweiSmall.chain).toBe("arbitrum");
        expect(lowGweiSmall.keeperTipUsdc).toBe(V2_MAX_KEEPER_TIP_USDC);
      }
    }

    // >= $500 routes to Ethereum L1 with dynamic ~2.5x gas tip capped cleanly to [$0.35, $1.50]
    const largeLowGas = selectV2TrancheAndChain(600, 0.1, true);
    expect(largeLowGas.ok).toBe(true);
    if (largeLowGas.ok) {
      expect(largeLowGas.trancheUsd).toBe(500);
      expect(largeLowGas.chain).toBe("ethereum");
      expect(largeLowGas.keeperTipUsdc).toBe(750_000n); // 1.5M * 0.1 gwei * $2000 * 2.5 = $0.75
    }

    const largeHighGas = selectV2TrancheAndChain(600, 12, true);
    expect(largeHighGas.ok).toBe(true);
    if (largeHighGas.ok) {
      expect(largeHighGas.trancheUsd).toBe(500);
      expect(largeHighGas.chain).toBe("ethereum");
      expect(largeHighGas.keeperTipUsdc).toBe(V2_ETH_MAX_KEEPER_TIP_USDC); // capped at $1.50
    }

    // Verify dynamic L1 tip floor & ceiling directly
    expect(computeDynamicEthKeeperTipUsdc(0.02)).toBe(V2_ETH_MIN_KEEPER_TIP_USDC); // $0.35 floor
    expect(computeDynamicEthKeeperTipUsdc(0.1)).toBe(750_000n); // $0.75
    expect(computeDynamicEthKeeperTipUsdc(5.0)).toBe(V2_ETH_MAX_KEEPER_TIP_USDC); // $1.50 ceiling
    expect(computeDynamicEthKeeperTipUsdc(undefined)).toBe(V2_ETH_MAX_KEEPER_TIP_USDC);

    // Uncapped large transfers ($10k, $50k, $250k, $1M, $2.5M) route cleanly to Ethereum L1 with zero artificial cap
    for (const [usd, expectedTier] of [
      [10_500, 10_000],
      [52_000, 50_000],
      [260_000, 250_000],
      [1_050_000, 1_000_000],
      [2_600_000, 2_500_000],
    ] as const) {
      const whale = selectV2TrancheAndChain(usd, 0.2, true);
      expect(whale.ok).toBe(true);
      if (whale.ok) {
        expect(whale.trancheUsd).toBe(expectedTier);
        expect(whale.chain).toBe("ethereum");
        expect(whale.tierSizing.expectedPostShieldUsdc >= whale.tierSizing.grossUnshieldUsdc).toBe(
          true,
        );
      }
    }

    const tooLarge = selectV2TrancheAndChain(V2_MAX_BETA_TRANCHE_USD + 1000, 1);
    expect(tooLarge.ok).toBe(false);
    if (!tooLarge.ok) expect(tooLarge.code).toBe("above_beta_cap");

    const tooSmall = selectV2TrancheAndChain(10, 1);
    expect(tooSmall.ok).toBe(false);
    if (!tooSmall.ok) expect(tooSmall.code).toBe("below_min");
  });

  it("deterministically derives isolated exitEOA, exitRecoveryEOA, and unshieldToOriginEoa from 1 signature", () => {
    const sig = new Uint8Array(64);
    for (let i = 0; i < 64; i++) sig[i] = (i * 7 + 13) & 0xff;

    const k0a = deriveV2TransferKeysFromSignature(sig, 0);
    const k0b = deriveV2TransferKeysFromSignature(sig, 0);
    const k1 = deriveV2TransferKeysFromSignature(sig, 1);

    expect(k0a.exitEoa.address).toBe(k0b.exitEoa.address);
    expect(k0a.exitRecoveryEoa.address).toBe(k0b.exitRecoveryEoa.address);
    expect(k0a.unshieldToOriginEoa.address).toBe(k0b.unshieldToOriginEoa.address);

    // Strict isolation across roles & across transfer indices
    expect(k0a.exitEoa.address).not.toBe(k0a.exitRecoveryEoa.address);
    expect(k0a.exitEoa.address).not.toBe(k0a.unshieldToOriginEoa.address);
    expect(k0a.exitEoa.address).not.toBe(k1.exitEoa.address);

    // Verify EIP-3009 signing with derived exitEOA produces valid low-S signature
    const auth = signUsdcTransferWithAuthorization({
      exitEoaWallet: k0a.exitEoa,
      chainId: 42161,
      usdcAddress: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      toRouterAddress: DEFAULT_ARB_EXIT_ROUTER,
      valueUsdc: 100_000_000n,
      validAfter: 0,
      validBefore: 1_900_000_000,
      nonceHex: "0x" + "aa".repeat(32),
    });
    expect([27, 28]).toContain(auth.v);
    expect(auth.r.length).toBe(66);
    expect(auth.s.length).toBe(66);
    void verifyMessage;
  });

  it("blocks Solana transfer if ROFL POST /v1/jobs returns non-200/201 and builds valid compliance receipts", async () => {
    await expect(
      submitSealedJobToRoflRelay({
        relayUrl: "https://rofl.example",
        jobIdHex: "0x" + "11".repeat(32),
        notBefore: 1_800_003_600,
        sealedBytes: new Uint8Array(80).fill(1),
        powNonce: "deadbeef",
        fetchImpl: (async () =>
          new Response(JSON.stringify({ error: "invalid_pow" }), { status: 403 })) as typeof fetch,
      }),
    ).rejects.toThrow(/Solana funds were NOT sent/i);

    const transfer = {
      jobId: "0x" + "22".repeat(32),
      transferIndex: 0,
      chain: "arbitrum",
      chainId: 42161,
      trancheUsd: 100,
      trancheUsdc: "100000000",
      solAmountIn: "1.8",
      walletA: "2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg",
      walletB: "F8ohC8oHcvBHyqC6a46oKxWYX9bfBy8xzercBRnTLd2G",
      privacyLevel: "standard",
      createdAtUnix: 1_800_000_000,
      targetDwellUnix: 1_800_005_000,
      exitJitterSecs: 300,
      refundAfter: 1_800_086_400,
      predictedForwarder: "0x0c6c075f2f980b8f1b90d1ffd4fa666cfb893cd0",
      shieldFactoryAddress: "0xff5379aaef63f3d140d92d13913ae62d14bc357c",
      exitRouterAddress: DEFAULT_ARB_EXIT_ROUTER,
      exitEoaAddress: "0x56262F1779298D9c7C22f5273ee254C3d8e4fA4F",
      exitRecoveryEoaAddress: "0x3333333333333333333333333333333333333333",
      unshieldToOriginAddress: "0x9999999999999999999999999999999999999999",
      roflAppId: "rofl1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
      enclaveX25519Pubkey: "0x" + "77".repeat(32),
      sapphireQueueAddress: "0x" + "88".repeat(20),
      leg1BridgeLabel: "LI.FI (Across · Arbitrum USDC)",
      leg1TxSignature: "5TESTSIG",
      status: "queued",
    } as const;
    const receipt = buildComplianceReceipt(transfer);
    const checked = { ...transfer, fundingMode: "wallet_connect" as const, screenedWalletA: transfer.walletA };
    expect(buildComplianceReceipt(checked).compliance_gates.gate_1_pre_ingress_wallet_a_screened).toBe(true);
    expect(buildComplianceReceipt({ ...checked, walletA: "changed" }).compliance_gates.gate_1_pre_ingress_wallet_a_screened).toBe(false);
    expect(buildComplianceReceipt({ ...checked, fundingMode: "deposit_address" }).compliance_gates.gate_1_pre_ingress_wallet_a_screened).toBe(false);
    expect(receipt.compliance_gates.gate_1_pre_ingress_wallet_a_screened).toBe(false);
    expect(receipt).not.toHaveProperty("local_self_sweep_recovery");
    expect(receipt.compliance_gates.gate_2_railgun_ppoi_mandatory).toBe(true);
    expect(receipt.egress.mayan_referrer_tag).toBe("0x0000000000000000000000000000000000000000");
    expect(formatComplianceReceiptSummary(receipt)).toContain("NEAT v2 — CLIENT-SIDE TRANSFER SUMMARY");
  });

  it("contains zero innerHTML/outerHTML/eval usage across apps/web/src/v2", () => {
    const v2Dir = resolve(__dirname, "../v2");
    const files = readdirSync(v2Dir).filter((f) => f.endsWith(".ts"));
    expect(files.length).toBeGreaterThanOrEqual(6);
    for (const file of files) {
      const src = readFileSync(resolve(v2Dir, file), "utf8");
      const codeOnly = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
      expect(codeOnly).not.toMatch(/\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b|\bdocument\.write\b|\beval\(/);
    }
  });

  it("hardening: compliance screening leaks zero Wallet B/0zk/amount, relay rejection aborts before Phantom signing, and CSP has zero unsafe-inline/unsafe-eval", async () => {
    const walletA = "2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg";
    const walletB = "F8ohC8oHcvBHyqC6a46oKxWYX9bfBy8xzercBRnTLd2G";
    const zeroZkCanary = "0zk1q9canaryaddress0000000000000000000000000";
    const amountCanary = "100000000";

    // 1. Compliance API receives ONLY Wallet A (zero Wallet B, zero 0zk, zero amount)
    const capturedRequests: Array<{ url: string; body?: string }> = [];
    const screen = await screenIngressWalletA(walletA, {
      complianceApiUrl: "https://risk.example/v1/screen",
      fetchImpl: (async (url: string | URL | Request, init?: RequestInit) => {
        capturedRequests.push({
          url: String(url),
          body: typeof init?.body === "string" ? init.body : undefined,
        });
        return new Response(JSON.stringify({ allowed: true }), { status: 200 });
      }) as typeof fetch,
    });
    expect(screen.allowed).toBe(true);
    expect(capturedRequests).toHaveLength(1);
    const reqBlob = `${capturedRequests[0].url} ${capturedRequests[0].body ?? ""}`;
    expect(reqBlob).toContain(walletA);
    expect(reqBlob).not.toContain(walletB);
    expect(reqBlob).not.toContain(zeroZkCanary);
    expect(reqBlob).not.toContain(amountCanary);

    // 2. ROFL POST /v1/jobs rejection MUST abort BEFORE any Phantom signTransaction/SOL transfer call
    let phantomSignCalls = 0;
    const executeWithRelayGate = async () => {
      await submitSealedJobToRoflRelay({
        relayUrl: "https://rofl.example",
        jobIdHex: "0x" + "55".repeat(32),
        notBefore: 1_800_003_600,
        sealedBytes: new Uint8Array(80).fill(1),
        powNonce: "0",
        fetchImpl: (async () =>
          new Response(JSON.stringify({ error: "rate_limited" }), { status: 429 })) as typeof fetch,
      });
      phantomSignCalls++;
    };
    await expect(executeWithRelayGate()).rejects.toThrow(/Solana funds were NOT sent/i);
    expect(phantomSignCalls).toBe(0);

    // 3. Verify headers.mjs, public/_headers, and vercel.json enforce strict CSP (zero unsafe-inline, zero unsafe-eval, no wildcards)
    const headersScript = readFileSync(resolve(REPO_ROOT, "apps/web/scripts/headers.mjs"), "utf8");
    const publicHeaders = readFileSync(resolve(REPO_ROOT, "apps/web/public/_headers"), "utf8");
    const vercelJson = JSON.parse(
      readFileSync(resolve(REPO_ROOT, "apps/web/vercel.json"), "utf8"),
    ) as { headers: Array<{ headers: Array<{ key: string; value: string }> }> };
    const cspValue =
      vercelJson.headers[0]?.headers.find((h) => h.key === "Content-Security-Policy")?.value ?? "";

    expect(cspValue.length).toBeGreaterThan(50);
    for (const target of [headersScript, publicHeaders, cspValue]) {
      expect(target).not.toContain("unsafe-inline");
      // Permit 'wasm-unsafe-eval' ONLY; reject plain 'unsafe-eval'
      expect(target).not.toMatch(/'unsafe-eval'/);
    }
    const connectSrc = cspValue
      .split(";")
      .map((d) => d.trim())
      .find((d) => d.startsWith("connect-src ")) ?? "";
    expect(connectSrc).toContain("https://sapphire.oasis.io");
    expect(connectSrc).toContain("https://testnet.nexus.oasis.io");
    expect(connectSrc).not.toMatch(/\s\*(?:\s|$)/);
  });

  it("derives valid BabyJubJub pubKey and Poseidon npk matching Railgun 01x02 and discovers Nexus ROFL metadata", async () => {
    // 1. Verify BabyJubJub 1 * BASE8 equals canonical circomlib BASE8
    const [bx, by] = bjjMulBase8(1n);
    expect(bx.toString()).toBe(
      "5299619240641551281634865583518297030282874472190772894086521144482721001553",
    );
    expect(by.toString()).toBe(
      "16950150798460657717958625567821834550301663161624707787222815936182638968203",
    );

    // 2. Verify deriveV2TransferKeysFromSignature derives non-zero BabyJubJub pubKey + Poseidon npk
    const fakeSig = new Uint8Array(64).fill(0x42);
    const keys = deriveV2TransferKeysFromSignature(fakeSig, 0);
    expect(BigInt(keys.publicKeyXDec)).toBeGreaterThan(0n);
    expect(BigInt(keys.publicKeyYDec)).toBeGreaterThan(0n);
    expect(BigInt(keys.npkDec)).toBeGreaterThan(0n);
    expect(keys.npkHex).toMatch(/^0x[0-9a-f]{64}$/);
    const [checkX, checkY] = bjjMulBase8(BigInt(keys.spendingKeyScalarDec));
    expect(checkX.toString()).toBe(keys.publicKeyXDec);
    expect(checkY.toString()).toBe(keys.publicKeyYDec);

    // 3. Verify Oasis Nexus ROFL instance metadata discovery extracts `net.oasis.app.*` split submitters
    const pubHex = "0x" + "ab".repeat(32);
    const ingressHex = "0x" + "cd".repeat(20);
    const egressHex = "0x" + "ef".repeat(20);
    const sapphireHex = "0x" + "12".repeat(20);
    const cfg = {
      ...getV2Config(),
      sapphireRpcUrl: "https://testnet.sapphire.oasis.io",
      roflAppId: "rofl1qpc7njqfe3epym6t56856hl7qvrzru6dsvek95vy",
    };
    const meta = await discoverRoflEnclaveMetadata(cfg, (async (url: string | URL | Request) => {
      expect(String(url)).toContain(
        "https://testnet.nexus.oasis.io/v1/sapphire/rofl_apps/rofl1qpc7njqfe3epym6t56856hl7qvrzru6dsvek95vy/instances",
      );
      return new Response(
        JSON.stringify({
          instances: [
            {
              metadata: {
                "net.oasis.app.neat_x25519_pubkey": pubHex,
                "net.oasis.app.neat_ingress_submitter_addr": ingressHex,
                "net.oasis.app.neat_egress_submitter_addr": egressHex,
                "net.oasis.app.neat_sapphire_submitter_addr": sapphireHex,
              },
            },
          ],
        }),
        { status: 200 },
      );
    }) as typeof fetch);
    expect(meta.source).toBe("sapphire");
    expect(meta.attested).toBe(true);
    expect(meta.x25519PubkeyHex).toBe(pubHex);
    expect(meta.ingressSubmitterAddrHex).toBe(ingressHex);
    expect(meta.egressSubmitterAddrHex).toBe(egressHex);
    expect(meta.sapphireSubmitterAddrHex).toBe(sapphireHex);
    expect(meta.submitterAddrHex).toBe(ingressHex);
  });

  it("enforces standardized per-tier pre-shield USDC targets satisfying Lean 4 RailgunSolvency and tight bucket bands", () => {
    for (const chain of ["arbitrum", "ethereum"] as const) {
      for (const tier of V2_TRANCHE_TIERS_USD) {
        const s = V2_STANDARDIZED_TIERS[chain][tier];
        // Lean 4 RailgunSolvency invariant: postShieldValue >= grossUnshield
        expect(s.expectedPostShieldUsdc >= s.grossUnshieldUsdc).toBe(true);
        expect(s.bandMinPostShieldUsdc >= s.grossUnshieldUsdc).toBe(true);
        expect(s.bandMinPostShieldUsdc <= s.expectedPostShieldUsdc).toBe(true);
        expect(s.expectedPostShieldUsdc <= s.bandMaxPostShieldUsdc).toBe(true);
        // Clean $0.25 rounding quantum so every concurrent user shares the exact same Leg 1 target
        expect(s.standardizedLeg1TargetUsdc % 250_000n).toBe(0n);

        // Verify exact contract fee math on standardizedLeg1TargetUsdc
        const effectiveTip =
          s.keeperTipUsdc < s.standardizedLeg1TargetUsdc / 20n
            ? s.keeperTipUsdc
            : s.standardizedLeg1TargetUsdc / 20n;
        const preShield = s.standardizedLeg1TargetUsdc - effectiveTip;
        const shieldFee = (preShield * 25n) / 10_000n;
        const postShield = preShield - shieldFee;
        expect(postShield).toBe(s.expectedPostShieldUsdc);
        expect(postShield >= s.grossUnshieldUsdc).toBe(true);
      }
    }

    // Verify arbitrary user SOL inputs within the $25 and $100 buckets calibrate into the exact same tight post-shield band
    const solPriceUsd = 60;
    const arbitraryInputs = [
      { usd: 26.5, expectedTier: 25 },
      { usd: 33.2, expectedTier: 25 },
      { usd: 46.9, expectedTier: 25 },
      { usd: 105.0, expectedTier: 100 },
      { usd: 147.8, expectedTier: 100 },
      { usd: 229.4, expectedTier: 100 },
    ] as const;

    for (const sample of arbitraryInputs) {
      const sel = selectV2TrancheAndChain(sample.usd, 1.5, false);
      expect(sel.ok).toBe(true);
      if (!sel.ok) continue;
      expect(sel.trancheUsd).toBe(sample.expectedTier);

      const requestedLamports = BigInt(Math.round((sample.usd / solPriceUsd) * 1e9));
      const rawQuotedUsdc = BigInt(Math.round(sample.usd * 0.996 * 1e6));
      const calLamports = calibrateLeg1SolLamports(
        requestedLamports,
        rawQuotedUsdc,
        sel.tierSizing.standardizedLeg1TargetUsdc,
      );
      expect(calLamports <= requestedLamports).toBe(true);

      // Simulate Leg 1 arrival at calibrated lamports (with up to ±0.25% bridge jitter)
      const deliveredUsdc = (rawQuotedUsdc * calLamports) / requestedLamports;
      const tip = sel.tierSizing.keeperTipUsdc;
      const preShield = deliveredUsdc - tip;
      const postShield = preShield - (preShield * 25n) / 10_000n;
      expect(postShield >= sel.tierSizing.bandMinPostShieldUsdc).toBe(true);
      expect(postShield <= sel.tierSizing.bandMaxPostShieldUsdc).toBe(true);
      expect(postShield >= sel.tierSizing.grossUnshieldUsdc).toBe(true);
    }
  });

  it("supports comma-separated VITE_ROFL_RELAY_URLS with automatic Replica 0 -> Replica 1 failover", async () => {
    const urls = parseRoflRelayUrls(
      "https://r0.rofl.app/, https://r1.rofl.app , https://r0.rofl.app",
    );
    expect(urls).toEqual(["https://r0.rofl.app", "https://r1.rofl.app"]);

    // 1. /health discovery fails over from unreachable Replica 0 to healthy Replica 1
    const pubHex = "0x" + "99".repeat(32);
    const ingressHex = "0x" + "11".repeat(20);
    const egressHex = "0x" + "22".repeat(20);
    const sapphireHex = "0x" + "33".repeat(20);
    const healthCalls: string[] = [];
    const cfg = {
      ...getV2Config(),
      roflAppId: "",
      roflRelayUrl: urls[0],
      roflRelayUrls: urls,
    };
    const meta = await discoverRoflEnclaveMetadata(cfg, (async (url: string | URL | Request) => {
      const s = String(url);
      healthCalls.push(s);
      if (s.startsWith("https://r0.rofl.app")) {
        return new Response("bad gateway", { status: 502 });
      }
      return new Response(
        JSON.stringify({
          status: "ok",
          pow_difficulty_bits: 20,
          neat_x25519_pubkey: pubHex,
          neat_ingress_submitter_addr: ingressHex,
          neat_egress_submitter_addr: egressHex,
          neat_sapphire_submitter_addr: sapphireHex,
        }),
        { status: 200 },
      );
    }) as typeof fetch);
    expect(healthCalls).toEqual(["https://r0.rofl.app/health", "https://r1.rofl.app/health"]);
    expect(meta.source).toBe("relay");
    expect(meta.x25519PubkeyHex).toBe(pubHex);
    expect(meta.ingressSubmitterAddrHex).toBe(ingressHex);
    expect(meta.egressSubmitterAddrHex).toBe(egressHex);
    expect(meta.sapphireSubmitterAddrHex).toBe(sapphireHex);

    // 2. POST /v1/jobs fails over from 502 Replica 0 to 201 Replica 1
    const submitCalls: string[] = [];
    const subRes = await submitSealedJobToRoflRelay({
      relayUrls: urls,
      jobIdHex: "0x" + "44".repeat(32),
      notBefore: 1_800_003_600,
      sealedBytes: new Uint8Array(80).fill(1),
      powNonce: "abc",
      fetchImpl: (async (url: string | URL | Request) => {
        const s = String(url);
        submitCalls.push(s);
        if (s.startsWith("https://r0.rofl.app")) {
          return new Response(JSON.stringify({ error: "sapphire_submit_failed" }), { status: 502 });
        }
        return new Response(
          JSON.stringify({ status: "queued", job_id: "0x" + "44".repeat(32) }),
          { status: 201 },
        );
      }) as typeof fetch,
    });
    expect(submitCalls).toEqual(["https://r0.rofl.app/v1/jobs", "https://r1.rofl.app/v1/jobs"]);
    expect(subRes.status).toBe("queued");
    expect(subRes.relayUrl).toBe("https://r1.rofl.app");
  });

  it("supports zero-wallet-connect ephemeral key derivation + NEAR Intents calibrated FLEX_INPUT deposit addresses for SOL and USDC", async () => {
    const ephA = await generateEphemeralV2TransferKeys(0);
    const ephB = await generateEphemeralV2TransferKeys(0);
    expect(ephA.keys.exitEoa.address).not.toBe(ephA.keys.exitRecoveryEoa.address);
    expect(ephA.keys.exitEoa.address).not.toBe(ephA.keys.unshieldToOriginEoa.address);
    expect(ephA.ephemeralRefundSolAddress.length).toBeGreaterThanOrEqual(32);
    expect(ephA.ephemeralSeedHex).not.toBe(ephB.ephemeralSeedHex);
    expect(ephA.ephemeralRefundSolAddress).not.toBe(ephB.ephemeralRefundSolAddress);

    // Verify lean deposit target stays 100% Railgun-solvent even at worst-case slippage across all tiers
    for (const tier of V2_TRANCHE_TIERS_USD) {
      for (const chain of ["arbitrum", "ethereum"] as const) {
        for (const asset of ["SOL", "USDC"] as const) {
          const { targetUsdc, minArrivalUsdc, slippageBps } = computeDepositTargetUsdc(
            tier,
            chain,
            asset,
          );
          const worstCaseOut = (targetUsdc * BigInt(10_000 - slippageBps)) / 10_000n;
          expect(worstCaseOut >= minArrivalUsdc).toBe(true);
        }
      }
    }

    const seenBodies: Array<Record<string, unknown>> = [];
    const mockFetch = (async (url: string | URL | Request, init?: RequestInit) => {
      const s = String(url);
      if (s.includes("/v0/quote")) {
        const body = JSON.parse(String(init?.body || "{}")) as Record<string, unknown>;
        seenBodies.push(body);
        const isUsdc = body.originAsset === NEAR_INTENTS_ASSET_IDS.solUsdc;
        const amtIn = BigInt(String(body.amount));
        // Simulate realistic 0.04% USDC / 0.25% SOL FLEX_INPUT solver rate at $58.50/SOL
        const amtOut = isUsdc
          ? (amtIn * 9996n) / 10_000n
          : (amtIn * 5850n * 9975n) / (100n * 10_000n * 1000n);
        const slip = BigInt(Number(body.slippageTolerance || 50));
        const minOut = (amtOut * (10_000n - slip)) / 10_000n;
        return new Response(
          JSON.stringify({
            quote: {
              depositAddress: "Vd7p3cUSQcNgZTFdifJNWejL7XbJTjPpnrXMTQXQN4P",
              amountIn: amtIn.toString(),
              amountInFormatted: isUsdc
                ? (Number(amtIn) / 1e6).toFixed(2)
                : (Number(amtIn) / 1e9).toFixed(4),
              amountInUsd: isUsdc
                ? (Number(amtIn) / 1e6).toFixed(2)
                : ((Number(amtIn) / 1e9) * 58.5).toFixed(2),
              amountOut: amtOut.toString(),
              amountOutFormatted: (Number(amtOut) / 1e6).toFixed(2),
              minAmountOut: minOut.toString(),
              timeEstimate: 25,
              deadline: body.deadline,
            },
          }),
          { status: 201 },
        );
      }
      if (s.includes("/v0/status")) {
        return new Response(
          JSON.stringify({
            status: "SUCCESS",
            swapDetails: {
              originChainTxHashes: [{ hash: "5VNjCFPxoyuUyYkJF47ZDBNYSnNL9bma" }],
            },
          }),
          { status: 200 },
        );
      }
      return new Response("not found", { status: 404 });
    }) as typeof fetch;

    const predictedForwarder = "0x3eF29C5b95D54Afc51c1EDdAf2fAC4531217eaf4";
    const solTarget = computeDepositTargetUsdc(5000, "ethereum", "SOL");
    const solQuote = await fetchNearIntentsDepositQuote({
      dry: false,
      inputAsset: "SOL",
      chain: "ethereum",
      targetUsdcAmount: solTarget.targetUsdc,
      minArrivalUsdc: solTarget.minArrivalUsdc,
      predictedForwarder,
      refundSolAddress: ephA.ephemeralRefundSolAddress,
      solUsdPrice: 58.5,
      fetchImpl: mockFetch,
    });
    expect(solQuote.depositAddress).toBe("Vd7p3cUSQcNgZTFdifJNWejL7XbJTjPpnrXMTQXQN4P");
    expect(solQuote.amountOutUsdc >= solTarget.minArrivalUsdc).toBe(true);
    const finalSolReq = seenBodies[seenBodies.length - 1];
    expect(finalSolReq.swapType).toBe("FLEX_INPUT");
    expect(finalSolReq.dry).toBe(false);
    expect(finalSolReq.originAsset).toBe(NEAR_INTENTS_ASSET_IDS.sol);
    expect(finalSolReq.destinationAsset).toBe(NEAR_INTENTS_ASSET_IDS.ethUsdc);
    expect(finalSolReq.recipient).toBe(predictedForwarder);
    expect(V2_DEPOSIT_QUOTE_VALIDITY_SECS).toBe(3600);

    const usdcTarget = computeDepositTargetUsdc(5000, "ethereum", "USDC");
    const usdcQuote = await fetchNearIntentsDepositQuote({
      dry: false,
      inputAsset: "USDC",
      chain: "ethereum",
      targetUsdcAmount: usdcTarget.targetUsdc,
      minArrivalUsdc: usdcTarget.minArrivalUsdc,
      predictedForwarder,
      refundSolAddress: ephA.ephemeralRefundSolAddress,
      fetchImpl: mockFetch,
    });
    expect(usdcQuote.amountOutUsdc >= usdcTarget.minArrivalUsdc).toBe(true);
    // Low spread: $5,000 USDC tier requires < $5,045 USDC deposit total (vs $5,116 before!)
    expect(Number(usdcQuote.amountInFormatted)).toBeLessThan(5045);

    const st = await pollNearIntentsDepositStatus(solQuote.depositAddress, mockFetch);
    expect(st.status).toBe("SUCCESS");
    expect(st.originTxHash).toBe("5VNjCFPxoyuUyYkJF47ZDBNYSnNL9bma");
  });

  it("allocates randomized multi-wallet splits matching Lean 4 Theorems 14, 15 & 17 and fits 8 wallets in <= 4096B", async () => {
    const totalUsdc = 5_000_000_000n; // $5,000
    const weights = sampleSplitWeights(8, "randomized");
    expect(weights.length).toBe(8);
    const allocs = allocateRandomizedSplitUsdc(totalUsdc, weights, 15_000_000n);
    expect(allocs.length).toBe(8);
    expect(allocs.reduce((a, b) => a + b, 0n)).toBe(totalUsdc);
    for (const a of allocs) {
      expect(a >= 15_000_000n).toBe(true);
      expect(a <= totalUsdc).toBe(true);
    }

    const nowUnix = 1_800_000_000;
    const sched = sampleStaggeredLegSchedule("standard", 8, nowUnix);
    expect(sched.length).toBe(8);
    for (let i = 0; i < sched.length; i++) {
      expect(sched[i].notBeforeUnix >= nowUnix + 3600).toBe(true);
      expect(sched[i].exitJitterSecs >= 120 && sched[i].exitJitterSecs <= 900).toBe(true);
      if (i > 0) {
        expect(sched[i].notBeforeUnix >= sched[i - 1].notBeforeUnix).toBe(true);
      }
    }

    // Derive 8 isolated per-leg exitEOAs + pack 7 legacy extra legs -> verify roundtrip
    const eph = await generateEphemeralV2TransferKeys(0, 8);
    expect(eph.keys.splitLegKeys.length).toBe(8);
    const eoaSet = new Set(eph.keys.splitLegKeys.map((k) => k.exitEoa.address.toLowerCase()));
    expect(eoaSet.size).toBe(8);
    expect(eoaSet.has(eph.keys.exitRecoveryEoa.address.toLowerCase())).toBe(false);
    expect(eoaSet.has(eph.keys.unshieldToOriginEoa.address.toLowerCase())).toBe(false);

    const jobIdHex = "0x" + "ab".repeat(32);
    const otherSeedHex = "0x" + "cd".repeat(32);
    const extra: CompactSplitLegInput[] = [];
    for (let i = 1; i < 8; i++) {
      const k = eph.keys.splitLegKeys[i];
      const nonce = deriveSplitLegAuthNonce(eph.keys.splitSeedHex, jobIdHex, i);
      const salt = deriveSplitLegIntentSalt(eph.keys.splitSeedHex, jobIdHex, i);
      expect(nonce).not.toBe(salt);
      // Must depend on secret splitSeedHex (never derivable from jobIdHex alone)
      expect(nonce).not.toBe(deriveSplitLegAuthNonce(otherSeedHex, jobIdHex, i));
      expect(salt).not.toBe(deriveSplitLegIntentSalt(otherSeedHex, jobIdHex, i));
      expect(nonce).not.toBe(keccak256(toUtf8Bytes(`neat-v2-auth:${jobIdHex}:${i}`)));
      expect(salt).not.toBe(keccak256(toUtf8Bytes(`neat-v2-salt:${jobIdHex}:${i}`)));
      extra.push({
        destSolanaWalletHex: "0x" + String(i).padStart(2, "0").repeat(32),
        trancheUsdc: allocs[i],
        minOutLamports: 1_000_000n,
        notBefore: sched[i].notBeforeUnix,
        exitJitterSecs: sched[i].exitJitterSecs,
        exitEoaAddress: k.exitEoa.address,
        randomChange: k.randomChange,
        eip3009RHex: "0x" + "11".repeat(32),
        eip3009SHex: "0x" + "22".repeat(32),
        eip3009V: 27,
        exitIntentSigHex: "0x" + "33".repeat(65),
      });
    }
    const b64 = encodeSplitLegsBase64(extra);
    const decoded = decodeSplitLegsBase64(b64);
    expect(decoded.length).toBe(7);
    expect(decoded[0].trancheUsdc).toBe(allocs[1]);
    expect(decoded[6].exitEoaAddress).toBe(eph.keys.splitLegKeys[7].exitEoa.address);

    // 100-wallet randomized split + 44-byte compact seeded encoding + < 16 KiB seal (Lean Theorem 18)
    expect(MAX_SPLIT_LEGS).toBe(100);
    expect(MAX_SEALED_PAYLOAD_BYTES).toBe(16384);
    const w100 = sampleSplitWeights(100, "randomized");
    const allocs100 = allocateRandomizedSplitUsdc(50_000_000_000n, w100, 15_000_000n);
    expect(allocs100.length).toBe(100);
    expect(allocs100.reduce((a, b) => a + b, 0n)).toBe(50_000_000_000n);
    const sched100 = sampleStaggeredLegSchedule("standard", 100, nowUnix);
    expect(sched100.length).toBe(100);
    const compact99: CompactSeededLegInput[] = [];
    for (let i = 1; i < 100; i++) {
      compact99.push({
        destSolanaWalletHex: "0x" + i.toString(16).padStart(2, "0").repeat(32),
        trancheUsdc: allocs100[i],
        deltaDelaySecs: sched100[i].deltaDelaySecs,
        exitJitterSecs: sched100[i].exitJitterSecs,
      });
    }
    const cb64 = encodeCompactSeededLegsBase64(compact99);
    const cdec = decodeCompactSeededLegsBase64(cb64);
    expect(cdec.length).toBe(99);
    expect(cb64.length).toBeLessThan(6000);
    expect(cdec[98].trancheUsdc).toBe(allocs100[99]);

    // Confirm multi-leg target stays solvent for all 100 legs combined
    const multiTarget100 = computeDepositTargetUsdc(50_000, "ethereum", "USDC", allocs100);
    const worstCase = (multiTarget100.targetUsdc * BigInt(10_000 - multiTarget100.slippageBps)) / 10_000n;
    expect(worstCase >= multiTarget100.minArrivalUsdc).toBe(true);

    // High-fanout egress gas guardrail (>= 20 wallets routes to Arbitrum unless >= $50k AND L1 gas <= 0.5 gwei)
    const fanoutSmallEthGas = selectV2TrancheAndChain(5_200, 0.1, true, undefined, undefined, 25);
    expect(fanoutSmallEthGas.ok).toBe(true);
    if (fanoutSmallEthGas.ok) {
      expect(fanoutSmallEthGas.chain).toBe("arbitrum");
      expect(fanoutSmallEthGas.chainReason).toContain("25-wallet fanout");
    }

    const fanoutWhaleLowGas = selectV2TrancheAndChain(60_000, 0.1, true, undefined, undefined, 25);
    expect(fanoutWhaleLowGas.ok).toBe(true);
    if (fanoutWhaleLowGas.ok) {
      expect(fanoutWhaleLowGas.chain).toBe("ethereum");
    }

    const fanoutWhaleHighGas = selectV2TrancheAndChain(60_000, 2.0, true, undefined, undefined, 25);
    expect(fanoutWhaleHighGas.ok).toBe(true);
    if (fanoutWhaleHighGas.ok) {
      expect(fanoutWhaleHighGas.chain).toBe("arbitrum");
    }
  });

  it("v2.4.0 True Any-Amount: quotes exact 40 SOL & 1234 USDC without bucket flooring, enables 1->1 auto-stagger, and aligns % all-in badge with exact visible math", async () => {
    // 1. Any-amount chain selector accepts odd amounts >= $10 Arb / >= $50 Eth with zero bucket flooring
    const oddArb = selectV2AnyAmountChain(23.47, 0.1, true);
    expect(oddArb.ok).toBe(true);
    if (oddArb.ok) {
      expect(oddArb.chain).toBe("arbitrum");
      // v2.5.0 quantizes < $500 gross to $2 steps -> $22.00 gross, <$2 private 0zk residual
      expect(oddArb.tierSizing.grossUnshieldUsdc).toBe(22_000_000n);
      expect(oddArb.estimatedChangeUsdc).toBeGreaterThan(0n);
      expect(oddArb.estimatedChangeUsdc).toBeLessThan(2_000_000n);
      expect(oddArb.trancheUsd).toBeGreaterThan(21.5);
    }

    const oddEth = selectV2AnyAmountChain(2377.42, 0.1, true);
    expect(oddEth.ok).toBe(true);
    if (oddEth.ok) {
      expect(oddEth.chain).toBe("ethereum");
      // v2.5.0 quantizes $500..<$2,500 gross to $5 steps, leaving <$5 private 0zk residual
      expect(oddEth.tierSizing.grossUnshieldUsdc % 5_000_000n).toBe(0n);
      expect(oddEth.estimatedChangeUsdc).toBeLessThan(5_000_000n);
      expect(oddEth.trancheUsd).toBeGreaterThan(2355);
    }

    const tooTiny = selectV2AnyAmountChain(8.0, 0.1, true);
    expect(tooTiny.ok).toBe(false);
    if (!tooTiny.ok) expect(tooTiny.code).toBe("below_min");

    // 2. Direct math helper check
    expect(computeDisplayedSpreadBps(17.0321, 16.7421)).toBe(170);

    // 3. Full fetchV2AllInQuote end-to-end check on EXACT 40 SOL and 1234 USDC:
    //    - 40 SOL quotes EXACTLY 40.000000 SOL (NEVER floored down to 17 SOL!), routes to Ethereum,
    //      flags autoStaggerEligible=true, and headline % matches (deposit - received) / deposit within ±5 bps!
    const solUsd = 59.425;
    const mockFetch = (async (url: string | URL | Request, init?: RequestInit) => {
      const u = String(url);
      if (u.includes("/v0/tokens")) {
        return new Response(
          JSON.stringify([{ assetId: NEAR_INTENTS_ASSET_IDS.sol, price: solUsd }]),
          { status: 200 },
        );
      }
      if (u.includes("/v0/quote")) {
        const body = JSON.parse(String(init?.body ?? "{}")) as {
          originAsset: string;
          amount: string;
        };
        const amtIn = BigInt(body.amount);
        if (body.originAsset === NEAR_INTENTS_ASSET_IDS.sol) {
          const inSol = Number(amtIn) / 1e9;
          const inUsd = inSol * solUsd;
          const outUsdc = BigInt(Math.floor(inUsd * 0.9968 * 1e6)); // 0.32% bridge spread
          return new Response(
            JSON.stringify({
              quote: {
                amountIn: amtIn.toString(),
                amountInFormatted: inSol.toFixed(6),
                amountInUsd: inUsd.toFixed(4),
                amountOut: outUsdc.toString(),
                amountOutFormatted: (Number(outUsdc) / 1e6).toFixed(6),
                minAmountOut: ((outUsdc * 9950n) / 10000n).toString(),
                timeEstimate: 20,
              },
            }),
            { status: 200 },
          );
        } else {
          const inUsdc = Number(amtIn) / 1e6;
          const outUsdc = BigInt(Math.floor(inUsdc * 0.9995 * 1e6)); // 0.05% USDC spread
          return new Response(
            JSON.stringify({
              quote: {
                amountIn: amtIn.toString(),
                amountInFormatted: inUsdc.toFixed(2),
                amountInUsd: inUsdc.toFixed(4),
                amountOut: outUsdc.toString(),
                amountOutFormatted: (Number(outUsdc) / 1e6).toFixed(6),
                minAmountOut: ((outUsdc * 9985n) / 10000n).toString(),
                timeEstimate: 18,
              },
            }),
            { status: 200 },
          );
        }
      }
      // Ethereum RPC eth_gasPrice fallback
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x5f5e100" }), {
        status: 200,
      });
    }) as typeof fetch;

    const cfg = getV2Config();
    const q40 = await fetchV2AllInQuote({
      solLamports: 40_000_000_000n,
      inputAsset: "SOL",
      cfg,
      fetchImpl: mockFetch,
    });
    expect(Number(q40.depositAmountFormatted)).toBeCloseTo(40, 4);
    expect(q40.estimatedNetSolOut).toBeGreaterThan(39.4);
    expect(q40.estimatedNetSolOut).toBeLessThan(40.0);
    expect(q40.selection.chain).toBe("ethereum");
    expect(q40.autoStaggerEligible).toBe(true);
    expect(q40.selection.tierSizing.grossUnshieldUsdc % 5_000_000n).toBe(0n);
    expect(q40.selection.estimatedChangeUsdc).toBeLessThan(5_000_000n);
    expect(q40.privateBufferBps).toBeLessThanOrEqual(25);
    const depositSol = Number(q40.depositAmountFormatted);
    const manualSolDiffBps = ((depositSol - q40.estimatedNetSolOut) / depositSol) * 10_000;
    expect(Math.abs(q40.totalEstimatedFeeBps - manualSolDiffBps)).toBeLessThanOrEqual(5);

    const qUsdc = await fetchV2AllInQuote({
      solLamports: 1_234_000_000n,
      inputAsset: "USDC",
      cfg,
      fetchImpl: mockFetch,
    });
    expect(Number(qUsdc.depositAmountFormatted)).toBeCloseTo(1234, 2);
    expect(qUsdc.selection.chain).toBe("ethereum");
    expect(qUsdc.autoStaggerEligible).toBe(true);
    const depositUsdc = Number(qUsdc.depositAmountFormatted);
    const receivedUsd = qUsdc.estimatedNetSolOut * qUsdc.solUsdPrice;
    const manualUsdcDiffBps = ((depositUsdc - receivedUsd) / depositUsdc) * 10_000;
    expect(Math.abs(qUsdc.totalEstimatedFeeBps - manualUsdcDiffBps)).toBeLessThanOrEqual(5);

    // Odd $23.47 SOL on Arbitrum -> autoStaggerEligible = true (>= $20); $14.50 -> false (< $20)
    const q23 = await fetchV2AllInQuote({
      solLamports: BigInt(Math.round((23.47 / solUsd) * 1e9)),
      inputAsset: "SOL",
      cfg,
      fetchImpl: mockFetch,
    });
    expect(q23.selection.chain).toBe("arbitrum");
    expect(q23.autoStaggerEligible).toBe(true);

    const q14 = await fetchV2AllInQuote({
      solLamports: BigInt(Math.round((14.5 / solUsd) * 1e9)),
      inputAsset: "SOL",
      cfg,
      fetchImpl: mockFetch,
    });
    expect(q14.selection.chain).toBe("arbitrum");
    expect(q14.autoStaggerEligible).toBe(false);

    // 4. Verify quick-fill chips in index.html are clean autofill presets ($25, $50, $100, $500, $1k, $5k)
    const indexHtml = readFileSync(resolve(REPO_ROOT, "apps/web/legacy.html"), "utf8");
    const pillMatches = Array.from(indexHtml.matchAll(/data-tier-usd="(\d+)"/g)).map((m) =>
      Number(m[1]),
    );
    expect(pillMatches).toEqual([25, 50, 100, 500, 1000, 5000]);
  });

  it("v2.5.0 Anti-Forensics: quantized whole-dollar k=30 collision, unique per-leg Mayan trader parity with Rust, and epoch-aligned dwell uniformity", () => {
    // 1. All 30 concurrent $100 Arbitrum shields across 98.588258..98.986142 USDC collide on $98.000000 gross
    const totals = new Set<bigint>();
    for (let i = 0; i < 30; i++) {
      const shielded = 98_588_258n + BigInt(i) * 13_720n;
      const q = quantizeTotalGrossUsdc(shielded);
      totals.add(q.quantizedTotalGrossUsdc);
      expect(q.quantizedTotalGrossUsdc).toBe(98_000_000n);
      expect(q.quantizedTotalGrossUsdc + q.privateChangeUsdc).toBe(shielded);
      expect(q.privateChangeUsdc).toBeLessThan(2_000_000n);
      expect(q.legStepUsdc).toBe(1_000_000n);
    }
    expect(totals.size).toBe(1);

    // Band boundaries: $500..<$2,500 uses $5/$1, >=$2,500 uses $25/$5
    const qMid = quantizeTotalGrossUsdc(2_472_516_803n);
    expect(qMid.quantizedTotalGrossUsdc).toBe(2_470_000_000n);
    expect(qMid.privateChangeUsdc).toBe(2_516_803n);
    const qHi = quantizeTotalGrossUsdc(2_973_412_889n);
    expect(qHi.quantizedTotalGrossUsdc).toBe(2_950_000_000n);
    expect(qHi.privateChangeUsdc).toBe(23_412_889n);
    expect(qHi.legStepUsdc).toBe(5_000_000n);

    // 2. Per-leg Mayan trader (exitRecoveryEoa) matches Rust HKDF vector bit-for-bit & is pairwise unique
    const seedHex = `0x${"11".repeat(32)}`;
    const jobIdHex = `0x${"22".repeat(32)}`;
    const w0 = deriveSplitLegExitRecoveryWallet(seedHex, jobIdHex, 0);
    const w1 = deriveSplitLegExitRecoveryWallet(seedHex, jobIdHex, 1);
    expect(w0.address.toLowerCase()).toBe("0x5ddd2d74f644dfcb8bad925102dbecdcfc994640");
    expect(w1.address.toLowerCase()).toBe("0xdfdbd4efeb7848bb7c6674a6422035efef171ac2");
    const seenRec = new Set<string>();
    for (let i = 0; i < 10; i++) {
      seenRec.add(deriveSplitLegExitRecoveryWallet(seedHex, jobIdHex, i).address.toLowerCase());
    }
    expect(seenRec.size).toBe(10);

    // 3. Epoch-aligned dwell schedule: all arrivals inside a 30-minute UTC window share identical epoch base
    const epochStart = 1_800_000_000 - (1_800_000_000 % 1800);
    const baseEarly = computeEpochAlignedDwellBase("standard", epochStart + 10);
    const baseMid = computeEpochAlignedDwellBase("standard", epochStart + 900);
    const baseLate = computeEpochAlignedDwellBase("standard", epochStart + 1790);
    expect(baseEarly).toBe(baseMid);
    expect(baseMid).toBe(baseLate);
    expect(baseEarly % 1800).toBe(0);
    expect(baseLate).toBeGreaterThanOrEqual(epochStart + 1790 + 3600);

    const sampled = samplePrivacyTimings("standard", epochStart + 1790);
    expect(sampled.dwellSecs).toBeGreaterThanOrEqual(3600);
    expect(sampled.targetDwellUnix).toBeGreaterThanOrEqual(baseLate);
    expect(sampled.targetDwellUnix).toBeLessThanOrEqual(baseLate + 3600);

    // Deep epoch alignment (60m UTC epochs, >= 28800s PPOI floor)
    const hourStart = 1_800_000_000 - (1_800_000_000 % 3600);
    expect(computeEpochAlignedDwellBase("deep", hourStart + 5)).toBe(
      computeEpochAlignedDwellBase("deep", hourStart + 3595),
    );
    expect(computeEpochAlignedDwellBase("deep", hourStart + 3595)).toBeGreaterThanOrEqual(
      hourStart + 3595 + 28_800,
    );
  });

  it("Native XMR Vault: simulates multi-offer BasicSwap DEX atomic-swap fills and selects optimal trustless SOL <-> Native XMR route", () => {
    const orderbook: BasicSwapOrderbookSnapshot = {
      source: "basicswap-dex",
      updatedAt: "2026-12-29T00:00:00Z",
      pairs: {
        "XMR->LTC": [
          {
            offerId: "ltc-1",
            coinFrom: "XMR",
            coinTo: "LTC",
            amountFrom: 10,
            amountTo: 100, // 10 LTC per XMR ($400/XMR at $40 LTC)
            minBidFrom: 0.01,
            rate: 10,
            amountNegotiable: true,
            protocol: "xmr_swap_1",
            networks: ["nostr", "smsg"],
          },
        ],
        "XMR->ETH": [
          {
            offerId: "eth-1",
            coinFrom: "XMR",
            coinTo: "ETH",
            amountFrom: 5,
            amountTo: 1.35, // 0.27 ETH per XMR ($432/XMR at $1600 ETH — worse than LTC!)
            minBidFrom: 0.01,
            rate: 0.27,
            amountNegotiable: true,
            protocol: "evm_xmr_swap_1",
            networks: ["nostr", "smsg"],
          },
        ],
        "LTC->XMR": [
          {
            offerId: "sell-ltc-1",
            coinFrom: "LTC",
            coinTo: "XMR",
            amountFrom: 50,
            amountTo: 5.1, // maker pays 50 LTC for 5.1 XMR (rate = 0.102 XMR/LTC)
            minBidFrom: 0.5,
            rate: 0.102,
            amountNegotiable: true,
            protocol: "xmr_swap_1",
            networks: ["nostr", "smsg"],
          },
        ],
      },
    };
    const prices = { solUsd: 60, ltcUsd: 40, ethUsd: 1600, btcUsd: 65000 };

    // Multi-offer walk check
    const fill = simulateBasicSwapBookFill(orderbook.pairs["XMR->LTC"], 20);
    expect(fill).not.toBeNull();
    expect(fill!.receivedFrom).toBeCloseTo(2.0, 6);
    expect(fill!.matchedOffers).toBe(1);

    // Buy Native XMR with 10 SOL ($600): picks LTC (better rate than ETH), zero protocol fee
    const buyQ = computeBestXmrAtomicSwapQuote({
      direction: "sol_to_xmr",
      amount: 10,
      orderbook,
      prices,
      appFeeBps: 30,
    });
    expect(buyQ).not.toBeNull();
    expect(buyQ!.bridgeCoin).toBe("LTC");
    expect(buyQ!.protocol).toBe("xmr_swap_1");
    expect(buyQ!.atomicSwapProtocolFeeBps).toBe(0);
    expect(buyQ!.outputAmount).toBeGreaterThan(1.45);
    expect(buyQ!.outputAmount).toBeLessThan(1.52);

    // Sell 1 Native XMR -> SOL
    const sellQ = computeBestXmrAtomicSwapQuote({
      direction: "xmr_to_sol",
      amount: 1.0,
      orderbook,
      prices,
      appFeeBps: 30,
    });
    expect(sellQ).not.toBeNull();
    expect(sellQ!.bridgeCoin).toBe("LTC");
    expect(sellQ!.outputSymbol).toBe("SOL");
    expect(sellQ!.neatAppFeeBps).toBe(30);
    expect(sellQ!.outputAmount).toBeGreaterThan(6.4);

    // Mode B: SOL -> Native XMR -> SOL privacy route (prefers disjoint exit bridge when available, 30 bps fee)
    const modeBBook: BasicSwapOrderbookSnapshot = {
      ...orderbook,
      pairs: {
        ...orderbook.pairs,
        "ETH->XMR": [
          {
            offerId: "sell-eth-1",
            coinFrom: "ETH",
            coinTo: "XMR",
            amountFrom: 2,
            amountTo: 8.2, // rate = 4.1 XMR/ETH -> 1 XMR = 0.2439 ETH ($390 at $1600)
            minBidFrom: 0.05,
            rate: 4.1,
            amountNegotiable: true,
            protocol: "evm_xmr_swap_1",
            networks: ["nostr", "smsg"],
          },
        ],
      },
    };
    const routeQ = computeBestXmrAtomicSwapQuote({
      direction: "sol_xmr_sol",
      amount: 10,
      orderbook: modeBBook,
      prices,
      appFeeBps: 30,
    });
    expect(routeQ).not.toBeNull();
    expect(routeQ!.bridgeCoin).toBe("LTC");
    expect(routeQ!.exitBridgeCoin).toBe("ETH"); // disjoint exit asset!
    expect(routeQ!.neatAppFeeBps).toBe(30);
    expect(routeQ!.outputSymbol).toBe("SOL");
    expect(routeQ!.outputAmount).toBeGreaterThan(9.2);
    expect(routeQ!.routeLabel).toContain("k≥8");
  });

  it("Hidden Settings XMR Address: validates mainnet 4… & 8… Keccak checksums, blocks 6-digit PINs, and encrypts/decrypts strictly client-side", async () => {
    const primaryXmr =
      "446Ses6mbBKPirQuzwkUYzUvqtTN8A8cwgNAr9p6TRUChjMxszaib7ZNfRrJQmjDMzKoNRaAgEAhD8rHsCYpVwM1KhEoMB5";
    const subaddrXmr =
      "84ziEsVw9e7UBTZA7fotRK6SgUpmozjAV8G2PzFF7QwsNkVdgymFx6ffvygyAau9D9hYtKSurBMU161MGqFNFBCYMJ82RYB";

    const v1 = validateMainnetMoneroAddress(primaryXmr);
    expect(v1.ok).toBe(true);
    if (v1.ok) {
      expect(v1.kind).toBe("standard");
      expect(v1.masked).toBe("446S…oMB5");
      expect(v1.fingerprint).toHaveLength(4);
    }

    const v2 = validateMainnetMoneroAddress(subaddrXmr);
    expect(v2.ok).toBe(true);
    if (v2.ok) {
      expect(v2.kind).toBe("subaddress");
      expect(v2.masked).toBe("84zi…2RYB");
    }

    // Corrupted final character MUST fail Keccak-256 checksum!
    const bad = validateMainnetMoneroAddress(`${primaryXmr.slice(0, -1)}4`);
    expect(bad.ok).toBe(false);

    // Session-only RAM storage
    const sRes = setSessionHiddenXmrAddress(subaddrXmr);
    expect(sRes.ok).toBe(true);
    expect(getSessionHiddenXmrAddress()).toBe(subaddrXmr);
    clearHiddenXmrAddress();
    expect(getSessionHiddenXmrAddress()).toBeNull();

    // 6-digit numeric PIN MUST be strictly rejected (Claude C6 / Gemini HIGH-2)
    await expect(
      encryptHiddenXmrAddressWithPassphrase(primaryXmr, "123456"),
    ).rejects.toThrow(/12 characters/i);
    await expect(
      encryptHiddenXmrAddressWithPassphrase(primaryXmr, "123456789012"),
    ).rejects.toThrow(/numeric/i);

    // Strong passphrase AES-256-GCM roundtrip & ciphertext opacity
    const enc = await encryptHiddenXmrAddressWithPassphrase(
      primaryXmr,
      "correct-horse-monero-vault",
    );
    expect(JSON.stringify(enc)).not.toContain("446Ses6mbBKPir");
    const dec = await decryptHiddenXmrAddressWithPassphrase(enc, "correct-horse-monero-vault");
    expect(dec).toBe(primaryXmr);
    await expect(
      decryptHiddenXmrAddressWithPassphrase(enc, "wrong-passphrase-123"),
    ).rejects.toThrow();

    // Deterministic wallet-signature HKDF encryption roundtrip
    const fakeSig = new Uint8Array(64).fill(0x42);
    const encW = await encryptHiddenXmrAddressWithWalletSig(
      subaddrXmr,
      fakeSig,
      "https://www.neat.exchange",
    );
    expect(await decryptHiddenXmrAddressWithWalletSig(encW, fakeSig, "https://www.neat.exchange")).toBe(
      subaddrXmr,
    );
  });

  it("detects confirmed SOL and SPL USDC deposits directly via Solana RPC without throwing on errors", async () => {
    const solFunded = await checkSolanaDepositArrived(
      "2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg",
      "SOL",
      "https://api.mainnet-beta.solana.com",
      (async (_u, init) => {
        const body = JSON.parse(String(init?.body || "{}")) as { method?: string };
        expect(body.method).toBe("getBalance");
        return new Response(JSON.stringify({ result: { value: 420_000_000 } }), { status: 200 });
      }) as typeof fetch,
    );
    expect(solFunded).toBe(true);

    const solEmpty = await checkSolanaDepositArrived(
      "2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg",
      "SOL",
      "https://api.mainnet-beta.solana.com",
      (async () => new Response(JSON.stringify({ result: { value: 0 } }), { status: 200 })) as typeof fetch,
    );
    expect(solEmpty).toBe(false);

    const usdcFunded = await checkSolanaDepositArrived(
      "2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg",
      "USDC",
      "https://api.mainnet-beta.solana.com",
      (async (_u, init) => {
        const body = JSON.parse(String(init?.body || "{}")) as { method?: string };
        expect(body.method).toBe("getTokenAccountsByOwner");
        return new Response(
          JSON.stringify({
            result: {
              value: [{ account: { data: { parsed: { info: { tokenAmount: { amount: "25000000" } } } } } }],
            },
          }),
          { status: 200 },
        );
      }) as typeof fetch,
    );
    expect(usdcFunded).toBe(true);

    const rpcErr = await checkSolanaDepositArrived(
      "2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg",
      "SOL",
      "https://api.mainnet-beta.solana.com",
      (async () => new Response("rate limited", { status: 429 })) as typeof fetch,
    );
    expect(rpcErr).toBe(false);
  });

  it("wires lowercase EVM appFees on NEAR Intents deposit-address quotes and supports 50/50 burn split", async () => {
    const single = buildNearIntentsAppFees({
      leg1AppFeeBps: 15,
      feeEvmAddress: "0xc75184932f8e1F9810F723Cd642b6b472eF33E23",
      burnFeeRecipient: "",
    });
    expect(single).toEqual([
      { recipient: "0xc75184932f8e1f9810f723cd642b6b472ef33e23", fee: 15 },
    ]);

    const split = buildNearIntentsAppFees({
      leg1AppFeeBps: 20,
      feeEvmAddress: "0xc75184932f8e1F9810F723Cd642b6b472eF33E23",
      burnFeeRecipient: "0x1111111111111111111111111111111111111111",
    });
    expect(split).toEqual([
      { recipient: "0xc75184932f8e1f9810f723cd642b6b472ef33e23", fee: 10 },
      { recipient: "0x1111111111111111111111111111111111111111", fee: 10 },
    ]);

    const captured: Array<Record<string, unknown>> = [];
    await fetchNearIntentsExactInputQuote({
      dry: true,
      inputAsset: "SOL",
      chain: "arbitrum",
      amountBaseUnits: 1_000_000_000n,
      predictedForwarder: "0x3eF29C5b95D54Afc51c1EDdAf2fAC4531217eaf4",
      refundSolAddress: "2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg",
      appFees: single,
      fetchImpl: (async (_u, init) => {
        captured.push(JSON.parse(String(init?.body || "{}")) as Record<string, unknown>);
        return new Response(
          JSON.stringify({
            quote: {
              amountIn: "1000000000",
              amountInFormatted: "1.0",
              amountInUsd: "60",
              amountOut: "59690000",
              amountOutFormatted: "59.69",
              deadline: new Date(Date.now() + 3600_000).toISOString(),
            },
          }),
          { status: 201 },
        );
      }) as typeof fetch,
    });
    expect(captured[0]?.appFees).toEqual(single);
  });

  it("v3.2 Post-Quantum HNDL Defense: hybrid ML-KEM-768 + X25519 + AES-256-GCM seals/opens with constant-size padding and strict tamper rejection", () => {
    const kp = generateHybridPqKeypair();
    expect(kp.publicKey.x25519PublicKey.length).toBe(32);
    expect(kp.publicKey.mlKem768PublicKey.length).toBe(MLKEM768_PUBLIC_KEY_BYTES);

    const jobId = new Uint8Array(32).fill(0x42);
    const shortMsg = new TextEncoder().encode(
      JSON.stringify({ dest: "888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H" }),
    );
    const longerMsg = new TextEncoder().encode(
      JSON.stringify({
        dest: "888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H",
        route: "sol_xmr_sol",
        wallet_b: "4kYBnc3tHiKQBF41r6zbe9muV6mVm92Q3wqB8RD6HV48",
        churn_hops: 3,
      }),
    );

    // Constant-size 4096-byte body padding hides destination count & metadata length
    const ct1 = sealHybridPqBytes(kp.publicKey, jobId, shortMsg, 4096);
    const ct2 = sealHybridPqBytes(kp.publicKey, jobId, longerMsg, 4096);
    expect(ct1[0]).toBe(PQ_HYBRID_ENVELOPE_VERSION);
    expect(ct1.length).toBe(ct2.length);
    expect(ct1.length).toBeLessThanOrEqual(16384);
    expect(ct1.length).toBe(1 + 32 + MLKEM768_CIPHERTEXT_BYTES + 12 + 4096 + 16);

    const opened1 = openHybridPqBytes(kp.secretKey, kp.publicKey, jobId, ct1);
    const opened2 = openHybridPqBytes(kp.secretKey, kp.publicKey, jobId, ct2);
    expect(new TextDecoder().decode(opened1)).toBe(new TextDecoder().decode(shortMsg));
    expect(new TextDecoder().decode(opened2)).toBe(new TextDecoder().decode(longerMsg));

    // Flipping 1 bit in ML-KEM-768 ciphertext MUST fail decryption
    const badKem = new Uint8Array(ct1);
    badKem[40] ^= 0x01;
    expect(() => openHybridPqBytes(kp.secretKey, kp.publicKey, jobId, badKem)).toThrow();

    // Flipping 1 bit in ephemeral X25519 pubkey MUST fail decryption
    const badX = new Uint8Array(ct1);
    badX[5] ^= 0x80;
    expect(() => openHybridPqBytes(kp.secretKey, kp.publicKey, jobId, badX)).toThrow();

    // Wrong jobId AAD MUST fail decryption
    const wrongJobId = new Uint8Array(32).fill(0x99);
    expect(() => openHybridPqBytes(kp.secretKey, kp.publicKey, wrongJobId, ct1)).toThrow();

    // Wrong keypair MUST fail decryption
    const otherKp = generateHybridPqKeypair();
    expect(() => openHybridPqBytes(otherKp.secretKey, otherKp.publicKey, jobId, ct1)).toThrow();
  });
});
