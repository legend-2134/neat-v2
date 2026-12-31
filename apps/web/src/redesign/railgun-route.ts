// Native Arbitrum Railgun ZK (`v2.5.1`, burned ROFL admin `m369/m370`) routing adapter
// for the Advanced Multi-Pool Privacy Router. Reuses all audited `src/v2/` crypto, PoW, and ROFL primitives.

import { hexlify } from "ethers";
import {
  V2_REFUND_DELAY_SECS,
  ZERO_MAYAN_REFERRER,
  allocateRandomizedSplitUsdc,
  getV2Config,
  minSplitLegUsdcForChain,
  sampleSplitWeights,
  sampleStaggeredLegSchedule,
  type V2PrivacyLevel,
  type V2SplitMode,
} from "../v2/config";
import {
  encodeCompactSeededLegsBase64,
  sealRoflJobPayload,
  signExitIntent,
  signUsdcTransferWithAuthorization,
  solanaPubkeyToBytes32Hex,
  type CompactSeededLegInput,
  type RoflJobPayloadWire,
  type TrackBExitParams,
  type TrackBShieldParams,
} from "../v2/crypto";
import { deriveSplitLegExitRecoveryWallet, generateEphemeralV2TransferKeys } from "../v2/keys";
import { solveHashcashPowAsync } from "../v2/pow";
import {
  V2_DEPOSIT_QUOTE_VALIDITY_SECS,
  buildNearIntentsAppFees,
  discoverRoflEnclaveMetadata,
  fetchNearIntentsExactInputQuote,
  fetchV2AllInQuote,
  nextV2TransferIndex,
  queryPredictedShieldForwarder,
  queryRailgunTreeNumber,
  submitSealedJobToRoflRelay,
  type RoflEnclaveMetadata,
} from "../v2/rofl";

export async function fetchAndVerifyRailgunHealth(): Promise<RoflEnclaveMetadata> {
  const cfg = getV2Config();
  return discoverRoflEnclaveMetadata(cfg);
}

export async function quoteRailgunPrivateSend(
  amountSol: number,
  recipientCount: number,
): Promise<{ estimatedSolOut: number; allInFeePct: string; chainLabel: string }> {
  const cfg = getV2Config();
  const lamports = BigInt(Math.max(1, Math.round(amountSol * 1e9)));
  const q = await fetchV2AllInQuote({
    solLamports: lamports,
    inputAsset: "SOL",
    recipientCount: Math.max(1, recipientCount),
    cfg,
  });
  const feePct =
    amountSol > 0 ? Math.max(0.3, ((amountSol - q.estimatedNetSolOut) / amountSol) * 100).toFixed(2) : "0.80";
  return {
    estimatedSolOut: q.estimatedNetSolOut,
    allInFeePct: feePct,
    chainLabel: cfg.chains[q.selection.chain].label,
  };
}

export async function submitRailgunPrivateSend(params: {
  amountSol: number;
  recipients: readonly string[];
  splitMode: V2SplitMode;
  longerDwell: boolean;
  enclave: RoflEnclaveMetadata;
  onStage?: (msg: string) => void;
}): Promise<{
  jobId: string;
  depositAddr: string;
  recovery: Record<string, unknown>;
}> {
  const cfg = getV2Config();
  const lamports = BigInt(Math.max(1, Math.round(params.amountSol * 1e9)));
  params.onStage?.("Fetching live Arbitrum Railgun ZK quote...");
  const quote = await fetchV2AllInQuote({
    solLamports: lamports,
    inputAsset: "SOL",
    recipientCount: params.recipients.length,
    cfg,
  });

  const chainCfg = cfg.chains[quote.selection.chain];
  if (!chainCfg.exitRouterAddress || !chainCfg.shieldFactoryAddress) {
    throw new Error(`Railgun contracts not configured for ${chainCfg.label}.`);
  }

  const weights = sampleSplitWeights(params.recipients.length, params.splitMode);
  const legAmountsUsdc = allocateRandomizedSplitUsdc(
    quote.selection.trancheUsdc,
    weights,
    minSplitLegUsdcForChain(chainCfg.key),
  );

  params.onStage?.("Generating isolated ephemeral Railgun keys...");
  const transferIndex = nextV2TransferIndex();
  const ephemeral = await generateEphemeralV2TransferKeys(transferIndex, 1);
  const effectiveRefundSol = ephemeral.ephemeralRefundSolAddress;

  const nowUnix = Math.floor(Date.now() / 1000);
  const privacyLevel: V2PrivacyLevel = params.longerDwell ? "deep" : "standard";
  const legSchedule = sampleStaggeredLegSchedule(privacyLevel, params.recipients.length, nowUnix);
  const refundAfter = nowUnix + V2_REFUND_DELAY_SECS;

  const shieldParams: TrackBShieldParams = {
    npk: ephemeral.keys.npkHex,
    encryptedBundle: ephemeral.keys.shieldEncryptedBundle,
    shieldKey: ephemeral.keys.shieldKeyHex,
    recoveryAddr: ephemeral.keys.unshieldToOriginEoa.address,
    refundAfter,
    maxKeeperTipUsdc: quote.selection.keeperTipUsdc,
  };

  params.onStage?.(`Computing ${chainCfg.label} Railgun ShieldForwarder...`);
  const [predictedForwarder, liveTreeNumber] = await Promise.all([
    queryPredictedShieldForwarder(chainCfg, shieldParams),
    queryRailgunTreeNumber(chainCfg),
  ]);

  params.onStage?.("Generating one-time Solana deposit address...");
  const depositQuote = await fetchNearIntentsExactInputQuote({
    dry: false,
    inputAsset: "SOL",
    chain: chainCfg.key,
    amountBaseUnits: lamports,
    predictedForwarder,
    refundSolAddress: effectiveRefundSol,
    appFees: buildNearIntentsAppFees(cfg),
    validitySecs: V2_DEPOSIT_QUOTE_VALIDITY_SECS,
  });

  const jobIdBytes = new Uint8Array(32);
  crypto.getRandomValues(jobIdBytes);
  const jobIdHex = hexlify(jobIdBytes);
  const totalTrancheUsdc = quote.selection.trancheUsdc;

  const leg0 = ephemeral.keys.splitLegKeys[0];
  const leg0Amount = legAmountsUsdc[0];
  const leg0Sched = legSchedule[0];
  const leg0WalletB = params.recipients[0];

  const randAuth = new Uint8Array(32);
  const randSalt = new Uint8Array(32);
  crypto.getRandomValues(randAuth);
  crypto.getRandomValues(randSalt);

  const leg0RecoveryWallet = deriveSplitLegExitRecoveryWallet(ephemeral.keys.splitSeedHex, jobIdHex, 0);
  const exitParams: TrackBExitParams = {
    destSolanaWallet: solanaPubkeyToBytes32Hex(leg0WalletB),
    exitRecoveryEoa: leg0RecoveryWallet.address,
    maxSlippageBps: 300,
    notBefore: leg0Sched.notBeforeUnix,
    auctionDuration: 300,
    maxKeeperTipUsdc: quote.selection.keeperTipUsdc,
    gasDropSol: 0n,
    salt: hexlify(randSalt),
  };

  const eip3009 = signUsdcTransferWithAuthorization({
    exitEoaWallet: leg0.exitEoa,
    chainId: chainCfg.chainId,
    usdcAddress: chainCfg.usdcAddress,
    toRouterAddress: chainCfg.exitRouterAddress,
    valueUsdc: leg0Amount,
    validAfter: 0,
    validBefore: leg0Sched.notBeforeUnix + 86_400,
    nonceHex: hexlify(randAuth),
    domainName: chainCfg.usdcDomainName,
    domainVersion: chainCfg.usdcDomainVersion,
  });
  const exitIntent = signExitIntent(
    leg0.exitEoa,
    chainCfg.chainId,
    chainCfg.exitRouterAddress,
    leg0Amount,
    exitParams,
  );

  const calcMinOutLamports = (legAmt: bigint): number => {
    const shareRatio = totalTrancheUsdc > 0n ? Number(legAmt) / Number(totalTrancheUsdc) : 1;
    return Math.max(1, Math.floor(quote.estimatedNetSolOut * shareRatio * 0.96 * 1e9));
  };

  let compactLegsB64: string | undefined;
  if (params.recipients.length > 1) {
    const compactLegs: CompactSeededLegInput[] = [];
    for (let i = 1; i < params.recipients.length; i++) {
      compactLegs.push({
        destSolanaWalletHex: solanaPubkeyToBytes32Hex(params.recipients[i]),
        trancheUsdc: legAmountsUsdc[i],
        deltaDelaySecs: legSchedule[i].deltaDelaySecs,
        exitJitterSecs: legSchedule[i].exitJitterSecs,
      });
    }
    compactLegsB64 = encodeCompactSeededLegsBase64(compactLegs);
  }

  const payload: RoflJobPayloadWire = {
    job_id: jobIdHex,
    chain_id: chainCfg.chainId,
    token: chainCfg.usdcAddress,
    tree_number: liveTreeNumber,
    scan_window_start: 0,
    scan_window_end: 65_535,
    created_at_unix: nowUnix,
    target_dwell_unix: leg0Sched.notBeforeUnix,
    exit_jitter_secs: leg0Sched.exitJitterSecs,
    tranche_usdc: Number(leg0Amount),
    exit_eoa: leg0.exitEoa.address,
    unshield_to_origin_addr: ephemeral.keys.unshieldToOriginEoa.address,
    spending_key_scalar_dec: ephemeral.keys.spendingKeyScalarDec,
    public_key_x_dec: ephemeral.keys.publicKeyXDec,
    public_key_y_dec: ephemeral.keys.publicKeyYDec,
    nullifying_key_dec: ephemeral.keys.nullifyingKeyDec,
    npk_dec: ephemeral.keys.npkDec,
    random_in_dec: ephemeral.keys.randomInDec,
    random_change_dec: leg0.randomChangeDec,
    eip3009_auth: {
      from: leg0.exitEoa.address,
      to: chainCfg.exitRouterAddress,
      value: Number(leg0Amount),
      valid_after: eip3009.validAfter,
      valid_before: eip3009.validBefore,
      nonce: eip3009.nonce,
      v: eip3009.v,
      r: eip3009.r,
      s: eip3009.s,
    },
    exit_intent_sig: exitIntent.signatureHex,
    exit_params: {
      wallet_b_solana: leg0WalletB,
      min_out_lamports: calcMinOutLamports(leg0Amount),
      keeper_tip_usdc: Number(quote.selection.keeperTipUsdc),
      deadline_unix: leg0Sched.notBeforeUnix + 3600,
      mayan_referrer: ZERO_MAYAN_REFERRER,
      exit_router_contract: chainCfg.exitRouterAddress,
    },
    shield_forwarder: {
      factory_addr: chainCfg.shieldFactoryAddress,
      predicted_forwarder: predictedForwarder,
      npk: shieldParams.npk,
      encrypted_bundle: shieldParams.encryptedBundle,
      shield_key: shieldParams.shieldKey,
      recovery_addr: shieldParams.recoveryAddr,
      refund_after: shieldParams.refundAfter,
      max_keeper_tip_usdc: Number(shieldParams.maxKeeperTipUsdc),
    },
    track_b_exit: {
      dest_solana_wallet: exitParams.destSolanaWallet,
      exit_recovery_eoa: exitParams.exitRecoveryEoa,
      max_slippage_bps: exitParams.maxSlippageBps,
      not_before: exitParams.notBefore,
      auction_duration: exitParams.auctionDuration,
      max_keeper_tip_usdc: Number(exitParams.maxKeeperTipUsdc),
      gas_drop_sol: Number(exitParams.gasDropSol),
      salt: exitParams.salt,
    },
    split_seed_hex: ephemeral.keys.splitSeedHex,
    ...(compactLegsB64 ? { compact_legs_b64: compactLegsB64 } : {}),
    solana_deposit_address: depositQuote.depositAddress,
  };

  params.onStage?.("Sealing Railgun job & solving PoW...");
  if (!params.enclave.attested || params.enclave.source !== "sapphire") {
    throw new Error(
      "SECURITY ALERT: Railgun enclave X25519 key could not be verified on Oasis Sapphire — refusing to seal spending keys to an unverified relay.",
    );
  }
  const sealedBytes = sealRoflJobPayload(params.enclave.x25519PubkeyHex, jobIdHex, payload);
  const pow = await solveHashcashPowAsync(
    jobIdBytes,
    leg0Sched.notBeforeUnix,
    sealedBytes,
    params.enclave.powDifficultyBits,
  );

  params.onStage?.("Registering sealed job on burned-admin ROFL enclave...");
  await submitSealedJobToRoflRelay({
    relayUrls: cfg.roflRelayUrls,
    jobIdHex,
    notBefore: leg0Sched.notBeforeUnix,
    sealedBytes,
    powNonce: pow.nonce,
  });

  return {
    jobId: jobIdHex,
    depositAddr: depositQuote.depositAddress,
    recovery: {
      rail: "railgun-arbitrum-v2.5.1",
      createdAt: new Date(nowUnix * 1000).toISOString(),
      jobId: jobIdHex,
      transferIndex,
      chainId: chainCfg.chainId,
      sapphireQueue: cfg.sapphireJobQueueAddress,
      shieldFactoryAddress: chainCfg.shieldFactoryAddress,
      exitRouterAddress: chainCfg.exitRouterAddress,
      predictedForwarder,
      shieldParams: {
        npk: shieldParams.npk,
        encryptedBundle: shieldParams.encryptedBundle,
        shieldKey: shieldParams.shieldKey,
        recoveryAddr: shieldParams.recoveryAddr,
        refundAfter: shieldParams.refundAfter,
        maxKeeperTipUsdc: shieldParams.maxKeeperTipUsdc.toString(),
      },
      ephemeral_seed_hex: ephemeral.ephemeralSeedHex,
      split_seed_hex: ephemeral.keys.splitSeedHex,
      origin_recovery_eoa_address: ephemeral.keys.unshieldToOriginEoa.address,
      origin_recovery_eoa_private_key: ephemeral.keys.unshieldToOriginEoa.privateKey,
      exit_recovery_eoa_address: leg0RecoveryWallet.address,
      exit_recovery_eoa_private_key: leg0RecoveryWallet.privateKey,
      solana_refund_address: effectiveRefundSol,
      ephemeral_solana_refund_secret_base58: ephemeral.ephemeralRefundSolSecretBase58,
    },
  };
}
