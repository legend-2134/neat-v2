// Lazy browser Railgun Engine + Arbitrum/Ethereum failover providers + PPOI sync
// + Shield Base Token + 1-Click Emergency Recovery (Sweep entryEOA, Unshield-to-Origin,
// Sweep exitRecoveryEOA).
//
// Everything runs 100% client-side with zero Neat backend servers. Railgun SDK, level-js,
// and snarkjs are dynamically imported on demand so initial page load remains fast and
// Groth16 artifacts are lazily cached in IndexedDB (never bundled into JS).

import {
  Contract,
  FallbackProvider,
  JsonRpcProvider,
  formatEther,
  isAddress,
  keccak256,
  type Provider,
} from "ethers";
import type {
  FallbackProviderJsonConfig,
  NetworkName as RailgunNetworkName,
  RailgunBalancesEvent,
  TransactionGasDetails,
} from "@railgun-community/shared-models";
import {
  RAILGUN_PPOI_NODE_URLS,
  ZK_CHAINS,
  type ZkChainKey,
} from "./constants";
import {
  createIndexedDbArtifactCallbacks,
  deriveEntryTransitWallet,
  deriveExitRecoveryWallet,
  updateZkVaultMetadata,
  type ZkPpoiStatus,
} from "./vault";

const ERC20_MIN_ABI = [
  "function balanceOf(address owner) view returns (uint256)",
  "function transfer(address to, uint256 value) returns (bool)",
];

let engineInitPromise: Promise<void> | null = null;
const loadedChains = new Set<ZkChainKey>();
const latestBalances = new Map<string, RailgunBalancesEvent>();

type WalletSdk = typeof import("@railgun-community/wallet");
type SharedModels = typeof import("@railgun-community/shared-models");

async function loadSdk(): Promise<{ wallet: WalletSdk; models: SharedModels }> {
  const [wallet, models] = await Promise.all([
    import("@railgun-community/wallet"),
    import("@railgun-community/shared-models"),
  ]);
  return { wallet, models };
}

/** Creates an ethers v6 failover JsonRpcProvider for Arbitrum or Ethereum using public HTTPS RPCs. */
export function createEvmFailoverProvider(chain: ZkChainKey): Provider {
  const cfg = ZK_CHAINS[chain];
  if (cfg.rpcUrls.length === 1) {
    return new JsonRpcProvider(cfg.rpcUrls[0], cfg.chainId, { staticNetwork: true });
  }
  const providers = cfg.rpcUrls.map((url, idx) => ({
    provider: new JsonRpcProvider(url, cfg.chainId, { staticNetwork: true }),
    priority: idx + 1,
    weight: 1,
    stallTimeout: 2500,
  }));
  return new FallbackProvider(providers, cfg.chainId, { quorum: 1 });
}

/** Creates a single primary JsonRpcProvider (required by Mayan SDK's evmProvider option). */
export function createPrimaryJsonRpcProvider(chain: ZkChainKey): JsonRpcProvider {
  const cfg = ZK_CHAINS[chain];
  return new JsonRpcProvider(cfg.rpcUrls[0], cfg.chainId, { staticNetwork: true });
}

/** Fetches the native ETH balance of an EOA on Arbitrum or Ethereum with RPC failover. */
export async function getEvmNativeBalance(chain: ZkChainKey, address: string): Promise<bigint> {
  const provider = createEvmFailoverProvider(chain);
  return provider.getBalance(address);
}

/** Fetches an ERC-20 balance on Arbitrum or Ethereum with RPC failover. */
export async function getEvmTokenBalance(
  chain: ZkChainKey,
  tokenAddress: string,
  ownerAddress: string,
): Promise<bigint> {
  const provider = createEvmFailoverProvider(chain);
  const erc20 = new Contract(tokenAddress, ERC20_MIN_ABI, provider);
  const bal = (await erc20.balanceOf(ownerAddress)) as bigint;
  return bal;
}

/**
 * Normalizes affine 2-element Groth16 proof points (trimmed by @railgun-community/engine's
 * provePOI) into the 3-element projective form required by snarkjs >= 0.8's `isValidPoint`
 * check during `groth16.verify`, preserving full cryptographic pairing verification.
 */
export function normalizeSnarkProofForVerify<T extends { pi_a?: unknown; pi_b?: unknown; pi_c?: unknown }>(
  proof: T,
): T {
  if (!proof || typeof proof !== "object") return proof;
  const normG1 = (p: unknown) => (Array.isArray(p) && p.length === 2 ? [p[0], p[1], "1"] : p);
  const normG2 = (p: unknown) =>
    Array.isArray(p) && p.length === 2 ? [p[0], p[1], ["1", "0"]] : p;
  return {
    ...proof,
    pi_a: normG1(proof.pi_a),
    pi_b: normG2(proof.pi_b),
    pi_c: normG1(proof.pi_c),
  };
}

/** Lazily boots the browser Railgun Engine with IndexedDB LevelDB, IndexedDB ArtifactStore, snarkjs prover, and PPOI aggregator. */
export async function ensureRailgunEngineStarted(): Promise<void> {
  if (engineInitPromise) return engineInitPromise;
  engineInitPromise = (async () => {
    const [{ wallet, models }, levelMod, snarkjsMod] = await Promise.all([
      loadSdk(),
      import("level-js"),
      import("snarkjs"),
    ]);
    const LevelJS = (levelMod as unknown as { default?: new (name: string) => unknown }).default ??
      (levelMod as unknown as new (name: string) => unknown);
    const db = new LevelJS("neat-railgun-leveldb-v1");
    const callbacks = createIndexedDbArtifactCallbacks();
    const artifactStore = new wallet.ArtifactStore(
      callbacks.get,
      callbacks.store,
      callbacks.exists,
    );

    await wallet.startRailgunEngine(
      "neat",
      db as never,
      false,
      artifactStore,
      false, // useNativeArtifacts = false for browser WASM
      false, // skipMerkletreeScans = false so balances & PPOI sync
      [...RAILGUN_PPOI_NODE_URLS],
      undefined,
      false,
    );

    const snarkjsGroth16 = (
      snarkjsMod as unknown as {
        groth16?: { fullProve: (...args: unknown[]) => Promise<unknown>; verify: (...args: unknown[]) => Promise<boolean> };
        default?: { groth16?: { fullProve: (...args: unknown[]) => Promise<unknown>; verify: (...args: unknown[]) => Promise<boolean> } };
      }
    ).groth16 ??
      (
        snarkjsMod as unknown as {
          default?: { groth16?: { fullProve: (...args: unknown[]) => Promise<unknown>; verify: (...args: unknown[]) => Promise<boolean> } };
        }
      ).default?.groth16;
    if (snarkjsGroth16) {
      wallet.getProver().setSnarkJSGroth16({
        fullProve: snarkjsGroth16.fullProve.bind(snarkjsGroth16),
        verify: (vkey: unknown, publicSignals: unknown, proof: unknown, logger?: unknown) =>
          snarkjsGroth16.verify(
            vkey,
            publicSignals,
            normalizeSnarkProofForVerify(proof as { pi_a?: unknown; pi_b?: unknown; pi_c?: unknown }),
            logger,
          ),
      } as never);
    }

    wallet.setOnBalanceUpdateCallback((event: RailgunBalancesEvent) => {
      // Strictly track V2_PoseidonMerkle so empty V3_PoseidonMerkle balance events never overwrite V2 balances!
      if (event.txidVersion !== models.TXIDVersion.V2_PoseidonMerkle) return;
      const key = `${event.chain.id}:${event.railgunWalletID}:${event.balanceBucket}`;
      latestBalances.set(key, event);
    });

    // Keep reference to models used to silence unused var checks if needed
    void models.TXIDVersion.V2_PoseidonMerkle;
  })().catch((err) => {
    engineInitPromise = null;
    throw err;
  });
  return engineInitPromise;
}

/** Loads Railgun's failover provider for Arbitrum or Ethereum (idempotent). */
export async function ensureRailgunChainLoaded(chain: ZkChainKey): Promise<void> {
  await ensureRailgunEngineStarted();
  if (loadedChains.has(chain)) return;
  const { wallet, models } = await loadSdk();
  const cfg = ZK_CHAINS[chain];
  const networkName: RailgunNetworkName =
    chain === "arbitrum" ? models.NetworkName.Arbitrum : models.NetworkName.Ethereum;

  const fallbackConfig: FallbackProviderJsonConfig = {
    chainId: cfg.chainId,
    providers: cfg.rpcUrls.map((provider, idx) => ({
      provider,
      priority: idx + 1,
      weight: 1,
      maxLogsPerBatch: 10,
      stallTimeout: 2500,
    })),
  };
  await wallet.loadProvider(fallbackConfig, networkName, 15_000);
  loadedChains.add(chain);
}

/** Creates or loads the user's Railgun 0zk wallet inside the browser engine and persists non-secret metadata. */
export async function ensureRailgunWallet(
  railgunEncryptionKey: string,
  mnemonic: string,
  existingWalletId?: string,
): Promise<{ railgunWalletId: string; railgunAddress: string }> {
  await ensureRailgunEngineStarted();
  const { wallet, models } = await loadSdk();
  if (existingWalletId) {
    try {
      const info = await wallet.loadWalletByID(railgunEncryptionKey, existingWalletId, false);
      return { railgunWalletId: info.id, railgunAddress: info.railgunAddress };
    } catch {
      // Wallet DB cleared (e.g. fresh browser profile with imported mnemonic): recreate deterministically.
    }
  }
  const creationBlockNumbers = {
    [models.NetworkName.Arbitrum]: ZK_CHAINS.arbitrum.poiLaunchBlock,
    [models.NetworkName.Ethereum]: ZK_CHAINS.ethereum.poiLaunchBlock,
  };
  const info = await wallet.createRailgunWallet(
    railgunEncryptionKey,
    mnemonic,
    creationBlockNumbers,
  );
  await updateZkVaultMetadata({
    railgunWalletId: info.id,
    railgunAddress: info.railgunAddress,
  });
  return { railgunWalletId: info.id, railgunAddress: info.railgunAddress };
}

export interface ZkBalanceSummary {
  chain: ZkChainKey;
  spendableWethWei: bigint;
  pendingWethWei: bigint;
  blockedWethWei: bigint;
  ppoiStatus: ZkPpoiStatus;
}

/** Refreshes balances + Railgun PPOI status for the wallet on Arbitrum or Ethereum. */
export async function syncZkBalancesAndPpoi(
  chain: ZkChainKey,
  railgunWalletId: string,
): Promise<ZkBalanceSummary> {
  await ensureRailgunChainLoaded(chain);
  const { wallet, models } = await loadSdk();
  const cfg = ZK_CHAINS[chain];
  const networkName: RailgunNetworkName =
    chain === "arbitrum" ? models.NetworkName.Arbitrum : models.NetworkName.Ethereum;
  const rgChain = models.NETWORK_CONFIG[networkName].chain;

  await wallet.refreshBalances(rgChain, [railgunWalletId]);
  await wallet.refreshReceivePOIsForWallet(
    models.TXIDVersion.V2_PoseidonMerkle,
    networkName,
    railgunWalletId,
  );

  const wethLower = cfg.wethAddress.toLowerCase();
  const readBucketFromCache = (bucket: string): bigint => {
    const ev = latestBalances.get(`${cfg.chainId}:${railgunWalletId}:${bucket}`);
    if (!ev) return 0n;
    const hit = ev.erc20Amounts.find((a) => a.tokenAddress.toLowerCase() === wethLower);
    return hit?.amount ?? 0n;
  };

  let spendableWethWei = 0n;
  let pendingWethWei = 0n;
  let blockedWethWei = 0n;

  // Query TXIDVersion.V2_PoseidonMerkle buckets directly from the loaded wallet to avoid
  // any async callback race or V3_PoseidonMerkle overwrite.
  try {
    const abstractWallet = wallet.walletForID(railgunWalletId);
    const byBucket = await abstractWallet.getTokenBalancesByBucket(
      models.TXIDVersion.V2_PoseidonMerkle,
      rgChain,
    );
    const readDirect = (bucket: (typeof models.RailgunWalletBalanceBucket)[keyof typeof models.RailgunWalletBalanceBucket]): bigint => {
      const raw = byBucket?.[bucket];
      if (!raw) return 0n;
      const erc20s = wallet.getSerializedERC20Balances(raw);
      const hit = erc20s.find((a) => a.tokenAddress.toLowerCase() === wethLower);
      return hit?.amount ?? 0n;
    };
    spendableWethWei = readDirect(models.RailgunWalletBalanceBucket.Spendable);
    pendingWethWei =
      readDirect(models.RailgunWalletBalanceBucket.ShieldPending) +
      readDirect(models.RailgunWalletBalanceBucket.ProofSubmitted) +
      readDirect(models.RailgunWalletBalanceBucket.MissingInternalPOI) +
      readDirect(models.RailgunWalletBalanceBucket.MissingExternalPOI);
    blockedWethWei = readDirect(models.RailgunWalletBalanceBucket.ShieldBlocked);
  } catch {
    spendableWethWei = readBucketFromCache(models.RailgunWalletBalanceBucket.Spendable);
    pendingWethWei =
      readBucketFromCache(models.RailgunWalletBalanceBucket.ShieldPending) +
      readBucketFromCache(models.RailgunWalletBalanceBucket.ProofSubmitted) +
      readBucketFromCache(models.RailgunWalletBalanceBucket.MissingInternalPOI) +
      readBucketFromCache(models.RailgunWalletBalanceBucket.MissingExternalPOI);
    blockedWethWei = readBucketFromCache(models.RailgunWalletBalanceBucket.ShieldBlocked);
  }

  let ppoiStatus: ZkPpoiStatus = "none";
  if (blockedWethWei > 0n) ppoiStatus = "restricted";
  else if (spendableWethWei > 0n) ppoiStatus = "spendable";
  else if (pendingWethWei > 0n) ppoiStatus = "pending_standby";

  // Also check explicit TXO PPOI status info when available.
  try {
    const txos = await wallet.getTXOsReceivedPOIStatusInfoForWallet(
      models.TXIDVersion.V2_PoseidonMerkle,
      networkName,
      railgunWalletId,
    );
    if (txos.some((t) => String(t.strings.poisPerList ?? "").includes("ShieldBlocked"))) {
      ppoiStatus = "restricted";
    }
  } catch {
    // Non-fatal: bucket summary above already reflects current balance buckets.
  }

  return { chain, spendableWethWei, pendingWethWei, blockedWethWei, ppoiStatus };
}

/**
 * Shields native ETH from entryEOA into the user's 0zk WETH balance via Railgun's
 * populateShieldBaseToken, strictly retaining GAS_RESERVE_WEI in entryEOA so emergency
 * Unshield-to-Origin always has gas without external funding.
 */
export async function shieldEntryEoaEth(
  chain: ZkChainKey,
  mnemonic: string,
  routeIndex: number,
  railgunAddress: string,
): Promise<{ shieldTxHash: string; shieldedWei: bigint; retainedReserveWei: bigint }> {
  await ensureRailgunChainLoaded(chain);
  const { wallet, models } = await loadSdk();
  const cfg = ZK_CHAINS[chain];
  const networkName: RailgunNetworkName =
    chain === "arbitrum" ? models.NetworkName.Arbitrum : models.NetworkName.Ethereum;

  const provider = createEvmFailoverProvider(chain);
  const entryWallet = deriveEntryTransitWallet(mnemonic, routeIndex).connect(provider);
  const balance = await provider.getBalance(entryWallet.address);
  if (balance <= cfg.gasReserveWei) {
    throw new Error(
      `Entry transit EOA (${entryWallet.address}) holds ${formatEther(balance)} ETH, which does not clear the ${formatEther(cfg.gasReserveWei)} ETH gas reserve.`,
    );
  }

  const feeData = await provider.getFeeData();
  const maxFeePerGas = feeData.maxFeePerGas ?? feeData.gasPrice ?? 1_000_000_000n;
  const maxPriorityFeePerGas = feeData.maxPriorityFeePerGas ?? 100_000_000n;

  // Sign Railgun's deterministic shield-private-key message locally with entryEOA.
  const shieldSig = await entryWallet.signMessage(wallet.getShieldPrivateKeySignatureMessage());
  const shieldPrivateKey = keccak256(shieldSig);

  // Estimate shield gas with tentative amount, then leave full gasReserveWei + exact tx gas in entryEOA.
  const tentativeAmount = balance - cfg.gasReserveWei;
  const est = await wallet.gasEstimateForShieldBaseToken(
    models.TXIDVersion.V2_PoseidonMerkle,
    networkName,
    railgunAddress,
    shieldPrivateKey,
    { tokenAddress: cfg.wethAddress, amount: tentativeAmount },
    entryWallet.address,
  );
  const shieldGasCost = (est.gasEstimate * 130n) / 100n * maxFeePerGas;
  const shieldedWei = balance - cfg.gasReserveWei - shieldGasCost;
  if (shieldedWei <= 0n) {
    throw new Error(
      `Insufficient ETH after gas reserve (${formatEther(cfg.gasReserveWei)} ETH) and shield gas (${formatEther(shieldGasCost)} ETH).`,
    );
  }

  const gasDetails: TransactionGasDetails = {
    evmGasType: models.EVMGasType.Type2,
    gasEstimate: (est.gasEstimate * 125n) / 100n,
    maxFeePerGas,
    maxPriorityFeePerGas,
  };

  const { transaction } = await wallet.populateShieldBaseToken(
    models.TXIDVersion.V2_PoseidonMerkle,
    networkName,
    railgunAddress,
    shieldPrivateKey,
    { tokenAddress: cfg.wethAddress, amount: shieldedWei },
    gasDetails,
  );

  const txResp = await entryWallet.sendTransaction({
    to: transaction.to,
    data: transaction.data,
    value: transaction.value,
    gasLimit: gasDetails.gasEstimate,
    maxFeePerGas,
    maxPriorityFeePerGas,
  });
  const receipt = await txResp.wait(1);
  if (!receipt || receipt.status !== 1) {
    throw new Error(`Shield transaction reverted: ${txResp.hash}`);
  }
  return {
    shieldTxHash: txResp.hash,
    shieldedWei,
    retainedReserveWei: cfg.gasReserveWei,
  };
}

/**
 * 1-Click Recovery Action #1:
 * Sweeps native ETH (minus exact transfer gas) from entryEOA (m/44'/60'/0'/0/i) to a user EVM address.
 */
export async function sweepEntryEoa(
  chain: ZkChainKey,
  mnemonic: string,
  routeIndex: number,
  destinationEvmAddress: string,
): Promise<{ txHash: string; sweptWei: bigint; from: string }> {
  if (!isAddress(destinationEvmAddress)) throw new Error("Invalid destination EVM address.");
  const provider = createEvmFailoverProvider(chain);
  const entryWallet = deriveEntryTransitWallet(mnemonic, routeIndex).connect(provider);
  const balance = await provider.getBalance(entryWallet.address);
  if (balance === 0n) throw new Error(`Entry EOA ${entryWallet.address} has 0 ETH on ${ZK_CHAINS[chain].label}.`);

  const feeData = await provider.getFeeData();
  const maxFeePerGas = feeData.maxFeePerGas ?? feeData.gasPrice ?? 1_000_000_000n;
  const maxPriorityFeePerGas = feeData.maxPriorityFeePerGas ?? 100_000_000n;
  const gasLimit = await provider.estimateGas({
    from: entryWallet.address,
    to: destinationEvmAddress,
    value: 1n,
  }).catch(() => (chain === "arbitrum" ? 120_000n : 21_000n));
  const paddedGasLimit = (gasLimit * 125n) / 100n;
  const gasCost = paddedGasLimit * maxFeePerGas;
  if (balance <= gasCost) {
    throw new Error(`Entry EOA balance (${formatEther(balance)} ETH) is below transfer gas (${formatEther(gasCost)} ETH).`);
  }
  const sweptWei = balance - gasCost;
  const tx = await entryWallet.sendTransaction({
    to: destinationEvmAddress,
    value: sweptWei,
    gasLimit: paddedGasLimit,
    maxFeePerGas,
    maxPriorityFeePerGas,
  });
  await tx.wait(1);
  return { txHash: tx.hash, sweptWei, from: entryWallet.address };
}

/**
 * 1-Click Recovery Action #2:
 * Unshield to Origin — immediately returns Pending or Restricted PPOI funds back to entryEOA
 * using Railgun v11's EIP-712 ownership proof signed locally by entryEOA. Funds are NEVER frozen.
 */
export async function executeUnshieldToOrigin(
  chain: ZkChainKey,
  mnemonic: string,
  routeIndex: number,
  railgunWalletId: string,
  railgunEncryptionKey: string,
  shieldTxid: string,
  onProgress?: (pct: number, status: string) => void,
): Promise<{ txHash: string; originAddress: string }> {
  await ensureRailgunChainLoaded(chain);
  const { wallet, models } = await loadSdk();
  const networkName: RailgunNetworkName =
    chain === "arbitrum" ? models.NetworkName.Arbitrum : models.NetworkName.Ethereum;

  const provider = createEvmFailoverProvider(chain);
  const entryWallet = deriveEntryTransitWallet(mnemonic, routeIndex).connect(provider);
  const normalizedTxid = shieldTxid.startsWith("0x") ? shieldTxid.toLowerCase() : `0x${shieldTxid.toLowerCase()}`;

  // Sign Railgun v11 EIP-712 ownership proof proving entryEOA belongs to the user.
  const typedData = wallet.getUnshieldToOriginOwnershipTypedData(
    networkName,
    railgunWalletId,
    normalizedTxid,
    entryWallet.address,
  );
  const signature = await entryWallet.signTypedData(
    typedData.domain,
    typedData.types,
    typedData.message,
  );
  const ownershipProofs = [{ address: entryWallet.address, signature }];

  onProgress?.(5, "Estimating Unshield-to-Origin gas…");
  const est = await wallet.gasEstimateForUnprovenUnshieldToOrigin(
    normalizedTxid,
    models.TXIDVersion.V2_PoseidonMerkle,
    networkName,
    railgunWalletId,
    railgunEncryptionKey,
    ownershipProofs,
  );

  onProgress?.(15, "Generating local Groth16 Unshield-to-Origin proof…");
  await wallet.generateUnshieldToOriginProof(
    normalizedTxid,
    models.TXIDVersion.V2_PoseidonMerkle,
    networkName,
    railgunWalletId,
    railgunEncryptionKey,
    ownershipProofs,
    (pct, status) => onProgress?.(Math.round(15 + pct * 0.75), status || "Proving…"),
  );

  const feeData = await provider.getFeeData();
  const maxFeePerGas = feeData.maxFeePerGas ?? feeData.gasPrice ?? 1_000_000_000n;
  const maxPriorityFeePerGas = feeData.maxPriorityFeePerGas ?? 100_000_000n;
  const gasDetails: TransactionGasDetails = {
    evmGasType: models.EVMGasType.Type2,
    gasEstimate: (est.gasEstimate * 130n) / 100n,
    maxFeePerGas,
    maxPriorityFeePerGas,
  };

  onProgress?.(92, "Populating & broadcasting Unshield-to-Origin…");
  const { transaction } = await wallet.populateProvedUnshieldToOrigin(
    normalizedTxid,
    models.TXIDVersion.V2_PoseidonMerkle,
    networkName,
    railgunWalletId,
    railgunEncryptionKey,
    ownershipProofs,
    gasDetails,
  );

  const tx = await entryWallet.sendTransaction({
    to: transaction.to,
    data: transaction.data,
    value: transaction.value ?? 0n,
    gasLimit: gasDetails.gasEstimate,
    maxFeePerGas,
    maxPriorityFeePerGas,
  });
  await tx.wait(1);
  onProgress?.(100, "Returned to entryEOA.");
  return { txHash: tx.hash, originAddress: entryWallet.address };
}

/**
 * 1-Click Recovery Action #3:
 * Sweeps refunded ERC-20 (WETH / USDC) or native ETH out of exitRecoveryEOA (m/44'/60'/1'/0/i)
 * after an expired Mayan Swift order refund.
 */
export async function sweepExitRecoveryEoa(
  chain: ZkChainKey,
  mnemonic: string,
  routeIndex: number,
  destinationEvmAddress: string,
  tokenAddress?: string,
): Promise<{ txHash: string; amountWei: bigint; from: string; asset: string }> {
  if (!isAddress(destinationEvmAddress)) throw new Error("Invalid destination EVM address.");
  const provider = createEvmFailoverProvider(chain);
  const exitWallet = deriveExitRecoveryWallet(mnemonic, routeIndex).connect(provider);

  // If a tokenAddress (e.g. WETH or USDC) is supplied and holds balance, transfer ERC-20 first.
  if (tokenAddress && isAddress(tokenAddress)) {
    const erc20 = new Contract(tokenAddress, ERC20_MIN_ABI, exitWallet);
    const tokenBal = (await erc20.balanceOf(exitWallet.address)) as bigint;
    if (tokenBal > 0n) {
      const ethBal = await provider.getBalance(exitWallet.address);
      if (ethBal === 0n) {
        throw new Error(
          `Exit recovery EOA ${exitWallet.address} holds ${tokenBal.toString()} token units but needs a small amount of native ETH for transfer gas.`,
        );
      }
      const tx = await erc20.transfer(destinationEvmAddress, tokenBal);
      await tx.wait(1);
      return { txHash: tx.hash, amountWei: tokenBal, from: exitWallet.address, asset: tokenAddress };
    }
  }

  // Otherwise sweep native ETH.
  const balance = await provider.getBalance(exitWallet.address);
  if (balance === 0n) {
    throw new Error(`Exit recovery EOA ${exitWallet.address} has 0 balance on ${ZK_CHAINS[chain].label}.`);
  }
  const feeData = await provider.getFeeData();
  const maxFeePerGas = feeData.maxFeePerGas ?? feeData.gasPrice ?? 1_000_000_000n;
  const maxPriorityFeePerGas = feeData.maxPriorityFeePerGas ?? 100_000_000n;
  const gasLimit = await provider.estimateGas({
    from: exitWallet.address,
    to: destinationEvmAddress,
    value: 1n,
  }).catch(() => (chain === "arbitrum" ? 120_000n : 21_000n));
  const paddedGasLimit = (gasLimit * 125n) / 100n;
  const gasCost = paddedGasLimit * maxFeePerGas;
  if (balance <= gasCost) {
    throw new Error(`Exit recovery EOA balance (${formatEther(balance)} ETH) is below transfer gas.`);
  }
  const amountWei = balance - gasCost;
  const tx = await exitWallet.sendTransaction({
    to: destinationEvmAddress,
    value: amountWei,
    gasLimit: paddedGasLimit,
    maxFeePerGas,
    maxPriorityFeePerGas,
  });
  await tx.wait(1);
  return { txHash: tx.hash, amountWei, from: exitWallet.address, asset: "ETH" };
}
