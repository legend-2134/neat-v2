// Lazy browser Waku Broadcaster client for anonymous, gasless Railgun RelayAdapt exits.
// Strictly dynamically imported so Waku / libp2p NEVER loads on initial page paint.
// Zero Neat servers: connects directly to the public Railgun Waku fleet.

import type {
  BroadcasterConnectionStatus,
  Chain,
  PreTransactionPOIsPerTxidLeafPerList,
  SelectedBroadcaster,
  TXIDVersion,
} from "@railgun-community/shared-models";
import { ZK_CHAINS, type ZkChainKey } from "./constants";
import { createEvmFailoverProvider } from "./engine";

export type WakuUiStatusKind =
  | "idle"
  | "connecting"
  | "connected"
  | "disconnected"
  | "unavailable"
  | "error";

export interface WakuBroadcasterUiState {
  chain: ZkChainKey;
  status: WakuUiStatusKind;
  label: string;
  peerCount: number;
  wethBroadcasterCount: number;
  lastError?: string;
}

type WakuSdk = typeof import("@railgun-community/waku-broadcaster-client-web");
type SharedModels = typeof import("@railgun-community/shared-models");

let wakuSdkCache: { waku: WakuSdk; models: SharedModels } | null = null;
let activeChain: ZkChainKey | null = null;
let startPromise: Promise<void> | null = null;
let currentState: WakuBroadcasterUiState = {
  chain: "arbitrum",
  status: "idle",
  label: "Broadcasters Idle",
  peerCount: 0,
  wethBroadcasterCount: 0,
};
const listeners = new Set<(s: WakuBroadcasterUiState) => void>();

async function loadWakuSdk(): Promise<{ waku: WakuSdk; models: SharedModels }> {
  if (wakuSdkCache) return wakuSdkCache;
  const [waku, models] = await Promise.all([
    import("@railgun-community/waku-broadcaster-client-web"),
    import("@railgun-community/shared-models"),
  ]);
  wakuSdkCache = { waku, models };
  return wakuSdkCache;
}

function getRailgunChain(models: SharedModels, chain: ZkChainKey): Chain {
  const networkName =
    chain === "arbitrum" ? models.NetworkName.Arbitrum : models.NetworkName.Ethereum;
  return models.NETWORK_CONFIG[networkName].chain;
}

function emitState(next: WakuBroadcasterUiState): void {
  currentState = next;
  for (const fn of listeners) {
    try {
      fn(next);
    } catch {
      /* isolate UI listener errors */
    }
  }
}

export function onWakuStatusChange(fn: (state: WakuBroadcasterUiState) => void): () => void {
  listeners.add(fn);
  fn(currentState);
  return () => listeners.delete(fn);
}

export function getWakuBroadcasterState(): WakuBroadcasterUiState {
  return currentState;
}

const cachedChainGasPrice = new Map<ZkChainKey, { gasPriceWei: bigint; fetchedAtMs: number }>();

function refreshCachedGasPrice(chain: ZkChainKey): void {
  const prev = cachedChainGasPrice.get(chain);
  if (prev && Date.now() - prev.fetchedAtMs < 60_000) return;
  void createEvmFailoverProvider(chain)
    .getFeeData()
    .then((fd) => {
      const gp = fd.gasPrice ?? fd.maxFeePerGas;
      if (gp && gp > 0n) {
        cachedChainGasPrice.set(chain, { gasPriceWei: gp, fetchedAtMs: Date.now() });
      }
    })
    .catch(() => {});
}

/**
 * Non-blocking read of the best connected Waku Broadcaster's live WETH fee estimate
 * for a RelayAdapt exit on `chain`, using Railgun's exact formula:
 *   feeWei = (feePerUnitGas * estimatedGasUnits * gasPriceWei) / 10^18
 * Returns undefined if Waku is not connected or no WETH broadcaster broadcast is cached yet.
 */
export function tryGetLiveBroadcasterGasEstimateWei(
  chain: ZkChainKey,
  gasPriceWei?: bigint,
  estimatedGasUnits: bigint = chain === "arbitrum" ? 1_600_000n : 900_000n,
): bigint | undefined {
  if (!wakuSdkCache) return undefined;
  const { waku, models } = wakuSdkCache;
  if (!waku.WakuBroadcasterClient.isStarted()) return undefined;
  const rgChain = getRailgunChain(models, chain);
  const cfg = ZK_CHAINS[chain];
  const best = waku.WakuBroadcasterClient.findBestBroadcaster(rgChain, cfg.wethAddress, true);
  if (!best?.tokenFee?.feePerUnitGas) return undefined;
  try {
    const feePerUnitGas = BigInt(best.tokenFee.feePerUnitGas);
    const effectiveGasPrice =
      gasPriceWei ??
      cachedChainGasPrice.get(chain)?.gasPriceWei ??
      (chain === "arbitrum" ? 30_000_000n : 15_000_000_000n);
    const maxGasWei = estimatedGasUnits * effectiveGasPrice;
    const feeWei = (feePerUnitGas * maxGasWei) / 1_000_000_000_000_000_000n;
    return feeWei > 0n ? feeWei : undefined;
  } catch {
    return undefined;
  }
}

async function computeSnapshot(chain: ZkChainKey, rawStatus?: BroadcasterConnectionStatus): Promise<WakuBroadcasterUiState> {
  if (!wakuSdkCache) {
    return {
      chain,
      status: "idle",
      label: "Broadcasters Idle",
      peerCount: 0,
      wethBroadcasterCount: 0,
    };
  }
  const { waku, models } = wakuSdkCache;
  const rgChain = getRailgunChain(models, chain);
  const cfg = ZK_CHAINS[chain];
  const meshPeers = waku.WakuBroadcasterClient.getMeshPeerCount();
  const pubSubPeers = waku.WakuBroadcasterClient.getPubSubPeerCount();
  const lightPushPeers = await waku.WakuBroadcasterClient.getLightPushPeerCount().catch(() => 0);
  const filterPeers = await waku.WakuBroadcasterClient.getFilterPeerCount().catch(() => 0);
  const peerCount = Math.max(meshPeers, pubSubPeers, lightPushPeers, filterPeers);

  const broadcasters =
    waku.WakuBroadcasterClient.findBroadcastersForToken(rgChain, cfg.wethAddress, true) ?? [];
  const wethBroadcasterCount = broadcasters.length;

  let status: WakuUiStatusKind = "connecting";
  let label = "Connecting Waku…";

  if (rawStatus === models.BroadcasterConnectionStatus.Error) {
    status = "error";
    label = "Waku connection error";
  } else if (rawStatus === models.BroadcasterConnectionStatus.AllUnavailable) {
    status = "unavailable";
    label = `Waku connected (${peerCount} peers) · No broadcasters yet`;
  } else if (rawStatus === models.BroadcasterConnectionStatus.Disconnected) {
    status = "disconnected";
    label = "Waku disconnected";
  } else if (
    rawStatus === models.BroadcasterConnectionStatus.Connected ||
    wethBroadcasterCount > 0 ||
    peerCount > 0
  ) {
    status = "connected";
    label =
      wethBroadcasterCount > 0
        ? `Broadcasters Ready (${peerCount} peers · ${wethBroadcasterCount} WETH)`
        : `Broadcasters Ready (${peerCount} peers)`;
  }

  return { chain, status, label, peerCount, wethBroadcasterCount };
}

/**
 * Lazily connects to the public Railgun Waku fleet for Arbitrum (42161) or Ethereum (1)
 * and streams real-time peer/broadcaster status updates.
 */
export async function initWakuBroadcaster(
  chain: ZkChainKey,
  onStatus?: (state: WakuBroadcasterUiState) => void,
): Promise<WakuBroadcasterUiState> {
  if (onStatus) listeners.add(onStatus);
  emitState({
    chain,
    status: "connecting",
    label: `Connecting Waku (${ZK_CHAINS[chain].label})…`,
    peerCount: currentState.peerCount,
    wethBroadcasterCount: currentState.wethBroadcasterCount,
  });

  const { waku, models } = await loadWakuSdk();
  refreshCachedGasPrice(chain);
  const rgChain = getRailgunChain(models, chain);

  if (waku.WakuBroadcasterClient.isStarted()) {
    if (activeChain !== chain) {
      activeChain = chain;
      await waku.WakuBroadcasterClient.setChain(rgChain);
    }
    const snap = await computeSnapshot(chain);
    emitState(snap);
    return snap;
  }

  if (!startPromise) {
    activeChain = chain;
    const statusCallback = (_c: Chain, st: BroadcasterConnectionStatus) => {
      void computeSnapshot(activeChain ?? chain, st).then(emitState);
    };

    startPromise = waku.WakuBroadcasterClient.start(
      rgChain,
      {
        trustedFeeSigner: "",
        poiActiveListKeys: models.POI_REQUIRED_LISTS.map((l) => l.key),
        useDNSDiscovery: true,
        peerDiscoveryTimeout: 15_000,
      },
      statusCallback,
    ).catch((err) => {
      startPromise = null;
      const msg = err instanceof Error ? err.message : String(err);
      emitState({
        chain,
        status: "error",
        label: `Waku error: ${msg}`,
        peerCount: 0,
        wethBroadcasterCount: 0,
        lastError: msg,
      });
      throw err;
    });
  }

  await startPromise;
  if (activeChain !== chain) {
    activeChain = chain;
    await waku.WakuBroadcasterClient.setChain(rgChain);
  }
  const snap = await computeSnapshot(chain);
  emitState(snap);
  return snap;
}

const failedBroadcasterCooldownUntil = new Map<string, number>();

/** Temporarily deprioritizes a broadcaster address that just rejected or timed out a transaction. */
export function markBroadcasterFailed(railgunAddress: string, cooldownMs = 10 * 60_000): void {
  if (!railgunAddress) return;
  failedBroadcasterCooldownUntil.set(railgunAddress.toLowerCase(), Date.now() + cooldownMs);
}

function isBroadcasterCoolingDown(railgunAddress: string): boolean {
  const until = failedBroadcasterCooldownUntil.get(railgunAddress.toLowerCase());
  if (!until) return false;
  if (Date.now() >= until) {
    failedBroadcasterCooldownUntil.delete(railgunAddress.toLowerCase());
    return false;
  }
  return true;
}

/**
 * Finds the best live public Railgun Broadcaster on Arbitrum or Ethereum accepting WETH fees
 * with RelayAdapt enabled (`useRelayAdapt = true`), skipping any excluded or recently-failed broadcasters.
 */
export async function findBestWethBroadcaster(
  chain: ZkChainKey,
  waitMs = 12_000,
  excludeAddresses?: ReadonlySet<string>,
): Promise<SelectedBroadcaster> {
  await initWakuBroadcaster(chain);
  const { waku, models } = await loadWakuSdk();
  refreshCachedGasPrice(chain);
  const rgChain = getRailgunChain(models, chain);
  const cfg = ZK_CHAINS[chain];

  const isExcluded = (addr: string) =>
    Boolean(excludeAddresses?.has(addr.toLowerCase())) || isBroadcasterCoolingDown(addr);

  const deadline = Date.now() + Math.max(500, waitMs);
  while (true) {
    const all: SelectedBroadcaster[] =
      waku.WakuBroadcasterClient.findBroadcastersForToken(rgChain, cfg.wethAddress, true) ?? [];
    const healthy = all.filter((b) => !isExcluded(b.railgunAddress));
    const pool = healthy.length > 0 ? healthy : all.filter((b) => !excludeAddresses?.has(b.railgunAddress.toLowerCase()));
    if (pool.length > 0) {
      // Sort by highest reliability first, then lowest feePerUnitGas
      pool.sort((a, b) => {
        const relDiff = (b.tokenFee.reliability ?? 0) - (a.tokenFee.reliability ?? 0);
        if (Math.abs(relDiff) > 0.05) return relDiff;
        const fa = BigInt(a.tokenFee.feePerUnitGas);
        const fb = BigInt(b.tokenFee.feePerUnitGas);
        return fa < fb ? -1 : fa > fb ? 1 : 0;
      });
      const chosen = pool[0];
      const snap = await computeSnapshot(chain, models.BroadcasterConnectionStatus.Connected);
      emitState(snap);
      return chosen;
    }

    const best = waku.WakuBroadcasterClient.findBestBroadcaster(
      rgChain,
      cfg.wethAddress,
      true,
    );
    if (best && !excludeAddresses?.has(best.railgunAddress.toLowerCase())) {
      const snap = await computeSnapshot(chain, models.BroadcasterConnectionStatus.Connected);
      emitState(snap);
      return best;
    }
    if (Date.now() >= deadline) {
      throw new Error(
        `No Railgun Waku Broadcaster accepting WETH for RelayAdapt found on ${cfg.label} after ${Math.round(waitMs / 1000)}s. Retry in a few seconds.`,
      );
    }
    await new Promise((r) => setTimeout(r, 750));
  }
}

export interface BroadcastRelayAdaptInput {
  chain: ZkChainKey;
  txidVersion: TXIDVersion;
  to: string;
  data: string;
  broadcasterRailgunAddress: string;
  broadcasterFeesID: string;
  nullifiers: string[];
  overallBatchMinGasPrice: bigint;
  preTransactionPOIsPerTxidLeafPerList: PreTransactionPOIsPerTxidLeafPerList;
}

/** Submits a proved Railgun RelayAdapt transaction anonymously through the selected Waku Broadcaster. */
export async function broadcastProvedRelayAdaptTx(
  input: BroadcastRelayAdaptInput,
): Promise<string> {
  const { waku, models } = await loadWakuSdk();
  const rgChain = getRailgunChain(models, input.chain);
  const broadcasterTx = await waku.BroadcasterTransaction.create(
    input.txidVersion,
    input.to,
    input.data,
    input.broadcasterRailgunAddress,
    input.broadcasterFeesID,
    rgChain,
    input.nullifiers,
    input.overallBatchMinGasPrice,
    true, // useRelayAdapt = true
    input.preTransactionPOIsPerTxidLeafPerList,
  );
  return broadcasterTx.send();
}
