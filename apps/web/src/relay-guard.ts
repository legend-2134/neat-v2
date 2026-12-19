// Zero-trust verification guard for apps/memoless-relay responses.
// NEVER trusts the relay before passing any Leg 2 (or XMR -> SOL) deposit to the zero-network WASM signer.
// Independently queries BOTH Liquify and Cosmos Directory THORNodes and hard-aborts on any mismatch.

export const DUAL_THORNODE_MAINNET = [
  "https://gateway.liquify.com/chain/thorchain_api",
  "https://rest.cosmos.directory/thorchain",
] as const;

export const PICONEROS_PER_THOR_UNIT = 10_000n;

export interface RelayRegistrationResponse {
  registration_hash: string;
  reference: string;
  amount_1e8: string;
  exact_piconeros: string;
  inbound_address: string;
}

export interface ZeroTrustVerifyOptions {
  relay: RelayRegistrationResponse;
  /** Target THORChain asset (e.g. "SOL.SOL"). */
  expectedToAsset: string;
  /** User's exact destination address (e.g. Solana base58 pubkey). */
  expectedDestination: string;
  /** User's exact Monero vault refund address. */
  expectedRefundAddress: string;
  /** User's intended send amount in piconeros BEFORE Memoless reference encoding. */
  intendedPiconeros: bigint;
  /** Optional expected affiliate THORName (e.g. "neat") for tagged swaps. */
  expectedAffiliate?: string;
  /** Optional expected affiliate basis points (e.g. 30 for Standard Swap). */
  expectedAffiliateBps?: number;
  /**
   * When true (Private Route Leg 2 & Vault Unlinked Exit), hard-aborts if the on-chain memo
   * carries ANY affiliate name or bps tag (blocks relay fingerprinting injection).
   */
  requireUntagged?: boolean;
  /** Optional expected streaming interval (e.g. 1) verified in the `<lim>/<int>/<qty>` memo field. */
  expectedStreamingInterval?: number;
  /** At least two independent THORNode base URLs (defaults to Liquify + Cosmos Directory). */
  thorNodes?: readonly string[];
  fetchImpl?: typeof fetch;
}

export interface VerifiedMemolessDeposit {
  inboundAddress: string;
  memo: string;
  reference: string;
  amount1e8: bigint;
  exactPiconeros: bigint;
  expiresAt: number;
  checkBody: string;
  registrationBody: string;
  dustThreshold1e8: bigint;
}

interface InboundAddressEntry {
  chain?: string;
  address?: string;
  halted?: boolean;
  global_trading_paused?: boolean;
  chain_trading_paused?: boolean;
  dust_threshold?: string;
}

interface ReferenceMemoBody {
  asset?: string;
  memo?: string;
  reference?: string;
  height?: string | number;
  registration_hash?: string;
}

interface ReferenceMemoCheckBody {
  reference?: string;
  available?: boolean;
  can_register?: boolean;
  expires_at?: string | number;
  memo?: string;
  usage_count?: string | number;
  max_use?: string | number;
}

async function fetchJsonStrict(
  base: string,
  path: string,
  fetchImpl: typeof fetch,
): Promise<{ body: string; json: unknown }> {
  const url = base.replace(/\/$/, "") + path;
  const r = await fetchImpl(url, { headers: { accept: "application/json" } });
  const body = await r.text();
  if (r.status !== 200) {
    throw new Error(`Zero-trust THORNode check failed (${base}${path}: HTTP ${r.status}).`);
  }
  try {
    return { body, json: JSON.parse(body) };
  } catch {
    throw new Error(`Zero-trust THORNode check failed (${base}${path}: invalid JSON).`);
  }
}

function extractHealthyXmrInbound(raw: unknown, source: string): { address: string; dust1e8: bigint } {
  if (!Array.isArray(raw)) {
    throw new Error(`Zero-trust inbound check failed (${source}): expected array.`);
  }
  const entry = raw.find(
    (e): e is InboundAddressEntry =>
      typeof e === "object" && e !== null && (e as InboundAddressEntry).chain === "XMR",
  );
  if (!entry) {
    throw new Error(`Zero-trust inbound check failed (${source}): XMR chain missing from inbound_addresses.`);
  }
  if (entry.halted !== false) {
    throw new Error(`Zero-trust inbound check failed (${source}): XMR chain is halted.`);
  }
  if (entry.global_trading_paused === true || entry.chain_trading_paused === true) {
    throw new Error(`Zero-trust inbound check failed (${source}): XMR trading is paused.`);
  }
  if (typeof entry.address !== "string" || entry.address.trim().length < 95) {
    throw new Error(`Zero-trust inbound check failed (${source}): invalid XMR inbound_address.`);
  }
  const dustRaw = entry.dust_threshold ?? "0";
  if (!/^\d+$/.test(String(dustRaw))) {
    throw new Error(`Zero-trust inbound check failed (${source}): invalid XMR dust_threshold.`);
  }
  return { address: entry.address.trim(), dust1e8: BigInt(dustRaw) };
}

/**
 * Strictly validates the on-chain THORChain swap memo against the user's exact destination,
 * refund address, target asset, and optional affiliate terms.
 */
export function assertSwapMemoMatchesUser(
  memo: string,
  expectedToAsset: string,
  expectedDestination: string,
  expectedRefundAddress: string,
  expectedAffiliate?: string,
  expectedAffiliateBps?: number,
  opts: { requireUntagged?: boolean; expectedStreamingInterval?: number } = {},
): void {
  if (typeof memo !== "string" || !memo.trim()) {
    throw new Error("Zero-trust memo check failed: on-chain memo is empty.");
  }
  const parts = memo.split(":");
  if (parts.length < 3) {
    throw new Error(`Zero-trust memo check failed: malformed swap memo (${memo}).`);
  }
  const op = parts[0].toUpperCase();
  if (op !== "=" && op !== "SWAP") {
    throw new Error(`Zero-trust memo check failed: unexpected memo action "${parts[0]}".`);
  }
  if (parts[1] !== expectedToAsset) {
    throw new Error(
      `Zero-trust memo check failed: target asset mismatch (on-chain "${parts[1]}", expected "${expectedToAsset}").`,
    );
  }
  const expectedDestField = `${expectedDestination}/${expectedRefundAddress}`;
  if (parts[2] !== expectedDestField) {
    throw new Error(
      "Zero-trust memo check failed: on-chain destination/refund does not match your exact addresses.",
    );
  }
  if (opts.expectedStreamingInterval !== undefined) {
    const limParts = (parts[3] ?? "").split("/");
    if (limParts.length < 3 || limParts[1] !== String(opts.expectedStreamingInterval)) {
      throw new Error(
        `Zero-trust memo check failed: streaming interval mismatch (on-chain "${parts[3] ?? ""}", expected interval ${opts.expectedStreamingInterval}).`,
      );
    }
  }
  if (opts.requireUntagged) {
    const aff = (parts[4] ?? "").trim();
    const bps = (parts[5] ?? "").trim();
    if (parts.length > 4 || aff.length > 0 || bps.length > 0) {
      throw new Error(
        `Zero-trust memo check failed: untagged exit must contain NO affiliate or bps tag (got "${parts.slice(4).join(":")}"). Possible relay fingerprint injection — aborting before signing.`,
      );
    }
    return;
  }
  if (expectedAffiliate && expectedAffiliateBps && expectedAffiliateBps > 0) {
    const aff = parts[4] ?? "";
    const bps = parts[5] ?? "";
    if (aff !== expectedAffiliate || bps !== String(expectedAffiliateBps)) {
      throw new Error(
        `Zero-trust memo check failed: affiliate mismatch (on-chain "${aff}:${bps}", expected "${expectedAffiliate}:${expectedAffiliateBps}").`,
      );
    }
  }
}

/**
 * Strictly validates that `exact_piconeros` and `amount_1e8` obey Memoless reference-digit bounds:
 *   - `exact_piconeros === amount_1e8 * 10_000n` (zero piconero tail that Bifrost would truncate)
 *   - `exact_piconeros > 0n` and `exact_piconeros <= intendedPiconeros` (NEVER inflated by relay)
 *   - `intended_1e8 - amount_1e8 < 10^refLen` (strictly within one reference modulus)
 *   - `amount_1e8 % 10^refLen === BigInt(reference)` (exact reference digit encoding)
 */
export function assertMemolessAmountWithinBounds(
  intendedPiconeros: bigint,
  exactPiconerosRaw: string,
  amount1e8Raw: string,
  reference: string,
  dustThreshold1e8 = 0n,
): { exactPiconeros: bigint; amount1e8: bigint } {
  if (!/^\d{1,8}$/.test(reference)) {
    throw new Error(`Zero-trust amount check failed: invalid reference "${reference}".`);
  }
  if (!/^\d+$/.test(exactPiconerosRaw) || !/^\d+$/.test(amount1e8Raw)) {
    throw new Error("Zero-trust amount check failed: non-integer amount from relay.");
  }
  const exactPiconeros = BigInt(exactPiconerosRaw);
  const amount1e8 = BigInt(amount1e8Raw);
  if (exactPiconeros <= 0n || amount1e8 <= 0n) {
    throw new Error("Zero-trust amount check failed: non-positive encoded amount.");
  }
  if (exactPiconeros !== amount1e8 * PICONEROS_PER_THOR_UNIT) {
    throw new Error("Zero-trust amount check failed: exact_piconeros is not aligned to 1e8 units.");
  }
  if (exactPiconeros > intendedPiconeros) {
    throw new Error(
      `Zero-trust amount check failed: relay inflated exact_piconeros (${exactPiconeros}) above intended amount (${intendedPiconeros}).`,
    );
  }
  const refMod = 10n ** BigInt(reference.length);
  const refNum = BigInt(reference);
  if (amount1e8 % refMod !== refNum) {
    throw new Error(
      `Zero-trust amount check failed: amount_1e8 (${amount1e8}) does not encode reference ${reference}.`,
    );
  }
  const intended1e8 = intendedPiconeros / PICONEROS_PER_THOR_UNIT;
  const delta1e8 = intended1e8 - amount1e8;
  if (delta1e8 < 0n || delta1e8 >= refMod) {
    throw new Error(
      `Zero-trust amount check failed: encoded amount deviates outside Memoless reference-digit bounds (delta ${delta1e8} >= ${refMod}).`,
    );
  }
  if (dustThreshold1e8 > 0n && amount1e8 < dustThreshold1e8) {
    throw new Error(
      `Zero-trust amount check failed: encoded amount (${amount1e8}) is below THORChain XMR dust threshold (${dustThreshold1e8}).`,
    );
  }
  return { exactPiconeros, amount1e8 };
}

/**
 * Independent dual-THORNode verification gate that MUST pass before ANY Memoless XMR deposit
 * is passed to the zero-network WASM signer (or shown as a QR code).
 */
export async function verifyMemolessRegistrationZeroTrust(
  opts: ZeroTrustVerifyOptions,
): Promise<VerifiedMemolessDeposit> {
  const fetchImpl = opts.fetchImpl ?? fetch;
  const nodes = opts.thorNodes ?? DUAL_THORNODE_MAINNET;
  if (nodes.length < 2) {
    throw new Error("Zero-trust verification requires at least two independent THORNodes.");
  }
  const origins = new Set(nodes.map((u) => new URL(u).origin));
  if (origins.size < 2) {
    throw new Error("Zero-trust verification requires two distinct THORNode origins.");
  }
  const [nodeA, nodeB] = nodes;
  const relay = opts.relay;
  if (!relay || typeof relay.inbound_address !== "string" || !relay.inbound_address.trim()) {
    throw new Error("Zero-trust verification failed: relay response missing inbound_address.");
  }
  if (!/^\d{1,8}$/.test(relay.reference ?? "")) {
    throw new Error("Zero-trust verification failed: relay response has invalid reference.");
  }

  // 1. Independently query BOTH THORNodes for /thorchain/inbound_addresses and require exact consensus.
  const [inA, inB] = await Promise.all([
    fetchJsonStrict(nodeA, "/thorchain/inbound_addresses", fetchImpl),
    fetchJsonStrict(nodeB, "/thorchain/inbound_addresses", fetchImpl),
  ]);
  const xmrA = extractHealthyXmrInbound(inA.json, nodeA);
  const xmrB = extractHealthyXmrInbound(inB.json, nodeB);
  if (xmrA.address !== xmrB.address) {
    throw new Error(
      "Zero-trust inbound check failed: Liquify and Cosmos Directory disagree on XMR inbound_address. Aborting before signing.",
    );
  }
  if (relay.inbound_address.trim() !== xmrA.address) {
    throw new Error(
      "Zero-trust inbound check failed: relay inbound_address does not match consensus THORNode XMR address. Possible relay hijack — aborting before signing.",
    );
  }

  const dustThreshold1e8 = xmrA.dust1e8 > xmrB.dust1e8 ? xmrA.dust1e8 : xmrB.dust1e8;

  // 2. Enforce strict Memoless reference-digit bounds before trusting relay amounts.
  const { exactPiconeros, amount1e8 } = assertMemolessAmountWithinBounds(
    opts.intendedPiconeros,
    relay.exact_piconeros,
    relay.amount_1e8,
    relay.reference,
    dustThreshold1e8,
  );

  // 3. Independently verify /thorchain/memo/XMR.XMR/{reference} and /thorchain/memo/check/XMR.XMR/{amount_1e8}
  //    directly on BOTH THORNodes.
  const refPath = `/thorchain/memo/XMR.XMR/${encodeURIComponent(relay.reference)}`;
  const checkPath = `/thorchain/memo/check/XMR.XMR/${amount1e8.toString()}`;
  const [refA, refB, chkA, chkB] = await Promise.all([
    fetchJsonStrict(nodeA, refPath, fetchImpl),
    fetchJsonStrict(nodeB, refPath, fetchImpl),
    fetchJsonStrict(nodeA, checkPath, fetchImpl),
    fetchJsonStrict(nodeB, checkPath, fetchImpl),
  ]);

  const memoRefA = refA.json as ReferenceMemoBody;
  const memoRefB = refB.json as ReferenceMemoBody;
  const memoChkA = chkA.json as ReferenceMemoCheckBody;
  const memoChkB = chkB.json as ReferenceMemoCheckBody;

  if (memoRefA.asset !== "XMR.XMR" || memoRefB.asset !== "XMR.XMR") {
    throw new Error("Zero-trust memo check failed: on-chain reference asset is not XMR.XMR.");
  }
  if (memoRefA.reference !== relay.reference || memoRefB.reference !== relay.reference) {
    throw new Error("Zero-trust memo check failed: on-chain reference number mismatch.");
  }
  if (typeof memoRefA.memo !== "string" || memoRefA.memo !== memoRefB.memo) {
    throw new Error("Zero-trust memo check failed: THORNodes disagree on registered memo.");
  }
  if (memoChkA.reference !== relay.reference || memoChkB.reference !== relay.reference) {
    throw new Error("Zero-trust memo/check failed: encoded amount does not map to registered reference.");
  }
  if (memoChkA.available !== false || memoChkB.available !== false) {
    throw new Error("Zero-trust memo/check failed: reference is not actively registered on-chain.");
  }
  if (memoChkA.memo !== memoRefA.memo || memoChkB.memo !== memoRefA.memo) {
    throw new Error("Zero-trust memo/check failed: memo/check response disagrees with registered memo.");
  }
  if (
    relay.registration_hash &&
    memoRefA.registration_hash &&
    memoRefA.registration_hash.toUpperCase() !== relay.registration_hash.toUpperCase()
  ) {
    throw new Error("Zero-trust memo check failed: on-chain registration_hash mismatch.");
  }

  // 4. Assert the on-chain memo literally binds the user's exact destination, refund, target asset, streaming, and tag policy.
  assertSwapMemoMatchesUser(
    memoRefA.memo,
    opts.expectedToAsset,
    opts.expectedDestination,
    opts.expectedRefundAddress,
    opts.expectedAffiliate,
    opts.expectedAffiliateBps,
    {
      requireUntagged: opts.requireUntagged,
      expectedStreamingInterval: opts.expectedStreamingInterval,
    },
  );

  const expiresA = Number(memoChkA.expires_at ?? 0);
  const expiresB = Number(memoChkB.expires_at ?? 0);
  const expiresAt = Math.min(expiresA, expiresB);
  if (!Number.isFinite(expiresAt) || expiresAt <= 0) {
    throw new Error("Zero-trust memo/check failed: invalid expiry height.");
  }

  return {
    inboundAddress: xmrA.address,
    memo: memoRefA.memo,
    reference: relay.reference,
    amount1e8,
    exactPiconeros,
    expiresAt,
    checkBody: chkA.body,
    registrationBody: refA.body,
    dustThreshold1e8,
  };
}
