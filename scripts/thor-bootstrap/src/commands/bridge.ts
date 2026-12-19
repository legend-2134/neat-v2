// bridge-sol-to-rune: swap native SOL -> THOR.RUNE to the thor-owner address via a direct
// System transfer + SPL Memo to the THORChain SOL vault. Dry-run by default.

import { base64 } from "@scure/base";
import {
  assertBridgeCap,
  e8ToString,
  lamportsTo1e8,
  lamportsToSolString,
  parseSolToLamports,
  parseUintString,
} from "../amounts.ts";
import { DEFAULT_SOLANA_RPC, SOL_BASE_FEE_PER_SIG, SOL_RENT_EXEMPT_MIN, THOR_PREFIX } from "../constants.ts";
import { validateMemo } from "../memo.ts";
import {
  buildTransferMemoMessage,
  decodePubkey,
  decodeTransferMemoMessage,
  readKeypair,
  readKeypairPublicKey,
  signAndSerialize,
  SolanaRpc,
} from "../solana.ts";
import { Thornode, type InboundAddress, type QuoteSwap } from "../thornode.ts";
import { isThorAddress } from "../wallet.ts";

/** A placeholder blockhash used only when the dry-run is told not to touch Solana RPC. */
export const OFFLINE_BLOCKHASH = "11111111111111111111111111111111";

export interface BridgeOptions {
  amountSol: string;
  solKeypair?: string;
  solPubkey?: string;
  execute: boolean;
  rpc?: string;
  offlineSol?: boolean;
  ownerAddress: string; // resolved by the caller (secrets file or --owner-address)
  thornode: Thornode;
  toleranceBps?: number;
  minExpirySeconds?: number;
  pollTimeoutMs?: number;
  out?: (s: string) => void;
  now?: () => number; // unix seconds
}

export interface BridgePlan {
  lamports: bigint;
  amountE8: bigint;
  solPubkey: string;
  inbound: InboundAddress;
  quote: QuoteSwap;
  memo: string;
  expiry: number;
  secondsRemaining: number;
  recentBlockhash: string;
  blockhashSource: "rpc" | "offline-placeholder";
  messageB64: string;
  solBalance?: bigint;
  networkFeeLamports: bigint;
  expectedRuneE8: bigint;
}

/** Validate the SOL inbound entry. Exported for tests. */
export function checkSolInbound(inbound: InboundAddress | undefined, amountE8: bigint): InboundAddress {
  if (!inbound) throw new Error("ABORT: no SOL entry in /thorchain/inbound_addresses");
  if (inbound.halted) throw new Error("ABORT: SOL chain is halted");
  if (inbound.global_trading_paused) throw new Error("ABORT: global trading is paused");
  if (inbound.chain_trading_paused) throw new Error("ABORT: SOL chain trading is paused");
  if (inbound.router !== undefined && inbound.router !== null && String(inbound.router).trim() !== "") {
    // Upstream bifrost (sol_scanner.go txInItem) only observes a direct SystemProgram transfer to
    // the vault + SPL Memo; there is no SOL router contract. A populated router means upstream
    // changed and this tool's tx shape must be re-verified before use.
    throw new Error(
      `ABORT: SOL inbound has a router (${String(inbound.router)}); this tool only builds a direct transfer + memo, which is what upstream bifrost observes today. Re-verify upstream before proceeding.`,
    );
  }
  decodePubkey(inbound.address);
  const dust = parseUintString(inbound.dust_threshold, "dust_threshold");
  if (amountE8 < dust) {
    throw new Error(`ABORT: amount ${e8ToString(amountE8)} SOL (1e8 units ${amountE8}) is below dust_threshold ${dust}`);
  }
  return inbound;
}

/** Validate the quote against the fresh inbound. Exported for tests. */
export function checkQuote(quote: QuoteSwap, inbound: InboundAddress, amountE8: bigint, nowSec: number, minExpirySeconds: number): void {
  if (quote.inbound_address !== inbound.address) {
    throw new Error(`ABORT: quote.inbound_address ${quote.inbound_address} != fresh SOL inbound ${inbound.address}`);
  }
  if (quote.router !== undefined && quote.router !== null && String(quote.router).trim() !== "") {
    throw new Error(`ABORT: quote has a router (${String(quote.router)}); direct transfer not expected`);
  }
  if (typeof quote.memo !== "string") throw new Error("ABORT: quote has no memo");
  validateMemo(quote.memo);
  if (!quote.memo.startsWith("=:") && !quote.memo.startsWith("SWAP:") && !quote.memo.startsWith("s:")) {
    throw new Error(`ABORT: quote memo is not a swap memo: ${quote.memo}`);
  }
  if (!Number.isInteger(quote.expiry)) throw new Error("ABORT: quote has no expiry");
  if (quote.expiry - nowSec < minExpirySeconds) {
    throw new Error(`ABORT: quote expires in ${quote.expiry - nowSec}s (< ${minExpirySeconds}s)`);
  }
  parseUintString(quote.expected_amount_out, "expected_amount_out");
  if (quote.recommended_min_amount_in !== undefined) {
    const min = parseUintString(quote.recommended_min_amount_in, "recommended_min_amount_in");
    if (amountE8 < min) {
      throw new Error(`ABORT: amount (1e8 ${amountE8}) is below quote.recommended_min_amount_in ${min}`);
    }
  }
}

export async function planBridge(o: BridgeOptions): Promise<BridgePlan> {
  const now = o.now ?? (() => Math.floor(Date.now() / 1000));
  const lamports = parseSolToLamports(o.amountSol);
  assertBridgeCap(lamports);
  const amountE8 = lamportsTo1e8(lamports);
  if (lamports % 10n !== 0n) {
    throw new Error("amount must be a multiple of 10 lamports (THORChain truncates to 1e8 units; sub-1e8 dust would be lost)");
  }
  if (!isThorAddress(o.ownerAddress, THOR_PREFIX)) throw new Error(`owner address ${o.ownerAddress} is not a thor1 address`);

  let solPubkey: string;
  if (o.solPubkey && o.solKeypair) {
    const fromFile = readKeypairPublicKey(o.solKeypair);
    if (fromFile !== o.solPubkey) throw new Error("--sol-pubkey does not match --sol-keypair");
    solPubkey = fromFile;
  } else if (o.solKeypair) {
    solPubkey = readKeypairPublicKey(o.solKeypair);
  } else if (o.solPubkey) {
    solPubkey = o.solPubkey;
  } else {
    throw new Error("need --sol-keypair (or --sol-pubkey for dry-run)");
  }
  decodePubkey(solPubkey);

  const inbound = checkSolInbound((await o.thornode.inboundAddresses()).find((x) => x.chain === "SOL"), amountE8);

  const quote = await o.thornode.quoteSwap({
    from_asset: "SOL.SOL",
    to_asset: "THOR.RUNE",
    amount: amountE8.toString(),
    destination: o.ownerAddress,
    liquidity_tolerance_bps: String(o.toleranceBps ?? 200),
  });
  checkQuote(quote, inbound, amountE8, now(), o.minExpirySeconds ?? 60);

  let recentBlockhash = OFFLINE_BLOCKHASH;
  let blockhashSource: BridgePlan["blockhashSource"] = "offline-placeholder";
  let solBalance: bigint | undefined;
  if (!o.offlineSol) {
    const rpc = new SolanaRpc(o.rpc ?? DEFAULT_SOLANA_RPC);
    recentBlockhash = (await rpc.latestBlockhash()).blockhash;
    blockhashSource = "rpc";
    solBalance = await rpc.balance(solPubkey);
  }

  const message = buildTransferMemoMessage({ from: solPubkey, to: quote.inbound_address, lamports, memo: quote.memo, recentBlockhash });
  // Self-check: decode what we built and compare with intent.
  const d = decodeTransferMemoMessage(message);
  if (d.from !== solPubkey || d.to !== inbound.address || d.lamports !== lamports || d.memo !== quote.memo) {
    throw new Error("internal: built message does not round-trip");
  }

  return {
    lamports,
    amountE8,
    solPubkey,
    inbound,
    quote,
    memo: quote.memo,
    expiry: quote.expiry,
    secondsRemaining: quote.expiry - now(),
    recentBlockhash,
    blockhashSource,
    messageB64: base64.encode(message),
    solBalance,
    networkFeeLamports: SOL_BASE_FEE_PER_SIG,
    expectedRuneE8: parseUintString(quote.expected_amount_out, "expected_amount_out"),
  };
}

export function assertSolBalance(balance: bigint, lamports: bigint, fee: bigint): void {
  const after = balance - lamports - fee;
  if (after < 0n) {
    throw new Error(`ABORT: SOL balance ${lamportsToSolString(balance)} < amount + fee ${lamportsToSolString(lamports + fee)}`);
  }
  if (after > 0n && after < SOL_RENT_EXEMPT_MIN) {
    throw new Error(
      `ABORT: post-tx balance ${lamportsToSolString(after)} SOL would be below rent-exempt minimum ${lamportsToSolString(SOL_RENT_EXEMPT_MIN)} (Solana rejects this)`,
    );
  }
}

export function renderPlan(p: BridgePlan, execute: boolean): string {
  const f = p.quote.fees;
  const feeE8 = (v?: string) => (v === undefined ? "n/a" : `${e8ToString(BigInt(v))} ${f.asset}`);
  const lines = [
    `mode:               ${execute ? "EXECUTE" : "DRY-RUN (nothing signed or broadcast)"}`,
    `from (SOL):         ${p.solPubkey}`,
    `SOL amount:         ${lamportsToSolString(p.lamports)} SOL (${p.lamports} lamports; THORChain 1e8 units: ${p.amountE8})`,
    `SOL network fee:    ${lamportsToSolString(p.networkFeeLamports)} SOL (1 signature, no priority fee)`,
    `SOL total cost:     ${lamportsToSolString(p.lamports + p.networkFeeLamports)} SOL`,
    `SOL balance:        ${p.solBalance === undefined ? "not checked (--offline-sol)" : lamportsToSolString(p.solBalance) + " SOL"}`,
    `inbound_address:    ${p.quote.inbound_address} (matches fresh inbound_addresses SOL vault)`,
    `memo (${new TextEncoder().encode(p.memo).length} bytes):     ${p.memo}`,
    `expected RUNE out:  ${e8ToString(p.expectedRuneE8)} RUNE (expected_amount_out ${p.expectedRuneE8})`,
    `fees:               liquidity ${feeE8(f.liquidity)}, outbound ${feeE8(f.outbound)}, affiliate ${feeE8(f.affiliate)}, total ${feeE8(f.total)} (slippage ${f.slippage_bps ?? "?"} bps, total ${f.total_bps ?? "?"} bps)`,
    `dust_threshold:     ${p.inbound.dust_threshold} (1e8), recommended_min_amount_in: ${p.quote.recommended_min_amount_in ?? "n/a"}`,
    `quote expiry:       ${p.expiry} (${new Date(p.expiry * 1000).toISOString()}, ${p.secondsRemaining}s remaining)`,
    `recent blockhash:   ${p.recentBlockhash} (${p.blockhashSource})`,
    `unsigned message (base64):`,
    p.messageB64,
  ];
  if (p.quote.warning) lines.push(`quote warning:      ${p.quote.warning}`);
  return lines.join("\n");
}

export async function bridgeSolToRune(o: BridgeOptions): Promise<BridgePlan> {
  const out = o.out ?? ((s: string) => process.stdout.write(s + "\n"));
  if (o.execute && !o.solKeypair) throw new Error("--execute requires --sol-keypair");
  if (o.execute && o.offlineSol) throw new Error("--execute cannot be combined with --offline-sol");
  const plan = await planBridge(o);
  if (plan.solBalance !== undefined) assertSolBalance(plan.solBalance, plan.lamports, plan.networkFeeLamports);
  out(renderPlan(plan, o.execute));
  if (!o.execute) {
    out("\nDRY-RUN complete. Re-run with --execute (and --sol-keypair) to sign and broadcast.");
    return plan;
  }

  // ---------------- EXECUTE ----------------
  const now = o.now ?? (() => Math.floor(Date.now() / 1000));
  const minExpiry = o.minExpirySeconds ?? 60;
  if (plan.expiry - now() < minExpiry) throw new Error("ABORT: quote expired/too close to expiry before signing");
  const kp = readKeypair(o.solKeypair!);
  try {
    if (kp.publicKey !== plan.solPubkey) throw new Error("keypair changed between plan and execute");
    const rpc = new SolanaRpc(o.rpc ?? DEFAULT_SOLANA_RPC);
    const fresh = await rpc.latestBlockhash();
    const message = buildTransferMemoMessage({
      from: plan.solPubkey,
      to: plan.quote.inbound_address,
      lamports: plan.lamports,
      memo: plan.memo,
      recentBlockhash: fresh.blockhash,
    });
    const balanceBefore = await o.thornode.runeBalance(o.ownerAddress);
    const tx = signAndSerialize(message, kp.seed);
    if (plan.expiry - now() < minExpiry) throw new Error("ABORT: quote expired before broadcast");
    const sig = await rpc.sendRawTransaction(tx);
    out(`broadcast: solana signature ${sig}`);
    const deadline = Date.now() + 120_000;
    for (;;) {
      const st = await rpc.signatureStatus(sig);
      if (st?.err) throw new Error(`solana tx failed: ${JSON.stringify(st.err)}`);
      if (st?.confirmationStatus === "confirmed" || st?.confirmationStatus === "finalized") break;
      if (Date.now() > deadline) throw new Error(`solana tx ${sig} not confirmed within 120s; check an explorer before retrying`);
      await new Promise((r) => setTimeout(r, 2_000));
    }
    out(`solana tx confirmed. Polling RUNE balance of ${o.ownerAddress} (was ${e8ToString(balanceBefore)} RUNE)...`);
    const runeDeadline = Date.now() + (o.pollTimeoutMs ?? 20 * 60_000);
    for (;;) {
      const bal = await o.thornode.runeBalance(o.ownerAddress);
      if (bal > balanceBefore) {
        out(`RUNE received: balance ${e8ToString(bal)} RUNE (+${e8ToString(bal - balanceBefore)})`);
        break;
      }
      if (Date.now() > runeDeadline) {
        throw new Error(`timeout waiting for RUNE at ${o.ownerAddress}; solana sig ${sig}. Check /thorchain/tx/status before any retry.`);
      }
      await new Promise((r) => setTimeout(r, 10_000));
    }
  } finally {
    kp.seed.fill(0);
  }
  return plan;
}
