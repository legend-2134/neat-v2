// register-thorname: register/refresh the affiliate THORName owned by thor-owner, set SOL + THOR
// aliases, preferred asset SOL.SOL and the preferred-asset outbound fee multiplier, then fund
// the relay wallet. Dry-run by default.

import { toHex } from "@cosmjs/encoding";
import { e8ToString, parseRune, parseUintString } from "../amounts.ts";
import { MAINNET_CHAIN_ID, THOR_ONE, THOR_PREFIX } from "../constants.ts";
import { registrationMemo, thorAliasMemo } from "../memo.ts";
import { assertValidName } from "../name.ts";
import { decodePubkey, isOnCurve } from "../solana.ts";
import { Thornode, type ThornameResponse } from "../thornode.ts";
import {
  encodeMsgDeposit,
  encodeMsgSend,
  MSG_DEPOSIT_TYPE_URL,
  MSG_SEND_TYPE_URL,
  msgDepositJson,
  msgSendJson,
  runeDeposit,
  runeSend,
} from "../thorproto.ts";
import { signTx, type AnyMsg } from "../thortx.ts";
import { hdWallet, isThorAddress } from "../wallet.ts";

export interface TnsFees {
  registerFeeE8: bigint;
  feePerBlockE8: bigint;
  blocksPerYear: bigint;
  nativeTxFeeE8: bigint;
}

export async function fetchTnsFees(t: Thornode): Promise<TnsFees> {
  const [net, consts] = await Promise.all([t.network(), t.constants()]);
  const bpy = consts.int_64_values.BlocksPerYear;
  if (typeof bpy !== "number" || bpy <= 0) throw new Error("BlocksPerYear missing from /thorchain/constants");
  return {
    registerFeeE8: parseUintString(net.tns_register_fee_rune, "tns_register_fee_rune"),
    feePerBlockE8: parseUintString(net.tns_fee_per_block_rune, "tns_fee_per_block_rune"),
    blocksPerYear: BigInt(bpy),
    nativeTxFeeE8: parseUintString(net.native_tx_fee_rune, "native_tx_fee_rune"),
  };
}

/** Registration deposit from live fees. Upstream handler_manage_thorname.go: a new name must
 * pay strictly MORE than the register fee; registration includes BlocksPerYear free blocks;
 * every further feePerBlock buys one (reference) block. */
export function registrationAmountE8(f: TnsFees, years: number, exists: boolean): bigint {
  if (!Number.isInteger(years) || years < 0 || years > 100) throw new Error("--years must be an integer 0..100");
  const yearly = f.blocksPerYear * f.feePerBlockE8;
  let amount = BigInt(years) * yearly;
  if (!exists) {
    amount += f.registerFeeE8;
    if (years === 0) amount += f.feePerBlockE8; // must be strictly greater than the register fee
  }
  return amount;
}

/** Spec formula: (10 + years) RUNE. */
export function specRegistrationAmountE8(years: number): bigint {
  return (10n + BigInt(years)) * THOR_ONE;
}

/** Expiry blocks bought by `amount` (mirrors the handler, before RefBlocks scaling). */
export function blocksBought(f: TnsFees, amountE8: bigint, exists: boolean): bigint {
  let blocks = 0n;
  let a = amountE8;
  if (!exists) {
    a -= f.registerFeeE8;
    blocks += f.blocksPerYear;
  }
  return blocks + a / f.feePerBlockE8;
}

export interface RegisterOptions {
  name: string;
  solPayout: string;
  years: number;
  multiplier: number;
  relayFundRune: string;
  thorAliasRune: string;
  useSpecAmount: boolean;
  execute: boolean;
  ownerAddress: string;
  relayAddress: string;
  ownerMnemonic?: string; // execute only
  thornode: Thornode;
  chainId?: string;
  out?: (s: string) => void;
}

export interface PlannedMsg {
  label: string;
  typeUrl: string;
  json: Record<string, unknown>;
  bytes: Uint8Array;
  amountE8: bigint;
}

export interface RegisterPlan {
  existing: ThornameResponse | null;
  exists: boolean;
  fees: TnsFees;
  msgs: PlannedMsg[];
  ownerBalanceE8: bigint;
  relayBalanceE8: bigint;
  requiredE8: bigint;
  specRequiredE8: bigint;
  liveRegistrationE8: bigint;
  specRegistrationE8: bigint;
  memo1: string;
  memo2: string;
}

export async function planRegister(o: RegisterOptions): Promise<RegisterPlan> {
  assertValidName(o.name);
  const solBytes = decodePubkey(o.solPayout);
  if (!isOnCurve(solBytes)) throw new Error(`--sol-payout ${o.solPayout} is off-curve (a PDA); refusing as a payout address`);
  if (!isThorAddress(o.ownerAddress, THOR_PREFIX)) throw new Error(`owner ${o.ownerAddress} is not a thor1 address`);
  if (!isThorAddress(o.relayAddress, THOR_PREFIX)) throw new Error(`relay ${o.relayAddress} is not a thor1 address`);
  if (o.ownerAddress === o.relayAddress) throw new Error("owner and relay must differ");
  if (!Number.isInteger(o.multiplier) || o.multiplier < 0 || o.multiplier > 10000) {
    throw new Error("--multiplier must be an integer 0..10000 (0 = reset to global default; upstream also allows -1 = unchanged)");
  }
  const relayFundE8 = parseRune(o.relayFundRune);
  const thorAliasE8 = parseRune(o.thorAliasRune);

  const [mimir, pool, height, existing, fees] = await Promise.all([
    o.thornode.mimir(),
    o.thornode.pool("SOL.SOL"),
    o.thornode.thorchainHeight(),
    o.thornode.thorname(o.name),
    fetchTnsFees(o.thornode),
  ]);
  if (mimir.THORNAMES !== undefined && mimir.THORNAMES <= 0) throw new Error("ABORT: THORNames are disabled (mimir THORNAMES)");
  if (pool.status !== "Available") throw new Error(`ABORT: SOL.SOL pool status is ${pool.status}; preferred asset requires Available`);

  // An expired name is "available": GetTHORName hides it and re-registration pays the fee again.
  const exists = existing !== null && BigInt(existing.expire_block_height) >= height;
  if (existing && exists && existing.owner !== o.ownerAddress) {
    throw new Error(`ABORT: THORName "${o.name}" is owned by ${existing.owner} until block ${existing.expire_block_height}`);
  }

  const liveRegistrationE8 = registrationAmountE8(fees, o.years, exists);
  const specRegistrationE8 = specRegistrationAmountE8(o.years);
  const regE8 = o.useSpecAmount ? specRegistrationE8 : liveRegistrationE8;
  if (!exists && regE8 <= fees.registerFeeE8) throw new Error("registration amount must exceed the live register fee");

  const memo1 = registrationMemo(o.name, o.solPayout, o.ownerAddress, o.multiplier);
  const memo2 = thorAliasMemo(o.name, o.ownerAddress);

  const d1 = runeDeposit(regE8, memo1, o.ownerAddress, THOR_PREFIX);
  const d2 = runeDeposit(thorAliasE8, memo2, o.ownerAddress, THOR_PREFIX);
  const s3 = runeSend(relayFundE8, o.ownerAddress, o.relayAddress, THOR_PREFIX);

  const msgs: PlannedMsg[] = [
    { label: "1 MsgDeposit register/SOL alias", typeUrl: MSG_DEPOSIT_TYPE_URL, json: msgDepositJson(d1, THOR_PREFIX), bytes: encodeMsgDeposit(d1).finish(), amountE8: regE8 },
    { label: "2 MsgDeposit THOR alias", typeUrl: MSG_DEPOSIT_TYPE_URL, json: msgDepositJson(d2, THOR_PREFIX), bytes: encodeMsgDeposit(d2).finish(), amountE8: thorAliasE8 },
    { label: "3 MsgSend relay funding", typeUrl: MSG_SEND_TYPE_URL, json: msgSendJson(s3, THOR_PREFIX), bytes: encodeMsgSend(s3).finish(), amountE8: relayFundE8 },
  ];

  const [ownerBalanceE8, relayBalanceE8] = await Promise.all([
    o.thornode.runeBalance(o.ownerAddress),
    o.thornode.runeBalance(o.relayAddress),
  ]);
  const requiredE8 = regE8 + thorAliasE8 + relayFundE8 + 3n * fees.nativeTxFeeE8;
  const specRequiredE8 = (10n + BigInt(o.years) + 1n) * THOR_ONE + relayFundE8;

  return {
    existing,
    exists,
    fees,
    msgs,
    ownerBalanceE8,
    relayBalanceE8,
    requiredE8,
    specRequiredE8,
    liveRegistrationE8,
    specRegistrationE8,
    memo1,
    memo2,
  };
}

export function renderRegisterPlan(p: RegisterPlan, o: RegisterOptions): string {
  const f = p.fees;
  const yearly = f.blocksPerYear * f.feePerBlockE8;
  const exists = p.exists;
  const regAmount = p.msgs[0]!.amountE8;
  const lines: string[] = [
    `mode:                 ${o.execute ? "EXECUTE" : "DRY-RUN (nothing signed or broadcast)"}`,
    `name:                 ${o.name} (${p.existing ? `${p.exists ? "exists" : "EXPIRED (re-registerable)"}, owner ${p.existing.owner}, expires block ${p.existing.expire_block_height}` : "available"})`,
    `owner / relay:        ${o.ownerAddress} / ${o.relayAddress}`,
    `live TNS fees:        register ${e8ToString(f.registerFeeE8)} RUNE, ${f.feePerBlockE8} (1e8)/block, BlocksPerYear ${f.blocksPerYear} => ${e8ToString(yearly)} RUNE/year; native tx fee ${e8ToString(f.nativeTxFeeE8)} RUNE`,
    `registration amount:  ${e8ToString(regAmount)} RUNE (${o.useSpecAmount ? "spec formula (10+years)" : "live-fee formula"}); live=${e8ToString(p.liveRegistrationE8)} spec=${e8ToString(p.specRegistrationE8)}`,
    `expiry bought:        ~${blocksBought(f, regAmount, exists)} reference blocks (${exists ? "" : "incl. 1 free year with registration; "}~${(Number(blocksBought(f, regAmount, exists)) / Number(f.blocksPerYear)).toFixed(3)} years)`,
    `owner RUNE balance:   ${e8ToString(p.ownerBalanceE8)} (required: ${e8ToString(p.requiredE8)} exact incl. 3 native fees; spec rule 10+years+relay+1 = ${e8ToString(p.specRequiredE8)})`,
    `relay RUNE balance:   ${e8ToString(p.relayBalanceE8)}`,
    `memo 1:               ${p.memo1}`,
    `memo 2:               ${p.memo2}`,
    ``,
  ];
  for (const m of p.msgs) {
    lines.push(`--- ${m.label} (${m.typeUrl})`);
    lines.push(JSON.stringify(m.json, null, 2));
    lines.push(`protobuf hex: ${toHex(m.bytes)}`);
  }
  return lines.join("\n");
}

async function waitForTx(t: Thornode, hash: string, out: (s: string) => void, timeoutMs = 120_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const tx = await t.getTx(hash);
    if (tx) {
      if (tx.code !== 0) throw new Error(`tx ${hash} failed in block ${tx.height}: code ${tx.code} ${tx.raw_log}`);
      out(`  included at height ${tx.height}`);
      return;
    }
    if (Date.now() > deadline) throw new Error(`tx ${hash} not found within ${timeoutMs / 1000}s`);
    await new Promise((r) => setTimeout(r, 3_000));
  }
}

export function verifyThorname(tn: ThornameResponse | null, o: { name: string; solPayout: string; ownerAddress: string }): string[] {
  const problems: string[] = [];
  if (!tn) return [`THORName ${o.name} not found`];
  if (tn.owner !== o.ownerAddress) problems.push(`owner ${tn.owner} != ${o.ownerAddress}`);
  if (tn.preferred_asset !== "SOL.SOL") problems.push(`preferred_asset ${tn.preferred_asset} != SOL.SOL`);
  const sol = tn.aliases.find((a) => a.chain === "SOL");
  const thor = tn.aliases.find((a) => a.chain === "THOR");
  if (sol?.address !== o.solPayout) problems.push(`SOL alias ${sol?.address ?? "missing"} != ${o.solPayout}`);
  if (thor?.address !== o.ownerAddress) problems.push(`THOR alias ${thor?.address ?? "missing"} != ${o.ownerAddress}`);
  return problems;
}

export async function registerThorname(o: RegisterOptions): Promise<RegisterPlan> {
  const out = o.out ?? ((s: string) => process.stdout.write(s + "\n"));
  const plan = await planRegister(o);
  out(renderRegisterPlan(plan, o));
  const need = plan.requiredE8 > plan.specRequiredE8 ? plan.requiredE8 : plan.specRequiredE8;
  const enough = plan.ownerBalanceE8 >= need;
  out(`\nbalance check: owner has ${e8ToString(plan.ownerBalanceE8)} RUNE, needs >= ${e8ToString(need)} RUNE -> ${enough ? "OK" : "INSUFFICIENT"}`);
  if (!o.execute) {
    out("\nDRY-RUN complete. Nothing was signed. Re-run with --execute to broadcast the 3 txs sequentially.");
    return plan;
  }
  if (!enough) throw new Error("ABORT: insufficient owner RUNE balance");
  if (!o.ownerMnemonic) throw new Error("--execute requires the thor-owner wallet");

  const chainId = o.chainId ?? MAINNET_CHAIN_ID;
  const wallet = await hdWallet(o.ownerMnemonic, THOR_PREFIX);
  for (const m of plan.msgs) {
    const acct = await o.thornode.account(o.ownerAddress);
    if (!acct) throw new Error(`owner account ${o.ownerAddress} not found on chain (fund it first)`);
    const anyMsg: AnyMsg = { typeUrl: m.typeUrl, value: m.bytes };
    const { txBytesB64 } = await signTx({
      wallet,
      signerAddress: o.ownerAddress,
      msgs: [anyMsg],
      chainId,
      accountNumber: acct.accountNumber,
      sequence: acct.sequence,
    });
    out(`broadcasting ${m.label} (account ${acct.accountNumber}, sequence ${acct.sequence})...`);
    const res = await o.thornode.broadcastTx(txBytesB64);
    if (res.code !== 0) throw new Error(`broadcast rejected: code ${res.code} ${res.raw_log}`);
    out(`  txhash ${res.txhash}`);
    await waitForTx(o.thornode, res.txhash, out);
  }
  // Verify final state.
  let problems: string[] = [];
  for (let i = 0; i < 10; i++) {
    problems = verifyThorname(await o.thornode.thorname(o.name), o);
    if (problems.length === 0) break;
    await new Promise((r) => setTimeout(r, 6_000));
  }
  if (problems.length) throw new Error(`post-registration verification FAILED: ${problems.join("; ")}`);
  out(`verified: ${o.name} owner ${o.ownerAddress}, SOL alias ${o.solPayout}, THOR alias ${o.ownerAddress}, preferred_asset SOL.SOL`);
  return plan;
}
