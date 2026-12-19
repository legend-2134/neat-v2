import { describe, expect, it } from "vitest";
import { blocksBought, planRegister, registrationAmountE8, specRegistrationAmountE8, verifyThorname, type TnsFees } from "../src/commands/register.ts";
import { decodeMsgDeposit, decodeMsgSend } from "../src/thorproto.ts";
import type { Thornode, ThornameResponse } from "../src/thornode.ts";

const OWNER = "thor1qk8c8sfrmfm0tkncs0zxeutc8v5mx3pjkc0xve";
const RELAY = "thor1uuds8pd92qnnq0udw0rpg0szpgcslc9prgwvqh";
const SOL = "GmaDrppBC7P5ARKV8g3djiwP89vz1jLK23V2GBjuAEGB";
// live mainnet values 2026-12-19 (/thorchain/network + /thorchain/constants)
const FEES: TnsFees = { registerFeeE8: 1_000_000_000n, feePerBlockE8: 20n, blocksPerYear: 5_256_000n, nativeTxFeeE8: 2_000_000n };

describe("TNS fee math (handler_manage_thorname.go)", () => {
  it("live formula: register fee + years * BlocksPerYear * feePerBlock", () => {
    expect(registrationAmountE8(FEES, 2, false)).toBe(1_000_000_000n + 2n * 105_120_000n);
    expect(registrationAmountE8(FEES, 0, false)).toBe(1_000_000_020n); // must exceed the fee strictly
    expect(registrationAmountE8(FEES, 1, true)).toBe(105_120_000n);
    expect(specRegistrationAmountE8(2)).toBe(1_200_000_000n);
  });
  it("blocks bought include the free registration year", () => {
    expect(blocksBought(FEES, registrationAmountE8(FEES, 2, false), false)).toBe(3n * 5_256_000n);
    // spec amount 12 RUNE buys 1 free year + 2 RUNE / 20 = 10,000,000 blocks (~1.90 years)
    expect(blocksBought(FEES, 1_200_000_000n, false)).toBe(5_256_000n + 10_000_000n);
  });
});

function fakeThornode(existing: ThornameResponse | null, ownerBal = 100n * 100_000_000n): Thornode {
  return {
    mimir: async () => ({ THORNAMES: 1 }),
    pool: async () => ({ asset: "SOL.SOL", status: "Available" }),
    thorchainHeight: async () => 29_000_000n,
    thorname: async () => existing,
    network: async () => ({ native_tx_fee_rune: "2000000", tns_register_fee_rune: "1000000000", tns_fee_per_block_rune: "20" }),
    constants: async () => ({ int_64_values: { BlocksPerYear: 5256000 } }),
    runeBalance: async (a: string) => (a === OWNER ? ownerBal : 0n),
  } as unknown as Thornode;
}

const base = {
  name: "xmr-sol",
  solPayout: SOL,
  years: 2,
  multiplier: 50,
  relayFundRune: "15",
  thorAliasRune: "0",
  useSpecAmount: false,
  execute: false,
  ownerAddress: OWNER,
  relayAddress: RELAY,
};

describe("planRegister (mocked, offline)", () => {
  it("builds the three messages with upstream-correct memos", async () => {
    const p = await planRegister({ ...base, thornode: fakeThornode(null) });
    expect(p.memo1).toBe(`~:xmr-sol:SOL:${SOL}:${OWNER}:SOL.SOL::50`);
    expect(p.memo2).toBe(`~:xmr-sol:THOR:${OWNER}`);
    const d1 = decodeMsgDeposit(p.msgs[0]!.bytes);
    expect(d1.coins[0]!.amount).toBe("1210240000");
    expect(d1.memo).toBe(p.memo1);
    expect(decodeMsgDeposit(p.msgs[1]!.bytes).coins[0]!.amount).toBe("0");
    expect(decodeMsgSend(p.msgs[2]!.bytes).amount).toEqual([{ denom: "rune", amount: "1500000000" }]);
    expect(p.requiredE8).toBe(1_210_240_000n + 0n + 1_500_000_000n + 6_000_000n);
    expect(p.specRequiredE8).toBe(2_800_000_000n);
  });
  it("--spec-amount uses (10+years) RUNE", async () => {
    const p = await planRegister({ ...base, useSpecAmount: true, thornode: fakeThornode(null) });
    expect(decodeMsgDeposit(p.msgs[0]!.bytes).coins[0]!.amount).toBe("1200000000");
  });
  it("refuses a name owned by someone else, accepts own or expired", async () => {
    const tn = (owner: string, exp: number): ThornameResponse => ({ name: "xmr-sol", owner, expire_block_height: exp, preferred_asset: "", aliases: [] });
    await expect(planRegister({ ...base, thornode: fakeThornode(tn(RELAY, 30_000_000)) })).rejects.toThrow(/owned by/);
    const own = await planRegister({ ...base, thornode: fakeThornode(tn(OWNER, 30_000_000)) });
    expect(own.exists).toBe(true);
    expect(own.msgs[0]!.amountE8).toBe(2n * 105_120_000n); // renewal: no register fee
    const expired = await planRegister({ ...base, thornode: fakeThornode(tn(RELAY, 28_000_000)) });
    expect(expired.exists).toBe(false);
  });
  it("validates inputs", async () => {
    await expect(planRegister({ ...base, name: "bad_name", thornode: fakeThornode(null) })).rejects.toThrow(/invalid THORName/);
    await expect(planRegister({ ...base, multiplier: 10001, thornode: fakeThornode(null) })).rejects.toThrow(/multiplier/);
    await expect(planRegister({ ...base, relayAddress: OWNER, thornode: fakeThornode(null) })).rejects.toThrow(/differ/);
  });
  it("verifyThorname checks aliases, owner, preferred asset", () => {
    const ok: ThornameResponse = {
      name: "xmr-sol", owner: OWNER, expire_block_height: 1, preferred_asset: "SOL.SOL",
      aliases: [{ chain: "SOL", address: SOL }, { chain: "THOR", address: OWNER }],
    };
    expect(verifyThorname(ok, { name: "xmr-sol", solPayout: SOL, ownerAddress: OWNER })).toEqual([]);
    expect(verifyThorname({ ...ok, aliases: [{ chain: "SOL", address: SOL }] }, { name: "xmr-sol", solPayout: SOL, ownerAddress: OWNER })).toHaveLength(1);
    expect(verifyThorname(null, { name: "xmr-sol", solPayout: SOL, ownerAddress: OWNER })).toHaveLength(1);
  });
});
