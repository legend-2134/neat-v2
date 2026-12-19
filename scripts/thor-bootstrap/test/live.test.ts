// Read-only dry-runs against LIVE public THORNode endpoints. Gated: run with LIVE=1.
// Nothing is signed or broadcast; Solana RPC is not contacted (--offline-sol equivalent).
import { describe, expect, it } from "vitest";
import { Thornode, parseBases } from "../src/thornode.ts";
import { planBridge, renderPlan } from "../src/commands/bridge.ts";
import { planRegister, renderRegisterPlan } from "../src/commands/register.ts";
import { checkName } from "../src/commands/checkName.ts";
import { decodeTransferMemoMessage } from "../src/solana.ts";
import { base64 } from "@scure/base";

const LIVE = process.env.LIVE === "1";
const OWNER = "thor1qk8c8sfrmfm0tkncs0zxeutc8v5mx3pjkc0xve"; // upstream pig fixture (mainnet prefix), receives nothing
const RELAY = "thor1uuds8pd92qnnq0udw0rpg0szpgcslc9prgwvqh"; // upstream cat fixture
const FROM = "GmaDrppBC7P5ARKV8g3djiwP89vz1jLK23V2GBjuAEGB";
const log: string[] = [];
const t = () => new Thornode({ bases: parseBases(undefined), log: (m) => log.push(m) });

describe.skipIf(!LIVE)("LIVE read-only dry-runs", () => {
  it("default base list survives ninerealms NXDOMAIN", async () => {
    const n = t();
    const inb = await n.inboundAddresses();
    expect(inb.find((x) => x.chain === "SOL")).toBeTruthy();
    console.log("active base:", n.activeBase, log);
  });

  it("live SOL inbound has no router field (direct transfer + memo)", async () => {
    const sol = (await t().inboundAddresses()).find((x) => x.chain === "SOL")!;
    console.log("SOL inbound:", JSON.stringify(sol));
    expect(sol.router === undefined || sol.router === "").toBe(true);
  });

  it("bridge-sol-to-rune dry-run 0.3 SOL", async () => {
    const p = await planBridge({ amountSol: "0.3", solPubkey: FROM, execute: false, offlineSol: true, ownerAddress: OWNER, thornode: t() });
    console.log(renderPlan(p, false));
    expect(p.amountE8).toBe(30_000_000n);
    expect(p.quote.inbound_address).toBe(p.inbound.address);
    const d = decodeTransferMemoMessage(base64.decode(p.messageB64));
    expect(d.to).toBe(p.inbound.address);
    expect(d.lamports).toBe(300_000_000n);
    expect(d.memo).toBe(p.quote.memo);
    expect(p.secondsRemaining).toBeGreaterThan(60);
  });

  it("bridge cap holds live too", async () => {
    await expect(planBridge({ amountSol: "0.400000001", solPubkey: FROM, execute: false, offlineSol: true, ownerAddress: OWNER, thornode: t() })).rejects.toThrow(/hard cap/);
  });

  it("check-name: known owned name and a free one", async () => {
    const owned = await checkName("t", t());
    expect(owned.available).toBe(false);
    expect(owned.record?.owner).toMatch(/^thor1/);
    const free = await checkName("zz-thor-bootstrap-free-9", t());
    expect(free.available).toBe(true);
  });

  it("register-thorname dry-run with live fees", async () => {
    const o = {
      name: "zz-thor-bootstrap-free-9", solPayout: FROM, years: 2, multiplier: 50, relayFundRune: "15", thorAliasRune: "0",
      useSpecAmount: false, execute: false, ownerAddress: OWNER, relayAddress: RELAY, thornode: t(),
    };
    const p = await planRegister(o);
    console.log(renderRegisterPlan(p, o));
    expect(p.fees.registerFeeE8).toBeGreaterThan(0n);
    expect(p.memo1).toBe(`~:zz-thor-bootstrap-free-9:SOL:${FROM}:${OWNER}:SOL.SOL::50`);
  });
});
