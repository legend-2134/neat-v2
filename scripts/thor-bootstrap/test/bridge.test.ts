import { describe, expect, it } from "vitest";
import { assertSolBalance, checkQuote, checkSolInbound, planBridge } from "../src/commands/bridge.ts";
import type { InboundAddress, QuoteSwap, Thornode } from "../src/thornode.ts";

const VAULT = "DrFFyFJt6v2t3HYkejrXGXQjeZZSpUG2wPCogmQonHrA";
const OWNER = "thor1qk8c8sfrmfm0tkncs0zxeutc8v5mx3pjkc0xve";
const FROM = "GmaDrppBC7P5ARKV8g3djiwP89vz1jLK23V2GBjuAEGB";

const inbound = (o: Partial<InboundAddress> = {}): InboundAddress => ({
  chain: "SOL",
  pub_key: "thorpub1x",
  address: VAULT,
  halted: false,
  global_trading_paused: false,
  chain_trading_paused: false,
  chain_lp_actions_paused: false,
  gas_rate: "7950",
  gas_rate_units: "lamport",
  outbound_fee: "418614",
  dust_threshold: "100000",
  ...o,
});
const quote = (o: Partial<QuoteSwap> = {}): QuoteSwap => ({
  inbound_address: VAULT,
  expected_amount_out: "3879082350",
  memo: `=:r:${OWNER}:3801500703`,
  expiry: 2_000_000_000,
  recommended_min_amount_in: "1557201",
  fees: { asset: "THOR.RUNE", liquidity: "3882965", total: "3882965", outbound: "0", affiliate: "0" },
  ...o,
});

describe("SOL inbound checks", () => {
  it("passes a healthy entry", () => expect(() => checkSolInbound(inbound(), 30_000_000n)).not.toThrow());
  it("aborts on halts/pauses", () => {
    expect(() => checkSolInbound(inbound({ halted: true }), 30_000_000n)).toThrow(/halted/);
    expect(() => checkSolInbound(inbound({ global_trading_paused: true }), 30_000_000n)).toThrow(/global trading/);
    expect(() => checkSolInbound(inbound({ chain_trading_paused: true }), 30_000_000n)).toThrow(/chain trading/);
    expect(() => checkSolInbound(undefined, 30_000_000n)).toThrow(/no SOL entry/);
  });
  it("aborts when a router is populated (direct transfer would not match upstream)", () => {
    expect(() => checkSolInbound(inbound({ router: "Rtr1111111111111111111111111111111111111111" }), 30_000_000n)).toThrow(/router/);
    expect(() => checkSolInbound(inbound({ router: "" }), 30_000_000n)).not.toThrow();
  });
  it("aborts below dust_threshold", () => {
    expect(() => checkSolInbound(inbound(), 99_999n)).toThrow(/dust_threshold/);
    expect(() => checkSolInbound(inbound(), 100_000n)).not.toThrow();
  });
});

describe("quote checks", () => {
  const now = 1_999_999_000;
  it("passes", () => expect(() => checkQuote(quote(), inbound(), 30_000_000n, now, 60)).not.toThrow());
  it("inbound mismatch", () => expect(() => checkQuote(quote({ inbound_address: FROM }), inbound(), 30_000_000n, now, 60)).toThrow(/!= fresh/));
  it("expiry too close", () => expect(() => checkQuote(quote({ expiry: now + 30 }), inbound(), 30_000_000n, now, 60)).toThrow(/expires/));
  it("bad memo", () => {
    expect(() => checkQuote(quote({ memo: "=:r:x\n" }), inbound(), 30_000_000n, now, 60)).toThrow(/control/);
    expect(() => checkQuote(quote({ memo: "+:SOL.SOL" }), inbound(), 30_000_000n, now, 60)).toThrow(/not a swap memo/);
  });
  it("below recommended_min_amount_in", () => expect(() => checkQuote(quote(), inbound(), 1_000_000n, now, 60)).toThrow(/recommended_min/));
});

describe("rent / balance check", () => {
  it("allows draining to zero, refuses leaving dust below rent-exempt", () => {
    expect(() => assertSolBalance(400_005_000n, 400_000_000n, 5_000n)).not.toThrow();
    expect(() => assertSolBalance(400_005_001n, 400_000_000n, 5_000n)).toThrow(/rent-exempt/);
    expect(() => assertSolBalance(400_000_000n + 5_000n + 890_880n, 400_000_000n, 5_000n)).not.toThrow();
    expect(() => assertSolBalance(1n, 400_000_000n, 5_000n)).toThrow(/</);
  });
});

describe("planBridge with a mocked THORNode (offline)", () => {
  const fake = (q: QuoteSwap, ib: InboundAddress[] = [inbound()]) =>
    ({ inboundAddresses: async () => ib, quoteSwap: async () => q }) as unknown as Thornode;
  it("builds a dry-run plan without any keypair secret", async () => {
    const p = await planBridge({ amountSol: "0.3", solPubkey: FROM, execute: false, offlineSol: true, ownerAddress: OWNER, thornode: fake(quote()), now: () => 1_999_999_000 });
    expect(p.lamports).toBe(300_000_000n);
    expect(p.amountE8).toBe(30_000_000n);
    expect(p.memo).toBe(`=:r:${OWNER}:3801500703`);
    expect(p.blockhashSource).toBe("offline-placeholder");
    expect(p.secondsRemaining).toBe(1000);
  });
  it("enforces the cap before any network call", async () => {
    const t = { inboundAddresses: async () => { throw new Error("must not be called"); } } as unknown as Thornode;
    await expect(planBridge({ amountSol: "0.400000001", solPubkey: FROM, execute: false, offlineSol: true, ownerAddress: OWNER, thornode: t })).rejects.toThrow(/hard cap/);
  });
  it("requires a pubkey source", async () => {
    await expect(planBridge({ amountSol: "0.1", execute: false, offlineSol: true, ownerAddress: OWNER, thornode: fake(quote()) })).rejects.toThrow(/--sol-keypair/);
  });
});
