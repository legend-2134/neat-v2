import { describe, expect, it } from "vitest";
import { selectInputs, sendXmr, type MoneroIo, type SignerPort } from "../xmr-send";

const out = (amount: string, gi: number) => ({
  amount, public_key: "aa".repeat(32), index: 0, global_index: gi, rct: "bb".repeat(40), tx_pub_key: "cc".repeat(32), height: 100,
});

function fakes(nodeOverride?: (path: string) => string) {
  const calls: string[] = [];
  const io: MoneroIo = {
    lws: async () => JSON.stringify({ outputs: [out("2000000000000", 7), out("500000000000", 9)] }),
    node: async (path) => {
      calls.push(path);
      if (nodeOverride) return nodeOverride(path);
      if (path === "/send_raw_transaction") return JSON.stringify({ status: "OK" });
      return "{}";
    },
  };
  const signed: string[] = [];
  const signer: SignerPort = {
    requests: async () => ({ distribution: "{dist}", fee: "{fee}" }),
    plan: async () => ({ get_outs_body: '{"outputs":[]}', count: 75 }),
    sign: async (id) => { signed.push(id); return JSON.stringify({ tx_hex: "00", tx_hash: "11", key_images: [], fee: "1", weight: 1, change: "0" }); },
  };
  return { io, signer, calls, signed };
}

const intent = { network: "mainnet" as const, kind: "thorchain" as const, destination: "4...", amount: "1000000000000" };

describe("sendXmr", () => {
  it("issues exactly one get_outs and broadcasts once", async () => {
    const f = fakes();
    const tx = await sendXmr({ swapId: "s1", intent, sealedHex: "x", pin: "123456", unspentRequest: "{}", io: f.io, signer: f.signer });
    expect(tx.tx_hash).toBe("11");
    expect(f.calls.filter((c) => c === "/get_outs")).toHaveLength(1);
    expect(f.calls.filter((c) => c === "/send_raw_transaction")).toHaveLength(1);
  });

  it("fails closed on a node error without retrying", async () => {
    const f = fakes((p) => { if (p === "/get_outs") throw new Error("short response"); return "{}"; });
    await expect(sendXmr({ swapId: "s2", intent, sealedHex: "x", pin: "123456", unspentRequest: "{}", io: f.io, signer: f.signer })).rejects.toThrow("short response");
    expect(f.calls.filter((c) => c === "/get_outs")).toHaveLength(1);
    expect(f.signed).toHaveLength(0);
  });

  it("refuses a rejected broadcast and insufficient funds", async () => {
    const f = fakes((p) => (p === "/send_raw_transaction" ? JSON.stringify({ status: "Failed", double_spend_seen: true, reason: "double spend" }) : "{}"));
    await expect(sendXmr({ swapId: "s3", intent, sealedHex: "x", pin: "123456", unspentRequest: "{}", io: f.io, signer: f.signer })).rejects.toThrow("double spend");
    expect(() => selectInputs([out("10", 1)], 100n, 0n)).toThrow(/insufficient/);
  });
});
