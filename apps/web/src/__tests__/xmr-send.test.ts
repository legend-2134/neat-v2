import { describe, expect, it } from "vitest";
import { isKeyImageSpentOnChain, locateLockOutput, refundSweep, selectInputs, sendXmr, type MoneroIo, type SignerPort } from "../xmr-send";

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

describe("lock journaling hook + refund sweep orchestration", () => {
  it("calls onSigned after signing and before the broadcast", async () => {
    const f = fakes();
    const order: string[] = [];
    const io: MoneroIo = { ...f.io, node: async (p, b) => { if (p === "/send_raw_transaction") order.push("broadcast"); return f.io.node(p, b); } };
    await sendXmr({ swapId: "s4", intent, sealedHex: "x", pin: "123456", unspentRequest: "{}", io, signer: f.signer, onSigned: (s) => order.push(`signed:${s.tx_hash}`) });
    expect(order).toEqual(["signed:11", "broadcast"]);
  });

  const lockOut = { tx_pubkey: "aa".repeat(32), index_in_tx: 0, one_time_key: "bb".repeat(32), amount_xor: "cc".repeat(8), commitment: "dd".repeat(32), view_tag: 3 };
  const txs = (t: object) => JSON.stringify({ status: "OK", untrusted: false, txs: [{ tx_hash: "ee".repeat(32), ...t }] });

  it("fails closed when the lock is unmined, unknown, untrusted or lacks an output index (no get_outs, no signing)", async () => {
    for (const body of [
      txs({ in_pool: true, block_height: 0, output_indices: [5] }),
      txs({ in_pool: false, block_height: 10, output_indices: [] }),
      JSON.stringify({ status: "OK", untrusted: true, txs: [] }),
      JSON.stringify({ status: "OK", txs: [] }),
    ]) {
      const f = fakes((p) => (p === "/get_transactions" ? body : "{}"));
      const sweeps: string[] = [];
      const signer: SignerPort = { ...f.signer, sweep: async (id) => { sweeps.push(id); return "{}"; } };
      await expect(refundSweep({ swapId: "ab".repeat(32), network: "mainnet", sealedHex: "x", pin: "123456", journalHex: "j", sB: "01".repeat(32),
        lockTxHash: "ee".repeat(32), lockOutput: lockOut, io: f.io, signer })).rejects.toThrow();
      expect(f.calls.filter((c) => c === "/get_outs")).toHaveLength(0);
      expect(sweeps).toHaveLength(0);
    }
    expect(await locateLockOutput(fakes((p) => (p === "/get_transactions" ? txs({ in_pool: false, block_height: 10, output_indices: [42] }) : "{}")).io, "ee".repeat(32), lockOut))
      .toEqual({ global_index: "42", height: "10" });
    await expect(locateLockOutput(fakes().io, "nothex", lockOut)).rejects.toThrow(/malformed/);
  });

  it("refuses a rejected sweep broadcast and a signer without the sweep intent", async () => {
    const f = fakes((p) => p === "/get_transactions" ? txs({ in_pool: false, block_height: 10, output_indices: [42] })
      : p === "/send_raw_transaction" ? JSON.stringify({ status: "Failed", double_spend_seen: true, reason: "double spend" }) : "{}");
    const signer: SignerPort = { ...f.signer, sweep: async () => JSON.stringify({ tx_hex: "00", tx_hash: "22", key_images: [], fee: "1", weight: 1, change: "0" }) };
    const args = { swapId: "ab".repeat(32), network: "mainnet" as const, sealedHex: "x", pin: "123456", journalHex: "j", sB: "", lockTxHash: "ee".repeat(32), lockOutput: lockOut, io: f.io };
    await expect(refundSweep({ ...args, signer })).rejects.toThrow("double spend");
    expect(f.calls.filter((c) => c === "/get_outs")).toHaveLength(1);
    await expect(refundSweep({ ...args, signer: f.signer })).rejects.toThrow(/no ptlc_refund_sweep/);
  });

  it("double-spend sweep rejection queries is_key_image_spent: recovers only when spent on-chain (status 1)", async () => {
    const ki = "ef".repeat(32);
    const make = (spentResp: string, broadcastBody = JSON.stringify({ status: "Failed", double_spend: true, reason: "double spend" })) => {
      const bodies: Array<{ path: string; body: string }> = [];
      const f = fakes((p) => {
        if (p === "/get_transactions") return txs({ in_pool: false, block_height: 10, output_indices: [42] });
        if (p === "/send_raw_transaction") return broadcastBody;
        if (p === "/is_key_image_spent") return spentResp;
        return "{}";
      });
      const io: MoneroIo = { ...f.io, node: async (p, b) => { bodies.push({ path: p, body: b }); return f.io.node(p, b); } };
      const signer: SignerPort = { ...f.signer, sweep: async () => JSON.stringify({ tx_hex: "00", tx_hash: "22".repeat(32), key_images: [ki], fee: "1", weight: 1, change: "0" }) };
      return { io, signer, bodies, calls: f.calls };
    };
    const base = { swapId: "ab".repeat(32), network: "mainnet" as const, sealedHex: "x", pin: "123456", journalHex: "j", sB: "", lockTxHash: "ee".repeat(32), lockOutput: lockOut };

    // status 1 = SPENT_IN_BLOCKCHAIN -> recovered
    const ok = make(JSON.stringify({ status: "OK", untrusted: false, spent_status: [1] }));
    const res = await refundSweep({ ...base, io: ok.io, signer: ok.signer });
    expect(res.alreadySpentOnChain).toBe(true);
    expect(ok.calls.filter((c) => c === "/get_outs")).toHaveLength(1);
    expect(ok.calls.filter((c) => c === "/is_key_image_spent")).toHaveLength(1);
    expect(JSON.parse(ok.bodies.find((b) => b.path === "/is_key_image_spent")!.body)).toEqual({ key_images: [ki] });

    // status 0 (unspent), status 2 (mempool only), untrusted, or failed status -> fail closed
    for (const bad of [
      JSON.stringify({ status: "OK", untrusted: false, spent_status: [0] }),
      JSON.stringify({ status: "OK", untrusted: false, spent_status: [2] }),
      JSON.stringify({ status: "OK", untrusted: true, spent_status: [1] }),
      JSON.stringify({ status: "Failed", spent_status: [1] }),
    ]) {
      const m = make(bad);
      await expect(refundSweep({ ...base, io: m.io, signer: m.signer })).rejects.toThrow();
    }
    await expect(isKeyImageSpentOnChain(ok.io, "badhex")).rejects.toThrow(/malformed/);
  });
});
