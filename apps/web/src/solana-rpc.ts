// Tiny Solana JSON-RPC helper (only what the swap flow needs).

export async function rpc<T>(url: string, method: string, params: unknown[] = []): Promise<T> {
  const r = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const j = await r.json();
  if (j.error) throw new Error(`${method}: ${j.error.message}`);
  return j.result as T;
}

export async function latestBlockhash(url: string): Promise<string> {
  const res = await rpc<{ value: { blockhash: string } }>(url, "getLatestBlockhash", [{ commitment: "finalized" }]);
  return res.value.blockhash;
}

export async function balanceLamports(url: string, address: string): Promise<bigint> {
  const res = await rpc<{ value: number }>(url, "getBalance", [address, { commitment: "confirmed" }]);
  return BigInt(res.value);
}
