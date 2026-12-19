// Tiny Solana JSON-RPC helper (only what the swap flows need).

export async function rpc<T>(url: string, method: string, params: unknown[] = [], fetchImpl: typeof fetch = fetch): Promise<T> {
  const r = await fetchImpl(url, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const text = await r.text();
  if (!r.ok) {
    let detail = "";
    try {
      const parsed = JSON.parse(text) as { error?: string | { message?: string } };
      detail = typeof parsed.error === "string" ? parsed.error : (parsed.error?.message ?? "");
    } catch {
      detail = text.slice(0, 120);
    }
    throw new Error(`${method}: HTTP ${r.status}${detail ? ` (${detail})` : ""}`);
  }
  const j = JSON.parse(text);
  if (j.error) throw new Error(`${method}: ${j.error.message ?? JSON.stringify(j.error)}`);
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

export type Commitment = "processed" | "confirmed" | "finalized";

export interface AccountInfo { owner: string; lamports: number; dataBase64: string }

export async function getAccountInfo(url: string, address: string, commitment: Commitment = "confirmed"): Promise<AccountInfo | null> {
  const res = await rpc<{ value: null | { owner: string; lamports: number; data: [string, string] } }>(
    url, "getAccountInfo", [address, { encoding: "base64", commitment }]);
  if (!res.value) return null;
  if (res.value.data?.[1] !== "base64") throw new Error("getAccountInfo: expected base64 data");
  return { owner: res.value.owner, lamports: res.value.lamports, dataBase64: res.value.data[0] };
}

export async function getSlot(url: string, commitment: Commitment = "processed"): Promise<number> {
  return rpc<number>(url, "getSlot", [{ commitment }]);
}

/** Submits a fully signed wire transaction (base64). Returns the base58 signature. */
export async function sendTransaction(url: string, txBase64: string): Promise<string> {
  return rpc<string>(url, "sendTransaction", [txBase64, { encoding: "base64", preflightCommitment: "confirmed" }]);
}

export interface SigStatus { confirmationStatus: Commitment | null; err: unknown }

export async function signatureStatus(url: string, signature: string): Promise<SigStatus | null> {
  const res = await rpc<{ value: (SigStatus | null)[] }>(url, "getSignatureStatuses", [[signature], { searchTransactionHistory: true }]);
  return res.value[0] ?? null;
}
