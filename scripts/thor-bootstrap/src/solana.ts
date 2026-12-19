// Minimal hand-rolled Solana legacy transaction: one SystemProgram transfer + one SPL Memo.
// This is exactly the shape bifrost's SOL scanner (sol_scanner.go txInItem) observes:
// a single System transfer to the vault plus a Memo program instruction.

import { readFileSync, statSync } from "node:fs";
import { base58, base64 } from "@scure/base";
import { ed25519 } from "@noble/curves/ed25519.js";
import { SPL_MEMO_PROGRAM_ID, SYSTEM_PROGRAM_ID } from "./constants.ts";
import { validateMemo } from "./memo.ts";

export function decodePubkey(b58: string): Uint8Array {
  let bytes: Uint8Array;
  try {
    bytes = base58.decode(b58);
  } catch {
    throw new Error(`invalid base58 Solana address: ${b58}`);
  }
  if (bytes.length !== 32) throw new Error(`Solana address ${b58} is not 32 bytes`);
  return bytes;
}

export function isOnCurve(pub: Uint8Array): boolean {
  try {
    ed25519.Point.fromBytes(pub);
    return true;
  } catch {
    return false;
  }
}

function compactU16(n: number): number[] {
  if (!Number.isInteger(n) || n < 0 || n > 0xffff) throw new Error("compact-u16 out of range");
  const out: number[] = [];
  let v = n;
  for (;;) {
    let b = v & 0x7f;
    v >>= 7;
    if (v === 0) {
      out.push(b);
      return out;
    }
    b |= 0x80;
    out.push(b);
  }
}

function u64le(v: bigint): number[] {
  if (v < 0n || v > 0xffff_ffff_ffff_ffffn) throw new Error("u64 out of range");
  const out: number[] = [];
  let x = v;
  for (let i = 0; i < 8; i++) {
    out.push(Number(x & 0xffn));
    x >>= 8n;
  }
  return out;
}

export interface TransferMemoParams {
  from: string;
  to: string;
  lamports: bigint;
  memo: string;
  recentBlockhash: string;
}

/** Serialize the legacy message. Account order: [from (signer, writable), to (writable),
 * SystemProgram (readonly), MemoProgram (readonly)]; header [1, 0, 2]. */
export function buildTransferMemoMessage(p: TransferMemoParams): Uint8Array {
  const from = decodePubkey(p.from);
  const to = decodePubkey(p.to);
  if (p.from === p.to) throw new Error("from and to must differ");
  if ([SYSTEM_PROGRAM_ID, SPL_MEMO_PROGRAM_ID].includes(p.to)) throw new Error("destination is a program id");
  if (p.lamports <= 0n) throw new Error("lamports must be positive");
  const memoBytes = validateMemo(p.memo);
  const blockhash = decodePubkey(p.recentBlockhash);
  const sys = decodePubkey(SYSTEM_PROGRAM_ID);
  const memoProg = decodePubkey(SPL_MEMO_PROGRAM_ID);

  const bytes: number[] = [];
  bytes.push(1, 0, 2); // header
  bytes.push(...compactU16(4));
  for (const k of [from, to, sys, memoProg]) bytes.push(...k);
  bytes.push(...blockhash);
  bytes.push(...compactU16(2));
  // ix 0: SystemProgram::Transfer { lamports } — data = u32 LE 2 || u64 LE lamports
  const transferData = [2, 0, 0, 0, ...u64le(p.lamports)];
  bytes.push(2, ...compactU16(2), 0, 1, ...compactU16(transferData.length), ...transferData);
  // ix 1: SPL Memo — no accounts, data = UTF-8 memo
  bytes.push(3, ...compactU16(0), ...compactU16(memoBytes.length), ...memoBytes);
  return Uint8Array.from(bytes);
}

export interface DecodedTransferMemo {
  from: string;
  to: string;
  lamports: bigint;
  memo: string;
  recentBlockhash: string;
}

/** Strict decoder for messages produced by buildTransferMemoMessage (used to self-check). */
export function decodeTransferMemoMessage(msg: Uint8Array): DecodedTransferMemo {
  let i = 0;
  const take = (n: number): Uint8Array => {
    if (i + n > msg.length) throw new Error("message truncated");
    const s = msg.slice(i, i + n);
    i += n;
    return s;
  };
  const header = take(3);
  if (header[0] !== 1 || header[1] !== 0 || header[2] !== 2) throw new Error("unexpected header");
  if (take(1)[0] !== 4) throw new Error("unexpected account count");
  const keys = [take(32), take(32), take(32), take(32)].map((k) => base58.encode(k));
  if (keys[2] !== SYSTEM_PROGRAM_ID || keys[3] !== SPL_MEMO_PROGRAM_ID) throw new Error("unexpected program ids");
  const recentBlockhash = base58.encode(take(32));
  if (take(1)[0] !== 2) throw new Error("unexpected instruction count");
  const t = take(5);
  if (t[0] !== 2 || t[1] !== 2 || t[2] !== 0 || t[3] !== 1 || t[4] !== 12) throw new Error("unexpected transfer ix");
  const td = take(12);
  if (td[0] !== 2 || td[1] !== 0 || td[2] !== 0 || td[3] !== 0) throw new Error("not a transfer");
  let lamports = 0n;
  for (let k = 11; k >= 4; k--) lamports = (lamports << 8n) | BigInt(td[k]!);
  const m = take(2);
  if (m[0] !== 3 || m[1] !== 0) throw new Error("unexpected memo ix");
  // compact-u16 memo length
  let len = 0;
  let shift = 0;
  for (;;) {
    const b = take(1)[0]!;
    len |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) break;
    shift += 7;
  }
  const memo = new TextDecoder("utf-8", { fatal: true }).decode(take(len));
  if (i !== msg.length) throw new Error("trailing bytes");
  return { from: keys[0]!, to: keys[1]!, lamports, memo, recentBlockhash };
}

export function signAndSerialize(message: Uint8Array, secretSeed32: Uint8Array): Uint8Array {
  const sig = ed25519.sign(message, secretSeed32);
  return Uint8Array.from([...compactU16(1), ...sig, ...message]);
}

export interface SolKeypair {
  publicKey: string;
  /** 32-byte ed25519 seed; zero it when done. */
  seed: Uint8Array;
}

/** Read only the public key from a Solana CLI keypair file (JSON array of 64 bytes). The
 * secret half is overwritten in memory immediately. */
export function readKeypairPublicKey(path: string): string {
  const arr = JSON.parse(readFileSync(path, "utf8")) as number[];
  try {
    if (!Array.isArray(arr) || arr.length !== 64) throw new Error(`${path} is not a 64-byte Solana keypair file`);
    return base58.encode(Uint8Array.from(arr.slice(32)));
  } finally {
    if (Array.isArray(arr)) arr.fill(0, 0, 32);
  }
}

/** Load the full keypair (execute only). Verifies seed -> pubkey consistency and file perms. */
export function readKeypair(path: string): SolKeypair {
  const st = statSync(path);
  if ((st.mode & 0o077) !== 0) {
    throw new Error(`REFUSING: keypair ${path} is group/world accessible (mode ${(st.mode & 0o777).toString(8)}); chmod 600 it`);
  }
  const arr = JSON.parse(readFileSync(path, "utf8")) as number[];
  if (!Array.isArray(arr) || arr.length !== 64 || arr.some((b) => !Number.isInteger(b) || b < 0 || b > 255)) {
    throw new Error(`${path} is not a 64-byte Solana keypair file`);
  }
  const seed = Uint8Array.from(arr.slice(0, 32));
  const pub = Uint8Array.from(arr.slice(32));
  arr.fill(0);
  const derived = ed25519.getPublicKey(seed);
  if (base58.encode(derived) !== base58.encode(pub)) {
    seed.fill(0);
    throw new Error(`${path}: secret key does not match its public key`);
  }
  return { publicKey: base58.encode(pub), seed };
}

// ---------------- JSON-RPC (execute path + optional dry-run reads) ----------------

export class SolanaRpc {
  constructor(
    readonly url: string,
    private readonly timeoutMs = 20_000,
  ) {}

  async call<T>(method: string, params: unknown[]): Promise<T> {
    const ac = new AbortController();
    const t = setTimeout(() => ac.abort(), this.timeoutMs);
    try {
      const res = await fetch(this.url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
        signal: ac.signal,
      });
      const body = (await res.json()) as { result?: T; error?: { code: number; message: string } };
      if (body.error) throw new Error(`solana rpc ${method}: ${body.error.code} ${body.error.message}`);
      return body.result as T;
    } finally {
      clearTimeout(t);
    }
  }

  async latestBlockhash(): Promise<{ blockhash: string; lastValidBlockHeight: number }> {
    const r = await this.call<{ value: { blockhash: string; lastValidBlockHeight: number } }>("getLatestBlockhash", [
      { commitment: "confirmed" },
    ]);
    return r.value;
  }

  async balance(pubkey: string): Promise<bigint> {
    const r = await this.call<{ value: number }>("getBalance", [pubkey, { commitment: "confirmed" }]);
    return BigInt(r.value);
  }

  async sendRawTransaction(tx: Uint8Array): Promise<string> {
    return this.call<string>("sendTransaction", [
      base64.encode(tx),
      { encoding: "base64", skipPreflight: false, preflightCommitment: "confirmed", maxRetries: 5 },
    ]);
  }

  async signatureStatus(sig: string): Promise<{ confirmationStatus?: string; err: unknown } | null> {
    const r = await this.call<{ value: Array<{ confirmationStatus?: string; err: unknown } | null> }>(
      "getSignatureStatuses",
      [[sig], { searchTransactionHistory: true }],
    );
    return r.value[0] ?? null;
  }
}
