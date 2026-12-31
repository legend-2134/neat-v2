// Helius Solana Privacy Rings (Zolana SPP) native mainnet integration.
// Zero external API key, zero prover dependency for proofless deposits:
// - Reads on-chain User Registry PDA (`regy3WAe...`) to verify registration & extract `nullifier_pubkey`
// - Computes canonical BN254 `owner_hash = Poseidon(solanaOwnerIdentity(pk), nullifier_pubkey)`
//   (verified 100/100 bit-for-bit against `helius-labs/privacy-rings` `poseidon-parity-v1.json`)
// - Builds atomic 2-instruction Solana tx:
//     1) Neat verified SBF Fee Router (`4SwB5a...EzyY`, 0.25% Treasury + 0.25% $Neat auto-burn)
//     2) Helius Privacy Ring proofless `deposit` (tag 15, 78 bytes -> `ring1Ga...XANW`)

import { PublicKey, SystemProgram, Transaction, TransactionInstruction } from "@solana/web3.js";
import { poseidon2 } from "poseidon-lite";
import { NEAT_BURN_COLLECTOR_SOL, NEAT_SBF_FEE_ROUTER_PROGRAM } from "./config";

/** Helius Solana Privacy Program (SPP) on Solana Mainnet. */
export const HELIUS_SPR_PROGRAM_ID = "ring1GaLCuJnkUMVkX2JeZLTTX17wKsV4fZmPVzXANW";
/** Helius User Registry Program on Solana Mainnet. */
export const HELIUS_USER_REGISTRY_PROGRAM_ID = "regy3WAeRXMYuMYxr5iK3Bf9Arr3PcxGxyzAddbiqDQ";
/** Helius Default Ring State Merkle Tree on Solana Mainnet. */
export const HELIUS_STATE_TREE = "777pvSGe5LaBd9nCczvE2FXEauiwtfGJ5XRpjKyniGor";
/** Helius Native SOL Interface PDA on Solana Mainnet. */
export const HELIUS_SOL_INTERFACE = "CiNmas621VuyofiDSrEPfTXHKrdZuB6jMKECyNiMpLXE";
/** User Registry PDA seed (`b"zolana/registry/v0"`). */
export const HELIUS_USER_RECORD_SEED = "zolana/registry/v0";
/** Exact on-chain `UserRecord` account byte size. */
export const HELIUS_USER_RECORD_SIZE = 100;
/** Neat Treasury wallet enforced by immutable SBF Fee Router `4SwB5a...EzyY`. */
export const NEAT_TREASURY_SOL = "2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg";
/** BN254 scalar field order — every canonical `owner_hash` must be strictly below this. */
export const BN254_SCALAR_ORDER =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
/** Helius `InstructionTag::Deposit` discriminant byte. */
export const HELIUS_IX_TAG_DEPOSIT = 15;
/** Neat SBF Fee Router `IX_SPLIT_AND_ROUTE` discriminant byte. */
export const NEAT_SBF_IX_SPLIT_AND_ROUTE = 1;
/** Minimum gross SOL deposit enforced by `neat-fee-router` (0.01 SOL). */
export const HELIUS_MIN_SHIELD_LAMPORTS = 10_000_000n;
/** Public Solana RPC fallbacks (all in CSP `connect-src`). */
export const DEFAULT_SOLANA_RPC_URLS = [
  "https://solana-rpc.publicnode.com",
  "https://api.mainnet-beta.solana.com",
] as const;

export interface HeliusUserRecord {
  owner: string;
  pda: string;
  bump: number;
  nullifierPubkey: Uint8Array;
  viewingPubkey: Uint8Array;
  mergeEncryption: number;
  ownerHash: Uint8Array;
  ownerHashHex: string;
}

export type HeliusRegistryLookupResult =
  | { registered: true; record: HeliusUserRecord }
  | { registered: false; owner: string; pda: string };

export interface HeliusShieldFeeBreakdown {
  grossLamports: bigint;
  treasuryFeeLamports: bigint;
  burnFeeLamports: bigint;
  totalFeeLamports: bigint;
  netShieldLamports: bigint;
}

function bytesToBigIntBE(bytes: Uint8Array): bigint {
  let value = 0n;
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8n) | BigInt(bytes[i]!);
  }
  return value;
}

function bigIntToBytes32BE(value: bigint): Uint8Array {
  const hex = value.toString(16).padStart(64, "0");
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function packed31(slice: Uint8Array): bigint {
  const field = new Uint8Array(32);
  field.set(slice, 32 - slice.length);
  return bytesToBigIntBE(field);
}

/**
 * Mirrors `spr_hasher::primitives::hash_bytes` (`sdk-libs/ts/src/hasher/index.ts`):
 * packs fixed-size bytes into 31-byte right-aligned BN254 fields and folds via Poseidon(2).
 */
export function heliusHashBytes(bytes: Uint8Array): bigint {
  if (bytes.length === 0) return 0n;
  let result = packed31(bytes.subarray(0, 31));
  for (let offset = 31; offset < bytes.length; offset += 31) {
    result = poseidon2([result, packed31(bytes.subarray(offset, offset + 31))]);
  }
  return result;
}

/**
 * Mirrors `spr_hasher::primitives::solana_owner_identity`:
 * `hashBytes([0x53 ('S'), ...pubkey32])`.
 */
export function heliusSolanaOwnerIdentity(ownerPubkey32: Uint8Array): bigint {
  if (ownerPubkey32.length !== 32) {
    throw new Error(`Expected 32-byte Solana pubkey, got ${ownerPubkey32.length}`);
  }
  const tagged = new Uint8Array(33);
  tagged[0] = 0x53; // 'S'
  tagged.set(ownerPubkey32, 1);
  return heliusHashBytes(tagged);
}

/**
 * Computes Helius Privacy Ring canonical `owner_hash`:
 * `Poseidon(solanaOwnerIdentity(ownerPubkey), nullifierPubkey)` as 32-byte big-endian BN254 scalar.
 */
export function computeHeliusOwnerHash(
  ownerPubkey32: Uint8Array,
  nullifierPubkey32: Uint8Array,
): Uint8Array {
  if (ownerPubkey32.length !== 32) throw new Error("ownerPubkey must be 32 bytes");
  if (nullifierPubkey32.length !== 32) throw new Error("nullifierPubkey must be 32 bytes");
  const ownerIdentity = heliusSolanaOwnerIdentity(ownerPubkey32);
  const nullifierField = bytesToBigIntBE(nullifierPubkey32);
  if (nullifierField >= BN254_SCALAR_ORDER) {
    throw new Error("nullifierPubkey outside BN254 scalar field");
  }
  const digest = poseidon2([ownerIdentity, nullifierField]);
  return bigIntToBytes32BE(digest);
}

/** Derives the canonical Helius User Registry PDA for a Solana wallet address. */
export function deriveHeliusUserRecordPda(ownerAddress: string): PublicKey {
  const owner = new PublicKey(ownerAddress.trim());
  const seedBytes = new TextEncoder().encode(HELIUS_USER_RECORD_SEED);
  const [pda] = PublicKey.findProgramAddressSync(
    [seedBytes, owner.toBytes()],
    new PublicKey(HELIUS_USER_REGISTRY_PROGRAM_ID),
  );
  return pda;
}

/** Parses and validates a 100-byte on-chain Helius `UserRecord` account buffer. */
export function parseHeliusUserRecord(
  data: Uint8Array,
  expectedOwner: string,
  pdaAddress: string,
): HeliusUserRecord {
  if (data.length !== HELIUS_USER_RECORD_SIZE) {
    throw new Error(`Invalid Helius UserRecord length: ${data.length}`);
  }
  if (data[0] !== 1) {
    throw new Error(`Invalid Helius UserRecord discriminator: ${data[0]}`);
  }
  const ownerPk = new PublicKey(data.subarray(1, 33));
  const expectedPk = new PublicKey(expectedOwner.trim());
  if (!ownerPk.equals(expectedPk)) {
    throw new Error("Helius UserRecord owner mismatch");
  }
  const bump = data[33]!;
  const nullifierPubkey = new Uint8Array(data.subarray(34, 66));
  const viewingPubkey = new Uint8Array(data.subarray(66, 99));
  const mergeEncryption = data[99]!;
  const ownerHash = computeHeliusOwnerHash(ownerPk.toBytes(), nullifierPubkey);
  return {
    owner: ownerPk.toBase58(),
    pda: pdaAddress,
    bump,
    nullifierPubkey,
    viewingPubkey,
    mergeEncryption,
    ownerHash,
    ownerHashHex: `0x${bytesToHex(ownerHash)}`,
  };
}

function decodeBase64(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function solanaRpcCall<T>(
  method: string,
  params: unknown[],
  rpcUrls: readonly string[] = DEFAULT_SOLANA_RPC_URLS,
  fetchImpl: typeof fetch = fetch,
): Promise<T> {
  let lastErr: unknown = new Error("Solana RPC unavailable");
  for (const url of rpcUrls) {
    try {
      const res = await fetchImpl(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
        cache: "no-store",
        credentials: "omit",
        signal: AbortSignal.timeout(10_000),
      });
      if (!res.ok) {
        lastErr = new Error(`RPC ${url} HTTP ${res.status}`);
        continue;
      }
      const json = (await res.json()) as { result?: T; error?: { message?: string } };
      if (json.error) {
        lastErr = new Error(json.error.message || "Solana RPC error");
        continue;
      }
      return json.result as T;
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error(String(lastErr));
}

/**
 * Checks Solana mainnet on-chain whether `ownerAddress` has registered a Helius Privacy Ring
 * `UserRecord` PDA (`regy3WAe...`). Fail-closed: never guesses an `ownerHash`.
 */
export async function lookupHeliusUserRecord(
  ownerAddress: string,
  opts?: { rpcUrls?: readonly string[]; fetchImpl?: typeof fetch },
): Promise<HeliusRegistryLookupResult> {
  const ownerPk = new PublicKey(ownerAddress.trim());
  const pda = deriveHeliusUserRecordPda(ownerPk.toBase58());
  const result = await solanaRpcCall<{
    value: { data: [string, string]; owner: string } | null;
  }>("getAccountInfo", [pda.toBase58(), { encoding: "base64" }], opts?.rpcUrls, opts?.fetchImpl);

  const info = result?.value;
  if (!info || info.owner !== HELIUS_USER_REGISTRY_PROGRAM_ID) {
    return { registered: false, owner: ownerPk.toBase58(), pda: pda.toBase58() };
  }
  const raw = decodeBase64(info.data[0]);
  const record = parseHeliusUserRecord(raw, ownerPk.toBase58(), pda.toBase58());
  return { registered: true, record };
}

/** Fetches live Native SOL balance inside Helius Privacy Rings (`CiNmas...LXE`). */
export async function fetchHeliusPoolTvlSol(opts?: {
  rpcUrls?: readonly string[];
  fetchImpl?: typeof fetch;
}): Promise<number> {
  const res = await solanaRpcCall<{ value: number }>(
    "getBalance",
    [HELIUS_SOL_INTERFACE],
    opts?.rpcUrls,
    opts?.fetchImpl,
  );
  return (res?.value ?? 0) / 1e9;
}

/** Exact integer fee split matching immutable SBF Fee Router `4SwB5a...EzyY` (25 bps + 25 bps). */
export function computeHeliusShieldSplit(grossLamports: bigint): HeliusShieldFeeBreakdown {
  if (grossLamports < HELIUS_MIN_SHIELD_LAMPORTS) {
    throw new Error("Minimum shield amount is 0.01 SOL");
  }
  const treasuryFeeLamports = (grossLamports * 25n) / 10_000n;
  const burnFeeLamports = (grossLamports * 25n) / 10_000n;
  const totalFeeLamports = treasuryFeeLamports + burnFeeLamports;
  const netShieldLamports = grossLamports - totalFeeLamports;
  return {
    grossLamports,
    treasuryFeeLamports,
    burnFeeLamports,
    totalFeeLamports,
    netShieldLamports,
  };
}

/** Builds Neat verified SBF Fee Router instruction (`4SwB5a...EzyY`, `forward_dest = payer`). */
export function buildNeatFeeRouterSelfSplitInstruction(
  payer: PublicKey,
  grossLamports: bigint,
): TransactionInstruction {
  computeHeliusShieldSplit(grossLamports);
  const data = new Uint8Array(9);
  const view = new DataView(data.buffer);
  data[0] = NEAT_SBF_IX_SPLIT_AND_ROUTE;
  view.setBigUint64(1, grossLamports, true);
  return new TransactionInstruction({
    programId: new PublicKey(NEAT_SBF_FEE_ROUTER_PROGRAM),
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: new PublicKey(NEAT_TREASURY_SOL), isSigner: false, isWritable: true },
      { pubkey: new PublicKey(NEAT_BURN_COLLECTOR_SOL), isSigner: false, isWritable: true },
      { pubkey: payer, isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: data as unknown as Buffer,
  });
}

/**
 * Builds the exact 78-byte Helius Privacy Rings proofless Native SOL `deposit` instruction
 * (`InstructionTag::Deposit = 15`, `ring1GaLCuJnkUMVkX2JeZLTTX17wKsV4fZmPVzXANW`).
 */
export function buildHeliusSolDepositInstruction(params: {
  depositor: PublicKey;
  recipientPubkey: PublicKey;
  ownerHash: Uint8Array;
  amountLamports: bigint;
}): TransactionInstruction {
  if (params.ownerHash.length !== 32) {
    throw new Error("ownerHash must be 32 bytes");
  }
  if (bytesToBigIntBE(params.ownerHash) >= BN254_SCALAR_ORDER) {
    throw new Error("ownerHash outside BN254 scalar field");
  }
  if (params.amountLamports <= 0n) {
    throw new Error("Deposit amount must be positive");
  }

  const data = new Uint8Array(78);
  const view = new DataView(data.buffer);
  let off = 0;
  data[off++] = HELIUS_IX_TAG_DEPOSIT; // 15
  data[off++] = 1; // assets.len
  data[off++] = 0; // DepositAssetKind::Sol
  data[off++] = 1; // deposits.len
  data[off++] = 0; // asset_index = 0
  data.set(params.recipientPubkey.toBytes(), off);
  off += 32; // view_tag = recipient Solana pubkey
  data.set(params.ownerHash, off);
  off += 32; // owner = canonical BN254 owner_hash
  view.setBigUint64(off, params.amountLamports, true);
  off += 8;
  data[off++] = 0; // memo = None

  const spp = new PublicKey(HELIUS_SPR_PROGRAM_ID);
  return new TransactionInstruction({
    programId: spp,
    keys: [
      { pubkey: new PublicKey(HELIUS_STATE_TREE), isSigner: false, isWritable: true },
      { pubkey: params.depositor, isSigner: true, isWritable: true },
      { pubkey: spp, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: new PublicKey(HELIUS_SOL_INTERFACE), isSigner: false, isWritable: true },
    ],
    data: data as unknown as Buffer,
  });
}

/**
 * Builds ONE atomic Solana transaction:
 *   Ix 1: Neat verified SBF Fee Router (0.25% Treasury + 0.25% $Neat auto-burn)
 *   Ix 2: Helius Privacy Ring proofless SOL deposit (99.50% net -> recipient's shielded balance)
 */
export function buildAtomicNeatHeliusShieldTx(params: {
  payer: PublicKey;
  recipientPubkey: PublicKey;
  ownerHash: Uint8Array;
  grossLamports: bigint;
  recentBlockhash: string;
}): { tx: Transaction; split: HeliusShieldFeeBreakdown } {
  const split = computeHeliusShieldSplit(params.grossLamports);
  const feeIx = buildNeatFeeRouterSelfSplitInstruction(params.payer, params.grossLamports);
  const depIx = buildHeliusSolDepositInstruction({
    depositor: params.payer,
    recipientPubkey: params.recipientPubkey,
    ownerHash: params.ownerHash,
    amountLamports: split.netShieldLamports,
  });
  const tx = new Transaction();
  tx.feePayer = params.payer;
  tx.recentBlockhash = params.recentBlockhash;
  tx.add(feeIx, depIx);
  return { tx, split };
}

/** Fetches a fresh Solana mainnet blockhash for atomic shield signing. */
export async function fetchSolanaLatestBlockhash(opts?: {
  rpcUrls?: readonly string[];
  fetchImpl?: typeof fetch;
}): Promise<string> {
  const res = await solanaRpcCall<{ value: { blockhash: string } }>(
    "getLatestBlockhash",
    [{ commitment: "confirmed" }],
    opts?.rpcUrls,
    opts?.fetchImpl,
  );
  if (!res?.value?.blockhash) throw new Error("Failed to fetch Solana blockhash");
  return res.value.blockhash;
}
