// Bit-for-bit Track B (`NeatExitRouter.sol`, `ShieldForwarderFactory.sol`) EIP-712 / EIP-3009 / ABI
// and Track C (`crates/neat-rofl/src/crypto.rs`) ephemeral X25519 + HKDF-SHA256 + AES-256-GCM sealing.
//
// Cross-verified in Vitest against:
//   - `contracts/evm/test/vectors/exit_intent_v2.json`
//   - `crates/neat-rofl/tests/vectors/x25519_seal_v2.json`

import { gcm } from "@noble/ciphers/aes.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import {
  AbiCoder,
  SigningKey,
  concat,
  getAddress,
  getBytes,
  getCreate2Address,
  hexlify,
  keccak256,
  toUtf8Bytes,
  type Wallet,
} from "ethers";
import { base58Decode, base64ToBytes, bytesToBase64 } from "../base58";
import { ZERO_MAYAN_REFERRER } from "./config";

const abi = AbiCoder.defaultAbiCoder();

export const SEALED_ENVELOPE_VERSION = 1;
export const SEALED_OVERHEAD_BYTES = 1 + 32 + 12 + 16;
export const MAX_SEALED_PAYLOAD_BYTES = 16384;
const HKDF_SEAL_SALT = toUtf8Bytes("neat-rofl-x25519-v2");

const EIP712_DOMAIN_TYPEHASH = keccak256(
  toUtf8Bytes("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
);
const NEAT_EXIT_ROUTER_NAME_HASH = keccak256(toUtf8Bytes("NeatExitRouter"));
const NEAT_EXIT_ROUTER_VERSION_HASH = keccak256(toUtf8Bytes("2"));
const EXIT_INTENT_TYPEHASH = keccak256(
  toUtf8Bytes("ExitIntent(address exitEOA,uint256 usdcAmount,bytes32 exitParamsHash)"),
);
const TRANSFER_WITH_AUTH_TYPEHASH = keccak256(
  toUtf8Bytes(
    "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)",
  ),
);

const EXECUTE_WITH_AUTH_SELECTOR = keccak256(
  toUtf8Bytes(
    "executeWithAuth(address,uint256,(bytes32,address,uint16,uint64,uint64,uint256,uint64,bytes32),(uint256,uint256,bytes32,uint8,bytes32,bytes32),bytes)",
  ),
).slice(0, 10);

const PREDICT_ADDRESS_SELECTOR = keccak256(
  toUtf8Bytes("predictAddress((bytes32,bytes32[3],bytes32,address,uint64,uint256))"),
).slice(0, 10);

const EMERGENCY_REFUND_SELECTOR = keccak256(
  toUtf8Bytes("emergencyRefund((bytes32,bytes32[3],bytes32,address,uint64,uint256))"),
).slice(0, 10);

export interface TrackBExitParams {
  destSolanaWallet: string; // bytes32 hex (32-byte raw Solana pubkey)
  exitRecoveryEoa: string; // 20-byte EVM address
  maxSlippageBps: number; // uint16 <= 1000
  notBefore: number; // uint64
  auctionDuration: number; // uint64 (60..3600)
  maxKeeperTipUsdc: bigint; // uint256
  gasDropSol: bigint; // uint64 (1e8 normalized SOL)
  salt: string; // bytes32 hex
}

export interface TrackBEip3009Auth {
  validAfter: number; // uint256
  validBefore: number; // uint256
  nonce: string; // bytes32 hex
  v: number; // uint8 (27 or 28)
  r: string; // bytes32 hex
  s: string; // bytes32 hex
}

export interface TrackBShieldParams {
  npk: string; // bytes32 hex
  encryptedBundle: [string, string, string]; // bytes32[3]
  shieldKey: string; // bytes32 hex
  recoveryAddr: string; // 20-byte EVM address
  refundAfter: number; // uint64
  maxKeeperTipUsdc: bigint; // uint256
}

/** Exact JSON wire shape expected by `crates/neat-rofl/src/crypto.rs::RoflJobPayload`. */
export interface RoflJobPayloadWire {
  job_id: string;
  chain_id: number;
  token: string;
  tree_number: number;
  scan_window_start: number;
  scan_window_end: number;
  created_at_unix: number;
  target_dwell_unix: number;
  exit_jitter_secs: number;
  tranche_usdc: number;
  exit_eoa: string;
  unshield_to_origin_addr: string;
  spending_key_scalar_dec: string;
  public_key_x_dec: string;
  public_key_y_dec: string;
  nullifying_key_dec: string;
  npk_dec: string;
  random_in_dec: string;
  random_change_dec: string;
  eip3009_auth: {
    from: string;
    to: string;
    value: number;
    valid_after: number;
    valid_before: number;
    nonce: string;
    v: number;
    r: string;
    s: string;
  };
  exit_intent_sig: string;
  exit_params: {
    wallet_b_solana: string;
    min_out_lamports: number;
    keeper_tip_usdc: number;
    deadline_unix: number;
    mayan_referrer: string;
    exit_router_contract: string;
  };
  shield_forwarder?: {
    factory_addr: string;
    predicted_forwarder: string;
    npk: string;
    encrypted_bundle: [string, string, string];
    shield_key: string;
    recovery_addr: string;
    refund_after: number;
    max_keeper_tip_usdc: number;
  };
  track_b_exit?: {
    dest_solana_wallet: string;
    exit_recovery_eoa: string;
    max_slippage_bps: number;
    not_before: number;
    auction_duration: number;
    max_keeper_tip_usdc: number;
    gas_drop_sol: number;
    salt: string;
  };
  /** Legacy pre-signed extra chained exit legs (224B/leg). */
  split_legs_b64?: string;
  /** 32-byte HKDF seed (`0x...`) for enclave-derived per-leg exitEOAs & EIP-3009/EIP-712 (up to 100 wallets). */
  split_seed_hex?: string;
  /** Ultra-compact 44-byte/leg base64 payload supporting up to 100 destination wallets inside 16 KiB. */
  compact_legs_b64?: string;
  /** One-time Solana deposit address resolved on-chain by the enclave for 0-hop + 1-hop KYT screening. */
  solana_deposit_address?: string;
  /** Connected Solana source wallet (Wallet Connect mode) screened inside the enclave before shielding. */
  solana_source_wallet?: string;
}

export const MAX_SPLIT_LEGS = 100;
export const COMPACT_SEEDED_LEG_BYTES = 44;
export const COMPACT_SPLIT_LEG_BYTES = 224;

export interface CompactSeededLegInput {
  destSolanaWalletHex: string; // bytes32 hex
  trancheUsdc: bigint;
  deltaDelaySecs: number; // u16 cumulative delay after previous leg
  exitJitterSecs: number; // u16 in [120, 900]
}

/** Packs up to 99 extra destination wallets (100 total) into 44-byte/leg standard base64 matching Rust `encode_compact_seeded_legs_b64`. */
export function encodeCompactSeededLegsBase64(legs: readonly CompactSeededLegInput[]): string {
  if (legs.length >= MAX_SPLIT_LEGS) {
    throw new Error(`Maximum ${MAX_SPLIT_LEGS} destination wallets supported per job`);
  }
  const raw = new Uint8Array(legs.length * COMPACT_SEEDED_LEG_BYTES);
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  for (let i = 0; i < legs.length; i++) {
    const leg = legs[i];
    const base = i * COMPACT_SEEDED_LEG_BYTES;
    const dest = getBytes(leg.destSolanaWalletHex);
    if (dest.length !== 32) throw new Error("destSolanaWallet must be 32 bytes");
    const delta = Math.max(0, Math.min(65_535, Math.floor(leg.deltaDelaySecs)));
    const jitter = Math.max(120, Math.min(900, Math.floor(leg.exitJitterSecs)));
    raw.set(dest, base);
    writeBigUint64BE(raw, base + 32, leg.trancheUsdc);
    view.setUint16(base + 40, delta, false);
    view.setUint16(base + 42, jitter, false);
  }
  return bytesToBase64(raw);
}

/** Decodes `compact_legs_b64` back into structured 44-byte legs. */
export function decodeCompactSeededLegsBase64(b64: string): CompactSeededLegInput[] {
  const raw = base64ToBytes(b64.trim());
  if (raw.length === 0) return [];
  if (raw.length % COMPACT_SEEDED_LEG_BYTES !== 0) {
    throw new Error("Invalid compact seeded legs length");
  }
  const count = raw.length / COMPACT_SEEDED_LEG_BYTES;
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const out: CompactSeededLegInput[] = [];
  for (let i = 0; i < count; i++) {
    const base = i * COMPACT_SEEDED_LEG_BYTES;
    out.push({
      destSolanaWalletHex: hexlify(raw.slice(base, base + 32)),
      trancheUsdc: view.getBigUint64(base + 32, false),
      deltaDelaySecs: view.getUint16(base + 40, false),
      exitJitterSecs: view.getUint16(base + 42, false),
    });
  }
  return out;
}

export interface CompactSplitLegInput {
  destSolanaWalletHex: string; // bytes32 hex
  trancheUsdc: bigint;
  minOutLamports: bigint;
  notBefore: number;
  exitJitterSecs: number;
  exitEoaAddress: string; // 20-byte EVM address
  randomChange: bigint; // 128-bit positive bigint
  eip3009RHex: string; // bytes32
  eip3009SHex: string; // bytes32
  eip3009V: number;
  exitIntentSigHex: string; // 65-byte sig hex
}

/**
 * Secret-keyed EIP-3009 authorization nonce for split leg `legIndex` derived via HKDF-SHA256
 * from `splitSeedHex` (matches Rust `derive_split_leg_auth_nonce` bit-for-bit).
 * Knowing `jobIdHex` alone cannot recompute any on-chain nonce.
 */
export function deriveSplitLegAuthNonce(
  splitSeedHex: string,
  jobIdHex: string,
  legIndex: number,
): string {
  if (!Number.isInteger(legIndex) || legIndex < 0) {
    throw new Error("legIndex must be a non-negative integer");
  }
  const seedBytes = getBytes(splitSeedHex);
  if (seedBytes.length !== 32 || seedBytes.every((b) => b === 0)) {
    throw new Error("splitSeedHex must be a non-zero 32-byte secret");
  }
  const info = `auth-nonce-v26:${jobIdHex.toLowerCase()}:${legIndex}`;
  const derived = hkdf(
    sha256,
    seedBytes,
    toUtf8Bytes("neat-v2-compact-split-v1"),
    toUtf8Bytes(info),
    32,
  );
  return hexlify(derived);
}

/**
 * Secret-keyed EIP-712 `ExitIntent` salt for split leg `legIndex` derived via HKDF-SHA256
 * from `splitSeedHex` (matches Rust `derive_split_leg_intent_salt` bit-for-bit).
 */
export function deriveSplitLegIntentSalt(
  splitSeedHex: string,
  jobIdHex: string,
  legIndex: number,
): string {
  if (!Number.isInteger(legIndex) || legIndex < 0) {
    throw new Error("legIndex must be a non-negative integer");
  }
  const seedBytes = getBytes(splitSeedHex);
  if (seedBytes.length !== 32 || seedBytes.every((b) => b === 0)) {
    throw new Error("splitSeedHex must be a non-zero 32-byte secret");
  }
  const info = `intent-salt-v26:${jobIdHex.toLowerCase()}:${legIndex}`;
  const derived = hkdf(
    sha256,
    seedBytes,
    toUtf8Bytes("neat-v2-compact-split-v1"),
    toUtf8Bytes(info),
    32,
  );
  return hexlify(derived);
}

function writeBigUint64BE(buf: Uint8Array, offset: number, val: bigint): void {
  if (val < 0n || val > 0xffff_ffff_ffff_ffffn) {
    throw new Error("u64 out of range in compact split leg");
  }
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  view.setBigUint64(offset, val, false);
}

function writeBigUint128BE(buf: Uint8Array, offset: number, val: bigint): void {
  if (val < 0n || val >= 1n << 128n) {
    throw new Error("u128 out of range in compact split leg");
  }
  const hi = val >> 64n;
  const lo = val & 0xffff_ffff_ffff_ffffn;
  writeBigUint64BE(buf, offset, hi);
  writeBigUint64BE(buf, offset + 8, lo);
}

/** Packs extra split legs (`1..N-1`) into compact 224-byte/leg standard base64 matching Rust `encode_split_legs_b64`. */
export function encodeSplitLegsBase64(legs: readonly CompactSplitLegInput[]): string {
  if (legs.length >= MAX_SPLIT_LEGS) {
    throw new Error(`Maximum ${MAX_SPLIT_LEGS} destination wallets supported per job`);
  }
  const raw = new Uint8Array(legs.length * COMPACT_SPLIT_LEG_BYTES);
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  for (let i = 0; i < legs.length; i++) {
    const leg = legs[i];
    const base = i * COMPACT_SPLIT_LEG_BYTES;
    const dest = getBytes(leg.destSolanaWalletHex);
    const eoa = getBytes(getAddress(leg.exitEoaAddress));
    const r = getBytes(leg.eip3009RHex);
    const s = getBytes(leg.eip3009SHex);
    const sig = getBytes(leg.exitIntentSigHex);
    if (dest.length !== 32) throw new Error("destSolanaWallet must be 32 bytes");
    if (eoa.length !== 20) throw new Error("exitEoa must be 20 bytes");
    if (r.length !== 32 || s.length !== 32) throw new Error("EIP-3009 r/s must be 32 bytes");
    if (sig.length !== 65) throw new Error("exitIntentSig must be 65 bytes");

    raw.set(dest, base);
    writeBigUint64BE(raw, base + 32, leg.trancheUsdc);
    writeBigUint64BE(raw, base + 40, leg.minOutLamports);
    writeBigUint64BE(raw, base + 48, BigInt(leg.notBefore));
    view.setUint16(base + 56, leg.exitJitterSecs, false);
    raw.set(eoa, base + 58);
    writeBigUint128BE(raw, base + 78, leg.randomChange);
    raw.set(r, base + 94);
    raw.set(s, base + 126);
    raw[base + 158] = leg.eip3009V & 0xff;
    raw.set(sig, base + 159);
  }
  return bytesToBase64(raw);
}

/** Decodes `split_legs_b64` back into structured split legs (for round-trip tests & auditing). */
export function decodeSplitLegsBase64(b64: string): CompactSplitLegInput[] {
  const raw = base64ToBytes(b64.trim());
  if (raw.length === 0) return [];
  if (raw.length % COMPACT_SPLIT_LEG_BYTES !== 0) {
    throw new Error("Invalid compact split legs length");
  }
  const count = raw.length / COMPACT_SPLIT_LEG_BYTES;
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const out: CompactSplitLegInput[] = [];
  for (let i = 0; i < count; i++) {
    const base = i * COMPACT_SPLIT_LEG_BYTES;
    const hi = view.getBigUint64(base + 78, false);
    const lo = view.getBigUint64(base + 86, false);
    out.push({
      destSolanaWalletHex: hexlify(raw.slice(base, base + 32)),
      trancheUsdc: view.getBigUint64(base + 32, false),
      minOutLamports: view.getBigUint64(base + 40, false),
      notBefore: Number(view.getBigUint64(base + 48, false)),
      exitJitterSecs: view.getUint16(base + 56, false),
      exitEoaAddress: getAddress(hexlify(raw.slice(base + 58, base + 78))),
      randomChange: (hi << 64n) | lo,
      eip3009RHex: hexlify(raw.slice(base + 94, base + 126)),
      eip3009SHex: hexlify(raw.slice(base + 126, base + 158)),
      eip3009V: raw[base + 158],
      exitIntentSigHex: hexlify(raw.slice(base + 159, base + 224)),
    });
  }
  return out;
}

/** Converts a Solana base58 public key into 32-byte `0x...` hex (`bytes32`). */
export function solanaPubkeyToBytes32Hex(base58Addr: string): string {
  const raw = base58Decode(base58Addr.trim());
  if (raw.length !== 32) {
    throw new Error(`Invalid Solana public key byte length: ${raw.length}`);
  }
  return hexlify(raw);
}

/** Exact match to `NeatExitRouter.DOMAIN_SEPARATOR()`. */
export function computeNeatExitDomainSeparator(
  chainId: number,
  verifyingContract: string,
): string {
  return keccak256(
    abi.encode(
      ["bytes32", "bytes32", "bytes32", "uint256", "address"],
      [
        EIP712_DOMAIN_TYPEHASH,
        NEAT_EXIT_ROUTER_NAME_HASH,
        NEAT_EXIT_ROUTER_VERSION_HASH,
        BigInt(chainId),
        getAddress(verifyingContract),
      ],
    ),
  );
}

/** Exact match to `NeatExitRouter.hashExitParams(ExitParams)`. */
export function hashExitParams(p: TrackBExitParams): string {
  return keccak256(
    abi.encode(
      [
        "tuple(bytes32 destSolanaWallet, address exitRecoveryEOA, uint16 maxSlippageBps, uint64 notBefore, uint64 auctionDuration, uint256 maxKeeperTipUsdc, uint64 gasDropSol, bytes32 salt)",
      ],
      [
        [
          p.destSolanaWallet,
          getAddress(p.exitRecoveryEoa),
          p.maxSlippageBps,
          BigInt(p.notBefore),
          BigInt(p.auctionDuration),
          p.maxKeeperTipUsdc,
          p.gasDropSol,
          p.salt,
        ],
      ],
    ),
  );
}

/** Exact match to `NeatExitRouter.hashExitIntent(exitEOA, usdcAmount, exitParamsHash)`. */
export function hashExitIntent(
  chainId: number,
  verifyingContract: string,
  exitEoa: string,
  usdcAmount: bigint,
  exitParamsHash: string,
): string {
  const structHash = keccak256(
    abi.encode(
      ["bytes32", "address", "uint256", "bytes32"],
      [EXIT_INTENT_TYPEHASH, getAddress(exitEoa), usdcAmount, exitParamsHash],
    ),
  );
  const domainSep = computeNeatExitDomainSeparator(chainId, verifyingContract);
  return keccak256(concat(["0x1901", domainSep, structHash]));
}

/** Signs `ExitIntent` with `exitEoa` (enforcing EIP-2 low-S) returning 65-byte `0x{r}{s}{v}` hex. */
export function signExitIntent(
  exitEoaWallet: Wallet,
  chainId: number,
  verifyingContract: string,
  usdcAmount: bigint,
  p: TrackBExitParams,
): { exitParamsHash: string; digest: string; signatureHex: string } {
  const exitParamsHash = hashExitParams(p);
  const digest = hashExitIntent(
    chainId,
    verifyingContract,
    exitEoaWallet.address,
    usdcAmount,
    exitParamsHash,
  );
  const sk = new SigningKey(exitEoaWallet.privateKey);
  const sig = sk.sign(digest);
  const vHex = sig.v.toString(16).padStart(2, "0");
  const signatureHex = `0x${sig.r.slice(2)}${sig.s.slice(2)}${vHex}`;
  return { exitParamsHash, digest, signatureHex };
}

/** Exact match to `abi.encodeCall(NeatExitRouter.executeWithAuth, (...))`. */
export function encodeExecuteWithAuthCalldata(
  exitEoa: string,
  usdcAmount: bigint,
  p: TrackBExitParams,
  auth: TrackBEip3009Auth,
  intentSigHex: string,
): string {
  const sigBytes = getBytes(intentSigHex);
  if (sigBytes.length !== 65) {
    throw new Error(`Invalid ExitIntent signature length: ${sigBytes.length}`);
  }
  const encodedArgs = abi.encode(
    [
      "address",
      "uint256",
      "tuple(bytes32,address,uint16,uint64,uint64,uint256,uint64,bytes32)",
      "tuple(uint256,uint256,bytes32,uint8,bytes32,bytes32)",
      "bytes",
    ],
    [
      getAddress(exitEoa),
      usdcAmount,
      [
        p.destSolanaWallet,
        getAddress(p.exitRecoveryEoa),
        p.maxSlippageBps,
        BigInt(p.notBefore),
        BigInt(p.auctionDuration),
        p.maxKeeperTipUsdc,
        p.gasDropSol,
        p.salt,
      ],
      [
        BigInt(auth.validAfter),
        BigInt(auth.validBefore),
        auth.nonce,
        auth.v,
        auth.r,
        auth.s,
      ],
      intentSigHex,
    ],
  );
  return `${EXECUTE_WITH_AUTH_SELECTOR}${encodedArgs.slice(2)}`;
}

/** Computes Native USDC EIP-712 `DOMAIN_SEPARATOR()` (`name = "USD Coin"`, `version = "2"`). */
export function computeUsdcDomainSeparator(
  chainId: number,
  usdcAddress: string,
  domainName = "USD Coin",
  domainVersion = "2",
): string {
  return keccak256(
    abi.encode(
      ["bytes32", "bytes32", "bytes32", "uint256", "address"],
      [
        EIP712_DOMAIN_TYPEHASH,
        keccak256(toUtf8Bytes(domainName)),
        keccak256(toUtf8Bytes(domainVersion)),
        BigInt(chainId),
        getAddress(usdcAddress),
      ],
    ),
  );
}

/** Pre-signs Native USDC EIP-3009 `TransferWithAuthorization` from `exitEoa` to `NeatExitRouter`. */
export function signUsdcTransferWithAuthorization(params: {
  exitEoaWallet: Wallet;
  chainId: number;
  usdcAddress: string;
  toRouterAddress: string;
  valueUsdc: bigint;
  validAfter: number;
  validBefore: number;
  nonceHex: string;
  domainName?: string;
  domainVersion?: string;
}): TrackBEip3009Auth & { digest: string } {
  const from = getAddress(params.exitEoaWallet.address);
  const to = getAddress(params.toRouterAddress);
  const structHash = keccak256(
    abi.encode(
      ["bytes32", "address", "address", "uint256", "uint256", "uint256", "bytes32"],
      [
        TRANSFER_WITH_AUTH_TYPEHASH,
        from,
        to,
        params.valueUsdc,
        BigInt(params.validAfter),
        BigInt(params.validBefore),
        params.nonceHex,
      ],
    ),
  );
  const domainSep = computeUsdcDomainSeparator(
    params.chainId,
    params.usdcAddress,
    params.domainName ?? "USD Coin",
    params.domainVersion ?? "2",
  );
  const digest = keccak256(concat(["0x1901", domainSep, structHash]));
  const sk = new SigningKey(params.exitEoaWallet.privateKey);
  const sig = sk.sign(digest);
  return {
    validAfter: params.validAfter,
    validBefore: params.validBefore,
    nonce: params.nonceHex,
    v: sig.v,
    r: sig.r,
    s: sig.s,
    digest,
  };
}

/** ABI-encodes `ShieldForwarderFactory.ShieldParams` (8 static 32-byte words). */
export function abiEncodeShieldParams(p: TrackBShieldParams): string {
  return abi.encode(
    ["tuple(bytes32,bytes32[3],bytes32,address,uint64,uint256)"],
    [
      [
        p.npk,
        p.encryptedBundle,
        p.shieldKey,
        getAddress(p.recoveryAddr),
        BigInt(p.refundAfter),
        p.maxKeeperTipUsdc,
      ],
    ],
  );
}

/** Exact match to `ShieldForwarderFactory.computeSalt(ShieldParams)`. */
export function computeShieldSalt(p: TrackBShieldParams): string {
  return keccak256(abiEncodeShieldParams(p));
}

/** Local EIP-1014 CREATE2 prediction matching `ShieldForwarderFactory.predictAddress(p)`. */
export function predictShieldForwarderLocal(
  factoryAddress: string,
  initCodeHash: string,
  p: TrackBShieldParams,
): string {
  return getCreate2Address(getAddress(factoryAddress), computeShieldSalt(p), initCodeHash);
}

export function encodePredictShieldForwarderCalldata(p: TrackBShieldParams): string {
  return `${PREDICT_ADDRESS_SELECTOR}${abiEncodeShieldParams(p).slice(2)}`;
}

export function encodeEmergencyRefundCalldata(p: TrackBShieldParams): string {
  return `${EMERGENCY_REFUND_SELECTOR}${abiEncodeShieldParams(p).slice(2)}`;
}

// --- Ephemeral X25519 + HKDF-SHA256 + AES-256-GCM Job Sealing (Bit-for-Bit Rust Match) ---

export interface DeterministicSealOutput {
  sealed: Uint8Array;
  ephemeralPubkey: Uint8Array;
  aeadKey: Uint8Array;
}

function deriveSealAeadKey(
  sharedSecret: Uint8Array,
  ephPub: Uint8Array,
  rxPub: Uint8Array,
): Uint8Array {
  const info = new Uint8Array(64);
  info.set(ephPub, 0);
  info.set(rxPub, 32);
  return hkdf(sha256, sharedSecret, HKDF_SEAL_SALT, info, 32);
}

/**
 * Deterministic seal matching `crates/neat-rofl/src/crypto.rs::seal_bytes_deterministic`.
 * Strictly for cross-language test vector verification — production callers MUST use `sealRoflJobPayload`.
 */
export function sealBytesDeterministic(
  enclavePubkeyBytes: Uint8Array,
  ephSecretBytes: Uint8Array,
  nonceBytes: Uint8Array,
  jobIdBytes: Uint8Array,
  plaintext: Uint8Array,
): DeterministicSealOutput {
  if (enclavePubkeyBytes.length !== 32) throw new Error("enclavePubkey must be 32 bytes");
  if (ephSecretBytes.length !== 32) throw new Error("ephSecret must be 32 bytes");
  if (nonceBytes.length !== 12) throw new Error("nonce must be 12 bytes");
  if (jobIdBytes.length !== 32) throw new Error("jobId must be 32 bytes");

  const ephPub = x25519.getPublicKey(ephSecretBytes);
  const shared = x25519.getSharedSecret(ephSecretBytes, enclavePubkeyBytes);
  const aeadKey = deriveSealAeadKey(shared, ephPub, enclavePubkeyBytes);

  const cipher = gcm(aeadKey, nonceBytes, jobIdBytes);
  const ct = cipher.encrypt(plaintext);

  const sealed = new Uint8Array(1 + 32 + 12 + ct.length);
  sealed[0] = SEALED_ENVELOPE_VERSION;
  sealed.set(ephPub, 1);
  sealed.set(nonceBytes, 33);
  sealed.set(ct, 45);

  if (sealed.length > MAX_SEALED_PAYLOAD_BYTES) {
    throw new Error(`Sealed payload ${sealed.length} exceeds ${MAX_SEALED_PAYLOAD_BYTES}-byte NeatJobQueue cap`);
  }
  return { sealed, ephemeralPubkey: ephPub, aeadKey };
}

/**
 * Seals a `RoflJobPayloadWire` client-side to the enclave's Oasis Sapphire X25519 pubkey using OS CSPRNG.
 * Enforces zero Mayan referrer (`0x0000...0000`) and `<= 4096`-byte ciphertext limit.
 */
export function sealRoflJobPayload(
  enclavePubkeyHex: string,
  jobIdHex: string,
  payload: RoflJobPayloadWire,
): Uint8Array {
  if (payload.exit_params.mayan_referrer.toLowerCase() !== ZERO_MAYAN_REFERRER) {
    throw new Error("Hard invariant violation: Leg 2 Mayan referrer must be 0x0");
  }
  const enclavePub = getBytes(enclavePubkeyHex);
  const jobId = getBytes(jobIdHex);
  const plaintext = toUtf8Bytes(JSON.stringify(payload));
  const ephSecret = new Uint8Array(32);
  const nonce = new Uint8Array(12);
  crypto.getRandomValues(ephSecret);
  crypto.getRandomValues(nonce);

  try {
    const out = sealBytesDeterministic(enclavePub, ephSecret, nonce, jobId, plaintext);
    out.aeadKey.fill(0);
    return out.sealed;
  } finally {
    ephSecret.fill(0);
    nonce.fill(0);
    plaintext.fill(0);
  }
}

/** Opens a sealed payload (used in cross-language roundtrip tests). */
export function openBytesWithSecret(
  enclaveSecretBytes: Uint8Array,
  jobIdBytes: Uint8Array,
  sealed: Uint8Array,
): Uint8Array {
  if (sealed.length < SEALED_OVERHEAD_BYTES || sealed.length > MAX_SEALED_PAYLOAD_BYTES) {
    throw new Error("Invalid sealed payload length");
  }
  if (sealed[0] !== SEALED_ENVELOPE_VERSION) {
    throw new Error(`Unsupported envelope version: ${sealed[0]}`);
  }
  const ephPub = sealed.slice(1, 33);
  const nonce = sealed.slice(33, 45);
  const ct = sealed.slice(45);
  const rxPub = x25519.getPublicKey(enclaveSecretBytes);
  const shared = x25519.getSharedSecret(enclaveSecretBytes, ephPub);
  const aeadKey = deriveSealAeadKey(shared, ephPub, rxPub);
  try {
    return gcm(aeadKey, nonce, jobIdBytes).decrypt(ct);
  } finally {
    aeadKey.fill(0);
  }
}
