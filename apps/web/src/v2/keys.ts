// Deterministic single-signature key derivation for Neat v2 1-Click Private Transfers.
//
// A single Phantom/Solflare `signMessage` signature derives isolated keysets via HKDF-SHA256:
//   1. Railgun 0zk spending/nullifying note key material (BN254 / BabyJubJub scalar-clamped)
//   2. Per-transfer `exitEOA` (strictly 0 ETH; signs EIP-3009 + EIP-712 ExitIntent)
//   3. Isolated `exitRecoveryEOA` (Mayan SWIFT refundAddress — STRICTLY !== exitEOA)
//   4. Isolated `unshieldToOriginAddr` (ShieldForwarder 24h recovery & PPOI abort — STRICTLY !== exitEOA)
//
// Zero 12-word seed wall on the happy path; keys are deterministically recoverable anytime
// by re-signing the exact canonical domain message with the same Solana Wallet A.

import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { Wallet, getBytes, hexlify, toUtf8Bytes } from "ethers";
import { poseidon2, poseidon3 } from "poseidon-lite";
import { base58Encode } from "../base58";
import { signMessage, type StdAccount, type StdWallet } from "../wallet";

export const V2_KEY_DERIVATION_MESSAGE =
  "Neat v2 Deterministic Privacy Keys\nDomain: neat.cash\nVersion: 2";

const HKDF_SALT = toUtf8Bytes("neat-v2-master-kdf-v1");
/** BabyJubJub prime-order subgroup order `l`. */
const BJJ_SUBGROUP_ORDER =
  2736030358979909402780800718157159386076813972158567259200215660948447373041n;
/** BN254 scalar field prime `r`. */
const BN254_FR_ORDER =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
/** BabyJubJub twisted Edwards curve coefficients and subgroup generator BASE8 (circomlib exact). */
const BJJ_A = 168700n;
const BJJ_D = 168696n;
const BJJ_BASE8_X =
  5299619240641551281634865583518297030282874472190772894086521144482721001553n;
const BJJ_BASE8_Y =
  16950150798460657717958625567821834550301663161624707787222815936182638968203n;

function modP(a: bigint): bigint {
  const r = a % BN254_FR_ORDER;
  return r >= 0n ? r : r + BN254_FR_ORDER;
}

function modInv(a: bigint): bigint {
  let t = 0n;
  let newT = 1n;
  let r = BN254_FR_ORDER;
  let newR = modP(a);
  if (newR === 0n) throw new Error("Division by zero in BN254 Fr");
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  return modP(t);
}

function bjjAdd(
  p1: readonly [bigint, bigint],
  p2: readonly [bigint, bigint],
): [bigint, bigint] {
  const [x1, y1] = p1;
  const [x2, y2] = p2;
  const x1y2 = modP(x1 * y2);
  const y1x2 = modP(y1 * x2);
  const y1y2 = modP(y1 * y2);
  const x1x2 = modP(x1 * x2);
  const dx = modP(modP(BJJ_D * x1x2) * y1y2);
  const x3 = modP(modP(x1y2 + y1x2) * modInv(1n + dx));
  const y3 = modP(modP(y1y2 - modP(BJJ_A * x1x2)) * modInv(1n - dx));
  return [x3, y3];
}

/** Exact BabyJubJub scalar multiplication `scalar * BASE8` matching `crates/neat-coprover/src/bjj.rs`. */
export function bjjMulBase8(scalar: bigint): [bigint, bigint] {
  let acc: [bigint, bigint] = [0n, 1n];
  let cur: [bigint, bigint] = [BJJ_BASE8_X, BJJ_BASE8_Y];
  let k = scalar;
  while (k > 0n) {
    if ((k & 1n) === 1n) {
      acc = bjjAdd(acc, cur);
    }
    cur = bjjAdd(cur, cur);
    k >>= 1n;
  }
  const x2 = modP(acc[0] * acc[0]);
  const y2 = modP(acc[1] * acc[1]);
  if (modP(BJJ_A * x2 + y2) !== modP(1n + modP(BJJ_D * modP(x2 * y2)))) {
    throw new Error("BabyJubJub derived public key is not on curve");
  }
  return acc;
}

export interface DerivedSplitLegKey {
  legIndex: number;
  exitEoa: Wallet;
  randomChange: bigint;
  randomChangeDec: string;
}

export interface DerivedV2TransferKeys {
  transferIndex: number;
  /** BabyJubJub subgroup scalar (decimal string for `neat-rofl` payload). */
  spendingKeyScalarDec: string;
  /** BabyJubJub public key `Ax = (spendingScalar * BASE8).x` (decimal string). */
  publicKeyXDec: string;
  /** BabyJubJub public key `Ay = (spendingScalar * BASE8).y` (decimal string). */
  publicKeyYDec: string;
  /** Railgun nullifying key (BN254 Fr decimal string). */
  nullifyingKeyDec: string;
  /** Input note randomness (128-bit positive integer decimal string). */
  randomInDec: string;
  /** Change UTXO randomness (128-bit positive integer decimal string). */
  randomChangeDec: string;
  /** Deterministic Railgun `npk = Poseidon2(Poseidon3(Ax, Ay, nullifyingKey), randomIn)` bytes32 hex. */
  npkHex: string;
  /** Decimal string representation of `npk`. */
  npkDec: string;
  /** Deterministic Railgun shield ciphertext placeholder bundle (bytes32[3]). */
  shieldEncryptedBundle: [string, string, string];
  /** Deterministic Railgun shield key (bytes32). */
  shieldKeyHex: string;
  /** Per-transfer 0-ETH EVM signer for EIP-3009 + EIP-712 ExitIntent (leg 0). */
  exitEoa: Wallet;
  /** 32-byte HKDF seed (`0x...`) for compact enclave-derived per-leg exitEOAs (up to 100 wallets). */
  splitSeedHex: string;
  /** Isolated per-leg 0-ETH EVM signers + change randomness (`leg 0..N-1`), all strictly distinct. */
  splitLegKeys: DerivedSplitLegKey[];
  /** Isolated EVM signer strictly for Mayan SWIFT `refundAddress` (`!== exitEoa`). */
  exitRecoveryEoa: Wallet;
  /** Isolated EVM signer strictly for 24h `emergencyRefund` & PPOI `unshieldToOrigin` (`!== exitEoa`). */
  unshieldToOriginEoa: Wallet;
}

function bytesToBigIntBE(bytes: Uint8Array): bigint {
  let acc = 0n;
  for (let i = 0; i < bytes.length; i++) {
    acc = (acc << 8n) | BigInt(bytes[i]);
  }
  return acc;
}

function bigIntToHex32(v: bigint): string {
  const hex = v.toString(16).padStart(64, "0");
  return `0x${hex}`;
}

function deriveChild32(masterKey: Uint8Array, label: string): Uint8Array {
  return hkdf(sha256, masterKey, HKDF_SALT, toUtf8Bytes(label), 32);
}

/**
 * Pure deterministic derivation from a Solana `signMessage` signature (`>= 32` bytes).
 * Enforces hard separation invariants between `exitEoa`, `exitRecoveryEoa`, and `unshieldToOriginEoa`.
 */
export function deriveV2TransferKeysFromSignature(
  walletSignature: Uint8Array,
  transferIndex: number,
  legCount = 1,
): DerivedV2TransferKeys {
  if (!(walletSignature instanceof Uint8Array) || walletSignature.length < 32) {
    throw new Error("Invalid wallet signature for Neat v2 key derivation");
  }
  if (!Number.isInteger(transferIndex) || transferIndex < 0) {
    throw new Error("transferIndex must be a non-negative integer");
  }
  const safeLegs = Math.max(1, Math.min(8, Math.floor(legCount)));

  // Extract root entropy from signature
  const masterKey = hkdf(sha256, walletSignature, HKDF_SALT, toUtf8Bytes("neat-v2-root"), 32);

  const spendRaw = deriveChild32(masterKey, `neat-v2:railgun:spend:${transferIndex}`);
  const nullRaw = deriveChild32(masterKey, `neat-v2:railgun:nullifier:${transferIndex}`);
  const randInRaw = deriveChild32(masterKey, `neat-v2:railgun:randomIn:${transferIndex}`);
  const randChgRaw = deriveChild32(masterKey, `neat-v2:railgun:randomChange:${transferIndex}`);

  const spendingScalar = (bytesToBigIntBE(spendRaw) % (BJJ_SUBGROUP_ORDER - 1n)) + 1n;
  const nullifyingKey = (bytesToBigIntBE(nullRaw) % (BN254_FR_ORDER - 1n)) + 1n;
  const randomIn = (bytesToBigIntBE(randInRaw.slice(0, 16)) || 1n);
  const randomChange = (bytesToBigIntBE(randChgRaw.slice(0, 16)) || 2n);

  // Derive real Railgun 01x02 circuit public key, master public key, and note public key:
  //   pubKey = spendingScalar * BASE8 (BabyJubJub)
  //   mpk    = Poseidon3(pubKey.x, pubKey.y, nullifyingKey)
  //   npk    = Poseidon2(mpk, randomIn)
  const [pubKeyX, pubKeyY] = bjjMulBase8(spendingScalar);
  const mpk = poseidon3([pubKeyX, pubKeyY, nullifyingKey]);
  const npkFr = poseidon2([mpk, randomIn]);

  const b0 = hexlify(deriveChild32(masterKey, `neat-v2:shield:bundle0:${transferIndex}`));
  const b1 = hexlify(deriveChild32(masterKey, `neat-v2:shield:bundle1:${transferIndex}`));
  const b2 = hexlify(deriveChild32(masterKey, `neat-v2:shield:bundle2:${transferIndex}`));
  const shieldKeyHex = hexlify(deriveChild32(masterKey, `neat-v2:shield:key:${transferIndex}`));

  const exitEoaKey = hexlify(deriveChild32(masterKey, `neat-v2:evm:exit-eoa:${transferIndex}`));
  const exitRecoveryKey = hexlify(
    deriveChild32(masterKey, `neat-v2:evm:exit-recovery-eoa:${transferIndex}`),
  );
  const splitSeedBytes = deriveChild32(masterKey, `neat-v2:split-seed:${transferIndex}`);
  const splitSeedHex = hexlify(splitSeedBytes);
  // Derive `unshieldToOriginEoa` deterministically from `splitSeedBytes` (bit-for-bit match to Rust
  // `derive_origin_recovery_signing_key`) so the attested TDX enclave can automatically bridge
  // compliance-aborted USDC refunds straight back to the sender's original Solana wallet via
  // `NeatExitRouter.executeWithAuth` while the user retains full self-sweep recovery sovereignty.
  const originRecoveryKey = hexlify(
    hkdf(
      sha256,
      splitSeedBytes,
      toUtf8Bytes("neat-v2-origin-recovery-salt"),
      toUtf8Bytes("neat-v2-origin-recovery-eoa"),
      32,
    ),
  );

  const exitEoa = new Wallet(exitEoaKey);
  const exitRecoveryEoa = new Wallet(exitRecoveryKey);
  const unshieldToOriginEoa = new Wallet(originRecoveryKey);
  splitSeedBytes.fill(0);

  // Derive isolated per-leg exitEOA + change randomness (Lean Theorem 17: pairwise distinct & !== recovery/origin)
  const splitLegKeys: DerivedSplitLegKey[] = [
    {
      legIndex: 0,
      exitEoa,
      randomChange,
      randomChangeDec: randomChange.toString(10),
    },
  ];
  const seenEoas = new Set<string>([
    exitEoa.address.toLowerCase(),
    exitRecoveryEoa.address.toLowerCase(),
    unshieldToOriginEoa.address.toLowerCase(),
  ]);
  if (seenEoas.size !== 3) {
    throw new Error("Key derivation invariant violation: exitEOA collided with recovery EOA");
  }
  for (let i = 1; i < safeLegs; i++) {
    const legEoaKey = hexlify(
      deriveChild32(masterKey, `neat-v2:evm:exit-eoa:${transferIndex}:leg:${i}`),
    );
    const legRandRaw = deriveChild32(
      masterKey,
      `neat-v2:railgun:randomChange:${transferIndex}:leg:${i}`,
    );
    const legEoa = new Wallet(legEoaKey);
    const legRand = bytesToBigIntBE(legRandRaw.slice(0, 16)) || BigInt(i + 2);
    const low = legEoa.address.toLowerCase();
    if (seenEoas.has(low)) {
      throw new Error(`Key derivation invariant violation: split leg ${i} EOA collided`);
    }
    seenEoas.add(low);
    splitLegKeys.push({
      legIndex: i,
      exitEoa: legEoa,
      randomChange: legRand,
      randomChangeDec: legRand.toString(10),
    });
  }

  // Zeroize intermediate secret buffers
  masterKey.fill(0);
  spendRaw.fill(0);
  nullRaw.fill(0);

  return {
    transferIndex,
    spendingKeyScalarDec: spendingScalar.toString(10),
    publicKeyXDec: pubKeyX.toString(10),
    publicKeyYDec: pubKeyY.toString(10),
    nullifyingKeyDec: nullifyingKey.toString(10),
    randomInDec: randomIn.toString(10),
    randomChangeDec: randomChange.toString(10),
    npkHex: bigIntToHex32(npkFr),
    npkDec: npkFr.toString(10),
    shieldEncryptedBundle: [b0, b1, b2],
    shieldKeyHex,
    exitEoa,
    splitSeedHex,
    splitLegKeys,
    exitRecoveryEoa,
    unshieldToOriginEoa,
  };
}

/**
 * Deterministically derives a unique per-leg `exitRecoveryEoa` (Mayan SWIFT `trader`) from
 * `(splitSeedHex, jobIdHex, legIndex)` using HKDF-SHA256 + secp256k1.
 * Matches `derive_split_leg_exit_recovery_signing_key()` in `crates/neat-rofl/src/crypto.rs`
 * bit-for-bit so multi-leg exits never share an on-chain Mayan `trader` while remaining 100%
 * self-custodially recoverable from the user's recovery receipt.
 */
export function deriveSplitLegExitRecoveryWallet(
  splitSeedHex: string,
  jobIdHex: string,
  legIndex: number,
): Wallet {
  if (!Number.isInteger(legIndex) || legIndex < 0) {
    throw new Error("legIndex must be a non-negative integer");
  }
  const seedBytes = getBytes(splitSeedHex);
  if (seedBytes.length !== 32) {
    throw new Error("splitSeedHex must be 32 bytes");
  }
  const info = `exit-recovery-v25:${jobIdHex.toLowerCase()}:${legIndex}`;
  const skBytes = hkdf(
    sha256,
    seedBytes,
    toUtf8Bytes("neat-v2-compact-split-v1"),
    toUtf8Bytes(info),
    32,
  );
  const wallet = new Wallet(hexlify(skBytes));
  skBytes.fill(0);
  return wallet;
}

/**
 * Prompts the connected Solana wallet once for the canonical Neat v2 key derivation message
 * and deterministically derives the transfer keyset in memory (never stored in localStorage).
 */
export async function requestV2TransferKeysFromSolanaWallet(
  wallet: StdWallet,
  account: StdAccount,
  transferIndex: number,
  legCount = 1,
): Promise<DerivedV2TransferKeys> {
  const msgBytes = toUtf8Bytes(V2_KEY_DERIVATION_MESSAGE);
  const sig = await signMessage(wallet, account, msgBytes);
  return deriveV2TransferKeysFromSignature(sig, transferIndex, legCount);
}

export interface EphemeralV2TransferBundle {
  keys: DerivedV2TransferKeys;
  /** Ephemeral 32-byte seed hex so user can save it in their downloaded recovery receipt (never stored in localStorage). */
  ephemeralSeedHex: string;
  /** Fresh one-time Solana address for NEAR Intents refundTo when user omits a Refund address (zero link to Wallet B). */
  ephemeralRefundSolAddress: string;
  /** Base58 secret key (64 bytes) for `ephemeralRefundSolAddress`, stored ONLY in user-downloaded receipt JSON. */
  ephemeralRefundSolSecretBase58: string;
}

/**
 * Generates isolated CSPRNG transfer keys + an unlinked one-time Solana refund keypair in RAM
 * for zero-wallet-connect Deposit Address mode (zero TVL, zero Phantom popup required).
 */
export async function generateEphemeralV2TransferKeys(
  transferIndex: number,
  legCount = 1,
): Promise<EphemeralV2TransferBundle> {
  const entropy = new Uint8Array(32);
  crypto.getRandomValues(entropy);
  const keys = deriveV2TransferKeysFromSignature(entropy, transferIndex, legCount);
  const ephemeralSeedHex = hexlify(entropy);
  entropy.fill(0);

  const web3 = await import("@solana/web3.js");
  const refundKp = web3.Keypair.generate();
  return {
    keys,
    ephemeralSeedHex,
    ephemeralRefundSolAddress: refundKp.publicKey.toBase58(),
    ephemeralRefundSolSecretBase58: base58Encode(refundKp.secretKey),
  };
}
