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
import { Wallet, hexlify, toUtf8Bytes } from "ethers";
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

export interface DerivedV2TransferKeys {
  transferIndex: number;
  /** BabyJubJub subgroup scalar (decimal string for `neat-rofl` payload). */
  spendingKeyScalarDec: string;
  /** Railgun nullifying key (BN254 Fr decimal string). */
  nullifyingKeyDec: string;
  /** Input note randomness (128-bit positive integer decimal string). */
  randomInDec: string;
  /** Change UTXO randomness (128-bit positive integer decimal string). */
  randomChangeDec: string;
  /** Deterministic Railgun `npk` bytes32 hex (BN254 Fr big-endian). */
  npkHex: string;
  /** Decimal string representation of `npk`. */
  npkDec: string;
  /** Deterministic Railgun shield ciphertext placeholder bundle (bytes32[3]). */
  shieldEncryptedBundle: [string, string, string];
  /** Deterministic Railgun shield key (bytes32). */
  shieldKeyHex: string;
  /** Per-transfer 0-ETH EVM signer for EIP-3009 + EIP-712 ExitIntent. */
  exitEoa: Wallet;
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
): DerivedV2TransferKeys {
  if (!(walletSignature instanceof Uint8Array) || walletSignature.length < 32) {
    throw new Error("Invalid wallet signature for Neat v2 key derivation");
  }
  if (!Number.isInteger(transferIndex) || transferIndex < 0) {
    throw new Error("transferIndex must be a non-negative integer");
  }

  // Extract root entropy from signature
  const masterKey = hkdf(sha256, walletSignature, HKDF_SALT, toUtf8Bytes("neat-v2-root"), 32);

  const spendRaw = deriveChild32(masterKey, `neat-v2:railgun:spend:${transferIndex}`);
  const nullRaw = deriveChild32(masterKey, `neat-v2:railgun:nullifier:${transferIndex}`);
  const randInRaw = deriveChild32(masterKey, `neat-v2:railgun:randomIn:${transferIndex}`);
  const randChgRaw = deriveChild32(masterKey, `neat-v2:railgun:randomChange:${transferIndex}`);
  const npkRaw = deriveChild32(masterKey, `neat-v2:railgun:npk:${transferIndex}`);

  const spendingScalar = (bytesToBigIntBE(spendRaw) % (BJJ_SUBGROUP_ORDER - 1n)) + 1n;
  const nullifyingKey = (bytesToBigIntBE(nullRaw) % (BN254_FR_ORDER - 1n)) + 1n;
  const randomIn = (bytesToBigIntBE(randInRaw.slice(0, 16)) || 1n);
  const randomChange = (bytesToBigIntBE(randChgRaw.slice(0, 16)) || 2n);
  const npkFr = (bytesToBigIntBE(npkRaw) % (BN254_FR_ORDER - 1n)) + 1n;

  const b0 = hexlify(deriveChild32(masterKey, `neat-v2:shield:bundle0:${transferIndex}`));
  const b1 = hexlify(deriveChild32(masterKey, `neat-v2:shield:bundle1:${transferIndex}`));
  const b2 = hexlify(deriveChild32(masterKey, `neat-v2:shield:bundle2:${transferIndex}`));
  const shieldKeyHex = hexlify(deriveChild32(masterKey, `neat-v2:shield:key:${transferIndex}`));

  const exitEoaKey = hexlify(deriveChild32(masterKey, `neat-v2:evm:exit-eoa:${transferIndex}`));
  const exitRecoveryKey = hexlify(
    deriveChild32(masterKey, `neat-v2:evm:exit-recovery-eoa:${transferIndex}`),
  );
  const originRecoveryKey = hexlify(
    deriveChild32(masterKey, `neat-v2:evm:unshield-origin-eoa:${transferIndex}`),
  );

  const exitEoa = new Wallet(exitEoaKey);
  const exitRecoveryEoa = new Wallet(exitRecoveryKey);
  const unshieldToOriginEoa = new Wallet(originRecoveryKey);

  // Hard security invariant: exitEOA MUST NEVER equal recovery or origin addresses.
  if (
    exitEoa.address.toLowerCase() === exitRecoveryEoa.address.toLowerCase() ||
    exitEoa.address.toLowerCase() === unshieldToOriginEoa.address.toLowerCase()
  ) {
    throw new Error("Key derivation invariant violation: exitEOA collided with recovery EOA");
  }

  // Zeroize intermediate secret buffers
  masterKey.fill(0);
  spendRaw.fill(0);
  nullRaw.fill(0);

  return {
    transferIndex,
    spendingKeyScalarDec: spendingScalar.toString(10),
    nullifyingKeyDec: nullifyingKey.toString(10),
    randomInDec: randomIn.toString(10),
    randomChangeDec: randomChange.toString(10),
    npkHex: bigIntToHex32(npkFr),
    npkDec: npkFr.toString(10),
    shieldEncryptedBundle: [b0, b1, b2],
    shieldKeyHex,
    exitEoa,
    exitRecoveryEoa,
    unshieldToOriginEoa,
  };
}

/**
 * Prompts the connected Solana wallet once for the canonical Neat v2 key derivation message
 * and deterministically derives the transfer keyset in memory (never stored in localStorage).
 */
export async function requestV2TransferKeysFromSolanaWallet(
  wallet: StdWallet,
  account: StdAccount,
  transferIndex: number,
): Promise<DerivedV2TransferKeys> {
  const msgBytes = toUtf8Bytes(V2_KEY_DERIVATION_MESSAGE);
  const sig = await signMessage(wallet, account, msgBytes);
  return deriveV2TransferKeysFromSignature(sig, transferIndex);
}
