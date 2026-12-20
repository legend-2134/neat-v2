// Unified local PIN-encrypted ZK Vault backed by IndexedDB.
// Derives three strictly isolated keysets from ONE user-backed BIP-39 mnemonic:
//   1. Railgun 0zk Wallet (via @railgun-community/wallet)
//   2. Entry Transit EOAs:  m/44'/60'/0'/0/i  (deBridge recipient + populateShieldBaseToken)
//   3. Exit Recovery EOAs:  m/44'/60'/1'/0/i  (Mayan Swift refundAddress — NEVER equal to entryEOA)
//
// Security invariants:
// - Zero plaintext secrets in localStorage/sessionStorage/IndexedDB.
// - Mnemonic encrypted with PBKDF2-SHA256 (310,000 iters) + AES-256-GCM (AAD-bound).
// - Volatile secrets cleared on lockZkVault() and page unload.
// - Groth16 artifacts cached lazily in IndexedDB (never bundled into JS).

import { HDNodeWallet, Mnemonic, getBytes } from "ethers";
import {
  ENTRY_TRANSIT_PATH_PREFIX,
  EXIT_RECOVERY_PATH_PREFIX,
  type ZkChainKey,
} from "./constants";

const IDB_NAME = "neat-zk-vault-v1";
const IDB_VERSION = 1;
const STORE_VAULT = "vault";
const STORE_ROUTES = "routes";
const STORE_ARTIFACTS = "artifacts";
const VAULT_RECORD_KEY = "primary";
const AAD_LABEL = "neat-zk-vault-v1";
const PBKDF2_ITERS = 310_000;

export interface EncryptedZkVaultRecord {
  version: 1;
  saltHex: string;
  ivHex: string;
  ciphertextHex: string;
  nextRouteIndex: number;
  railgunWalletId?: string;
  railgunAddress?: string;
  createdAtUnix: number;
}

export type ZkPpoiStatus = "none" | "pending_standby" | "spendable" | "restricted";

export type ZkRoutePhase =
  | "created"
  | "debridge_submitted"
  | "eth_landed"
  | "shielding"
  | "ppoi_standby"
  | "ready_for_exit"
  | "exiting"
  | "completed"
  | "recovered"
  | "failed";

export type ZkExitChunkStatus =
  | "pending_ppoi"
  | "waiting_timer"
  | "ready"
  | "proving"
  | "broadcast"
  | "completed"
  | "refunded"
  | "failed";

export interface ZkExitChunk {
  index: number;
  destinationSol: string;
  shareBps: number;
  grossUnshieldWethWei: string;
  releaseAfterUnix: number;
  status: ZkExitChunkStatus;
  txHash?: string;
  nullifiers?: string[];
  mayanStatus?: string;
  mayanDestTxHash?: string;
  lastError?: string;
}

export interface ZkRouteRecord {
  id: string;
  chain: ZkChainKey;
  routeIndex: number;
  createdAtUnix: number;
  updatedAtUnix: number;
  phase: ZkRoutePhase;
  ppoiStatus: ZkPpoiStatus;
  ppoiStandbyUntilUnix?: number;
  recommendedExitAfterUnix?: number;
  solSender: string;
  solDestination: string;
  /** Optional 1-3 destination wallets with uneven CSPRNG split weights (summing to 10,000 bps). */
  solDestinations?: { address: string; shareBps: number }[];
  solAmountLamports: string;
  entryEoaAddress: string;
  exitRecoveryEoaAddress: string;
  railgunAddress: string;
  residualPct: number;
  expectedEthOutWei?: string;
  gasReserveWei: string;
  shieldedWei?: string;
  expectedNetSolOut?: string;
  usdEstimate?: number;
  leg1Bridge?: "oneclick" | "lifi" | "debridge";
  oneClickDepositAddress?: string;
  lifiToolName?: string;
  debridgeOrderId?: string;
  solanaTxSig?: string;
  shieldTxHash?: string;
  exitTxHash?: string;
  exitNullifiers?: string[];
  mayanOrderStatus?: string;
  mayanDestTxHash?: string;
  mayanRefunded?: boolean;
  exitChunks?: ZkExitChunk[];
  recoveryTxHash?: string;
  lastError?: string;
}

export interface DerivedRouteKeyset {
  routeIndex: number;
  entryPath: string;
  exitRecoveryPath: string;
  entryWallet: HDNodeWallet;
  exitRecoveryWallet: HDNodeWallet;
}

export interface UnlockedZkVault {
  mnemonic: string;
  railgunEncryptionKey: string;
  nextRouteIndex: number;
  railgunWalletId?: string;
  railgunAddress?: string;
}

let unlockedSession: UnlockedZkVault | null = null;
const memoryFallback = {
  vault: null as EncryptedZkVaultRecord | null,
  routes: new Map<string, ZkRouteRecord>(),
  artifacts: new Map<string, Uint8Array | string>(),
};

function hasIndexedDb(): boolean {
  return typeof indexedDB !== "undefined";
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, "0");
  return out;
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) throw new Error("Invalid hex length");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function csprngBytes(n: number): Uint8Array {
  const buf = new Uint8Array(n);
  crypto.getRandomValues(buf);
  return buf;
}

function toArrayBuffer(u8: Uint8Array): ArrayBuffer {
  return u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength) as ArrayBuffer;
}

/** Deterministic BIP-44 derivation for Entry Transit EOA (m/44'/60'/0'/0/i). */
export function deriveEntryTransitWallet(mnemonic: string, index: number): HDNodeWallet {
  if (!Number.isInteger(index) || index < 0) throw new Error("Invalid route derivation index");
  const path = `${ENTRY_TRANSIT_PATH_PREFIX}${index}`;
  return HDNodeWallet.fromPhrase(mnemonic.trim(), "", path);
}

/** Deterministic BIP-44 derivation for Exit Recovery EOA (m/44'/60'/1'/0/i). */
export function deriveExitRecoveryWallet(mnemonic: string, index: number): HDNodeWallet {
  if (!Number.isInteger(index) || index < 0) throw new Error("Invalid route derivation index");
  const path = `${EXIT_RECOVERY_PATH_PREFIX}${index}`;
  return HDNodeWallet.fromPhrase(mnemonic.trim(), "", path);
}

/** Derives both isolated route EOAs and enforces strict non-collision. */
export function deriveRouteKeyset(mnemonic: string, index: number): DerivedRouteKeyset {
  const entryPath = `${ENTRY_TRANSIT_PATH_PREFIX}${index}`;
  const exitRecoveryPath = `${EXIT_RECOVERY_PATH_PREFIX}${index}`;
  const entryWallet = deriveEntryTransitWallet(mnemonic, index);
  const exitRecoveryWallet = deriveExitRecoveryWallet(mnemonic, index);
  if (entryWallet.address.toLowerCase() === exitRecoveryWallet.address.toLowerCase()) {
    throw new Error("HD isolation invariant violated: entryEOA === exitRecoveryEOA");
  }
  return { routeIndex: index, entryPath, exitRecoveryPath, entryWallet, exitRecoveryWallet };
}

/** Generates a fresh 12-word (128-bit CSPRNG) BIP-39 mnemonic. */
export function generateBip39Mnemonic(): string {
  const entropy = csprngBytes(16);
  return Mnemonic.fromEntropy(entropy).phrase;
}

/** Validates a user-supplied BIP-39 mnemonic phrase. */
export function validateBip39Mnemonic(phrase: string): string {
  const normalized = phrase.trim().toLowerCase().replace(/\s+/g, " ");
  if (!Mnemonic.isValidMnemonic(normalized)) {
    throw new Error("Invalid BIP-39 mnemonic phrase.");
  }
  return normalized;
}

async function deriveVaultKeys(pin: string, salt: Uint8Array): Promise<{
  aesKey: CryptoKey;
  railgunEncryptionKey: string;
}> {
  if (pin.length < 6) throw new Error("ZK Vault PIN must be at least 6 characters.");
  const te = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    te.encode(pin),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  // Derive 64 bytes: first 32 bytes for AES-256-GCM vault envelope, next 32 bytes for Railgun LevelDB key.
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: toArrayBuffer(salt), iterations: PBKDF2_ITERS, hash: "SHA-256" },
    baseKey,
    512,
  );
  const raw = new Uint8Array(bits);
  const aesRaw = raw.slice(0, 32);
  const rgRaw = raw.slice(32, 64);
  const aesKey = await crypto.subtle.importKey("raw", toArrayBuffer(aesRaw), { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
  const railgunEncryptionKey = bytesToHex(rgRaw);
  aesRaw.fill(0);
  rgRaw.fill(0);
  raw.fill(0);
  return { aesKey, railgunEncryptionKey };
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(IDB_NAME, IDB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_VAULT)) db.createObjectStore(STORE_VAULT);
      if (!db.objectStoreNames.contains(STORE_ROUTES)) db.createObjectStore(STORE_ROUTES, { keyPath: "id" });
      if (!db.objectStoreNames.contains(STORE_ARTIFACTS)) db.createObjectStore(STORE_ARTIFACTS);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("IndexedDB open failed"));
  });
}

async function idbGet<T>(storeName: string, key: string): Promise<T | undefined> {
  if (!hasIndexedDb()) {
    if (storeName === STORE_VAULT) return (memoryFallback.vault ?? undefined) as T | undefined;
    if (storeName === STORE_ROUTES) return memoryFallback.routes.get(key) as T | undefined;
    if (storeName === STORE_ARTIFACTS) return memoryFallback.artifacts.get(key) as T | undefined;
    return undefined;
  }
  const db = await openDb();
  try {
    return await new Promise<T | undefined>((resolve, reject) => {
      const tx = db.transaction(storeName, "readonly");
      const req = tx.objectStore(storeName).get(key);
      req.onsuccess = () => resolve(req.result as T | undefined);
      req.onerror = () => reject(req.error ?? new Error("IndexedDB get failed"));
    });
  } finally {
    db.close();
  }
}

async function idbPut<T>(storeName: string, value: T, key?: string): Promise<void> {
  if (!hasIndexedDb()) {
    if (storeName === STORE_VAULT) memoryFallback.vault = value as EncryptedZkVaultRecord;
    else if (storeName === STORE_ROUTES) {
      const rec = value as ZkRouteRecord;
      memoryFallback.routes.set(rec.id, rec);
    } else if (storeName === STORE_ARTIFACTS && key) {
      memoryFallback.artifacts.set(key, value as Uint8Array | string);
    }
    return;
  }
  const db = await openDb();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(storeName, "readwrite");
      const store = tx.objectStore(storeName);
      if (key !== undefined) store.put(value, key);
      else store.put(value);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("IndexedDB put failed"));
    });
  } finally {
    db.close();
  }
}

async function idbGetAll<T>(storeName: string): Promise<T[]> {
  if (!hasIndexedDb()) {
    if (storeName === STORE_ROUTES) return Array.from(memoryFallback.routes.values()) as T[];
    return [];
  }
  const db = await openDb();
  try {
    return await new Promise<T[]>((resolve, reject) => {
      const tx = db.transaction(storeName, "readonly");
      const req = tx.objectStore(storeName).getAll();
      req.onsuccess = () => resolve((req.result as T[]) ?? []);
      req.onerror = () => reject(req.error ?? new Error("IndexedDB getAll failed"));
    });
  } finally {
    db.close();
  }
}

export async function loadEncryptedZkVault(): Promise<EncryptedZkVaultRecord | undefined> {
  return idbGet<EncryptedZkVaultRecord>(STORE_VAULT, VAULT_RECORD_KEY);
}

export async function hasZkVault(): Promise<boolean> {
  return (await loadEncryptedZkVault()) !== undefined;
}

export function getUnlockedZkVault(): UnlockedZkVault | null {
  return unlockedSession;
}

export function lockZkVault(): void {
  if (unlockedSession) {
    unlockedSession.mnemonic = "";
    unlockedSession.railgunEncryptionKey = "";
    unlockedSession = null;
  }
}

/** Creates a brand-new encrypted ZK vault (or imports a user BIP-39 mnemonic) into IndexedDB. */
export async function createOrImportZkVault(pin: string, importMnemonic?: string): Promise<UnlockedZkVault> {
  const mnemonic = importMnemonic ? validateBip39Mnemonic(importMnemonic) : generateBip39Mnemonic();
  const salt = csprngBytes(16);
  const iv = csprngBytes(12);
  const { aesKey, railgunEncryptionKey } = await deriveVaultKeys(pin, salt);
  const te = new TextEncoder();
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: toArrayBuffer(iv), additionalData: te.encode(AAD_LABEL) },
    aesKey,
    te.encode(mnemonic),
  );
  const record: EncryptedZkVaultRecord = {
    version: 1,
    saltHex: bytesToHex(salt),
    ivHex: bytesToHex(iv),
    ciphertextHex: bytesToHex(new Uint8Array(encrypted)),
    nextRouteIndex: 0,
    createdAtUnix: Math.floor(Date.now() / 1000),
  };
  await idbPut(STORE_VAULT, record, VAULT_RECORD_KEY);
  unlockedSession = {
    mnemonic,
    railgunEncryptionKey,
    nextRouteIndex: 0,
  };
  return unlockedSession;
}

/** Unlocks the encrypted ZK vault from IndexedDB into volatile memory. */
export async function unlockZkVault(pin: string): Promise<UnlockedZkVault> {
  const record = await loadEncryptedZkVault();
  if (!record) throw new Error("No ZK Vault found. Create one first.");
  const salt = hexToBytes(record.saltHex);
  const iv = hexToBytes(record.ivHex);
  const ciphertext = hexToBytes(record.ciphertextHex);
  const { aesKey, railgunEncryptionKey } = await deriveVaultKeys(pin, salt);
  const te = new TextEncoder();
  let plainBuf: ArrayBuffer;
  try {
    plainBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: toArrayBuffer(iv), additionalData: te.encode(AAD_LABEL) },
      aesKey,
      toArrayBuffer(ciphertext),
    );
  } catch {
    throw new Error("Wrong PIN for ZK Vault.");
  }
  const mnemonic = validateBip39Mnemonic(new TextDecoder().decode(plainBuf));
  unlockedSession = {
    mnemonic,
    railgunEncryptionKey,
    nextRouteIndex: record.nextRouteIndex,
    railgunWalletId: record.railgunWalletId,
    railgunAddress: record.railgunAddress,
  };
  return unlockedSession;
}

/** Updates non-secret metadata (Railgun wallet ID / 0zk address / nextRouteIndex) on the encrypted record. */
export async function updateZkVaultMetadata(patch: {
  nextRouteIndex?: number;
  railgunWalletId?: string;
  railgunAddress?: string;
}): Promise<void> {
  const record = await loadEncryptedZkVault();
  if (!record) throw new Error("ZK Vault record missing.");
  const updated: EncryptedZkVaultRecord = {
    ...record,
    ...(patch.nextRouteIndex !== undefined ? { nextRouteIndex: patch.nextRouteIndex } : {}),
    ...(patch.railgunWalletId !== undefined ? { railgunWalletId: patch.railgunWalletId } : {}),
    ...(patch.railgunAddress !== undefined ? { railgunAddress: patch.railgunAddress } : {}),
  };
  await idbPut(STORE_VAULT, updated, VAULT_RECORD_KEY);
  if (unlockedSession) {
    if (patch.nextRouteIndex !== undefined) unlockedSession.nextRouteIndex = patch.nextRouteIndex;
    if (patch.railgunWalletId !== undefined) unlockedSession.railgunWalletId = patch.railgunWalletId;
    if (patch.railgunAddress !== undefined) unlockedSession.railgunAddress = patch.railgunAddress;
  }
}

/** Allocates a fresh monotonic route index and returns its isolated Entry + Exit Recovery keyset. */
export async function allocateRouteKeyset(): Promise<DerivedRouteKeyset> {
  if (!unlockedSession) throw new Error("Unlock your ZK Vault first.");
  const idx = unlockedSession.nextRouteIndex;
  const keyset = deriveRouteKeyset(unlockedSession.mnemonic, idx);
  await updateZkVaultMetadata({ nextRouteIndex: idx + 1 });
  return keyset;
}

/** Persists a crash-safe ZK route record into IndexedDB. */
export async function saveZkRoute(route: ZkRouteRecord): Promise<void> {
  route.updatedAtUnix = Math.floor(Date.now() / 1000);
  await idbPut(STORE_ROUTES, route);
}

/** Loads a single ZK route record from IndexedDB. */
export async function loadZkRoute(id: string): Promise<ZkRouteRecord | undefined> {
  return idbGet<ZkRouteRecord>(STORE_ROUTES, id);
}

/** Lists all persisted ZK routes sorted newest-first. */
export async function listZkRoutes(): Promise<ZkRouteRecord[]> {
  const all = await idbGetAll<ZkRouteRecord>(STORE_ROUTES);
  return all.sort((a, b) => b.createdAtUnix - a.createdAtUnix);
}

/** Lazy IndexedDB ArtifactStore adapter for @railgun-community/wallet (never bundles .zkey/.wasm into JS). */
export function createIndexedDbArtifactCallbacks() {
  return {
    get: async (path: string): Promise<string | Buffer | null> => {
      const val = await idbGet<Uint8Array | string>(STORE_ARTIFACTS, path);
      if (val === undefined || val === null) return null;
      if (typeof val === "string") return val;
      return Buffer.from(getBytes(val));
    },
    store: async (_dir: string, path: string, item: string | Uint8Array): Promise<void> => {
      await idbPut(STORE_ARTIFACTS, item, path);
    },
    exists: async (path: string): Promise<boolean> => {
      const val = await idbGet<Uint8Array | string>(STORE_ARTIFACTS, path);
      return val !== undefined && val !== null;
    },
  };
}

/** Clear volatile keys on tab close/unload. */
export function registerZkVaultUnloadZeroize(): void {
  if (typeof window === "undefined") return;
  const clear = () => lockZkVault();
  window.addEventListener("pagehide", clear);
  window.addEventListener("beforeunload", clear);
}
