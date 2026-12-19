// Relay hot wallet: BIP-39 mnemonic -> BIP-32 m/44'/931'/0'/0/0 (thornode cmd THORChainHDPath)
// -> secp256k1; address = bech32("thor", ripemd160(sha256(compressed pubkey))).
// The mnemonic / private key never leave this module and are never logged.

import { HDKey } from "@scure/bip32";
import { mnemonicToSeedSync, validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ripemd160 } from "@noble/hashes/legacy.js";
import { bech32 } from "@scure/base";
import { toHex } from "./bytes.ts";
import {
  MSG_DEPOSIT_TYPE_URL,
  RUNE_ASSET,
  encodeAny,
  encodeAuthInfo,
  encodeMsgDeposit,
  encodeSignDoc,
  encodeTxBody,
  encodeTxRaw,
  type MsgDeposit,
} from "./proto.ts";

export const THOR_HD_PATH = "m/44'/931'/0'/0/0";

export interface RelaySigner {
  readonly address: string;
  readonly addressBytes: Uint8Array;
  readonly pubKey: Uint8Array;
  /** Signs sha256(signDoc) (Cosmos SIGN_MODE_DIRECT); returns 64-byte low-S r||s. */
  signDirect(signDoc: Uint8Array): Uint8Array;
}

export function signerFromMnemonic(mnemonic: string, prefix = "thor"): RelaySigner {
  const m = mnemonic.trim().split(/\s+/).join(" ");
  if (!validateMnemonic(m, wordlist)) throw new Error("RELAY_MNEMONIC is not a valid BIP-39 mnemonic");
  const node = HDKey.fromMasterSeed(mnemonicToSeedSync(m)).derive(THOR_HD_PATH);
  const priv = node.privateKey;
  const pubKey = node.publicKey;
  if (!priv || !pubKey) throw new Error("HD derivation failed");
  const addressBytes = ripemd160(sha256(pubKey));
  const address = bech32.encode(prefix, bech32.toWords(addressBytes));
  return {
    address,
    addressBytes,
    pubKey,
    signDirect(signDoc: Uint8Array): Uint8Array {
      return secp256k1.sign(sha256(signDoc), priv, { prehash: false, lowS: true, format: "compact" });
    },
  };
}

export interface SignedTx {
  txBytes: Uint8Array;
  /** Uppercase hex sha256(tx_bytes): the CometBFT tx hash THORNode indexes registrations by. */
  txHash: string;
  msg: MsgDeposit;
}

export function buildSignedDeposit(p: {
  signer: RelaySigner;
  amount1e8: bigint;
  memo: string;
  chainId: string;
  accountNumber: bigint;
  sequence: bigint;
  gasLimit: bigint;
}): SignedTx {
  const msg: MsgDeposit = { coins: [{ asset: RUNE_ASSET, amount: p.amount1e8, decimals: 0n }], memo: p.memo, signer: p.signer.addressBytes };
  const bodyBytes = encodeTxBody([encodeAny(MSG_DEPOSIT_TYPE_URL, encodeMsgDeposit(msg))]);
  const authInfoBytes = encodeAuthInfo({ pubKey: p.signer.pubKey, sequence: p.sequence, gasLimit: p.gasLimit });
  const signDoc = encodeSignDoc({ bodyBytes, authInfoBytes, chainId: p.chainId, accountNumber: p.accountNumber });
  const sig = p.signer.signDirect(signDoc);
  const txBytes = encodeTxRaw({ bodyBytes, authInfoBytes, signatures: [sig] });
  return { txBytes, txHash: toHex(sha256(txBytes)).toUpperCase(), msg };
}
