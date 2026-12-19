// Build and sign THORChain cosmos txs (SIGN_MODE_DIRECT). Broadcast is done by the caller,
// only in --execute mode.

import { encodePubkey, makeAuthInfoBytes, makeSignDoc, type DirectSecp256k1HdWallet } from "@cosmjs/proto-signing";
import { encodeSecp256k1Pubkey } from "@cosmjs/amino";
import { toBase64 } from "@cosmjs/encoding";
import { TxBody, TxRaw } from "cosmjs-types/cosmos/tx/v1beta1/tx";
import { SignMode } from "cosmjs-types/cosmos/tx/signing/v1beta1/signing";
import { THOR_GAS_LIMIT } from "./constants.ts";

export interface AnyMsg {
  typeUrl: string;
  value: Uint8Array;
}

export function buildTxBodyBytes(msgs: AnyMsg[], memo = ""): Uint8Array {
  return TxBody.encode(TxBody.fromPartial({ messages: msgs, memo })).finish();
}

export async function signTx(opts: {
  wallet: DirectSecp256k1HdWallet;
  signerAddress: string;
  msgs: AnyMsg[];
  chainId: string;
  accountNumber: bigint;
  sequence: bigint;
}): Promise<{ txBytes: Uint8Array; txBytesB64: string }> {
  const accounts = await opts.wallet.getAccounts();
  const acct = accounts.find((a) => a.address === opts.signerAddress);
  if (!acct) throw new Error(`wallet does not hold ${opts.signerAddress}`);
  const bodyBytes = buildTxBodyBytes(opts.msgs);
  const pubkey = encodePubkey(encodeSecp256k1Pubkey(acct.pubkey));
  // Empty fee coins: THORChain deducts the native tx fee in its ante handler.
  const authInfoBytes = makeAuthInfoBytes(
    [{ pubkey, sequence: opts.sequence }],
    [],
    THOR_GAS_LIMIT,
    undefined,
    undefined,
    SignMode.SIGN_MODE_DIRECT,
  );
  const signDoc = makeSignDoc(bodyBytes, authInfoBytes, opts.chainId, opts.accountNumber);
  const { signed, signature } = await opts.wallet.signDirect(opts.signerAddress, signDoc);
  const txRaw = TxRaw.fromPartial({
    bodyBytes: signed.bodyBytes,
    authInfoBytes: signed.authInfoBytes,
    signatures: [Buffer.from(signature.signature, "base64")],
  });
  const txBytes = TxRaw.encode(txRaw).finish();
  return { txBytes, txBytesB64: toBase64(txBytes) };
}
