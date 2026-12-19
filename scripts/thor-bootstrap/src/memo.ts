// Memo validation and THORName memo construction.
//
// Validation mirrors thornode common/memo.go ValidateMemoCharacters (the rule MsgDeposit
// applies to its memo) plus constants.MaxMemoSize (250 bytes).
// THORName grammar mirrors x/thorchain/memo/memo_thorname.go ParseManageTHORNameMemo:
//   ~:NAME:CHAIN:ADDRESS[:OWNER[:PREFERRED_ASSET[:EXPIRE[:PREFERRED_ASSET_OUTBOUND_FEE_MULTIPLIER]]]]

import { MAX_MEMO_BYTES } from "./constants.ts";
import { assertValidName } from "./name.ts";

function isLayoutControl(cp: number): boolean {
  return (
    cp === 0x2028 ||
    cp === 0x2029 ||
    cp === 0x061c ||
    cp === 0x200e ||
    cp === 0x200f ||
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2066 && cp <= 0x2069)
  );
}

/** Unicode category Cc as Go's unicode.IsControl reports it (Latin-1 only). */
function isControl(cp: number): boolean {
  return cp <= 0x1f || (cp >= 0x7f && cp <= 0x9f);
}

/** Throws unless `memo` is valid UTF-8 text, <= 250 bytes, without control/layout characters. */
export function validateMemo(memo: string): Uint8Array {
  if (typeof memo !== "string") throw new Error("memo must be a string");
  if (memo.length === 0) throw new Error("memo is empty");
  // Lone surrogates cannot be encoded as UTF-8; TextEncoder would silently replace them.
  if (!memo.isWellFormed()) throw new Error("memo is not well-formed Unicode (lone surrogate)");
  const bytes = new TextEncoder().encode(memo);
  if (bytes.length > MAX_MEMO_BYTES) {
    throw new Error(`memo is ${bytes.length} bytes; max is ${MAX_MEMO_BYTES}`);
  }
  let i = 0;
  for (const ch of memo) {
    const cp = ch.codePointAt(0)!;
    if (isControl(cp) || isLayoutControl(cp)) {
      throw new Error(`memo contains control character U+${cp.toString(16).toUpperCase().padStart(4, "0")} at char ${i}`);
    }
    i++;
  }
  return bytes;
}

export interface ThornameMemoFields {
  name: string;
  chain: string;
  address: string;
  owner?: string;
  preferredAsset?: string;
  expire?: string;
  /** PreferredAssetOutboundFeeMultiplier: -1 (omit) .. 10000 */
  multiplier?: number;
}

/** Build `~:NAME:CHAIN:ADDRESS[:OWNER[:ASSET[:EXPIRE[:MULTIPLIER]]]]`, trimming empty trailing fields. */
export function buildThornameMemo(f: ThornameMemoFields): string {
  assertValidName(f.name);
  for (const [k, v] of Object.entries(f)) {
    if (typeof v === "string" && /[:\s]/.test(v)) throw new Error(`memo field ${k} must not contain ':' or whitespace`);
  }
  if (!f.chain || !f.address) throw new Error("chain and address are required");
  if (f.multiplier !== undefined) {
    if (!Number.isInteger(f.multiplier) || f.multiplier < -1 || f.multiplier > 10000) {
      throw new Error("multiplier must be an integer in [-1, 10000] (MsgManageTHORName.ValidateBasic)");
    }
  }
  const fields = [
    "~",
    f.name,
    f.chain,
    f.address,
    f.owner ?? "",
    f.preferredAsset ?? "",
    f.expire ?? "",
    f.multiplier === undefined || f.multiplier === -1 ? "" : String(f.multiplier),
  ];
  while (fields.length > 4 && fields[fields.length - 1] === "") fields.pop();
  const memo = fields.join(":");
  validateMemo(memo);
  return memo;
}

/** The registration memo for this project: SOL alias, owner, preferred asset SOL.SOL, empty
 * expire, PreferredAssetOutboundFeeMultiplier. */
export function registrationMemo(name: string, solPayout: string, owner: string, multiplier: number): string {
  return buildThornameMemo({
    name,
    chain: "SOL",
    address: solPayout,
    owner,
    preferredAsset: "SOL.SOL",
    expire: "",
    multiplier,
  });
}

export function thorAliasMemo(name: string, owner: string): string {
  return buildThornameMemo({ name, chain: "THOR", address: owner });
}
