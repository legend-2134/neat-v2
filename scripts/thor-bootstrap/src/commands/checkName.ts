// check-name: is a THORName available, or who owns it?

import { assertValidName } from "../name.ts";
import { Thornode, type ThornameResponse } from "../thornode.ts";

export interface CheckNameResult {
  name: string;
  available: boolean;
  expired: boolean;
  currentHeight: bigint;
  record: ThornameResponse | null;
}

export async function checkName(name: string, t: Thornode): Promise<CheckNameResult> {
  assertValidName(name);
  const [record, currentHeight] = await Promise.all([t.thorname(name), t.thorchainHeight()]);
  const expired = record !== null && BigInt(record.expire_block_height) < currentHeight;
  return { name, available: record === null || expired, expired, currentHeight, record };
}

export function renderCheckName(r: CheckNameResult, base: string): string {
  const lines = [`THORNode: ${base}`, `current THORChain height: ${r.currentHeight}`];
  if (!r.record) {
    lines.push(`${r.name}: AVAILABLE (not registered)`);
  } else {
    lines.push(`${r.name}: ${r.expired ? "AVAILABLE (registration EXPIRED)" : "OWNED"}`);
    lines.push(`  owner:            ${r.record.owner}`);
    lines.push(`  expire block:     ${r.record.expire_block_height}`);
    lines.push(`  preferred asset:  ${r.record.preferred_asset || "(none)"}`);
    if (r.record.preferred_asset_outbound_fee_multiplier !== undefined) {
      lines.push(`  outbound fee multiplier: ${r.record.preferred_asset_outbound_fee_multiplier}`);
    }
    lines.push(`  aliases:`);
    for (const a of r.record.aliases ?? []) lines.push(`    ${a.chain}: ${a.address}`);
  }
  return lines.join("\n");
}
