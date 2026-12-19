// Canonical THORChain asset metadata, unit conversion (BigInt only, no floats),
// and per-chain destination address validation for Neat's Swap and Private Route flows.

export type AssetSymbol = "SOL" | "USDC" | "BTC" | "ETH" | "ZEC" | "LTC" | "XMR";

export interface AssetMeta {
  symbol: AssetSymbol;
  chain: string;
  thorAsset: string;
  decimals: number;
  label: string;
}

export const ASSETS: Record<AssetSymbol, AssetMeta> = {
  SOL: { symbol: "SOL", chain: "SOL", thorAsset: "SOL.SOL", decimals: 9, label: "Solana" },
  USDC: {
    symbol: "USDC",
    chain: "ETH",
    thorAsset: "ETH.USDC-0XA0B86991C6218B36C1D19D4A2E9EB0CE3606EB48",
    decimals: 6,
    label: "USDC (Ethereum)",
  },
  BTC: { symbol: "BTC", chain: "BTC", thorAsset: "BTC.BTC", decimals: 8, label: "Bitcoin" },
  ETH: { symbol: "ETH", chain: "ETH", thorAsset: "ETH.ETH", decimals: 18, label: "Ethereum" },
  ZEC: { symbol: "ZEC", chain: "ZEC", thorAsset: "ZEC.ZEC", decimals: 8, label: "Zcash" },
  LTC: { symbol: "LTC", chain: "LTC", thorAsset: "LTC.LTC", decimals: 8, label: "Litecoin" },
  XMR: { symbol: "XMR", chain: "XMR", thorAsset: "XMR.XMR", decimals: 12, label: "Monero" },
};

/** Exact floor conversion from native base units to THORChain 1e8 base units. */
export function nativeToThor1e8(symbol: AssetSymbol, nativeAmount: bigint): bigint {
  const dec = ASSETS[symbol].decimals;
  if (dec === 8) return nativeAmount;
  if (dec > 8) return nativeAmount / 10n ** BigInt(dec - 8);
  return nativeAmount * 10n ** BigInt(8 - dec);
}

/** Exact conversion from THORChain 1e8 base units to native base units. */
export function thor1e8ToNative(symbol: AssetSymbol, amount1e8: bigint): bigint {
  const dec = ASSETS[symbol].decimals;
  if (dec === 8) return amount1e8;
  if (dec > 8) return amount1e8 * 10n ** BigInt(dec - 8);
  return amount1e8 / 10n ** BigInt(8 - dec);
}

/** Client-side address shape check before quoting/routing; XMR uses wasm point validation. */
export function validateAssetAddress(
  symbol: AssetSymbol,
  address: string,
  validateXmr?: (addr: string) => void,
): string | null {
  const a = address.trim();
  if (!a) return `Enter a ${symbol} destination address.`;
  switch (symbol) {
    case "SOL":
      return /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(a) ? null : "Invalid Solana address (expected base58 pubkey).";
    case "ETH":
    case "USDC":
      return /^0x[0-9a-fA-F]{40}$/.test(a) ? null : `Invalid ${symbol} address (expected 0x + 40 hex chars).`;
    case "BTC":
      return /^(bc1[a-z0-9]{25,87}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(a)
        ? null
        : "Invalid Bitcoin mainnet address.";
    case "ZEC":
      return /^(t1[1-9A-HJ-NP-Za-km-z]{33}|t3[1-9A-HJ-NP-Za-km-z]{33}|zs1[a-z0-9]{75}|u1[a-z0-9]{60,220})$/.test(a)
        ? null
        : "Invalid Zcash address (expected t1/t3/zs1/u1).";
    case "LTC":
      return /^(ltc1[a-z0-9]{25,87}|[LM3][a-km-zA-HJ-NP-Z1-9]{25,34})$/.test(a)
        ? null
        : "Invalid Litecoin mainnet address.";
    case "XMR":
      if (validateXmr) {
        try {
          validateXmr(a);
          return null;
        } catch (e) {
          return (e as Error).message || "Invalid Monero address.";
        }
      }
      return /^4[1-9A-HJ-NP-Za-km-z]{94}$/.test(a) ? null : "Invalid Monero mainnet standard address.";
  }
}
