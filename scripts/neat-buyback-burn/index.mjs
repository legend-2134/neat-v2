#!/usr/bin/env node
/**
 * Neat Automated 50% Buy-and-Burn Service (`neat-buyback-burn`)
 *
 * Non-custodial, zero-PII fee burner for `$Neat` (`62j4hTUNWYJLi3JTVanJuE9KYHJcpd7wrk3oYf5L9mMX`):
 * 1. Polls `intents.near` (`mt_batch_balance_of`) for the collector's 50% Leg 1 `appFees`
 *    (`nep141:sol.omft.near` & `nep141:sol-...usdc.omft.near`) and submits native NEAR
 *    `intents.near.ft_withdraw` (`memo: "WITHDRAW_TO:<SOL_COLLECTOR>"`) when thresholds are met.
 * 2. Monitors the Solana collector wallet for native SOL and SPL USDC balances, chunks large
 *    balances with anti-sandwich slippage guards, and swaps into `$Neat` via Jupiter v1.
 * 3. Permanently destroys 100% of acquired `$Neat` via native SPL Token (`Tokenkeg`) `Burn`
 *    (opcode `8`), logging every confirmed tx signature to `burns.jsonl`.
 *
 * Keys live strictly outside git at `NEAT_BURN_KEYFILE` (default `/home/qwen/.config/neat-burn/collector.json`, mode 0600).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const {
  Connection,
  Keypair,
  PublicKey,
  Transaction,
  TransactionInstruction,
  VersionedTransaction,
} = require(path.resolve(path.dirname(new URL(import.meta.url).pathname), "../../apps/web/node_modules/@solana/web3.js"));

export const NEAT_MINT = "62j4hTUNWYJLi3JTVanJuE9KYHJcpd7wrk3oYf5L9mMX";
export const SOL_MINT = "So11111111111111111111111111111111111111112";
export const SOL_USDC_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
export const SPL_TOKEN_PROGRAM_ID = new PublicKey("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");

export const NEAR_RPC_URL = process.env.NEAR_RPC_URL || "https://rpc.mainnet.near.org";
export const SOLANA_RPC_URL = process.env.SOLANA_RPC_URL || "https://api.mainnet-beta.solana.com";
export const JUPITER_API_BASE = process.env.JUPITER_API_BASE || "https://lite-api.jup.ag/swap/v1";

export const NEAR_INTENTS_SOL_TOKEN = "sol.omft.near";
export const NEAR_INTENTS_USDC_TOKEN = "sol-5ce3bf3a31af18be40ba30f721101b4341690186.omft.near";

const KEYFILE_PATH = process.env.NEAT_BURN_KEYFILE || "/home/qwen/.config/neat-burn/collector.json";
const LEDGER_PATH = process.env.NEAT_BURN_LEDGER || "/home/qwen/.config/neat-burn/burns.jsonl";

const MIN_SOL_SWAP_LAMPORTS = BigInt(process.env.MIN_SOL_SWAP_LAMPORTS || "50000000"); // 0.05 SOL
const MAX_SOL_CHUNK_LAMPORTS = BigInt(process.env.MAX_SOL_CHUNK_LAMPORTS || "500000000"); // 0.50 SOL max/chunk
const SOL_GAS_RESERVE_LAMPORTS = BigInt(process.env.SOL_GAS_RESERVE_LAMPORTS || "25000000"); // 0.025 SOL reserve
const MIN_USDC_SWAP_MICRO = BigInt(process.env.MIN_USDC_SWAP_MICRO || "5000000"); // $5.00 USDC
const MAX_USDC_CHUNK_MICRO = BigInt(process.env.MAX_USDC_CHUNK_MICRO || "30000000"); // $30.00 USDC max/chunk
const MAX_SLIPPAGE_BPS = Number(process.env.MAX_SLIPPAGE_BPS || "250"); // 2.5%
const MIN_NEAR_GAS_YOCTO = 10_000_000_000_000_000_000_000n; // 0.01 NEAR

const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function base58Decode(str) {
  let num = 0n;
  for (const ch of str) {
    const idx = B58_ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error(`Invalid base58 character: ${ch}`);
    num = num * 58n + BigInt(idx);
  }
  const bytes = [];
  while (num > 0n) {
    bytes.push(Number(num & 0xffn));
    num >>= 8n;
  }
  bytes.reverse();
  let leadingZeros = 0;
  for (const ch of str) {
    if (ch === "1") leadingZeros++;
    else break;
  }
  return Buffer.concat([Buffer.alloc(leadingZeros), Buffer.from(bytes)]);
}

function base58Encode(buf) {
  let num = 0n;
  for (const b of buf) num = (num << 8n) + BigInt(b);
  let out = "";
  while (num > 0n) {
    out = B58_ALPHABET[Number(num % 58n)] + out;
    num /= 58n;
  }
  for (const b of buf) {
    if (b === 0) out = "1" + out;
    else break;
  }
  return out || "1";
}

function borshU32(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n, 0);
  return b;
}

function borshU64(n) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n), 0);
  return b;
}

function borshU128(n) {
  const v = BigInt(n);
  const b = Buffer.alloc(16);
  b.writeBigUInt64LE(v & 0xffffffffffffffffn, 0);
  b.writeBigUInt64LE(v >> 64n, 8);
  return b;
}

function borshString(s) {
  const raw = Buffer.from(s, "utf8");
  return Buffer.concat([borshU32(raw.length), raw]);
}

function borshBytes(buf) {
  return Buffer.concat([borshU32(buf.length), buf]);
}

/**
 * Builds and signs a canonical NEAR `SignedTransaction` calling `intents.near.ft_withdraw`
 * with `deposit = 1 yoctoNEAR` and `gas = 100 TGas`.
 */
export function buildSignedNearFtWithdrawTx({
  signerId,
  publicKey32,
  privateSeed32,
  nonce,
  blockHashB58,
  tokenContract,
  amount,
  solanaRecipient,
}) {
  const argsJson = JSON.stringify({
    token: tokenContract,
    receiver_id: tokenContract,
    amount: String(amount),
    memo: `WITHDRAW_TO:${solanaRecipient}`,
  });
  const argsBuf = Buffer.from(argsJson, "utf8");
  const blockHash32 = base58Decode(blockHashB58);
  if (blockHash32.length !== 32) throw new Error(`Expected 32-byte NEAR blockHash, got ${blockHash32.length}`);

  // NEAR Action::FunctionCall (enum tag = 2)
  const action = Buffer.concat([
    Buffer.from([2]),
    borshString("ft_withdraw"),
    borshBytes(argsBuf),
    borshU64(100_000_000_000_000n), // 100 TGas
    borshU128(1n), // 1 yoctoNEAR
  ]);

  // NEAR Transaction struct (Borsh)
  const txBorsh = Buffer.concat([
    borshString(signerId),
    Buffer.from([0]), // PublicKey::ED25519 tag = 0
    publicKey32,
    borshU64(nonce),
    borshString("intents.near"),
    blockHash32,
    borshU32(1), // actions.len() == 1
    action,
  ]);

  // Ed25519 sign SHA-256(txBorsh) using PKCS#8 DER wrapper for 32-byte seed
  const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  const keyObj = crypto.createPrivateKey({
    key: Buffer.concat([pkcs8Prefix, privateSeed32]),
    format: "der",
    type: "pkcs8",
  });
  const txHash = crypto.createHash("sha256").update(txBorsh).digest();
  const sig64 = crypto.sign(null, txHash, keyObj);

  // NEAR SignedTransaction = Transaction || Signature::ED25519 (tag = 0 || 64 bytes)
  const signedBorsh = Buffer.concat([txBorsh, Buffer.from([0]), sig64]);
  return {
    txHashB58: base58Encode(txHash),
    signedTxBase64: signedBorsh.toString("base64"),
  };
}

/** Builds a native SPL Token (`Tokenkeg`) `Burn` instruction (opcode 8, 9 bytes data). */
export function buildSplBurnInstruction({ tokenAccount, mint, owner, amount }) {
  const data = Buffer.alloc(9);
  data.writeUInt8(8, 0); // TokenInstruction::Burn
  data.writeBigUInt64LE(BigInt(amount), 1);
  return new TransactionInstruction({
    programId: SPL_TOKEN_PROGRAM_ID,
    keys: [
      { pubkey: new PublicKey(tokenAccount), isSigner: false, isWritable: true },
      { pubkey: new PublicKey(mint), isSigner: false, isWritable: true },
      { pubkey: new PublicKey(owner), isSigner: true, isWritable: false },
    ],
    data,
  });
}

function loadCollectorKey() {
  if (!fs.existsSync(KEYFILE_PATH)) {
    throw new Error(`Burn collector keyfile missing at ${KEYFILE_PATH}`);
  }
  const raw = JSON.parse(fs.readFileSync(KEYFILE_PATH, "utf8"));
  const secret64 = Uint8Array.from(raw.secretKeySolana64);
  if (secret64.length !== 64) throw new Error("Invalid 64-byte Solana secret key");
  const solKeypair = Keypair.fromSecretKey(secret64);
  const publicKey32 = Buffer.from(solKeypair.publicKey.toBytes());
  const privateSeed32 = Buffer.from(secret64.subarray(0, 32));
  return {
    solKeypair,
    solanaAddress: solKeypair.publicKey.toBase58(),
    nearImplicitAccountId: publicKey32.toString("hex"),
    publicKey32,
    privateSeed32,
  };
}

async function nearRpc(method, params) {
  const res = await fetch(NEAR_RPC_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    signal: AbortSignal.timeout(12_000),
  });
  const j = await res.json();
  if (j.error) throw new Error(`NEAR RPC ${method} error: ${JSON.stringify(j.error)}`);
  return j.result;
}

function appendLedger(entry) {
  fs.mkdirSync(path.dirname(LEDGER_PATH), { recursive: true });
  fs.appendFileSync(LEDGER_PATH, JSON.stringify({ ts: new Date().toISOString(), ...entry }) + "\n", {
    mode: 0o600,
  });
}

async function checkAndWithdrawIntentsNear(collector, dryRun) {
  const argsBase64 = Buffer.from(
    JSON.stringify({
      account_id: collector.nearImplicitAccountId,
      token_ids: [
        `nep141:${NEAR_INTENTS_SOL_TOKEN}`,
        `nep141:${NEAR_INTENTS_USDC_TOKEN}`,
      ],
    }),
  ).toString("base64");

  const balRes = await nearRpc("query", {
    request_type: "call_function",
    finality: "final",
    account_id: "intents.near",
    method_name: "mt_batch_balance_of",
    args_base64: argsBase64,
  });
  const [solRaw, usdcRaw] = JSON.parse(Buffer.from(balRes.result).toString("utf8"));
  const intentsSol = BigInt(solRaw || "0");
  const intentsUsdc = BigInt(usdcRaw || "0");

  console.log(
    JSON.stringify({
      event: "intents_near_balance",
      nearAccount: collector.nearImplicitAccountId,
      intentsSol: (Number(intentsSol) / 1e9).toFixed(6),
      intentsUsdc: (Number(intentsUsdc) / 1e6).toFixed(2),
    }),
  );

  const withdraws = [];
  if (intentsSol >= MIN_SOL_SWAP_LAMPORTS) {
    withdraws.push({ token: NEAR_INTENTS_SOL_TOKEN, amount: intentsSol, label: "SOL" });
  }
  if (intentsUsdc >= MIN_USDC_SWAP_MICRO) {
    withdraws.push({ token: NEAR_INTENTS_USDC_TOKEN, amount: intentsUsdc, label: "USDC" });
  }
  if (!withdraws.length) return;

  // Check native NEAR gas balance on the implicit account
  let nearBalanceYocto = 0n;
  try {
    const acct = await nearRpc("query", {
      request_type: "view_account",
      finality: "final",
      account_id: collector.nearImplicitAccountId,
    });
    nearBalanceYocto = BigInt(acct.amount || "0");
  } catch {
    nearBalanceYocto = 0n;
  }

  if (nearBalanceYocto < MIN_NEAR_GAS_YOCTO) {
    console.warn(
      JSON.stringify({
        event: "near_gas_needed",
        nearAccount: collector.nearImplicitAccountId,
        currentNear: (Number(nearBalanceYocto) / 1e24).toFixed(4),
        message: "Send >= 0.05 NEAR to implicit account to enable automated intents.near withdrawals",
      }),
    );
    return;
  }

  const pubB58 = `ed25519:${base58Encode(collector.publicKey32)}`;
  const ak = await nearRpc("query", {
    request_type: "view_access_key",
    finality: "final",
    account_id: collector.nearImplicitAccountId,
    public_key: pubB58,
  });
  let nextNonce = BigInt(ak.nonce) + 1n;

  for (const w of withdraws) {
    const built = buildSignedNearFtWithdrawTx({
      signerId: collector.nearImplicitAccountId,
      publicKey32: collector.publicKey32,
      privateSeed32: collector.privateSeed32,
      nonce: nextNonce,
      blockHashB58: ak.block_hash,
      tokenContract: w.token,
      amount: w.amount,
      solanaRecipient: collector.solanaAddress,
    });
    nextNonce += 1n;

    if (dryRun) {
      console.log(
        JSON.stringify({
          event: "dry_run_intents_withdraw",
          asset: w.label,
          amount: w.amount.toString(),
          txHash: built.txHashB58,
        }),
      );
      continue;
    }

    const txRes = await nearRpc("broadcast_tx_commit", [built.signedTxBase64]);
    const txHash = txRes?.transaction_outcome?.id || built.txHashB58;
    console.log(JSON.stringify({ event: "intents_withdraw_confirmed", asset: w.label, amount: w.amount.toString(), txHash }));
    appendLedger({ type: "intents_withdraw", asset: w.label, amount: w.amount.toString(), nearTx: txHash });
  }
}

async function swapViaJupiter(connection, collector, inputMint, amountBaseUnits, dryRun) {
  const quoteUrl =
    `${JUPITER_API_BASE}/quote?inputMint=${inputMint}&outputMint=${NEAT_MINT}` +
    `&amount=${amountBaseUnits.toString()}&slippageBps=${MAX_SLIPPAGE_BPS}&restrictIntermediateTokens=true`;
  const qRes = await fetch(quoteUrl, { signal: AbortSignal.timeout(12_000) });
  if (!qRes.ok) throw new Error(`Jupiter quote HTTP ${qRes.status}: ${(await qRes.text()).slice(0, 160)}`);
  const quoteResponse = await qRes.json();
  if (!quoteResponse?.outAmount || BigInt(quoteResponse.outAmount) <= 0n) {
    throw new Error("Jupiter returned zero $Neat output");
  }

  console.log(
    JSON.stringify({
      event: dryRun ? "dry_run_jupiter_quote" : "jupiter_quote",
      inputMint,
      inAmount: amountBaseUnits.toString(),
      expectedNeatOut: (Number(quoteResponse.outAmount) / 1e6).toFixed(2),
      priceImpactPct: quoteResponse.priceImpactPct,
    }),
  );
  if (dryRun) return null;

  const sRes = await fetch(`${JUPITER_API_BASE}/swap`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      quoteResponse,
      userPublicKey: collector.solanaAddress,
      wrapAndUnwrapSol: true,
      dynamicComputeUnitLimit: true,
      prioritizationFeeLamports: "auto",
    }),
    signal: AbortSignal.timeout(15_000),
  });
  if (!sRes.ok) throw new Error(`Jupiter swap HTTP ${sRes.status}: ${(await sRes.text()).slice(0, 160)}`);
  const swapJson = await sRes.json();
  if (!swapJson?.swapTransaction) throw new Error("Jupiter swap missing swapTransaction");

  const txBuf = Buffer.from(swapJson.swapTransaction, "base64");
  const tx = VersionedTransaction.deserialize(txBuf);
  tx.sign([collector.solKeypair]);

  const sig = await connection.sendRawTransaction(tx.serialize(), {
    skipPreflight: false,
    maxRetries: 3,
  });
  const latest = await connection.getLatestBlockhash("confirmed");
  await connection.confirmTransaction({ signature: sig, ...latest }, "confirmed");
  console.log(JSON.stringify({ event: "jupiter_swap_confirmed", inputMint, inAmount: amountBaseUnits.toString(), swapTx: sig }));
  appendLedger({ type: "swap", inputMint, inAmount: amountBaseUnits.toString(), expectedNeatOut: quoteResponse.outAmount, swapTx: sig });
  return sig;
}

async function burnAllCollectorNeat(connection, collector, dryRun) {
  const accts = await connection.getParsedTokenAccountsByOwner(
    collector.solKeypair.publicKey,
    { mint: new PublicKey(NEAT_MINT) },
    "confirmed",
  );
  for (const acct of accts.value) {
    const rawAmount = BigInt(acct.account.data.parsed?.info?.tokenAmount?.amount || "0");
    if (rawAmount <= 0n) continue;
    const uiAmount = (Number(rawAmount) / 1e6).toFixed(6);
    const ix = buildSplBurnInstruction({
      tokenAccount: acct.pubkey.toBase58(),
      mint: NEAT_MINT,
      owner: collector.solanaAddress,
      amount: rawAmount,
    });
    if (dryRun) {
      console.log(JSON.stringify({ event: "dry_run_spl_burn", tokenAccount: acct.pubkey.toBase58(), amountUi: uiAmount }));
      continue;
    }
    const tx = new Transaction().add(ix);
    const latest = await connection.getLatestBlockhash("confirmed");
    tx.recentBlockhash = latest.blockhash;
    tx.feePayer = collector.solKeypair.publicKey;
    tx.sign(collector.solKeypair);
    const sig = await connection.sendRawTransaction(tx.serialize(), { skipPreflight: false, maxRetries: 3 });
    await connection.confirmTransaction({ signature: sig, ...latest }, "confirmed");
    console.log(JSON.stringify({ event: "spl_burn_confirmed", mint: NEAT_MINT, amountRaw: rawAmount.toString(), amountUi: uiAmount, burnTx: sig }));
    appendLedger({ type: "burn", mint: NEAT_MINT, amountRaw: rawAmount.toString(), amountUi: uiAmount, burnTx: sig });
  }
}

export async function runCycle({ dryRun = false } = {}) {
  const collector = loadCollectorKey();
  const connection = new Connection(SOLANA_RPC_URL, "confirmed");

  // 1. Check & withdraw accrued 50% Leg 1 appFees from intents.near
  try {
    await checkAndWithdrawIntentsNear(collector, dryRun);
  } catch (e) {
    console.error(JSON.stringify({ event: "intents_near_error", error: String(e?.message || e) }));
  }

  // 2. Burn any $Neat already sitting in the collector's ATA
  await burnAllCollectorNeat(connection, collector, dryRun);

  // 3. Check Solana SPL USDC balance and swap a safe chunk -> $Neat -> Burn
  const usdcAccts = await connection.getParsedTokenAccountsByOwner(
    collector.solKeypair.publicKey,
    { mint: new PublicKey(SOL_USDC_MINT) },
    "confirmed",
  );
  let usdcBalance = 0n;
  for (const a of usdcAccts.value) {
    usdcBalance += BigInt(a.account.data.parsed?.info?.tokenAmount?.amount || "0");
  }

  // 4. Check Solana native SOL balance
  const solBalance = BigInt(await connection.getBalance(collector.solKeypair.publicKey, "confirmed"));
  const spendableSol =
    solBalance > SOL_GAS_RESERVE_LAMPORTS ? solBalance - SOL_GAS_RESERVE_LAMPORTS : 0n;

  console.log(
    JSON.stringify({
      event: "solana_collector_balance",
      solanaAddress: collector.solanaAddress,
      sol: (Number(solBalance) / 1e9).toFixed(6),
      spendableSol: (Number(spendableSol) / 1e9).toFixed(6),
      usdc: (Number(usdcBalance) / 1e6).toFixed(2),
    }),
  );

  if (usdcBalance >= MIN_USDC_SWAP_MICRO && solBalance >= 5_000_000n) {
    const chunk = usdcBalance > MAX_USDC_CHUNK_MICRO ? MAX_USDC_CHUNK_MICRO : usdcBalance;
    await swapViaJupiter(connection, collector, SOL_USDC_MINT, chunk, dryRun);
    if (!dryRun) await burnAllCollectorNeat(connection, collector, false);
  }

  if (spendableSol >= MIN_SOL_SWAP_LAMPORTS) {
    const chunk = spendableSol > MAX_SOL_CHUNK_LAMPORTS ? MAX_SOL_CHUNK_LAMPORTS : spendableSol;
    await swapViaJupiter(connection, collector, SOL_MINT, chunk, dryRun);
    if (!dryRun) await burnAllCollectorNeat(connection, collector, false);
  }
}

async function main() {
  const args = new Set(process.argv.slice(2));
  const dryRun = args.has("--dry-run");
  const once = args.has("--once") || dryRun;

  const collector = loadCollectorKey();
  console.log(
    JSON.stringify({
      event: "neat_buyback_burn_start",
      mode: dryRun ? "dry-run" : once ? "once" : "daemon",
      mint: NEAT_MINT,
      solanaAddress: collector.solanaAddress,
      nearImplicitAccountId: collector.nearImplicitAccountId,
    }),
  );

  if (once) {
    await runCycle({ dryRun });
    return;
  }

  while (true) {
    try {
      await runCycle({ dryRun: false });
    } catch (e) {
      console.error(JSON.stringify({ event: "cycle_error", error: String(e?.message || e) }));
    }
    // Randomized 3-6 minute poll jitter so MEV bots cannot front-run fixed intervals
    const sleepMs = (180 + Math.floor(Math.random() * 180)) * 1000;
    await new Promise((r) => setTimeout(r, sleepMs));
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((e) => {
    console.error(JSON.stringify({ event: "fatal", error: String(e?.message || e) }));
    process.exit(1);
  });
}
