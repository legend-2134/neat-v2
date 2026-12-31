//! Native SOL Deposit Fee Splitter inside Intel TDX:
//! - Derives a deterministic single-use Ed25519 Solana deposit address per job (`job_sol_ingress_addr`)
//!   strictly from the ROFL KMS seed + `jobId` (identical across replicas, `ZeroizeOnDrop`).
//! - Atomically splits every clean SOL deposit in ONE Solana transaction (`5,000` lamports tx fee):
//!     * `15 bps` (`0.15%`) → Neat Treasury (`2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg`)
//!     * `15 bps` (`0.15%`) → `$Neat` Auto Buy-and-Burn Collector (`4k9zxa1PLucEeMrC5bof5Ba8u9kAEtobSET4qsQwD22k`)
//!     * `99.70%` minus `5,000` lamports → `forward_dest` (NEAR Intents deposit address or `Wallet B`)
//! - If compliance screening flags the deposit origin, builds a 100% origin refund tx (`deposit - 5,000`)
//!   straight back to the sender's Solana wallet so flagged funds NEVER enter Monero.

use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Immutable, upgrade-authority-burned (`--final`) Solana SBF 0.50% fee-router program ID.
/// Enforces `25 bps` Treasury + `25 bps` `$Neat` Auto-Buyback & Burn on-chain at the program level!
pub const NEAT_FEE_ROUTER_PROGRAM_ID: &str = "4SwB5aiV3bQb2Pdzq7sUPW7B7nAjYwdbo56LZTXuEzyY";
/// Previous immutable v1 SBF fee router (recognized during in-flight recovery checks).
pub const PREV_NEAT_FEE_ROUTER_PROGRAM_ID: &str = "FJnLdBNxN9L44ZEe2vRzAu2TL6EDB8XAdK5GFBNtQewR";
/// Immutable Neat Solana Treasury address (`25 bps` = `0.25%`).
pub const NEAT_TREASURY_SOL_ADDR: &str = "2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg";
/// Immutable `$Neat` SPL automated buy-and-burn collector address (`25 bps` = `0.25%`).
pub const NEAT_BURN_COLLECTOR_SOL_ADDR: &str = "4k9zxa1PLucEeMrC5bof5Ba8u9kAEtobSET4qsQwD22k";
/// Solana System Program ID (`11111111111111111111111111111111` = 32 zero bytes).
pub const SOLANA_SYSTEM_PROGRAM_ID: [u8; 32] = [0u8; 32];
/// Solana ComputeBudget Program ID (`ComputeBudget111111111111111111111111111111`).
pub const SOLANA_COMPUTE_BUDGET_PROGRAM_ID: &str = "ComputeBudget111111111111111111111111111111";
/// Helius Solana Privacy Program (Zolana SPP) on Solana Mainnet.
pub const HELIUS_SPR_PROGRAM_ID: &str = "ring1GaLCuJnkUMVkX2JeZLTTX17wKsV4fZmPVzXANW";
/// Helius Default Ring State Merkle Tree on Solana Mainnet.
pub const HELIUS_STATE_TREE_ADDR: &str = "777pvSGe5LaBd9nCczvE2FXEauiwtfGJ5XRpjKyniGor";
/// Helius Native SOL Interface PDA on Solana Mainnet.
pub const HELIUS_SOL_INTERFACE_ADDR: &str = "CiNmas621VuyofiDSrEPfTXHKrdZuB6jMKECyNiMpLXE";
/// Helius `InstructionTag::Deposit` discriminant byte.
pub const HELIUS_IX_TAG_DEPOSIT: u8 = 15;
/// Compute unit limit for ComputeBudget + Helius proofless deposit (~38k CU actual).
pub const HELIUS_DEPOSIT_CU_LIMIT: u32 = 100_000;
/// Default priority fee (25,000 microlamports/CU = 2,500 lamports at 100k CU).
pub const HELIUS_DEFAULT_CU_PRICE_MICRO_LAMPORTS: u64 = 25_000;

pub const NEAT_TREASURY_FEE_BPS: u64 = 25;
pub const NEAT_BURN_FEE_BPS: u64 = 25;
pub const NEAT_TOTAL_FEE_BPS: u64 = NEAT_TREASURY_FEE_BPS + NEAT_BURN_FEE_BPS;
pub const SOLANA_BASE_TX_FEE_LAMPORTS: u64 = 5_000;

/// Cloneable zeroizing wrapper around the enclave KMS Solana ingress seed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EnclaveSolIngressSeed {
    seed: [u8; 32],
}

impl EnclaveSolIngressSeed {
    pub fn from_bytes(seed: [u8; 32]) -> Self {
        Self { seed }
    }

    pub fn derive_job_key(&self, job_id: &[u8; 32]) -> Result<JobSolIngressKey, &'static str> {
        JobSolIngressKey::derive(&self.seed, job_id)
    }
}
/// Solana 0-byte System Account rent-exempt minimum (`~0.000891 SOL`).
/// Both `NEAT_TREASURY_SOL_ADDR` and `NEAT_BURN_COLLECTOR_SOL_ADDR` MUST remain funded above this
/// floor (and origin refunds to brand-new accounts must meet this floor) to prevent `InsufficientFundsForRent`.
pub const SOLANA_RENT_EXEMPT_MIN_LAMPORTS: u64 = 890_880;
/// Minimum deposit accepted for automatic fee split + swap forwarding (`0.01 SOL`).
pub const MIN_SPLIT_DEPOSIT_LAMPORTS: u64 = 10_000_000;

/// Exact lamport allocation for a single atomic Solana fee-split + forward transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SolFeeSplitAllocation {
    pub deposit_lamports: u64,
    pub treasury_lamports: u64,
    pub burn_lamports: u64,
    pub forward_lamports: u64,
    pub tx_fee_lamports: u64,
}

/// Compute exact integer lamport fee split satisfying strict conservation:
/// `treasury + burn + forward + tx_fee == deposit_lamports`.
pub fn compute_sol_fee_split(deposit_lamports: u64) -> Result<SolFeeSplitAllocation, &'static str> {
    if deposit_lamports < MIN_SPLIT_DEPOSIT_LAMPORTS {
        return Err("deposit_below_minimum");
    }
    let treasury_lamports =
        ((deposit_lamports as u128 * NEAT_TREASURY_FEE_BPS as u128) / 10_000u128) as u64;
    let burn_lamports =
        ((deposit_lamports as u128 * NEAT_BURN_FEE_BPS as u128) / 10_000u128) as u64;
    let total_deduction = treasury_lamports
        .checked_add(burn_lamports)
        .and_then(|v| v.checked_add(SOLANA_BASE_TX_FEE_LAMPORTS))
        .ok_or("fee_overflow")?;
    if deposit_lamports <= total_deduction {
        return Err("deposit_insufficient_for_fees");
    }
    let forward_lamports = deposit_lamports - total_deduction;
    Ok(SolFeeSplitAllocation {
        deposit_lamports,
        treasury_lamports,
        burn_lamports,
        forward_lamports,
        tx_fee_lamports: SOLANA_BASE_TX_FEE_LAMPORTS,
    })
}

/// Ephemeral per-job Ed25519 Solana ingress keypair (`ZeroizeOnDrop`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct JobSolIngressKey {
    secret_bytes: [u8; 32],
    #[zeroize(skip)]
    pub pubkey_bytes: [u8; 32],
}

impl JobSolIngressKey {
    pub fn derive(enclave_sol_seed: &[u8; 32], job_id: &[u8; 32]) -> Result<Self, &'static str> {
        Self::derive_with_domain(b"neat-zec-sol-ingress-v1", enclave_sol_seed, job_id)
    }

    pub fn derive_egress(
        enclave_sol_seed: &[u8; 32],
        job_id: &[u8; 32],
    ) -> Result<Self, &'static str> {
        Self::derive_with_domain(b"neat-zec-sol-egress-v1", enclave_sol_seed, job_id)
    }

    pub fn derive_leg1_refund(
        enclave_sol_seed: &[u8; 32],
        job_id: &[u8; 32],
    ) -> Result<Self, &'static str> {
        Self::derive_with_domain(b"neat-zec-sol-leg1-refund-v1", enclave_sol_seed, job_id)
    }

    fn derive_with_domain(
        salt: &[u8],
        enclave_sol_seed: &[u8; 32],
        job_id: &[u8; 32],
    ) -> Result<Self, &'static str> {
        if *job_id == [0u8; 32] {
            return Err("zero_job_id");
        }
        let hk = Hkdf::<Sha256>::new(Some(salt), enclave_sol_seed);
        let mut sk_bytes = [0u8; 32];
        hk.expand(job_id, &mut sk_bytes).map_err(|_| "hkdf_err")?;
        let sk = SigningKey::from_bytes(&sk_bytes);
        let pk_bytes = sk.verifying_key().to_bytes();
        Ok(Self {
            secret_bytes: sk_bytes,
            pubkey_bytes: pk_bytes,
        })
    }

    pub fn from_secret_bytes(secret_bytes: [u8; 32]) -> Self {
        let sk = SigningKey::from_bytes(&secret_bytes);
        let pubkey_bytes = sk.verifying_key().to_bytes();
        Self {
            secret_bytes,
            pubkey_bytes,
        }
    }

    pub fn address_base58(&self) -> String {
        bs58::encode(self.pubkey_bytes).into_string()
    }

    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.secret_bytes)
    }
}

pub fn decode_solana_pubkey(addr: &str) -> Result<[u8; 32], &'static str> {
    let raw = bs58::decode(addr.trim())
        .into_vec()
        .map_err(|_| "invalid_solana_base58")?;
    if raw.len() != 32 {
        return Err("invalid_solana_pubkey_len");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    if out == [0u8; 32] {
        return Err("zero_solana_pubkey");
    }
    Ok(out)
}

fn push_short_vec_u16(out: &mut Vec<u8>, mut val: usize) {
    loop {
        let mut elem = (val & 0x7f) as u8;
        val >>= 7;
        if val == 0 {
            out.push(elem);
            break;
        } else {
            elem |= 0x80;
            out.push(elem);
        }
    }
}

fn build_system_transfer_tx(
    payer: &JobSolIngressKey,
    recent_blockhash: &[u8; 32],
    transfers: &[([u8; 32], u64)],
) -> Result<Vec<u8>, &'static str> {
    if transfers.is_empty() {
        return Err("empty_transfers");
    }
    // Account keys ordering:
    //   [0] payer (writable signer)
    //   [1..=k] unique writable non-signer recipients
    //   [k+1] SystemProgram (readonly non-signer)
    let mut keys: Vec<[u8; 32]> = vec![payer.pubkey_bytes];
    let mut recipient_indices: Vec<(u8, u64)> = Vec::with_capacity(transfers.len());

    for &(dest, lamports) in transfers {
        if lamports == 0 {
            continue;
        }
        if dest == payer.pubkey_bytes || dest == SOLANA_SYSTEM_PROGRAM_ID {
            return Err("invalid_transfer_recipient");
        }
        let idx = match keys.iter().position(|k| *k == dest) {
            Some(i) => i,
            None => {
                keys.push(dest);
                keys.len() - 1
            }
        };
        recipient_indices.push((idx as u8, lamports));
    }
    if recipient_indices.is_empty() {
        return Err("zero_value_transfers");
    }
    if keys.len() >= 254 {
        return Err("too_many_account_keys");
    }
    let sys_prog_idx = keys.len() as u8;
    keys.push(SOLANA_SYSTEM_PROGRAM_ID);

    // Serialize legacy Solana Message
    let mut msg = Vec::with_capacity(128 + keys.len() * 32 + recipient_indices.len() * 18);
    // Header: num_required_signatures=1, num_readonly_signed=0, num_readonly_unsigned=1 (SystemProgram)
    msg.push(1);
    msg.push(0);
    msg.push(1);

    push_short_vec_u16(&mut msg, keys.len());
    for k in &keys {
        msg.extend_from_slice(k);
    }
    msg.extend_from_slice(recent_blockhash);

    push_short_vec_u16(&mut msg, recipient_indices.len());
    for (dest_idx, lamports) in recipient_indices {
        msg.push(sys_prog_idx); // program_id_index
        push_short_vec_u16(&mut msg, 2); // accounts: [from=0, to=dest_idx]
        msg.push(0);
        msg.push(dest_idx);
        push_short_vec_u16(&mut msg, 12); // SystemInstruction::Transfer = u32(2) + u64(lamports) LE
        msg.extend_from_slice(&2u32.to_le_bytes());
        msg.extend_from_slice(&lamports.to_le_bytes());
    }

    let sig = payer.signing_key().sign(&msg).to_bytes();
    let mut tx = Vec::with_capacity(1 + 64 + msg.len());
    push_short_vec_u16(&mut tx, 1);
    tx.extend_from_slice(&sig);
    tx.extend_from_slice(&msg);
    Ok(tx)
}

/// Build a signed atomic Solana transaction splitting `deposit_lamports` into:
///   - `0.15%` → `treasury_sink_addr` (defaults to `NEAT_TREASURY_SOL_ADDR` or per-epoch stealth sink)
///   - `0.15%` → `burn_sink_addr` (defaults to `NEAT_BURN_COLLECTOR_SOL_ADDR` or per-epoch stealth sink)
///   - `99.70% - 5000` → `forward_dest_addr` (ingress NEAR Intents deposit address ONLY — NEVER used on `Wallet B` exits!)
pub fn build_signed_sol_fee_split_tx_with_sinks(
    payer: &JobSolIngressKey,
    recent_blockhash: &[u8; 32],
    deposit_lamports: u64,
    treasury_sink_addr: &str,
    burn_sink_addr: &str,
    forward_dest_addr: &str,
) -> Result<(Vec<u8>, SolFeeSplitAllocation), &'static str> {
    let alloc = compute_sol_fee_split(deposit_lamports)?;
    let treasury = decode_solana_pubkey(treasury_sink_addr)?;
    let burn = decode_solana_pubkey(burn_sink_addr)?;
    let forward = decode_solana_pubkey(forward_dest_addr)?;
    if forward == treasury || forward == burn {
        return Err("forward_dest_collides_with_fee_sink");
    }

    let tx = build_system_transfer_tx(
        payer,
        recent_blockhash,
        &[
            (treasury, alloc.treasury_lamports),
            (burn, alloc.burn_lamports),
            (forward, alloc.forward_lamports),
        ],
    )?;
    Ok((tx, alloc))
}

/// Build a signed legacy Solana transaction invoking the immutable on-chain SBF `neat-fee-router`
/// (`4SwB5aiV3bQb2Pdzq7sUPW7B7nAjYwdbo56LZTXuEzyY`, OtterSec-verified, embedded security.txt, `Authority: none`), atomically splitting `0.50%`
/// (`25 bps` Treasury + `25 bps` `$Neat` Burn) and forwarding `99.50%` to `forward_dest` (or keeping
/// `99.50%` on `payer` when `forward_dest` is `None`).
fn build_fee_router_sbf_tx(
    payer: &JobSolIngressKey,
    recent_blockhash: &[u8; 32],
    amount_lamports: u64,
    forward_dest: Option<[u8; 32]>,
) -> Result<Vec<u8>, &'static str> {
    let prog_id = decode_solana_pubkey(NEAT_FEE_ROUTER_PROGRAM_ID)?;
    let treasury = decode_solana_pubkey(NEAT_TREASURY_SOL_ADDR)?;
    let burn = decode_solana_pubkey(NEAT_BURN_COLLECTOR_SOL_ADDR)?;

    // Account keys ordering:
    //   [0] payer (writable signer)
    //   [1] treasury (writable non-signer)
    //   [2] burn_collector (writable non-signer)
    //   [3] optional forward_dest (writable non-signer, only if distinct from payer)
    //   [sys_idx] SystemProgram (readonly non-signer)
    //   [prog_idx] neat-fee-router SBF program (readonly non-signer)
    let mut keys: Vec<[u8; 32]> = vec![payer.pubkey_bytes, treasury, burn];
    let forward_idx: u8 = match forward_dest {
        Some(fwd) if fwd != payer.pubkey_bytes => {
            if fwd == treasury || fwd == burn || fwd == SOLANA_SYSTEM_PROGRAM_ID || fwd == prog_id {
                return Err("forward_dest_collides_with_fee_sink");
            }
            keys.push(fwd);
            (keys.len() - 1) as u8
        }
        _ => 0u8, // forward_dest == payer -> keep 99.50% on payer for Jupiter!
    };
    let sys_idx = keys.len() as u8;
    keys.push(SOLANA_SYSTEM_PROGRAM_ID);
    let prog_idx = keys.len() as u8;
    keys.push(prog_id);

    let mut msg = Vec::with_capacity(128 + keys.len() * 32 + 32);
    // Header: num_required_signatures=1, num_readonly_signed=0, num_readonly_unsigned=2 (System + FeeRouter)
    msg.push(1);
    msg.push(0);
    msg.push(2);

    push_short_vec_u16(&mut msg, keys.len());
    for k in &keys {
        msg.extend_from_slice(k);
    }
    msg.extend_from_slice(recent_blockhash);

    // Single instruction invoking immutable `neat-fee-router` SBF (`IX_SPLIT_AND_ROUTE = 1`)
    push_short_vec_u16(&mut msg, 1);
    msg.push(prog_idx);
    push_short_vec_u16(&mut msg, 5); // accounts: [payer, treasury, burn, forward_dest, system_program]
    msg.push(0);
    msg.push(1);
    msg.push(2);
    msg.push(forward_idx);
    msg.push(sys_idx);
    push_short_vec_u16(&mut msg, 9); // [1u8, amount_le: u64]
    msg.push(1u8);
    msg.extend_from_slice(&amount_lamports.to_le_bytes());

    let sig = payer.signing_key().sign(&msg).to_bytes();
    let mut tx = Vec::with_capacity(1 + 64 + msg.len());
    push_short_vec_u16(&mut tx, 1);
    tx.extend_from_slice(&sig);
    tx.extend_from_slice(&msg);
    Ok(tx)
}

/// Convenience wrapper invoking the immutable on-chain `neat-fee-router` SBF program (`0.25%` Treasury
/// + `0.25%` `$Neat` Burn + `99.50%` forwarded atomically to `forward_dest_addr`).
pub fn build_signed_sol_fee_split_tx(
    payer: &JobSolIngressKey,
    recent_blockhash: &[u8; 32],
    deposit_lamports: u64,
    forward_dest_addr: &str,
) -> Result<(Vec<u8>, SolFeeSplitAllocation), &'static str> {
    let alloc = compute_sol_fee_split(deposit_lamports)?;
    let forward = decode_solana_pubkey(forward_dest_addr)?;
    // Leave 5,000 lamports on payer for base Solana tx fee; split the exact remaining `net_in`
    let route_amount = deposit_lamports.saturating_sub(SOLANA_BASE_TX_FEE_LAMPORTS);
    let tx = build_fee_router_sbf_tx(payer, recent_blockhash, route_amount, Some(forward))?;
    Ok((tx, alloc))
}

/// Build a clean single-output `Wallet B` payout transaction with ZERO static Neat fee-sink tags.
/// When `dest_already_rent_exempt` is true, allows sweeping any balance `> 5_000` lamports cleanly.
pub fn build_signed_sol_clean_payout_tx_flexible(
    payer: &JobSolIngressKey,
    recent_blockhash: &[u8; 32],
    payout_lamports: u64,
    wallet_b_addr: &str,
    dest_already_rent_exempt: bool,
) -> Result<(Vec<u8>, u64), &'static str> {
    let min_bal = if dest_already_rent_exempt {
        SOLANA_BASE_TX_FEE_LAMPORTS.saturating_add(1)
    } else {
        SOLANA_RENT_EXEMPT_MIN_LAMPORTS.saturating_add(SOLANA_BASE_TX_FEE_LAMPORTS)
    };
    if payout_lamports < min_bal {
        return Err("payout_below_rent_exempt_minimum");
    }
    let dest = decode_solana_pubkey(wallet_b_addr)?;
    let net_lamports = payout_lamports - SOLANA_BASE_TX_FEE_LAMPORTS;
    let tx = build_system_transfer_tx(payer, recent_blockhash, &[(dest, net_lamports)])?;
    Ok((tx, net_lamports))
}

pub fn build_signed_sol_clean_payout_tx(
    payer: &JobSolIngressKey,
    recent_blockhash: &[u8; 32],
    payout_lamports: u64,
    wallet_b_addr: &str,
) -> Result<(Vec<u8>, u64), &'static str> {
    build_signed_sol_clean_payout_tx_flexible(payer, recent_blockhash, payout_lamports, wallet_b_addr, false)
}

/// Build an atomic on-chain SBF `neat-fee-router` fee deduction tx (`0.25%` Treasury + `0.25%` Buyback),
/// leaving `99.50%` inside `payer` for an immediate Jupiter `SOL -> Omni-ZEC SPL` swap!
pub fn build_signed_sol_fee_only_tx(
    payer: &JobSolIngressKey,
    recent_blockhash: &[u8; 32],
    deposit_lamports: u64,
) -> Result<(Vec<u8>, SolFeeSplitAllocation), &'static str> {
    let alloc = compute_sol_fee_split(deposit_lamports)?;
    let tx = build_fee_router_sbf_tx(payer, recent_blockhash, deposit_lamports, None)?;
    Ok((tx, alloc))
}

/// Computes exact Solana fee (`base + ceil(cu_limit * cu_price / 1_000_000)`) so sweeping
/// `deposit_lamports - total_fee` drains the ephemeral exit EOA to **exact `0` lamports** (zero rent cliff!).
pub fn compute_helius_deposit_total_fee(cu_limit: u32, cu_price_micro_lamports: u64) -> Result<u64, &'static str> {
    let prod = (cu_limit as u128)
        .checked_mul(cu_price_micro_lamports as u128)
        .ok_or("helius_fee_overflow")?;
    let prio = prod.saturating_add(999_999) / 1_000_000u128;
    let prio_u64 = u64::try_from(prio).map_err(|_| "helius_fee_overflow")?;
    SOLANA_BASE_TX_FEE_LAMPORTS
        .checked_add(prio_u64)
        .ok_or("helius_fee_overflow")
}

/// Computes a human-rounded Helius deposit amount (0.01 SOL step for >= 0.05 SOL; 0.005 SOL step
/// for 0.02..0.05 SOL) leaving a realistic rent-exempt non-zero post-balance (`>= 0.00089088 SOL`)
/// on the exit EOA — killing BOTH the 9-decimal dust-free sweep fingerprint (`0.095813079 SOL`)
/// AND the `postBal == 0` virgin-EOA drain fingerprint!
pub fn compute_quantized_helius_deposit_lamports(
    available_lamports: u64,
    total_fee: u64,
) -> Result<u64, &'static str> {
    if available_lamports < total_fee.saturating_add(100_000) {
        return Err("helius_deposit_too_small");
    }
    let step: u64 = if available_lamports >= 50_000_000 {
        10_000_000 // 0.01 SOL clean human denomination (max residual ~0.0109 SOL)
    } else if available_lamports >= 20_000_000 {
        5_000_000 // 0.005 SOL clean human denomination
    } else {
        return Ok(available_lamports - total_fee);
    };
    let max_with_rent = available_lamports
        .saturating_sub(total_fee)
        .saturating_sub(SOLANA_RENT_EXEMPT_MIN_LAMPORTS);
    let rounded = (max_with_rent / step) * step;
    if rounded >= step {
        Ok(rounded)
    } else {
        Ok(available_lamports - total_fee)
    }
}

/// Build a signed Helius Privacy Ring proofless Native SOL `deposit` (`tag = 15`, 78 bytes).
/// - When `include_compute_budget == false`: emits an EXACT **1-instruction legacy tx** (`ix=1`,
///   `ring1GaL` only, `fee = 5,000` lamports) matching organic mainnet Helius SDK deposits!
/// - When `include_compute_budget == true`: emits 3-instruction ComputeBudget + Deposit tx
///   (used only on congestion retry with randomized `cu_limit`).
pub fn build_signed_helius_sol_deposit_tx_exact(
    payer: &JobSolIngressKey,
    recent_blockhash: &[u8; 32],
    available_lamports: u64,
    explicit_deposit_lamports: u64,
    recipient_sol_addr: &str,
    owner_hash: &[u8; 32],
    include_compute_budget: bool,
    cu_limit: u32,
    cu_price_micro_lamports: u64,
) -> Result<(Vec<u8>, u64, String), &'static str> {
    let total_fee = if include_compute_budget {
        compute_helius_deposit_total_fee(cu_limit, cu_price_micro_lamports)?
    } else {
        SOLANA_BASE_TX_FEE_LAMPORTS
    };
    if explicit_deposit_lamports < 100_000 {
        return Err("helius_deposit_too_small");
    }
    let required = explicit_deposit_lamports
        .checked_add(total_fee)
        .ok_or("helius_fee_overflow")?;
    if available_lamports < required {
        return Err("helius_deposit_too_small");
    }
    let remainder = available_lamports - required;
    // Never leave an unspendable sub-rent dust balance (Solana rejects 0 < postBal < rent_exempt_min)
    if remainder > 0 && remainder < SOLANA_RENT_EXEMPT_MIN_LAMPORTS {
        return Err("helius_remainder_below_rent_exempt");
    }
    if *owner_hash == [0u8; 32] || *owner_hash >= crate::pq_crypto::BN254_SCALAR_ORDER_BE {
        return Err("helius_owner_hash_non_canonical");
    }
    let recipient_pk = decode_solana_pubkey(recipient_sol_addr)?;
    let tree_pk = decode_solana_pubkey(HELIUS_STATE_TREE_ADDR)?;
    let sol_if_pk = decode_solana_pubkey(HELIUS_SOL_INTERFACE_ADDR)?;
    let spp_pk = decode_solana_pubkey(HELIUS_SPR_PROGRAM_ID)?;

    let mut ix_data = Vec::with_capacity(78);
    ix_data.push(HELIUS_IX_TAG_DEPOSIT); // 15
    ix_data.push(1); // assets.len = 1
    ix_data.push(0); // DepositAssetKind::Sol
    ix_data.push(1); // deposits.len = 1
    ix_data.push(0); // asset_index = 0
    ix_data.extend_from_slice(&recipient_pk); // canonical view_tag for registered Solana owner
    ix_data.extend_from_slice(owner_hash); // owner = canonical BN254 owner_hash
    ix_data.extend_from_slice(&explicit_deposit_lamports.to_le_bytes()); // amount
    ix_data.push(0); // memo = None
    debug_assert_eq!(ix_data.len(), 78);

    let mut msg = Vec::with_capacity(3 + 1 + 6 * 32 + 32 + 1 + 32 + 90);
    if !include_compute_budget {
        // Organic 1-instruction Helius Deposit tx (`fee = 5,000` lamports, ZERO ComputeBudget fingerprint!):
        //   [0] payer (writable signer)
        //   [1] tree (writable non-signer)
        //   [2] sol_interface (writable non-signer)
        //   [3] system_program (readonly non-signer)
        //   [4] spp_program (readonly non-signer)
        let keys = [
            payer.pubkey_bytes,
            tree_pk,
            sol_if_pk,
            SOLANA_SYSTEM_PROGRAM_ID,
            spp_pk,
        ];
        // Header: num_required_signatures=1, num_readonly_signed=0, num_readonly_unsigned=2
        msg.push(1);
        msg.push(0);
        msg.push(2);
        push_short_vec_u16(&mut msg, keys.len());
        for k in &keys {
            msg.extend_from_slice(k);
        }
        msg.extend_from_slice(recent_blockhash);
        push_short_vec_u16(&mut msg, 1);
        // Ix 0: Helius Privacy Ring Deposit (`spp_program` idx 4)
        msg.push(4);
        push_short_vec_u16(&mut msg, 5);
        msg.push(1);
        msg.push(0);
        msg.push(4);
        msg.push(3);
        msg.push(2);
        push_short_vec_u16(&mut msg, ix_data.len());
        msg.extend_from_slice(&ix_data);
    } else {
        let cb_pk = decode_solana_pubkey(SOLANA_COMPUTE_BUDGET_PROGRAM_ID)?;
        let keys = [
            payer.pubkey_bytes,
            tree_pk,
            sol_if_pk,
            SOLANA_SYSTEM_PROGRAM_ID,
            spp_pk,
            cb_pk,
        ];
        // Header: num_required_signatures=1, num_readonly_signed=0, num_readonly_unsigned=3
        msg.push(1);
        msg.push(0);
        msg.push(3);
        push_short_vec_u16(&mut msg, keys.len());
        for k in &keys {
            msg.extend_from_slice(k);
        }
        msg.extend_from_slice(recent_blockhash);
        push_short_vec_u16(&mut msg, 3);
        // Ix 0: ComputeBudget::SetComputeUnitLimit (tag 2, u32 LE)
        msg.push(5);
        push_short_vec_u16(&mut msg, 0);
        push_short_vec_u16(&mut msg, 5);
        msg.push(2u8);
        msg.extend_from_slice(&cu_limit.to_le_bytes());
        // Ix 1: ComputeBudget::SetComputeUnitPrice (tag 3, u64 LE)
        msg.push(5);
        push_short_vec_u16(&mut msg, 0);
        push_short_vec_u16(&mut msg, 9);
        msg.push(3u8);
        msg.extend_from_slice(&cu_price_micro_lamports.to_le_bytes());
        // Ix 2: Helius Privacy Ring Deposit (`spp_program` idx 4)
        msg.push(4);
        push_short_vec_u16(&mut msg, 5);
        msg.push(1);
        msg.push(0);
        msg.push(4);
        msg.push(3);
        msg.push(2);
        push_short_vec_u16(&mut msg, ix_data.len());
        msg.extend_from_slice(&ix_data);
    }

    let sig = payer.signing_key().sign(&msg).to_bytes();
    let sig_b58 = bs58::encode(sig).into_string();
    let mut tx = Vec::with_capacity(1 + 64 + msg.len());
    push_short_vec_u16(&mut tx, 1);
    tx.extend_from_slice(&sig);
    tx.extend_from_slice(&msg);
    Ok((tx, explicit_deposit_lamports, sig_b58))
}

/// Build a signed 3-instruction Solana transaction (backwards-compatible sweep helper).
pub fn build_signed_helius_sol_deposit_tx(
    payer: &JobSolIngressKey,
    recent_blockhash: &[u8; 32],
    deposit_lamports: u64,
    recipient_sol_addr: &str,
    owner_hash: &[u8; 32],
    cu_limit: u32,
    cu_price_micro_lamports: u64,
) -> Result<(Vec<u8>, u64, String), &'static str> {
    let total_fee = compute_helius_deposit_total_fee(cu_limit, cu_price_micro_lamports)?;
    if deposit_lamports < total_fee.saturating_add(100_000) {
        return Err("helius_deposit_too_small");
    }
    build_signed_helius_sol_deposit_tx_exact(
        payer,
        recent_blockhash,
        deposit_lamports,
        deposit_lamports - total_fee,
        recipient_sol_addr,
        owner_hash,
        true,
        cu_limit,
        cu_price_micro_lamports,
    )
}

/// Build a signed compliance-abort refund transaction returning `100%` of `deposit_lamports - 5000`
/// straight back to the flagged origin Solana wallet (enforces rent-exempt floor, ZERO Neat fee!).
pub fn build_signed_sol_origin_refund_tx(
    payer: &JobSolIngressKey,
    recent_blockhash: &[u8; 32],
    deposit_lamports: u64,
    origin_solana_addr: &str,
) -> Result<(Vec<u8>, u64), &'static str> {
    if deposit_lamports < SOLANA_RENT_EXEMPT_MIN_LAMPORTS.saturating_add(SOLANA_BASE_TX_FEE_LAMPORTS) {
        return Err("deposit_too_small_for_rent_exempt_refund");
    }
    let origin = decode_solana_pubkey(origin_solana_addr)?;
    let refund_lamports = deposit_lamports - SOLANA_BASE_TX_FEE_LAMPORTS;
    let tx = build_system_transfer_tx(payer, recent_blockhash, &[(origin, refund_lamports)])?;
    Ok((tx, refund_lamports))
}
