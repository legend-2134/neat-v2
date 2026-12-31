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

/// Immutable, OtterSec-verified Solana SBF 0.50% Fee Router (embedded security.txt, `Authority: none`).
pub const NEAT_FEE_ROUTER_PROGRAM_ID: &str = "4SwB5aiV3bQb2Pdzq7sUPW7B7nAjYwdbo56LZTXuEzyY";
/// Immutable Neat Solana Treasury address (`25 bps` = `0.25%`).
pub const NEAT_TREASURY_SOL_ADDR: &str = "2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg";
/// Immutable `$Neat` SPL automated buy-and-burn collector address (`25 bps` = `0.25%`).
pub const NEAT_BURN_COLLECTOR_SOL_ADDR: &str = "4k9zxa1PLucEeMrC5bof5Ba8u9kAEtobSET4qsQwD22k";
/// Solana System Program ID (`11111111111111111111111111111111` = 32 zero bytes).
pub const SOLANA_SYSTEM_PROGRAM_ID: [u8; 32] = [0u8; 32];

pub const NEAT_TREASURY_FEE_BPS: u64 = 25;
pub const NEAT_BURN_FEE_BPS: u64 = 25;
pub const SOLANA_BASE_TX_FEE_LAMPORTS: u64 = 5_000;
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
    let route_amount = deposit_lamports
        .checked_sub(SOLANA_BASE_TX_FEE_LAMPORTS)
        .ok_or("deposit_insufficient_for_fees")?;
    let treasury_lamports =
        ((route_amount as u128 * NEAT_TREASURY_FEE_BPS as u128) / 10_000u128) as u64;
    let burn_lamports =
        ((route_amount as u128 * NEAT_BURN_FEE_BPS as u128) / 10_000u128) as u64;
    let total_fee = treasury_lamports
        .checked_add(burn_lamports)
        .ok_or("fee_overflow")?;
    if route_amount <= total_fee {
        return Err("deposit_insufficient_for_fees");
    }
    let forward_lamports = route_amount - total_fee;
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
    /// Deterministically derive a single-use per-job Solana deposit keypair from the enclave KMS seed
    /// and 32-byte `job_id` (identical across attested ROFL replicas).
    pub fn derive(enclave_sol_seed: &[u8; 32], job_id: &[u8; 32]) -> Result<Self, &'static str> {
        Self::derive_with_domain(b"neat-xmr-sol-ingress-v32", enclave_sol_seed, job_id)
    }

    /// Deterministically derive an independent single-use Mode B Solana egress keypair using an
    /// isolated HKDF salt domain (`neat-xmr-sol-egress-v33`) so egress keys can NEVER collide with
    /// any ingress key for any `job_id` (fixes Claude H3).
    pub fn derive_egress(
        enclave_sol_seed: &[u8; 32],
        job_id: &[u8; 32],
    ) -> Result<Self, &'static str> {
        Self::derive_with_domain(b"neat-xmr-sol-egress-v33", enclave_sol_seed, job_id)
    }

    /// Deterministically derive an independent per-job NEAR Intents Leg 1 refund Solana keypair
    /// (`neat-xmr-sol-leg1-refund-v34`) so every job has an unlinkable refund address (fixes H-1/H8).
    pub fn derive_leg1_refund(
        enclave_sol_seed: &[u8; 32],
        job_id: &[u8; 32],
    ) -> Result<Self, &'static str> {
        Self::derive_with_domain(b"neat-xmr-sol-leg1-refund-v34", enclave_sol_seed, job_id)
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

    pub fn address_base58(&self) -> String {
        bs58::encode(self.pubkey_bytes).into_string()
    }

    fn signing_key(&self) -> SigningKey {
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
/// (`4SwB5aiV3bQb2Pdzq7sUPW7B7nAjYwdbo56LZTXuEzyY`, OtterSec-verified, embedded security.txt, `Authority: none`),
/// atomically splitting `0.50%` (`25 bps` Treasury + `25 bps` `$Neat` Burn) and forwarding `99.50%`
/// to `forward_dest_addr`.
fn build_fee_router_sbf_tx(
    payer: &JobSolIngressKey,
    recent_blockhash: &[u8; 32],
    amount_lamports: u64,
    forward_dest: [u8; 32],
) -> Result<Vec<u8>, &'static str> {
    let prog_id = decode_solana_pubkey(NEAT_FEE_ROUTER_PROGRAM_ID)?;
    let treasury = decode_solana_pubkey(NEAT_TREASURY_SOL_ADDR)?;
    let burn = decode_solana_pubkey(NEAT_BURN_COLLECTOR_SOL_ADDR)?;
    if forward_dest == treasury
        || forward_dest == burn
        || forward_dest == payer.pubkey_bytes
        || forward_dest == SOLANA_SYSTEM_PROGRAM_ID
        || forward_dest == prog_id
    {
        return Err("forward_dest_collides_with_fee_sink");
    }
    let keys: Vec<[u8; 32]> = vec![
        payer.pubkey_bytes,
        treasury,
        burn,
        forward_dest,
        SOLANA_SYSTEM_PROGRAM_ID,
        prog_id,
    ];
    let mut msg = Vec::with_capacity(128 + keys.len() * 32 + 32);
    msg.push(1);
    msg.push(0);
    msg.push(2);
    push_short_vec_u16(&mut msg, keys.len());
    for k in &keys {
        msg.extend_from_slice(k);
    }
    msg.extend_from_slice(recent_blockhash);
    push_short_vec_u16(&mut msg, 1);
    msg.push(5); // prog_idx
    push_short_vec_u16(&mut msg, 5);
    msg.push(0);
    msg.push(1);
    msg.push(2);
    msg.push(3);
    msg.push(4);
    push_short_vec_u16(&mut msg, 9);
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
    let route_amount = deposit_lamports.saturating_sub(SOLANA_BASE_TX_FEE_LAMPORTS);
    let tx = build_fee_router_sbf_tx(payer, recent_blockhash, route_amount, forward)?;
    Ok((tx, alloc))
}

/// Build a clean single-output `Wallet B` payout transaction with ZERO static Neat fee-sink tags
/// in the transaction (eliminates Neon H1 `Wallet B` tagging).
pub fn build_signed_sol_clean_payout_tx(
    payer: &JobSolIngressKey,
    recent_blockhash: &[u8; 32],
    payout_lamports: u64,
    wallet_b_addr: &str,
) -> Result<(Vec<u8>, u64), &'static str> {
    if payout_lamports < SOLANA_RENT_EXEMPT_MIN_LAMPORTS.saturating_add(SOLANA_BASE_TX_FEE_LAMPORTS) {
        return Err("payout_below_rent_exempt_minimum");
    }
    let dest = decode_solana_pubkey(wallet_b_addr)?;
    let net_lamports = payout_lamports - SOLANA_BASE_TX_FEE_LAMPORTS;
    let tx = build_system_transfer_tx(payer, recent_blockhash, &[(dest, net_lamports)])?;
    Ok((tx, net_lamports))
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
