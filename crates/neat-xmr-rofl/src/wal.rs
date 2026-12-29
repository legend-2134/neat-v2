//! Pre-`Lock Tx A` Self-Custodial WAL Transcript Gate, Multi-Source RPC Consensus Verifier,
//! and Mode B Anti-EAE Quantization & Churn Policy (`docs/NEAT_XMR_RAIL_SPEC.md` v3.2).

use crate::pq_crypto::{
    keccak256, seal_hybrid_pq_bytes, validate_mainnet_monero_address, validate_mlkem768_public_key,
    HybridPqPublicKey, PqEnvelopeContext,
};
use crate::sol_splitter::{
    decode_solana_pubkey, NEAT_BURN_COLLECTOR_SOL_ADDR, NEAT_TREASURY_SOL_ADDR,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Minimum required Chain A lock timelock (`24 hours`) so user self-custodial refund always wins.
pub const MIN_LOCK_A_TIMELOCK_SECS: u64 = 86_400;
/// Minimum concurrent Mode B anonymity-set gate (`k >= 8`, Claude C4 / Gemini CRITICAL-3).
pub const MODE_B_MIN_ANONYMITY_SET: usize = 8;
/// Mode B Monero churn hop bounds (`2..=3` randomized hops with non-uniform delays).
pub const MODE_B_MIN_CHURN_HOPS: u8 = 2;
pub const MODE_B_MAX_CHURN_HOPS: u8 = 3;
/// Mode B quantized XMR exit step (`0.05 XMR` = `50_000_000_000` piconero).
pub const MODE_B_XMR_QUANT_STEP_PICONERO: u128 = 50_000_000_000;
/// Fixed constant WAL ciphertext body padding (`4096` bytes — never leaks bridge coin or script size).
pub const WAL_FIXED_PAD_BODY_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XmrRouteMode {
    SolToXmr,
    XmrToSol,
    SolXmrSol,
}

/// Decrypted XMR job payload held strictly inside TDX RAM (`ZeroizeOnDrop`).
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct XmrJobPayload {
    pub job_id: String,
    #[zeroize(skip)]
    pub mode: XmrRouteMode,
    /// Optional opt-in Quantum-Shielded Railgun ZK barrier before Native XMR (`+0.55%`).
    pub quantum_shielded_railgun: bool,
    /// Hidden user Native Monero destination (`4…` or `8…`) — REQUIRED for `SolToXmr` AND `SolXmrSol`
    /// (so Mode B quantized residual XMR is NEVER stranded!).
    pub dest_xmr_address: Option<String>,
    /// Destination Solana `Wallet B` for `XmrToSol` or `SolXmrSol`.
    pub dest_solana_wallet: Option<String>,
    /// Client-held Hybrid Post-Quantum recovery public key (`X25519` hex + `ML-KEM-768` hex).
    pub user_recovery_x25519_pub_hex: String,
    pub user_recovery_mlkem768_pub_hex: String,
    /// Target bridge coin preference (`"LTC" | "ETH" | "BTC"`).
    pub preferred_bridge_coin: String,
    /// Enclave-internal private scheduled dwell timestamp (NEVER emitted on Sapphire).
    pub target_dwell_unix: u64,
}

/// Self-custodial BasicSwap atomic-swap recovery transcript sealed with Hybrid PQ (`ML-KEM-768 + X25519`)
/// to the user's recovery key and checkpointed on Sapphire BEFORE `Lock Tx A` broadcasts.
/// Includes ALL private recovery material so the user can independently refund Chain A OR extract the
/// counterparty's XMR spend share (`s_a + s_b`) even if every TDX enclave dies mid-swap (Neon C5).
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PreLockWalTranscript {
    pub job_id: String,
    pub lease_epoch: u64,
    pub bridge_coin: String,
    pub basicswap_bid_id: String,
    pub lock_a_txid_hex: String,
    pub lock_a_vout: u32,
    pub lock_a_timelock_secs: u64,
    pub lock_a_script_hex: String,
    pub cosigned_lock_a_refund_tx_hex: String,
    pub taker_refund_privkey_hex: String,
    pub taker_xmr_spend_privkey_hex: String,
    pub taker_xmr_view_privkey_hex: String,
    pub counterparty_xmr_pub_hex: String,
    pub adaptor_sig_hex: String,
    pub dleq_proof_hex: String,
}

fn require_hex_min_bytes(s: &str, min_bytes: usize, err: &'static str) -> Result<Vec<u8>, &'static str> {
    let raw = hex::decode(s.trim().strip_prefix("0x").unwrap_or(s.trim())).map_err(|_| err)?;
    if raw.len() < min_bytes {
        return Err(err);
    }
    Ok(raw)
}

/// Strict pre-broadcast WAL gate: validates `job_id` binding, `>= 24h` timelock, strict hex/length
/// decoding of all recovery keys & co-signed refund tx, seals with fixed `4096B` Hybrid PQ padding,
/// and returns `(state_hash, pq_encrypted_transcript)` for Sapphire checkpointing.
pub fn build_verified_pre_lock_wal_checkpoint(
    job_id: &[u8; 32],
    user_recovery_pk: &HybridPqPublicKey,
    transcript: &PreLockWalTranscript,
) -> Result<([u8; 32], Vec<u8>), &'static str> {
    let expected_job_hex = format!("0x{}", hex::encode(job_id));
    if !transcript.job_id.trim().eq_ignore_ascii_case(&expected_job_hex) {
        return Err("wal_job_id_mismatch");
    }
    if transcript.lease_epoch == 0 {
        return Err("wal_missing_lease_epoch");
    }
    if transcript.basicswap_bid_id.trim().is_empty() {
        return Err("wal_missing_bid_id");
    }
    if transcript.lock_a_timelock_secs < MIN_LOCK_A_TIMELOCK_SECS {
        return Err("wal_timelock_below_24h");
    }
    require_hex_min_bytes(&transcript.lock_a_txid_hex, 32, "wal_bad_lock_a_txid")?;
    require_hex_min_bytes(&transcript.lock_a_script_hex, 16, "wal_bad_lock_a_script")?;
    require_hex_min_bytes(&transcript.cosigned_lock_a_refund_tx_hex, 60, "wal_bad_refund_tx")?;
    require_hex_min_bytes(&transcript.taker_refund_privkey_hex, 32, "wal_bad_refund_sk")?;
    require_hex_min_bytes(&transcript.taker_xmr_spend_privkey_hex, 32, "wal_bad_xmr_spend_sk")?;
    require_hex_min_bytes(&transcript.taker_xmr_view_privkey_hex, 32, "wal_bad_xmr_view_sk")?;
    require_hex_min_bytes(&transcript.counterparty_xmr_pub_hex, 32, "wal_bad_counterparty_xmr_pub")?;
    require_hex_min_bytes(&transcript.adaptor_sig_hex, 64, "wal_bad_adaptor_sig")?;
    require_hex_min_bytes(&transcript.dleq_proof_hex, 64, "wal_bad_dleq_proof")?;

    let mut json = serde_json::to_vec(transcript).map_err(|_| "wal_serialize_err")?;
    let state_hash = keccak256(&json);
    let sealed = seal_hybrid_pq_bytes(
        user_recovery_pk,
        job_id,
        &json,
        Some(WAL_FIXED_PAD_BODY_BYTES),
        PqEnvelopeContext::Wal,
    );
    json.zeroize();
    Ok((state_hash, sealed?))
}

/// Validate a decrypted `XmrJobPayload` fail-closed inside TDX RAM (including envelope `job_id`
/// binding, FIPS 203 ML-KEM modulus check, fee-sink collision checks, and non-stranded Mode B XMR dest).
pub fn validate_xmr_job_payload(
    envelope_job_id: &[u8; 32],
    job: &XmrJobPayload,
) -> Result<HybridPqPublicKey, &'static str> {
    let expected_job_hex = format!("0x{}", hex::encode(envelope_job_id));
    if !job.job_id.trim().eq_ignore_ascii_case(&expected_job_hex) {
        return Err("payload_job_id_mismatch");
    }

    let x_bytes = hex::decode(
        job.user_recovery_x25519_pub_hex
            .strip_prefix("0x")
            .unwrap_or(&job.user_recovery_x25519_pub_hex),
    )
    .map_err(|_| "bad_recovery_x25519_hex")?;
    if x_bytes.len() != 32 {
        return Err("bad_recovery_x25519_len");
    }
    let mut x_arr = [0u8; 32];
    x_arr.copy_from_slice(&x_bytes);
    if x_arr == [0u8; 32] {
        return Err("zero_recovery_x25519_pubkey");
    }

    let ml_bytes = hex::decode(
        job.user_recovery_mlkem768_pub_hex
            .strip_prefix("0x")
            .unwrap_or(&job.user_recovery_mlkem768_pub_hex),
    )
    .map_err(|_| "bad_recovery_mlkem_hex")?;
    validate_mlkem768_public_key(&ml_bytes)?;

    let validate_sol_dest = |sol: &str| -> Result<(), &'static str> {
        let pk = decode_solana_pubkey(sol)?;
        let treasury = decode_solana_pubkey(NEAT_TREASURY_SOL_ADDR)?;
        let burn = decode_solana_pubkey(NEAT_BURN_COLLECTOR_SOL_ADDR)?;
        if pk == treasury || pk == burn {
            return Err("dest_solana_collides_with_fee_sink");
        }
        Ok(())
    };

    match job.mode {
        XmrRouteMode::SolToXmr => {
            let xmr = job
                .dest_xmr_address
                .as_deref()
                .ok_or("missing_dest_xmr_address")?;
            validate_mainnet_monero_address(xmr)?;
        }
        XmrRouteMode::XmrToSol => {
            let sol = job
                .dest_solana_wallet
                .as_deref()
                .ok_or("missing_dest_solana_wallet")?;
            validate_sol_dest(sol)?;
        }
        XmrRouteMode::SolXmrSol => {
            let sol = job
                .dest_solana_wallet
                .as_deref()
                .ok_or("missing_dest_solana_wallet")?;
            validate_sol_dest(sol)?;
            // Mandatory so Mode B quantized residual XMR is NEVER stranded (Neon H7)
            let xmr = job
                .dest_xmr_address
                .as_deref()
                .ok_or("missing_mode_b_residual_xmr_address")?;
            validate_mainnet_monero_address(xmr)?;
        }
    }

    if !matches!(job.preferred_bridge_coin.as_str(), "LTC" | "ETH" | "BTC") {
        return Err("unsupported_bridge_coin");
    }
    if job.target_dwell_unix == 0 {
        return Err("invalid_target_dwell_unix");
    }

    Ok(HybridPqPublicKey {
        x25519_public_key: x_arr,
        ml_kem768_public_key: ml_bytes,
    })
}

/// Multi-source consensus verification (`M3` / Neon H6): requires strict majority (`> N/2`) across
/// `>= 3` DISTINCT independent RPC/Electrum sources matching exact `txid`, `vout`, `script_pubkey`,
/// `confirmed_height`, and `>= expected_min_amount` before releasing any adaptor signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainLockObservation {
    pub source_id: String,
    pub txid: String,
    pub vout: u32,
    pub script_pubkey_hex: String,
    pub confirmed_height: u64,
    pub confirmations: u64,
    pub locked_atomic_units: u128,
}

pub fn verify_multi_source_lock_consensus(
    observations: &[Option<ChainLockObservation>],
    expected_lock_script_hex: &str,
    expected_min_confirmations: u64,
    expected_min_amount: u128,
) -> Result<ChainLockObservation, &'static str> {
    if observations.len() < 3 {
        return Err("insufficient_rpc_sources_need_3");
    }
    let want_script = expected_lock_script_hex
        .trim()
        .strip_prefix("0x")
        .unwrap_or(expected_lock_script_hex.trim())
        .to_ascii_lowercase();
    if want_script.is_empty() {
        return Err("empty_expected_lock_script");
    }

    let mut seen_sources = HashSet::new();
    let mut valid: Vec<&ChainLockObservation> = Vec::new();
    for obs in observations.iter().flatten() {
        if obs.source_id.trim().is_empty() || !seen_sources.insert(obs.source_id.trim()) {
            return Err("duplicate_or_empty_rpc_source_id");
        }
        let got_script = obs
            .script_pubkey_hex
            .trim()
            .strip_prefix("0x")
            .unwrap_or(obs.script_pubkey_hex.trim())
            .to_ascii_lowercase();
        let tx_clean = obs.txid.trim();
        if tx_clean.len() == 64
            && hex::decode(tx_clean).is_ok()
            && got_script == want_script
            && obs.confirmations >= expected_min_confirmations
            && obs.locked_atomic_units >= expected_min_amount
        {
            valid.push(obs);
        }
    }

    let total_sources = observations.len();
    for cand in &valid {
        let agreeing = valid
            .iter()
            .filter(|o| {
                o.txid.eq_ignore_ascii_case(&cand.txid)
                    && o.vout == cand.vout
                    && o.confirmed_height == cand.confirmed_height
                    && o.locked_atomic_units == cand.locked_atomic_units
            })
            .count();
        if agreeing * 2 > total_sources {
            return Ok((*cand).clone());
        }
    }
    Err("lock_consensus_not_reached")
}

/// Quantize Mode B exit XMR into clean `0.05 XMR` steps, returning `(exit_piconero, private_residual_piconero)`.
pub fn quantize_mode_b_xmr_exit(total_piconero: u128) -> Result<(u128, u128), &'static str> {
    let quantized = (total_piconero / MODE_B_XMR_QUANT_STEP_PICONERO) * MODE_B_XMR_QUANT_STEP_PICONERO;
    if quantized == 0 {
        return Err("mode_b_xmr_below_min_quantum");
    }
    Ok((quantized, total_piconero - quantized))
}

/// Fail-closed Mode B anonymity-set gate (`k >= 8`).
pub fn check_mode_b_anonymity_gate(active_bucket_k: usize) -> bool {
    active_bucket_k >= MODE_B_MIN_ANONYMITY_SET
}
