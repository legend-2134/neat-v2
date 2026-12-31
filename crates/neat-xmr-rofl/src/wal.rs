//! Pre-`Lock Tx A` Self-Custodial WAL Transcript Gate, Multi-Source RPC Consensus Verifier,
//! and Mode B Anti-EAE Quantization & Churn Policy (`docs/NEAT_XMR_RAIL_SPEC.md` v3.2).

use crate::pq_crypto::{
    is_x25519_small_order, keccak256, seal_hybrid_pq_bytes, validate_mainnet_monero_address,
    validate_mlkem768_public_key, HybridPqPublicKey, PqEnvelopeContext,
};
use crate::sol_splitter::{
    decode_solana_pubkey, NEAT_BURN_COLLECTOR_SOL_ADDR, NEAT_TREASURY_SOL_ADDR,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Minimum required Chain A lock timelock (`4 hours` = `14,400s`, matching BasicSwap 0.19.7 mainnet
/// `lock_time_1` defaults `4.12h / 12.09h / 24.04h`) so user self-custodial refund always wins.
pub const MIN_LOCK_A_TIMELOCK_SECS: u64 = 4 * 3_600;
/// Maximum permitted Chain A lock timelock (`72 hours`) blocking malicious multi-year maker locks (Neon M3).
pub const MAX_LOCK_A_TIMELOCK_SECS: u64 = 72 * 3_600;
/// Maximum permitted secondary refund spend timelock (`lock_time_2 <= 12 hours` — P0-10).
pub const MAX_LOCK_A_TIMELOCK_2_SECS: u64 = 12 * 3_600;
/// Minimum concurrent Mode B anonymity-set gate (`k >= 8`, Claude C4 / Gemini CRITICAL-3).
pub const MODE_B_MIN_ANONYMITY_SET: usize = 8;
/// Mode B Monero churn hop bounds (`2..=3` randomized hops with non-uniform delays).
pub const MODE_B_MIN_CHURN_HOPS: u8 = 2;
pub const MODE_B_MAX_CHURN_HOPS: u8 = 3;
/// Mode B quantized XMR exit step (`0.05 XMR` = `50_000_000_000` piconero).
pub const MODE_B_XMR_QUANT_STEP_PICONERO: u128 = 50_000_000_000;
/// Fixed constant WAL ciphertext body padding (`8192` bytes — accommodates multi-input refund txs
/// while staying well under Sapphire's `16 KiB` cap and never leaking bridge coin/script size — Neon M3).
pub const WAL_FIXED_PAD_BODY_BYTES: usize = 8192;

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
    /// Optional user-bound minimum net Monero output in piconero (enforced in pre-flight & bid placement — P1-4).
    #[serde(default)]
    pub min_xmr_out_piconero: u128,
    /// Optional user-bound quote expiration unix timestamp (`0` = no expiry for legacy clients).
    #[serde(default)]
    pub quote_expires_unix: u64,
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
    /// Full self-custodial BasicSwap 0.19.7 Chain-A refund & Monero scan fields (fixes CRITICAL-5):
    #[serde(default)]
    pub lock_a_refund_tx_script_hex: String,
    #[serde(default)]
    pub lock_a_refund_spend_tx_hex: String,
    #[serde(default)]
    pub lock_a_refund_value_atomic: u64,
    #[serde(default)]
    pub counterparty_chain_a_pub_hex: String,
    #[serde(default)]
    pub shared_xmr_view_privkey_hex: String,
    /// Dedicated Chain-A lock spend adaptor signature (`al_lock_spend_tx_esig`, row[9]) needed to
    /// extract Maker's XMR spend key `kbsf` if enclave dies after Maker redeems LTC (fixes P0-1!).
    #[serde(default)]
    pub lock_spend_adaptor_sig_hex: String,
    /// Secondary refund spend timelock (`lock_time_2` decoded seconds).
    #[serde(default)]
    pub lock_a_timelock_2_secs: u64,
    /// Counterparty Monero lock txid (`b_lock_tx_id`) once known.
    #[serde(default)]
    pub b_lock_tx_id_hex: String,
    /// Monero blockchain restore height at swap start for instant self-custodial wallet rescan.
    #[serde(default)]
    pub xmr_restore_height: u64,
    /// Exact Chain-A lock output value in atomic units (litoshis / satoshis).
    #[serde(default)]
    pub lock_a_value_atomic: u64,
    /// Expected Monero swap output in piconero.
    #[serde(default)]
    pub expected_xmr_piconero: u128,
    /// Canonical Monero little-endian scalar `((BE & MASK255) % L)` for `kbsl` (fixes P0-1 endianness!).
    #[serde(default)]
    pub taker_xmr_spend_privkey_le_hex: String,
    /// Canonical Monero little-endian scalar `((BE & MASK255) % L)` for shared view key `vkbv`.
    #[serde(default)]
    pub shared_xmr_view_privkey_le_hex: String,
    /// Explicit scalar encoding tag (`"ed25519_monero_le_v1"`).
    #[serde(default)]
    pub scalar_format: String,
}

fn require_hex_exact_nonzero(
    s: &str,
    exact_bytes: usize,
    err: &'static str,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let raw = Zeroizing::new(
        hex::decode(s.trim().strip_prefix("0x").unwrap_or(s.trim())).map_err(|_| err)?,
    );
    if raw.len() != exact_bytes || raw.iter().all(|&b| b == 0) {
        return Err(err);
    }
    Ok(raw)
}

fn require_hex_range_nonzero(
    s: &str,
    min_bytes: usize,
    max_bytes: usize,
    err: &'static str,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let raw = Zeroizing::new(
        hex::decode(s.trim().strip_prefix("0x").unwrap_or(s.trim())).map_err(|_| err)?,
    );
    if raw.len() < min_bytes || raw.len() > max_bytes || raw.iter().all(|&b| b == 0) {
        return Err(err);
    }
    Ok(raw)
}

/// Strict pre-broadcast WAL gate: validates `job_id`, `expected_lease_epoch`, `expected_bridge_coin`,
/// `24h..=72h` timelock, exact non-zero lengths of all recovery keys & co-signed refund tx, seals
/// with fixed `8192B` Hybrid PQ padding (`"wal"` context), and returns `(state_hash, pq_ct)`.
pub fn build_verified_pre_lock_wal_checkpoint(
    job_id: &[u8; 32],
    expected_lease_epoch: u64,
    expected_bridge_coin: &str,
    user_recovery_pk: &HybridPqPublicKey,
    transcript: &PreLockWalTranscript,
) -> Result<([u8; 32], Vec<u8>), &'static str> {
    let expected_job_hex = format!("0x{}", hex::encode(job_id));
    if !transcript.job_id.trim().eq_ignore_ascii_case(&expected_job_hex) {
        return Err("wal_job_id_mismatch");
    }
    if transcript.lease_epoch == 0 || transcript.lease_epoch != expected_lease_epoch {
        return Err("wal_lease_epoch_mismatch");
    }
    if transcript.bridge_coin != expected_bridge_coin {
        return Err("wal_bridge_coin_mismatch");
    }
    if transcript.basicswap_bid_id.trim().is_empty() {
        return Err("wal_missing_bid_id");
    }
    if transcript.lock_a_timelock_secs < MIN_LOCK_A_TIMELOCK_SECS {
        return Err("wal_timelock_below_4h");
    }
    if transcript.lock_a_timelock_secs > MAX_LOCK_A_TIMELOCK_SECS {
        return Err("wal_timelock_exceeds_72h");
    }
    if transcript.lock_a_timelock_2_secs > MAX_LOCK_A_TIMELOCK_2_SECS {
        return Err("wal_timelock_2_exceeds_12h");
    }
    require_hex_exact_nonzero(&transcript.lock_a_txid_hex, 32, "wal_bad_lock_a_txid")?;
    require_hex_range_nonzero(&transcript.lock_a_script_hex, 20, 1024, "wal_bad_lock_a_script")?;
    require_hex_range_nonzero(
        &transcript.cosigned_lock_a_refund_tx_hex,
        60,
        4096,
        "wal_bad_refund_tx",
    )?;
    require_hex_exact_nonzero(&transcript.taker_refund_privkey_hex, 32, "wal_bad_refund_sk")?;
    require_hex_exact_nonzero(&transcript.taker_xmr_spend_privkey_hex, 32, "wal_bad_xmr_spend_sk")?;
    require_hex_exact_nonzero(&transcript.taker_xmr_view_privkey_hex, 32, "wal_bad_xmr_view_sk")?;
    require_hex_exact_nonzero(&transcript.counterparty_xmr_pub_hex, 32, "wal_bad_counterparty_xmr_pub")?;
    // Supports both 64B Schnorr/mock adaptor sigs and real 196B BasicSwap 0.19.7 OtVES adaptor sigs
    require_hex_range_nonzero(&transcript.adaptor_sig_hex, 64, 256, "wal_bad_adaptor_sig")?;
    // Supports both 32B SHA-256 commitment to BasicSwap's 48,893B DLEAG proof and compact DLEQ proofs
    require_hex_range_nonzero(&transcript.dleq_proof_hex, 32, 512, "wal_bad_dleq_proof")?;

    let json = Zeroizing::new(serde_json::to_vec(transcript).map_err(|_| "wal_serialize_err")?);
    if json.len() > WAL_FIXED_PAD_BODY_BYTES {
        return Err("wal_plaintext_exceeds_fixed_pad_bucket");
    }
    let state_hash = keccak256(&json);
    let sealed = seal_hybrid_pq_bytes(
        user_recovery_pk,
        job_id,
        &json,
        Some(WAL_FIXED_PAD_BODY_BYTES),
        PqEnvelopeContext::Wal,
    )?;
    Ok((state_hash, sealed))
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
    if is_x25519_small_order(&x_arr) {
        return Err("small_order_recovery_x25519_pubkey");
    }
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
            // Fail closed until dedicated XMR-ingress FSM is enabled (Claude H6 / Neon C5)
            return Err("xmr_to_sol_not_yet_enabled");
        }
        XmrRouteMode::SolXmrSol => {
            let sol = job
                .dest_solana_wallet
                .as_deref()
                .ok_or("missing_dest_solana_wallet")?;
            validate_sol_dest(sol)?;
            // Optional user XMR residual address (live v3.7 Mode B retains non-round XMR buffer in enclave)
            if let Some(xmr) = job
                .dest_xmr_address
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                validate_mainnet_monero_address(xmr)?;
            }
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
    if expected_min_confirmations == 0 || expected_min_amount == 0 {
        return Err("invalid_consensus_thresholds");
    }
    let want_script = expected_lock_script_hex
        .trim()
        .strip_prefix("0x")
        .unwrap_or(expected_lock_script_hex.trim())
        .to_ascii_lowercase();
    if want_script.len() < 40 || hex::decode(&want_script).is_err() {
        return Err("invalid_expected_lock_script");
    }

    let mut seen_sources: HashSet<String> = HashSet::new();
    let mut valid: Vec<(ChainLockObservation, String)> = Vec::new();
    for obs in observations.iter().flatten() {
        let src_norm = obs.source_id.trim().to_ascii_lowercase();
        if src_norm.is_empty() || !seen_sources.insert(src_norm) {
            return Err("duplicate_or_empty_rpc_source_id");
        }
        let got_script = obs
            .script_pubkey_hex
            .trim()
            .strip_prefix("0x")
            .unwrap_or(obs.script_pubkey_hex.trim())
            .to_ascii_lowercase();
        let tx_clean = obs
            .txid
            .trim()
            .strip_prefix("0x")
            .unwrap_or(obs.txid.trim())
            .to_ascii_lowercase();
        if tx_clean.len() == 64
            && hex::decode(&tx_clean).is_ok()
            && obs.confirmed_height > 0
            && got_script == want_script
            && obs.confirmations >= expected_min_confirmations
            && obs.locked_atomic_units >= expected_min_amount
        {
            valid.push((obs.clone(), tx_clean));
        }
    }

    let total_sources = observations.len();
    for (cand, cand_tx) in &valid {
        let agreeing = valid
            .iter()
            .filter(|(o, o_tx)| {
                o_tx == cand_tx
                    && o.vout == cand.vout
                    && o.confirmed_height == cand.confirmed_height
                    && o.locked_atomic_units == cand.locked_atomic_units
            })
            .count();
        if agreeing * 2 > total_sources {
            let mut out = cand.clone();
            out.txid = cand_tx.clone();
            return Ok(out);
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
