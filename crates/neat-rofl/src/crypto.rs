//! Ephemeral X25519 + HKDF-SHA256 + AES-256-GCM job payload sealing/opening with `ZeroizeOnDrop`.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use hkdf::Hkdf;
use neat_coprover::types::{Eip3009Authorization, ExitParams};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Envelope version prefix byte.
pub const SEALED_ENVELOPE_VERSION: u8 = 1;
/// Overhead: 1B version + 32B ephemeral X25519 pubkey + 12B AES-GCM nonce + 16B tag = 61 bytes.
pub const SEALED_OVERHEAD_BYTES: usize = 1 + 32 + 12 + 16;
/// Matches `NeatJobQueue.MAX_PAYLOAD_BYTES` (16 KiB — supports up to 100 destination wallets).
pub const MAX_SEALED_PAYLOAD_BYTES: usize = 16384;
/// Maximum destination wallets per single shielded deposit (`100` wallets via 44-byte compact seeded legs).
pub const MAX_SPLIT_LEGS: usize = 100;
/// Fixed binary byte length of one compact seeded split leg (`compact_legs_b64`, 44 bytes/leg):
/// - `[0..32]`  `dest_solana_wallet` (`bytes32`)
/// - `[32..40]` `tranche_usdc` (`u64` big-endian)
/// - `[40..42]` `delta_delay_secs` (`u16` big-endian, cumulative delay after previous leg)
/// - `[42..44]` `exit_jitter_secs` (`u16` big-endian, in `[120, 900]`)
pub const COMPACT_SEEDED_LEG_BYTES: usize = 44;
/// Fixed binary byte length of one legacy pre-signed split leg (`split_legs_b64`, 224 bytes/leg).
pub const COMPACT_SPLIT_LEG_BYTES: usize = 224;

/// Decoded ultra-compact seeded split leg (`leg_index = 1..=99`) stored inside `compact_legs_b64`.
#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct CompactSeededLeg {
    pub dest_solana_wallet: [u8; 32],
    pub tranche_usdc: u128,
    pub delta_delay_secs: u16,
    pub exit_jitter_secs: u16,
}

/// Pack ultra-compact seeded split legs (`1..=MAX_SPLIT_LEGS-1`) into standard base64 (44 bytes/leg).
pub fn encode_compact_seeded_legs_b64(legs: &[CompactSeededLeg]) -> Result<String, &'static str> {
    if legs.len() >= MAX_SPLIT_LEGS {
        return Err("too_many_split_legs");
    }
    let mut raw = Vec::with_capacity(legs.len() * COMPACT_SEEDED_LEG_BYTES);
    for leg in legs {
        let tranche_u64 = u64::try_from(leg.tranche_usdc).map_err(|_| "split_tranche_overflow")?;
        raw.extend_from_slice(&leg.dest_solana_wallet);
        raw.extend_from_slice(&tranche_u64.to_be_bytes());
        raw.extend_from_slice(&leg.delta_delay_secs.to_be_bytes());
        raw.extend_from_slice(&leg.exit_jitter_secs.to_be_bytes());
    }
    let encoded = encode_base64_std(&raw);
    raw.zeroize();
    Ok(encoded)
}

/// Decode ultra-compact seeded split legs (`compact_legs_b64`) into `Vec<CompactSeededLeg>`.
pub fn decode_compact_seeded_legs_b64(b64: &str) -> Result<Vec<CompactSeededLeg>, &'static str> {
    let mut raw = decode_base64_std(b64.trim())?;
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if !raw.len().is_multiple_of(COMPACT_SEEDED_LEG_BYTES) {
        raw.zeroize();
        return Err("invalid_compact_legs_length");
    }
    let count = raw.len() / COMPACT_SEEDED_LEG_BYTES;
    if count >= MAX_SPLIT_LEGS {
        raw.zeroize();
        return Err("too_many_split_legs");
    }
    let mut out = Vec::with_capacity(count);
    for chunk in raw.as_chunks::<COMPACT_SEEDED_LEG_BYTES>().0 {
        let mut dest = [0u8; 32];
        dest.copy_from_slice(&chunk[0..32]);
        let tranche_u64 = u64::from_be_bytes(chunk[32..40].try_into().unwrap());
        let delta_delay_secs = u16::from_be_bytes(chunk[40..42].try_into().unwrap());
        let exit_jitter_secs = u16::from_be_bytes(chunk[42..44].try_into().unwrap());
        out.push(CompactSeededLeg {
            dest_solana_wallet: dest,
            tranche_usdc: tranche_u64 as u128,
            delta_delay_secs,
            exit_jitter_secs,
        });
    }
    raw.zeroize();
    Ok(out)
}

/// Decoded compact split leg (`leg_index >= 1`) stored inside `RoflJobPayload.split_legs_b64`.
#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct CompactSplitLeg {
    pub dest_solana_wallet: [u8; 32],
    pub tranche_usdc: u128,
    pub min_out_lamports: u64,
    pub not_before: u64,
    pub exit_jitter_secs: u64,
    pub exit_eoa: [u8; 20],
    pub random_change: u128,
    pub eip3009_r: [u8; 32],
    pub eip3009_s: [u8; 32],
    pub eip3009_v: u8,
    pub exit_intent_sig: [u8; 65],
}

/// Coarse 6-hour UTC epoch bucket (21,600s) for on-chain `NeatExitRouter` `notBefore` (`word[5]`)
/// and EIP-3009 `validBefore`. Eliminates second-level timestamp fingerprinting in Arbitrum calldata
/// while keeping exact randomized per-leg execution scheduling strictly private inside TDX enclave RAM.
pub const ROUTER_TIMESTAMP_BUCKET_SECS: u64 = 21_600;
/// 48-hour EIP-3009 authorization window from the coarse 6-hour UTC bucket floor.
pub const ROUTER_AUTH_VALIDITY_SECS: u64 = 172_800;

/// Quantize a private per-leg execution timestamp into coarse on-chain `(router_not_before, auth_valid_before)`
/// values shared identically by every transfer in the same 6-hour UTC epoch bucket.
pub fn quantize_router_timestamps(schedule_not_before: u64) -> (u64, u64) {
    let router_not_before =
        schedule_not_before - (schedule_not_before % ROUTER_TIMESTAMP_BUCKET_SECS);
    let auth_valid_before = router_not_before.saturating_add(ROUTER_AUTH_VALIDITY_SECS);
    (router_not_before, auth_valid_before)
}

/// Uniform resolved exit leg representation used for both leg `0` (base fields) and extra legs `1..N-1`.
#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ResolvedExitLeg {
    pub leg_index: usize,
    pub dest_solana_wallet: [u8; 32],
    pub tranche_usdc: u128,
    /// Exact Railgun gross unshield amount for v2.5.0 quantized whole-dollar allocation (`None` for legacy fixed-tranche).
    pub gross_unshield_usdc: Option<u128>,
    pub min_out_lamports: u64,
    /// Private in-enclave scheduling timestamp (exact randomized dwell + inter-leg stagger).
    pub not_before: u64,
    /// Coarse 6-hour UTC bucketed `notBefore` signed into Arbitrum `NeatExitRouter.ExitParams` (`word[5]`).
    pub router_not_before: u64,
    pub exit_jitter_secs: u64,
    pub exit_eoa: [u8; 20],
    /// Per-leg isolated Mayan SWIFT `trader` (`exitRecoveryEoa`) — unique per leg in v2.5.0 to kill trader clustering.
    pub exit_recovery_eoa: [u8; 20],
    pub random_change_dec: String,
    pub auth_valid_after: u64,
    pub auth_valid_before: u64,
    pub auth_nonce: [u8; 32],
    pub auth_v: u8,
    pub auth_r: [u8; 32],
    pub auth_s: [u8; 32],
    pub intent_salt: [u8; 32],
    pub exit_intent_sig: Vec<u8>,
}

const B64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Zero-dependency strict RFC 4648 standard base64 encoder.
pub fn encode_base64_std(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = if i + 1 < input.len() { input[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        if i + 1 < input.len() {
            out.push(B64_ALPHABET[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(B64_ALPHABET[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

/// Zero-dependency strict RFC 4648 standard base64 decoder.
pub fn decode_base64_std(input: &str) -> Result<Vec<u8>, &'static str> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid_base64_length");
    }
    let val = |b: u8| -> Result<u8, &'static str> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid_base64_char"),
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let mut i = 0;
    while i < bytes.len() {
        let c0 = val(bytes[i])? as u32;
        let c1 = val(bytes[i + 1])? as u32;
        let pad2 = bytes[i + 2] == b'=';
        let pad3 = bytes[i + 3] == b'=';
        if pad2 && !pad3 {
            return Err("invalid_base64_padding");
        }
        if (pad2 || pad3) && i + 4 != bytes.len() {
            return Err("invalid_base64_padding");
        }
        let c2 = if pad2 { 0 } else { val(bytes[i + 2])? as u32 };
        let c3 = if pad3 { 0 } else { val(bytes[i + 3])? as u32 };
        let triple = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
        out.push(((triple >> 16) & 0xff) as u8);
        if !pad2 {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if !pad3 {
            out.push((triple & 0xff) as u8);
        }
        i += 4;
    }
    Ok(out)
}

/// Cryptographically domain-separated EIP-3009 authorization nonce for split leg `leg_index`
/// derived via HKDF-SHA256 from the enclave-sealed secret `split_seed`.
/// Because `split_seed` never leaves the encrypted payload, knowing `job_id` alone
/// (from relay logs, RPC polling, or receipts) cannot recompute any on-chain nonce.
pub fn derive_split_leg_auth_nonce(
    split_seed: &[u8; 32],
    job_id_hex: &str,
    leg_index: usize,
) -> Result<[u8; 32], &'static str> {
    if *split_seed == [0u8; 32] {
        return Err("invalid_split_seed");
    }
    let hk = Hkdf::<Sha256>::new(Some(b"neat-v2-compact-split-v1"), split_seed);
    let mut out = [0u8; 32];
    let info = format!("auth-nonce-v26:{}:{leg_index}", job_id_hex.to_lowercase());
    hk.expand(info.as_bytes(), &mut out)
        .map_err(|_| "hkdf_expand_err")?;
    Ok(out)
}

/// Cryptographically domain-separated EIP-712 `ExitIntent` salt for split leg `leg_index`
/// derived via HKDF-SHA256 from the enclave-sealed secret `split_seed`.
pub fn derive_split_leg_intent_salt(
    split_seed: &[u8; 32],
    job_id_hex: &str,
    leg_index: usize,
) -> Result<[u8; 32], &'static str> {
    if *split_seed == [0u8; 32] {
        return Err("invalid_split_seed");
    }
    let hk = Hkdf::<Sha256>::new(Some(b"neat-v2-compact-split-v1"), split_seed);
    let mut out = [0u8; 32];
    let info = format!("intent-salt-v26:{}:{leg_index}", job_id_hex.to_lowercase());
    hk.expand(info.as_bytes(), &mut out)
        .map_err(|_| "hkdf_expand_err")?;
    Ok(out)
}

/// Pack extra split legs (`1..=MAX_SPLIT_LEGS-1`) into compact standard base64.
pub fn encode_split_legs_b64(legs: &[CompactSplitLeg]) -> Result<String, &'static str> {
    if legs.len() >= MAX_SPLIT_LEGS {
        return Err("too_many_split_legs");
    }
    let mut raw = Vec::with_capacity(legs.len() * COMPACT_SPLIT_LEG_BYTES);
    for leg in legs {
        let tranche_u64 = u64::try_from(leg.tranche_usdc).map_err(|_| "split_tranche_overflow")?;
        let jitter_u16 = u16::try_from(leg.exit_jitter_secs).map_err(|_| "split_jitter_overflow")?;
        raw.extend_from_slice(&leg.dest_solana_wallet);
        raw.extend_from_slice(&tranche_u64.to_be_bytes());
        raw.extend_from_slice(&leg.min_out_lamports.to_be_bytes());
        raw.extend_from_slice(&leg.not_before.to_be_bytes());
        raw.extend_from_slice(&jitter_u16.to_be_bytes());
        raw.extend_from_slice(&leg.exit_eoa);
        raw.extend_from_slice(&leg.random_change.to_be_bytes());
        raw.extend_from_slice(&leg.eip3009_r);
        raw.extend_from_slice(&leg.eip3009_s);
        raw.push(leg.eip3009_v);
        raw.extend_from_slice(&leg.exit_intent_sig);
    }
    let encoded = encode_base64_std(&raw);
    raw.zeroize();
    Ok(encoded)
}

/// Decode compact extra split legs (`split_legs_b64`) into `Vec<CompactSplitLeg>`.
pub fn decode_split_legs_b64(b64: &str) -> Result<Vec<CompactSplitLeg>, &'static str> {
    let mut raw = decode_base64_std(b64.trim())?;
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if !raw.len().is_multiple_of(COMPACT_SPLIT_LEG_BYTES) {
        raw.zeroize();
        return Err("invalid_split_legs_length");
    }
    let count = raw.len() / COMPACT_SPLIT_LEG_BYTES;
    if count >= MAX_SPLIT_LEGS {
        raw.zeroize();
        return Err("too_many_split_legs");
    }
    let mut out = Vec::with_capacity(count);
    for chunk in raw.as_chunks::<COMPACT_SPLIT_LEG_BYTES>().0 {
        let mut dest = [0u8; 32];
        dest.copy_from_slice(&chunk[0..32]);
        let tranche_u64 = u64::from_be_bytes(chunk[32..40].try_into().unwrap());
        let min_out_lamports = u64::from_be_bytes(chunk[40..48].try_into().unwrap());
        let not_before = u64::from_be_bytes(chunk[48..56].try_into().unwrap());
        let exit_jitter_secs = u16::from_be_bytes(chunk[56..58].try_into().unwrap()) as u64;
        let mut exit_eoa = [0u8; 20];
        exit_eoa.copy_from_slice(&chunk[58..78]);
        let random_change = u128::from_be_bytes(chunk[78..94].try_into().unwrap());
        let mut eip3009_r = [0u8; 32];
        eip3009_r.copy_from_slice(&chunk[94..126]);
        let mut eip3009_s = [0u8; 32];
        eip3009_s.copy_from_slice(&chunk[126..158]);
        let eip3009_v = chunk[158];
        let mut exit_intent_sig = [0u8; 65];
        exit_intent_sig.copy_from_slice(&chunk[159..224]);
        out.push(CompactSplitLeg {
            dest_solana_wallet: dest,
            tranche_usdc: tranche_u64 as u128,
            min_out_lamports,
            not_before,
            exit_jitter_secs,
            exit_eoa,
            random_change,
            eip3009_r,
            eip3009_s,
            eip3009_v,
            exit_intent_sig,
        });
    }
    raw.zeroize();
    Ok(out)
}

/// On-chain `ShieldForwarderFactory.ShieldParams` embedded inside the sealed job payload so
/// `neat-rofl` can autonomously watch `predicted_forwarder` and submit `deployAndShield(...)`
/// even after the user closes Chrome right after signing Leg 1 on Solana.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ShieldForwarderJob {
    pub factory_addr: String,
    pub predicted_forwarder: String,
    /// `bytes32` hex encoding of `npk` (big-endian BN254 scalar).
    pub npk: String,
    /// Railgun `ShieldCiphertext.encryptedBundle` (`bytes32[3]` hex strings).
    pub encrypted_bundle: [String; 3],
    /// Railgun `ShieldCiphertext.shieldKey` (`bytes32` hex string).
    pub shield_key: String,
    /// Immutable 24h escape hatch address (MUST equal `unshield_to_origin_addr`).
    pub recovery_addr: String,
    /// Unix timestamp (`>= created_at_unix + 86400`) after which `emergencyRefund` unlocks.
    pub refund_after: u64,
    /// Capped USDC keeper tip (`<= 5_000_000` = `$5.00`).
    pub max_keeper_tip_usdc: u128,
}

/// On-chain `NeatExitRouter.ExitParams` embedded inside the sealed job payload so `neat-rofl`
/// reconstructs the exact EIP-712 `ExitIntent` parameters signed by `exit_eoa`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TrackBExitJob {
    pub dest_solana_wallet: String,
    pub exit_recovery_eoa: String,
    pub max_slippage_bps: u16,
    pub not_before: u64,
    pub auction_duration: u64,
    pub max_keeper_tip_usdc: u128,
    pub gas_drop_sol: u64,
    pub salt: String,
}

/// Plaintext job secret decrypted ONLY inside TDX enclave RAM and zeroized automatically on drop.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct RoflJobPayload {
    pub job_id: String,
    pub chain_id: u64,
    pub token: String,
    pub tree_number: u16,
    pub scan_window_start: u32,
    pub scan_window_end: u32,
    pub created_at_unix: u64,
    pub target_dwell_unix: u64,
    pub exit_jitter_secs: u64,
    pub tranche_usdc: u128,
    pub exit_eoa: String,
    pub unshield_to_origin_addr: String,
    /// BabyJubJub clamped spending scalar `s_raw mod l` (decimal string).
    pub spending_key_scalar_dec: String,
    /// BabyJubJub public key `[Ax, Ay]` (decimal strings).
    pub public_key_x_dec: String,
    pub public_key_y_dec: String,
    /// Railgun `nullifyingKey` (decimal string).
    pub nullifying_key_dec: String,
    /// Input note `npk = Poseidon(mpk, randomIn)` (decimal string).
    pub npk_dec: String,
    /// Input note `randomIn` (decimal string).
    pub random_in_dec: String,
    /// Private change output `randomChange` (decimal string).
    pub random_change_dec: String,
    /// Mode B pre-signed EIP-3009 authorization (skipped by zeroize derive; scrubbed manually below).
    #[zeroize(skip)]
    pub eip3009_auth: Eip3009Authorization,
    /// Mode B pre-signed EIP-712 `ExitIntent` signature.
    pub exit_intent_sig: String,
    /// Mode B exit parameters (`mayan_referrer` MUST be `0x0`).
    #[zeroize(skip)]
    pub exit_params: ExitParams,
    /// Autonomous Leg 1 CREATE2 `ShieldForwarderFactory.deployAndShield` parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shield_forwarder: Option<ShieldForwarderJob>,
    /// Live Track B `NeatExitRouter.executeWithAuth` EIP-712 `ExitParams` payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub track_b_exit: Option<TrackBExitJob>,
    /// Optional compact base64-encoded extra chained exit legs (legacy pre-signed 224B/leg).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_legs_b64: Option<String>,
    /// Optional 32-byte HKDF split seed (`0x...`) used inside TDX RAM to derive isolated per-leg
    /// 0-ETH `exitEOA`s + change randomness and sign EIP-3009/EIP-712 for up to 100 wallets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_seed_hex: Option<String>,
    /// Optional ultra-compact 44-byte/leg base64 payload supporting up to 100 destination wallets
    /// (`leg 1..=99`) strictly inside `NeatJobQueue.MAX_PAYLOAD_BYTES = 16384`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compact_legs_b64: Option<String>,
    /// One-time Solana deposit address (NEAR Intents 1Click) resolved on-chain by the enclave
    /// to identify and screen the actual 0-hop & 1-hop Solana origin wallet(s) before shielding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solana_deposit_address: Option<String>,
    /// Optional connected Solana source wallet (Wallet Connect mode) screened alongside the
    /// on-chain resolved deposit funder(s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solana_source_wallet: Option<String>,
}

/// Deterministically derive a unique per-leg `exit_recovery_eoa` (Mayan SWIFT `trader`)
/// from `split_seed`, `job_id`, and `leg_index` (`0..N-1`) via HKDF-SHA256 + secp256k1.
/// Strictly matches `deriveSplitLegExitRecoveryWallet()` in `apps/web/src/v2/keys.ts` bit-for-bit,
/// eliminating cross-leg Mayan SWIFT `trader` clustering while keeping any expired-auction refund
/// 100% self-custodially recoverable from the user's recovery receipt.
pub fn derive_split_leg_exit_recovery_signing_key(
    split_seed: &[u8; 32],
    job_id_hex: &str,
    leg_index: usize,
) -> Result<(k256::ecdsa::SigningKey, [u8; 20]), &'static str> {
    let hk = Hkdf::<Sha256>::new(Some(b"neat-v2-compact-split-v1"), split_seed);
    let info = format!("exit-recovery-v25:{}:{leg_index}", job_id_hex.to_lowercase());
    let mut sk_bytes = [0u8; 32];
    hk.expand(info.as_bytes(), &mut sk_bytes)
        .map_err(|_| "hkdf_expand_err")?;
    let sk = k256::ecdsa::SigningKey::from_bytes((&sk_bytes).into())
        .map_err(|_| "invalid_derived_recovery_sk")?;
    sk_bytes.zeroize();
    let addr = crate::router::evm_address_from_signing_key(&sk);
    Ok((sk, addr))
}

/// Deterministically derive the job's isolated `unshieldToOrigin` EVM recovery signing key from
/// `split_seed_hex` (`HKDF-SHA256(ikm = split_seed, salt = "neat-v2-origin-recovery-salt", info = "neat-v2-origin-recovery-eoa")`).
/// Strictly matches `apps/web/src/v2/keys.ts` bit-for-bit. Used inside TDX RAM ONLY to
/// automatically bridge compliance-aborted USDC refunds straight back to the sender's actual
/// on-chain Solana origin wallet via `NeatExitRouter.executeWithAuth` (NEVER to `Wallet B`).
pub fn derive_origin_recovery_signing_key(
    split_seed_hex: &str,
) -> Result<(k256::ecdsa::SigningKey, [u8; 20]), &'static str> {
    let mut seed = neat_coprover::config::parse_bytes32(split_seed_hex)
        .map_err(|_| "invalid_split_seed_hex")?;
    let hk = Hkdf::<Sha256>::new(Some(b"neat-v2-origin-recovery-salt"), &seed);
    let mut sk_bytes = [0u8; 32];
    hk.expand(b"neat-v2-origin-recovery-eoa", &mut sk_bytes)
        .map_err(|_| "hkdf_origin_recovery_failed")?;
    seed.zeroize();
    let sk = k256::ecdsa::SigningKey::from_bytes(&sk_bytes.into())
        .map_err(|_| "invalid_origin_recovery_sk")?;
    sk_bytes.zeroize();
    let addr = crate::router::evm_address_from_signing_key(&sk);
    Ok((sk, addr))
}

impl RoflJobPayload {
    /// Collect all destination Solana recipient pubkeys (`Wallet B` leg 0 + all multi-wallet legs)
    /// so compliance refund routing can enforce `refund_dest_solana ∉ destination_wallets`.
    pub fn all_destination_solana_wallets_bytes32(&self) -> Vec<[u8; 32]> {
        let mut out = Vec::new();
        if let Some(ref tb) = self.track_b_exit {
            if let Ok(d) = neat_coprover::config::parse_bytes32(&tb.dest_solana_wallet) {
                if d != [0u8; 32] {
                    out.push(d);
                }
            }
        }
        if let Ok(d) = crate::solana_screen::decode_solana_address_bytes32(&self.exit_params.wallet_b_solana) {
            if !out.contains(&d) {
                out.push(d);
            }
        }
        if let Some(ref cb64) = self.compact_legs_b64 {
            if let Ok(legs) = decode_compact_seeded_legs_b64(cb64) {
                for l in legs {
                    if l.dest_solana_wallet != [0u8; 32] && !out.contains(&l.dest_solana_wallet) {
                        out.push(l.dest_solana_wallet);
                    }
                }
            }
        }
        if let Some(ref sb64) = self.split_legs_b64 {
            if let Ok(legs) = decode_split_legs_b64(sb64) {
                for l in legs {
                    if l.dest_solana_wallet != [0u8; 32] && !out.contains(&l.dest_solana_wallet) {
                        out.push(l.dest_solana_wallet);
                    }
                }
            }
        }
        out
    }

    /// Resolve all exit legs (`leg 0` from top-level fields + optional `legs 1..N-1` from `split_legs_b64`).
    /// Single-wallet jobs return a 1-element vector identically to v2.1.
    pub fn resolve_exit_legs(&self) -> Result<Vec<ResolvedExitLeg>, &'static str> {
        let leg0_eoa =
            neat_coprover::config::parse_evm_address(&self.exit_eoa).map_err(|_| "invalid_exit_eoa")?;
        let leg0_nonce = neat_coprover::config::parse_bytes32(&self.eip3009_auth.nonce)
            .map_err(|_| "invalid_auth_nonce")?;
        let leg0_r =
            neat_coprover::config::parse_bytes32(&self.eip3009_auth.r).map_err(|_| "invalid_auth_r")?;
        let leg0_s =
            neat_coprover::config::parse_bytes32(&self.eip3009_auth.s).map_err(|_| "invalid_auth_s")?;
        let leg0_sig = hex::decode(
            self.exit_intent_sig
                .strip_prefix("0x")
                .unwrap_or(&self.exit_intent_sig),
        )
        .map_err(|_| "invalid_exit_intent_sig_hex")?;

        let (leg0_dest, leg0_not_before, leg0_salt, leg0_recovery_eoa) =
            if let Some(ref tb) = self.track_b_exit {
                (
                    neat_coprover::config::parse_bytes32(&tb.dest_solana_wallet)
                        .map_err(|_| "invalid_dest_solana_wallet")?,
                    tb.not_before,
                    neat_coprover::config::parse_bytes32(&tb.salt)
                        .map_err(|_| "invalid_exit_salt")?,
                    neat_coprover::config::parse_evm_address(&tb.exit_recovery_eoa)
                        .map_err(|_| "invalid_exit_recovery_eoa")?,
                )
            } else {
                ([0u8; 32], self.target_dwell_unix, [0u8; 32], [0u8; 20])
            };

        let mut legs = Vec::new();
        legs.push(ResolvedExitLeg {
            leg_index: 0,
            dest_solana_wallet: leg0_dest,
            tranche_usdc: self.tranche_usdc,
            gross_unshield_usdc: None,
            min_out_lamports: self.exit_params.min_out_lamports,
            not_before: leg0_not_before.max(self.target_dwell_unix),
            router_not_before: leg0_not_before,
            exit_jitter_secs: self.exit_jitter_secs,
            exit_eoa: leg0_eoa,
            exit_recovery_eoa: leg0_recovery_eoa,
            random_change_dec: self.random_change_dec.clone(),
            auth_valid_after: self.eip3009_auth.valid_after,
            auth_valid_before: self.eip3009_auth.valid_before,
            auth_nonce: leg0_nonce,
            auth_v: self.eip3009_auth.v,
            auth_r: leg0_r,
            auth_s: leg0_s,
            intent_salt: leg0_salt,
            exit_intent_sig: leg0_sig,
        });

        if let Some(ref cb64) = self.compact_legs_b64 {
            let compact = decode_compact_seeded_legs_b64(cb64)?;
            if !compact.is_empty() {
                let tb = self
                    .track_b_exit
                    .as_ref()
                    .ok_or("split_legs_require_track_b_exit")?;
                let seed_hex = self
                    .split_seed_hex
                    .as_deref()
                    .ok_or("compact_legs_require_split_seed")?;
                let mut split_seed = neat_coprover::config::parse_bytes32(seed_hex)
                    .map_err(|_| "invalid_split_seed")?;
                let token_addr = neat_coprover::config::parse_evm_address(&self.token)
                    .map_err(|_| "invalid_token_address")?;
                let router_addr =
                    neat_coprover::config::parse_evm_address(&self.exit_params.exit_router_contract)
                        .map_err(|_| "invalid_exit_router")?;

                let hk = Hkdf::<Sha256>::new(Some(b"neat-v2-compact-split-v1"), &split_seed);
                let job_low = self.job_id.to_lowercase();
                let mut cursor_ts = legs[0].not_before;

                for (idx0, cleg) in compact.into_iter().enumerate() {
                    let leg_index = idx0 + 1;
                    cursor_ts = cursor_ts.saturating_add(cleg.delta_delay_secs as u64);

                    let mut sk_bytes = [0u8; 32];
                    let eoa_info = format!("eoa:{job_low}:{leg_index}");
                    hk.expand(eoa_info.as_bytes(), &mut sk_bytes)
                        .map_err(|_| "hkdf_expand_err")?;
                    let sk = k256::ecdsa::SigningKey::from_bytes((&sk_bytes).into())
                        .map_err(|_| "invalid_derived_leg_sk")?;
                    let leg_eoa = crate::router::evm_address_from_signing_key(&sk);
                    let (_, leg_recovery_eoa) = derive_split_leg_exit_recovery_signing_key(
                        &split_seed,
                        &self.job_id,
                        leg_index,
                    )?;

                    let mut rand_bytes = [0u8; 16];
                    let rand_info = format!("rand:{job_low}:{leg_index}");
                    hk.expand(rand_info.as_bytes(), &mut rand_bytes)
                        .map_err(|_| "hkdf_expand_err")?;
                    let rand_u128 = u128::from_be_bytes(rand_bytes).max(1);

                    let auth_nonce =
                        derive_split_leg_auth_nonce(&split_seed, &self.job_id, leg_index)?;
                    let intent_salt =
                        derive_split_leg_intent_salt(&split_seed, &self.job_id, leg_index)?;
                    let (router_not_before, auth_valid_before) =
                        quantize_router_timestamps(cursor_ts);

                    let auth_digest = crate::router::hash_usdc_transfer_with_authorization(
                        self.chain_id,
                        token_addr,
                        leg_eoa,
                        router_addr,
                        cleg.tranche_usdc,
                        0,
                        auth_valid_before,
                        auth_nonce,
                    );
                    let auth_sig =
                        crate::router::sign_eip712_digest_k256(&sk, auth_digest)?;

                    let tb_params = crate::router::TrackBExitParams {
                        dest_solana_wallet: cleg.dest_solana_wallet,
                        exit_recovery_eoa: leg_recovery_eoa,
                        max_slippage_bps: tb.max_slippage_bps,
                        not_before: router_not_before,
                        auction_duration: tb.auction_duration,
                        max_keeper_tip_usdc: tb.max_keeper_tip_usdc,
                        gas_drop_sol: tb.gas_drop_sol,
                        salt: intent_salt,
                    };
                    let params_hash = crate::router::hash_exit_params(&tb_params);
                    let intent_digest = crate::router::hash_exit_intent(
                        self.chain_id,
                        router_addr,
                        leg_eoa,
                        cleg.tranche_usdc,
                        params_hash,
                    );
                    let intent_sig =
                        crate::router::sign_eip712_digest_k256(&sk, intent_digest)?;
                    sk_bytes.zeroize();
                    rand_bytes.zeroize();

                    legs.push(ResolvedExitLeg {
                        leg_index,
                        dest_solana_wallet: cleg.dest_solana_wallet,
                        tranche_usdc: cleg.tranche_usdc,
                        gross_unshield_usdc: None,
                        min_out_lamports: 1,
                        not_before: cursor_ts,
                        router_not_before,
                        exit_jitter_secs: cleg.exit_jitter_secs as u64,
                        exit_eoa: leg_eoa,
                        exit_recovery_eoa: leg_recovery_eoa,
                        random_change_dec: rand_u128.to_string(),
                        auth_valid_after: 0,
                        auth_valid_before,
                        auth_nonce,
                        auth_v: auth_sig.v,
                        auth_r: auth_sig.r,
                        auth_s: auth_sig.s,
                        intent_salt,
                        exit_intent_sig: intent_sig.sig65.to_vec(),
                    });
                }
                split_seed.zeroize();
            }
        } else if let Some(ref b64) = self.split_legs_b64 {
            let extra = decode_split_legs_b64(b64)?;
            if !extra.is_empty() && self.track_b_exit.is_none() {
                return Err("split_legs_require_track_b_exit");
            }
            if !extra.is_empty() {
                let seed_hex = self
                    .split_seed_hex
                    .as_deref()
                    .ok_or("split_legs_require_split_seed")?;
                let mut split_seed = neat_coprover::config::parse_bytes32(seed_hex)
                    .map_err(|_| "invalid_split_seed")?;
                if split_seed == [0u8; 32] {
                    return Err("invalid_split_seed");
                }
                for (idx0, ex) in extra.into_iter().enumerate() {
                    let leg_index = idx0 + 1;
                    let auth_nonce =
                        derive_split_leg_auth_nonce(&split_seed, &self.job_id, leg_index)?;
                    let intent_salt =
                        derive_split_leg_intent_salt(&split_seed, &self.job_id, leg_index)?;
                    legs.push(ResolvedExitLeg {
                        leg_index,
                        dest_solana_wallet: ex.dest_solana_wallet,
                        tranche_usdc: ex.tranche_usdc,
                        gross_unshield_usdc: None,
                        min_out_lamports: ex.min_out_lamports,
                        not_before: ex.not_before,
                        router_not_before: ex.not_before,
                        exit_jitter_secs: ex.exit_jitter_secs,
                        exit_eoa: ex.exit_eoa,
                        exit_recovery_eoa: leg0_recovery_eoa,
                        random_change_dec: ex.random_change.to_string(),
                        auth_valid_after: 0,
                        auth_valid_before: ex.not_before.saturating_add(86_400),
                        auth_nonce,
                        auth_v: ex.eip3009_v,
                        auth_r: ex.eip3009_r,
                        auth_s: ex.eip3009_s,
                        intent_salt,
                        exit_intent_sig: ex.exit_intent_sig.to_vec(),
                    });
                }
                split_seed.zeroize();
            }
        }
        Ok(legs)
    }

    /// Neat v2.5.0 Quantized Whole-Dollar + Per-Leg Recovery EOA + Auto-Staggered `1 -> 1` Leg Resolver:
    /// - Floors total gross unshield (`sum(gross_i)`) and every individual leg to clean integer-dollar
    ///   steps (`$2/$1` for `<$500`, `$5/$1` for `$500..<$2,500`, `$25/$5` for `>=$2,500`), leaving
    ///   the `< total_step` sub-step residual privately inside Output `[0]` (user's own `0zk` note)
    ///   to eliminate micro-USDC conservation & blind subset-sum linkage across concurrent transfers.
    /// - Derives a strictly unique per-leg `exit_recovery_eoa[i]` (Mayan SWIFT `trader`) from
    ///   `split_seed_hex` so multi-leg exits never share an on-chain `trader` address.
    /// - For single-recipient (`1 -> 1`) jobs with `quantized_total_gross >= $20` (Arbitrum) or
    ///   `>= $50` (Ethereum), automatically unshields into **2–3 deterministically-seeded CSPRNG
    ///   randomized, staggered whole-dollar legs** bit-for-bit identically across ROFL replicas.
    /// - For legacy jobs without `split_seed_hex`, falls back cleanly to `resolve_exit_legs()`.
    pub fn resolve_exit_legs_for_shield(
        &self,
        actual_shielded_usdc: u128,
        live_unshield_fee_bps: u64,
    ) -> Result<Vec<ResolvedExitLeg>, &'static str> {
        if self.split_legs_b64.is_some() && self.compact_legs_b64.is_none() {
            return self.resolve_exit_legs();
        }
        let Some(seed_hex) = self.split_seed_hex.as_deref() else {
            return self.resolve_exit_legs();
        };
        let Some(ref tb) = self.track_b_exit else {
            return Err("split_legs_require_track_b_exit");
        };
        if actual_shielded_usdc == 0 {
            return Err("zero_shielded_note");
        }
        let mut split_seed =
            neat_coprover::config::parse_bytes32(seed_hex).map_err(|_| "invalid_split_seed")?;
        if split_seed == [0u8; 32] {
            return Err("invalid_split_seed");
        }
        let token_addr = neat_coprover::config::parse_evm_address(&self.token)
            .map_err(|_| "invalid_token_address")?;
        let router_addr =
            neat_coprover::config::parse_evm_address(&self.exit_params.exit_router_contract)
                .map_err(|_| "invalid_exit_router")?;
        let origin_addr =
            neat_coprover::config::parse_evm_address(&self.unshield_to_origin_addr)
                .map_err(|_| "invalid_origin_addr")?;
        let leg0_dest = neat_coprover::config::parse_bytes32(&tb.dest_solana_wallet)
            .map_err(|_| "invalid_dest_solana_wallet")?;
        let base_not_before = tb.not_before.max(self.target_dwell_unix);
        let fee_bps = live_unshield_fee_bps as u128;
        if fee_bps >= 10_000 {
            split_seed.zeroize();
            return Err("invalid_unshield_fee_bps");
        }
        let min_leg_net = crate::policy::min_split_leg_usdc_for_chain(self.chain_id);
        let min_leg_gross = (min_leg_net * 10_000u128).div_ceil(10_000u128 - fee_bps);
        let (_, leg_step) = crate::policy::quantize_steps_usdc(actual_shielded_usdc);
        let (quantized_total_gross, _) =
            crate::policy::quantize_total_gross_usdc(actual_shielded_usdc);
        let min_leg_gross_quantized = min_leg_gross.div_ceil(leg_step).saturating_mul(leg_step);

        let hk = Hkdf::<Sha256>::new(Some(b"neat-v2-compact-split-v1"), &split_seed);
        let job_low = self.job_id.to_lowercase();

        // Build target leg specs: (dest_wallet, weight, not_before, exit_jitter_secs)
        let mut specs: Vec<([u8; 32], u128, u64, u64)> = Vec::new();
        let compact_extra = if let Some(ref cb64) = self.compact_legs_b64 {
            decode_compact_seeded_legs_b64(cb64)?
        } else {
            Vec::new()
        };

        if !compact_extra.is_empty() {
            // Multi-wallet 1 -> N (N = 2..100): quantized whole-dollar scaling from client relative weights
            specs.push((
                leg0_dest,
                self.tranche_usdc.max(1),
                base_not_before,
                self.exit_jitter_secs,
            ));
            let mut cursor_ts = base_not_before;
            for cleg in compact_extra {
                cursor_ts = cursor_ts.saturating_add(cleg.delta_delay_secs as u64);
                specs.push((
                    cleg.dest_solana_wallet,
                    cleg.tranche_usdc.max(1),
                    cursor_ts,
                    cleg.exit_jitter_secs as u64,
                ));
            }
        } else {
            // Single-recipient 1 -> 1: auto-stagger into 2–3 randomized whole-dollar legs
            let auto_thresh = crate::policy::auto_stagger_threshold_usdc_for_chain(self.chain_id);
            let mut ent = [0u8; 32];
            let ent_info = format!("auto-split-v24:{job_low}");
            hk.expand(ent_info.as_bytes(), &mut ent)
                .map_err(|_| "hkdf_expand_err")?;

            let target_legs = if quantized_total_gross >= auto_thresh {
                if quantized_total_gross >= min_leg_gross_quantized.saturating_mul(3) {
                    2 + ((ent[0] as usize) % 2) // 2 or 3 legs (capped at 3)
                } else if quantized_total_gross >= min_leg_gross_quantized.saturating_mul(2) {
                    2
                } else {
                    1
                }
            } else {
                1
            };

            let mut cursor_ts = base_not_before;
            for i in 0..target_legs {
                let off = 2 + i * 6;
                let w_raw = u16::from_be_bytes([ent[off], ent[off + 1]]) as u128;
                let weight = 200u128 + (w_raw % 801u128); // [200, 1000] non-degenerate randomized weight
                let (leg_nb, leg_jitter) = if i == 0 {
                    (base_not_before, self.exit_jitter_secs)
                } else {
                    let delay_raw = u16::from_be_bytes([ent[off + 2], ent[off + 3]]) as u64;
                    let jitter_raw = u16::from_be_bytes([ent[off + 4], ent[off + 5]]) as u64;
                    let delta_delay = 300 + (delay_raw % 901); // 5–20m randomized inter-leg stagger
                    let jitter = 120 + (jitter_raw % 781); // 2–15m exit jitter in [120, 900]
                    cursor_ts = cursor_ts.saturating_add(delta_delay);
                    (cursor_ts, jitter)
                };
                specs.push((leg0_dest, weight, leg_nb, leg_jitter));
            }
            ent.zeroize();
        }

        let n = specs.len();
        let weights: Vec<u128> = specs.iter().map(|s| s.1).collect();
        let bps = crate::policy::normalize_weights_to_bps(&weights, 0)?;
        let (gross_legs, _private_change) = crate::policy::allocate_quantized_gross_by_bps(
            actual_shielded_usdc,
            &bps,
            min_leg_gross,
        )?;

        let mut legs = Vec::with_capacity(n);
        for (leg_index, ((dest_wallet, _, not_before, exit_jitter), gross)) in
            specs.into_iter().zip(gross_legs).enumerate()
        {
            let fee = (gross * fee_bps) / 10_000u128;
            let net_usdc = gross.saturating_sub(fee);
            if net_usdc <= tb.max_keeper_tip_usdc {
                split_seed.zeroize();
                return Err("insufficient_usdc_after_tip");
            }

            let mut sk_bytes = [0u8; 32];
            let eoa_info = format!("eoa-v24:{job_low}:{leg_index}");
            hk.expand(eoa_info.as_bytes(), &mut sk_bytes)
                .map_err(|_| "hkdf_expand_err")?;
            let sk = k256::ecdsa::SigningKey::from_bytes((&sk_bytes).into())
                .map_err(|_| "invalid_derived_leg_sk")?;
            let leg_eoa = crate::router::evm_address_from_signing_key(&sk);

            let (_, leg_recovery_eoa) =
                derive_split_leg_exit_recovery_signing_key(&split_seed, &self.job_id, leg_index)?;
            if leg_recovery_eoa == [0u8; 20]
                || leg_recovery_eoa == leg_eoa
                || leg_recovery_eoa == router_addr
                || leg_recovery_eoa == origin_addr
            {
                sk_bytes.zeroize();
                split_seed.zeroize();
                return Err("invalid_exit_recovery_eoa");
            }

            let mut rand_bytes = [0u8; 16];
            let rand_info = format!("rand-v24:{job_low}:{leg_index}");
            hk.expand(rand_info.as_bytes(), &mut rand_bytes)
                .map_err(|_| "hkdf_expand_err")?;
            let rand_u128 = u128::from_be_bytes(rand_bytes).max(1);

            let auth_nonce = derive_split_leg_auth_nonce(&split_seed, &self.job_id, leg_index)?;
            let intent_salt = derive_split_leg_intent_salt(&split_seed, &self.job_id, leg_index)?;
            let (router_not_before, auth_valid_before) = quantize_router_timestamps(not_before);

            let auth_digest = crate::router::hash_usdc_transfer_with_authorization(
                self.chain_id,
                token_addr,
                leg_eoa,
                router_addr,
                net_usdc,
                0,
                auth_valid_before,
                auth_nonce,
            );
            let auth_sig = crate::router::sign_eip712_digest_k256(&sk, auth_digest)?;

            let tb_params = crate::router::TrackBExitParams {
                dest_solana_wallet: dest_wallet,
                exit_recovery_eoa: leg_recovery_eoa,
                max_slippage_bps: tb.max_slippage_bps,
                not_before: router_not_before,
                auction_duration: tb.auction_duration,
                max_keeper_tip_usdc: tb.max_keeper_tip_usdc,
                gas_drop_sol: tb.gas_drop_sol,
                salt: intent_salt,
            };
            let params_hash = crate::router::hash_exit_params(&tb_params);
            let intent_digest = crate::router::hash_exit_intent(
                self.chain_id,
                router_addr,
                leg_eoa,
                net_usdc,
                params_hash,
            );
            let intent_sig = crate::router::sign_eip712_digest_k256(&sk, intent_digest)?;
            sk_bytes.zeroize();
            rand_bytes.zeroize();

            legs.push(ResolvedExitLeg {
                leg_index,
                dest_solana_wallet: dest_wallet,
                tranche_usdc: net_usdc,
                gross_unshield_usdc: Some(gross),
                min_out_lamports: 1,
                not_before,
                router_not_before,
                exit_jitter_secs: exit_jitter,
                exit_eoa: leg_eoa,
                exit_recovery_eoa: leg_recovery_eoa,
                random_change_dec: rand_u128.to_string(),
                auth_valid_after: 0,
                auth_valid_before,
                auth_nonce,
                auth_v: auth_sig.v,
                auth_r: auth_sig.r,
                auth_s: auth_sig.s,
                intent_salt,
                exit_intent_sig: intent_sig.sig65.to_vec(),
            });
        }
        split_seed.zeroize();
        Ok(legs)
    }
}

fn derive_aead_key(shared_secret: &[u8; 32], eph_pub: &[u8; 32], rx_pub: &[u8; 32]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(b"neat-rofl-x25519-v2"), shared_secret);
    let mut info = Vec::with_capacity(64);
    info.extend_from_slice(eph_pub);
    info.extend_from_slice(rx_pub);
    let mut key = [0u8; 32];
    hk.expand(&info, &mut key).expect("HKDF expand 32B");
    key
}

/// Output of `seal_bytes_deterministic` for cross-language test vectors.
pub struct DeterministicSealResult {
    pub sealed: Vec<u8>,
    pub eph_pubkey: [u8; 32],
    pub aead_key: [u8; 32],
}

/// Seal arbitrary plaintext bytes using caller-provided ephemeral key and nonce.
/// Strictly for deterministic cross-language test vector verification — production code MUST use `seal_job_payload` (`OsRng`).
pub fn seal_bytes_deterministic(
    enclave_pubkey_bytes: &[u8; 32],
    eph_secret_bytes: [u8; 32],
    nonce_bytes: [u8; 12],
    job_id_bytes: &[u8; 32],
    plaintext: &[u8],
) -> Result<DeterministicSealResult, String> {
    let rx_pub = PublicKey::from(*enclave_pubkey_bytes);
    let eph_secret = StaticSecret::from(eph_secret_bytes);
    let eph_pub = PublicKey::from(&eph_secret);
    let shared = eph_secret.diffie_hellman(&rx_pub);
    let aead_key = derive_aead_key(shared.as_bytes(), eph_pub.as_bytes(), enclave_pubkey_bytes);

    let cipher = Aes256Gcm::new_from_slice(&aead_key).map_err(|_| "cipher_init_error")?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: job_id_bytes,
            },
        )
        .map_err(|_| "seal_encrypt_error")?;

    let mut out = Vec::with_capacity(1 + 32 + 12 + ct.len());
    out.push(SEALED_ENVELOPE_VERSION);
    out.extend_from_slice(eph_pub.as_bytes());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    if out.len() > MAX_SEALED_PAYLOAD_BYTES {
        return Err("sealed_payload_exceeds_max_bytes".to_string());
    }
    Ok(DeterministicSealResult {
        sealed: out,
        eph_pubkey: *eph_pub.as_bytes(),
        aead_key,
    })
}

/// Seal a `RoflJobPayload` to the enclave's published X25519 public key (client-side helper & tests).
/// Enforces `<= 4096` bytes to match `NeatJobQueue.MAX_PAYLOAD_BYTES`.
pub fn seal_job_payload(
    enclave_pubkey_bytes: &[u8; 32],
    job_id_bytes: &[u8; 32],
    payload: &RoflJobPayload,
) -> Result<Vec<u8>, String> {
    let mut plaintext = serde_json::to_vec(payload).map_err(|_| "payload_serialize_error")?;
    let mut eph_raw = [0u8; 32];
    OsRng.fill_bytes(&mut eph_raw);
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);

    let res = seal_bytes_deterministic(
        enclave_pubkey_bytes,
        eph_raw,
        nonce_bytes,
        job_id_bytes,
        &plaintext,
    );
    eph_raw.zeroize();
    nonce_bytes.zeroize();
    plaintext.zeroize();
    let mut det = res?;
    det.aead_key.zeroize();
    Ok(det.sealed)
}

/// Decrypt an X25519-sealed `RoflJobPayload` strictly inside TDX enclave memory.
pub fn open_job_payload(
    enclave_secret: &StaticSecret,
    job_id_bytes: &[u8; 32],
    sealed: &[u8],
) -> Result<RoflJobPayload, String> {
    if sealed.len() < SEALED_OVERHEAD_BYTES || sealed.len() > MAX_SEALED_PAYLOAD_BYTES {
        return Err("invalid_sealed_length".to_string());
    }
    if sealed[0] != SEALED_ENVELOPE_VERSION {
        return Err("unsupported_envelope_version".to_string());
    }
    let mut eph_pub_bytes = [0u8; 32];
    eph_pub_bytes.copy_from_slice(&sealed[1..33]);
    let nonce_bytes = &sealed[33..45];
    let ciphertext = &sealed[45..];

    let eph_pub = PublicKey::from(eph_pub_bytes);
    let rx_pub = PublicKey::from(enclave_secret);
    let shared = enclave_secret.diffie_hellman(&eph_pub);
    let mut aead_key = derive_aead_key(shared.as_bytes(), &eph_pub_bytes, rx_pub.as_bytes());

    let cipher = Aes256Gcm::new_from_slice(&aead_key).map_err(|_| "cipher_init_error")?;
    let mut plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: job_id_bytes,
            },
        )
        .map_err(|_| "x25519_decrypt_failed")?;
    aead_key.zeroize();

    let decoded: RoflJobPayload =
        serde_json::from_slice(&plaintext).map_err(|_| "payload_json_invalid")?;
    plaintext.zeroize();
    Ok(decoded)
}
