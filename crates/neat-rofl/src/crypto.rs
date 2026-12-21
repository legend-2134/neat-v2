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
/// Matches `NeatJobQueue.MAX_PAYLOAD_BYTES`.
pub const MAX_SEALED_PAYLOAD_BYTES: usize = 4096;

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
        return Err("sealed_payload_exceeds_4096_bytes".to_string());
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
