//! Hybrid Post-Quantum (`NIST FIPS 203 ML-KEM-768 + X25519 + AES-256-GCM`) Envelope `v2`
//! matching `apps/web/src/v2/pq-seal.ts` bit-for-bit, with domain-separated `neat-zec-ingress-attest-v1`
//! Ed25519 ingress attestations and strict Zcash Ironwood (`u1` `0x03`) / Solana destination validation.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use ml_kem::{
    kem::{Decapsulate, Encapsulate},
    Ciphertext, EncodedSizeUser, KemCore, MlKem768,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};
use tiny_keccak::{Hasher, Keccak};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::planner::ZecRouteMode;
use crate::zcash_addr::validate_shielded_ironwood_u1;

pub const PQ_HYBRID_ENVELOPE_VERSION: u8 = 2;
pub const MLKEM768_PUBLIC_KEY_BYTES: usize = 1184;
pub const MLKEM768_CIPHERTEXT_BYTES: usize = 1088;
pub const PQ_HYBRID_OVERHEAD_BYTES: usize = 1 + 32 + MLKEM768_CIPHERTEXT_BYTES + 12 + 16; // 1149
pub const MAX_SEALED_PAYLOAD_BYTES: usize = 16_384;
pub const CONSTANT_PADDED_JOB_PLAINTEXT_BYTES: usize = 4096;

const HKDF_PQ_SALT: &[u8] = b"neat-pq-hybrid-mlkem768-x25519-v2";
const CTX_JOB_TAG: &[u8] = b"neat-pq-ctx-job-v2";
const CTX_WAL_TAG: &[u8] = b"neat-pq-ctx-wal-v2";
const ATTEST_DOMAIN_ZEC: &[u8] = b"neat-zec-ingress-attest-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqEnvelopeContext {
    Job,
    Wal,
}

impl PqEnvelopeContext {
    fn tag_bytes(self) -> &'static [u8] {
        match self {
            Self::Job => CTX_JOB_TAG,
            Self::Wal => CTX_WAL_TAG,
        }
    }
}

fn build_context_aad(job_id: &[u8; 32], ctx: PqEnvelopeContext) -> Vec<u8> {
    let tag = ctx.tag_bytes();
    let mut aad = Vec::with_capacity(1 + 32 + tag.len());
    aad.push(PQ_HYBRID_ENVELOPE_VERSION);
    aad.extend_from_slice(job_id);
    aad.extend_from_slice(tag);
    aad
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridPqPublicKey {
    pub x25519_public_key: [u8; 32],
    pub ml_kem768_public_key: Vec<u8>, // 1184 bytes
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HybridPqKeypair {
    x25519_secret_bytes: [u8; 32],
    ml_kem768_dk_bytes: Vec<u8>, // 2400 bytes
    queue_read_auth_token_bytes: [u8; 32],
    attest_ed25519_secret_bytes: [u8; 32],
    #[zeroize(skip)]
    pub attest_ed25519_pubkey: [u8; 32],
    #[zeroize(skip)]
    pub public_key: HybridPqPublicKey,
}

pub const X25519_SMALL_ORDER_POINTS: [[u8; 32]; 7] = [
    [0x00; 32],
    [
        0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0,
    ],
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

pub fn validate_x25519_public_key(pk: &[u8; 32]) -> Result<(), &'static str> {
    let mut masked = *pk;
    masked[31] &= 0x7f;
    let mut is_bad = Choice::from(0u8);
    for bad in &X25519_SMALL_ORDER_POINTS {
        is_bad |= masked.ct_eq(bad);
    }
    if bool::from(is_bad) {
        return Err("x25519_small_order_point");
    }
    Ok(())
}

/// Full-transcript hybrid KEM combiner matching `apps/web/src/v2/pq-seal.ts` bit-for-bit:
///   `ikm  = mlkem_ss[32] || x25519_ss[32]`
///   `info = eph_x25519_pub[32] || rx_x25519_pub[32] || SHA256(mlkem_ct)[32] || SHA256(rx_mlkem_pk)[32] || version[1] || ctx_tag`
fn derive_hybrid_pq_aead_key(
    ml_kem_ss: &[u8],
    x25519_ss: &[u8; 32],
    eph_x25519_pub: &[u8; 32],
    rx_x25519_pub: &[u8; 32],
    ml_kem_ct: &[u8],
    rx_ml_kem_pk: &[u8],
    ctx: PqEnvelopeContext,
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    if ml_kem_ss.len() != 32 {
        return Err("mlkem_ss_bad_len");
    }
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ml_kem_ss);
    ikm[32..].copy_from_slice(x25519_ss);

    let tag = ctx.tag_bytes();
    let mut info = Vec::with_capacity(128 + 1 + tag.len());
    info.extend_from_slice(eph_x25519_pub);
    info.extend_from_slice(rx_x25519_pub);
    info.extend_from_slice(&Sha256::digest(ml_kem_ct));
    info.extend_from_slice(&Sha256::digest(rx_ml_kem_pk));
    info.push(PQ_HYBRID_ENVELOPE_VERSION);
    info.extend_from_slice(tag);

    let hk = Hkdf::<Sha256>::new(Some(HKDF_PQ_SALT), &*ikm);
    let mut aes_key = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *aes_key).map_err(|_| "hkdf_aes_err")?;
    Ok(aes_key)
}

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut k = Keccak::v256();
    k.update(data);
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

pub fn derive_hybrid_pq_keypair(kms_seed: &[u8; 32]) -> Result<HybridPqKeypair, &'static str> {
    let hk = Hkdf::<Sha256>::new(Some(b"neat-zec-rofl-pq-keygen-v1"), kms_seed);
    let mut x25519_secret_bytes = [0u8; 32];
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    let mut queue_read_auth_token_bytes = [0u8; 32];
    let mut attest_ed25519_secret_bytes = [0u8; 32];

    hk.expand(b"x25519", &mut x25519_secret_bytes)
        .map_err(|_| "hkdf_x25519_err")?;
    hk.expand(b"mlkem768-d", &mut d).map_err(|_| "hkdf_mlkem_d_err")?;
    hk.expand(b"mlkem768-z", &mut z).map_err(|_| "hkdf_mlkem_z_err")?;
    hk.expand(b"sapphire-read-auth", &mut queue_read_auth_token_bytes)
        .map_err(|_| "hkdf_read_auth_err")?;
    hk.expand(b"attest-ed25519", &mut attest_ed25519_secret_bytes)
        .map_err(|_| "hkdf_attest_err")?;

    let x25519_pub = X25519PublicKey::from(&X25519StaticSecret::from(x25519_secret_bytes));
    let (dk, ek) = MlKem768::generate_deterministic(&d.into(), &z.into());
    d.zeroize();
    z.zeroize();

    let attest_sk = SigningKey::from_bytes(&attest_ed25519_secret_bytes);
    let attest_ed25519_pubkey = attest_sk.verifying_key().to_bytes();

    Ok(HybridPqKeypair {
        x25519_secret_bytes,
        ml_kem768_dk_bytes: dk.as_bytes().as_slice().to_vec(),
        queue_read_auth_token_bytes,
        attest_ed25519_secret_bytes,
        attest_ed25519_pubkey,
        public_key: HybridPqPublicKey {
            x25519_public_key: x25519_pub.to_bytes(),
            ml_kem768_public_key: ek.as_bytes().as_slice().to_vec(),
        },
    })
}

impl HybridPqKeypair {
    pub fn queue_read_auth_token(&self) -> [u8; 32] {
        self.queue_read_auth_token_bytes
    }

    pub fn pq_pubkey_commitment(&self) -> [u8; 32] {
        compute_pq_pubkey_commitment(&self.public_key, &self.attest_ed25519_pubkey)
    }

    pub fn sign_ingress_attestation(&self, job_id: &[u8; 32], sol_ingress_pubkey: &[u8; 32]) -> [u8; 64] {
        let mut msg = Vec::with_capacity(ATTEST_DOMAIN_ZEC.len() + 64);
        msg.extend_from_slice(ATTEST_DOMAIN_ZEC);
        msg.extend_from_slice(job_id);
        msg.extend_from_slice(sol_ingress_pubkey);
        let sk = SigningKey::from_bytes(&self.attest_ed25519_secret_bytes);
        sk.sign(&msg).to_bytes()
    }

    pub fn open_hybrid_pq(
        &self,
        job_id: &[u8; 32],
        envelope: &[u8],
        ctx: PqEnvelopeContext,
    ) -> Result<Vec<u8>, &'static str> {
        if envelope.len() < PQ_HYBRID_OVERHEAD_BYTES || envelope.len() > MAX_SEALED_PAYLOAD_BYTES {
            return Err("pq_envelope_bad_len");
        }
        if envelope[0] != PQ_HYBRID_ENVELOPE_VERSION {
            return Err("pq_envelope_bad_version");
        }
        let mut eph_pk_bytes = [0u8; 32];
        eph_pk_bytes.copy_from_slice(&envelope[1..33]);
        validate_x25519_public_key(&eph_pk_bytes)?;

        let kem_ct_slice = &envelope[33..33 + MLKEM768_CIPHERTEXT_BYTES];
        let nonce_slice = &envelope[33 + MLKEM768_CIPHERTEXT_BYTES..33 + MLKEM768_CIPHERTEXT_BYTES + 12];
        let ct_and_tag = &envelope[33 + MLKEM768_CIPHERTEXT_BYTES + 12..];

        let ss_x25519 = X25519StaticSecret::from(self.x25519_secret_bytes)
            .diffie_hellman(&X25519PublicKey::from(eph_pk_bytes));
        let mut ss_x_bytes = Zeroizing::new(*ss_x25519.as_bytes());
        if bool::from(ss_x_bytes.ct_eq(&[0u8; 32])) {
            return Err("x25519_zero_shared_secret");
        }

        let dk_arr: ml_kem::Encoded<<MlKem768 as KemCore>::DecapsulationKey> = self
            .ml_kem768_dk_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "mlkem_dk_len_err")?;
        let dk = <MlKem768 as KemCore>::DecapsulationKey::from_bytes(&dk_arr);
        let ct_arr: Ciphertext<MlKem768> = kem_ct_slice.try_into().map_err(|_| "mlkem_ct_len_err")?;
        let ss_mlkem = dk.decapsulate(&ct_arr).map_err(|_| "mlkem_decap_err")?;

        let aes_key = derive_hybrid_pq_aead_key(
            ss_mlkem.as_slice(),
            &ss_x_bytes,
            &eph_pk_bytes,
            &self.public_key.x25519_public_key,
            kem_ct_slice,
            &self.public_key.ml_kem768_public_key,
            ctx,
        )?;
        ss_x_bytes.zeroize();

        let cipher = Aes256Gcm::new_from_slice(&*aes_key).map_err(|_| "aes_init_err")?;
        let aad = build_context_aad(job_id, ctx);
        let padded = cipher
            .decrypt(
                Nonce::from_slice(nonce_slice),
                Payload {
                    msg: ct_and_tag,
                    aad: &aad,
                },
            )
            .map_err(|_| "pq_aead_decrypt_failed")?;
        if ctx == PqEnvelopeContext::Job && padded.len() != CONSTANT_PADDED_JOB_PLAINTEXT_BYTES {
            return Err("pq_job_non_constant_padding");
        }
        unpad_constant_plaintext(&padded)
    }
}

pub fn verify_ingress_attestation(
    attest_pubkey: &[u8; 32],
    job_id: &[u8; 32],
    sol_ingress_pubkey: &[u8; 32],
    sig_bytes: &[u8; 64],
) -> Result<(), &'static str> {
    let vk = VerifyingKey::from_bytes(attest_pubkey).map_err(|_| "bad_attest_pk")?;
    let mut msg = Vec::with_capacity(ATTEST_DOMAIN_ZEC.len() + 64);
    msg.extend_from_slice(ATTEST_DOMAIN_ZEC);
    msg.extend_from_slice(job_id);
    msg.extend_from_slice(sol_ingress_pubkey);
    let sig = Signature::from_bytes(sig_bytes);
    vk.verify(&msg, &sig).map_err(|_| "attest_sig_invalid")
}

pub fn compute_pq_pubkey_commitment(pk: &HybridPqPublicKey, attest_ed25519_pk: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(32 + pk.ml_kem768_public_key.len() + 32);
    buf.extend_from_slice(&pk.x25519_public_key);
    buf.extend_from_slice(&pk.ml_kem768_public_key);
    buf.extend_from_slice(attest_ed25519_pk);
    keccak256(&buf)
}

pub fn pad_constant_plaintext(raw: &[u8], target_len: usize) -> Result<Vec<u8>, &'static str> {
    if target_len < 4 || raw.len() + 4 > target_len {
        return Err("plaintext_exceeds_padded_size");
    }
    let mut out = vec![0u8; target_len];
    out[..4].copy_from_slice(&(raw.len() as u32).to_be_bytes());
    out[4..4 + raw.len()].copy_from_slice(raw);
    Ok(out)
}

pub fn unpad_constant_plaintext(padded: &[u8]) -> Result<Vec<u8>, &'static str> {
    if padded.len() < 4 {
        return Err("padded_plaintext_too_short");
    }
    let len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    if len == 0 || 4 + len > padded.len() {
        return Err("padded_plaintext_bad_len");
    }
    if !padded[4 + len..].iter().all(|&b| b == 0) {
        return Err("non_canonical_trailing_padding");
    }
    Ok(padded[4..4 + len].to_vec())
}

pub fn seal_hybrid_pq(
    recipient: &HybridPqPublicKey,
    job_id: &[u8; 32],
    plaintext: &[u8],
    padded_size: usize,
    ctx: PqEnvelopeContext,
) -> Result<Vec<u8>, &'static str> {
    validate_x25519_public_key(&recipient.x25519_public_key)?;
    if recipient.ml_kem768_public_key.len() != MLKEM768_PUBLIC_KEY_BYTES {
        return Err("mlkem_ek_bad_len");
    }
    let padded = pad_constant_plaintext(plaintext, padded_size)?;

    let mut eph_sk_bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *eph_sk_bytes);
    let eph_sk = X25519StaticSecret::from(*eph_sk_bytes);
    let eph_pk = X25519PublicKey::from(&eph_sk);
    let ss_x25519 = eph_sk.diffie_hellman(&X25519PublicKey::from(recipient.x25519_public_key));
    let mut ss_x_bytes = Zeroizing::new(*ss_x25519.as_bytes());
    if bool::from(ss_x_bytes.ct_eq(&[0u8; 32])) {
        return Err("x25519_zero_shared_secret");
    }

    let ek_arr: ml_kem::Encoded<<MlKem768 as KemCore>::EncapsulationKey> = recipient
        .ml_kem768_public_key
        .as_slice()
        .try_into()
        .map_err(|_| "mlkem_ek_arr_err")?;
    let ek = <MlKem768 as KemCore>::EncapsulationKey::from_bytes(&ek_arr);
    let (kem_ct, ss_mlkem) = ek.encapsulate(&mut OsRng).map_err(|_| "mlkem_encap_err")?;

    let aes_key = derive_hybrid_pq_aead_key(
        ss_mlkem.as_slice(),
        &ss_x_bytes,
        eph_pk.as_bytes(),
        &recipient.x25519_public_key,
        kem_ct.as_slice(),
        &recipient.ml_kem768_public_key,
        ctx,
    )?;
    ss_x_bytes.zeroize();

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let cipher = Aes256Gcm::new_from_slice(&*aes_key).map_err(|_| "aes_init_err")?;
    let aad = build_context_aad(job_id, ctx);
    let ct_and_tag = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &padded,
                aad: &aad,
            },
        )
        .map_err(|_| "pq_aead_encrypt_failed")?;

    let mut out = Vec::with_capacity(1 + 32 + MLKEM768_CIPHERTEXT_BYTES + 12 + ct_and_tag.len());
    out.push(PQ_HYBRID_ENVELOPE_VERSION);
    out.extend_from_slice(eph_pk.as_bytes());
    out.extend_from_slice(kem_ct.as_slice());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct_and_tag);
    Ok(out)
}

/// Sealed client job payload for `neat-zec-rofl` (decrypted strictly inside TDX enclave RAM).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZecJobPayload {
    pub version: u8,
    pub job_id_hex: String,
    pub mode: ZecRouteMode,
    /// Mode A (`sol_to_zec`): User's shielded-only Ironwood Unified Address (`u1...`, `0x03`, no transparent receiver).
    #[serde(default)]
    pub dest_zec_u1_address: Option<String>,
    /// Mode B (`sol_zec_sol`): User's destination Solana wallet address (base58, 32B).
    #[serde(default)]
    pub dest_sol_address: Option<String>,
    /// Mode B Unlink + Shield: enclave resolves recipient's Helius UserRecord PDA via 2-RPC quorum
    /// and computes canonical BN254 `owner_hash` strictly inside Intel TDX (zero client trust!).
    #[serde(default)]
    pub exit_to_helius_ring: bool,
    /// Legacy compatibility field from `v4.4.0` (`5f798c9`): kept solely so pre-existing in-flight
    /// Sapphire jobs deserialize cleanly under `deny_unknown_fields`. Rejected if `Some` on new submits;
    /// if `Some` on a legacy in-flight job, `worker.rs` ignores its value and re-derives inside TDX!
    #[serde(default)]
    pub helius_ring_owner_hash_hex: Option<String>,
    /// User's PQ recovery X25519 public key (32B hex) for self-custodial per-job ZEC wallet WAL!
    pub user_recovery_x25519_pubkey_hex: String,
    /// User's PQ recovery ML-KEM-768 public key (1184B hex).
    pub user_recovery_mlkem768_pubkey_hex: String,
    /// Optional minimum ZEC output in zatoshis (Mode A slippage floor).
    #[serde(default)]
    pub min_zec_out_zats: u64,
    /// Optional minimum SOL output in lamports (Mode B slippage floor).
    #[serde(default)]
    pub min_sol_out_lamports: u64,
    /// Optional max exit leg cap (default automatic 1..12 based on size).
    #[serde(default)]
    pub max_exit_legs: Option<u8>,
    /// Optional additional dwell delay in seconds (capped at 24h) for multi-wallet >=30m pacing or deep dwell.
    #[serde(default)]
    pub min_dwell_delay_secs: u64,
    /// Optional quote expiry unix timestamp (rejects stale quotes).
    #[serde(default)]
    pub quote_expires_unix: u64,
}

pub fn validate_solana_pubkey_base58(addr: &str) -> Result<[u8; 32], &'static str> {
    let raw = bs58::decode(addr.trim()).into_vec().map_err(|_| "bad_sol_b58")?;
    if raw.len() != 32 || raw.iter().all(|&b| b == 0) {
        return Err("bad_sol_len_or_zero");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn parse_user_recovery_pk(job: &ZecJobPayload) -> Result<HybridPqPublicKey, &'static str> {
    let x_raw = hex::decode(job.user_recovery_x25519_pubkey_hex.trim_start_matches("0x"))
        .map_err(|_| "bad_recovery_x25519_hex")?;
    if x_raw.len() != 32 {
        return Err("bad_recovery_x25519_len");
    }
    let mut x = [0u8; 32];
    x.copy_from_slice(&x_raw);
    validate_x25519_public_key(&x)?;

    let m_raw = hex::decode(job.user_recovery_mlkem768_pubkey_hex.trim_start_matches("0x"))
        .map_err(|_| "bad_recovery_mlkem_hex")?;
    if m_raw.len() != MLKEM768_PUBLIC_KEY_BYTES {
        return Err("bad_recovery_mlkem_len");
    }
    Ok(HybridPqPublicKey {
        x25519_public_key: x,
        ml_kem768_public_key: m_raw,
    })
}

/// BN254 scalar field modulus (big-endian bytes): every Helius `owner_hash` must be strictly `< r`.
pub const BN254_SCALAR_ORDER_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

pub fn parse_helius_owner_hash_hex(hex_str: &str) -> Result<[u8; 32], &'static str> {
    let trimmed = hex_str.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let raw = hex::decode(stripped).map_err(|_| "bad_helius_owner_hash_hex")?;
    if raw.len() != 32 {
        return Err("bad_helius_owner_hash_len");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    if out == [0u8; 32] || out >= BN254_SCALAR_ORDER_BE {
        return Err("helius_owner_hash_non_canonical");
    }
    Ok(out)
}

pub fn validate_zec_job_payload(job_id: &[u8; 32], job: &ZecJobPayload) -> Result<(), &'static str> {
    if job.version != 1 && job.version != 2 {
        return Err("unsupported_zec_job_version");
    }
    let want_id = format!("0x{}", hex::encode(job_id));
    if !job.job_id_hex.eq_ignore_ascii_case(&want_id) {
        return Err("job_id_mismatch");
    }
    let _ = parse_user_recovery_pk(job)?;
    let wants_helius = job.exit_to_helius_ring || job.helius_ring_owner_hash_hex.is_some();
    match job.mode {
        ZecRouteMode::SolToZec => {
            if wants_helius {
                return Err("helius_ring_requires_sol_zec_sol");
            }
            let u1 = job
                .dest_zec_u1_address
                .as_deref()
                .ok_or("missing_dest_zec_u1_address")?;
            validate_shielded_ironwood_u1(u1)?;
        }
        ZecRouteMode::SolZecSol => {
            let sol = job
                .dest_sol_address
                .as_deref()
                .ok_or("missing_dest_sol_address")?;
            let _ = validate_solana_pubkey_base58(sol)?;
        }
    }
    Ok(())
}

/// Validates a 22-bit+ Hashcash PoW header matching `apps/web/src/v2/xmr-rofl.ts::solveXmrHashcashPow`
/// (`SHA256("neat-xmr-rofl-pow-v3:" || job_id[32] || SHA256(sealed_payload)[32] || nonce_utf8)`).
pub fn verify_pow_header(
    job_id: &[u8; 32],
    sealed_payload: &[u8],
    pow_header: &str,
    required_bits: u32,
) -> Result<(), &'static str> {
    if required_bits == 0 {
        return Ok(());
    }
    let nonce = pow_header.trim();
    if nonce.is_empty() || nonce.len() > 32 {
        return Err("bad_pow_nonce");
    }
    let ct_hash = Sha256::digest(sealed_payload);
    let mut h = Sha256::new();
    h.update(b"neat-xmr-rofl-pow-v3:");
    h.update(job_id);
    h.update(ct_hash);
    h.update(nonce.as_bytes());
    let digest = h.finalize();
    let mut leading = 0u32;
    for &b in &digest {
        if b == 0 {
            leading += 8;
        } else {
            leading += b.leading_zeros();
            break;
        }
    }
    if leading < required_bits {
        return Err("insufficient_pow");
    }
    Ok(())
}
