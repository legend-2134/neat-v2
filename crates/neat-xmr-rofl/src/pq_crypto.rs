//! Hybrid Post-Quantum (`NIST FIPS 203 ML-KEM-768 + X25519 + AES-256-GCM`) Envelope `v2`
//! matching `apps/web/src/v2/pq-seal.ts` bit-for-bit, plus strict Monero mainnet address validation.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use curve25519_dalek::{edwards::CompressedEdwardsY, traits::IsIdentity};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use ml_kem::{
    kem::{Decapsulate, Encapsulate},
    Ciphertext, EncodedSizeUser, KemCore, MlKem768,
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};
use tiny_keccak::{Hasher, Keccak};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const PQ_HYBRID_ENVELOPE_VERSION: u8 = 2;
pub const MLKEM768_PUBLIC_KEY_BYTES: usize = 1184;
pub const MLKEM768_CIPHERTEXT_BYTES: usize = 1088;
pub const PQ_HYBRID_OVERHEAD_BYTES: usize = 1 + 32 + MLKEM768_CIPHERTEXT_BYTES + 12 + 16; // 1149
pub const MAX_SEALED_PAYLOAD_BYTES: usize = 16_384;

const HKDF_PQ_SALT: &[u8] = b"neat-pq-hybrid-mlkem768-x25519-v2";
const CTX_JOB_TAG: &[u8] = b"neat-pq-ctx-job-v2";
const CTX_WAL_TAG: &[u8] = b"neat-pq-ctx-wal-v2";

/// Domain-separated Hybrid PQ envelope context preventing cross-context ciphertext replay (Claude M3).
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

/// Monero mainnet address type (strictly rejects stagenet/testnet/integrated addresses).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoneroMainnetAddressKind {
    Primary,    // prefix 18 ('4...')
    Subaddress, // prefix 42 ('8...')
}

/// Public hybrid PQ keypair published by the enclave (or client for self-custodial WAL transcripts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridPqPublicKey {
    pub x25519_public_key: [u8; 32],
    pub ml_kem768_public_key: Vec<u8>, // 1184 bytes
}

/// Secret hybrid PQ keypair held strictly in TDX enclave RAM (`ZeroizeOnDrop`).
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

/// Complete set of all Curve25519 + quadratic-twist small-order u-coordinates in `[0, 2^255)`
/// (canonical + non-canonical `>= p = 2^255 - 19`, with bit 255 cleared per RFC 7748 §5),
/// adopted directly from `xmr-phantom/crates/ohttp-transport/src/xwing.rs`.
pub const X25519_SMALL_ORDER_POINTS: [[u8; 32]; 7] = [
    [0x00; 32],
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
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

/// Constant-time rejection of all 14 Curve25519 + quadratic-twist low-order X25519 u-coordinates.
pub fn is_x25519_small_order(pk_x: &[u8; 32]) -> bool {
    let mut masked = *pk_x;
    masked[31] &= 0x7f;
    let mut matched = Choice::from(0u8);
    for low in &X25519_SMALL_ORDER_POINTS {
        matched |= masked.ct_eq(low);
    }
    bool::from(matched)
}

/// FIPS 203 §7.2 encapsulation key modulus check: verifies all 3 * 256 = 768 12-bit polynomial
/// coefficients in bytes `[0..1152]` of an `ML-KEM-768` public key are strictly `< 3329` (`q`).
pub fn validate_mlkem768_public_key(ek_bytes: &[u8]) -> Result<(), &'static str> {
    if ek_bytes.len() != MLKEM768_PUBLIC_KEY_BYTES {
        return Err("invalid_mlkem_pubkey_len");
    }
    for chunk in ek_bytes[..1152].as_chunks::<3>().0 {
        let c0 = (chunk[0] as u16) | (((chunk[1] & 0x0f) as u16) << 8);
        let c1 = ((chunk[1] >> 4) as u16) | ((chunk[2] as u16) << 4);
        if c0 >= 3329 || c1 >= 3329 {
            return Err("invalid_mlkem_pubkey_modulus");
        }
    }
    Ok(())
}

impl HybridPqKeypair {
    /// Deterministically derive a Hybrid Post-Quantum (`ML-KEM-768 + X25519`) keypair + independent
    /// Sapphire queue-read auth token from a 32-byte Oasis ROFL KMS seed (`neat-xmr-pq-v3`).
    pub fn from_kms_seed(kms_seed: &[u8; 32]) -> Result<Self, &'static str> {
        let hk = Hkdf::<Sha256>::new(Some(b"neat-xmr-pq-keygen-v3"), kms_seed);
        let mut x_sk = Zeroizing::new([0u8; 32]);
        let mut d = Zeroizing::new([0u8; 32]);
        let mut z = Zeroizing::new([0u8; 32]);
        let mut read_tok = Zeroizing::new([0u8; 32]);
        let mut attest_sk = Zeroizing::new([0u8; 32]);
        hk.expand(b"x25519", &mut *x_sk).map_err(|_| "hkdf_err")?;
        hk.expand(b"mlkem768-d", &mut *d).map_err(|_| "hkdf_err")?;
        hk.expand(b"mlkem768-z", &mut *z).map_err(|_| "hkdf_err")?;
        hk.expand(b"queue-read-auth", &mut *read_tok)
            .map_err(|_| "hkdf_err")?;
        hk.expand(b"attest-ed25519", &mut *attest_sk)
            .map_err(|_| "hkdf_err")?;

        let x_static = X25519StaticSecret::from(*x_sk);
        let x_pub = X25519PublicKey::from(&x_static);
        let (dk, ek) = MlKem768::generate_deterministic(&(*d).into(), &(*z).into());
        let attest_signing = SigningKey::from_bytes(&attest_sk);
        let attest_pub = attest_signing.verifying_key().to_bytes();

        let ek_bytes = ek.as_bytes().as_slice().to_vec();
        let mut dk_encoded = dk.as_bytes();
        let dk_bytes = dk_encoded.as_slice().to_vec();
        dk_encoded.as_mut_slice().zeroize();
        validate_mlkem768_public_key(&ek_bytes)?;

        Ok(Self {
            x25519_secret_bytes: *x_sk,
            ml_kem768_dk_bytes: dk_bytes,
            queue_read_auth_token_bytes: *read_tok,
            attest_ed25519_secret_bytes: *attest_sk,
            attest_ed25519_pubkey: attest_pub,
            public_key: HybridPqPublicKey {
                x25519_public_key: *x_pub.as_bytes(),
                ml_kem768_public_key: ek_bytes,
            },
        })
    }

    pub fn generate_random() -> Result<Self, &'static str> {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let kp = Self::from_kms_seed(&seed);
        seed.zeroize();
        kp
    }

    /// Independent enclave-only 32-byte read authentication token for `NeatXmrJobQueue` (`Zeroizing`).
    pub fn queue_read_auth_token(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.queue_read_auth_token_bytes)
    }

    /// `keccak256(queue_read_auth_token())` bound on `NeatXmrJobQueue.setEnclaveConfig`.
    pub fn queue_read_auth_hash(&self) -> [u8; 32] {
        keccak256(&self.queue_read_auth_token_bytes)
    }

    /// On-chain PQ + Attestation pubkey commitment
    /// `keccak256(x25519_pub[32] || mlkem768_pub[1184] || attest_ed25519_pub[32])` verified by clients.
    pub fn pq_pubkey_commitment(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(32 + MLKEM768_PUBLIC_KEY_BYTES + 32);
        buf.extend_from_slice(&self.public_key.x25519_public_key);
        buf.extend_from_slice(&self.public_key.ml_kem768_public_key);
        buf.extend_from_slice(&self.attest_ed25519_pubkey);
        keccak256(&buf)
    }

    /// Signs `("neat-xmr-ingress-v3:" || job_id[32] || ingress_sol_addr_utf8)` with the enclave's
    /// Sapphire-committed Ed25519 attestation key to defeat HTTPS relay / MITM deposit substitution (H-1 / H9).
    pub fn sign_ingress_attestation(&self, job_id: &[u8; 32], ingress_sol_addr: &str) -> [u8; 64] {
        let mut msg = Vec::with_capacity(20 + 32 + ingress_sol_addr.len());
        msg.extend_from_slice(b"neat-xmr-ingress-v3:");
        msg.extend_from_slice(job_id);
        msg.extend_from_slice(ingress_sol_addr.as_bytes());
        let sk = SigningKey::from_bytes(&self.attest_ed25519_secret_bytes);
        sk.sign(&msg).to_bytes()
    }
}

pub fn verify_ingress_attestation(
    attest_ed25519_pubkey: &[u8; 32],
    job_id: &[u8; 32],
    ingress_sol_addr: &str,
    sig_bytes: &[u8; 64],
) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(attest_ed25519_pubkey) else {
        return false;
    };
    let sig = Signature::from_bytes(sig_bytes);
    let mut msg = Vec::with_capacity(20 + 32 + ingress_sol_addr.len());
    msg.extend_from_slice(b"neat-xmr-ingress-v3:");
    msg.extend_from_slice(job_id);
    msg.extend_from_slice(ingress_sol_addr.as_bytes());
    vk.verify(&msg, &sig).is_ok()
}

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut k = Keccak::v256();
    let mut out = [0u8; 32];
    k.update(data);
    k.finalize(&mut out);
    out
}

/// Full-transcript hybrid KEM combiner matching `apps/web/src/v2/pq-seal.ts` bit-for-bit:
///   `ikm  = mlkem_ss[32] || x25519_ss[32]`
///   `info = eph_x25519_pub[32] || rx_x25519_pub[32] || SHA256(mlkem_ct)[32] || SHA256(rx_mlkem_pk)[32]`
///   `key  = HKDF-SHA256(ikm, "neat-pq-hybrid-mlkem768-x25519-v2", info, 32)`
fn derive_hybrid_pq_aead_key(
    ml_kem_ss: &[u8; 32],
    x25519_ss: &[u8; 32],
    eph_x25519_pub: &[u8; 32],
    rx_x25519_pub: &[u8; 32],
    ml_kem_ct: &[u8],
    rx_ml_kem_pk: &[u8],
    ctx: PqEnvelopeContext,
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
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
    let mut aead_key = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *aead_key)
        .map_err(|_| "hkdf_expand_failed")?;
    Ok(aead_key)
}

fn frame_and_pad_plaintext(
    plaintext: &[u8],
    pad_to_body_bytes: Option<usize>,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let min_body = 4usize
        .checked_add(plaintext.len())
        .ok_or("plaintext_len_overflow")?;
    let target_body = match pad_to_body_bytes {
        Some(p) => {
            if min_body > p {
                return Err("plaintext_exceeds_fixed_pad_bucket");
            }
            p
        }
        None => min_body,
    };
    if PQ_HYBRID_OVERHEAD_BYTES
        .checked_add(target_body)
        .is_none_or(|tot| tot > MAX_SEALED_PAYLOAD_BYTES)
    {
        return Err("sealed_payload_exceeds_sapphire_cap");
    }
    let mut buf = Zeroizing::new(vec![0u8; target_body]);
    let len_be = (plaintext.len() as u32).to_be_bytes();
    buf[..4].copy_from_slice(&len_be);
    buf[4..4 + plaintext.len()].copy_from_slice(plaintext);
    Ok(buf)
}

fn unframe_plaintext(framed: &[u8]) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    if framed.len() < 4 {
        return Err("truncated_framed_payload");
    }
    let len = u32::from_be_bytes([framed[0], framed[1], framed[2], framed[3]]) as usize;
    let end = 4usize
        .checked_add(len)
        .ok_or("corrupted_plaintext_length")?;
    if end > framed.len() {
        return Err("corrupted_plaintext_length");
    }
    // Enforce canonical zero-padding so no covert/malleable trailing bytes are accepted (Neon M5)
    if !framed[end..].iter().all(|&b| b == 0) {
        return Err("non_canonical_trailing_padding");
    }
    Ok(Zeroizing::new(framed[4..end].to_vec()))
}

/// Seal arbitrary bytes using Hybrid Post-Quantum `ML-KEM-768 + X25519 + AES-256-GCM` (Envelope v2).
/// Used inside the TDX enclave to seal Sapphire WAL recovery transcripts to the user's client-held
/// PQ recovery public key (and in cross-language tests).
pub fn seal_hybrid_pq_bytes(
    recipient: &HybridPqPublicKey,
    job_id: &[u8; 32],
    plaintext: &[u8],
    pad_to_body_bytes: Option<usize>,
    ctx: PqEnvelopeContext,
) -> Result<Vec<u8>, &'static str> {
    if is_x25519_small_order(&recipient.x25519_public_key) {
        return Err("small_order_x25519_pubkey");
    }
    validate_mlkem768_public_key(&recipient.ml_kem768_public_key)?;
    // Frame & verify Sapphire size cap BEFORE running KEM encapsulation (Neon M5)
    let framed = frame_and_pad_plaintext(plaintext, pad_to_body_bytes)?;

    let ek_arr: ml_kem::Encoded<<MlKem768 as KemCore>::EncapsulationKey> =
        recipient
            .ml_kem768_public_key
            .as_slice()
            .try_into()
            .map_err(|_| "invalid_mlkem_pubkey_len")?;
    let ek = <MlKem768 as KemCore>::EncapsulationKey::from_bytes(&ek_arr);

    let mut eph_sk_bytes = Zeroizing::new([0u8; 32]);
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut *eph_sk_bytes);
    OsRng.fill_bytes(&mut nonce_bytes);

    let eph_sk = X25519StaticSecret::from(*eph_sk_bytes);
    let eph_pub = *X25519PublicKey::from(&eph_sk).as_bytes();
    let rx_x_pub = X25519PublicKey::from(recipient.x25519_public_key);
    let x_dh = eph_sk.diffie_hellman(&rx_x_pub);
    if !x_dh.was_contributory() {
        return Err("non_contributory_x25519_pubkey");
    }
    let x_ss = Zeroizing::new(*x_dh.as_bytes());

    let (ml_ct, mut ml_ss_raw) = ek.encapsulate(&mut OsRng).map_err(|_| "mlkem_encap_err")?;
    let mut ml_ss = Zeroizing::new([0u8; 32]);
    ml_ss.copy_from_slice(ml_ss_raw.as_slice());
    ml_ss_raw.as_mut_slice().zeroize();

    let aead_key = derive_hybrid_pq_aead_key(
        &ml_ss,
        &x_ss,
        &eph_pub,
        &recipient.x25519_public_key,
        ml_ct.as_slice(),
        &recipient.ml_kem768_public_key,
        ctx,
    )?;

    let aad = build_context_aad(job_id, ctx);
    let cipher = Aes256Gcm::new_from_slice(&*aead_key).map_err(|_| "aes_init_err")?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &framed,
                aad: &aad,
            },
        )
        .map_err(|_| "aes_encrypt_err")?;

    let mut out = Vec::with_capacity(1 + 32 + MLKEM768_CIPHERTEXT_BYTES + 12 + ct.len());
    out.push(PQ_HYBRID_ENVELOPE_VERSION);
    out.extend_from_slice(&eph_pub);
    out.extend_from_slice(ml_ct.as_slice());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);

    if out.len() > MAX_SEALED_PAYLOAD_BYTES {
        return Err("sealed_payload_exceeds_sapphire_cap");
    }
    Ok(out)
}

/// Open a Hybrid Post-Quantum (`ML-KEM-768 + X25519 + AES-256-GCM`, Envelope v2) sealed payload.
pub fn open_hybrid_pq_bytes(
    kp: &HybridPqKeypair,
    job_id: &[u8; 32],
    sealed: &[u8],
    ctx: PqEnvelopeContext,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    if sealed.len() < PQ_HYBRID_OVERHEAD_BYTES + 4 || sealed.len() > MAX_SEALED_PAYLOAD_BYTES {
        return Err("invalid_sealed_len");
    }
    if sealed[0] != PQ_HYBRID_ENVELOPE_VERSION {
        return Err("unsupported_envelope_version");
    }

    let mut eph_pub = [0u8; 32];
    eph_pub.copy_from_slice(&sealed[1..33]);
    if is_x25519_small_order(&eph_pub) {
        return Err("small_order_x25519_ephemeral");
    }
    let ml_ct_slice = &sealed[33..1121];
    let nonce_bytes = &sealed[1121..1133];
    let ct = &sealed[1133..];

    let x_sk = X25519StaticSecret::from(kp.x25519_secret_bytes);
    let x_dh = x_sk.diffie_hellman(&X25519PublicKey::from(eph_pub));
    if !x_dh.was_contributory() {
        return Err("non_contributory_x25519_ephemeral");
    }
    let x_ss = Zeroizing::new(*x_dh.as_bytes());

    let mut dk_arr: ml_kem::Encoded<<MlKem768 as KemCore>::DecapsulationKey> = kp
        .ml_kem768_dk_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "bad_mlkem_dk_len")?;
    let dk = <MlKem768 as KemCore>::DecapsulationKey::from_bytes(&dk_arr);
    dk_arr.as_mut_slice().zeroize();
    let ct_arr: Ciphertext<MlKem768> =
        ml_ct_slice.try_into().map_err(|_| "bad_mlkem_ct_len")?;
    let mut ml_ss_raw = dk.decapsulate(&ct_arr).map_err(|_| "mlkem_decap_err")?;
    let mut ml_ss = Zeroizing::new([0u8; 32]);
    ml_ss.copy_from_slice(ml_ss_raw.as_slice());
    ml_ss_raw.as_mut_slice().zeroize();

    let aead_key = derive_hybrid_pq_aead_key(
        &ml_ss,
        &x_ss,
        &eph_pub,
        &kp.public_key.x25519_public_key,
        ml_ct_slice,
        &kp.public_key.ml_kem768_public_key,
        ctx,
    )?;

    let aad = build_context_aad(job_id, ctx);
    let cipher = Aes256Gcm::new_from_slice(&*aead_key).map_err(|_| "aes_init_err")?;
    let framed = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(nonce_bytes),
                Payload {
                    msg: ct,
                    aad: &aad,
                },
            )
            .map_err(|_| "aead_decrypt_failed")?,
    );
    unframe_plaintext(&framed)
}

const MONERO_B58_ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const MONERO_ENC_BLOCK_SIZES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];

fn decode_monero_b58_block(block: &[u8], out_len: usize) -> Result<Vec<u8>, &'static str> {
    let mut num: u128 = 0;
    for &ch in block {
        let idx = MONERO_B58_ALPHABET
            .iter()
            .position(|&c| c == ch)
            .ok_or("invalid_monero_b58_char")?;
        num = num
            .checked_mul(58)
            .and_then(|v| v.checked_add(idx as u128))
            .ok_or("monero_b58_overflow")?;
    }
    let max_val = if out_len == 8 {
        u64::MAX as u128
    } else {
        (1u128 << (out_len * 8)) - 1
    };
    if num > max_val {
        return Err("monero_b58_block_overflow");
    }
    let mut out = vec![0u8; out_len];
    for i in (0..out_len).rev() {
        out[i] = (num & 0xff) as u8;
        num >>= 8;
    }
    Ok(out)
}

/// Strict Monero mainnet (`4…` primary or `8…` subaddress) Base58 + Keccak-256 checksum validator.
/// Rejects testnet/stagenet/integrated addresses, wrong lengths, and bad checksums fail-closed.
pub fn validate_mainnet_monero_address(addr: &str) -> Result<MoneroMainnetAddressKind, &'static str> {
    let s = addr.trim();
    if s.len() != 95 {
        return Err("monero_address_wrong_length");
    }
    let bytes = s.as_bytes();
    let full_blocks = bytes.len() / 11; // 8
    let rem = bytes.len() % 11; // 7 -> 5 bytes
    let rem_out = MONERO_ENC_BLOCK_SIZES
        .iter()
        .position(|&n| n == rem)
        .ok_or("monero_bad_last_block")?;

    let mut decoded = Vec::with_capacity(69);
    for i in 0..full_blocks {
        decoded.extend_from_slice(&decode_monero_b58_block(&bytes[i * 11..(i + 1) * 11], 8)?);
    }
    if rem > 0 {
        decoded.extend_from_slice(&decode_monero_b58_block(&bytes[full_blocks * 11..], rem_out)?);
    }
    if decoded.len() != 69 {
        return Err("monero_bad_decoded_len");
    }
    let checksum = keccak256(&decoded[..65]);
    if checksum[..4] != decoded[65..69] {
        return Err("monero_bad_checksum");
    }
    // Verify BOTH public spend key [1..33] and public view key [33..65] are canonical,
    // torsion-free, non-identity, non-weak Ed25519 prime-order points (fixes Claude M8).
    let spend_arr: [u8; 32] = decoded[1..33].try_into().map_err(|_| "monero_bad_spend_key")?;
    let view_arr: [u8; 32] = decoded[33..65].try_into().map_err(|_| "monero_bad_view_key")?;
    for key_bytes in [spend_arr, view_arr] {
        let vk = VerifyingKey::from_bytes(&key_bytes).map_err(|_| "monero_off_curve_key")?;
        if vk.is_weak() {
            return Err("monero_weak_torsion_key");
        }
        let compressed = CompressedEdwardsY(key_bytes);
        let pt = compressed.decompress().ok_or("monero_off_curve_key")?;
        if pt.compress().to_bytes() != key_bytes {
            return Err("monero_non_canonical_ed25519_key");
        }
        if pt.is_identity() || !pt.is_torsion_free() {
            return Err("monero_torsioned_ed25519_key");
        }
    }
    match decoded[0] {
        18 => Ok(MoneroMainnetAddressKind::Primary),
        42 => Ok(MoneroMainnetAddressKind::Subaddress),
        _ => Err("monero_non_mainnet_network_byte"),
    }
}
