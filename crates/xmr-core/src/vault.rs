//! Encrypted hot vault for the local Monero seed.
//!
//! The seed comes from the CSPRNG only (never from a wallet signature). It is sealed with
//! AES-256-GCM under `KEK = Argon2id(password, salt)`, where `password` is a length-prefixed
//! encoding of `pin || VAULT_DOMAIN || wallet_sig_entropy [|| prf_secret]`.
//!
//! Blob layout (version 1, all integers little-endian), the header is the GCM AAD:
//! `"XSPV" | ver u8 | flags u8 | m_kib u32 | t u32 | p u32 | salt[16] | nonce[12] | ct+tag[48]`

use core::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::monero::{keccak256_parts, MoneroAddress, MoneroKeys, Network};
use crate::{Error, Result};

pub const VAULT_MAGIC: [u8; 4] = *b"XSPV";
pub const VAULT_VERSION: u8 = 1;
pub const VAULT_DOMAIN: &[u8] = b"xmr-sol-ptlc/vault/v1";
const RECOVERY_DOMAIN: &[u8] = b"xmr-sol-ptlc/recovery/v1";
const FLAG_PRF: u8 = 0x01;
const HEADER_LEN: usize = 4 + 1 + 1 + 12 + 16 + 12;
const CT_LEN: usize = 32 + 16;
pub const BLOB_LEN: usize = HEADER_LEN + CT_LEN;

/// Argon2id cost parameters, stored in the blob header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self { m_cost_kib: 19_456, t_cost: 2, p_cost: 1 }
    }
}

/// Minimum Argon2id cost accepted when sealing a real vault (OWASP baseline).
pub const MIN_SEAL_M_COST_KIB: u32 = 19_456;
pub const MIN_SEAL_T_COST: u32 = 2;
/// Upper bounds applied before running Argon2 on any blob header, so a hostile
/// blob cannot demand gigabytes of memory (notably in a browser/wasm32 wallet).
pub const MAX_M_COST_KIB: u32 = 256 * 1024;
pub const MAX_T_COST: u32 = 10;
pub const MAX_P_COST: u32 = 4;

impl KdfParams {
    /// Very cheap parameters for tests and simulations only. Never use for real vaults.
    #[cfg(any(test, feature = "insecure-test-kdf"))]
    pub const fn insecure_low_cost_for_tests() -> Self {
        Self { m_cost_kib: 64, t_cost: 1, p_cost: 1 }
    }

    fn production_strength(&self) -> bool {
        self.m_cost_kib >= MIN_SEAL_M_COST_KIB && self.t_cost >= MIN_SEAL_T_COST
    }

    // Bounds checked before any Argon2 work (seal and unseal).
    fn validate(&self) -> Result<Params> {
        if self.p_cost == 0 || self.p_cost > MAX_P_COST || self.t_cost == 0 || self.t_cost > MAX_T_COST {
            return Err(Error::Vault("kdf params out of range"));
        }
        if self.m_cost_kib < 8 * self.p_cost || self.m_cost_kib > MAX_M_COST_KIB {
            return Err(Error::Vault("kdf params out of range"));
        }
        Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(32))
            .map_err(|_| Error::Vault("kdf params rejected"))
    }
}

/// Unlock factors. `prf_secret` is the optional WebAuthn PRF output.
#[derive(Clone, Copy)]
pub struct VaultCredentials<'a> {
    pub pin: &'a [u8],
    pub wallet_sig_entropy: &'a [u8],
    pub prf_secret: Option<&'a [u8; 32]>,
}

impl fmt::Debug for VaultCredentials<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultCredentials(<redacted>)")
    }
}

fn derive_kek(creds: &VaultCredentials<'_>, params: &KdfParams, salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>> {
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.validate()?);
    let mut pw = Zeroizing::new(Vec::with_capacity(
        creds.pin.len() + VAULT_DOMAIN.len() + creds.wallet_sig_entropy.len() + 48,
    ));
    pw.extend_from_slice(&(creds.pin.len() as u32).to_le_bytes());
    pw.extend_from_slice(creds.pin);
    pw.extend_from_slice(VAULT_DOMAIN);
    pw.extend_from_slice(&(creds.wallet_sig_entropy.len() as u32).to_le_bytes());
    pw.extend_from_slice(creds.wallet_sig_entropy);
    if let Some(prf) = creds.prf_secret {
        pw.push(FLAG_PRF);
        pw.extend_from_slice(prf);
    } else {
        pw.push(0);
    }
    let mut kek = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(&pw, salt, kek.as_mut())
        .map_err(|_| Error::Vault("argon2 failure"))?;
    Ok(kek)
}

/// Serialized, encrypted vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedVault {
    pub flags: u8,
    pub kdf: KdfParams,
    pub salt: [u8; 16],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

impl SealedVault {
    fn header(&self, version: u8) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        h[..4].copy_from_slice(&VAULT_MAGIC);
        h[4] = version;
        h[5] = self.flags;
        h[6..10].copy_from_slice(&self.kdf.m_cost_kib.to_le_bytes());
        h[10..14].copy_from_slice(&self.kdf.t_cost.to_le_bytes());
        h[14..18].copy_from_slice(&self.kdf.p_cost.to_le_bytes());
        h[18..34].copy_from_slice(&self.salt);
        h[34..46].copy_from_slice(&self.nonce);
        h
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.header(VAULT_VERSION).to_vec();
        out.extend_from_slice(&self.ciphertext);
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() < 5 || b[..4] != VAULT_MAGIC {
            return Err(Error::Vault("bad magic"));
        }
        if b[4] != VAULT_VERSION {
            return Err(Error::VaultVersion(b[4]));
        }
        if b.len() != BLOB_LEN {
            return Err(Error::Vault("bad length"));
        }
        let u32_at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 12];
        salt.copy_from_slice(&b[18..34]);
        nonce.copy_from_slice(&b[34..46]);
        Ok(Self {
            flags: b[5],
            kdf: KdfParams { m_cost_kib: u32_at(6), t_cost: u32_at(10), p_cost: u32_at(14) },
            salt,
            nonce,
            ciphertext: b[HEADER_LEN..].to_vec(),
        })
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.to_bytes())
    }

    pub fn from_hex(s: &str) -> Result<Self> {
        Self::from_bytes(&hex::decode(s.trim()).map_err(|_| Error::Vault("bad hex"))?)
    }
}

/// Decrypted hot vault holding the 32-byte Monero seed.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HotVault {
    seed: [u8; 32],
}

impl fmt::Debug for HotVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HotVault")
            .field("address", &self.address(Network::Mainnet).to_base58())
            .finish_non_exhaustive()
    }
}

impl HotVault {
    /// Key for the encrypted swap journal, domain-separated from the Monero keys so
    /// the journal unlocks with the vault without ever exposing the seed.
    pub fn journal_key(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(keccak256_parts(&[b"xmr-sol-ptlc/journal-key/v1", &self.seed]))
    }

    /// New vault with a seed drawn from the CSPRNG.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut v = Self { seed: [0u8; 32] };
        rng.fill_bytes(&mut v.seed);
        v
    }

    pub fn keys(&self) -> MoneroKeys {
        MoneroKeys::from_seed(&self.seed)
    }

    pub fn address(&self, network: Network) -> MoneroAddress {
        self.keys().address(network)
    }

    /// Deterministic Monero subaddress for `(major, minor)` (`(0, 0)` = primary address).
    pub fn subaddress(&self, network: Network, major: u32, minor: u32) -> crate::monero::ParsedAddress {
        self.keys().subaddress(network, major, minor)
    }

    pub fn seal<R: RngCore + CryptoRng>(
        &self,
        creds: &VaultCredentials<'_>,
        kdf: KdfParams,
        rng: &mut R,
    ) -> Result<SealedVault> {
        if !kdf.production_strength() && !cfg!(any(test, feature = "insecure-test-kdf")) {
            return Err(Error::Vault("kdf params below production minimum"));
        }
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 12];
        rng.fill_bytes(&mut salt);
        rng.fill_bytes(&mut nonce);
        let mut sealed = SealedVault {
            flags: if creds.prf_secret.is_some() { FLAG_PRF } else { 0 },
            kdf,
            salt,
            nonce,
            ciphertext: Vec::new(),
        };
        let kek = derive_kek(creds, &kdf, &salt)?;
        let cipher = Aes256Gcm::new_from_slice(kek.as_ref()).map_err(|_| Error::Vault("key"))?;
        let aad = sealed.header(VAULT_VERSION);
        sealed.ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: &self.seed, aad: &aad })
            .map_err(|_| Error::Vault("encrypt failure"))?;
        Ok(sealed)
    }

    pub fn unseal(sealed: &SealedVault, creds: &VaultCredentials<'_>) -> Result<Self> {
        if sealed.flags & !FLAG_PRF != 0 {
            return Err(Error::Vault("unknown flags"));
        }
        if (sealed.flags & FLAG_PRF != 0) != creds.prf_secret.is_some() {
            return Err(Error::Vault("prf secret presence mismatch"));
        }
        if sealed.ciphertext.len() != CT_LEN {
            return Err(Error::Vault("bad length"));
        }
        let kek = derive_kek(creds, &sealed.kdf, &sealed.salt)?;
        let cipher = Aes256Gcm::new_from_slice(kek.as_ref()).map_err(|_| Error::Vault("key"))?;
        let aad = sealed.header(VAULT_VERSION);
        let pt = Zeroizing::new(
            cipher
                .decrypt(Nonce::from_slice(&sealed.nonce), Payload { msg: &sealed.ciphertext, aad: &aad })
                .map_err(|_| Error::VaultDecrypt)?,
        );
        let mut v = Self { seed: [0u8; 32] };
        v.seed.copy_from_slice(&pt);
        Ok(v)
    }

    pub fn unseal_bytes(blob: &[u8], creds: &VaultCredentials<'_>) -> Result<Self> {
        Self::unseal(&SealedVault::from_bytes(blob)?, creds)
    }

    /// Recovery string: hex of `seed || keccak(RECOVERY_DOMAIN || seed)[..4]` (72 hex chars).
    pub fn export_recovery_hex(&self) -> Zeroizing<String> {
        let ck = keccak256_parts(&[RECOVERY_DOMAIN, &self.seed]);
        let mut raw = Zeroizing::new([0u8; 36]);
        raw[..32].copy_from_slice(&self.seed);
        raw[32..].copy_from_slice(&ck[..4]);
        Zeroizing::new(hex::encode(raw.as_ref()))
    }

    /// Standard 25-word Monero Electrum English mnemonic for the vault's private spend key.
    pub fn export_mnemonic(&self) -> Zeroizing<String> {
        let spend = Zeroizing::new(self.keys().spend.to_bytes());
        crate::mnemonic::encode_mnemonic(&spend)
    }

    /// Constant-time verification of 2+ distinct 1-based word positions (`1..=25`) from the vault's
    /// 25-word Monero mnemonic without returning the seed or expected words.
    pub fn verify_mnemonic_words(&self, positions: &[u32], answers: &[String]) -> bool {
        let spend = Zeroizing::new(self.keys().spend.to_bytes());
        crate::mnemonic::verify_words(&spend, positions, answers)
    }

    /// Imports a recovery string from [`export_recovery_hex`](Self::export_recovery_hex).
    /// Whitespace and dashes are ignored so the string can be written in groups.
    pub fn import_recovery(s: &str) -> Result<Self> {
        let cleaned: Zeroizing<String> =
            Zeroizing::new(s.chars().filter(|c| !c.is_whitespace() && *c != '-').collect());
        let raw = Zeroizing::new(hex::decode(cleaned.as_str()).map_err(|_| Error::Vault("bad recovery hex"))?);
        if raw.len() != 36 {
            return Err(Error::Vault("bad recovery length"));
        }
        let ck = keccak256_parts(&[RECOVERY_DOMAIN, &raw[..32]]);
        if ck[..4] != raw[32..] {
            return Err(Error::Vault("recovery checksum mismatch"));
        }
        let mut v = Self { seed: [0u8; 32] };
        v.seed.copy_from_slice(&raw[..32]);
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    const PIN: &[u8] = b"493817";
    const SIG: &[u8] = &[0x5a; 64];

    fn creds<'a>(pin: &'a [u8], sig: &'a [u8], prf: Option<&'a [u8; 32]>) -> VaultCredentials<'a> {
        VaultCredentials { pin, wallet_sig_entropy: sig, prf_secret: prf }
    }

    fn sealed() -> (HotVault, SealedVault) {
        let v = HotVault::generate(&mut OsRng);
        let s = v.seal(&creds(PIN, SIG, None), KdfParams::insecure_low_cost_for_tests(), &mut OsRng).unwrap();
        (v, s)
    }

    #[test]
    fn hostile_kdf_header_is_refused_before_argon2() {
        for kdf in [
            KdfParams { m_cost_kib: MAX_M_COST_KIB + 1, t_cost: 2, p_cost: 1 },
            KdfParams { m_cost_kib: 19_456, t_cost: MAX_T_COST + 1, p_cost: 1 },
            KdfParams { m_cost_kib: 19_456, t_cost: 2, p_cost: MAX_P_COST + 1 },
        ] {
            assert!(kdf.validate().is_err());
        }
        assert!(KdfParams::default().production_strength());
        assert!(!KdfParams::insecure_low_cost_for_tests().production_strength());
    }

    #[test]
    fn roundtrip_bytes_and_hex() {
        let (v, s) = sealed();
        let bytes = s.to_bytes();
        assert_eq!(bytes.len(), BLOB_LEN);
        assert_eq!(&bytes[..4], b"XSPV");
        let back = HotVault::unseal_bytes(&bytes, &creds(PIN, SIG, None)).unwrap();
        assert_eq!(back.address(Network::Mainnet), v.address(Network::Mainnet));
        let back = HotVault::unseal(&SealedVault::from_hex(&s.to_hex()).unwrap(), &creds(PIN, SIG, None)).unwrap();
        assert_eq!(*back.keys().spend, *v.keys().spend);
    }

    #[test]
    fn default_params_roundtrip() {
        let v = HotVault::generate(&mut OsRng);
        let s = v.seal(&creds(PIN, SIG, None), KdfParams::default(), &mut OsRng).unwrap();
        assert_eq!(s.kdf, KdfParams { m_cost_kib: 19_456, t_cost: 2, p_cost: 1 });
        let back = HotVault::unseal(&s, &creds(PIN, SIG, None)).unwrap();
        assert_eq!(back.address(Network::Mainnet), v.address(Network::Mainnet));
    }

    #[test]
    fn wrong_pin_or_sig_fails() {
        let (_, s) = sealed();
        assert_eq!(HotVault::unseal(&s, &creds(b"493818", SIG, None)).map(|_| ()), Err(Error::VaultDecrypt));
        let mut sig = SIG.to_vec();
        sig[10] ^= 1;
        assert_eq!(HotVault::unseal(&s, &creds(PIN, &sig, None)).map(|_| ()), Err(Error::VaultDecrypt));
        // moving bytes between pin and sig must not collide (length-prefixed encoding)
        let mut pin2 = PIN.to_vec();
        pin2.push(SIG[0]);
        assert_eq!(HotVault::unseal(&s, &creds(&pin2, &SIG[1..], None)).map(|_| ()), Err(Error::VaultDecrypt));
    }

    #[test]
    fn prf_secret_is_required_when_used() {
        let v = HotVault::generate(&mut OsRng);
        let prf = [7u8; 32];
        let s = v.seal(&creds(PIN, SIG, Some(&prf)), KdfParams::insecure_low_cost_for_tests(), &mut OsRng).unwrap();
        assert!(HotVault::unseal(&s, &creds(PIN, SIG, None)).is_err());
        let wrong = [8u8; 32];
        assert_eq!(HotVault::unseal(&s, &creds(PIN, SIG, Some(&wrong))).map(|_| ()), Err(Error::VaultDecrypt));
        let back = HotVault::unseal(&s, &creds(PIN, SIG, Some(&prf))).unwrap();
        assert_eq!(back.address(Network::Mainnet), v.address(Network::Mainnet));
        // clearing the PRF flag in the header does not bypass it
        let mut stripped = s.clone();
        stripped.flags = 0;
        assert_eq!(HotVault::unseal(&stripped, &creds(PIN, SIG, None)).map(|_| ()), Err(Error::VaultDecrypt));
    }

    #[test]
    fn tampering_fails() {
        let (_, s) = sealed();
        let c = creds(PIN, SIG, None);
        let bytes = s.to_bytes();
        // every byte of salt, nonce and ciphertext is authenticated or key-bound
        for i in 18..BLOB_LEN {
            let mut b = bytes.clone();
            b[i] ^= 0x01;
            assert!(HotVault::unseal_bytes(&b, &c).is_err(), "byte {i}");
        }
        // kdf params live in the AAD
        let mut b = bytes.clone();
        b[10] = 2; // t_cost 1 -> 2
        assert!(HotVault::unseal_bytes(&b, &c).is_err());
        let mut b = bytes.clone();
        b[5] = 0x80;
        assert!(HotVault::unseal_bytes(&b, &c).is_err());
        let mut b = bytes.clone();
        b[0] = b'Y';
        assert!(HotVault::unseal_bytes(&b, &c).is_err());
        assert!(HotVault::unseal_bytes(&bytes[..BLOB_LEN - 1], &c).is_err());
        // hostile kdf params are refused before any work
        let mut b = bytes.clone();
        b[6..10].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(HotVault::unseal_bytes(&b, &c).map(|_| ()), Err(Error::Vault("kdf params out of range")));
    }

    #[test]
    fn version_mismatch_fails() {
        let (_, s) = sealed();
        let mut b = s.to_bytes();
        b[4] = 2;
        assert_eq!(SealedVault::from_bytes(&b).map(|_| ()), Err(Error::VaultVersion(2)));
        b[4] = 0;
        assert_eq!(SealedVault::from_bytes(&b).map(|_| ()), Err(Error::VaultVersion(0)));
    }

    #[test]
    fn recovery_export_reimport() {
        let v = HotVault::generate(&mut OsRng);
        let hex = v.export_recovery_hex();
        assert_eq!(hex.len(), 72);
        let back = HotVault::import_recovery(&hex).unwrap();
        assert_eq!(*back.keys().spend, *v.keys().spend);
        assert_eq!(*back.keys().view, *v.keys().view);
        assert_eq!(back.address(Network::Stagenet), v.address(Network::Stagenet));
        // grouped form is accepted
        let grouped: String = hex.as_bytes().chunks(8).map(|c| core::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("-");
        assert!(HotVault::import_recovery(&grouped).is_ok());
        // a typo is caught by the checksum
        let mut typo = hex.as_bytes().to_vec();
        typo[3] = if typo[3] == b'0' { b'1' } else { b'0' };
        assert!(HotVault::import_recovery(core::str::from_utf8(&typo).unwrap()).is_err());
        assert!(!format!("{v:?}").contains(&hex[..64]));
    }
}
