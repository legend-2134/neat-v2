//! Keccak-256, `H_s`, Monero key derivation, Base58 and standard addresses.

use core::fmt;

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use sha3::{Digest, Keccak256};
use zeroize::Zeroizing;

use crate::scalar::decode_prime_order_point;
use crate::{Error, Result};

/// Original Keccak-256 (Monero's `cn_fast_hash`), not SHA3-256.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

/// Keccak-256 over the concatenation of `parts`.
pub fn keccak256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// `H_s(data) = keccak256(data) mod l`.
pub fn hash_to_scalar(data: &[u8]) -> Scalar {
    Scalar::from_bytes_mod_order(keccak256(data))
}

/// `H_s` over the concatenation of `parts`.
pub fn hash_to_scalar_parts(parts: &[&[u8]]) -> Scalar {
    Scalar::from_bytes_mod_order(keccak256_parts(parts))
}

/// Monero varint (LEB128).
pub fn write_varint(mut n: u64, out: &mut Vec<u8>) {
    while n >= 0x80 {
        out.push((n as u8 & 0x7f) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

/// Reads a varint, returning `(value, bytes_consumed)`.
pub fn read_varint(data: &[u8]) -> Option<(u64, usize)> {
    let mut v: u64 = 0;
    for (i, &b) in data.iter().enumerate().take(10) {
        let part = u64::from(b & 0x7f);
        if i == 9 && part > 1 {
            return None;
        }
        v |= part << (7 * i);
        if b & 0x80 == 0 {
            // reject non-minimal encodings
            if i > 0 && b == 0 {
                return None;
            }
            return Some((v, i + 1));
        }
    }
    None
}

/// Monero private spend/view keys.
pub struct MoneroKeys {
    pub spend: Zeroizing<Scalar>,
    pub view: Zeroizing<Scalar>,
}

impl MoneroKeys {
    /// Standard derivation: `b = sc_reduce32(seed)`, `a = H_s(b)`.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let spend = Zeroizing::new(Scalar::from_bytes_mod_order(*seed));
        let view = Zeroizing::new(hash_to_scalar(spend.as_bytes()));
        Self { spend, view }
    }

    pub fn spend_pub(&self) -> EdwardsPoint {
        EdwardsPoint::mul_base(&self.spend)
    }

    pub fn view_pub(&self) -> EdwardsPoint {
        EdwardsPoint::mul_base(&self.view)
    }

    pub fn address(&self, network: Network) -> MoneroAddress {
        MoneroAddress::from_points(network, &self.spend_pub(), &self.view_pub())
    }

    /// Monero subaddress derivation scalar `m = H_s("SubAddr\0" || a || major_le || minor_le)`.
    /// Returns `0` for the primary address `(0, 0)`.
    pub fn subaddress_scalar(&self, major: u32, minor: u32) -> Zeroizing<Scalar> {
        if major == 0 && minor == 0 {
            return Zeroizing::new(Scalar::ZERO);
        }
        Zeroizing::new(hash_to_scalar_parts(&[
            b"SubAddr\0",
            &self.view.to_bytes(),
            &major.to_le_bytes(),
            &minor.to_le_bytes(),
        ]))
    }

    /// Subaddress spend secret `d = b + m` (zeroized on drop).
    pub fn subaddress_spend_secret(&self, major: u32, minor: u32) -> Zeroizing<Scalar> {
        let m = self.subaddress_scalar(major, minor);
        Zeroizing::new(*self.spend + *m)
    }

    /// Subaddress public keys `(D, C)` where `D = B + m*G` and `C = a*D` (or `(B, A)` for `(0, 0)`).
    pub fn subaddress_keys(&self, major: u32, minor: u32) -> (EdwardsPoint, EdwardsPoint) {
        if major == 0 && minor == 0 {
            return (self.spend_pub(), self.view_pub());
        }
        let m = self.subaddress_scalar(major, minor);
        let d = self.spend_pub() + EdwardsPoint::mul_base(&m);
        let c = *self.view * d;
        (d, c)
    }

    /// Deterministic Monero subaddress for `(major, minor)` (`(0, 0)` yields the standard primary address).
    pub fn subaddress(&self, network: Network, major: u32, minor: u32) -> ParsedAddress {
        let (d, c) = self.subaddress_keys(major, minor);
        ParsedAddress {
            network,
            kind: if major == 0 && minor == 0 { AddressType::Standard } else { AddressType::Subaddress },
            spend_pub: d.compress().to_bytes(),
            view_pub: c.compress().to_bytes(),
            payment_id: None,
        }
    }
}

impl fmt::Debug for MoneroKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MoneroKeys")
            .field("spend_pub", &hex::encode(self.spend_pub().compress().as_bytes()))
            .field("view_pub", &hex::encode(self.view_pub().compress().as_bytes()))
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------- base58

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const FULL_BLOCK: usize = 8;
const FULL_ENCODED: usize = 11;
/// Encoded length for a block of `i` bytes.
const ENCODED_SIZES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];

fn encode_block(block: &[u8], out: &mut Vec<u8>) {
    let mut num: u64 = 0;
    for &b in block {
        num = (num << 8) | u64::from(b);
    }
    let size = ENCODED_SIZES[block.len()];
    let start = out.len();
    out.resize(start + size, ALPHABET[0]);
    let mut i = size;
    while num > 0 {
        i -= 1;
        out[start + i] = ALPHABET[(num % 58) as usize];
        num /= 58;
    }
}

fn decode_block(chars: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let size = ENCODED_SIZES
        .iter()
        .position(|&s| s == chars.len())
        .ok_or(Error::InvalidBase58)?;
    let mut num: u128 = 0;
    for &c in chars {
        let d = ALPHABET.iter().position(|&a| a == c).ok_or(Error::InvalidBase58)?;
        num = num * 58 + d as u128;
    }
    if size < 8 && num >> (8 * size) != 0 || num > u128::from(u64::MAX) {
        return Err(Error::InvalidBase58);
    }
    let be = (num as u64).to_be_bytes();
    out.extend_from_slice(&be[8 - size..]);
    Ok(())
}

/// Monero block Base58 encoding.
pub fn base58_encode(data: &[u8]) -> String {
    let mut out = Vec::with_capacity(data.len().div_ceil(FULL_BLOCK) * FULL_ENCODED);
    for chunk in data.chunks(FULL_BLOCK) {
        encode_block(chunk, &mut out);
    }
    String::from_utf8(out).expect("alphabet is ascii")
}

/// Monero block Base58 decoding.
pub fn base58_decode(s: &str) -> Result<Vec<u8>> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / FULL_ENCODED * FULL_BLOCK + FULL_BLOCK);
    for chunk in bytes.chunks(FULL_ENCODED) {
        decode_block(chunk, &mut out)?;
    }
    Ok(out)
}

/// Monero `base58::encode_addr`: `base58(varint(tag) || data || keccak(..)[..4])`.
pub fn encode_addr(tag: u64, data: &[u8]) -> String {
    let mut raw = Vec::with_capacity(data.len() + 14);
    write_varint(tag, &mut raw);
    raw.extend_from_slice(data);
    let ck = keccak256(&raw);
    raw.extend_from_slice(&ck[..4]);
    base58_encode(&raw)
}

/// Monero `base58::decode_addr`: returns `(tag, data)` after verifying the checksum.
pub fn decode_addr(s: &str) -> Result<(u64, Vec<u8>)> {
    let raw = base58_decode(s)?;
    if raw.len() <= 4 {
        return Err(Error::InvalidAddressLength);
    }
    let (body, ck) = raw.split_at(raw.len() - 4);
    if keccak256(body)[..4] != *ck {
        return Err(Error::BadChecksum);
    }
    let (tag, n) = read_varint(body).ok_or(Error::InvalidAddressLength)?;
    Ok((tag, body[n..].to_vec()))
}

// ---------------------------------------------------------------- addresses

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    Mainnet,
    Testnet,
    Stagenet,
}

impl Network {
    /// Network byte for a standard (primary) address.
    pub const fn standard_prefix(self) -> u64 {
        match self {
            Network::Mainnet => 18,
            Network::Testnet => 53,
            Network::Stagenet => 24,
        }
    }

    pub const fn integrated_prefix(self) -> u64 {
        match self {
            Network::Mainnet => 19,
            Network::Testnet => 54,
            Network::Stagenet => 25,
        }
    }

    pub const fn subaddress_prefix(self) -> u64 {
        match self {
            Network::Mainnet => 42,
            Network::Testnet => 63,
            Network::Stagenet => 36,
        }
    }

    fn classify_prefix(p: u64) -> Option<(Self, AddressType)> {
        [Network::Mainnet, Network::Testnet, Network::Stagenet].into_iter().find_map(|n| {
            if p == n.standard_prefix() {
                Some((n, AddressType::Standard))
            } else if p == n.integrated_prefix() {
                Some((n, AddressType::Integrated))
            } else if p == n.subaddress_prefix() {
                Some((n, AddressType::Subaddress))
            } else {
                None
            }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressType {
    Standard,
    Integrated,
    Subaddress,
}

/// Any Monero address: standard, integrated (8-byte payment id) or subaddress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ParsedAddress {
    pub network: Network,
    pub kind: AddressType,
    pub spend_pub: [u8; 32],
    pub view_pub: [u8; 32],
    pub payment_id: Option<[u8; 8]>,
}

impl ParsedAddress {
    pub fn prefix(&self) -> u64 {
        match self.kind {
            AddressType::Standard => self.network.standard_prefix(),
            AddressType::Integrated => self.network.integrated_prefix(),
            AddressType::Subaddress => self.network.subaddress_prefix(),
        }
    }

    /// Decodes any address type. Both keys must be prime-order points.
    pub fn from_base58(s: &str) -> Result<Self> {
        let (prefix, data) = decode_addr(s)?;
        let (network, kind) = Network::classify_prefix(prefix).ok_or(Error::UnsupportedAddress(prefix))?;
        let expected = if kind == AddressType::Integrated { 72 } else { 64 };
        if data.len() != expected {
            return Err(Error::InvalidAddressLength);
        }
        let mut spend_pub = [0u8; 32];
        let mut view_pub = [0u8; 32];
        spend_pub.copy_from_slice(&data[..32]);
        view_pub.copy_from_slice(&data[32..64]);
        decode_prime_order_point(&spend_pub)?;
        decode_prime_order_point(&view_pub)?;
        let payment_id = (kind == AddressType::Integrated).then(|| {
            let mut id = [0u8; 8];
            id.copy_from_slice(&data[64..]);
            id
        });
        Ok(Self { network, kind, spend_pub, view_pub, payment_id })
    }

    pub fn to_base58(&self) -> String {
        let mut data = Vec::with_capacity(72);
        data.extend_from_slice(&self.spend_pub);
        data.extend_from_slice(&self.view_pub);
        if let Some(id) = self.payment_id {
            data.extend_from_slice(&id);
        }
        encode_addr(self.prefix(), &data)
    }
}

/// Standard Monero address (public spend key, public view key).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MoneroAddress {
    pub network: Network,
    pub spend_pub: [u8; 32],
    pub view_pub: [u8; 32],
}

impl MoneroAddress {
    pub fn from_points(network: Network, spend: &EdwardsPoint, view: &EdwardsPoint) -> Self {
        Self {
            network,
            spend_pub: spend.compress().to_bytes(),
            view_pub: view.compress().to_bytes(),
        }
    }

    pub fn spend_point(&self) -> Result<EdwardsPoint> {
        decode_prime_order_point(&self.spend_pub)
    }

    pub fn view_point(&self) -> Result<EdwardsPoint> {
        decode_prime_order_point(&self.view_pub)
    }

    /// `base58(varint(netbyte) || spend || view || keccak(..)[..4])`.
    pub fn to_base58(&self) -> String {
        let mut data = [0u8; 64];
        data[..32].copy_from_slice(&self.spend_pub);
        data[32..].copy_from_slice(&self.view_pub);
        encode_addr(self.network.standard_prefix(), &data)
    }

    /// Decodes a standard address only; verifies checksum, network byte, and that both keys
    /// are prime-order points.
    pub fn from_base58(s: &str) -> Result<Self> {
        let a = ParsedAddress::from_base58(s)?;
        if a.kind != AddressType::Standard {
            return Err(Error::UnsupportedAddress(a.prefix()));
        }
        Ok(Self { network: a.network, spend_pub: a.spend_pub, view_pub: a.view_pub })
    }
}

/// Validates a THORChain XMR payout destination: a standard mainnet (18) or stagenet (24)
/// address only. Integrated, subaddress and testnet addresses get distinct errors.
pub fn parse_thorchain_destination(addr: &str) -> Result<MoneroAddress> {
    let a = ParsedAddress::from_base58(addr)?;
    match (a.kind, a.network) {
        (AddressType::Integrated, _) => Err(Error::IntegratedAddressNotAllowed),
        (AddressType::Subaddress, _) => Err(Error::SubaddressNotAllowed),
        (AddressType::Standard, Network::Testnet) => Err(Error::TestnetAddressNotAllowed),
        (AddressType::Standard, network) => {
            Ok(MoneroAddress { network, spend_pub: a.spend_pub, view_pub: a.view_pub })
        }
    }
}

impl fmt::Display for MoneroAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base58())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENERAL_FUND: &str =
        "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";

    #[test]
    fn keccak_is_original_keccak() {
        // Keccak-256("") — differs from SHA3-256("") = a7ffc6f8...
        assert_eq!(
            hex::encode(keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        assert_eq!(
            hex::encode(keccak256(b"abc")),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
    }

    #[test]
    fn general_fund_address_roundtrip() {
        let a = MoneroAddress::from_base58(GENERAL_FUND).expect("valid checksum and keys");
        assert_eq!(a.network, Network::Mainnet);
        assert_eq!(a.to_base58(), GENERAL_FUND);
        assert_eq!(GENERAL_FUND.len(), 95);
    }

    #[test]
    fn corrupted_address_rejected() {
        let mut s = GENERAL_FUND.as_bytes().to_vec();
        s[40] = if s[40] == b'a' { b'b' } else { b'a' };
        let s = String::from_utf8(s).unwrap();
        assert!(MoneroAddress::from_base58(&s).is_err());
        assert!(MoneroAddress::from_base58(&GENERAL_FUND[..94]).is_err());
        assert_eq!(MoneroAddress::from_base58("0OIl"), Err(Error::InvalidBase58));
    }

    #[test]
    fn base58_block_sizes_roundtrip() {
        for len in 0..40 {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 5) as u8).collect();
            let enc = base58_encode(&data);
            assert_eq!(base58_decode(&enc).unwrap(), data, "len {len}");
            let ff = vec![0xffu8; len];
            assert_eq!(base58_decode(&base58_encode(&ff)).unwrap(), ff);
        }
        // overflowing 2-char block ("zz" = 3363 > 255)
        assert!(base58_decode("zz").is_err());
    }

    #[test]
    fn varint_roundtrip() {
        for n in [0u64, 1, 18, 127, 128, 300, 16383, 16384, u64::MAX] {
            let mut v = Vec::new();
            write_varint(n, &mut v);
            assert_eq!(read_varint(&v), Some((n, v.len())));
        }
        assert_eq!(read_varint(&[0x80, 0x00]), None);
    }

    #[test]
    fn seed_derivation_and_address_all_networks() {
        let seed = [0x42u8; 32];
        let k = MoneroKeys::from_seed(&seed);
        assert_eq!(*k.spend, Scalar::from_bytes_mod_order(seed));
        assert_eq!(*k.view, hash_to_scalar(&k.spend.to_bytes()));
        for (net, first) in [(Network::Mainnet, "4"), (Network::Testnet, "9A"), (Network::Stagenet, "5")] {
            let addr = k.address(net);
            let s = addr.to_base58();
            assert_eq!(s.len(), 95);
            assert!(first.contains(&s[..1]), "{net:?} {s}");
            assert_eq!(MoneroAddress::from_base58(&s).unwrap(), addr);
        }
        let dbg = format!("{k:?}");
        assert!(!dbg.contains(&hex::encode(k.spend.to_bytes())));
    }

    #[test]
    fn subaddress_matches_official_monero_functional_test_vectors() {
        // Official Monero wallet.py vectors from tests/vectors/functional_tests_addresses.txt
        let spend: [u8; 32] = hex::decode("148d78d2aba7dbca5cd8f6abcfb0b3c009ffbdbea1ff373d50ed94d78286640e")
            .unwrap()
            .try_into()
            .unwrap();
        let keys = MoneroKeys::from_seed(&spend);
        assert_eq!(
            hex::encode(keys.view.to_bytes()),
            "49774391fa5e8d249fc2c5b45dadef13534bf2483dede880dac88f061e809100"
        );
        let acc1 = keys.subaddress(Network::Mainnet, 1, 0);
        assert_eq!(acc1.kind, AddressType::Subaddress);
        assert_eq!(
            acc1.to_base58(),
            "82pP87g1Vkd3LUMssBCumk3MfyEsFqLAaGDf6oxddu61EgSFzt8gCwUD4tr3kp9TUfdPs2CnpD7xLZzyC1Ei9UsW3oyCWDf"
        );
        let acc2 = keys.subaddress(Network::Mainnet, 2, 0);
        assert_eq!(
            acc2.to_base58(),
            "8Bdb75y2MhvbkvaBnG7vYP6DCNneLWcXqNmfPmyyDkavAUUgrHQEAhTNK3jEq69kGPDrd3i5inPivCwTvvA12eQ4SJk9iyy"
        );
        // Account 0 churn subaddresses (0, 1) and (0, 2) are distinct valid mainnet subaddresses starting with '8'
        let sub1 = keys.subaddress(Network::Mainnet, 0, 1);
        let sub2 = keys.subaddress(Network::Mainnet, 0, 2);
        assert_ne!(sub1.to_base58(), sub2.to_base58());
        assert!(sub1.to_base58().starts_with('8'));
        assert!(sub2.to_base58().starts_with('8'));
        assert_eq!(ParsedAddress::from_base58(&sub1.to_base58()).unwrap(), sub1);
        assert_eq!(keys.subaddress(Network::Mainnet, 0, 0).to_base58(), keys.address(Network::Mainnet).to_base58());
    }
}
