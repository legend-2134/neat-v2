//! Lightweight address checks for the two chains this crate routes between.
//!
//! Monero: own base58 (8-byte blocks) + Keccak-256 checksum + network byte. It does not
//! check that the keys are canonical prime-order points (upstream `xmrAddressPayable`
//! does); plug a stricter validator (e.g. `xmr_core::monero::MoneroAddress::from_base58`)
//! via [`XmrAddressPolicy::extra_check`] if needed.

use sha3::{Digest, Keccak256};

use crate::error::{Error, Result};

/// Decodes a Solana base58 public key (32 bytes). No on-curve check (PDAs are valid
/// destinations; upstream `IsValidSOLAddress` only checks the base58 length too).
pub fn parse_sol_pubkey(s: &str) -> Result<[u8; 32]> {
    let v = bs58::decode(s).into_vec().map_err(|e| Error::addr(format!("SOL base58: {e}")))?;
    <[u8; 32]>::try_from(v.as_slice()).map_err(|_| Error::addr(format!("SOL address must be 32 bytes: {s}")))
}

pub fn is_valid_sol_address(s: &str) -> bool {
    parse_sol_pubkey(s).is_ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmrNetwork {
    Mainnet,
    Stagenet,
    Testnet,
}

impl XmrNetwork {
    pub const fn standard_prefix(self) -> u8 {
        match self {
            XmrNetwork::Mainnet => 18,
            XmrNetwork::Stagenet => 24,
            XmrNetwork::Testnet => 53,
        }
    }
}

/// Upstream THORNode (`common/xmr_address.go`) only accepts Monero MAINNET network bytes
/// (0x12 standard, 0x2a subaddress) — on THORChain stagenet as well. Monero stagenet
/// addresses (prefix 24) are rejected by THORChain.
pub const UPSTREAM_XMR_NETWORKS: &[XmrNetwork] = &[XmrNetwork::Mainnet];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedXmrAddress {
    pub network_byte: u8,
    pub spend_pub: [u8; 32],
    pub view_pub: [u8; 32],
}

/// Which Monero addresses we accept as THORChain destinations / refund addresses.
#[derive(Clone, Copy)]
pub struct XmrAddressPolicy {
    pub networks: &'static [XmrNetwork],
    /// Optional stricter check (point validation etc.).
    pub extra_check: Option<fn(&str) -> bool>,
}

impl Default for XmrAddressPolicy {
    fn default() -> Self {
        Self { networks: UPSTREAM_XMR_NETWORKS, extra_check: None }
    }
}

impl core::fmt::Debug for XmrAddressPolicy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("XmrAddressPolicy")
            .field("networks", &self.networks)
            .field("extra_check", &self.extra_check.is_some())
            .finish()
    }
}

/// Accepts STANDARD addresses only (69-byte payload). Subaddresses are accepted upstream
/// but intentionally refused here to match the sibling `xmr-core` policy; integrated and
/// featured addresses are refused upstream too.
pub fn validate_xmr_address(s: &str, policy: &XmrAddressPolicy) -> Result<DecodedXmrAddress> {
    let d = decode_xmr_address(s)?;
    let ok_net = policy.networks.iter().any(|n| n.standard_prefix() == d.network_byte);
    if !ok_net {
        return Err(Error::addr(format!(
            "XMR address network byte {} is not an accepted standard-address prefix {:?}",
            d.network_byte, policy.networks
        )));
    }
    if let Some(check) = policy.extra_check {
        if !check(s) {
            return Err(Error::addr("XMR address rejected by extra check"));
        }
    }
    Ok(d)
}

/// Decodes any 69-byte (netbyte || spend || view || checksum) Monero address.
pub fn decode_xmr_address(s: &str) -> Result<DecodedXmrAddress> {
    let raw = monero_base58_decode(s)?;
    if raw.len() != 69 {
        return Err(Error::addr(format!("XMR address payload must be 69 bytes, got {}", raw.len())));
    }
    let (body, ck) = raw.split_at(65);
    let h = Keccak256::digest(body);
    if h[..4] != *ck {
        return Err(Error::addr("XMR address checksum mismatch"));
    }
    // Single-byte varint: all standard prefixes are < 0x80.
    if body[0] >= 0x80 {
        return Err(Error::addr("XMR address uses a multi-byte network prefix"));
    }
    let mut spend_pub = [0u8; 32];
    let mut view_pub = [0u8; 32];
    spend_pub.copy_from_slice(&body[1..33]);
    view_pub.copy_from_slice(&body[33..65]);
    Ok(DecodedXmrAddress { network_byte: body[0], spend_pub, view_pub })
}

/// Encodes a standard address (used by tests / tooling).
pub fn encode_xmr_standard_address(network: XmrNetwork, spend_pub: &[u8; 32], view_pub: &[u8; 32]) -> String {
    let mut raw = Vec::with_capacity(69);
    raw.push(network.standard_prefix());
    raw.extend_from_slice(spend_pub);
    raw.extend_from_slice(view_pub);
    let h = Keccak256::digest(&raw);
    raw.extend_from_slice(&h[..4]);
    monero_base58_encode(&raw)
}

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const ENCODED_BLOCK_SIZES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];
const FULL_BLOCK: usize = 8;
const FULL_ENCODED: usize = 11;

pub fn monero_base58_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(FULL_BLOCK) * FULL_ENCODED);
    for chunk in data.chunks(FULL_BLOCK) {
        let mut num: u64 = 0;
        for &b in chunk {
            num = (num << 8) | u64::from(b);
        }
        let size = ENCODED_BLOCK_SIZES[chunk.len()];
        let mut buf = [b'1'; FULL_ENCODED];
        let mut i = size;
        while num > 0 {
            i -= 1;
            buf[i] = ALPHABET[(num % 58) as usize];
            num /= 58;
        }
        for &c in &buf[..size] {
            out.push(c as char);
        }
    }
    out
}

pub fn monero_base58_decode(s: &str) -> Result<Vec<u8>> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / FULL_ENCODED * FULL_BLOCK + FULL_BLOCK);
    for chunk in bytes.chunks(FULL_ENCODED) {
        let out_len = ENCODED_BLOCK_SIZES
            .iter()
            .position(|&n| n == chunk.len())
            .ok_or_else(|| Error::addr("invalid Monero base58 length"))?;
        let mut num: u128 = 0;
        for &c in chunk {
            let d = ALPHABET.iter().position(|&a| a == c).ok_or_else(|| Error::addr("invalid Monero base58 character"))?;
            num = num * 58 + d as u128;
        }
        if num >> (8 * out_len) != 0 {
            return Err(Error::addr("Monero base58 block overflow"));
        }
        for i in (0..out_len).rev() {
            out.push((num >> (8 * i)) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Monero General Fund donation address (mainnet, standard).
    pub(crate) const XMR_MAINNET: &str =
        "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";

    #[test]
    fn decodes_known_mainnet_address() {
        let d = validate_xmr_address(XMR_MAINNET, &XmrAddressPolicy::default()).unwrap();
        assert_eq!(d.network_byte, 18);
        assert_eq!(encode_xmr_standard_address(XmrNetwork::Mainnet, &d.spend_pub, &d.view_pub), XMR_MAINNET);
    }

    #[test]
    fn stagenet_rejected_by_upstream_policy_but_decodable() {
        let d = decode_xmr_address(XMR_MAINNET).unwrap();
        let stage = encode_xmr_standard_address(XmrNetwork::Stagenet, &d.spend_pub, &d.view_pub);
        assert!(stage.starts_with('5'));
        assert!(validate_xmr_address(&stage, &XmrAddressPolicy::default()).is_err());
        let p = XmrAddressPolicy { networks: &[XmrNetwork::Stagenet], extra_check: None };
        assert_eq!(validate_xmr_address(&stage, &p).unwrap().network_byte, 24);
    }

    #[test]
    fn rejects_bad_checksum_length_chars_and_subaddress() {
        let mut bad = XMR_MAINNET.to_string();
        bad.replace_range(10..11, if &bad[10..11] == "a" { "b" } else { "a" });
        assert!(decode_xmr_address(&bad).is_err());
        assert!(decode_xmr_address(&XMR_MAINNET[..94]).is_err());
        assert!(decode_xmr_address("0OIl").is_err());
        assert!(decode_xmr_address("").is_err());
        // Subaddress prefix 42: decodes, but not a standard prefix.
        let d = decode_xmr_address(XMR_MAINNET).unwrap();
        let mut raw = vec![42u8];
        raw.extend_from_slice(&d.spend_pub);
        raw.extend_from_slice(&d.view_pub);
        let h = Keccak256::digest(&raw);
        raw.extend_from_slice(&h[..4]);
        let sub = monero_base58_encode(&raw);
        assert!(sub.starts_with('8'));
        assert!(validate_xmr_address(&sub, &XmrAddressPolicy::default()).is_err());
    }

    #[test]
    fn extra_check_hook() {
        let p = XmrAddressPolicy { networks: UPSTREAM_XMR_NETWORKS, extra_check: Some(|_| false) };
        assert!(validate_xmr_address(XMR_MAINNET, &p).is_err());
    }

    #[test]
    fn base58_partial_blocks_roundtrip() {
        for len in 0..40usize {
            let data: Vec<u8> = (0..len as u8).map(|i| i.wrapping_mul(37).wrapping_add(255)).collect();
            assert_eq!(monero_base58_decode(&monero_base58_encode(&data)).unwrap(), data);
        }
        assert_eq!(monero_base58_decode(&monero_base58_encode(&[0xff; 8])).unwrap(), vec![0xff; 8]);
        // "zz" as a 1-byte block = 57*58+57 = 3363 > 255.
        assert!(monero_base58_decode("zz").is_err());
    }

    #[test]
    fn sol_addresses() {
        assert!(is_valid_sol_address("DrFFyFJt6v2t3HYkejrXGXQjeZZSpUG2wPCogmQonHrA"));
        assert_eq!(parse_sol_pubkey("11111111111111111111111111111111").unwrap(), [0u8; 32]);
        assert!(!is_valid_sol_address("abc"));
        assert!(!is_valid_sol_address("0OIl"));
        assert!(!is_valid_sol_address(XMR_MAINNET));
    }
}
