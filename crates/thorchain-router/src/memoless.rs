//! Memoless (reference memo) XMR.XMR -> SOL.SOL inbound.
//!
//! Upstream rules (x/thorchain/handler_reference_memo.go, handler_observed_tx_helpers.go
//! `ExtractReferenceFromAmount` / `lookupMemoFromReference`, querier_reference_memo.go):
//! * reference length = number of decimal digits of `MemolessTxnRefCount` (99_999 -> 5);
//!   references are allocated 1..=RefCount and zero-padded to that length;
//! * the reference is `amount_1e8 % 10^len` of the inbound amount AFTER Bifrost
//!   normalises it to 1e8 (XMR: piconero / 10_000, floored); `0` is invalid;
//! * a registration is live while `blocks_since(height) <= MemolessTxnTTL`; the
//!   preflight's `expires_at` is the last live height;
//! * the inbound must be observed at a height strictly greater than the registration
//!   height (same-block rule);
//! * `MemolessTxnMaxUse` (0 = unlimited) caps uses; `HaltMemoless` > 0 stops everything;
//! * for XMR (`RequiresExplicitRefundAddress`) the registered swap memo must carry a
//!   payable XMR refund address: `=:ASSET:DEST/REFUND:...`.

use serde::{Deserialize, Serialize};

use crate::address::{validate_xmr_address, XmrAddressPolicy};
use crate::client::{MemolessConfig, ThorClient, THORCHAIN_BLOCK_SECS};
use crate::error::{Error, Result};
use crate::memo::{canonical_asset, validate_memo, SwapMemo, MAX_MEMO_SIZE};
use crate::quote::{validate_address_for_asset, XMR_ASSET};
use crate::transport::{Clock, Transport};
use crate::types::{ReferenceMemoPreflightResponse, ReferenceMemoResponse};
use crate::units::{piconeros_to_thor_1e8, thor_1e8_to_piconeros, PICONEROS_PER_THOR_UNIT};

/// Upstream overflow guard: a uint64 amount has at most 19 usable digits.
pub const MAX_REFERENCE_LENGTH: u32 = 19;

/// Amount <-> reference codec for a given `MemolessTxnRefCount`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReferenceCodec {
    ref_count: u64,
    len: u32,
    modulus: u64,
}

impl ReferenceCodec {
    pub fn new(ref_count: u64) -> Result<Self> {
        if ref_count == 0 {
            return Err(Error::memoless("MemolessTxnRefCount is 0: no references can be allocated"));
        }
        let len = ref_count.ilog10() + 1;
        if len > MAX_REFERENCE_LENGTH {
            return Err(Error::memoless(format!("reference length {len} exceeds {MAX_REFERENCE_LENGTH}")));
        }
        let modulus = 10u64.checked_pow(len).ok_or(Error::Overflow)?;
        Ok(Self { ref_count, len, modulus })
    }

    pub fn ref_count(&self) -> u64 {
        self.ref_count
    }
    pub fn reference_length(&self) -> u32 {
        self.len
    }
    pub fn modulus(&self) -> u64 {
        self.modulus
    }

    /// Zero-padded reference string for `n` in 1..=ref_count.
    pub fn format_reference(&self, n: u64) -> Result<String> {
        if n == 0 || n > self.ref_count {
            return Err(Error::memoless(format!("reference {n} outside 1..={}", self.ref_count)));
        }
        Ok(format!("{n:0width$}", width = self.len as usize))
    }

    /// Parses a reference as THORNode returns it (exactly `len` digits, 1..=ref_count).
    pub fn parse_reference(&self, s: &str) -> Result<u64> {
        if s.len() != self.len as usize || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::memoless(format!("reference {s:?} must be exactly {} digits", self.len)));
        }
        let n: u64 = s.parse().map_err(|_| Error::Overflow)?;
        self.format_reference(n)?;
        Ok(n)
    }

    /// Port of `ExtractReferenceFromAmount` for a 1e8-normalised amount.
    pub fn extract_reference(&self, amount_1e8: u64) -> Result<String> {
        if amount_1e8 == 0 {
            return Err(Error::memoless("zero amount"));
        }
        let r = amount_1e8 % self.modulus;
        if r == 0 {
            return Err(Error::memoless(format!("amount {amount_1e8} is divisible by {}: zero reference", self.modulus)));
        }
        Ok(format!("{r:0width$}", width = self.len as usize))
    }

    /// Largest amount `A <= desired_1e8` with `A % 10^len == reference` (rounds DOWN so the
    /// user never sends more than intended). Errors if no such amount exists, it would be
    /// below `dust_1e8`, or exceeds uint64.
    pub fn encode_amount(&self, desired_1e8: u128, reference: &str, dust_1e8: u128) -> Result<u64> {
        let r = u128::from(self.parse_reference(reference)?);
        let m = u128::from(self.modulus);
        let desired = desired_1e8.min(u128::from(u64::MAX));
        let base = desired - desired % m;
        let a = if base + r <= desired {
            base + r
        } else if base >= m {
            base - m + r
        } else {
            return Err(Error::memoless(format!("amount {desired_1e8} too small to encode reference {reference}")));
        };
        if a < dust_1e8 {
            return Err(Error::BelowDust { amount_1e8: a, dust_1e8 });
        }
        let a = u64::try_from(a).map_err(|_| Error::Overflow)?;
        debug_assert_eq!(self.extract_reference(a).ok().as_deref(), Some(reference));
        Ok(a)
    }
}

/// Amount to send for a memoless XMR inbound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmrMemolessAmount {
    pub amount_1e8: u64,
    /// `amount_1e8 * 10_000` — exact, so Bifrost's floor division returns `amount_1e8`.
    pub piconeros: u64,
}

/// Encodes `reference` into an XMR amount <= `desired_piconeros`.
pub fn encode_xmr_amount(codec: &ReferenceCodec, desired_piconeros: u64, reference: &str, dust_1e8: u128) -> Result<XmrMemolessAmount> {
    let a = codec.encode_amount(piconeros_to_thor_1e8(desired_piconeros), reference, dust_1e8)?;
    let piconeros = thor_1e8_to_piconeros(u128::from(a))?;
    debug_assert!(piconeros <= desired_piconeros);
    debug_assert_eq!(piconeros % PICONEROS_PER_THOR_UNIT, 0);
    Ok(XmrMemolessAmount { amount_1e8: a, piconeros })
}

/// Decodes the reference THORChain will extract from a piconero amount.
pub fn decode_xmr_amount(codec: &ReferenceCodec, piconeros: u64) -> Result<String> {
    let a = u64::try_from(piconeros_to_thor_1e8(piconeros)).map_err(|_| Error::Overflow)?;
    codec.extract_reference(a)
}

/// Parameters for the XMR.XMR -> SOL.SOL registered memo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmrToSolMemo {
    pub sol_destination: String,
    pub xmr_refund: String,
    pub limit_1e8: u128,
    pub stream_interval: u64,
    pub stream_quantity: u64,
    pub affiliate: Option<(String, u16)>,
}

impl XmrToSolMemo {
    /// `=:SOL.SOL:<sol_dest>/<xmr_refund>:<limit>/<interval>/<qty>[:<affiliate>:<bps>]`.
    pub fn to_swap_memo(&self) -> SwapMemo {
        let (affiliates, affiliate_bps) = match &self.affiliate {
            Some((a, b)) => (vec![a.clone()], vec![*b]),
            None => (vec![], vec![]),
        };
        SwapMemo {
            asset: "SOL.SOL".into(),
            destination: self.sol_destination.clone(),
            refund_address: Some(self.xmr_refund.clone()),
            limit_1e8: self.limit_1e8,
            stream_interval: Some(self.stream_interval),
            stream_quantity: Some(self.stream_quantity),
            affiliates,
            affiliate_bps,
        }
    }

    pub fn encode(&self, xmr: &XmrAddressPolicy) -> Result<String> {
        let memo = self.to_swap_memo().encode()?;
        validate_registration(XMR_ASSET, &memo, xmr)?;
        Ok(memo)
    }
}

/// Client-side mirror of `ReferenceMemoHandler.validate` / `MsgReferenceMemo.ValidateBasic`
/// for the memos this crate registers (swaps only).
pub fn validate_registration(asset: &str, memo: &str, xmr: &XmrAddressPolicy) -> Result<SwapMemo> {
    validate_memo(memo)?;
    let m = SwapMemo::parse(memo)?;
    validate_address_for_asset(&m.asset, &m.destination, xmr)?;
    if canonical_asset(asset) == XMR_ASSET {
        let r = m
            .refund_address
            .as_deref()
            .ok_or_else(|| Error::memoless("memoless XMR swap refund address is required in the memo (destination/refund_address)"))?;
        validate_xmr_address(r, xmr)?;
    }
    Ok(m)
}

/// `REFERENCE:ASSET:MEMO` for registration via `MsgDeposit` (the deposit memo itself is
/// capped at 250 bytes, so the inner memo has `250 - len("REFERENCE:ASSET:")` bytes).
pub fn registration_deposit_memo(asset: &str, memo: &str) -> Result<String> {
    let s = format!("REFERENCE:{asset}:{memo}");
    if s.len() > MAX_MEMO_SIZE {
        return Err(Error::memo(format!("registration memo is {} bytes, max {MAX_MEMO_SIZE}", s.len())));
    }
    validate_memo(&s)?;
    Ok(s)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationRequest {
    pub asset: String,
    pub memo: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationReceipt {
    /// THORChain tx hash of the registration (feeds `GET /thorchain/memo/{hash}`).
    pub registration_hash: String,
}

/// Something that gets a REFERENCE memo registered on THORChain on the user's behalf
/// (upstream registration is a signed THORChain tx paying RUNE: `MsgDeposit` with
/// `REFERENCE:..` or `MsgReferenceMemo`; THORNode has no HTTP registration endpoint).
pub trait MemolessRegistrar {
    fn register(&self, req: &RegistrationRequest) -> Result<RegistrationReceipt>;
}

fn parse_receipt(status: u16, body: &[u8], url: &str) -> Result<RegistrationReceipt> {
    if !(200..300).contains(&status) {
        return Err(Error::Http { status, url: url.into(), message: crate::client::parse::error_message(body) });
    }
    #[derive(Deserialize)]
    struct R {
        #[serde(alias = "tx_hash", alias = "txhash", alias = "hash")]
        registration_hash: String,
    }
    let r: R = serde_json::from_slice(body).map_err(|e| Error::Decode(e.to_string()))?;
    let h = r.registration_hash.trim().to_ascii_uppercase();
    if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Decode(format!("registration hash is not 32-byte hex: {h:?}")));
    }
    Ok(RegistrationReceipt { registration_hash: h })
}

/// Relay service contract (NOT an upstream API; documented here):
/// `POST {base_url}/v1/memoless/register` `{"asset":..,"memo":..}` with optional
/// `Authorization: Bearer <api_key>` -> `{"registration_hash":"<64 hex>"}`.
pub struct RelayServiceRegistrar<T: Transport> {
    pub base_url: String,
    pub api_key: Option<String>,
    pub transport: T,
    pub xmr_policy: XmrAddressPolicy,
}

impl<T: Transport> MemolessRegistrar for RelayServiceRegistrar<T> {
    fn register(&self, req: &RegistrationRequest) -> Result<RegistrationReceipt> {
        validate_registration(&req.asset, &req.memo, &self.xmr_policy)?;
        let url = format!("{}/v1/memoless/register", self.base_url.trim_end_matches('/'));
        let body = serde_json::to_string(req).map_err(|e| Error::Decode(e.to_string()))?;
        let auth = self.api_key.as_ref().map(|k| format!("Bearer {k}"));
        let headers: Vec<(&str, &str)> = auth.as_deref().map(|a| ("Authorization", a)).into_iter().collect();
        let r = self.transport.post_json(&url, &body, &headers)?;
        parse_receipt(r.status, &r.body, &url)
    }
}

/// White-label endpoint contract (NOT an upstream API; documented here):
/// `POST {endpoint}` `{"partner_id":..,"asset":..,"memo":..}` with header
/// `X-Partner-Key: <key>` -> `{"registration_hash"|"tx_hash"|"txhash": "<64 hex>"}`.
pub struct WhitelabelRegistrar<T: Transport> {
    pub endpoint: String,
    pub partner_id: String,
    pub partner_key: String,
    pub transport: T,
    pub xmr_policy: XmrAddressPolicy,
}

impl<T: Transport> MemolessRegistrar for WhitelabelRegistrar<T> {
    fn register(&self, req: &RegistrationRequest) -> Result<RegistrationReceipt> {
        validate_registration(&req.asset, &req.memo, &self.xmr_policy)?;
        let body = serde_json::json!({ "partner_id": self.partner_id, "asset": req.asset, "memo": req.memo }).to_string();
        let r = self.transport.post_json(&self.endpoint, &body, &[("X-Partner-Key", &self.partner_key)])?;
        parse_receipt(r.status, &r.body, &self.endpoint)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PollOptions {
    pub max_attempts: u32,
    pub interval_ms: u64,
}

impl Default for PollOptions {
    fn default() -> Self {
        Self { max_attempts: 20, interval_ms: THORCHAIN_BLOCK_SECS * 1000 }
    }
}

/// Polls `GET /thorchain/memo/{hash}` until the registration is final, then checks it
/// registered exactly `asset` + `memo`.
pub fn poll_registration<T: Transport, C: Clock>(
    client: &ThorClient<T, C>,
    receipt: &RegistrationReceipt,
    expected: &RegistrationRequest,
    opts: PollOptions,
) -> Result<ReferenceMemoResponse> {
    let mut last = String::new();
    for attempt in 0..opts.max_attempts.max(1) {
        if attempt > 0 {
            client.clock().sleep_ms(opts.interval_ms);
        }
        match client.reference_memo_by_hash(&receipt.registration_hash) {
            Ok(r) => {
                verify_registration(&r, expected)?;
                return Ok(r);
            }
            // Not yet indexed: THORNode answers 4xx ("reference memo not found for hash").
            Err(Error::Http { status, message, .. }) if (400..500).contains(&status) => last = message,
            Err(e) => return Err(e),
        }
    }
    Err(Error::memoless(format!("registration {} not found after {} attempts: {last}", receipt.registration_hash, opts.max_attempts)))
}

pub fn verify_registration(r: &ReferenceMemoResponse, expected: &RegistrationRequest) -> Result<()> {
    if canonical_asset(&r.asset) != canonical_asset(&expected.asset) {
        return Err(Error::memoless(format!("registered asset {} != {}", r.asset, expected.asset)));
    }
    if r.memo != expected.memo {
        return Err(Error::memoless("registered memo differs from the submitted memo"));
    }
    if r.height <= 0 {
        return Err(Error::memoless("registration has no height"));
    }
    Ok(())
}

/// Refuse to hand out a send amount unless the reference stays live long enough for the
/// XMR tx to confirm and be observed (default 30 min at ~6 s/block).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BroadcastGuard {
    pub block_time_secs: u64,
    pub min_remaining_secs: u64,
}

impl Default for BroadcastGuard {
    fn default() -> Self {
        Self { block_time_secs: THORCHAIN_BLOCK_SECS, min_remaining_secs: 30 * 60 }
    }
}

impl BroadcastGuard {
    pub fn remaining_secs(&self, expires_at: i64, current_height: i64) -> i64 {
        expires_at.saturating_sub(current_height).saturating_mul(self.block_time_secs as i64)
    }

    pub fn check(&self, expires_at: i64, current_height: i64) -> Result<i64> {
        let remaining = self.remaining_secs(expires_at, current_height);
        if remaining < self.min_remaining_secs as i64 {
            return Err(Error::TtlTooShort { remaining_secs: remaining, min_secs: self.min_remaining_secs as i64 });
        }
        Ok(remaining)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightInput<'a> {
    pub config: MemolessConfig,
    pub registration: &'a ReferenceMemoResponse,
    pub expected: &'a RegistrationRequest,
    /// `/thorchain/memo/check/{asset}/{amount_1e8}` for the encoded amount.
    pub check: &'a ReferenceMemoPreflightResponse,
    pub amount: XmrMemolessAmount,
    pub current_height: i64,
    pub guard: BroadcastGuard,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemolessPlan {
    pub asset: String,
    pub reference: String,
    pub memo: String,
    pub amount_1e8: u64,
    pub piconeros: u64,
    /// Fresh XMR vault address to pay (no memo / tx_extra needed).
    pub inbound_address: String,
    pub registration_height: i64,
    pub expires_at_height: i64,
    pub current_height: i64,
    pub remaining_secs: i64,
    pub usage_count: i64,
    pub max_use: i64,
}

/// Pure pre-flight checks. Returns (expires_at, remaining_secs).
pub fn preflight(i: &PreflightInput<'_>) -> Result<(i64, i64)> {
    if i.config.halted {
        return Err(Error::MemolessHalted);
    }
    if i.config.ttl_blocks <= 0 {
        return Err(Error::memoless("memoless transactions are disabled (MemolessTxnTTL <= 0)"));
    }
    verify_registration(i.registration, i.expected)?;
    if i.check.reference != i.registration.reference {
        return Err(Error::memoless(format!(
            "amount encodes reference {} but registration is {}",
            i.check.reference, i.registration.reference
        )));
    }
    if i.check.available {
        return Err(Error::memoless("reference is not registered (expired or never registered)"));
    }
    if i.check.memo != i.expected.memo {
        return Err(Error::memoless("reference is registered to a different memo"));
    }
    if i.current_height <= i.registration.height {
        return Err(Error::memoless("same-block rule: wait for a block after the registration height"));
    }
    if i.check.max_use > 0 && i.check.usage_count >= i.check.max_use {
        return Err(Error::memoless(format!("reference used {}/{} times", i.check.usage_count, i.check.max_use)));
    }
    let expires_at = if i.check.expires_at > 0 { i.check.expires_at } else { i.registration.height + i.config.ttl_blocks };
    if i.current_height > expires_at {
        return Err(Error::memoless("reference expired"));
    }
    let remaining = i.guard.check(expires_at, i.current_height)?;
    Ok((expires_at, remaining))
}

/// Orchestrates the read-only checks for a registered reference and returns the exact
/// piconero amount + fresh vault to pay. Nothing is broadcast.
pub fn prepare_xmr_memoless<T: Transport, C: Clock>(
    client: &ThorClient<T, C>,
    registration: &ReferenceMemoResponse,
    expected: &RegistrationRequest,
    desired_piconeros: u64,
    guard: BroadcastGuard,
) -> Result<MemolessPlan> {
    let config = client.memoless_config()?;
    if config.halted {
        return Err(Error::MemolessHalted);
    }
    let codec = ReferenceCodec::new(u64::try_from(config.ref_count).map_err(|_| Error::memoless("negative MemolessTxnRefCount"))?)?;
    let inbound = client.fresh_inbound("XMR")?;
    let dust = inbound.dust_threshold.unwrap_or(crate::units::XMR_DUST_THRESHOLD_1E8);
    let amount = encode_xmr_amount(&codec, desired_piconeros, &registration.reference, dust)?;
    let check = client.reference_memo_check(&expected.asset, amount.amount_1e8)?;
    let current_height = client.thorchain_height()?;
    let input = PreflightInput { config, registration, expected, check: &check, amount, current_height, guard };
    let (expires_at, remaining) = preflight(&input)?;
    Ok(MemolessPlan {
        asset: expected.asset.clone(),
        reference: registration.reference.clone(),
        memo: expected.memo.clone(),
        amount_1e8: amount.amount_1e8,
        piconeros: amount.piconeros,
        inbound_address: inbound.address.unwrap_or_default(),
        registration_height: registration.height,
        expires_at_height: expires_at,
        current_height,
        remaining_secs: remaining,
        usage_count: check.usage_count,
        max_use: check.max_use,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_length_follows_ref_count_digits() {
        for (rc, len, m) in [(1u64, 1, 10u64), (9, 1, 10), (10, 2, 100), (99, 2, 100), (100, 3, 1000), (999, 3, 1000), (9_999, 4, 10_000), (99_999, 5, 100_000), (100_000, 6, 1_000_000), (999_999, 6, 1_000_000)] {
            let c = ReferenceCodec::new(rc).unwrap();
            assert_eq!((c.reference_length(), c.modulus()), (len, m), "ref_count {rc}");
        }
        let c = ReferenceCodec::new(9_999_999_999_999_999_999).unwrap();
        assert_eq!(c.reference_length(), 19);
        assert_eq!(c.modulus(), 10_000_000_000_000_000_000);
        // u64::MAX has 20 digits: rejected like upstream's maxRefLength guard.
        assert!(ReferenceCodec::new(u64::MAX).is_err());
        assert!(ReferenceCodec::new(0).is_err());
    }

    #[test]
    fn extract_matches_upstream_examples() {
        let c = ReferenceCodec::new(99_999).unwrap();
        assert_eq!(c.extract_reference(5_020_002).unwrap(), "20002");
        assert_eq!(c.extract_reference(20_002).unwrap(), "20002");
        assert_eq!(c.extract_reference(100_012_345).unwrap(), "12345"); // live preflight fixture
        assert_eq!(c.extract_reference(1).unwrap(), "00001");
        assert_eq!(c.extract_reference(100_000_007).unwrap(), "00007");
        assert!(c.extract_reference(50_000_000).is_err(), "divisible by modulus -> zero ref");
        assert!(c.extract_reference(0).is_err());
    }

    #[test]
    fn encode_rounds_down_and_roundtrips_exhaustively() {
        for rc in [9u64, 99, 999, 9_999, 99_999, 999_999, 5, 50_000] {
            let c = ReferenceCodec::new(rc).unwrap();
            let m = c.modulus();
            let refs: Vec<u64> = [1, 2, rc / 2, rc - 1, rc].into_iter().filter(|&r| r >= 1).collect();
            for &r in &refs {
                let rs = c.format_reference(r).unwrap();
                assert_eq!(rs.len() as u32, c.reference_length());
                for desired in [u128::from(r), u128::from(m), u128::from(m) * 3 + 1, u128::from(m) * 7 + u128::from(m) - 1, 123_456_789_012, u128::from(u64::MAX)] {
                    match c.encode_amount(desired, &rs, 0) {
                        Ok(a) => {
                            assert!(u128::from(a) <= desired, "never rounds up");
                            assert!(desired - u128::from(a) < u128::from(m), "within one modulus");
                            assert_eq!(c.extract_reference(a).unwrap(), rs);
                        }
                        Err(_) => assert!(desired < u128::from(r)),
                    }
                }
            }
        }
    }

    #[test]
    fn encode_edge_cases() {
        let c = ReferenceCodec::new(99_999).unwrap();
        // Docs example: 5_000_000 sats + ref 20002 -> 4_920_002 (5_020_002 would exceed the
        // desired amount; we round DOWN).
        assert_eq!(c.encode_amount(5_000_000, "20002", 0).unwrap(), 4_920_002);
        assert_eq!(c.encode_amount(5_020_002, "20002", 0).unwrap(), 5_020_002);
        assert_eq!(c.encode_amount(5_020_001, "20002", 0).unwrap(), 4_920_002);
        // Leading zeros are required and preserved.
        assert_eq!(c.encode_amount(1_000_000, "00001", 0).unwrap(), 900_001);
        assert!(c.encode_amount(1_000_000, "1", 0).is_err());
        assert!(c.encode_amount(1_000_000, "000001", 0).is_err());
        assert!(c.encode_amount(1_000_000, "00000", 0).is_err());
        assert!(c.encode_amount(1_000_000, "12a45", 0).is_err());
        // Too small to carry the reference.
        assert!(c.encode_amount(20_001, "20002", 0).is_err());
        assert_eq!(c.encode_amount(20_002, "20002", 0).unwrap(), 20_002);
        // Dust floor applies to the encoded (rounded-down) amount.
        assert_eq!(c.encode_amount(30_000, "20002", 10_000).unwrap(), 20_002);
        assert!(matches!(c.encode_amount(20_002, "00005", 10_000), Err(Error::BelowDust { amount_1e8: 5, .. })));
        // uint64 ceiling.
        let a = c.encode_amount(u128::MAX, "99999", 0).unwrap();
        assert_eq!(a % 100_000, 99_999);
        assert!(u128::from(a) > u128::from(u64::MAX) - 100_000);
        // Reference beyond ref_count is never allocated upstream.
        let c = ReferenceCodec::new(50_000).unwrap();
        assert!(c.encode_amount(10_000_000, "50001", 0).is_err());
        assert!(c.encode_amount(10_000_000, "50000", 0).is_ok());
    }

    #[test]
    fn xmr_scaling_roundtrip() {
        let c = ReferenceCodec::new(99_999).unwrap();
        // 1.5 XMR desired.
        let desired = 1_500_000_000_000u64;
        let a = encode_xmr_amount(&c, desired, "04242", 10_000).unwrap();
        assert_eq!(a.amount_1e8, 149_904_242);
        assert_eq!(a.piconeros, 1_499_042_420_000);
        assert!(a.piconeros <= desired);
        assert_eq!(decode_xmr_amount(&c, a.piconeros).unwrap(), "04242");
        // Extra sub-1e8 piconeros don't change the extracted reference (floor).
        assert_eq!(decode_xmr_amount(&c, a.piconeros + 9_999).unwrap(), "04242");
        assert_eq!(decode_xmr_amount(&c, a.piconeros + 10_000).unwrap(), "04243");
        // Desired amount with sub-unit remainder is floored first.
        let b = encode_xmr_amount(&c, 1_500_000_009_999, "04242", 10_000).unwrap();
        assert_eq!(b, a);
        // Dust: 0.0001 XMR = 10_000 (1e8).
        assert!(encode_xmr_amount(&c, 99_990_000, "09999", 10_000).is_err());
        assert!(encode_xmr_amount(&c, 200_000_000, "10000", 10_000).is_ok());
        // Overflow when scaling back to piconeros.
        let big = ReferenceCodec::new(9).unwrap();
        assert!(encode_xmr_amount(&big, u64::MAX, "9", 0).is_ok());
    }

    #[test]
    fn broadcast_guard() {
        let g = BroadcastGuard::default();
        assert_eq!(g.remaining_secs(1_300, 1_000), 1_800);
        assert_eq!(g.check(1_300, 1_000).unwrap(), 1_800);
        assert!(matches!(g.check(1_299, 1_000), Err(Error::TtlTooShort { remaining_secs: 1_794, min_secs: 1_800 })));
        assert!(g.check(900, 1_000).is_err());
        let g = BroadcastGuard { block_time_secs: 1, min_remaining_secs: 60 };
        assert!(g.check(1_060, 1_000).is_ok());
        assert!(g.check(1_059, 1_000).is_err());
    }

    #[test]
    fn registration_deposit_memo_limit() {
        let inner = "a".repeat(250 - "REFERENCE:XMR.XMR:".len());
        assert!(registration_deposit_memo("XMR.XMR", &inner).is_ok());
        assert!(registration_deposit_memo("XMR.XMR", &format!("{inner}a")).is_err());
    }
}
