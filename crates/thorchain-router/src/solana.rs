//! Minimal, dependency-light Solana legacy-message builder and the THORChain SOL inbound
//! (SOL.SOL -> XMR.XMR) transaction: one SystemProgram transfer to the freshly fetched
//! vault + one SPL Memo (v2) instruction carrying the quote memo. Output is UNSIGNED.
//!
//! Bifrost's SOL scanner (sol_scanner.go `txInItem`) accepts exactly ONE system transfer,
//! reads the memo from the Memo program instruction, and floors lamports/10 against dust.

use base64::Engine as _;

use crate::address::parse_sol_pubkey;
use crate::error::{Error, Result};
use crate::memo::{validate_memo, SwapMemo};
use crate::quote::XMR_ASSET;
use crate::types::{InboundAddress, QuoteSwapResponse};
use crate::units::{thor_1e8_to_lamports, SOL_DUST_THRESHOLD_1E8};

pub const SYSTEM_PROGRAM_ID: &str = "11111111111111111111111111111111";
pub const MEMO_PROGRAM_ID: &str = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
pub const COMPUTE_BUDGET_PROGRAM_ID: &str = "ComputeBudget111111111111111111111111111111";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pubkey(pub [u8; 32]);

impl Pubkey {
    pub fn from_base58(s: &str) -> Result<Self> {
        parse_sol_pubkey(s).map(Pubkey)
    }
    pub fn to_base58(&self) -> String {
        bs58::encode(self.0).into_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountMeta {
    pub pubkey: Pubkey,
    pub is_signer: bool,
    pub is_writable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instruction {
    pub program_id: Pubkey,
    pub accounts: Vec<AccountMeta>,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledInstruction {
    pub program_id_index: u8,
    pub accounts: Vec<u8>,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageHeader {
    pub num_required_signatures: u8,
    pub num_readonly_signed_accounts: u8,
    pub num_readonly_unsigned_accounts: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyMessage {
    pub header: MessageHeader,
    pub account_keys: Vec<Pubkey>,
    pub recent_blockhash: [u8; 32],
    pub instructions: Vec<CompiledInstruction>,
}

/// Solana `short_vec` length prefix (compact-u16).
pub fn encode_compact_u16(mut v: u16, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        b |= 0x80;
        out.push(b);
    }
}

fn compact_len(n: usize, out: &mut Vec<u8>) -> Result<()> {
    encode_compact_u16(u16::try_from(n).map_err(|_| Error::Overflow)?, out);
    Ok(())
}

/// Compiles instructions into a legacy message using Solana's key ordering: fee payer
/// first, then writable signers, readonly signers, writable non-signers, readonly
/// non-signers, each group sorted by pubkey bytes (solana-message `CompiledKeys`, which
/// keys a BTreeMap by pubkey). Program ids are readonly non-signers unless also used as
/// accounts.
pub fn compile_legacy_message(payer: &Pubkey, ixs: &[Instruction], recent_blockhash: [u8; 32]) -> Result<LegacyMessage> {
    use std::collections::BTreeMap;
    let mut meta: BTreeMap<Pubkey, (bool, bool)> = BTreeMap::new();
    for ix in ixs {
        meta.entry(ix.program_id).or_insert((false, false));
        for a in &ix.accounts {
            let e = meta.entry(a.pubkey).or_insert((false, false));
            e.0 |= a.is_signer;
            e.1 |= a.is_writable;
        }
    }
    meta.remove(payer);
    let group = |s: bool, w: bool| meta.iter().filter(move |(_, m)| **m == (s, w)).map(|(k, _)| *k);
    let ws: Vec<Pubkey> = core::iter::once(*payer).chain(group(true, true)).collect();
    let rs: Vec<Pubkey> = group(true, false).collect();
    let wn: Vec<Pubkey> = group(false, true).collect();
    let rn: Vec<Pubkey> = group(false, false).collect();
    let header = MessageHeader {
        num_required_signatures: u8::try_from(ws.len() + rs.len()).map_err(|_| Error::Overflow)?,
        num_readonly_signed_accounts: u8::try_from(rs.len()).map_err(|_| Error::Overflow)?,
        num_readonly_unsigned_accounts: u8::try_from(rn.len()).map_err(|_| Error::Overflow)?,
    };
    let account_keys: Vec<Pubkey> = ws.into_iter().chain(rs).chain(wn).chain(rn).collect();
    if account_keys.len() > 256 {
        return Err(Error::Overflow);
    }
    let idx = |k: &Pubkey| account_keys.iter().position(|x| x == k).map(|i| i as u8).ok_or(Error::Overflow);
    let instructions = ixs
        .iter()
        .map(|ix| {
            Ok(CompiledInstruction {
                program_id_index: idx(&ix.program_id)?,
                accounts: ix.accounts.iter().map(|a| idx(&a.pubkey)).collect::<Result<_>>()?,
                data: ix.data.clone(),
            })
        })
        .collect::<Result<_>>()?;
    Ok(LegacyMessage { header, account_keys, recent_blockhash, instructions })
}

impl LegacyMessage {
    /// Wire bytes (what the fee payer signs).
    pub fn serialize(&self) -> Result<Vec<u8>> {
        let mut out = vec![
            self.header.num_required_signatures,
            self.header.num_readonly_signed_accounts,
            self.header.num_readonly_unsigned_accounts,
        ];
        compact_len(self.account_keys.len(), &mut out)?;
        for k in &self.account_keys {
            out.extend_from_slice(&k.0);
        }
        out.extend_from_slice(&self.recent_blockhash);
        compact_len(self.instructions.len(), &mut out)?;
        for ix in &self.instructions {
            out.push(ix.program_id_index);
            compact_len(ix.accounts.len(), &mut out)?;
            out.extend_from_slice(&ix.accounts);
            compact_len(ix.data.len(), &mut out)?;
            out.extend_from_slice(&ix.data);
        }
        Ok(out)
    }

    /// Unsigned transaction: `num_required_signatures` zeroed signatures + message
    /// (the form wallets accept for `signTransaction`).
    pub fn serialize_unsigned_transaction(&self) -> Result<Vec<u8>> {
        let n = usize::from(self.header.num_required_signatures);
        let mut out = Vec::new();
        compact_len(n, &mut out)?;
        out.resize(out.len() + 64 * n, 0);
        out.extend_from_slice(&self.serialize()?);
        Ok(out)
    }
}

pub fn base64_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub fn base64_decode(s: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(s).map_err(|e| Error::Decode(e.to_string()))
}

fn program(id: &str) -> Pubkey {
    Pubkey::from_base58(id).expect("static program id")
}

/// `SystemInstruction::Transfer` (u32 LE 2 || u64 LE lamports).
pub fn system_transfer(from: &Pubkey, to: &Pubkey, lamports: u64) -> Instruction {
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend_from_slice(&lamports.to_le_bytes());
    Instruction {
        program_id: program(SYSTEM_PROGRAM_ID),
        accounts: vec![
            AccountMeta { pubkey: *from, is_signer: true, is_writable: true },
            AccountMeta { pubkey: *to, is_signer: false, is_writable: true },
        ],
        data,
    }
}

/// SPL Memo v2 with no signer accounts; data is the raw UTF-8 memo.
pub fn memo_instruction(memo: &str) -> Instruction {
    Instruction { program_id: program(MEMO_PROGRAM_ID), accounts: vec![], data: memo.as_bytes().to_vec() }
}

/// ComputeBudget `SetComputeUnitLimit` (tag 2, u32 LE).
pub fn set_compute_unit_limit(units: u32) -> Instruction {
    let mut data = vec![2u8];
    data.extend_from_slice(&units.to_le_bytes());
    Instruction { program_id: program(COMPUTE_BUDGET_PROGRAM_ID), accounts: vec![], data }
}

/// ComputeBudget `SetComputeUnitPrice` (tag 3, u64 LE micro-lamports).
pub fn set_compute_unit_price(micro_lamports: u64) -> Instruction {
    let mut data = vec![3u8];
    data.extend_from_slice(&micro_lamports.to_le_bytes());
    Instruction { program_id: program(COMPUTE_BUDGET_PROGRAM_ID), accounts: vec![], data }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolInboundRequest {
    /// Fee payer and sender (base58).
    pub payer: String,
    /// Amount to swap in 1e8 units; lamports = amount * 10 exactly (never more).
    pub amount_1e8: u128,
    /// Recent blockhash (base58, 32 bytes) from the user's RPC.
    pub recent_blockhash: String,
    /// Target asset the quote memo must swap to (default XMR.XMR).
    pub expected_to_asset: String,
    /// If set, the quote memo's destination must equal this.
    pub expected_destination: Option<String>,
    /// Refuse quotes expiring within this many seconds.
    pub expiry_margin_secs: i64,
    /// Refuse amounts below the quote's `recommended_min_amount_in`.
    pub enforce_recommended_min: bool,
    pub compute_unit_price_micro_lamports: Option<u64>,
    pub compute_unit_limit: Option<u32>,
}

impl SolInboundRequest {
    pub fn new(payer: impl Into<String>, amount_1e8: u128, recent_blockhash: impl Into<String>) -> Self {
        Self {
            payer: payer.into(),
            amount_1e8,
            recent_blockhash: recent_blockhash.into(),
            expected_to_asset: XMR_ASSET.into(),
            expected_destination: None,
            expiry_margin_secs: 60,
            enforce_recommended_min: true,
            compute_unit_price_micro_lamports: None,
            compute_unit_limit: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedSolanaTx {
    pub vault: String,
    pub lamports: u64,
    pub amount_1e8: u128,
    pub memo: String,
    pub message: Vec<u8>,
    pub message_base64: String,
    /// Zero-signature transaction bytes for wallet `signTransaction`.
    pub transaction_base64: String,
    pub quote_expiry: i64,
}

/// Builds the unsigned SOL inbound. `inbound` MUST come from a fresh
/// `/thorchain/inbound_addresses` fetch (`ThorClient::fresh_inbound("SOL")`).
pub fn build_sol_inbound_tx(
    req: &SolInboundRequest,
    quote: &QuoteSwapResponse,
    inbound: &InboundAddress,
    now_unix: i64,
) -> Result<UnsignedSolanaTx> {
    if !inbound.chain.eq_ignore_ascii_case("SOL") {
        return Err(Error::param(format!("inbound chain is {}, expected SOL", inbound.chain)));
    }
    if let Some(reason) = inbound.swap_unavailable_reason() {
        return Err(Error::ChainUnavailable { chain: "SOL".into(), reason });
    }
    let vault_s = inbound.address.clone().unwrap_or_default();
    let vault = Pubkey::from_base58(&vault_s)?;
    match quote.inbound_address.as_deref() {
        Some(q) if q == vault_s => {}
        other => {
            return Err(Error::QuoteMismatch(format!(
                "quote inbound_address {other:?} != freshly fetched vault {vault_s}; re-quote"
            )))
        }
    }
    if quote.expiry <= now_unix.saturating_add(req.expiry_margin_secs) {
        return Err(Error::QuoteExpired { expiry: quote.expiry, now: now_unix, margin_secs: req.expiry_margin_secs });
    }
    let memo = quote.memo.clone().ok_or_else(|| Error::QuoteMismatch("quote has no memo".into()))?;
    validate_memo(&memo)?;
    let parsed = SwapMemo::parse(&memo)?;
    if parsed.asset != crate::memo::canonical_asset(&req.expected_to_asset) {
        return Err(Error::QuoteMismatch(format!("memo swaps to {}, expected {}", parsed.asset, req.expected_to_asset)));
    }
    if let Some(d) = &req.expected_destination {
        if &parsed.destination != d {
            return Err(Error::QuoteMismatch("memo destination differs from expected".into()));
        }
    }
    let dust = inbound.dust_threshold.into_iter().chain(quote.dust_threshold).max().unwrap_or(SOL_DUST_THRESHOLD_1E8);
    crate::units::ensure_not_dust(req.amount_1e8, dust)?;
    if req.enforce_recommended_min {
        if let Some(min) = quote.recommended_min_amount_in {
            if req.amount_1e8 < min {
                return Err(Error::BelowRecommendedMin { amount_1e8: req.amount_1e8, min_1e8: min });
            }
        }
    }
    let lamports = thor_1e8_to_lamports(req.amount_1e8)?;
    let payer = Pubkey::from_base58(&req.payer)?;
    if payer == vault {
        return Err(Error::param("payer equals vault"));
    }
    let bh = parse_sol_pubkey(&req.recent_blockhash).map_err(|_| Error::param("recent_blockhash must be base58 32 bytes"))?;

    let mut ixs = Vec::new();
    if let Some(units) = req.compute_unit_limit {
        ixs.push(set_compute_unit_limit(units));
    }
    if let Some(p) = req.compute_unit_price_micro_lamports {
        ixs.push(set_compute_unit_price(p));
    }
    ixs.push(system_transfer(&payer, &vault, lamports));
    ixs.push(memo_instruction(&memo));
    let msg = compile_legacy_message(&payer, &ixs, bh)?;
    let message = msg.serialize()?;
    let tx = msg.serialize_unsigned_transaction()?;
    Ok(UnsignedSolanaTx {
        vault: vault_s,
        lamports,
        amount_1e8: req.amount_1e8,
        memo,
        message_base64: base64_encode(&message),
        transaction_base64: base64_encode(&tx),
        message,
        quote_expiry: quote.expiry,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_u16_vectors() {
        // Vectors from solana short_vec tests.
        for (v, enc) in [
            (0u16, vec![0x00]),
            (0x7f, vec![0x7f]),
            (0x80, vec![0x80, 0x01]),
            (0xff, vec![0xff, 0x01]),
            (0x100, vec![0x80, 0x02]),
            (0x7fff, vec![0xff, 0xff, 0x01]),
            (0xffff, vec![0xff, 0xff, 0x03]),
        ] {
            let mut out = vec![];
            encode_compact_u16(v, &mut out);
            assert_eq!(out, enc, "{v:#x}");
        }
    }

    #[test]
    fn instruction_data_layouts() {
        let a = Pubkey([1; 32]);
        let b = Pubkey([2; 32]);
        let t = system_transfer(&a, &b, 0x0102_0304_0506_0708);
        assert_eq!(t.data, vec![2, 0, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(set_compute_unit_price(5).data, vec![3, 5, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(set_compute_unit_limit(200_000).data, vec![2, 0x40, 0x0d, 0x03, 0]);
        assert_eq!(memo_instruction("=:m:x").data, b"=:m:x".to_vec());
        assert_eq!(Pubkey::from_base58(SYSTEM_PROGRAM_ID).unwrap(), Pubkey([0; 32]));
    }

    #[test]
    fn key_ordering_groups() {
        let payer = Pubkey([9; 32]);
        let vault = Pubkey([5; 32]);
        let msg = compile_legacy_message(
            &payer,
            &[system_transfer(&payer, &vault, 1), memo_instruction("x")],
            [7; 32],
        )
        .unwrap();
        assert_eq!(msg.header, MessageHeader { num_required_signatures: 1, num_readonly_signed_accounts: 0, num_readonly_unsigned_accounts: 2 });
        let sys = Pubkey([0; 32]);
        let memo = program(MEMO_PROGRAM_ID);
        let mut ro = [sys, memo];
        ro.sort();
        assert_eq!(msg.account_keys, vec![payer, vault, ro[0], ro[1]]);
        let tx = msg.serialize_unsigned_transaction().unwrap();
        assert_eq!(tx[0], 1);
        assert!(tx[1..65].iter().all(|&b| b == 0));
        assert_eq!(&tx[65..], msg.serialize().unwrap().as_slice());
    }

    #[test]
    fn base64_roundtrip() {
        for v in [vec![], vec![0u8], vec![1, 2, 3, 4, 5], (0..=255u8).collect::<Vec<_>>()] {
            assert_eq!(base64_decode(&base64_encode(&v)).unwrap(), v);
        }
        assert_eq!(base64_encode(b"Man"), "TWFu");
        assert!(base64_decode("!!").is_err());
    }
}
