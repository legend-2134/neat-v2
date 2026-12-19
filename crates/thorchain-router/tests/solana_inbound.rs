//! SOL.SOL -> XMR.XMR unsigned inbound: byte-for-byte cross-check against solana-message,
//! plus the safety checks (fresh vault, expiry, dust, memo).

mod common;

use common::*;
use solana_hash::Hash;
use solana_instruction::{AccountMeta as SAccountMeta, Instruction as SInstruction};
use solana_message::Message;
use solana_pubkey::Pubkey as SPubkey;
use thorchain_router::solana::*;
use thorchain_router::transport::mock::MockTransport;
use thorchain_router::{build_sol_inbound_tx, Error, QuoteSwapParams, SolInboundRequest};

const NOW: i64 = 1_797_653_000;

fn sp(k: &Pubkey) -> SPubkey {
    SPubkey::new_from_array(k.0)
}

fn reference_bytes(payer: &Pubkey, ixs: &[Instruction], bh: [u8; 32]) -> Vec<u8> {
    let sixs: Vec<SInstruction> = ixs
        .iter()
        .map(|ix| {
            SInstruction::new_with_bytes(
                sp(&ix.program_id),
                &ix.data,
                ix.accounts
                    .iter()
                    .map(|a| if a.is_writable { SAccountMeta::new(sp(&a.pubkey), a.is_signer) } else { SAccountMeta::new_readonly(sp(&a.pubkey), a.is_signer) })
                    .collect(),
            )
        })
        .collect();
    Message::new_with_blockhash(&sixs, Some(&sp(payer)), &Hash::new_from_array(bh)).serialize()
}

#[test]
fn message_bytes_match_solana_message_for_many_key_orders() {
    let bh = [0xab; 32];
    let memo = "=:m:44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A/9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM:0/1/0";
    let keys: Vec<[u8; 32]> = vec![[0x00; 32], [0x01; 32], [0x7f; 32], [0xfe; 32], [0xff; 32], {
        let mut k = [0u8; 32];
        k[31] = 1;
        k
    }];
    for p in &keys {
        for v in &keys {
            if p == v || *p == [0u8; 32] || *v == [0u8; 32] {
                continue; // system program id collides with the zero key
            }
            let payer = Pubkey(*p);
            let vault = Pubkey(*v);
            for with_budget in [false, true] {
                let mut ixs = vec![];
                if with_budget {
                    ixs.push(set_compute_unit_limit(50_000));
                    ixs.push(set_compute_unit_price(1_000));
                }
                ixs.push(system_transfer(&payer, &vault, 1_234_567_890));
                ixs.push(memo_instruction(memo));
                let ours = compile_legacy_message(&payer, &ixs, bh).unwrap().serialize().unwrap();
                assert_eq!(ours, reference_bytes(&payer, &ixs, bh), "payer {:x} vault {:x} budget {with_budget}", p[0], v[0]);
            }
        }
    }
}

#[test]
fn signer_readonly_and_shared_accounts_match_reference() {
    // Exercise all four groups and a program id that is also an account.
    let payer = Pubkey([9; 32]);
    let ro_signer = Pubkey([3; 32]);
    let w_signer = Pubkey([200; 32]);
    let w = Pubkey([50; 32]);
    let r = Pubkey([60; 32]);
    let prog = Pubkey([77; 32]);
    let ix1 = Instruction {
        program_id: prog,
        accounts: vec![
            AccountMeta { pubkey: r, is_signer: false, is_writable: false },
            AccountMeta { pubkey: ro_signer, is_signer: true, is_writable: false },
            AccountMeta { pubkey: w, is_signer: false, is_writable: true },
            AccountMeta { pubkey: w_signer, is_signer: true, is_writable: true },
        ],
        data: vec![1, 2, 3],
    };
    let ix2 = Instruction {
        program_id: Pubkey([0; 32]),
        accounts: vec![AccountMeta { pubkey: r, is_signer: false, is_writable: true }, AccountMeta { pubkey: prog, is_signer: false, is_writable: false }],
        data: vec![],
    };
    let ixs = [ix1, ix2];
    let m = compile_legacy_message(&payer, &ixs, [1; 32]).unwrap();
    assert_eq!(m.header.num_required_signatures, 3);
    assert_eq!(m.header.num_readonly_signed_accounts, 1);
    assert_eq!(m.serialize().unwrap(), reference_bytes(&payer, &ixs, [1; 32]));
}

#[test]
fn long_memo_uses_multibyte_compact_length() {
    let payer = Pubkey([4; 32]);
    let vault = Pubkey([5; 32]);
    let memo = "x".repeat(250);
    let ixs = [system_transfer(&payer, &vault, 1), memo_instruction(&memo)];
    let ours = compile_legacy_message(&payer, &ixs, [2; 32]).unwrap().serialize().unwrap();
    assert_eq!(ours, reference_bytes(&payer, &ixs, [2; 32]));
    let tail = &ours[ours.len() - 252..];
    assert_eq!(&tail[..2], &[0xfa, 0x01], "250 as compact-u16");
}

fn quote() -> thorchain_router::QuoteSwapResponse {
    synthetic_sol_xmr_quote(NOW + 900, XMR_ADDR, SOL_USER, 7_000_000, 50)
}

fn req() -> SolInboundRequest {
    let mut r = SolInboundRequest::new(SOL_USER, 100_000_000, BLOCKHASH);
    r.expected_destination = Some(XMR_ADDR.into());
    r
}

#[test]
fn builds_unsigned_sol_inbound_from_fresh_vault() {
    let tx = build_sol_inbound_tx(&req(), &quote(), &sol_inbound(), NOW).unwrap();
    assert_eq!(tx.vault, SOL_VAULT);
    assert_eq!(tx.lamports, 1_000_000_000);
    assert_eq!(tx.memo, quote().memo.unwrap());
    // Reference serialization from solana-message.
    let payer = Pubkey::from_base58(SOL_USER).unwrap();
    let vault = Pubkey::from_base58(SOL_VAULT).unwrap();
    let bh: [u8; 32] = bs58::decode(BLOCKHASH).into_vec().unwrap().try_into().unwrap();
    let expect = reference_bytes(&payer, &[system_transfer(&payer, &vault, 1_000_000_000), memo_instruction(&tx.memo)], bh);
    assert_eq!(tx.message, expect);
    assert_eq!(base64_decode(&tx.message_base64).unwrap(), expect);
    let raw_tx = base64_decode(&tx.transaction_base64).unwrap();
    assert_eq!(raw_tx[0], 1);
    assert_eq!(&raw_tx[65..], expect.as_slice());
    // Exactly one System transfer (Bifrost rejects >1).
    let sys = Pubkey::from_base58(SYSTEM_PROGRAM_ID).unwrap();
    let m = compile_legacy_message(&payer, &[system_transfer(&payer, &vault, 1), memo_instruction("m")], bh).unwrap();
    let sys_idx = m.account_keys.iter().position(|k| *k == sys).unwrap() as u8;
    assert_eq!(m.instructions.iter().filter(|i| i.program_id_index == sys_idx).count(), 1);

    // Compute budget variant also matches the reference.
    let mut r = req();
    r.compute_unit_price_micro_lamports = Some(25_000);
    r.compute_unit_limit = Some(30_000);
    let tx2 = build_sol_inbound_tx(&r, &quote(), &sol_inbound(), NOW).unwrap();
    let expect2 = reference_bytes(
        &payer,
        &[set_compute_unit_limit(30_000), set_compute_unit_price(25_000), system_transfer(&payer, &vault, 1_000_000_000), memo_instruction(&tx.memo)],
        bh,
    );
    assert_eq!(tx2.message, expect2);
}

#[test]
fn rejects_stale_vault_expired_quote_dust_and_bad_memo() {
    let ib = sol_inbound();
    // Vault rotated since the quote.
    let mut q = quote();
    q.inbound_address = Some("9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin".into());
    assert!(matches!(build_sol_inbound_tx(&req(), &q, &ib, NOW), Err(Error::QuoteMismatch(_))));
    // Expired / within margin.
    assert!(matches!(build_sol_inbound_tx(&req(), &quote(), &ib, NOW + 900), Err(Error::QuoteExpired { .. })));
    assert!(matches!(build_sol_inbound_tx(&req(), &quote(), &ib, NOW + 841), Err(Error::QuoteExpired { .. })));
    assert!(build_sol_inbound_tx(&req(), &quote(), &ib, NOW + 839).is_ok());
    // Dust (inbound dust_threshold = 100_000 1e8 = 0.001 SOL).
    let mut r = req();
    r.enforce_recommended_min = false;
    r.amount_1e8 = 99_999;
    assert_eq!(build_sol_inbound_tx(&r, &quote(), &ib, NOW), Err(Error::BelowDust { amount_1e8: 99_999, dust_1e8: 100_000 }));
    r.amount_1e8 = 100_000;
    assert_eq!(build_sol_inbound_tx(&r, &quote(), &ib, NOW).unwrap().lamports, 1_000_000);
    // Recommended minimum (fixture: 4_646_085).
    let mut r = req();
    r.amount_1e8 = 4_646_084;
    assert!(matches!(build_sol_inbound_tx(&r, &quote(), &ib, NOW), Err(Error::BelowRecommendedMin { .. })));
    // Memo swapping to the wrong asset / destination, missing, too long, control chars.
    let mut q = quote();
    q.memo = Some("=:b:bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh".to_string());
    assert!(matches!(build_sol_inbound_tx(&req(), &q, &ib, NOW), Err(Error::QuoteMismatch(_))));
    let mut q = quote();
    q.memo = Some(format!("=:m:{XMR_ADDR}x/{SOL_USER}"));
    assert!(matches!(build_sol_inbound_tx(&req(), &q, &ib, NOW), Err(Error::QuoteMismatch(_))));
    let mut q = quote();
    q.memo = None;
    assert!(build_sol_inbound_tx(&req(), &q, &ib, NOW).is_err());
    let mut q = quote();
    q.memo = Some(format!("=:m:{XMR_ADDR}:{}", "1".repeat(200)));
    assert!(matches!(build_sol_inbound_tx(&req(), &q, &ib, NOW), Err(Error::InvalidMemo(_))));
    let mut q = quote();
    q.memo = Some(format!("=:m:{XMR_ADDR}\n"));
    assert!(matches!(build_sol_inbound_tx(&req(), &q, &ib, NOW), Err(Error::InvalidMemo(_))));
    // Halted inbound.
    let mut h = ib.clone();
    h.halted = true;
    assert!(matches!(build_sol_inbound_tx(&req(), &quote(), &h, NOW), Err(Error::ChainUnavailable { .. })));
    // Bad blockhash / payer.
    let mut r = req();
    r.recent_blockhash = "nope".into();
    assert!(build_sol_inbound_tx(&r, &quote(), &ib, NOW).is_err());
    let mut r = req();
    r.payer = SOL_VAULT.into();
    assert!(build_sol_inbound_tx(&r, &quote(), &ib, NOW).is_err());
    // Overflowing amount.
    let mut r = req();
    r.amount_1e8 = u128::from(u64::MAX);
    assert_eq!(build_sol_inbound_tx(&r, &quote(), &ib, NOW), Err(Error::Overflow));
}

#[test]
fn end_to_end_with_mocked_thornode() {
    let q = quote();
    let t = MockTransport::new()
        .route_json("/thorchain/inbound_addresses", INBOUND)
        .route_json("/thorchain/quote/swap", &serde_json::to_string(&q).unwrap());
    let c = client(t);
    let params = QuoteSwapParams {
        from_asset: "SOL.SOL".into(),
        to_asset: "XMR.XMR".into(),
        amount_1e8: 100_000_000,
        destination: Some(XMR_ADDR.into()),
        refund_address: Some(SOL_USER.into()),
        streaming_interval: Some(1),
        streaming_quantity: Some(0),
        ..Default::default()
    };
    let quote = c.quote_swap(&params).unwrap();
    thorchain_router::check_quote_response(&params, &quote, NOW, 60).unwrap();
    let inbound = c.fresh_inbound("SOL").unwrap();
    let tx = build_sol_inbound_tx(&req(), &quote, &inbound, NOW).unwrap();
    assert_eq!(tx.lamports, 1_000_000_000);
    // Only GETs were issued: nothing is broadcast.
    assert!(c.transport().requests().iter().all(|r| r.method == "GET"));
}
