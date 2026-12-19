//! LiteSVM wrapper around the deployed `xmr_ptlc.so` (SBPFv3) running under
//! the mainnet feature set.

use litesvm::LiteSVM;
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

pub const ESCROW_LEN: usize = 232;
pub const SYSTEM_PROGRAM: Address = Address::new_from_array([0u8; 32]);

pub fn program_so_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/deploy/xmr_ptlc.so")
}

/// Outcome of one transaction: compute units on success, or the custom error
/// code (`None` for a non-custom failure, with the error text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxOutcome {
    Ok { cu: u64 },
    Custom { code: u32, cu: u64 },
    Other(String),
}

impl TxOutcome {
    pub fn is_ok(&self) -> bool {
        matches!(self, TxOutcome::Ok { .. })
    }
    pub fn code(&self) -> Option<u32> {
        match self {
            TxOutcome::Custom { code, .. } => Some(*code),
            _ => None,
        }
    }
}

/// Decoded escrow account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscrowView {
    pub version: u8,
    pub state: u8,
    pub bump: u8,
    pub swap_id: [u8; 32],
    pub alice: [u8; 32],
    pub bob: [u8; 32],
    pub s_a_point: [u8; 32],
    pub s_b_point: [u8; 32],
    pub revealed_secret: [u8; 32],
    pub amount: u64,
    pub t1c: u64,
    pub t1r: u64,
    pub t2: u64,
    pub lamports: u64,
}

fn a32(d: &[u8], at: usize) -> [u8; 32] {
    d[at..at + 32].try_into().unwrap()
}
fn u64le(d: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(d[at..at + 8].try_into().unwrap())
}

impl EscrowView {
    pub fn decode(d: &[u8], lamports: u64) -> Self {
        assert_eq!(d.len(), ESCROW_LEN);
        EscrowView {
            version: d[0],
            state: d[1],
            bump: d[2],
            swap_id: a32(d, 8),
            alice: a32(d, 40),
            bob: a32(d, 72),
            s_a_point: a32(d, 104),
            s_b_point: a32(d, 136),
            revealed_secret: a32(d, 168),
            amount: u64le(d, 200),
            t1c: u64le(d, 208),
            t1r: u64le(d, 216),
            t2: u64le(d, 224),
            lamports,
        }
    }
}

pub struct InitArgs {
    pub swap_id: [u8; 32],
    pub alice: Address,
    pub s_a: [u8; 32],
    pub s_b: [u8; 32],
    pub amount: u64,
    pub t1c: u64,
    pub t1r: u64,
    pub t2: u64,
}

pub mod tag {
    pub const INIT_ESCROW: u8 = 0;
    pub const LOCK_CLAIM: u8 = 1;
    pub const FINALIZE_CLAIM: u8 = 2;
    pub const EXPIRE_CLAIM_LOCK: u8 = 3;
    pub const LOCK_CANCEL: u8 = 4;
    pub const EXECUTE_REFUND: u8 = 5;
    pub const SLASH_GRIEF: u8 = 6;
    pub const CLOSE_ESCROW: u8 = 7;
}

pub struct Chain {
    pub svm: LiteSVM,
    pub program_id: Address,
    /// Pays every transaction fee so party balances move only by protocol transfers.
    pub fee_payer: Keypair,
}

impl Chain {
    pub fn new() -> Self {
        let so = std::fs::read(program_so_path())
            .expect("target/deploy/xmr_ptlc.so missing: run `cargo build-sbf --arch v3` in programs/xmr-ptlc");
        let mut svm = LiteSVM::new().with_mainnet_features();
        let program_id = Address::new_from_array(*b"xmr-sol-ptlc/program-id/v1......");
        svm.add_program(program_id, &so).expect("load program");
        let fee_payer = Keypair::new();
        svm.airdrop(&fee_payer.pubkey(), 1_000_000_000_000).unwrap();
        Chain { svm, program_id, fee_payer }
    }

    pub fn so_len() -> usize {
        std::fs::metadata(program_so_path()).map(|m| m.len() as usize).unwrap_or(0)
    }

    /// Create (or overwrite) a plain system account with an exact balance.
    pub fn fund(&mut self, who: &Address, lamports: u64) {
        self.svm
            .set_account(*who, Account { lamports, data: vec![], owner: SYSTEM_PROGRAM, executable: false, rent_epoch: 0 })
            .unwrap();
    }

    pub fn lamports(&self, who: &Address) -> u64 {
        self.svm.get_account(who).map(|a| a.lamports).unwrap_or(0)
    }

    pub fn rent_exempt_escrow(&self) -> u64 {
        self.svm.minimum_balance_for_rent_exemption(ESCROW_LEN)
    }

    pub fn warp(&mut self, slot: u64) {
        self.svm.warp_to_slot(slot);
    }

    pub fn escrow_pda(&self, swap_id: &[u8; 32], bob: &Address) -> (Address, u8) {
        Address::find_program_address(&[b"ptlc", swap_id, bob.as_ref()], &self.program_id)
    }

    pub fn escrow(&self, pda: &Address) -> Option<EscrowView> {
        let acc = self.svm.get_account(pda)?;
        if acc.owner != self.program_id || acc.lamports == 0 {
            return None;
        }
        Some(EscrowView::decode(&acc.data, acc.lamports))
    }

    /// Send one instruction signed by `signers` (plus the fee payer).
    pub fn send(&mut self, ix: Instruction, signers: &[&Keypair]) -> TxOutcome {
        self.svm.expire_blockhash();
        let mut all: Vec<&Keypair> = vec![&self.fee_payer];
        all.extend_from_slice(signers);
        let tx = Transaction::new_signed_with_payer(
            &[ix],
            Some(&self.fee_payer.pubkey()),
            &all,
            self.svm.latest_blockhash(),
        );
        match self.svm.send_transaction(tx) {
            Ok(meta) => TxOutcome::Ok { cu: meta.compute_units_consumed },
            Err(f) => match f.err {
                TransactionError::InstructionError(
                    _,
                    solana_instruction::error::InstructionError::Custom(code),
                ) => TxOutcome::Custom { code, cu: f.meta.compute_units_consumed },
                other => TxOutcome::Other(format!("{other:?} logs={:?}", f.meta.logs)),
            },
        }
    }

    /// `init_escrow`. `bob` is the escrow's Bob (PDA seed); `signer` is who
    /// actually signs. If they differ, `bob` is passed unsigned (→ WrongSigner).
    pub fn init_ix(&self, bob: &Address, signer: &Address, a: &InitArgs) -> Instruction {
        let (pda, _) = self.escrow_pda(&a.swap_id, bob);
        let mut data = vec![tag::INIT_ESCROW];
        data.extend_from_slice(&a.swap_id);
        data.extend_from_slice(a.alice.as_ref());
        data.extend_from_slice(&a.s_a);
        data.extend_from_slice(&a.s_b);
        for v in [a.amount, a.t1c, a.t1r, a.t2] {
            data.extend_from_slice(&v.to_le_bytes());
        }
        let mut accounts = vec![
            AccountMeta::new(*bob, bob == signer),
            AccountMeta::new(pda, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
        ];
        if bob != signer {
            accounts.push(AccountMeta::new_readonly(*signer, true));
        }
        Instruction { program_id: self.program_id, accounts, data }
    }

    /// `lock_claim`: `[alice (signer), escrow (writable), bob (co-signer)]`.
    pub fn lock_claim_ix(&self, alice: &Address, escrow: &Address, cosigner: &Address) -> Instruction {
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new(*alice, true),
                AccountMeta::new(*escrow, false),
                AccountMeta::new_readonly(*cosigner, true),
            ],
            data: vec![tag::LOCK_CLAIM],
        }
    }

    /// Any non-init instruction: `[signer (writable, signer), escrow (writable)]`.
    pub fn op_ix(&self, tag: u8, signer: &Address, escrow: &Address, secret: Option<[u8; 32]>) -> Instruction {
        let mut data = vec![tag];
        if let Some(s) = secret {
            data.extend_from_slice(&s);
        }
        Instruction {
            program_id: self.program_id,
            accounts: vec![AccountMeta::new(*signer, true), AccountMeta::new(*escrow, false)],
            data,
        }
    }
}

impl Default for Chain {
    fn default() -> Self {
        Self::new()
    }
}
