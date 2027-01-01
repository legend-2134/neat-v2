//! Crash-Safe, Replica-Fenced Zcash Ironwood Worker FSM (`Mode A: SOL -> Shielded ZEC` +
//! `Mode B: SOL -> Shielded ZEC Ironwood -> CSPRNG Multi-Leg ZIP-320 TEX -> Fresh Exit EOAs -> SOL`).

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::planner::{
    plan_csprng_ironwood_exit_legs, PlannedZecExitLeg, ZecIngressRail, ZecRouteMode,
    MAX_DWELL_SECS, MIN_DWELL_SECS,
};
use crate::pq_crypto::{
    parse_user_recovery_pk, validate_zec_job_payload, HybridPqKeypair, PqEnvelopeContext,
    ZecJobPayload,
};
use crate::sapphire_queue::{XMR_STATUS_ABORTED_TO_ORIGIN, XMR_STATUS_COMPLETED};
use crate::wal::{build_verified_zec_wal_checkpoint, ZecIronwoodWalTranscript};

pub const ZEC_MIN_DEPOSIT_LAMPORTS: u64 = 100_000_000; // 0.10 SOL (~$6) minimum
pub const COARSE_FINALIZE_EPOCH_SECS: u64 = 7200; // 2-hour UTC epoch batching (eliminates Sapphire archive getJobStatus wave oracle)
pub const DEFAULT_LEASE_SECS: u64 = 7200; // 2 hours (matches Sapphire MAX_LEASE_SECS; eliminates renewLease timing heartbeats!)
pub const UNFUNDED_EXPIRY_SECS: u64 = 7200; // 2 hours (matches Solidity UNFUNDED_TTL_SECS; prevents reverted expiry ROSE burn!)

/// 3-stage CSPRNG pre-shield decoupling ranges (obliterates Nexus submitJob -> Solana shield +1..+23s alignment & submit-order leaks!)
pub const PRE_LEASE_JITTER_MIN_SECS: u64 = 20;
pub const PRE_LEASE_JITTER_MAX_SECS: u64 = 90;
pub const PRE_WAL_JITTER_MIN_SECS: u64 = 15;
pub const PRE_WAL_JITTER_MAX_SECS: u64 = 75;
pub const PRE_INGRESS_JITTER_MIN_SECS: u64 = 45;
pub const PRE_INGRESS_JITTER_MAX_SECS: u64 = 210;
pub const POISSON_FINALIZE_MIN_SECS: u64 = 1_500; // 25 min
pub const POISSON_FINALIZE_MAX_SECS: u64 = 3_600; // 60 min

/// Uniform CSPRNG jitter in `[min_secs, max_secs]` inclusive.
pub fn sample_csprng_jitter_secs(min_secs: u64, max_secs: u64) -> u64 {
    if max_secs <= min_secs {
        return min_secs;
    }
    let span = max_secs - min_secs + 1;
    let mut r = [0u8; 8];
    OsRng.fill_bytes(&mut r);
    min_secs + (u64::from_le_bytes(r) % span)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitLegExecState {
    pub leg_index: u8,
    pub amount_zats: u64,
    pub not_before_unix: u64,
    pub is_final_drain: bool,
    pub exit_eoa_sol_addr: String,
    #[serde(default)]
    pub refund_u1_addr: String,
    pub oneclick_out_t1: String,
    pub oneclick_out_tex1: String,
    pub zec_tex_hop1_txid: String,
    pub zec_tex_hop2_txid: String,
    pub omni_zec_received_zats: u64,
    pub sol_out_sig: String,
    #[serde(default)]
    pub refunded_once: bool,
    #[serde(default)]
    pub refund_min_zats: u64,
    /// CSPRNG dwell gate (`now + 60..=900s`) between 1Click arrival on `exit_eoa` and Helius shield tx.
    #[serde(default)]
    pub helius_shield_not_before_unix: u64,
    /// Persisted in-flight Helius deposit tx signature (prevents competing 2-tx race on congestion timeout).
    #[serde(default)]
    pub helius_pending_sig: String,
    #[serde(default)]
    pub helius_pending_since_unix: u64,
    /// Attempt counter so congestion retry (`ClearPendingSig`) immediately escalates to 3-ix priority fees (fixes ZEC-P0-3!).
    #[serde(default)]
    pub helius_attempt_count: u8,
    pub completed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitLegSettleOutcome {
    Pending,
    ScheduleHeliusJitter(u64),
    PendingWithSig { sig: String, since_unix: u64 },
    ClearPendingSig,
    Settled { lamports: u64, sig: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ZecJobCursor {
    AwaitingDeposit,
    LeaseClaimed {
        lease_epoch: u64,
        deposit_lamports: u64,
        origin_solana_addr: String,
        deposit_unix: u64,
        /// CSPRNG pre-WAL jitter gate decoupling `claimLease` from `checkpointTranscript` on Nexus.
        #[serde(default)]
        wal_not_before_unix: u64,
    },
    /// Per-job Ironwood wallet created & PQ WAL checkpointed ONCE on Sapphire BEFORE moving funds.
    /// Splitting this from `IngressDispatched` eliminates Sapphire retry WAL `-34,200 gas` leaks
    /// AND allows Phase B parallel shuffled Solana/Jupiter/1Click execution decoupled from WAL order!
    WalletCheckpointed {
        lease_epoch: u64,
        origin_solana_addr: String,
        deposit_lamports: u64,
        per_job_u1_addr: String,
        wallet_birthday: u64,
        wal_state_hash: [u8; 32],
        /// CSPRNG pre-shield jitter gate decoupling Sapphire submits/WALs from Solana shield txs.
        #[serde(default)]
        ingress_not_before_unix: u64,
    },
    /// Solana fee-split + Jupiter + 1Click ingress dispatched into Ironwood!
    IngressDispatched {
        lease_epoch: u64,
        origin_solana_addr: String,
        deposit_lamports: u64,
        fee_split_sig: String,
        rail: ZecIngressRail,
        oneclick_in_deposit: String,
        per_job_u1_addr: String,
        wallet_birthday: u64,
        wal_state_hash: [u8; 32],
    },
    /// Mode B: Ironwood shielded note confirmed & spendable; CSPRNG exit legs planned & dwelling!
    IronwoodDwellingAndExiting {
        lease_epoch: u64,
        origin_solana_addr: String,
        per_job_u1_addr: String,
        wallet_birthday: u64,
        confirmed_ironwood_zats: u64,
        wal_state_hash: [u8; 32],
        legs: Vec<ExitLegExecState>,
    },
    PendingFinalize {
        lease_epoch: u64,
        final_status: u8,
        completed_epoch: u64,
    },
}

impl ZecJobCursor {
    pub fn lease_epoch(&self) -> Option<u64> {
        match self {
            Self::AwaitingDeposit => None,
            Self::LeaseClaimed { lease_epoch, .. }
            | Self::WalletCheckpointed { lease_epoch, .. }
            | Self::IngressDispatched { lease_epoch, .. }
            | Self::IronwoodDwellingAndExiting { lease_epoch, .. }
            | Self::PendingFinalize { lease_epoch, .. } => Some(*lease_epoch),
        }
    }

    pub fn with_updated_lease_epoch(self, new_epoch: u64) -> Self {
        match self {
            Self::AwaitingDeposit => Self::AwaitingDeposit,
            Self::LeaseClaimed {
                deposit_lamports,
                origin_solana_addr,
                deposit_unix,
                wal_not_before_unix,
                ..
            } => Self::LeaseClaimed {
                lease_epoch: new_epoch,
                deposit_lamports,
                origin_solana_addr,
                deposit_unix,
                wal_not_before_unix,
            },
            Self::WalletCheckpointed {
                origin_solana_addr,
                deposit_lamports,
                per_job_u1_addr,
                wallet_birthday,
                wal_state_hash,
                ingress_not_before_unix,
                ..
            } => Self::WalletCheckpointed {
                lease_epoch: new_epoch,
                origin_solana_addr,
                deposit_lamports,
                per_job_u1_addr,
                wallet_birthday,
                wal_state_hash,
                ingress_not_before_unix,
            },
            Self::IngressDispatched {
                origin_solana_addr,
                deposit_lamports,
                fee_split_sig,
                rail,
                oneclick_in_deposit,
                per_job_u1_addr,
                wallet_birthday,
                wal_state_hash,
                ..
            } => Self::IngressDispatched {
                lease_epoch: new_epoch,
                origin_solana_addr,
                deposit_lamports,
                fee_split_sig,
                rail,
                oneclick_in_deposit,
                per_job_u1_addr,
                wallet_birthday,
                wal_state_hash,
            },
            Self::IronwoodDwellingAndExiting {
                origin_solana_addr,
                per_job_u1_addr,
                wallet_birthday,
                confirmed_ironwood_zats,
                wal_state_hash,
                legs,
                ..
            } => Self::IronwoodDwellingAndExiting {
                lease_epoch: new_epoch,
                origin_solana_addr,
                per_job_u1_addr,
                wallet_birthday,
                confirmed_ironwood_zats,
                wal_state_hash,
                legs,
            },
            Self::PendingFinalize {
                final_status,
                completed_epoch,
                ..
            } => Self::PendingFinalize {
                lease_epoch: new_epoch,
                final_status,
                completed_epoch,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZecStepOutcome {
    WaitingForDeposit,
    WaitingForIngressJitter,
    WaitingForIngressConfirmation,
    WaitingForIronwoodSpendable,
    WaitingForExitLegDwellOrBridge {
        completed_legs: usize,
        total_legs: usize,
    },
    Progressed {
        next_cursor: ZecJobCursor,
    },
    ReadyToFinalize {
        lease_epoch: u64,
        final_status: u8,
    },
}

/// Coarse 15-minute UTC epoch finalizer (eliminates per-job finalization timing correlation).
#[derive(Debug, Default, Clone)]
pub struct CoarseFinalizeBatcher {
    entries: BTreeMap<[u8; 32], (u64, u8, u64)>, // job_id -> (lease_epoch, final_status, ready_epoch)
}

impl CoarseFinalizeBatcher {
    pub fn push(&mut self, job_id: [u8; 32], lease_epoch: u64, final_status: u8, now_unix: u64) {
        let completed_epoch = now_unix / COARSE_FINALIZE_EPOCH_SECS;
        self.entries
            .insert(job_id, (lease_epoch, final_status, completed_epoch));
    }

    pub fn push_with_epoch(
        &mut self,
        job_id: [u8; 32],
        lease_epoch: u64,
        final_status: u8,
        completed_epoch: u64,
    ) {
        self.entries
            .insert(job_id, (lease_epoch, final_status, completed_epoch));
    }

    pub fn update_epoch(&mut self, job_id: &[u8; 32], new_lease_epoch: u64) {
        if let Some(entry) = self.entries.get_mut(job_id) {
            entry.0 = new_lease_epoch;
        }
    }

    pub fn ready_batch(&self, now_unix: u64) -> Vec<([u8; 32], u64, u8)> {
        let cur_epoch = now_unix / COARSE_FINALIZE_EPOCH_SECS;
        self.entries
            .iter()
            .filter(|(_, &(_, _, ep))| cur_epoch > ep)
            .map(|(&id, &(le, st, _))| (id, le, st))
            .collect()
    }

    pub fn remove_many(&mut self, ids: &[[u8; 32]]) {
        for id in ids {
            self.entries.remove(id);
        }
    }
}

/// AEAD-sealed crash-recovery cursor store (`fsync` atomic replace, identical to `neat-xmr-rofl`).
pub struct SealedZecCursorStore {
    path: PathBuf,
    key: Zeroizing<[u8; 32]>,
}

const CURSOR_MAGIC: &[u8; 4] = b"NZC1";

impl SealedZecCursorStore {
    pub fn open(state_dir: &Path, key: [u8; 32]) -> Result<Self, &'static str> {
        fs::create_dir_all(state_dir).map_err(|_| "cursor_dir_err")?;
        Ok(Self {
            path: state_dir.join("zec_cursors.sealed"),
            key: Zeroizing::new(key),
        })
    }

    /// Fail-closed cursor store loader: returns empty map ONLY when no file exists yet;
    /// refuses silent overwrite on decrypt/parse corruption so in-flight jobs are never wiped!
    pub fn load(&self) -> Result<HashMap<[u8; 32], ZecJobCursor>, &'static str> {
        if !self.path.exists() {
            return Ok(HashMap::new());
        }
        let raw = fs::read(&self.path).map_err(|_| "cursor_read_err")?;
        if raw.len() < 4 + 12 + 16 || &raw[..4] != CURSOR_MAGIC {
            return Err("cursor_magic_invalid");
        }
        let cipher = Aes256Gcm::new_from_slice(&*self.key).map_err(|_| "cursor_key_err")?;
        let plain = cipher
            .decrypt(
                Nonce::from_slice(&raw[4..16]),
                Payload {
                    msg: &raw[16..],
                    aad: CURSOR_MAGIC,
                },
            )
            .map_err(|_| "cursor_decrypt_err")?;
        let str_map = serde_json::from_slice::<HashMap<String, ZecJobCursor>>(&plain)
            .map_err(|_| "cursor_json_err")?;
        let mut out = HashMap::with_capacity(str_map.len());
        for (k, v) in str_map {
            let b = hex::decode(k.trim_start_matches("0x")).map_err(|_| "cursor_job_id_hex_err")?;
            if b.len() != 32 {
                return Err("cursor_job_id_len_err");
            }
            let mut id = [0u8; 32];
            id.copy_from_slice(&b);
            out.insert(id, v);
        }
        Ok(out)
    }

    pub fn save(&self, map: &HashMap<[u8; 32], ZecJobCursor>) -> Result<(), &'static str> {
        let mut str_map = HashMap::with_capacity(map.len());
        for (k, v) in map {
            str_map.insert(hex::encode(k), v.clone());
        }
        let plain = serde_json::to_vec(&str_map).map_err(|_| "cursor_ser_err")?;
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let cipher = Aes256Gcm::new_from_slice(&*self.key).map_err(|_| "cursor_cipher_err")?;
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: CURSOR_MAGIC,
                },
            )
            .map_err(|_| "cursor_enc_err")?;
        let mut blob = Vec::with_capacity(4 + 12 + ct.len());
        blob.extend_from_slice(CURSOR_MAGIC);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ct);
        let tmp = self.path.with_extension("sealed.tmp");
        let mut f = File::create(&tmp).map_err(|_| "cursor_write_err")?;
        f.write_all(&blob).map_err(|_| "cursor_write_err")?;
        f.sync_all().map_err(|_| "cursor_fsync_err")?;
        drop(f);
        fs::rename(&tmp, &self.path).map_err(|_| "cursor_rename_err")?;
        Ok(())
    }
}

/// Deposit observation on Solana.
#[derive(Debug, Clone)]
pub struct SolanaIngressDeposit {
    pub lamports: u64,
    pub origin_solana_addr: String,
    pub compliance_passed: bool,
}

/// Trait abstracting Sapphire queue operations for unit testing + live ROFL execution.
pub trait ZecSapphireQueuePort {
    fn claim_lease(&mut self, job_id: &[u8; 32], expected_epoch: u64, duration_secs: u64) -> Result<u64, &'static str>;
    fn renew_lease(&mut self, job_id: &[u8; 32], active_epoch: u64, duration_secs: u64) -> Result<(), &'static str>;
    fn checkpoint_transcript(
        &mut self,
        job_id: &[u8; 32],
        lease_epoch: u64,
        state_hash: &[u8; 32],
        encrypted_transcript: &[u8],
    ) -> Result<(), &'static str>;
}

/// Trait abstracting Solana + Jupiter + 1Click + Per-Job Ironwood Wallet operations.
pub trait ZecExecutionPort {
    fn inspect_solana_deposit(&mut self, job_id: &[u8; 32]) -> Result<Option<SolanaIngressDeposit>, &'static str>;
    fn refund_solana_to_origin(&mut self, job_id: &[u8; 32], origin: &str, lamports: u64) -> Result<String, &'static str>;

    /// Creates/loads per-job isolated Zcash Ironwood wallet -> `(mnemonic_phrase, birthday_height, shielded_u1_addr)`.
    fn ensure_per_job_ironwood_wallet(
        &mut self,
        job_id: &[u8; 32],
        job_created_at: u64,
    ) -> Result<(String, u64, String), &'static str>;

    /// Generates a fresh, cryptographically unlinkable diversified Ironwood `u1` address inside the
    /// same per-job wallet for egress `refundTo` (NEVER reuses `ingress_u1_addr` — closes P0-1!).
    fn derive_diversified_refund_u1(
        &mut self,
        job_id: &[u8; 32],
        leg_index: u8,
        ingress_u1_addr: &str,
    ) -> Result<String, &'static str>;

    /// Executes 3-way `0.30%` SOL fee split + Hybrid (`Jupiter SOL->Omni-ZEC` + `1Click 1:1`) or Direct 1Click RFQ
    /// into `target_u1_addr`. Returns `(fee_split_sig, rail, oneclick_in_deposit_addr)`.
    fn execute_sol_ingress_to_ironwood(
        &mut self,
        job_id: &[u8; 32],
        deposit_lamports: u64,
        target_u1_addr: &str,
        min_zec_out_zats: u64,
    ) -> Result<(String, ZecIngressRail, String), &'static str>;

    /// Checks 1Click ingress status (`true` when `SUCCESS`, `Err("ingress_refunded")` if refunded).
    fn check_oneclick_ingress_complete(&mut self, deposit_addr: &str) -> Result<bool, &'static str>;

    /// Syncs per-job Ironwood wallet and returns `(confirmed_ironwood_zats, spendable_zats, approx_usd_per_zec)`.
    fn sync_per_job_ironwood_balance(&mut self, job_id: &[u8; 32]) -> Result<(u64, u64, f64), &'static str>;

    /// Derives fresh unlinked Solana exit EOA address for `(job_id, leg_index)`.
    fn derive_exit_eoa_address(&self, job_id: &[u8; 32], leg_index: u8) -> Result<String, &'static str>;

    /// Requests live 1Click 1:1 `Native ZEC -> Omni-ZEC SPL` quote for an exit leg (`recipient = exit_eoa_sol_addr`,
    /// `refundTo = per_job_u1_addr`). Returns `(t1_deposit_addr, tex1_deposit_addr)`.
    fn request_oneclick_egress_leg(
        &mut self,
        amount_zats: u64,
        exit_eoa_sol_addr: &str,
        refund_u1_addr: &str,
    ) -> Result<(String, String), &'static str>;

    /// Checks whether a single-use 1Click egress `t1` deposit address ALREADY received a deposit
    /// (prevents double-sending a leg if a prior `quicksend` broadcast timed out after hitting Zcash — closes P1-4!).
    fn check_oneclick_egress_already_deposited(&mut self, oneclick_out_t1: &str) -> Result<Option<String>, &'static str>;

    /// Broadcasts direct Orchard -> 1Click `t1` unshield via `zingolib-cli`.
    /// Returns `(hop1_txid, hop2_txid)`.
    fn broadcast_ironwood_tex_exit(
        &mut self,
        job_id: &[u8; 32],
        tex1_addr: &str,
        amount_zats: u64,
        is_final_drain: bool,
    ) -> Result<(String, String), &'static str>;

    /// Polls 1Click egress `t1` deposit. When `exit_to_helius_ring` is true, applies 60–900s CSPRNG
    /// exit-EOA jitter, verifies recipient Helius UserRecord PDA via 2-RPC quorum inside TDX, and
    /// sweeps Native SOL from `exit_eoa_sol_addr` into Helius Privacy Rings (`ring1Ga...`).
    fn settle_solana_exit_leg_if_arrived(
        &mut self,
        job_id: &[u8; 32],
        leg_index: u8,
        oneclick_out_t1: &str,
        dest_sol_addr: &str,
        exit_to_helius_ring: bool,
        now_unix: u64,
        helius_shield_not_before_unix: u64,
        helius_pending_sig: &str,
        helius_pending_since_unix: u64,
        helius_attempt_count: u8,
    ) -> Result<ExitLegSettleOutcome, &'static str>;

    /// Securely deletes per-job Zcash wallet directory after completion.
    fn wipe_per_job_ironwood_wallet(&mut self, job_id: &[u8; 32]);
}

pub struct ZecStepContext<'a> {
    pub pq_keypair: &'a HybridPqKeypair,
    pub now_unix: u64,
    pub job_created_at: u64,
    pub lease_duration_secs: u64,
    pub dwell_min_secs: u64,
    pub dwell_max_secs: u64,
    pub pre_wal_jitter_range: (u64, u64),
    pub pre_ingress_jitter_range: (u64, u64),
}

impl<'a> ZecStepContext<'a> {
    pub fn default_with(pq_keypair: &'a HybridPqKeypair, now_unix: u64) -> Self {
        Self {
            pq_keypair,
            now_unix,
            job_created_at: now_unix,
            lease_duration_secs: DEFAULT_LEASE_SECS,
            dwell_min_secs: MIN_DWELL_SECS,
            dwell_max_secs: MAX_DWELL_SECS,
            pre_wal_jitter_range: (PRE_WAL_JITTER_MIN_SECS, PRE_WAL_JITTER_MAX_SECS),
            pre_ingress_jitter_range: (PRE_INGRESS_JITTER_MIN_SECS, PRE_INGRESS_JITTER_MAX_SECS),
        }
    }
}

/// Advances one Zcash Ironwood job by exactly one atomic, crash-safe FSM transition.
pub fn advance_zec_job_step<Q: ZecSapphireQueuePort, E: ZecExecutionPort>(
    ctx: &ZecStepContext<'_>,
    job_id: [u8; 32],
    on_chain_lease_epoch: u64,
    sealed_payload: &[u8],
    cursor: &ZecJobCursor,
    sapphire: &mut Q,
    exec: &mut E,
    finalizer: &mut CoarseFinalizeBatcher,
) -> Result<ZecStepOutcome, &'static str> {
    let plain = ctx
        .pq_keypair
        .open_hybrid_pq(&job_id, sealed_payload, PqEnvelopeContext::Job)?;
    let job: ZecJobPayload = serde_json::from_slice(&plain).map_err(|_| "bad_job_json")?;
    validate_zec_job_payload(&job_id, &job)?;
    let user_recovery_pk = parse_user_recovery_pk(&job)?;

    match cursor.clone() {
        ZecJobCursor::AwaitingDeposit => {
            let Some(dep) = exec.inspect_solana_deposit(&job_id)? else {
                return Ok(ZecStepOutcome::WaitingForDeposit);
            };
            if dep.lamports < ZEC_MIN_DEPOSIT_LAMPORTS {
                return Ok(ZecStepOutcome::WaitingForDeposit);
            }
            let lease_epoch =
                sapphire.claim_lease(&job_id, on_chain_lease_epoch, ctx.lease_duration_secs)?;
            let quote_expired = job.quote_expires_unix > 0 && ctx.now_unix > job.quote_expires_unix;
            if !dep.compliance_passed || quote_expired {
                let _ = exec.refund_solana_to_origin(&job_id, &dep.origin_solana_addr, dep.lamports)?;
                finalizer.push(job_id, lease_epoch, XMR_STATUS_ABORTED_TO_ORIGIN, ctx.now_unix);
                return Ok(ZecStepOutcome::ReadyToFinalize {
                    lease_epoch,
                    final_status: XMR_STATUS_ABORTED_TO_ORIGIN,
                });
            }
            let raw_wal_nb = ctx.now_unix.saturating_add(sample_csprng_jitter_secs(
                ctx.pre_wal_jitter_range.0,
                ctx.pre_wal_jitter_range.1,
            ));
            let wal_not_before_unix = if job.quote_expires_unix > 0 {
                raw_wal_nb.min(job.quote_expires_unix.saturating_sub(90))
            } else {
                raw_wal_nb
            };
            Ok(ZecStepOutcome::Progressed {
                next_cursor: ZecJobCursor::LeaseClaimed {
                    lease_epoch,
                    deposit_lamports: dep.lamports,
                    origin_solana_addr: dep.origin_solana_addr,
                    deposit_unix: ctx.now_unix,
                    wal_not_before_unix,
                },
            })
        }

        ZecJobCursor::LeaseClaimed {
            lease_epoch,
            deposit_lamports,
            origin_solana_addr,
            wal_not_before_unix,
            ..
        } => {
            if ctx.now_unix < wal_not_before_unix {
                return Ok(ZecStepOutcome::WaitingForIngressJitter);
            }
            let (target_u1, wallet_birthday, wal_state_hash) = match job.mode {
                ZecRouteMode::SolToZec => {
                    let u1 = job
                        .dest_zec_u1_address
                        .clone()
                        .ok_or("missing_dest_zec_u1_address")?;
                    (u1, 0u64, [0u8; 32])
                }
                ZecRouteMode::SolZecSol => {
                    let (mnemonic, bday, u1) =
                        exec.ensure_per_job_ironwood_wallet(&job_id, ctx.job_created_at)?;
                    // Checkpoint self-custodial PQ WAL strictly ONCE BEFORE bridging funds!
                    let wal = ZecIronwoodWalTranscript {
                        schema: "neat_zec_ironwood_wal_v1".to_string(),
                        job_id: format!("0x{}", hex::encode(job_id)),
                        lease_epoch,
                        per_job_zec_mnemonic: mnemonic,
                        wallet_birthday: bday,
                        per_job_u1_address: u1.clone(),
                        ingress_rail: "pending".to_string(),
                        ingress_jup_sig: String::new(),
                        ingress_oneclick_deposit: String::new(),
                        ingress_zec_txid: String::new(),
                        confirmed_ironwood_zats: 0,
                        planned_exit_legs: Vec::new(),
                        completed_leg_indices: Vec::new(),
                    };
                    let (h, ct) = build_verified_zec_wal_checkpoint(&job_id, &user_recovery_pk, &wal)?;
                    sapphire.checkpoint_transcript(&job_id, lease_epoch, &h, &ct)?;
                    (u1, bday, h)
                }
            };
            let raw_ing_nb = ctx.now_unix.saturating_add(sample_csprng_jitter_secs(
                ctx.pre_ingress_jitter_range.0,
                ctx.pre_ingress_jitter_range.1,
            ));
            let ingress_not_before_unix = if job.quote_expires_unix > 0 {
                raw_ing_nb.min(job.quote_expires_unix.saturating_sub(30))
            } else {
                raw_ing_nb
            };
            // Persist `WalletCheckpointed` BEFORE Solana/Jupiter/1Click execution so:
            // 1. Retrying Solana/1Click NEVER re-writes `checkpointTranscript` (-34,200 gas leak closed!).
            // 2. Phase B waits past `ingress_not_before_unix` (45..210s CSPRNG) & shuffles concurrently,
            //    obliterating the Nexus `submitJob` <-> Solana shield `+1..+23s` timing alignment!
            Ok(ZecStepOutcome::Progressed {
                next_cursor: ZecJobCursor::WalletCheckpointed {
                    lease_epoch,
                    origin_solana_addr,
                    deposit_lamports,
                    per_job_u1_addr: target_u1,
                    wallet_birthday,
                    wal_state_hash,
                    ingress_not_before_unix,
                },
            })
        }

        ZecJobCursor::WalletCheckpointed {
            lease_epoch,
            origin_solana_addr,
            deposit_lamports,
            per_job_u1_addr,
            wallet_birthday,
            wal_state_hash,
            ingress_not_before_unix,
        } => {
            if ctx.now_unix < ingress_not_before_unix {
                return Ok(ZecStepOutcome::WaitingForIngressJitter);
            }
            let (fee_split_sig, rail, oneclick_in_deposit) = match exec.execute_sol_ingress_to_ironwood(
                &job_id,
                deposit_lamports,
                &per_job_u1_addr,
                job.min_zec_out_zats,
            ) {
                Ok(v) => v,
                Err("slippage_floor_exceeded")
                    if job.quote_expires_unix > 0 && ctx.now_unix > job.quote_expires_unix =>
                {
                    // Sustained slippage failure past quote expiry: refund SOL cleanly instead of wedging (ZEC-P2-4!)
                    if !origin_solana_addr.is_empty()
                        && exec
                            .refund_solana_to_origin(&job_id, &origin_solana_addr, deposit_lamports)
                            .is_ok()
                    {
                        finalizer.push(
                            job_id,
                            lease_epoch,
                            XMR_STATUS_ABORTED_TO_ORIGIN,
                            ctx.now_unix,
                        );
                        return Ok(ZecStepOutcome::ReadyToFinalize {
                            lease_epoch,
                            final_status: XMR_STATUS_ABORTED_TO_ORIGIN,
                        });
                    }
                    return Err("slippage_floor_exceeded");
                }
                Err(e) => return Err(e),
            };
            Ok(ZecStepOutcome::Progressed {
                next_cursor: ZecJobCursor::IngressDispatched {
                    lease_epoch,
                    origin_solana_addr,
                    deposit_lamports,
                    fee_split_sig,
                    rail,
                    oneclick_in_deposit,
                    per_job_u1_addr,
                    wallet_birthday,
                    wal_state_hash,
                },
            })
        }

        ZecJobCursor::IngressDispatched {
            lease_epoch,
            origin_solana_addr,
            deposit_lamports,
            oneclick_in_deposit,
            per_job_u1_addr,
            wallet_birthday,
            wal_state_hash,
            ..
        } => {
            let done = match exec.check_oneclick_ingress_complete(&oneclick_in_deposit) {
                Ok(v) => v,
                Err("oneclick_ingress_failed_or_refunded") => {
                    // Sweep refunded SOL from ingress_addr back to origin_solana_addr and abort cleanly (fixes P0-4!).
                    if !origin_solana_addr.is_empty()
                        && exec
                            .refund_solana_to_origin(&job_id, &origin_solana_addr, deposit_lamports)
                            .is_ok()
                    {
                        finalizer.push(
                            job_id,
                            lease_epoch,
                            XMR_STATUS_ABORTED_TO_ORIGIN,
                            ctx.now_unix,
                        );
                        return Ok(ZecStepOutcome::ReadyToFinalize {
                            lease_epoch,
                            final_status: XMR_STATUS_ABORTED_TO_ORIGIN,
                        });
                    }
                    return Ok(ZecStepOutcome::WaitingForIngressConfirmation);
                }
                Err(e) => return Err(e),
            };
            if !done {
                return Ok(ZecStepOutcome::WaitingForIngressConfirmation);
            }
            match job.mode {
                ZecRouteMode::SolToZec => {
                    finalizer.push(job_id, lease_epoch, XMR_STATUS_COMPLETED, ctx.now_unix);
                    Ok(ZecStepOutcome::ReadyToFinalize {
                        lease_epoch,
                        final_status: XMR_STATUS_COMPLETED,
                    })
                }
                ZecRouteMode::SolZecSol => {
                    let (confirmed_zats, spendable_zats, usd_per_zec) =
                        exec.sync_per_job_ironwood_balance(&job_id)?;
                    if confirmed_zats == 0 || spendable_zats == 0 {
                        return Ok(ZecStepOutcome::WaitingForIronwoodSpendable);
                    }
                    let approx_usd = (spendable_zats as f64 / 1e8) * usd_per_zec.max(100.0);
                    // Allow up to 7 days (604,800s) staggered dwell for 100-wallet splits (Normal 30-40m or Longer 60-90m!)
                    let extra_dwell = job.min_dwell_delay_secs.min(604_800);
                    let is_helius = job.exit_to_helius_ring || job.helius_ring_owner_hash_hex.is_some();
                    // Hardened v4.6.0: Unlink + Shield enforces >= 1h..3h Ironwood dwell floor AND
                    // >= 2 staggered legs whenever >= $18 (unless caller explicitly requested max_exit_legs == 1),
                    // defeating narrow-window timing & single-leg amount correlation on low-volume ring1GaL!
                    let eff_dwell_min = if is_helius {
                        ctx.dwell_min_secs.max(3_600).saturating_add(extra_dwell)
                    } else {
                        ctx.dwell_min_secs.saturating_add(extra_dwell)
                    };
                    let eff_dwell_max = if is_helius {
                        ctx.dwell_max_secs.max(10_800).saturating_add(extra_dwell)
                    } else {
                        ctx.dwell_max_secs.saturating_add(extra_dwell)
                    };
                    let eff_usd = if is_helius && approx_usd >= 18.0 {
                        approx_usd.max(25.0)
                    } else {
                        approx_usd
                    };
                    let planned: Vec<PlannedZecExitLeg> = plan_csprng_ironwood_exit_legs(
                        spendable_zats,
                        eff_usd,
                        ctx.now_unix,
                        eff_dwell_min,
                        eff_dwell_max,
                        job.max_exit_legs,
                    )?;
                    let mut legs = Vec::with_capacity(planned.len());
                    for pl in planned {
                        let eoa = exec.derive_exit_eoa_address(&job_id, pl.leg_index)?;
                        legs.push(ExitLegExecState {
                            leg_index: pl.leg_index,
                            amount_zats: pl.amount_zats,
                            not_before_unix: pl.not_before_unix,
                            is_final_drain: pl.is_final_drain,
                            exit_eoa_sol_addr: eoa,
                            refund_u1_addr: String::new(),
                            oneclick_out_t1: String::new(),
                            oneclick_out_tex1: String::new(),
                            zec_tex_hop1_txid: String::new(),
                            zec_tex_hop2_txid: String::new(),
                            omni_zec_received_zats: 0,
                            sol_out_sig: String::new(),
                            refunded_once: false,
                            refund_min_zats: 0,
                            helius_shield_not_before_unix: 0,
                            helius_pending_sig: String::new(),
                            helius_pending_since_unix: 0,
                            helius_attempt_count: 0,
                            completed: false,
                        });
                    }
                    Ok(ZecStepOutcome::Progressed {
                        next_cursor: ZecJobCursor::IronwoodDwellingAndExiting {
                            lease_epoch,
                            origin_solana_addr,
                            per_job_u1_addr,
                            wallet_birthday,
                            confirmed_ironwood_zats: confirmed_zats,
                            wal_state_hash,
                            legs,
                        },
                    })
                }
            }
        }

        ZecJobCursor::IronwoodDwellingAndExiting {
            lease_epoch,
            origin_solana_addr,
            per_job_u1_addr,
            wallet_birthday,
            confirmed_ironwood_zats,
            wal_state_hash,
            mut legs,
        } => {
            let dest_sol = job
                .dest_sol_address
                .as_deref()
                .ok_or("missing_dest_sol_address")?;
            let exit_to_helius_ring = job.exit_to_helius_ring || job.helius_ring_owner_hash_hex.is_some();
            let mut progressed = false;

            let incomplete_count = legs.iter().filter(|l| !l.completed).count();
            let any_leg_refunded = legs.iter().any(|l| l.refunded_once);
            let total_incomplete_zats: u64 = legs
                .iter()
                .filter(|l| !l.completed)
                .map(|l| l.amount_zats)
                .fold(0u64, |acc, x| acc.saturating_add(x));

            // Process legs strictly in order so Ironwood change notes never collide between legs
            for leg in &mut legs {
                if leg.completed {
                    continue;
                }
                if ctx.now_unix < leg.not_before_unix {
                    break;
                }
                // Step 1: Derive a FRESH unlinkable diversified Ironwood `u1` address for `refundTo`
                //         (NEVER reuse `per_job_u1_addr` — closes P0-1 1Click recipient==refundTo leak!)
                //         then request 1Click Direct Native SOL egress quote.
                if leg.oneclick_out_t1.is_empty() {
                    // Multi-leg refund safety (ZEC-P1-6): require spendable to cover ALL incomplete legs
                    // minus refund fee slack so leg[0] never steals leg[1..N]'s ZEC before its refund confirms!
                    // Also allow clamping the final leg whenever ANY prior leg experienced a refund.
                    if leg.refunded_once || (any_leg_refunded && incomplete_count == 1) {
                        let (_, spendable, _) = exec.sync_per_job_ironwood_balance(&job_id)?;
                        let reserve = crate::planner::ZEC_ZIP317_TEX_RESERVE_ZATS_PER_LEG;
                        if leg.refunded_once {
                            let min_expected = if incomplete_count > 1 {
                                total_incomplete_zats
                                    .saturating_sub(100_000)
                                    .saturating_add((incomplete_count as u64).saturating_mul(reserve))
                            } else {
                                leg.refund_min_zats.saturating_add(reserve)
                            };
                            if spendable < min_expected {
                                // Refund note hasn't confirmed into spendable balance yet — wait cleanly!
                                break;
                            }
                        }
                        if incomplete_count == 1 {
                            let max_sendable = spendable.saturating_sub(reserve);
                            if max_sendable > 0 && max_sendable < leg.amount_zats {
                                leg.amount_zats = max_sendable;
                            }
                        }
                    }
                    if leg.refund_u1_addr.is_empty() {
                        let div_u1 = exec.derive_diversified_refund_u1(
                            &job_id,
                            leg.leg_index,
                            &per_job_u1_addr,
                        )?;
                        if div_u1 == per_job_u1_addr {
                            return Err("diversified_refund_u1_reused_ingress");
                        }
                        leg.refund_u1_addr = div_u1;
                    }
                    // For Unlink + Shield (`exit_to_helius_ring`), 1Click delivers Native SOL
                    // to our fresh per-leg TDX `exit_eoa_sol_addr`, which then executes the proofless
                    // Helius Privacy Ring deposit into `dest_sol`'s shielded balance after CSPRNG jitter.
                    let egress_recipient = if exit_to_helius_ring {
                        leg.exit_eoa_sol_addr.as_str()
                    } else {
                        dest_sol
                    };
                    let (t1, tex1) = exec.request_oneclick_egress_leg(
                        leg.amount_zats,
                        egress_recipient,
                        &leg.refund_u1_addr,
                    )?;
                    leg.oneclick_out_t1 = t1;
                    leg.oneclick_out_tex1 = tex1;
                    progressed = true;
                    break;
                }
                // Step 2: Broadcast direct Orchard -> 1Click `t1` unshield (no 2-hop TEX fingerprint!)
                if leg.zec_tex_hop2_txid.is_empty() {
                    // Check 1Click status BEFORE broadcasting so a timed-out `quicksend` that actually
                    // landed on Zcash can NEVER double-send to the same single-use `t1` (closes Claude P1-4!).
                    // If the unused quote expired/failed before broadcast, clear and re-quote cleanly!
                    match exec.check_oneclick_egress_already_deposited(&leg.oneclick_out_t1) {
                        Ok(Some(existing_txid)) => {
                            leg.zec_tex_hop1_txid = existing_txid.clone();
                            leg.zec_tex_hop2_txid = existing_txid;
                            progressed = true;
                            break;
                        }
                        Ok(None) => {}
                        Err("oneclick_egress_quote_expired") => {
                            leg.refund_u1_addr.clear();
                            leg.oneclick_out_t1.clear();
                            leg.oneclick_out_tex1.clear();
                            progressed = true;
                            break;
                        }
                        Err(e) => return Err(e),
                    }
                    // Ensure previous leg change note + ZIP-317 fee reserve is spendable before sending next leg
                    let (_, spendable, _) = exec.sync_per_job_ironwood_balance(&job_id)?;
                    let min_leg_spendable = leg
                        .amount_zats
                        .saturating_add(crate::planner::ZEC_ZIP317_TEX_RESERVE_ZATS_PER_LEG);
                    if !leg.is_final_drain && spendable < min_leg_spendable {
                        break;
                    }
                    if spendable == 0 {
                        break;
                    }
                    let (h1, h2) = exec.broadcast_ironwood_tex_exit(
                        &job_id,
                        &leg.oneclick_out_tex1,
                        leg.amount_zats,
                        leg.is_final_drain,
                    )?;
                    leg.zec_tex_hop1_txid = h1;
                    leg.zec_tex_hop2_txid = h2;
                    progressed = true;
                    break;
                }
                // Step 3: Poll 1Click SUCCESS Direct Native SOL payout (and shield to Helius Ring if requested)
                match exec.settle_solana_exit_leg_if_arrived(
                    &job_id,
                    leg.leg_index,
                    &leg.oneclick_out_t1,
                    dest_sol,
                    exit_to_helius_ring,
                    ctx.now_unix,
                    leg.helius_shield_not_before_unix,
                    &leg.helius_pending_sig,
                    leg.helius_pending_since_unix,
                    leg.helius_attempt_count,
                ) {
                    Ok(ExitLegSettleOutcome::Settled { lamports, sig }) => {
                        leg.omni_zec_received_zats = lamports;
                        leg.sol_out_sig = sig;
                        leg.helius_pending_sig.clear();
                        leg.helius_pending_since_unix = 0;
                        leg.completed = true;
                        progressed = true;
                        break;
                    }
                    Ok(ExitLegSettleOutcome::ScheduleHeliusJitter(not_before)) => {
                        leg.helius_shield_not_before_unix = not_before;
                        progressed = true;
                        break;
                    }
                    Ok(ExitLegSettleOutcome::PendingWithSig { sig, since_unix }) => {
                        leg.helius_pending_sig = sig;
                        leg.helius_pending_since_unix = since_unix;
                        progressed = true;
                        break;
                    }
                    Ok(ExitLegSettleOutcome::ClearPendingSig) => {
                        leg.helius_pending_sig.clear();
                        leg.helius_pending_since_unix = 0;
                        // Escalate next retry immediately to 3-ix ComputeBudget + live p75 priority fee (fixes ZEC-P0-3!)
                        leg.helius_attempt_count = leg.helius_attempt_count.saturating_add(1);
                        progressed = true;
                        break;
                    }
                    Ok(ExitLegSettleOutcome::Pending) => {}
                    Err("oneclick_egress_refunded") => {
                        // 1Click refunded ZEC back to our diversified `refund_u1_addr` inside the same
                        // per-job Ironwood wallet: record `refund_min_zats` without forcing ZEC_MIN_EXIT_LEG_ZATS
                        // so small refunded legs never deadlock (fixes ZEC-P1-6!).
                        leg.refund_min_zats = leg.amount_zats.saturating_sub(100_000).max(50_000);
                        leg.refund_u1_addr.clear();
                        leg.oneclick_out_t1.clear();
                        leg.oneclick_out_tex1.clear();
                        leg.zec_tex_hop1_txid.clear();
                        leg.zec_tex_hop2_txid.clear();
                        leg.helius_shield_not_before_unix = 0;
                        leg.helius_pending_sig.clear();
                        leg.helius_pending_since_unix = 0;
                        leg.helius_attempt_count = 0;
                        leg.refunded_once = true;
                        progressed = true;
                        break;
                    }
                    Err(e) => return Err(e),
                }
                // Wait for this leg's ZEC/Omni Bridge settlement before moving on
                break;
            }

            let completed_legs = legs.iter().filter(|l| l.completed).count();
            let total_legs = legs.len();

            if completed_legs == total_legs && total_legs > 0 {
                exec.wipe_per_job_ironwood_wallet(&job_id);
                finalizer.push(job_id, lease_epoch, XMR_STATUS_COMPLETED, ctx.now_unix);
                return Ok(ZecStepOutcome::ReadyToFinalize {
                    lease_epoch,
                    final_status: XMR_STATUS_COMPLETED,
                });
            }

            if progressed {
                Ok(ZecStepOutcome::Progressed {
                    next_cursor: ZecJobCursor::IronwoodDwellingAndExiting {
                        lease_epoch,
                        origin_solana_addr,
                        per_job_u1_addr,
                        wallet_birthday,
                        confirmed_ironwood_zats,
                        wal_state_hash,
                        legs,
                    },
                })
            } else {
                Ok(ZecStepOutcome::WaitingForExitLegDwellOrBridge {
                    completed_legs,
                    total_legs,
                })
            }
        }

        ZecJobCursor::PendingFinalize {
            lease_epoch,
            final_status,
            ..
        } => Ok(ZecStepOutcome::ReadyToFinalize {
            lease_epoch,
            final_status,
        }),
    }
}
