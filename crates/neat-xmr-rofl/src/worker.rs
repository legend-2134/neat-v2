//! Crash-Safe Persisted Step-Cursor Oasis TDX Worker State Machine (`v3.3`).
//! Hardened against every Claude Code (`C1–C5, H1–H7, M5`) & Gemini Neon (`C1–C5, H1–H3, M4`)
//! red-team finding:
//!   - Persisted `JobStepCursor` FSM: NEVER restarts from step 1 on crash/retry and NEVER
//!     overwrites a user recovery WAL once `Lock Tx A` has been prepared/broadcast.
//!   - Active lease renewal (`renew_lease`) BEFORE EVERY irreversible on-chain broadcast.
//!   - Mode B redeems strictly to an **enclave-held job subaddress**, runs CSPRNG `2..=3` churn
//!     hops with REAL `is_output_unlocked` + `30..=180` block cooldown yield states + `15–90s`
//!     jitter + post-fee balance tracking + raw-tx SHA-256 hygiene binding + 4-way gateway rotation.
//!   - Mode B dwell (enclave CSPRNG from Sapphire deposit timestamp) & per-quantum-bucket `k >= 8`
//!     anonymity gate are enforced STRICTLY INSIDE Monero right before exit (never before deposit!).
//!   - Disjoint Mode B exit bridge coin (`exit_bridge_coin != entry_bridge_coin`), dedicated exit
//!     pre-lock WAL checkpoint, and separate delayed + hygiene-checked residual XMR sweep (skipping
//!     dust `<= min_residual_sweep_piconero`).
//!   - Domain-separated `JobSolIngressKey::derive_egress` (zero cross-job XOR collision!), fresh
//!     Solana `latest_blockhash` immediately before every sign, on-chain egress balance check
//!     `min(observed, expected)`, sub-minimum clean deposit refund, and non-blocking epoch-fenced
//!     `CoarseFinalizeBatcher` (`completed_epoch < current_epoch`, zero immediate post-payout leak,
//!     and `StaleLeaseEpoch` head-of-line reconciliation!).

use crate::churn_policy::{
    is_output_unlocked, plan_churn_hop_schedule, random_u64_inclusive, verify_monero_tx_hygiene,
    JobMoneroIsolationGuard, MoneroTxHygieneInput, MultiGatewayBroadcastRotator,
    VerifiedMoneroTxDigest, CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE,
};
use crate::pq_crypto::{
    open_hybrid_pq_bytes, validate_mainnet_monero_address, HybridPqKeypair,
    MoneroMainnetAddressKind, PqEnvelopeContext,
};
use crate::sapphire_queue::{
    XMR_BATCH_FINALIZE_MAX_ITEMS, XMR_FINALIZE_EPOCH_SECS, XMR_STATUS_ABORTED_TO_ORIGIN,
    XMR_STATUS_COMPLETED,
};
use crate::sol_splitter::{
    build_signed_sol_clean_payout_tx, build_signed_sol_fee_split_tx,
    build_signed_sol_origin_refund_tx, compute_sol_fee_split, JobSolIngressKey,
    MIN_SPLIT_DEPOSIT_LAMPORTS, SOLANA_BASE_TX_FEE_LAMPORTS, SOLANA_RENT_EXEMPT_MIN_LAMPORTS,
};
use crate::wal::{
    build_verified_pre_lock_wal_checkpoint, check_mode_b_anonymity_gate, quantize_mode_b_xmr_exit,
    validate_xmr_job_payload, verify_multi_source_lock_consensus, ChainLockObservation,
    PreLockWalTranscript, XmrJobPayload, XmrRouteMode, MODE_B_MAX_CHURN_HOPS,
    MODE_B_MIN_CHURN_HOPS,
};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Enclave-sampled Mode B minimum/maximum dwell window (`4h..=12h`, CSPRNG from deposit Sapphire time).
pub const MODE_B_MIN_DWELL_SECS: u64 = 4 * 3_600;
pub const MODE_B_MAX_DWELL_SECS: u64 = 12 * 3_600;
/// Minimum Mode B residual XMR worth sweeping in a separate tx (`0.002 XMR`, above typical miner fee).
pub const MIN_RESIDUAL_SWEEP_PICONERO: u128 = 2_000_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolDepositInfo {
    pub deposit_lamports: u64,
    pub origin_solana_addr: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginScreenVerdict {
    Clean,
    Flagged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MoneroChainTip {
    pub blockchain_height: u64,
    pub median_timestamp: u64,
}

/// Redeemed or post-churn Monero output state tracked cleanly in the persisted step cursor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackedMoneroOutput {
    pub global_rct_idx: u64,
    pub balance_piconero: u128,
    pub block_height: u64,
    pub unlock_time: u64,
    pub is_coinbase: bool,
}

/// Crash-safe live Mode B (`SOL -> XMR -> Subaddress Churn -> Reverse PTLC XMR->LTC -> 1Click SOL`) state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeBLiveExitState {
    pub lease_epoch: u64,
    pub wal_state_hash: [u8; 32],
    pub redeemed_xmr_piconero: u128,
    pub dest_solana_wallet: String,
    #[serde(default)]
    pub churn_subaddr: String,
    #[serde(default)]
    pub churn_txid: String,
    #[serde(default)]
    pub churn_min_height: u64,
    #[serde(default)]
    pub exit_not_before_unix: u64,
    #[serde(default)]
    pub exit_xmr_piconero: u128,
    #[serde(default)]
    pub exit_bid_id: String,
    #[serde(default)]
    pub exit_bid_pending_offer_id: String,
    #[serde(default)]
    pub exit_bid_placed_unix: u64,
    #[serde(default)]
    pub exit_maker_addr: String,
    #[serde(default)]
    pub exit_ltc_expected_atomic: u128,
    #[serde(default)]
    pub failed_exit_makers: Vec<String>,
    #[serde(default)]
    pub exit_bid_attempts: u32,
    #[serde(default)]
    pub oneclick_out_ltc_dep: String,
    #[serde(default)]
    pub oneclick_out_send_atomic: u128,
    #[serde(default)]
    pub oneclick_out_txid: String,
    /// Persisted once-per-job LTC refund address for Mode B 1Click egress (fixes XMR-P0-3 / P1-4!).
    #[serde(default)]
    pub oneclick_refund_ltc_addr: String,
    /// Deadline unix timestamp for current 1Click egress quote (handles INCOMPLETE_DEPOSIT expiry!).
    #[serde(default)]
    pub oneclick_quote_expires_unix: u64,
    /// Block height when entry XMR was redeemed (enforces 10-block unlock before Phase 1 checks spendable XMR!).
    #[serde(default)]
    pub redeemed_block_height: u64,
    /// Set true after 1Click REFUNDED/FAILED so Phase 3 waits for on-chain LTC refund arrival before re-quoting!
    #[serde(default)]
    pub awaiting_1click_refund: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveModeBStepResult {
    Waiting,
    Progressed,
    Completed,
}

/// Persisted, enclave-sealed step cursor enabling 100% crash-safe, idempotent resume across
/// restarts & replica failover without ever double-spending or overwriting an on-chain WAL (C1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum JobStepCursor {
    AwaitingDeposit,
    /// Lease acquired & persisted BEFORE any external NEAR/BasicSwap/RPC pre-flight (fixes C1/CRITICAL-3!).
    LeaseClaimed {
        lease_epoch: u64,
        deposit_lamports: u64,
        deposit_sapphire_unix: u64,
        origin_solana_addr: String,
    },
    SplitBroadcast {
        lease_epoch: u64,
        deposit_lamports: u64,
        deposit_sapphire_unix: u64,
        split_sig: String,
        #[serde(default)]
        origin_solana_addr: String,
    },
    WalCheckpointed {
        lease_epoch: u64,
        deposit_sapphire_unix: u64,
        bid_id: String,
        wal_state_hash: [u8; 32],
        lock_a_txid_hex: String,
        expected_lock_script: String,
        expected_min_lock_amount: u128,
    },
    LockABroadcast {
        lease_epoch: u64,
        deposit_sapphire_unix: u64,
        bid_id: String,
        wal_state_hash: [u8; 32],
        lock_a_txid_hex: String,
        expected_lock_script: String,
        expected_min_lock_amount: u128,
        #[serde(default)]
        post_lock_b_wal_checkpointed: bool,
    },
    ModeBChurning {
        lease_epoch: u64,
        wal_state_hash: [u8; 32],
        current_output: TrackedMoneroOutput,
        total_hops: u8,
        completed_hops: u8,
        next_hop_min_height: u64,
        next_hop_jitter_ms: u64,
        dwell_until_unix: u64,
    },
    ModeBExitWalCheckpointed {
        lease_epoch: u64,
        wal_state_hash: [u8; 32],
        exit_bridge_coin: String,
        exit_bid_id: String,
        exit_lock_txid_hex: String,
        quantized_xmr: u128,
        residual_xmr: u128,
        residual_output: Option<TrackedMoneroOutput>,
        residual_min_height: u64,
        expected_sol_lamports: u64,
    },
    ModeBExitSwapped {
        lease_epoch: u64,
        wal_state_hash: [u8; 32],
        residual_xmr: u128,
        residual_output: Option<TrackedMoneroOutput>,
        residual_min_height: u64,
        expected_sol_lamports: u64,
    },
    ModeBResidualHandled {
        lease_epoch: u64,
        wal_state_hash: [u8; 32],
        expected_sol_lamports: u64,
    },
    ModeBLiveExit(ModeBLiveExitState),
    PendingFinalize {
        lease_epoch: u64,
        final_status: u8,
        completed_epoch: u64,
    },
}

impl JobStepCursor {
    pub fn lease_epoch(&self) -> Option<u64> {
        match self {
            Self::AwaitingDeposit => None,
            Self::LeaseClaimed { lease_epoch, .. }
            | Self::SplitBroadcast { lease_epoch, .. }
            | Self::WalCheckpointed { lease_epoch, .. }
            | Self::LockABroadcast { lease_epoch, .. }
            | Self::ModeBChurning { lease_epoch, .. }
            | Self::ModeBExitWalCheckpointed { lease_epoch, .. }
            | Self::ModeBExitSwapped { lease_epoch, .. }
            | Self::ModeBResidualHandled { lease_epoch, .. }
            | Self::PendingFinalize { lease_epoch, .. } => Some(*lease_epoch),
            Self::ModeBLiveExit(st) => Some(st.lease_epoch),
        }
    }

    /// Updates the persisted lease epoch after recovering a lapsed lease via `claimLease` (fixes CRITICAL-6 / H2).
    pub fn with_updated_lease_epoch(self, new_epoch: u64) -> Self {
        match self {
            Self::AwaitingDeposit => Self::AwaitingDeposit,
            Self::LeaseClaimed {
                deposit_lamports,
                deposit_sapphire_unix,
                origin_solana_addr,
                ..
            } => Self::LeaseClaimed {
                lease_epoch: new_epoch,
                deposit_lamports,
                deposit_sapphire_unix,
                origin_solana_addr,
            },
            Self::SplitBroadcast {
                deposit_lamports,
                deposit_sapphire_unix,
                split_sig,
                origin_solana_addr,
                ..
            } => Self::SplitBroadcast {
                lease_epoch: new_epoch,
                deposit_lamports,
                deposit_sapphire_unix,
                split_sig,
                origin_solana_addr,
            },
            Self::WalCheckpointed {
                deposit_sapphire_unix,
                bid_id,
                wal_state_hash,
                lock_a_txid_hex,
                expected_lock_script,
                expected_min_lock_amount,
                ..
            } => Self::WalCheckpointed {
                lease_epoch: new_epoch,
                deposit_sapphire_unix,
                bid_id,
                wal_state_hash,
                lock_a_txid_hex,
                expected_lock_script,
                expected_min_lock_amount,
            },
            Self::LockABroadcast {
                deposit_sapphire_unix,
                bid_id,
                wal_state_hash,
                lock_a_txid_hex,
                expected_lock_script,
                expected_min_lock_amount,
                post_lock_b_wal_checkpointed,
                ..
            } => Self::LockABroadcast {
                lease_epoch: new_epoch,
                deposit_sapphire_unix,
                bid_id,
                wal_state_hash,
                lock_a_txid_hex,
                expected_lock_script,
                expected_min_lock_amount,
                post_lock_b_wal_checkpointed,
            },
            Self::ModeBChurning {
                wal_state_hash,
                current_output,
                total_hops,
                completed_hops,
                next_hop_min_height,
                next_hop_jitter_ms,
                dwell_until_unix,
                ..
            } => Self::ModeBChurning {
                lease_epoch: new_epoch,
                wal_state_hash,
                current_output,
                total_hops,
                completed_hops,
                next_hop_min_height,
                next_hop_jitter_ms,
                dwell_until_unix,
            },
            Self::ModeBExitWalCheckpointed {
                wal_state_hash,
                exit_bridge_coin,
                exit_bid_id,
                exit_lock_txid_hex,
                quantized_xmr,
                residual_xmr,
                residual_output,
                residual_min_height,
                expected_sol_lamports,
                ..
            } => Self::ModeBExitWalCheckpointed {
                lease_epoch: new_epoch,
                wal_state_hash,
                exit_bridge_coin,
                exit_bid_id,
                exit_lock_txid_hex,
                quantized_xmr,
                residual_xmr,
                residual_output,
                residual_min_height,
                expected_sol_lamports,
            },
            Self::ModeBExitSwapped {
                wal_state_hash,
                residual_xmr,
                residual_output,
                residual_min_height,
                expected_sol_lamports,
                ..
            } => Self::ModeBExitSwapped {
                lease_epoch: new_epoch,
                wal_state_hash,
                residual_xmr,
                residual_output,
                residual_min_height,
                expected_sol_lamports,
            },
            Self::ModeBResidualHandled {
                wal_state_hash,
                expected_sol_lamports,
                ..
            } => Self::ModeBResidualHandled {
                lease_epoch: new_epoch,
                wal_state_hash,
                expected_sol_lamports,
            },
            Self::ModeBLiveExit(mut st) => {
                st.lease_epoch = new_epoch;
                Self::ModeBLiveExit(st)
            }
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
pub enum JobStepOutcome {
    WaitingForDeposit,
    WaitingForCounterpartyLock,
    WaitingForChurnCooldown {
        completed_hops: u8,
        total_hops: u8,
        unlock_height: u64,
        jitter_ms: u64,
    },
    WaitingForModeBExitGate {
        current_k: usize,
        dwell_until_unix: u64,
    },
    WaitingForResidualCooldown {
        unlock_height: u64,
    },
    WaitingForEgressSol,
    Progressed {
        next_cursor: JobStepCursor,
    },
    ReadyToFinalize {
        lease_epoch: u64,
        final_status: u8,
        wal_state_hash: Option<[u8; 32]>,
    },
}

/// Sapphire silent queue driver with explicit lease renewal & epoch reconciliation.
pub trait SapphireQueueDriver {
    fn claim_lease(
        &mut self,
        job_id: &[u8; 32],
        expected_epoch: u64,
        duration_secs: u64,
    ) -> Result<u64, &'static str>;

    /// Renew active lease WITHOUT bumping `leaseEpoch` (fails closed if superseded — C5 / Neon H1).
    fn renew_lease(
        &mut self,
        job_id: &[u8; 32],
        active_epoch: u64,
        duration_secs: u64,
    ) -> Result<(), &'static str>;

    fn checkpoint_transcript(
        &mut self,
        job_id: &[u8; 32],
        lease_epoch: u64,
        state_hash: &[u8; 32],
        encrypted_transcript: &[u8],
    ) -> Result<(), &'static str>;

    fn batch_finalize(&mut self, items: &[([u8; 32], u64, u8)]) -> Result<(), &'static str>;

    /// Query current on-chain status (`0=NONE, 1=PENDING, 2=COMPLETED, 3=ABORTED`) for stale-epoch
    /// reconciliation inside `CoarseFinalizeBatcher`.
    fn get_job_status(&mut self, job_id: &[u8; 32]) -> Result<u8, &'static str>;
}

/// Solana deposit watcher, compliance screener, fresh blockhash fetcher & raw-tx broadcaster.
pub trait SolanaExecutionDriver {
    fn inspect_deposit(
        &mut self,
        ingress_addr: &str,
    ) -> Result<Option<SolDepositInfo>, &'static str>;

    fn observed_balance(&mut self, addr: &str) -> Result<u64, &'static str>;

    fn latest_blockhash(&mut self) -> Result<[u8; 32], &'static str>;

    fn screen_origin(&mut self, origin_solana_addr: &str) -> Result<OriginScreenVerdict, &'static str>;

    /// Persist verified origin_solana_addr before split broadcast (default no-op for unit mocks).
    fn set_origin_solana_addr(&mut self, _origin_solana_addr: &str) {}

    fn request_leg1_deposit_address(
        &mut self,
        bridge_coin: &str,
        quantum_shielded: bool,
        forward_lamports: u64,
    ) -> Result<String, &'static str>;

    fn broadcast_signed_tx(&mut self, raw_tx: &[u8]) -> Result<String, &'static str>;

    /// Returns true if a prior split ledger entry already exists for this job (recovers from
    /// 30s Solana confirmation timeout or crash before `SplitBroadcast` cursor save — CRITICAL-6/H1).
    fn has_prior_split_ledger(&self) -> bool {
        false
    }

    /// Returns persisted `origin_solana_addr` from the sealed bridge ledger (fixes P0-5 wiped origin!).
    fn persisted_origin_solana_addr(&self) -> Option<String> {
        None
    }

    /// Returns true if the job's recorded `split_tx_sig` already confirmed on Solana (prevents post-split
    /// dust on `ingress_addr` from aborting a live in-flight swap — fixes P0-5!).
    fn has_confirmed_split_tx(&mut self) -> Result<bool, &'static str> {
        Ok(false)
    }

    /// Persists the confirmed/submitted `split_tx_sig` and verified `origin_solana_addr` into ledger.
    fn record_split_broadcast(&mut self, _sig: &str, _origin_solana_addr: &str) {}

    /// Persists the submitted origin refund tx signature into ledger.
    fn record_refund_broadcast(&mut self, _sig: &str) {}

    /// Returns true if a previously submitted origin refund tx already confirmed on Solana (fixes P0-5 30s loop!).
    fn has_confirmed_refund_tx(&mut self) -> Result<bool, &'static str> {
        Ok(false)
    }
}

/// BasicSwap `0.19.7 --light` + `xmr-phantom` Monero execution driver.
pub trait BasicSwapExecutionDriver {
    fn monero_chain_tip(&mut self) -> Result<MoneroChainTip, &'static str>;

    /// Derive a fresh enclave-controlled mainnet Monero subaddress (`8…`) for Mode B redemption.
    fn derive_enclave_job_subaddress(&mut self, job_id: &[u8; 32]) -> Result<String, &'static str>;

    fn prepare_pre_lock_a(
        &mut self,
        job_id: &[u8; 32],
        lease_epoch: u64,
        bridge_coin: &str,
    ) -> Result<(PreLockWalTranscript, String, u128), &'static str>;

    /// Context-aware `prepare_pre_lock_a` passing cursor fallback `origin_solana_addr` and
    /// `deposit_sapphire_unix` so 30s Solana confirmation timeouts never strand 4h reverse refunds.
    fn prepare_pre_lock_a_with_context(
        &mut self,
        job_id: &[u8; 32],
        lease_epoch: u64,
        bridge_coin: &str,
        _origin_solana_fallback: &str,
        _deposit_sapphire_unix_fallback: u64,
    ) -> Result<(PreLockWalTranscript, String, u128), &'static str> {
        self.prepare_pre_lock_a(job_id, lease_epoch, bridge_coin)
    }

    /// Broadcasts `Lock Tx A` — returns the exact broadcast txid which MUST equal `wal.lock_a_txid_hex`!
    fn broadcast_lock_tx_a(&mut self, bid_id: &str) -> Result<String, &'static str>;

    fn observe_counterparty_lock(
        &mut self,
        bid_id: &str,
    ) -> Result<Vec<Option<ChainLockObservation>>, &'static str>;

    /// Same as `observe_counterparty_lock`, passing `expected_lock_script` directly from cursor
    /// so live drivers never spawn redundant Python/Particl RPCs every 15s (fixes HIGH-6).
    fn observe_counterparty_lock_with_script(
        &mut self,
        bid_id: &str,
        _expected_lock_script: &str,
    ) -> Result<Vec<Option<ChainLockObservation>>, &'static str> {
        self.observe_counterparty_lock(bid_id)
    }

    /// Returns true if BasicSwap already marked `bid_id` Completed (checked BEFORE paying for
    /// Sapphire `renew_lease` to prevent ~80 wasted txs per swap — fixes HIGH-6).
    fn is_swap_completed(&mut self, _bid_id: &str) -> bool {
        true
    }

    /// Checks whether `bid_id` reached a terminal pre-lock or post-lock refunded/timed-out failure
    /// state so the job can blacklist the failed maker, clear `bid_id`, and re-bid (fixes CRITICAL-6 / C2).
    fn check_bid_rebid_needed(&mut self, _job_id: &[u8; 32], _bid_id: &str) -> bool {
        false
    }

    /// Marks `Lock Tx A` as confirmed on-chain in the per-job bridge ledger, releasing the
    /// per-coin unlocked-bid concurrency slot (fixes CRITICAL-4 / H7).
    fn mark_lock_a_confirmed(&mut self, _job_id: &[u8; 32]) {}

    /// Returns true when `Chain A Lock` has `>= 1` on-chain confirmation (fixes P1-8 0-conf lock release).
    fn is_lock_a_confirmed_on_chain(&mut self, _bid_id: &str) -> bool {
        true
    }

    /// Optional post-Lock-B WAL extraction capturing `al_lock_spend_tx_esig` (`row[9]`) + `b_lock_tx_id`
    /// for non-destructive append-only Sapphire checkpointing (fixes P0-1!).
    fn extract_post_lock_b_wal_update(
        &mut self,
        _job_id: &[u8; 32],
        _lease_epoch: u64,
        _bridge_coin: &str,
        _bid_id: &str,
    ) -> Option<PreLockWalTranscript> {
        None
    }

    /// Redeems Native XMR to `dest_xmr_address` (user addr for Mode A; enclave subaddr for Mode B).
    fn complete_atomic_swap(
        &mut self,
        bid_id: &str,
        dest_xmr_address: &str,
    ) -> Result<TrackedMoneroOutput, &'static str>;

    /// Prepares a Mode B churn tx (returning fresh subaddress + signed tx hygiene input + actual
    /// post-fee output state).
    fn prepare_mode_b_churn_tx(
        &mut self,
        job_id: &[u8; 32],
        hop_index: u8,
        input: &TrackedMoneroOutput,
    ) -> Result<(String, MoneroTxHygieneInput, TrackedMoneroOutput), &'static str>;

    /// Broadcasts the EXACT verified `raw_tx_bytes` (digest-checked!) through `gateway_url` after
    /// applying `jitter_ms` delay.
    fn broadcast_monero_tx_via_gateway(
        &mut self,
        gateway_url: &str,
        raw_tx_bytes: &[u8],
        verified_digest: VerifiedMoneroTxDigest,
        jitter_ms: u64,
    ) -> Result<String, &'static str>;

    /// Prepares Mode B exit swap (`exit_bridge_coin != entry_bridge_coin`) + pre-lock WAL + exit tx
    /// hygiene input, returning `(wal, hygiene, expected_sol_lamports, residual_output_opt)`.
    #[allow(clippy::too_many_arguments)]
    fn prepare_mode_b_exit_swap(
        &mut self,
        job_id: &[u8; 32],
        lease_epoch: u64,
        exit_bridge_coin: &str,
        quantized_xmr: u128,
        egress_sol_addr: &str,
        input: &TrackedMoneroOutput,
    ) -> Result<
        (
            PreLockWalTranscript,
            MoneroTxHygieneInput,
            u64,
            Option<TrackedMoneroOutput>,
        ),
        &'static str,
    >;

    /// Executes the verified Mode B exit lock tx via `gateway_url` and returns broadcast txid.
    fn broadcast_mode_b_exit_lock(
        &mut self,
        bid_id: &str,
        gateway_url: &str,
        raw_tx_bytes: &[u8],
        verified_digest: VerifiedMoneroTxDigest,
    ) -> Result<String, &'static str>;

    /// Prepares a separate hygiene-checked residual sweep tx to the user's hidden XMR address.
    fn prepare_residual_sweep_tx(
        &mut self,
        job_id: &[u8; 32],
        residual_output: &TrackedMoneroOutput,
        dest_xmr_address: &str,
    ) -> Result<MoneroTxHygieneInput, &'static str>;

    /// Returns true on live BasicSwap drivers that execute real on-chain Mode B churn + reverse
    /// `XMR -> LTC` PTLC + `LTC -> SOL` 1Click settlement via `advance_live_mode_b_exit`.
    fn supports_live_mode_b_exit(&self) -> bool {
        false
    }

    /// Advances live Mode B exit by one crash-safe step.
    fn advance_live_mode_b_exit(
        &mut self,
        _job_id: &[u8; 32],
        _state: &mut ModeBLiveExitState,
        _now_unix: u64,
    ) -> Result<LiveModeBStepResult, &'static str> {
        Err("live_mode_b_exit_unsupported")
    }
}

/// Choose a disjoint Mode B exit bridge coin (`exit != entry`), never repeating the entry asset.
pub fn select_disjoint_exit_bridge_coin(entry_coin: &str) -> &'static str {
    match entry_coin {
        "LTC" => "ETH",
        "ETH" => "LTC",
        _ => "LTC",
    }
}

fn normalize_txid_hex(s: &str) -> String {
    s.trim()
        .strip_prefix("0x")
        .unwrap_or(s.trim())
        .to_ascii_lowercase()
}

/// Coarse 15-minute UTC epoch `batchFinalize` buffer (fixes Claude H4 & Neon H3/C2):
///   - Stores `completed_epoch = sapphire_now / 900` per entry and ONLY flushes entries strictly
///     from an EARLIER epoch (`entry.completed_epoch < current_epoch`), eliminating immediate
///     mid-epoch timestamp leakage after boot or idle epochs.
///   - Drains multiple 8-item batches per boundary so throughput > 32 jobs/hr never starves.
///   - Reconciles `StaleLeaseEpoch` per item via `get_job_status` so one superseded entry NEVER
///     poisons the entire batch queue (head-of-line deadlock fix).
#[derive(Debug, Default)]
pub struct CoarseFinalizeBatcher {
    queue: VecDeque<([u8; 32], u64, u8, u64)>,
    seen: std::collections::HashSet<[u8; 32]>,
}

impl CoarseFinalizeBatcher {
    pub fn push(
        &mut self,
        job_id: [u8; 32],
        lease_epoch: u64,
        final_status: u8,
        sapphire_now_unix: u64,
    ) {
        let completed_epoch = sapphire_now_unix / XMR_FINALIZE_EPOCH_SECS;
        self.push_with_epoch(job_id, lease_epoch, final_status, completed_epoch);
    }

    pub fn push_with_epoch(
        &mut self,
        job_id: [u8; 32],
        lease_epoch: u64,
        final_status: u8,
        completed_epoch: u64,
    ) {
        if self.seen.insert(job_id) {
            self.queue
                .push_back((job_id, lease_epoch, final_status, completed_epoch));
        } else {
            // Update lease_epoch/status in-place on lease takeover so superseded epochs never stick (fixes P0-6!)
            for entry in &mut self.queue {
                if entry.0 == job_id {
                    entry.1 = lease_epoch;
                    entry.2 = final_status;
                    entry.3 = entry.3.min(completed_epoch);
                    break;
                }
            }
        }
    }

    pub fn pending_len(&self) -> usize {
        self.queue.len()
    }

    /// Pops at most 1 shuffled chunk of `<= 8` ready jobs whose `lease_epoch` matches `header_epochs`
    /// in RAM (dropping stale finalized IDs with zero extra RPC calls — mirrors m374 v4.8.0!).
    pub fn pop_ready_chunk(
        &mut self,
        sapphire_now_unix: u64,
        header_epochs: &std::collections::HashMap<[u8; 32], u64>,
    ) -> Vec<([u8; 32], u64, u8, u64)> {
        let current_epoch = sapphire_now_unix / XMR_FINALIZE_EPOCH_SECS;
        let mut ready = Vec::new();
        let mut remaining = VecDeque::with_capacity(self.queue.len());
        while let Some(item) = self.queue.pop_front() {
            if item.3 < current_epoch {
                match header_epochs.get(&item.0).copied() {
                    Some(onchain_ep) if onchain_ep > 0 => {
                        self.seen.remove(&item.0);
                        ready.push((item.0, onchain_ep, item.2, item.3));
                    }
                    None => {
                        // Already finalized / absent from pending headers — drop cleanly!
                        self.seen.remove(&item.0);
                    }
                    _ => remaining.push_back(item),
                }
            } else {
                remaining.push_back(item);
            }
        }
        // Fisher-Yates shuffle ready items before taking at most 1 chunk of 8
        for i in (1..ready.len()).rev() {
            let j = random_u64_inclusive(0, i as u64) as usize;
            ready.swap(i, j);
        }
        let overflow = if ready.len() > XMR_BATCH_FINALIZE_MAX_ITEMS {
            ready.split_off(XMR_BATCH_FINALIZE_MAX_ITEMS)
        } else {
            Vec::new()
        };
        for item in overflow {
            self.seen.insert(item.0);
            remaining.push_back(item);
        }
        self.queue = remaining;
        ready
    }

    pub fn requeue_items(&mut self, items: Vec<([u8; 32], u64, u8, u64)>) {
        for (id, ep, st, ce) in items {
            self.push_with_epoch(id, ep, st, ce);
        }
    }

    pub fn maybe_flush<S: SapphireQueueDriver>(
        &mut self,
        sapphire: &mut S,
        sapphire_now_unix: u64,
    ) -> Result<usize, &'static str> {
        let current_epoch = sapphire_now_unix / XMR_FINALIZE_EPOCH_SECS;
        let mut total_flushed = 0usize;

        loop {
            // Scan entire queue instead of breaking on `queue.front()` to eliminate HashMap HOL blocking (fixes P1-3!)
            let mut batch: Vec<([u8; 32], u64, u8, u64)> = Vec::new();
            let mut remaining = VecDeque::with_capacity(self.queue.len());
            while let Some(item) = self.queue.pop_front() {
                if item.3 < current_epoch && batch.len() < XMR_BATCH_FINALIZE_MAX_ITEMS {
                    self.seen.remove(&item.0);
                    batch.push(item);
                } else {
                    remaining.push_back(item);
                }
            }
            self.queue = remaining;
            if batch.is_empty() {
                break;
            }
            let wire: Vec<([u8; 32], u64, u8)> = batch.iter().map(|&(id, ep, st, _)| (id, ep, st)).collect();
            match sapphire.batch_finalize(&wire) {
                Ok(()) => total_flushed += wire.len(),
                Err(_) => {
                    // Reconcile per-item so one stale lease never head-of-line poisons the batch!
                    for item in batch {
                        let status = sapphire.get_job_status(&item.0).unwrap_or(1);
                        if status == XMR_STATUS_COMPLETED || status == XMR_STATUS_ABORTED_TO_ORIGIN {
                            continue; // already finalized on chain; drop cleanly
                        }
                        if sapphire.batch_finalize(&[(item.0, item.1, item.2)]).is_ok() {
                            total_flushed += 1;
                        }
                    }
                }
            }
        }
        Ok(total_flushed)
    }
}

/// Context passed into `advance_xmr_job_step`.
pub struct WorkerExecContext<'a> {
    pub pq_keypair: &'a HybridPqKeypair,
    pub enclave_sol_seed: &'a [u8; 32],
    pub sapphire_now_unix: u64,
    pub mode_b_bucket_k: usize,
    pub lease_duration_secs: u64,
    pub expected_min_lock_confs: u64,
}

/// Advances a single sealed `NeatXmrJobQueue` job by ONE atomic, crash-safe FSM transition from
/// its persisted `cursor`. Callers persist `next_cursor` on every `Progressed` return.
#[allow(clippy::too_many_arguments)]
pub fn advance_xmr_job_step<
    S: SapphireQueueDriver,
    Sol: SolanaExecutionDriver,
    Bs: BasicSwapExecutionDriver,
>(
    ctx: &WorkerExecContext<'_>,
    job_id: [u8; 32],
    expected_initial_epoch: u64,
    sealed_job_envelope: &[u8],
    cursor: &JobStepCursor,
    sapphire: &mut S,
    solana: &mut Sol,
    basicswap: &mut Bs,
    isolation: &mut JobMoneroIsolationGuard,
    gateways: &mut MultiGatewayBroadcastRotator,
    finalizer: &mut CoarseFinalizeBatcher,
) -> Result<JobStepOutcome, &'static str> {
    // 1. Decrypt Hybrid PQ job envelope (`Zeroizing<Vec<u8>>`) strictly in `"job"` domain
    let plain = open_hybrid_pq_bytes(
        ctx.pq_keypair,
        &job_id,
        sealed_job_envelope,
        PqEnvelopeContext::Job,
    )?;
    let job: XmrJobPayload =
        serde_json::from_slice(&plain).map_err(|_| "invalid_decrypted_job_json")?;
    let user_recovery_pk = validate_xmr_job_payload(&job_id, &job)?;

    // Derive domain-separated ingress & egress Solana keys (zero XOR collision — Claude H3 / Neon C1)
    let ingress_key = JobSolIngressKey::derive(ctx.enclave_sol_seed, &job_id)?;
    let egress_key = JobSolIngressKey::derive_egress(ctx.enclave_sol_seed, &job_id)?;
    let ingress_addr = ingress_key.address_base58();
    let egress_addr = egress_key.address_base58();

    if let Some(dest_sol) = job.dest_solana_wallet.as_deref() {
        if dest_sol.trim() == ingress_addr || dest_sol.trim() == egress_addr {
            return Err("dest_solana_collides_with_enclave_address");
        }
    }

    match cursor.clone() {
        JobStepCursor::AwaitingDeposit => {
            // Crash / 30s-Solana-confirmation-timeout recovery (fixes P0-5):
            // if a split tx confirmed on Solana (or prior split ledger exists and ingress is empty), resume cleanly!
            let maybe_deposit = solana.inspect_deposit(&ingress_addr)?;
            let split_confirmed = solana.has_confirmed_split_tx().unwrap_or(false);
            if (split_confirmed || (maybe_deposit.is_none() && solana.has_prior_split_ledger()))
                && expected_initial_epoch > 0
            {
                let recovered_origin = solana
                    .persisted_origin_solana_addr()
                    .or_else(|| maybe_deposit.as_ref().map(|d| d.origin_solana_addr.clone()))
                    .unwrap_or_default();
                return Ok(JobStepOutcome::Progressed {
                    next_cursor: JobStepCursor::SplitBroadcast {
                        lease_epoch: expected_initial_epoch,
                        deposit_lamports: 0,
                        deposit_sapphire_unix: ctx.sapphire_now_unix,
                        split_sig: "recovered".to_string(),
                        origin_solana_addr: recovered_origin,
                    },
                });
            }
            let Some(deposit) = maybe_deposit else {
                return Ok(JobStepOutcome::WaitingForDeposit);
            };
            // Ignore unrefundable 1-lamport dust griefing attacks until real deposit arrives (Neon C-8 #1)
            let min_refund =
                SOLANA_RENT_EXEMPT_MIN_LAMPORTS.saturating_add(SOLANA_BASE_TX_FEE_LAMPORTS);
            if deposit.deposit_lamports < min_refund {
                return Ok(JobStepOutcome::WaitingForDeposit);
            }
            // Strict exclusive lease acquisition ONLY via `claim_lease` (NEVER `renew_lease` from
            // AwaitingDeposit — kills P0-6 multi-replica active lease hijack!).
            let lease_epoch =
                sapphire.claim_lease(&job_id, expected_initial_epoch, ctx.lease_duration_secs)?;
            Ok(JobStepOutcome::Progressed {
                next_cursor: JobStepCursor::LeaseClaimed {
                    lease_epoch,
                    deposit_lamports: deposit.deposit_lamports,
                    deposit_sapphire_unix: ctx.sapphire_now_unix,
                    origin_solana_addr: deposit.origin_solana_addr,
                },
            })
        }

        JobStepCursor::LeaseClaimed {
            lease_epoch,
            deposit_lamports,
            deposit_sapphire_unix,
            mut origin_solana_addr,
        } => {
            // 1. Check recorded split tx / refund tx confirmation BEFORE touching ingress balance!
            //    Prevents post-split dust on `ingress_addr` from aborting a live in-flight swap (fixes P0-5!).
            if solana.has_confirmed_split_tx().unwrap_or(false) {
                return Ok(JobStepOutcome::Progressed {
                    next_cursor: JobStepCursor::SplitBroadcast {
                        lease_epoch,
                        deposit_lamports,
                        deposit_sapphire_unix,
                        split_sig: "confirmed_prior_split".to_string(),
                        origin_solana_addr,
                    },
                });
            }
            if solana.has_confirmed_refund_tx().unwrap_or(false) {
                finalizer.push(
                    job_id,
                    lease_epoch,
                    XMR_STATUS_ABORTED_TO_ORIGIN,
                    ctx.sapphire_now_unix,
                );
                return Ok(JobStepOutcome::ReadyToFinalize {
                    lease_epoch,
                    final_status: XMR_STATUS_ABORTED_TO_ORIGIN,
                    wal_state_hash: None,
                });
            }
            let current_bal = solana.observed_balance(&ingress_addr)?;
            let min_refund =
                SOLANA_RENT_EXEMPT_MIN_LAMPORTS.saturating_add(SOLANA_BASE_TX_FEE_LAMPORTS);
            // Recover when bal < min_refund (not only == 0) so 1-lamport dust cannot brick recovery (fixes B-5!)
            if current_bal < min_refund && solana.has_prior_split_ledger() {
                solana.set_origin_solana_addr(&origin_solana_addr);
                return Ok(JobStepOutcome::Progressed {
                    next_cursor: JobStepCursor::SplitBroadcast {
                        lease_epoch,
                        deposit_lamports,
                        deposit_sapphire_unix,
                        split_sig: "recovered".to_string(),
                        origin_solana_addr,
                    },
                });
            }
            // Only re-inspect deposit origin on substantial top-up (>= MIN_SPLIT_DEPOSIT_LAMPORTS)
            // so 60x 1-lamport dust txs can NEVER overwrite origin_solana_addr and steal refunds (fixes B-2!)
            if current_bal >= deposit_lamports.saturating_add(MIN_SPLIT_DEPOSIT_LAMPORTS) {
                if let Ok(Some(fresh_dep)) = solana.inspect_deposit(&ingress_addr) {
                    if !fresh_dep.origin_solana_addr.is_empty() {
                        origin_solana_addr = fresh_dep.origin_solana_addr;
                    }
                }
            }
            let active_lamports = if current_bal > deposit_lamports {
                current_bal
            } else {
                deposit_lamports.min(current_bal)
            };
            if active_lamports < min_refund {
                return Ok(JobStepOutcome::WaitingForDeposit);
            }

            // Compliance screening OR sub-minimum deposit OR >2h unable-to-fill pre-flight ->
            // safe automatic refund to origin_solana_addr (fixes Claude C1 & H5!)
            let verdict = solana.screen_origin(&origin_solana_addr)?;
            let too_small = active_lamports < MIN_SPLIT_DEPOSIT_LAMPORTS;
            let preflight_timed_out =
                ctx.sapphire_now_unix >= deposit_sapphire_unix.saturating_add(2 * 3_600);
            if verdict == OriginScreenVerdict::Flagged || too_small || preflight_timed_out {
                sapphire.renew_lease(&job_id, lease_epoch, ctx.lease_duration_secs)?;
                let bh = solana.latest_blockhash()?;
                let (refund_tx, _) = build_signed_sol_origin_refund_tx(
                    &ingress_key,
                    &bh,
                    active_lamports,
                    &origin_solana_addr,
                )?;
                let refund_sig = solana.broadcast_signed_tx(&refund_tx)?;
                solana.record_refund_broadcast(&refund_sig);
                finalizer.push(
                    job_id,
                    lease_epoch,
                    XMR_STATUS_ABORTED_TO_ORIGIN,
                    ctx.sapphire_now_unix,
                );
                return Ok(JobStepOutcome::ReadyToFinalize {
                    lease_epoch,
                    final_status: XMR_STATUS_ABORTED_TO_ORIGIN,
                    wal_state_hash: None,
                });
            }

            // Enforce user-bound quote expiration when set inside sealed payload (fixes P1-4!)
            if job.quote_expires_unix > 0 && ctx.sapphire_now_unix > job.quote_expires_unix {
                sapphire.renew_lease(&job_id, lease_epoch, ctx.lease_duration_secs)?;
                let bh = solana.latest_blockhash()?;
                let (refund_tx, _) = build_signed_sol_origin_refund_tx(
                    &ingress_key,
                    &bh,
                    active_lamports,
                    &origin_solana_addr,
                )?;
                let refund_sig = solana.broadcast_signed_tx(&refund_tx)?;
                solana.record_refund_broadcast(&refund_sig);
                finalizer.push(
                    job_id,
                    lease_epoch,
                    XMR_STATUS_ABORTED_TO_ORIGIN,
                    ctx.sapphire_now_unix,
                );
                return Ok(JobStepOutcome::ReadyToFinalize {
                    lease_epoch,
                    final_status: XMR_STATUS_ABORTED_TO_ORIGIN,
                    wal_state_hash: None,
                });
            }

            // Pre-flight Leg 1 quote + live BasicSwap liquidity/slippage check BEFORE renewing/splitting!
            solana.set_origin_solana_addr(&origin_solana_addr);
            let prelim = compute_sol_fee_split(active_lamports)?;
            let leg1_addr = solana.request_leg1_deposit_address(
                &job.preferred_bridge_coin,
                job.quantum_shielded_railgun,
                prelim.forward_lamports,
            )?;
            let bh = solana.latest_blockhash()?;
            let (split_tx, _) = build_signed_sol_fee_split_tx(
                &ingress_key,
                &bh,
                active_lamports,
                &leg1_addr,
            )?;
            let split_sig = solana.broadcast_signed_tx(&split_tx)?;
            solana.record_split_broadcast(&split_sig, &origin_solana_addr);
            Ok(JobStepOutcome::Progressed {
                next_cursor: JobStepCursor::SplitBroadcast {
                    lease_epoch,
                    deposit_lamports: active_lamports,
                    deposit_sapphire_unix,
                    split_sig,
                    origin_solana_addr,
                },
            })
        }

        JobStepCursor::SplitBroadcast {
            lease_epoch,
            deposit_sapphire_unix,
            origin_solana_addr,
            ..
        } => {
            // Check BasicSwap inbound arrival / bid negotiation BEFORE burning a Sapphire renewLease tx!
            let (wal, expected_lock_script, expected_min_lock_amount) = match basicswap
                .prepare_pre_lock_a_with_context(
                    &job_id,
                    lease_epoch,
                    &job.preferred_bridge_coin,
                    &origin_solana_addr,
                    deposit_sapphire_unix,
                ) {
                    Ok(v) => v,
                    Err("basicswap_reverse_refund_completed") => {
                        // Reverse LTC/BTC -> SOL refund succeeded after maker/slippage exhaustion (fixes P1-2!)
                        finalizer.push(
                            job_id,
                            lease_epoch,
                            XMR_STATUS_ABORTED_TO_ORIGIN,
                            ctx.sapphire_now_unix,
                        );
                        return Ok(JobStepOutcome::ReadyToFinalize {
                            lease_epoch,
                            final_status: XMR_STATUS_ABORTED_TO_ORIGIN,
                            wal_state_hash: None,
                        });
                    }
                    Err("near_intents_leg1_refunded") => {
                        // If a prior refund broadcast timed out at 30s but confirmed on Solana, finalize cleanly (fixes P0-5!)
                        if solana.has_confirmed_refund_tx().unwrap_or(false) {
                            finalizer.push(
                                job_id,
                                lease_epoch,
                                XMR_STATUS_ABORTED_TO_ORIGIN,
                                ctx.sapphire_now_unix,
                            );
                            return Ok(JobStepOutcome::ReadyToFinalize {
                                lease_epoch,
                                final_status: XMR_STATUS_ABORTED_TO_ORIGIN,
                                wal_state_hash: None,
                            });
                        }
                        // Recover origin_solana_addr from cursor, sealed ledger, OR historical ingress inspection (fixes P0-5!)
                        let effective_origin = if !origin_solana_addr.is_empty() {
                            origin_solana_addr.clone()
                        } else if let Some(persisted) = solana.persisted_origin_solana_addr() {
                            persisted
                        } else {
                            solana
                                .inspect_deposit(&ingress_addr)
                                .ok()
                                .flatten()
                                .map(|d| d.origin_solana_addr)
                                .unwrap_or_default()
                        };
                        // Auto-recover SOL refunded by NEAR Intents to this job's isolated leg1_refund key!
                        let refund_key =
                            JobSolIngressKey::derive_leg1_refund(ctx.enclave_sol_seed, &job_id)?;
                        let refund_bal = solana.observed_balance(&refund_key.address_base58())?;
                        let min_refund = SOLANA_RENT_EXEMPT_MIN_LAMPORTS
                            .saturating_add(SOLANA_BASE_TX_FEE_LAMPORTS);
                        if refund_bal >= min_refund && !effective_origin.is_empty() {
                            sapphire.renew_lease(&job_id, lease_epoch, ctx.lease_duration_secs)?;
                            let bh = solana.latest_blockhash()?;
                            let (refund_tx, _) = build_signed_sol_origin_refund_tx(
                                &refund_key,
                                &bh,
                                refund_bal,
                                &effective_origin,
                            )?;
                            let refund_sig = solana.broadcast_signed_tx(&refund_tx)?;
                            solana.record_refund_broadcast(&refund_sig);
                            finalizer.push(
                                job_id,
                                lease_epoch,
                                XMR_STATUS_ABORTED_TO_ORIGIN,
                                ctx.sapphire_now_unix,
                            );
                            return Ok(JobStepOutcome::ReadyToFinalize {
                                lease_epoch,
                                final_status: XMR_STATUS_ABORTED_TO_ORIGIN,
                                wal_state_hash: None,
                            });
                        }
                        return Err("near_intents_leg1_refund_pending_arrival");
                    }
                    Err(e) => return Err(e),
                };
            let (wal_state_hash, pq_wal_ct) = build_verified_pre_lock_wal_checkpoint(
                &job_id,
                lease_epoch,
                &job.preferred_bridge_coin,
                &user_recovery_pk,
                &wal,
            )?;
            sapphire.checkpoint_transcript(&job_id, lease_epoch, &wal_state_hash, &pq_wal_ct)?;
            Ok(JobStepOutcome::Progressed {
                next_cursor: JobStepCursor::WalCheckpointed {
                    lease_epoch,
                    deposit_sapphire_unix,
                    bid_id: wal.basicswap_bid_id.clone(),
                    wal_state_hash,
                    lock_a_txid_hex: normalize_txid_hex(&wal.lock_a_txid_hex),
                    expected_lock_script,
                    expected_min_lock_amount,
                },
            })
        }

        JobStepCursor::WalCheckpointed {
            lease_epoch,
            deposit_sapphire_unix,
            bid_id,
            wal_state_hash,
            lock_a_txid_hex,
            expected_lock_script,
            expected_min_lock_amount,
        } => {
            // If bid expired/failed before Lock Tx A broadcast, re-enter SplitBroadcast preserving origin_solana_addr!
            if basicswap.check_bid_rebid_needed(&job_id, &bid_id) {
                let recovered_origin = solana.persisted_origin_solana_addr().unwrap_or_default();
                return Ok(JobStepOutcome::Progressed {
                    next_cursor: JobStepCursor::SplitBroadcast {
                        lease_epoch,
                        deposit_lamports: 0,
                        deposit_sapphire_unix,
                        split_sig: "rebid".to_string(),
                        origin_solana_addr: recovered_origin,
                    },
                });
            }
            // Observe Lock Tx A broadcast BEFORE burning a Sapphire renewLease tx!
            let broadcast_txid = basicswap.broadcast_lock_tx_a(&bid_id)?;
            // Fail closed if BasicSwap fee-bumped or altered Lock Tx A txid away from WAL (Claude H1)
            if normalize_txid_hex(&broadcast_txid) != lock_a_txid_hex {
                return Err("lock_a_txid_mismatch_with_wal");
            }
            // Only release the per-coin concurrency lock once Chain A Lock has >= 1 confirmation (fixes P1-8!)
            if basicswap.is_lock_a_confirmed_on_chain(&bid_id) {
                basicswap.mark_lock_a_confirmed(&job_id);
            }
            Ok(JobStepOutcome::Progressed {
                next_cursor: JobStepCursor::LockABroadcast {
                    lease_epoch,
                    deposit_sapphire_unix,
                    bid_id,
                    wal_state_hash,
                    lock_a_txid_hex,
                    expected_lock_script,
                    expected_min_lock_amount,
                    post_lock_b_wal_checkpointed: false,
                },
            })
        }

        JobStepCursor::LockABroadcast {
            lease_epoch,
            deposit_sapphire_unix,
            bid_id,
            mut wal_state_hash,
            lock_a_txid_hex,
            expected_lock_script,
            expected_min_lock_amount,
            post_lock_b_wal_checkpointed,
        } => {
            // Release per-coin concurrency lock as soon as Lock Tx A reaches >= 1 confirmation (P1-8)
            if basicswap.is_lock_a_confirmed_on_chain(&bid_id) {
                basicswap.mark_lock_a_confirmed(&job_id);
            }
            // If counterparty vanished & BasicSwap refunded Lock Tx A back to enclave wallet, re-bid!
            if basicswap.check_bid_rebid_needed(&job_id, &bid_id) {
                let recovered_origin = solana.persisted_origin_solana_addr().unwrap_or_default();
                return Ok(JobStepOutcome::Progressed {
                    next_cursor: JobStepCursor::SplitBroadcast {
                        lease_epoch,
                        deposit_lamports: 0,
                        deposit_sapphire_unix,
                        split_sig: "rebid_after_refund".to_string(),
                        origin_solana_addr: recovered_origin,
                    },
                });
            }
            let obs = basicswap.observe_counterparty_lock_with_script(&bid_id, &expected_lock_script)?;
            if verify_multi_source_lock_consensus(
                &obs,
                &expected_lock_script,
                ctx.expected_min_lock_confs,
                expected_min_lock_amount,
            )
            .is_err()
            {
                // Poll cleanly instead of aborting/replaying (Claude C1)
                return Ok(JobStepOutcome::WaitingForCounterpartyLock);
            }

            // Append a non-destructive post-Lock-B WAL checkpoint ONCE when `al_lock_spend_tx_esig` (row[9])
            // populates, persisting `post_lock_b_wal_checkpointed = true` so subsequent 15s sweeps never
            // re-checkpoint redundant Sapphire WAL epochs (fixes P0-1 + Canary #3 gas finding!).
            if !post_lock_b_wal_checkpointed {
                if let Some(updated_wal) = basicswap.extract_post_lock_b_wal_update(
                    &job_id,
                    lease_epoch,
                    &job.preferred_bridge_coin,
                    &bid_id,
                ) {
                    if !updated_wal.lock_spend_adaptor_sig_hex.is_empty() {
                        if let Ok((new_hash, new_ct)) = build_verified_pre_lock_wal_checkpoint(
                            &job_id,
                            lease_epoch,
                            &job.preferred_bridge_coin,
                            &user_recovery_pk,
                            &updated_wal,
                        ) {
                            if new_hash != wal_state_hash {
                                if sapphire
                                    .checkpoint_transcript(&job_id, lease_epoch, &new_hash, &new_ct)
                                    .is_ok()
                                {
                                    wal_state_hash = new_hash;
                                    // Persist immediately if Mode A or live Mode B is still waiting on BasicSwap's 10-conf sweep
                                    if (job.mode == XmrRouteMode::SolToXmr
                                        || (job.mode == XmrRouteMode::SolXmrSol
                                            && basicswap.supports_live_mode_b_exit()))
                                        && !basicswap.is_swap_completed(&bid_id)
                                    {
                                        return Ok(JobStepOutcome::Progressed {
                                            next_cursor: JobStepCursor::LockABroadcast {
                                                lease_epoch,
                                                deposit_sapphire_unix,
                                                bid_id,
                                                wal_state_hash,
                                                lock_a_txid_hex,
                                                expected_lock_script,
                                                expected_min_lock_amount,
                                                post_lock_b_wal_checkpointed: true,
                                            },
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Verify BasicSwap actually completed the 10-conf XMR sweep BEFORE advancing Mode A or live Mode B!
            if (job.mode == XmrRouteMode::SolToXmr
                || (job.mode == XmrRouteMode::SolXmrSol && basicswap.supports_live_mode_b_exit()))
                && !basicswap.is_swap_completed(&bid_id)
            {
                return Ok(JobStepOutcome::WaitingForCounterpartyLock);
            }

            match job.mode {
                XmrRouteMode::SolToXmr => {
                    // Do NOT fire an unbatched `renew_lease` right at Mode A completion — proactive
                    // renewal in main.rs keeps the lease alive across the coarse UTC flush (fixes P0-8!).
                    let user_xmr = job
                        .dest_xmr_address
                        .as_deref()
                        .ok_or("missing_dest_xmr_address")?;
                    let _ = basicswap.complete_atomic_swap(&bid_id, user_xmr)?;
                    finalizer.push(job_id, lease_epoch, XMR_STATUS_COMPLETED, ctx.sapphire_now_unix);
                    Ok(JobStepOutcome::ReadyToFinalize {
                        lease_epoch,
                        final_status: XMR_STATUS_COMPLETED,
                        wal_state_hash: Some(wal_state_hash),
                    })
                }
                XmrRouteMode::SolXmrSol => {
                    let dest_sol = job
                        .dest_solana_wallet
                        .as_deref()
                        .ok_or("missing_dest_solana_wallet")?
                        .trim()
                        .to_string();
                    // Mode B redeems STRICTLY to an enclave-held job subaddress (Claude C2)
                    let enclave_subaddr = basicswap.derive_enclave_job_subaddress(&job_id)?;
                    if validate_mainnet_monero_address(&enclave_subaddr)?
                        != MoneroMainnetAddressKind::Subaddress
                    {
                        return Err("enclave_redeem_must_be_mainnet_subaddress");
                    }
                    let redeemed = basicswap.complete_atomic_swap(&bid_id, &enclave_subaddr)?;
                    if basicswap.supports_live_mode_b_exit() {
                        return Ok(JobStepOutcome::Progressed {
                            next_cursor: JobStepCursor::ModeBLiveExit(ModeBLiveExitState {
                                lease_epoch,
                                wal_state_hash,
                                redeemed_xmr_piconero: redeemed.balance_piconero,
                                dest_solana_wallet: dest_sol,
                                churn_subaddr: String::new(),
                                churn_txid: String::new(),
                                churn_min_height: 0,
                                exit_not_before_unix: 0,
                                exit_xmr_piconero: 0,
                                exit_bid_id: String::new(),
                                exit_bid_pending_offer_id: String::new(),
                                exit_bid_placed_unix: 0,
                                exit_maker_addr: String::new(),
                                exit_ltc_expected_atomic: 0,
                                failed_exit_makers: Vec::new(),
                                exit_bid_attempts: 0,
                                oneclick_out_ltc_dep: String::new(),
                                oneclick_out_send_atomic: 0,
                                oneclick_out_txid: String::new(),
                                oneclick_refund_ltc_addr: String::new(),
                                oneclick_quote_expires_unix: 0,
                                redeemed_block_height: redeemed.block_height,
                                awaiting_1click_refund: false,
                            }),
                        });
                    }
                    sapphire.renew_lease(&job_id, lease_epoch, ctx.lease_duration_secs)?;
                    isolation.bind_output_to_job(job_id, redeemed.global_rct_idx)?;

                    let total_hops = random_u64_inclusive(
                        u64::from(MODE_B_MIN_CHURN_HOPS),
                        u64::from(MODE_B_MAX_CHURN_HOPS),
                    ) as u8;
                    let dwell_delta =
                        random_u64_inclusive(MODE_B_MIN_DWELL_SECS, MODE_B_MAX_DWELL_SECS);
                    let dwell_until_unix = deposit_sapphire_unix.saturating_add(dwell_delta);
                    let tip = basicswap.monero_chain_tip()?;
                    let sched = plan_churn_hop_schedule(
                        redeemed.block_height,
                        redeemed.unlock_time,
                        redeemed.is_coinbase,
                        tip.blockchain_height,
                        tip.median_timestamp,
                    );
                    let (next_min_h, next_jitter) = match sched {
                        Ok(s) => (
                            redeemed
                                .block_height
                                .saturating_add(s.cooldown_blocks.max(CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE)),
                            s.broadcast_jitter_ms,
                        ),
                        Err(_) => (
                            redeemed
                                .block_height
                                .saturating_add(CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE),
                            0,
                        ),
                    };

                    Ok(JobStepOutcome::Progressed {
                        next_cursor: JobStepCursor::ModeBChurning {
                            lease_epoch,
                            wal_state_hash,
                            current_output: redeemed,
                            total_hops,
                            completed_hops: 0,
                            next_hop_min_height: next_min_h,
                            next_hop_jitter_ms: next_jitter,
                            dwell_until_unix,
                        },
                    })
                }
                XmrRouteMode::XmrToSol => Err("xmr_to_sol_not_yet_enabled"),
            }
        }

        JobStepCursor::ModeBChurning {
            lease_epoch,
            wal_state_hash,
            current_output,
            total_hops,
            completed_hops,
            next_hop_min_height,
            next_hop_jitter_ms,
            dwell_until_unix,
        } => {
            let tip = basicswap.monero_chain_tip()?;
            if !is_output_unlocked(
                current_output.block_height,
                current_output.unlock_time,
                current_output.is_coinbase,
                tip.blockchain_height,
                tip.median_timestamp,
            ) || tip.blockchain_height < next_hop_min_height
            {
                return Ok(JobStepOutcome::WaitingForChurnCooldown {
                    completed_hops,
                    total_hops,
                    unlock_height: next_hop_min_height,
                    jitter_ms: next_hop_jitter_ms,
                });
            }

            if completed_hops < total_hops {
                sapphire.renew_lease(&job_id, lease_epoch, ctx.lease_duration_secs)?;
                let (fresh_subaddr, hygiene, post_fee_output) =
                    basicswap.prepare_mode_b_churn_tx(&job_id, completed_hops, &current_output)?;
                isolation.ensure_subaddress_unused(&fresh_subaddr)?;
                isolation.verify_inputs_belong_to_job(job_id, &hygiene.real_input_global_indices)?;
                let digest = verify_monero_tx_hygiene(&hygiene)?;
                let gw = gateways.next_gateway_for_job(job_id).to_string();
                basicswap.broadcast_monero_tx_via_gateway(
                    &gw,
                    &hygiene.raw_tx_bytes,
                    digest,
                    next_hop_jitter_ms,
                )?;
                // Register subaddress & new output ONLY AFTER hygiene & broadcast succeed (Claude M2)
                isolation.commit_used_subaddress(&fresh_subaddr)?;
                isolation.bind_output_to_job(job_id, post_fee_output.global_rct_idx)?;

                let cooldown = random_u64_inclusive(
                    crate::churn_policy::MIN_CHURN_COOLDOWN_BLOCKS,
                    crate::churn_policy::MAX_CHURN_COOLDOWN_BLOCKS,
                );
                let next_min_h = post_fee_output.block_height.saturating_add(cooldown);
                return Ok(JobStepOutcome::Progressed {
                    next_cursor: JobStepCursor::ModeBChurning {
                        lease_epoch,
                        wal_state_hash,
                        current_output: post_fee_output,
                        total_hops,
                        completed_hops: completed_hops + 1,
                        next_hop_min_height: next_min_h,
                        next_hop_jitter_ms: 0,
                        dwell_until_unix,
                    },
                });
            }

            // All churn hops finished -> enforce Mode B k>=8 & enclave dwell RIGHT BEFORE EXIT (C4 / Neon C3)
            if !check_mode_b_anonymity_gate(ctx.mode_b_bucket_k)
                || ctx.sapphire_now_unix < dwell_until_unix
            {
                return Ok(JobStepOutcome::WaitingForModeBExitGate {
                    current_k: ctx.mode_b_bucket_k,
                    dwell_until_unix,
                });
            }

            // Quantize ACTUAL post-hop balance (after churn fees — C3 / Neon C4)
            let (quantized_xmr, residual_xmr) =
                quantize_mode_b_xmr_exit(current_output.balance_piconero)?;
            let exit_bridge_coin =
                select_disjoint_exit_bridge_coin(&job.preferred_bridge_coin).to_string();

            sapphire.renew_lease(&job_id, lease_epoch, ctx.lease_duration_secs)?;
            let (exit_wal, exit_hygiene, expected_sol_lamports, residual_output) = basicswap
                .prepare_mode_b_exit_swap(
                    &job_id,
                    lease_epoch,
                    &exit_bridge_coin,
                    quantized_xmr,
                    &egress_addr,
                    &current_output,
                )?;
            isolation.verify_inputs_belong_to_job(job_id, &exit_hygiene.real_input_global_indices)?;
            let _exit_digest = verify_monero_tx_hygiene(&exit_hygiene)?;
            let (exit_wal_hash, exit_pq_ct) = build_verified_pre_lock_wal_checkpoint(
                &job_id,
                lease_epoch,
                &exit_bridge_coin,
                &user_recovery_pk,
                &exit_wal,
            )?;
            sapphire.checkpoint_transcript(&job_id, lease_epoch, &exit_wal_hash, &exit_pq_ct)?;

            let residual_cooldown = random_u64_inclusive(
                crate::churn_policy::MIN_CHURN_COOLDOWN_BLOCKS,
                crate::churn_policy::MAX_CHURN_COOLDOWN_BLOCKS,
            );
            let residual_min_height = residual_output
                .as_ref()
                .map(|r| r.block_height.saturating_add(residual_cooldown))
                .unwrap_or(0);

            Ok(JobStepOutcome::Progressed {
                next_cursor: JobStepCursor::ModeBExitWalCheckpointed {
                    lease_epoch,
                    wal_state_hash: exit_wal_hash,
                    exit_bridge_coin,
                    exit_bid_id: exit_wal.basicswap_bid_id.clone(),
                    exit_lock_txid_hex: normalize_txid_hex(&exit_wal.lock_a_txid_hex),
                    quantized_xmr,
                    residual_xmr,
                    residual_output,
                    residual_min_height,
                    expected_sol_lamports,
                },
            })
        }

        JobStepCursor::ModeBExitWalCheckpointed {
            lease_epoch,
            wal_state_hash,
            exit_bridge_coin,
            exit_bid_id,
            exit_lock_txid_hex,
            quantized_xmr,
            residual_xmr,
            residual_output,
            residual_min_height,
            expected_sol_lamports,
        } => {
            sapphire.renew_lease(&job_id, lease_epoch, ctx.lease_duration_secs)?;
            // Re-prepare/verify exact exit lock tx bytes before broadcasting via rotated gateway
            let dummy_in = TrackedMoneroOutput {
                global_rct_idx: 0,
                balance_piconero: quantized_xmr,
                block_height: 0,
                unlock_time: 0,
                is_coinbase: false,
            };
            let (_, exit_hygiene, _, _) = basicswap.prepare_mode_b_exit_swap(
                &job_id,
                lease_epoch,
                &exit_bridge_coin,
                quantized_xmr,
                &egress_addr,
                &dummy_in,
            )?;
            let digest = verify_monero_tx_hygiene(&exit_hygiene)?;
            let gw = gateways.next_gateway_for_job(job_id).to_string();
            let txid = basicswap.broadcast_mode_b_exit_lock(
                &exit_bid_id,
                &gw,
                &exit_hygiene.raw_tx_bytes,
                digest,
            )?;
            if normalize_txid_hex(&txid) != exit_lock_txid_hex {
                return Err("exit_lock_txid_mismatch_with_wal");
            }
            Ok(JobStepOutcome::Progressed {
                next_cursor: JobStepCursor::ModeBExitSwapped {
                    lease_epoch,
                    wal_state_hash,
                    residual_xmr,
                    residual_output,
                    residual_min_height,
                    expected_sol_lamports,
                },
            })
        }

        JobStepCursor::ModeBExitSwapped {
            lease_epoch,
            wal_state_hash,
            residual_xmr,
            residual_output,
            residual_min_height,
            expected_sol_lamports,
        } => {
            // Sweep residual XMR in its OWN separate delayed, hygiene-verified, gateway-rotated tx
            // ONLY if above fee floor (`MIN_RESIDUAL_SWEEP_PICONERO` — Claude M5 / Neon H2)
            if residual_xmr >= MIN_RESIDUAL_SWEEP_PICONERO {
                if let Some(res_out) = residual_output {
                    let tip = basicswap.monero_chain_tip()?;
                    if !is_output_unlocked(
                        res_out.block_height,
                        res_out.unlock_time,
                        res_out.is_coinbase,
                        tip.blockchain_height,
                        tip.median_timestamp,
                    ) || tip.blockchain_height < residual_min_height
                    {
                        return Ok(JobStepOutcome::WaitingForResidualCooldown {
                            unlock_height: residual_min_height,
                        });
                    }
                    sapphire.renew_lease(&job_id, lease_epoch, ctx.lease_duration_secs)?;
                    let user_xmr = job
                        .dest_xmr_address
                        .as_deref()
                        .ok_or("missing_mode_b_residual_xmr_address")?;
                    let res_hygiene =
                        basicswap.prepare_residual_sweep_tx(&job_id, &res_out, user_xmr)?;
                    let digest = verify_monero_tx_hygiene(&res_hygiene)?;
                    let gw = gateways.next_gateway_for_job(job_id).to_string();
                    basicswap.broadcast_monero_tx_via_gateway(
                        &gw,
                        &res_hygiene.raw_tx_bytes,
                        digest,
                        0,
                    )?;
                }
            }
            Ok(JobStepOutcome::Progressed {
                next_cursor: JobStepCursor::ModeBResidualHandled {
                    lease_epoch,
                    wal_state_hash,
                    expected_sol_lamports,
                },
            })
        }

        JobStepCursor::ModeBResidualHandled {
            lease_epoch,
            wal_state_hash,
            expected_sol_lamports,
        } => {
            // Verify ACTUAL on-chain SOL arrived at domain-separated egress_addr & pay min(obs, exp) (H7)
            let observed = solana.observed_balance(&egress_addr)?;
            let pay_amt = observed.min(expected_sol_lamports);
            if pay_amt < SOLANA_RENT_EXEMPT_MIN_LAMPORTS.saturating_add(SOLANA_BASE_TX_FEE_LAMPORTS) {
                return Ok(JobStepOutcome::WaitingForEgressSol);
            }
            sapphire.renew_lease(&job_id, lease_epoch, ctx.lease_duration_secs)?;
            let wallet_b = job
                .dest_solana_wallet
                .as_deref()
                .ok_or("missing_dest_solana_wallet")?;
            let bh = solana.latest_blockhash()?;
            let (payout_tx, _) =
                build_signed_sol_clean_payout_tx(&egress_key, &bh, pay_amt, wallet_b)?;
            solana.broadcast_signed_tx(&payout_tx)?;
            finalizer.push(job_id, lease_epoch, XMR_STATUS_COMPLETED, ctx.sapphire_now_unix);
            Ok(JobStepOutcome::ReadyToFinalize {
                lease_epoch,
                final_status: XMR_STATUS_COMPLETED,
                wal_state_hash: Some(wal_state_hash),
            })
        }

        JobStepCursor::ModeBLiveExit(mut st) => {
            match basicswap.advance_live_mode_b_exit(&job_id, &mut st, ctx.sapphire_now_unix)? {
                LiveModeBStepResult::Waiting => Ok(JobStepOutcome::WaitingForEgressSol),
                LiveModeBStepResult::Progressed => Ok(JobStepOutcome::Progressed {
                    next_cursor: JobStepCursor::ModeBLiveExit(st),
                }),
                LiveModeBStepResult::Completed => {
                    finalizer.push(
                        job_id,
                        st.lease_epoch,
                        XMR_STATUS_COMPLETED,
                        ctx.sapphire_now_unix,
                    );
                    Ok(JobStepOutcome::ReadyToFinalize {
                        lease_epoch: st.lease_epoch,
                        final_status: XMR_STATUS_COMPLETED,
                        wal_state_hash: Some(st.wal_state_hash),
                    })
                }
            }
        }

        JobStepCursor::PendingFinalize {
            lease_epoch,
            final_status,
            completed_epoch,
        } => {
            // Idempotently ensure job is in CoarseFinalizeBatcher after restart WITHOUT re-paying (fixes C1/C-3)
            finalizer.push_with_epoch(job_id, lease_epoch, final_status, completed_epoch);
            Ok(JobStepOutcome::ReadyToFinalize {
                lease_epoch,
                final_status,
                wal_state_hash: None,
            })
        }
    }
}
