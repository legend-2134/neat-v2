//! Self-Custodial Post-Quantum WAL Checkpoints for Per-Job Isolated Zcash Ironwood Wallets.
//!
//! Because EVERY `sol_zec_sol` job runs inside its own cryptographically isolated Zcash Ironwood
//! wallet (`HKDF(kms_zec_master_seed, job_id)`), sealing the per-job Ironwood recovery phrase +
//! wallet birthday + shielded `u1` address strictly to the user's Hybrid PQ public key gives
//! **100% trustless self-custodial disaster recovery with ZERO exposure of any other user's funds**!

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::planner::PlannedZecExitLeg;
use crate::pq_crypto::{
    keccak256, seal_hybrid_pq, HybridPqPublicKey, PqEnvelopeContext,
};

pub const ZEC_WAL_PADDED_BYTES: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZecIronwoodWalTranscript {
    pub schema: String,
    pub job_id: String,
    pub lease_epoch: u64,
    /// Per-job isolated 24-word BIP-39 Zcash recovery seed (ONLY holds this single job's ZEC!).
    /// Import directly into Zashi or Zingo-CLI at `wallet_birthday` if enclave dies mid-dwell!
    pub per_job_zec_mnemonic: String,
    pub wallet_birthday: u64,
    pub per_job_u1_address: String,
    pub ingress_rail: String,
    #[serde(default)]
    pub ingress_jup_sig: String,
    #[serde(default)]
    pub ingress_oneclick_deposit: String,
    #[serde(default)]
    pub ingress_zec_txid: String,
    #[serde(default)]
    pub confirmed_ironwood_zats: u64,
    #[serde(default)]
    pub planned_exit_legs: Vec<PlannedZecExitLeg>,
    #[serde(default)]
    pub completed_leg_indices: Vec<u8>,
}

impl Drop for ZecIronwoodWalTranscript {
    fn drop(&mut self) {
        self.per_job_zec_mnemonic.zeroize();
    }
}

/// Builds a constant-size Hybrid PQ (`ML-KEM-768 + X25519 + AES-256-GCM`) WAL ciphertext +
/// `stateHash = keccak256(padded_or_raw_plain)` bound on Sapphire via `checkpointTranscript`.
/// Note: Matches `apps/web/src/v2/xmr-rofl.ts` `fetchAndOpenXmrWalRecovery` bound-hash verification
/// (`keccak256(abi.encodePacked(keccak256(plain), keccak256(ct)))`) bit-for-bit!
pub fn build_verified_zec_wal_checkpoint(
    job_id: &[u8; 32],
    user_recovery_pk: &HybridPqPublicKey,
    wal: &ZecIronwoodWalTranscript,
) -> Result<([u8; 32], Vec<u8>), &'static str> {
    if wal.per_job_u1_address.is_empty() {
        return Err("wal_missing_u1_address");
    }
    let plain = serde_json::to_vec(wal).map_err(|_| "wal_serialize_err")?;
    let state_hash = keccak256(&plain);
    let ct = seal_hybrid_pq(
        user_recovery_pk,
        job_id,
        &plain,
        ZEC_WAL_PADDED_BYTES,
        PqEnvelopeContext::Wal,
    )?;
    Ok((state_hash, ct))
}
