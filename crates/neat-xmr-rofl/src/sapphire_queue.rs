//! ABI encoders/decoders for silent `contracts/sapphire/NeatXmrJobQueue.sol`
//! (zero emitted events, auth-gated reads, monotonic `leaseEpoch` fencing, pre-`Lock Tx A` WAL
//! recovery transcript checkpointing, and coarse 15-min UTC epoch `batchFinalize`).

use crate::pq_crypto::keccak256;

pub const XMR_STATUS_NONE: u8 = 0;
pub const XMR_STATUS_PENDING: u8 = 1;
pub const XMR_STATUS_COMPLETED: u8 = 2;
pub const XMR_STATUS_ABORTED_TO_ORIGIN: u8 = 3;

pub const XMR_FINALIZE_EPOCH_SECS: u64 = 900; // 15-min UTC boundary
pub const XMR_BATCH_FINALIZE_MAX_ITEMS: usize = 8;

fn push_u256_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&[0u8; 24]);
    out.extend_from_slice(&v.to_be_bytes());
}

pub fn encode_set_enclave_config(auth_hash: &[u8; 32], pq_commitment: &[u8; 32]) -> Vec<u8> {
    let sel = &keccak256(b"setEnclaveConfig(bytes32,bytes32)")[..4];
    let mut out = Vec::with_capacity(68);
    out.extend_from_slice(sel);
    out.extend_from_slice(auth_hash);
    out.extend_from_slice(pq_commitment);
    out
}

pub fn encode_is_read_auth_initialized() -> Vec<u8> {
    keccak256(b"isReadAuthInitialized()")[..4].to_vec()
}

pub fn encode_submit_job(job_id: &[u8; 32], encrypted_payload: &[u8]) -> Vec<u8> {
    let sel = &keccak256(b"submitJob(bytes32,bytes)")[..4];
    let padded = encrypted_payload.len().div_ceil(32) * 32;
    let mut out = Vec::with_capacity(4 + 64 + 32 + padded);
    out.extend_from_slice(sel);
    out.extend_from_slice(job_id);
    push_u256_u64(&mut out, 64);
    push_u256_u64(&mut out, encrypted_payload.len() as u64);
    out.extend_from_slice(encrypted_payload);
    out.resize(4 + 64 + 32 + padded, 0u8);
    out
}

pub fn encode_claim_lease(job_id: &[u8; 32], expected_epoch: u64, duration_secs: u64) -> Vec<u8> {
    let sel = &keccak256(b"claimLease(bytes32,uint64,uint64)")[..4];
    let mut out = Vec::with_capacity(4 + 96);
    out.extend_from_slice(sel);
    out.extend_from_slice(job_id);
    push_u256_u64(&mut out, expected_epoch);
    push_u256_u64(&mut out, duration_secs);
    out
}

pub fn encode_checkpoint_transcript(
    job_id: &[u8; 32],
    lease_epoch: u64,
    state_hash: &[u8; 32],
    encrypted_transcript: &[u8],
) -> Vec<u8> {
    let sel = &keccak256(b"checkpointTranscript(bytes32,uint64,bytes32,bytes)")[..4];
    let padded = encrypted_transcript.len().div_ceil(32) * 32;
    let mut out = Vec::with_capacity(4 + 128 + 32 + padded);
    out.extend_from_slice(sel);
    out.extend_from_slice(job_id);
    push_u256_u64(&mut out, lease_epoch);
    out.extend_from_slice(state_hash);
    push_u256_u64(&mut out, 128);
    push_u256_u64(&mut out, encrypted_transcript.len() as u64);
    out.extend_from_slice(encrypted_transcript);
    out.resize(4 + 128 + 32 + padded, 0u8);
    out
}

pub fn encode_batch_finalize(items: &[([u8; 32], u64, u8)]) -> Vec<u8> {
    let sel = &keccak256(b"batchFinalize(bytes32[],uint64[],uint8[])")[..4];
    let n = items.len();
    let head = 96usize;
    let sec_len = 32 + n * 32;
    let mut out = Vec::with_capacity(4 + head + sec_len * 3);
    out.extend_from_slice(sel);
    push_u256_u64(&mut out, head as u64);
    push_u256_u64(&mut out, (head + sec_len) as u64);
    push_u256_u64(&mut out, (head + sec_len * 2) as u64);
    push_u256_u64(&mut out, n as u64);
    for (id, _, _) in items {
        out.extend_from_slice(id);
    }
    push_u256_u64(&mut out, n as u64);
    for (_, ep, _) in items {
        push_u256_u64(&mut out, *ep);
    }
    push_u256_u64(&mut out, n as u64);
    for (_, _, st) in items {
        push_u256_u64(&mut out, *st as u64);
    }
    out
}

pub fn encode_get_pending_jobs(auth_token: &[u8; 32], offset: u64, limit: u64) -> Vec<u8> {
    let sel = &keccak256(b"getPendingJobs(bytes32,uint256,uint256)")[..4];
    let mut out = Vec::with_capacity(4 + 96);
    out.extend_from_slice(sel);
    out.extend_from_slice(auth_token);
    push_u256_u64(&mut out, offset);
    push_u256_u64(&mut out, limit);
    out
}

pub fn encode_get_recovery_transcript(job_id: &[u8; 32], epoch: u64) -> Vec<u8> {
    let sel = &keccak256(b"getRecoveryTranscript(bytes32,uint64)")[..4];
    let mut out = Vec::with_capacity(68);
    out.extend_from_slice(sel);
    out.extend_from_slice(job_id);
    push_u256_u64(&mut out, epoch);
    out
}
