//! ABI encoders/decoders for silent `contracts/sapphire/NeatXmrJobQueue.sol` (`v3.4`):
//! zero emitted events, auth-gated paginated header reads (`getPendingJobHeaders` + `getJobPayload`),
//! unfunded 2h TTL expiry (`expireUnfundedJob`), dedicated `renewLease`, attested `currentTimestamp()`,
//! monotonic `leaseEpoch` fencing, pre-`Lock Tx A` WAL checkpointing, and 15-min UTC `batchFinalize`.

use crate::pq_crypto::keccak256;

pub const XMR_STATUS_NONE: u8 = 0;
pub const XMR_STATUS_PENDING: u8 = 1;
pub const XMR_STATUS_COMPLETED: u8 = 2;
pub const XMR_STATUS_ABORTED_TO_ORIGIN: u8 = 3;

pub const XMR_FINALIZE_EPOCH_SECS: u64 = 900; // 15-min UTC boundary
pub const XMR_BATCH_FINALIZE_MAX_ITEMS: usize = 8;
pub const FIXED_BATCH_FINALIZE_GAS_LIMIT: u64 = 1_650_000; // Constant gl for padded n=8 (padGas=1.4M + ~27k overhead)
pub const XMR_UNFUNDED_TTL_SECS: u64 = 7_200; // 2h unfunded job expiry

/// Lightweight header row from `NeatXmrJobQueue.getPendingJobHeaders(authToken, offset, limit)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingSapphireXmrJobHeader {
    pub job_id: [u8; 32],
    pub lease_holder: [u8; 20],
    pub lease_epoch: u64,
    pub lease_expires_at: u64,
    pub created_at: u64,
    pub latest_transcript_epoch: u64,
    pub latest_transcript_state_hash: [u8; 32],
}

/// Decoded full row from legacy `getPendingJobs` or paired header + `getJobPayload`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingSapphireXmrJob {
    pub job_id: [u8; 32],
    pub lease_holder: [u8; 20],
    pub lease_epoch: u64,
    pub lease_expires_at: u64,
    pub latest_transcript_state_hash: [u8; 32],
    pub encrypted_payload: Vec<u8>,
}

/// Decoded 7-field tuple from `NeatXmrJobQueue.getJobStatus(bytes32)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SapphireJobStatusInfo {
    pub status: u8,
    pub lease_holder: [u8; 20],
    pub lease_epoch: u64,
    pub lease_expires_at: u64,
    pub created_at: u64,
    pub latest_transcript_epoch: u64,
    pub latest_state_hash: [u8; 32],
}

pub fn compute_sapphire_xmr_gas_limit(payload_len: usize) -> u64 {
    if payload_len <= 3_500 {
        3_500_000
    } else if payload_len <= 9_000 {
        6_000_000
    } else {
        13_500_000
    }
}

/// Pads any `0..=8` real finalize items to exact constant length `XMR_BATCH_FINALIZE_MAX_ITEMS` (8)
/// with CSPRNG random dummy job IDs (silently skipped by `NeatXmrJobQueue.batchFinalize` before
/// `SapphireSubcall.padGas(200_000 + n * 150_000)`) and Fisher-Yates shuffles the array.
/// Eliminates Oasis Nexus `batchFinalize` batch-size (`gas_used`, `gas_limit`, ciphertext length) leaks!
pub fn pad_and_shuffle_batch_finalize(
    items: &[([u8; 32], u64, u8)],
) -> Vec<([u8; 32], u64, u8)> {
    use rand_core::{OsRng, RngCore};
    let take = items.len().min(XMR_BATCH_FINALIZE_MAX_ITEMS);
    let mut padded = Vec::with_capacity(XMR_BATCH_FINALIZE_MAX_ITEMS);
    padded.extend_from_slice(&items[..take]);
    while padded.len() < XMR_BATCH_FINALIZE_MAX_ITEMS {
        let mut dummy_id = [0u8; 32];
        OsRng.fill_bytes(&mut dummy_id);
        let mut r = [0u8; 1];
        OsRng.fill_bytes(&mut r);
        let dummy_status = if (r[0] & 1) == 0 {
            XMR_STATUS_COMPLETED
        } else {
            XMR_STATUS_ABORTED_TO_ORIGIN
        };
        padded.push((dummy_id, 1u64, dummy_status));
    }
    for i in (1..padded.len()).rev() {
        let mut r = [0u8; 8];
        OsRng.fill_bytes(&mut r);
        let j = (u64::from_le_bytes(r) as usize) % (i + 1);
        padded.swap(i, j);
    }
    padded
}

fn push_u256_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&[0u8; 24]);
    out.extend_from_slice(&v.to_be_bytes());
}

fn read_u256_u64(buf: &[u8], offset: usize) -> Result<u64, &'static str> {
    if offset.checked_add(32).is_none_or(|end| end > buf.len()) {
        return Err("abi_word_oob");
    }
    if buf[offset..offset + 24].iter().any(|&b| b != 0) {
        return Err("abi_u64_overflow");
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[offset + 24..offset + 32]);
    Ok(u64::from_be_bytes(b))
}

fn read_u256_usize(buf: &[u8], offset: usize) -> Result<usize, &'static str> {
    let v = read_u256_u64(buf, offset)?;
    usize::try_from(v).map_err(|_| "abi_usize_overflow")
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

pub fn encode_verify_read_auth(auth_token: &[u8; 32]) -> Vec<u8> {
    let sel = &keccak256(b"verifyReadAuth(bytes32)")[..4];
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(sel);
    out.extend_from_slice(auth_token);
    out
}

pub fn encode_current_timestamp() -> Vec<u8> {
    keccak256(b"currentTimestamp()")[..4].to_vec()
}

pub fn encode_pq_pubkey_commitment() -> Vec<u8> {
    keccak256(b"pqPubkeyCommitment()")[..4].to_vec()
}

pub fn encode_pending_count(auth_token: &[u8; 32]) -> Vec<u8> {
    let sel = &keccak256(b"pendingCount(bytes32)")[..4];
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(sel);
    out.extend_from_slice(auth_token);
    out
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

pub fn encode_expire_unfunded_job(job_id: &[u8; 32]) -> Vec<u8> {
    let sel = &keccak256(b"expireUnfundedJob(bytes32)")[..4];
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(sel);
    out.extend_from_slice(job_id);
    out
}

pub fn encode_claim_lease(
    job_id: &[u8; 32],
    expected_epoch: u64,
    duration_secs: u64,
    replica_id: &[u8; 32],
) -> Vec<u8> {
    let sel = &keccak256(b"claimLease(bytes32,uint64,uint64,bytes32)")[..4];
    let mut out = Vec::with_capacity(4 + 128);
    out.extend_from_slice(sel);
    out.extend_from_slice(job_id);
    push_u256_u64(&mut out, expected_epoch);
    push_u256_u64(&mut out, duration_secs);
    out.extend_from_slice(replica_id);
    out
}

pub fn encode_renew_lease(
    job_id: &[u8; 32],
    active_epoch: u64,
    duration_secs: u64,
    replica_id: &[u8; 32],
) -> Vec<u8> {
    let sel = &keccak256(b"renewLease(bytes32,uint64,uint64,bytes32)")[..4];
    let mut out = Vec::with_capacity(4 + 128);
    out.extend_from_slice(sel);
    out.extend_from_slice(job_id);
    push_u256_u64(&mut out, active_epoch);
    push_u256_u64(&mut out, duration_secs);
    out.extend_from_slice(replica_id);
    out
}

pub fn encode_checkpoint_transcript(
    job_id: &[u8; 32],
    lease_epoch: u64,
    state_hash: &[u8; 32],
    encrypted_transcript: &[u8],
    replica_id: &[u8; 32],
) -> Vec<u8> {
    let sel = &keccak256(b"checkpointTranscript(bytes32,uint64,bytes32,bytes,bytes32)")[..4];
    let padded = encrypted_transcript.len().div_ceil(32) * 32;
    let mut out = Vec::with_capacity(4 + 160 + 32 + padded);
    out.extend_from_slice(sel);
    out.extend_from_slice(job_id);
    push_u256_u64(&mut out, lease_epoch);
    out.extend_from_slice(state_hash);
    push_u256_u64(&mut out, 160);
    out.extend_from_slice(replica_id);
    push_u256_u64(&mut out, encrypted_transcript.len() as u64);
    out.extend_from_slice(encrypted_transcript);
    out.resize(4 + 160 + 32 + padded, 0u8);
    out
}

pub fn encode_prune_completed_transcript(job_id: &[u8; 32], epoch: u64) -> Vec<u8> {
    let sel = &keccak256(b"pruneCompletedTranscript(bytes32,uint64)")[..4];
    let mut out = Vec::with_capacity(4 + 64);
    out.extend_from_slice(sel);
    out.extend_from_slice(job_id);
    push_u256_u64(&mut out, epoch);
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

pub fn encode_get_job_status(job_id: &[u8; 32]) -> Vec<u8> {
    let sel = &keccak256(b"getJobStatus(bytes32)")[..4];
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(sel);
    out.extend_from_slice(job_id);
    out
}

pub fn encode_get_pending_job_headers(auth_token: &[u8; 32], offset: u64, limit: u64) -> Vec<u8> {
    let sel = &keccak256(b"getPendingJobHeaders(bytes32,uint256,uint256)")[..4];
    let mut out = Vec::with_capacity(4 + 96);
    out.extend_from_slice(sel);
    out.extend_from_slice(auth_token);
    push_u256_u64(&mut out, offset);
    push_u256_u64(&mut out, limit);
    out
}

pub fn encode_get_job_payload(auth_token: &[u8; 32], job_id: &[u8; 32]) -> Vec<u8> {
    let sel = &keccak256(b"getJobPayload(bytes32,bytes32)")[..4];
    let mut out = Vec::with_capacity(68);
    out.extend_from_slice(sel);
    out.extend_from_slice(auth_token);
    out.extend_from_slice(job_id);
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

pub fn decode_bool_return(raw: &[u8]) -> Result<bool, &'static str> {
    if raw.len() < 32 {
        return Err("abi_bool_short");
    }
    Ok(read_u256_u64(raw, 0)? != 0)
}

pub fn decode_u64_return(raw: &[u8]) -> Result<u64, &'static str> {
    if raw.len() < 32 {
        return Err("abi_u64_short");
    }
    read_u256_u64(raw, 0)
}

pub fn decode_bytes32_return(raw: &[u8]) -> Result<[u8; 32], &'static str> {
    if raw.len() < 32 {
        return Err("abi_bytes32_short");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw[..32]);
    Ok(out)
}

pub fn decode_bytes_return(raw: &[u8]) -> Result<Vec<u8>, &'static str> {
    if raw.len() < 64 {
        return Err("abi_bytes_short");
    }
    let off = read_u256_usize(raw, 0)?;
    let len = read_u256_usize(raw, off)?;
    if len > 16_384 {
        return Err("abi_bytes_too_large");
    }
    let start = off.checked_add(32).ok_or("abi_offset_overflow")?;
    let end = start.checked_add(len).ok_or("abi_offset_overflow")?;
    if end > raw.len() {
        return Err("abi_bytes_oob");
    }
    Ok(raw[start..end].to_vec())
}

pub fn decode_get_job_status(raw: &[u8]) -> Result<SapphireJobStatusInfo, &'static str> {
    if raw.len() < 224 {
        return Err("abi_job_status_short");
    }
    let status_u64 = read_u256_u64(raw, 0)?;
    let status = u8::try_from(status_u64).map_err(|_| "abi_status_overflow")?;
    let mut lease_holder = [0u8; 20];
    lease_holder.copy_from_slice(&raw[32 + 12..64]);
    let lease_epoch = read_u256_u64(raw, 64)?;
    let lease_expires_at = read_u256_u64(raw, 96)?;
    let created_at = read_u256_u64(raw, 128)?;
    let latest_transcript_epoch = read_u256_u64(raw, 160)?;
    let mut latest_state_hash = [0u8; 32];
    latest_state_hash.copy_from_slice(&raw[192..224]);
    Ok(SapphireJobStatusInfo {
        status,
        lease_holder,
        lease_epoch,
        lease_expires_at,
        created_at,
        latest_transcript_epoch,
        latest_state_hash,
    })
}

/// Decode `PendingXmrJobHeader[]` (static 7-word structs = 224 bytes each, no inner offset indirection!).
pub fn decode_get_pending_job_headers(
    raw: &[u8],
) -> Result<Vec<PendingSapphireXmrJobHeader>, &'static str> {
    if raw.len() < 64 {
        return Err("abi_pending_headers_short");
    }
    let array_off = read_u256_usize(raw, 0)?;
    let count = read_u256_usize(raw, array_off)?;
    if count > 256 {
        return Err("abi_pending_headers_too_many");
    }
    let elems_base = array_off.checked_add(32).ok_or("abi_offset_overflow")?;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let st = elems_base
            .checked_add(i.checked_mul(224).ok_or("abi_offset_overflow")?)
            .ok_or("abi_offset_overflow")?;
        if st.checked_add(224).is_none_or(|end| end > raw.len()) {
            return Err("abi_header_oob");
        }
        let mut job_id = [0u8; 32];
        job_id.copy_from_slice(&raw[st..st + 32]);
        let mut lease_holder = [0u8; 20];
        lease_holder.copy_from_slice(&raw[st + 32 + 12..st + 64]);
        let lease_epoch = read_u256_u64(raw, st + 64)?;
        let lease_expires_at = read_u256_u64(raw, st + 96)?;
        let created_at = read_u256_u64(raw, st + 128)?;
        let latest_transcript_epoch = read_u256_u64(raw, st + 160)?;
        let mut latest_transcript_state_hash = [0u8; 32];
        latest_transcript_state_hash.copy_from_slice(&raw[st + 192..st + 224]);
        out.push(PendingSapphireXmrJobHeader {
            job_id,
            lease_holder,
            lease_epoch,
            lease_expires_at,
            created_at,
            latest_transcript_epoch,
            latest_transcript_state_hash,
        });
    }
    Ok(out)
}

/// Decode legacy `PendingXmrJob[]` returned by `getPendingJobs`.
pub fn decode_get_pending_jobs(raw: &[u8]) -> Result<Vec<PendingSapphireXmrJob>, &'static str> {
    if raw.len() < 64 {
        return Err("abi_pending_jobs_short");
    }
    let array_off = read_u256_usize(raw, 0)?;
    let count = read_u256_usize(raw, array_off)?;
    if count > 256 {
        return Err("abi_pending_jobs_too_many");
    }
    let elems_base = array_off.checked_add(32).ok_or("abi_offset_overflow")?;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let ptr_pos = elems_base
            .checked_add(i.checked_mul(32).ok_or("abi_offset_overflow")?)
            .ok_or("abi_offset_overflow")?;
        let rel_struct_off = read_u256_usize(raw, ptr_pos)?;
        let st = elems_base
            .checked_add(rel_struct_off)
            .ok_or("abi_offset_overflow")?;
        if st.checked_add(192).is_none_or(|end| end > raw.len()) {
            return Err("abi_struct_oob");
        }
        let mut job_id = [0u8; 32];
        job_id.copy_from_slice(&raw[st..st + 32]);
        let mut lease_holder = [0u8; 20];
        lease_holder.copy_from_slice(&raw[st + 32 + 12..st + 64]);
        let lease_epoch = read_u256_u64(raw, st + 64)?;
        let lease_expires_at = read_u256_u64(raw, st + 96)?;
        let mut latest_transcript_state_hash = [0u8; 32];
        latest_transcript_state_hash.copy_from_slice(&raw[st + 128..st + 160]);
        let payload_rel = read_u256_usize(raw, st + 160)?;
        let payload_len_pos = st.checked_add(payload_rel).ok_or("abi_offset_overflow")?;
        let payload_len = read_u256_usize(raw, payload_len_pos)?;
        if payload_len > 16_384 {
            return Err("abi_payload_too_large");
        }
        let data_start = payload_len_pos
            .checked_add(32)
            .ok_or("abi_offset_overflow")?;
        let data_end = data_start
            .checked_add(payload_len)
            .ok_or("abi_offset_overflow")?;
        if data_end > raw.len() {
            return Err("abi_payload_oob");
        }
        out.push(PendingSapphireXmrJob {
            job_id,
            lease_holder,
            lease_epoch,
            lease_expires_at,
            latest_transcript_state_hash,
            encrypted_payload: raw[data_start..data_end].to_vec(),
        });
    }
    Ok(out)
}
