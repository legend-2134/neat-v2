//! Crash-safe SQLite WAL job store with AES-256-GCM encryption at rest for Rep3 secret shares.

use crate::types::{JobStatus, JobStatusView, SubmitJobRequest};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use rand_core::{OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::sync::{Arc, Mutex};
use thiserror::Error;
use zeroize::Zeroize;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("encryption/decryption failed")]
    Crypto,
    #[error("invalid storage key: {0}")]
    InvalidKey(String),
    #[error("job already exists: {0}")]
    DuplicateJob(String),
    #[error("job not found: {0}")]
    NotFound(String),
}

/// Encrypted, crash-safe job record persisted on disk.
#[derive(Debug, Clone)]
pub struct StoredJob {
    pub request: SubmitJobRequest,
    pub status: JobStatus,
    pub primary_submitter: u8,
    pub ppoi_verdict: Option<String>,
    pub unshield_tx_hash: Option<String>,
    pub exit_tx_hash: Option<String>,
    pub error_message: Option<String>,
    pub created_at_unix: u64,
    pub updated_at_unix: u64,
}

impl StoredJob {
    pub fn to_status_view(&self) -> JobStatusView {
        JobStatusView {
            job_id: self.request.job_id.clone(),
            chain_id: self.request.chain_id,
            status: self.status,
            primary_submitter: self.primary_submitter,
            target_dwell_unix: self.request.target_dwell_unix,
            exit_jitter_secs: self.request.exit_jitter_secs,
            tranche_usdc: self.request.tranche_usdc,
            ppoi_verdict: self.ppoi_verdict.clone(),
            unshield_tx_hash: self.unshield_tx_hash.clone(),
            exit_tx_hash: self.exit_tx_hash.clone(),
            error_message: self.error_message.clone(),
            updated_at_unix: self.updated_at_unix,
        }
    }
}

/// Thread-safe SQLite WAL job store encrypting every job payload (including Rep3 shares) via AES-256-GCM.
#[derive(Clone)]
pub struct JobStore {
    conn: Arc<Mutex<Connection>>,
    key: Arc<[u8; 32]>,
}

impl JobStore {
    pub fn open(path: &Path, storage_key_hex: &str) -> Result<Self, StoreError> {
        let key = decode_storage_key(storage_key_hex)?;
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS jobs (
                job_id TEXT PRIMARY KEY,
                chain_id INTEGER NOT NULL,
                status TEXT NOT NULL,
                primary_submitter INTEGER NOT NULL,
                target_dwell_unix INTEGER NOT NULL,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                ppoi_verdict TEXT,
                unshield_tx_hash TEXT,
                exit_tx_hash TEXT,
                error_message TEXT,
                created_at_unix INTEGER NOT NULL,
                updated_at_unix INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_jobs_due ON jobs(status, target_dwell_unix);",
        )?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            key: Arc::new(key),
        })
    }

    pub fn open_in_memory(storage_key_hex: &str) -> Result<Self, StoreError> {
        let key = decode_storage_key(storage_key_hex)?;
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS jobs (
                job_id TEXT PRIMARY KEY,
                chain_id INTEGER NOT NULL,
                status TEXT NOT NULL,
                primary_submitter INTEGER NOT NULL,
                target_dwell_unix INTEGER NOT NULL,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                ppoi_verdict TEXT,
                unshield_tx_hash TEXT,
                exit_tx_hash TEXT,
                error_message TEXT,
                created_at_unix INTEGER NOT NULL,
                updated_at_unix INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_jobs_due ON jobs(status, target_dwell_unix);",
        )?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            key: Arc::new(key),
        })
    }

    fn encrypt_request(&self, req: &SubmitJobRequest) -> Result<([u8; 12], Vec<u8>), StoreError> {
        let mut plaintext = serde_json::to_vec(req)?;
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let cipher = Aes256Gcm::new_from_slice(&*self.key).map_err(|_| StoreError::Crypto)?;
        let aad = req.job_id.as_bytes();
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &plaintext,
                    aad,
                },
            )
            .map_err(|_| StoreError::Crypto)?;
        plaintext.zeroize();
        Ok((nonce_bytes, ct))
    }

    fn decrypt_request(
        &self,
        job_id: &str,
        nonce_bytes: &[u8],
        ciphertext: &[u8],
    ) -> Result<SubmitJobRequest, StoreError> {
        if nonce_bytes.len() != 12 {
            return Err(StoreError::Crypto);
        }
        let cipher = Aes256Gcm::new_from_slice(&*self.key).map_err(|_| StoreError::Crypto)?;
        let mut pt = cipher
            .decrypt(
                Nonce::from_slice(nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad: job_id.as_bytes(),
                },
            )
            .map_err(|_| StoreError::Crypto)?;
        let req: SubmitJobRequest = serde_json::from_slice(&pt)?;
        pt.zeroize();
        Ok(req)
    }

    /// Persist a newly validated job in `Dwelling` state (idempotent duplicate rejection).
    pub fn insert_job(&self, req: &SubmitJobRequest, now_unix: u64) -> Result<StoredJob, StoreError> {
        let primary = req
            .primary_submitter_party()
            .map_err(StoreError::InvalidKey)?;
        let (nonce, ct) = self.encrypt_request(req)?;
        let status_str = serde_json::to_string(&JobStatus::Dwelling)?;

        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let exists: Option<String> = conn
            .query_row(
                "SELECT job_id FROM jobs WHERE job_id = ?1",
                params![&req.job_id],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_some() {
            return Err(StoreError::DuplicateJob(req.job_id.clone()));
        }

        conn.execute(
            "INSERT INTO jobs (
                job_id, chain_id, status, primary_submitter, target_dwell_unix,
                nonce, ciphertext, created_at_unix, updated_at_unix
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                &req.job_id,
                req.chain_id as i64,
                status_str,
                primary as i64,
                req.target_dwell_unix as i64,
                &nonce[..],
                &ct,
                now_unix as i64,
                now_unix as i64,
            ],
        )?;

        Ok(StoredJob {
            request: req.clone(),
            status: JobStatus::Dwelling,
            primary_submitter: primary,
            ppoi_verdict: None,
            unshield_tx_hash: None,
            exit_tx_hash: None,
            error_message: None,
            created_at_unix: now_unix,
            updated_at_unix: now_unix,
        })
    }

    /// Load and decrypt a job by `job_id`.
    pub fn get_job(&self, job_id: &str) -> Result<Option<StoredJob>, StoreError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let row = conn
            .query_row(
                "SELECT job_id, status, primary_submitter, nonce, ciphertext,
                        ppoi_verdict, unshield_tx_hash, exit_tx_hash, error_message,
                        created_at_unix, updated_at_unix
                 FROM jobs WHERE job_id = ?1",
                params![job_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)? as u8,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, Option<String>>(8)?,
                        r.get::<_, i64>(9)? as u64,
                        r.get::<_, i64>(10)? as u64,
                    ))
                },
            )
            .optional()?;

        match row {
            None => Ok(None),
            Some((
                id,
                status_s,
                primary,
                nonce,
                ct,
                ppoi_verdict,
                unshield_tx_hash,
                exit_tx_hash,
                error_message,
                created_at_unix,
                updated_at_unix,
            )) => {
                let request = self.decrypt_request(&id, &nonce, &ct)?;
                let status: JobStatus = serde_json::from_str(&status_s)?;
                Ok(Some(StoredJob {
                    request,
                    status,
                    primary_submitter: primary,
                    ppoi_verdict,
                    unshield_tx_hash,
                    exit_tx_hash,
                    error_message,
                    created_at_unix,
                    updated_at_unix,
                }))
            }
        }
    }

    /// List all `Dwelling` jobs whose `target_dwell_unix <= now_unix`.
    pub fn list_due_jobs(&self, now_unix: u64) -> Result<Vec<StoredJob>, StoreError> {
        let status_str = serde_json::to_string(&JobStatus::Dwelling)?;
        let rows = {
            let conn = self.conn.lock().expect("sqlite mutex poisoned");
            let mut stmt = conn.prepare(
                "SELECT job_id, status, primary_submitter, nonce, ciphertext,
                        ppoi_verdict, unshield_tx_hash, exit_tx_hash, error_message,
                        created_at_unix, updated_at_unix
                 FROM jobs
                 WHERE status = ?1 AND target_dwell_unix <= ?2
                 ORDER BY target_dwell_unix ASC, job_id ASC",
            )?;
            let mapped = stmt.query_map(params![status_str, now_unix as i64], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)? as u8,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, i64>(9)? as u64,
                    r.get::<_, i64>(10)? as u64,
                ))
            })?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };

        let mut out = Vec::with_capacity(rows.len());
        for (
            id,
            status_s,
            primary,
            nonce,
            ct,
            ppoi_verdict,
            unshield_tx_hash,
            exit_tx_hash,
            error_message,
            created_at_unix,
            updated_at_unix,
        ) in rows
        {
            let request = self.decrypt_request(&id, &nonce, &ct)?;
            let status: JobStatus = serde_json::from_str(&status_s)?;
            out.push(StoredJob {
                request,
                status,
                primary_submitter: primary,
                ppoi_verdict,
                unshield_tx_hash,
                exit_tx_hash,
                error_message,
                created_at_unix,
                updated_at_unix,
            });
        }
        Ok(out)
    }

    /// Update a job's checkpoint status and metadata atomically.
    #[allow(clippy::too_many_arguments)]
    pub fn update_status(
        &self,
        job_id: &str,
        status: JobStatus,
        ppoi_verdict: Option<&str>,
        unshield_tx_hash: Option<&str>,
        exit_tx_hash: Option<&str>,
        error_message: Option<&str>,
        now_unix: u64,
    ) -> Result<(), StoreError> {
        let status_str = serde_json::to_string(&status)?;
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let n = conn.execute(
            "UPDATE jobs
             SET status = ?1,
                 ppoi_verdict = COALESCE(?2, ppoi_verdict),
                 unshield_tx_hash = COALESCE(?3, unshield_tx_hash),
                 exit_tx_hash = COALESCE(?4, exit_tx_hash),
                 error_message = COALESCE(?5, error_message),
                 updated_at_unix = ?6
             WHERE job_id = ?7",
            params![
                status_str,
                ppoi_verdict,
                unshield_tx_hash,
                exit_tx_hash,
                error_message,
                now_unix as i64,
                job_id,
            ],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound(job_id.to_string()));
        }
        Ok(())
    }

    /// On node restart, recover any jobs left mid-`Proving` back into `Dwelling` so they resume safely.
    pub fn recover_interrupted_jobs(&self, now_unix: u64) -> Result<usize, StoreError> {
        let proving = serde_json::to_string(&JobStatus::Proving)?;
        let dwelling = serde_json::to_string(&JobStatus::Dwelling)?;
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let n = conn.execute(
            "UPDATE jobs SET status = ?1, updated_at_unix = ?2 WHERE status = ?3",
            params![dwelling, now_unix as i64, proving],
        )?;
        Ok(n)
    }
}

fn decode_storage_key(hex_str: &str) -> Result<[u8; 32], StoreError> {
    let raw = hex::decode(hex_str.strip_prefix("0x").unwrap_or(hex_str))
        .map_err(|e| StoreError::InvalidKey(e.to_string()))?;
    if raw.len() != 32 {
        return Err(StoreError::InvalidKey(format!(
            "expected 32-byte AES-256 key, got {} bytes",
            raw.len()
        )));
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&raw);
    Ok(k)
}
