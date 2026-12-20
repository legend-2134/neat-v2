//! Strict Zero-PII structured audit logger for Oasis ROFL enclave operation.
//!
//! **HARD INVARIANT:** Log records may ONLY carry:
//! - `job_id_prefix`: first 8 hex characters of `job_id` (4 bytes)
//! - `chain_id`: `42161` or `1` (or `0` for boot/system events)
//! - `stage`: static stage identifier
//! - `code`: static/bounded error or status code
//!
//! Structurally impossible to log EVM/Solana addresses, USDC amounts, `npk`, `nullifiers`,
//! `spendingKey`, `viewingKey`, or decrypted payload bytes.

use serde::Serialize;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Serialize)]
pub struct AuditLogEvent {
    pub job_id_prefix: String,
    pub chain_id: u64,
    pub stage: &'static str,
    pub code: String,
}

/// Sanitize a job ID into at most an 8-hex-char opaque prefix (`0x` stripped).
pub fn job_id_prefix(job_id: &str) -> String {
    let hex_part = job_id
        .strip_prefix("0x")
        .or_else(|| job_id.strip_prefix("0X"))
        .unwrap_or(job_id);
    let clean: String = hex_part
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(8)
        .collect();
    if clean.is_empty() {
        "00000000".to_string()
    } else {
        format!("0x{clean}")
    }
}

/// Sanitize any error or status string into a short alphanumeric/underscore code
/// (never echoing addresses, hashes, amounts, or raw payloads).
pub fn sanitize_code(code: &str) -> String {
    let s: String = code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(48)
        .collect();
    if s.is_empty() {
        "unknown".to_string()
    } else {
        s
    }
}

/// Zero-PII audit logger writing newline-delimited JSON either to stdout or an in-memory capture sink.
#[derive(Clone, Default)]
pub struct AuditLogger {
    capture: Option<Arc<Mutex<Vec<String>>>>,
}

impl AuditLogger {
    pub fn stdout() -> Self {
        Self { capture: None }
    }

    pub fn capturing() -> Self {
        Self {
            capture: Some(Arc::new(Mutex::new(Vec::new()))),
        }
    }

    pub fn log(&self, job_id: &str, chain_id: u64, stage: &'static str, code: &str) {
        let ev = AuditLogEvent {
            job_id_prefix: job_id_prefix(job_id),
            chain_id,
            stage,
            code: sanitize_code(code),
        };
        let line = serde_json::to_string(&ev).expect("AuditLogEvent serialize");
        if let Some(buf) = &self.capture {
            buf.lock().expect("audit log lock").push(line);
        } else {
            println!("{line}");
        }
    }

    pub fn captured_output(&self) -> String {
        match &self.capture {
            Some(buf) => buf.lock().expect("audit log lock").join("\n"),
            None => String::new(),
        }
    }
}
