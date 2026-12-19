//! Maker identity (Solana keypair file) and the encrypted journal store.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use otc_board::wire::MsgSigner;
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use solana_keypair::Keypair;
use solana_signer::Signer;
use xmr_core::journal::{Entry, Journal};
use zeroize::Zeroizing;

use crate::Error;

/// Reads a Solana CLI keypair file (JSON array of 64 bytes: secret || public).
pub fn read_keypair(path: &Path) -> Result<Keypair, Error> {
    let text = Zeroizing::new(fs::read_to_string(path).map_err(|e| Error::Config(format!("keypair {}: {e}", path.display())))?);
    let bytes: Zeroizing<Vec<u8>> =
        Zeroizing::new(serde_json::from_str(&text).map_err(|_| Error::Config("keypair file is not a JSON byte array".into()))?);
    if bytes.len() != 64 {
        return Err(Error::Config("keypair must be 64 bytes".into()));
    }
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&bytes[..32]);
    let kp = Keypair::new_from_array(*secret);
    if kp.pubkey().as_ref() != &bytes[32..] {
        return Err(Error::Config("keypair public half does not match its secret".into()));
    }
    Ok(kp)
}

/// [`MsgSigner`] over a Solana keypair (board payloads are signed with the same key).
pub struct KeypairSigner<'a>(pub &'a Keypair);

impl MsgSigner for KeypairSigner<'_> {
    fn pubkey(&self) -> [u8; 32] {
        self.0.pubkey().to_bytes()
    }
    fn sign(&self, msg: &[u8]) -> [u8; 64] {
        *self.0.sign_message(msg).as_array()
    }
}

/// Journal key bound to the maker's keypair: `sha256(domain || secret)`.
pub fn journal_key(kp: &Keypair) -> Zeroizing<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(b"xmr-sol-ptlc/maker-daemon/journal-key/v1");
    h.update(kp.secret_bytes());
    Zeroizing::new(h.finalize().into())
}

/// Encrypted, crash-safe journal (xmr_core::journal) persisted atomically to disk.
pub struct JournalStore {
    path: Option<PathBuf>,
    key: Zeroizing<[u8; 32]>,
    pub journal: Journal,
}

impl JournalStore {
    /// Opens `path` (creating a fresh journal if absent). `None` keeps it in memory only.
    pub fn open(path: Option<PathBuf>, key: Zeroizing<[u8; 32]>) -> Result<Self, Error> {
        let journal = match &path {
            Some(p) if p.exists() => {
                let blob = fs::read(p).map_err(|e| Error::Journal(e.to_string()))?;
                Journal::open(&blob, &key).map_err(|e| Error::Journal(e.to_string()))?
            }
            _ => Journal::new(),
        };
        Ok(JournalStore { path, key, journal })
    }

    /// Upserts `entry`, seals the journal and durably writes it BEFORE returning, so the
    /// caller may broadcast only after this succeeds.
    pub fn record(&mut self, entry: Entry) -> Result<(), Error> {
        let blob = self.journal.record_before_broadcast(entry, &self.key, &mut OsRng).map_err(|e| Error::Journal(e.to_string()))?;
        if let Some(p) = &self.path {
            let tmp = p.with_extension("tmp");
            {
                let mut f = fs::File::create(&tmp).map_err(|e| Error::Journal(e.to_string()))?;
                f.write_all(&blob).map_err(|e| Error::Journal(e.to_string()))?;
                f.sync_all().map_err(|e| Error::Journal(e.to_string()))?;
            }
            fs::rename(&tmp, p).map_err(|e| Error::Journal(e.to_string()))?;
        }
        Ok(())
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}
