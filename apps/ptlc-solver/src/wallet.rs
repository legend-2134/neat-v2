//! Isolated solver wallet loader, initializer, and hard safety guards.
//!
//! Refuses to start if pointed at `thor-owner.json`, `thor-relay.json`,
//! `xmr_ptlc-program.json`, `id.json`, any file inside a git repository, any file with
//! permissions looser than `0600`, or known forbidden deploy/owner Solana pubkeys.

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::Path;

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_keypair::Keypair;
use solana_signer::Signer;
use xmr_core::monero::{MoneroKeys, Network};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::config::enforce_owner_only_permissions;
use crate::Error;

/// Key files that the solver must NEVER touch under any circumstances.
pub const FORBIDDEN_FILENAMES: &[&str] = &[
    "thor-owner.json",
    "thor-relay.json",
    "xmr_ptlc-program.json",
    "id.json",
];

/// Deploy authority & program pubkeys that the solver must NEVER load as its hot wallet.
pub const FORBIDDEN_SOL_PUBKEYS: &[&str] = &[
    "F8ohC8oHcvBHyqC6a46oKxWYX9bfBy8xzercBRnTLd2G",
    "69SqWpCE3NTdFzAQ7hrJrtADp8akAPhasDpCXs7FLK8c",
];

#[derive(Serialize, Deserialize)]
struct XmrWalletFile {
    version: u8,
    network: String,
    seed_hex: String,
    address: String,
}

/// Dedicated isolated Monero hot wallet for receiving swept PTLC XMR outputs.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SolverXmrWallet {
    seed: [u8; 32],
    #[zeroize(skip)]
    network: Network,
    #[zeroize(skip)]
    address: String,
}

impl fmt::Debug for SolverXmrWallet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SolverXmrWallet")
            .field("network", &self.network)
            .field("address", &self.address)
            .field("seed", &"<redacted>")
            .finish()
    }
}

impl SolverXmrWallet {
    pub fn from_seed(seed: [u8; 32], network: Network) -> Self {
        let keys = MoneroKeys::from_seed(&seed);
        let address = keys.address(network).to_base58();
        SolverXmrWallet { seed, network, address }
    }

    pub fn keys(&self) -> MoneroKeys {
        MoneroKeys::from_seed(&self.seed)
    }

    pub fn address(&self) -> &str {
        &self.address
    }

    pub fn network(&self) -> Network {
        self.network
    }
}

/// Isolated solver wallet pair (Solana hot keypair + Monero sweep destination wallet).
pub struct SolverWallets {
    pub sol_keypair: Keypair,
    pub xmr_wallet: SolverXmrWallet,
}

impl SolverWallets {
    pub fn sol_pubkey(&self) -> Address {
        self.sol_keypair.pubkey()
    }

    /// Derives a domain-separated 32-byte AES-256-GCM key for sealing per-swap secrets in SQLite.
    pub fn db_seal_key(&self) -> Zeroizing<[u8; 32]> {
        let mut h = Sha256::new();
        h.update(b"xmr-sol-ptlc/ptlc-solver/db-seal-key/v1");
        h.update(self.sol_keypair.secret_bytes());
        Zeroizing::new(h.finalize().into())
    }
}

/// Rejects forbidden wallet filenames, paths inside a git repo, or forbidden pubkeys.
pub fn validate_wallet_path(path: &Path, label: &str, check_git_repo: bool) -> Result<(), Error> {
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| Error::WalletGuard(format!("{label}: missing filename in {}", path.display())))?;
    let lower = fname.to_ascii_lowercase();
    for forbidden in FORBIDDEN_FILENAMES {
        if lower == *forbidden || lower.contains(forbidden.trim_end_matches(".json")) {
            return Err(Error::WalletGuard(format!(
                "refusing to use forbidden key file {fname:?} for {label}; use dedicated isolated ~/.config/xmr-sol-ptlc/secrets/ptlc-solver-*.json"
            )));
        }
    }
    if check_git_repo && is_inside_git_repo(path) {
        return Err(Error::WalletGuard(format!(
            "refusing to store or load {label} inside a git repository: {}",
            path.display()
        )));
    }
    Ok(())
}

fn is_inside_git_repo(path: &Path) -> bool {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map(|d| d.join(path)).unwrap_or_else(|_| path.to_path_buf())
    };
    let mut cur = abs.parent();
    while let Some(dir) = cur {
        if dir.join(".git").exists() {
            return true;
        }
        cur = dir.parent();
    }
    false
}

/// Validates and loads the isolated Solana and Monero solver wallets.
pub fn load_isolated_wallets(
    sol_path: &Path,
    xmr_path: &Path,
    expected_network: Network,
) -> Result<SolverWallets, Error> {
    load_isolated_wallets_inner(sol_path, xmr_path, expected_network, true)
}

/// Internal loader allowing tests to pass temporary paths without skipping forbidden-file or permission checks.
pub fn load_isolated_wallets_inner(
    sol_path: &Path,
    xmr_path: &Path,
    expected_network: Network,
    check_git_repo: bool,
) -> Result<SolverWallets, Error> {
    validate_wallet_path(sol_path, "solana solver wallet", check_git_repo)?;
    validate_wallet_path(xmr_path, "monero solver wallet", check_git_repo)?;
    if sol_path == xmr_path {
        return Err(Error::WalletGuard("sol_wallet_path and xmr_wallet_path must be distinct files".into()));
    }
    enforce_owner_only_permissions(sol_path, "solana solver wallet")?;
    enforce_owner_only_permissions(xmr_path, "monero solver wallet")?;

    let sol_keypair = read_sol_keypair(sol_path)?;
    let sol_pub = sol_keypair.pubkey().to_string();
    for forbidden_pk in FORBIDDEN_SOL_PUBKEYS {
        if sol_pub == *forbidden_pk {
            return Err(Error::WalletGuard(format!(
                "refusing to run solver with forbidden pubkey {sol_pub}; use a dedicated isolated solver hot wallet"
            )));
        }
    }

    let xmr_wallet = read_xmr_wallet(xmr_path, expected_network)?;
    Ok(SolverWallets { sol_keypair, xmr_wallet })
}

fn read_sol_keypair(path: &Path) -> Result<Keypair, Error> {
    let text = Zeroizing::new(
        fs::read_to_string(path)
            .map_err(|e| Error::WalletGuard(format!("reading sol wallet {}: {e}", path.display())))?,
    );
    let bytes: Zeroizing<Vec<u8>> = Zeroizing::new(
        serde_json::from_str(&text)
            .map_err(|_| Error::WalletGuard("sol wallet is not a 64-byte JSON array".into()))?,
    );
    if bytes.len() != 64 {
        return Err(Error::WalletGuard(format!("sol wallet must be 64 bytes, got {}", bytes.len())));
    }
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&bytes[..32]);
    let kp = Keypair::new_from_array(*secret);
    if kp.pubkey().as_ref() != &bytes[32..] {
        return Err(Error::WalletGuard("sol wallet public half does not match secret".into()));
    }
    Ok(kp)
}

fn read_xmr_wallet(path: &Path, expected_network: Network) -> Result<SolverXmrWallet, Error> {
    let text = Zeroizing::new(
        fs::read_to_string(path)
            .map_err(|e| Error::WalletGuard(format!("reading xmr wallet {}: {e}", path.display())))?,
    );
    let parsed: XmrWalletFile = serde_json::from_str(&text)
        .map_err(|e| Error::WalletGuard(format!("parsing xmr wallet JSON: {e}")))?;
    if parsed.version != 1 {
        return Err(Error::WalletGuard(format!("unsupported xmr wallet version {}", parsed.version)));
    }
    let file_net = parse_network(&parsed.network)?;
    if file_net != expected_network {
        return Err(Error::WalletGuard(format!(
            "xmr wallet network {:?} does not match configured {:?}",
            file_net, expected_network
        )));
    }
    let raw_seed = Zeroizing::new(
        hex::decode(parsed.seed_hex.trim())
            .map_err(|_| Error::WalletGuard("xmr wallet seed_hex is not valid hex".into()))?,
    );
    if raw_seed.len() != 32 {
        return Err(Error::WalletGuard("xmr wallet seed_hex must be 32 bytes".into()));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&raw_seed);
    let wallet = SolverXmrWallet::from_seed(*seed, expected_network);
    if wallet.address() != parsed.address {
        return Err(Error::WalletGuard("xmr wallet address does not match derived seed".into()));
    }
    Ok(wallet)
}

fn parse_network(s: &str) -> Result<Network, Error> {
    match s {
        "mainnet" => Ok(Network::Mainnet),
        "stagenet" => Ok(Network::Stagenet),
        "testnet" => Ok(Network::Testnet),
        other => Err(Error::WalletGuard(format!("unknown network {other:?}"))),
    }
}

fn network_str(n: Network) -> &'static str {
    match n {
        Network::Mainnet => "mainnet",
        Network::Stagenet => "stagenet",
        Network::Testnet => "testnet",
    }
}

/// Generates a brand-new dedicated isolated solver wallet pair (`0600` files inside `0700` dir).
/// Refuses to overwrite existing wallet files and never prints private key material.
pub fn init_isolated_wallets(
    sol_path: &Path,
    xmr_path: &Path,
    network: Network,
) -> Result<(Address, String), Error> {
    init_isolated_wallets_inner(sol_path, xmr_path, network, true)
}

pub fn init_isolated_wallets_inner(
    sol_path: &Path,
    xmr_path: &Path,
    network: Network,
    check_git_repo: bool,
) -> Result<(Address, String), Error> {
    validate_wallet_path(sol_path, "solana solver wallet", check_git_repo)?;
    validate_wallet_path(xmr_path, "monero solver wallet", check_git_repo)?;
    if sol_path.exists() {
        return Err(Error::WalletGuard(format!(
            "refusing to overwrite existing sol wallet at {}",
            sol_path.display()
        )));
    }
    if xmr_path.exists() {
        return Err(Error::WalletGuard(format!(
            "refusing to overwrite existing xmr wallet at {}",
            xmr_path.display()
        )));
    }

    for p in [sol_path, xmr_path] {
        if let Some(dir) = p.parent() {
            fs::create_dir_all(dir)
                .map_err(|e| Error::WalletGuard(format!("creating {}: {e}", dir.display())))?;
            set_dir_0700(dir)?;
        }
    }

    // Generate Solana keypair (64-byte JSON array: secret || pubkey)
    let kp = Keypair::new();
    let mut raw_sol = Zeroizing::new(Vec::with_capacity(64));
    raw_sol.extend_from_slice(kp.secret_bytes());
    raw_sol.extend_from_slice(kp.pubkey().as_ref());
    let sol_json = Zeroizing::new(
        serde_json::to_string(&*raw_sol)
            .map_err(|e| Error::WalletGuard(format!("serializing sol keypair: {e}")))?,
    );
    write_secret_file_0600(sol_path, sol_json.as_bytes())?;

    // Generate Monero CSPRNG 32-byte seed wallet
    let mut xmr_seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(xmr_seed.as_mut());
    let xmr_wallet = SolverXmrWallet::from_seed(*xmr_seed, network);
    let xmr_doc = XmrWalletFile {
        version: 1,
        network: network_str(network).to_string(),
        seed_hex: hex::encode(*xmr_seed),
        address: xmr_wallet.address().to_string(),
    };
    let xmr_json = Zeroizing::new(
        serde_json::to_string_pretty(&xmr_doc)
            .map_err(|e| Error::WalletGuard(format!("serializing xmr wallet: {e}")))?,
    );
    write_secret_file_0600(xmr_path, xmr_json.as_bytes())?;

    Ok((kp.pubkey(), xmr_wallet.address().to_string()))
}

#[cfg(unix)]
fn set_dir_0700(dir: &Path) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| Error::WalletGuard(format!("chmod 700 {}: {e}", dir.display())))
}

#[cfg(not(unix))]
fn set_dir_0700(_dir: &Path) -> Result<(), Error> {
    Ok(())
}

#[cfg(unix)]
pub fn write_secret_file_0600(path: &Path, content: &[u8]) -> Result<(), Error> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| Error::WalletGuard(format!("creating {}: {e}", path.display())))?;
    f.write_all(content)
        .map_err(|e| Error::WalletGuard(format!("writing {}: {e}", path.display())))?;
    f.sync_all()
        .map_err(|e| Error::WalletGuard(format!("syncing {}: {e}", path.display())))?;
    Ok(())
}

#[cfg(not(unix))]
pub fn write_secret_file_0600(path: &Path, content: &[u8]) -> Result<(), Error> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| Error::WalletGuard(format!("creating {}: {e}", path.display())))?;
    f.write_all(content)
        .map_err(|e| Error::WalletGuard(format!("writing {}: {e}", path.display())))?;
    f.sync_all()
        .map_err(|e| Error::WalletGuard(format!("syncing {}: {e}", path.display())))?;
    Ok(())
}
