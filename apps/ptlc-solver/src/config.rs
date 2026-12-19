//! Solver configuration, hard risk defaults, and `solver.env` (`0600`) loader.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use otc_board::wire::{CLAIM_WINDOW_MIN, LAMPORTS_PER_SOL, SLASH_GAP_MIN};
use solana_address::Address;
use xmr_core::monero::Network;

use crate::oracle::OracleConfig;
use crate::risk::RiskCaps;
use crate::Error;

/// Mainnet `xmr-ptlc` SBPFv3 escrow program id.
pub const DEFAULT_PROGRAM_ID: &str = "69SqWpCE3NTdFzAQ7hrJrtADp8akAPhasDpCXs7FLK8c";
pub const DEFAULT_OTC_BOARD_URL: &str = "http://127.0.0.1:8787";
pub const DEFAULT_SOLANA_RPC_URL: &str = "https://api.mainnet-beta.solana.com";
pub const DEFAULT_MONEROD_URL: &str = "https://node.sethforprivacy.com";

/// 0.05 XMR dust floor matching Neat's Private Route minimum.
pub const DEFAULT_MIN_FILL_XMR_PICONEROS: u64 = 50_000_000_000;
/// Default quote spread over mid (50 bps = midpoint of 40-60 bps target).
pub const DEFAULT_SPREAD_BPS: u32 = 50;
/// Strict quote TTL (120 seconds).
pub const DEFAULT_QUOTE_TTL_SECS: u64 = 120;
/// Refresh quotes every 45 seconds (well before 120s expiry and well under board's 10/min limit).
pub const DEFAULT_QUOTE_REFRESH_SECS: u64 = 45;
/// Reprice early if oracle mid moves by at least 25 bps.
pub const DEFAULT_QUOTE_REPRICE_BPS: u64 = 25;
/// Minimum cooldown between offer cancellations/re-publishes to respect board rate limits.
pub const DEFAULT_QUOTE_MIN_COOLDOWN_SECS: u64 = 10;
/// Required Monero confirmations on mainnet (>= 10).
pub const MAINNET_MIN_XMR_CONFS: u32 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunMode {
    /// Paper mode: fetches live prices, logs simulated signed quotes, never posts offers or broadcasts txs.
    DryRun,
    /// Live mode: posts signed quotes to `otc-board` and executes atomic PTLC escrows + XMR sweeps.
    Live,
}

#[derive(Debug, Clone)]
pub struct SolverConfig {
    pub mode: RunMode,
    pub otc_board_url: String,
    pub solana_rpc_url: String,
    pub monerod_url: String,
    pub program_id: Address,
    pub network: Network,
    pub sol_wallet_path: PathBuf,
    pub xmr_wallet_path: PathBuf,
    pub db_path: PathBuf,
    pub spread_bps: u32,
    pub min_fill_xmr_piconeros: u64,
    pub quote_ttl_secs: u64,
    pub quote_refresh_secs: u64,
    pub quote_reprice_bps: u64,
    pub quote_min_cooldown_secs: u64,
    pub enable_sol_to_xmr: bool,
    pub required_xmr_confs: u32,
    pub t1_window_slots: u64,
    pub t2_window_slots: u64,
    pub slots_per_conf: u64,
    pub lock_phase_margin_slots: u64,
    pub min_lock_margin_slots: u64,
    pub cosign_margin_slots: u64,
    pub resign_after_slots: u64,
    pub poll_secs: u64,
    pub oracle: OracleConfig,
    pub risk: RiskCaps,
}

impl SolverConfig {
    pub fn default_with_home(home: &Path) -> Result<Self, Error> {
        let program_id = Address::from_str(DEFAULT_PROGRAM_ID)
            .map_err(|e| Error::Config(format!("invalid default program id: {e:?}")))?;
        Ok(SolverConfig {
            mode: RunMode::DryRun,
            otc_board_url: DEFAULT_OTC_BOARD_URL.to_string(),
            solana_rpc_url: DEFAULT_SOLANA_RPC_URL.to_string(),
            monerod_url: DEFAULT_MONEROD_URL.to_string(),
            program_id,
            network: Network::Mainnet,
            sol_wallet_path: home.join(".config/xmr-sol-ptlc/secrets/ptlc-solver-sol.json"),
            xmr_wallet_path: home.join(".config/xmr-sol-ptlc/secrets/ptlc-solver-xmr.json"),
            db_path: home.join(".local/share/neat-ptlc-solver/solver.db"),
            spread_bps: DEFAULT_SPREAD_BPS,
            min_fill_xmr_piconeros: DEFAULT_MIN_FILL_XMR_PICONEROS,
            quote_ttl_secs: DEFAULT_QUOTE_TTL_SECS,
            quote_refresh_secs: DEFAULT_QUOTE_REFRESH_SECS,
            quote_reprice_bps: DEFAULT_QUOTE_REPRICE_BPS,
            quote_min_cooldown_secs: DEFAULT_QUOTE_MIN_COOLDOWN_SECS,
            enable_sol_to_xmr: false,
            required_xmr_confs: MAINNET_MIN_XMR_CONFS,
            t1_window_slots: CLAIM_WINDOW_MIN,
            t2_window_slots: SLASH_GAP_MIN,
            slots_per_conf: 300,
            lock_phase_margin_slots: 1_200,
            min_lock_margin_slots: 900,
            cosign_margin_slots: 150,
            resign_after_slots: 120,
            poll_secs: 5,
            oracle: OracleConfig::default(),
            risk: RiskCaps::default(),
        })
    }

    pub fn validate(&self) -> Result<(), Error> {
        if self.spread_bps == 0 || self.spread_bps > 1_000 {
            return Err(Error::Config(format!("spread_bps {} must be in 1..=1000", self.spread_bps)));
        }
        if self.min_fill_xmr_piconeros == 0 {
            return Err(Error::Config("min_fill_xmr_piconeros must be > 0".into()));
        }
        if self.quote_ttl_secs < 30 || self.quote_ttl_secs > 3_600 {
            return Err(Error::Config(format!(
                "quote_ttl_secs {} must be in 30..=3600",
                self.quote_ttl_secs
            )));
        }
        if self.quote_refresh_secs == 0 || self.quote_refresh_secs >= self.quote_ttl_secs {
            return Err(Error::Config("quote_refresh_secs must be in 1..quote_ttl_secs".into()));
        }
        if self.network == Network::Mainnet && self.required_xmr_confs < MAINNET_MIN_XMR_CONFS {
            return Err(Error::Config(format!(
                "mainnet requires required_xmr_confs >= {MAINNET_MIN_XMR_CONFS} (got {})",
                self.required_xmr_confs
            )));
        }
        if self.required_xmr_confs == 0 || self.required_xmr_confs > 10 {
            return Err(Error::Config(format!(
                "required_xmr_confs {} must be in 1..=10 (otc-board limit)",
                self.required_xmr_confs
            )));
        }
        if self.t1_window_slots < CLAIM_WINDOW_MIN {
            return Err(Error::Config(format!(
                "t1_window_slots {} < CLAIM_WINDOW_MIN ({CLAIM_WINDOW_MIN})",
                self.t1_window_slots
            )));
        }
        if self.t2_window_slots < SLASH_GAP_MIN {
            return Err(Error::Config(format!(
                "t2_window_slots {} < SLASH_GAP_MIN ({SLASH_GAP_MIN})",
                self.t2_window_slots
            )));
        }
        if self.lock_phase_margin_slots < self.min_lock_margin_slots {
            return Err(Error::Config(
                "lock_phase_margin_slots must be >= min_lock_margin_slots".into(),
            ));
        }
        if self.cosign_margin_slots < 60 {
            return Err(Error::Config("cosign_margin_slots must be >= 60 slots".into()));
        }
        self.oracle.validate()?;
        self.risk.validate()?;
        Ok(())
    }
}

/// Parse a decimal SOL string (e.g. `"2.0"`, `"0.15"`) into exact lamports without float drift.
pub fn parse_sol_to_lamports(raw: &str) -> Result<u64, Error> {
    parse_decimal_units(raw, 9, "SOL")
}

/// Parse a decimal XMR string (e.g. `"0.05"`) into exact piconeros without float drift.
pub fn parse_xmr_to_piconeros(raw: &str) -> Result<u64, Error> {
    parse_decimal_units(raw, 12, "XMR")
}

fn parse_decimal_units(raw: &str, decimals: usize, unit: &str) -> Result<u64, Error> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') {
        return Err(Error::Config(format!("invalid {unit} amount {raw:?}")));
    }
    let mut parts = s.split('.');
    let whole_str = parts.next().unwrap_or("");
    let frac_str = parts.next();
    if parts.next().is_some() {
        return Err(Error::Config(format!("invalid {unit} amount {raw:?}")));
    }
    let whole: u128 = if whole_str.is_empty() {
        0
    } else {
        whole_str
            .parse::<u128>()
            .map_err(|_| Error::Config(format!("invalid {unit} amount {raw:?}")))?
    };
    let frac: u128 = match frac_str {
        None | Some("") => 0,
        Some(f) => {
            if f.len() > decimals || !f.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::Config(format!("invalid {unit} fractional digits {raw:?}")));
            }
            let padded = format!("{f}{}", "0".repeat(decimals - f.len()));
            padded
                .parse::<u128>()
                .map_err(|_| Error::Config(format!("invalid {unit} amount {raw:?}")))?
        }
    };
    let scale = 10u128.pow(decimals as u32);
    let total = whole
        .checked_mul(scale)
        .and_then(|w| w.checked_add(frac))
        .ok_or_else(|| Error::Config(format!("{unit} amount overflows u128")))?;
    u64::try_from(total).map_err(|_| Error::Config(format!("{unit} amount overflows u64")))
}

/// Formats lamports as a clean human-readable SOL string (e.g. `2.000000000`).
pub fn format_sol(lamports: u64) -> String {
    let whole = lamports / LAMPORTS_PER_SOL;
    let frac = lamports % LAMPORTS_PER_SOL;
    format!("{whole}.{frac:09}")
}

/// Formats piconeros as a clean human-readable XMR string (e.g. `0.050000000000`).
pub fn format_xmr(piconeros: u64) -> String {
    const PICOS: u64 = 1_000_000_000_000;
    let whole = piconeros / PICOS;
    let frac = piconeros % PICOS;
    format!("{whole}.{frac:012}")
}

/// Loads `KEY=VALUE` entries from `~/.config/xmr-sol-ptlc/solver.env` (if present).
/// Enforces `0600` (no group/other permissions) on Unix so private RPC API keys (e.g. Helius)
/// are never exposed to other local users.
pub fn load_env_file(path: &Path) -> Result<HashMap<String, String>, Error> {
    if !path.exists() {
        return Ok(HashMap::new());
    }
    enforce_owner_only_permissions(path, "solver.env")?;
    let content = fs::read_to_string(path)
        .map_err(|e| Error::Config(format!("reading {}: {e}", path.display())))?;
    parse_env_str(&content)
}

pub fn parse_env_str(content: &str) -> Result<HashMap<String, String>, Error> {
    let mut map = HashMap::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else {
            return Err(Error::Config(format!("solver.env line {}: expected KEY=VALUE", idx + 1)));
        };
        let key = k.trim();
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(Error::Config(format!("solver.env line {}: invalid key {key:?}", idx + 1)));
        }
        let mut val = v.trim();
        if ((val.starts_with('"') && val.ends_with('"')) || (val.starts_with('\'') && val.ends_with('\'')))
            && val.len() >= 2
        {
            val = &val[1..val.len() - 1];
        }
        map.insert(key.to_string(), val.to_string());
    }
    Ok(map)
}

#[cfg(unix)]
pub fn enforce_owner_only_permissions(path: &Path, label: &str) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    let meta = fs::metadata(path)
        .map_err(|e| Error::WalletGuard(format!("stat {label} ({}): {e}", path.display())))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(Error::WalletGuard(format!(
            "{label} ({}) has insecure permissions {mode:04o}; run `chmod 600 {}`",
            path.display(),
            path.display()
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn enforce_owner_only_permissions(_path: &Path, _label: &str) -> Result<(), Error> {
    Ok(())
}

/// Redacts query parameters and credentials from RPC URLs before printing to logs.
pub fn redact_url(url: &str) -> String {
    let no_query = url.split('?').next().unwrap_or(url);
    let no_frag = no_query.split('#').next().unwrap_or(no_query);
    if let Some((scheme, rest)) = no_frag.split_once("://") {
        if let Some((_, host_path)) = rest.split_once('@') {
            return format!("{scheme}://***@{host_path}");
        }
    }
    if url.contains('?') {
        format!("{no_frag}?<redacted>")
    } else {
        no_frag.to_string()
    }
}

pub fn home_dir() -> Result<PathBuf, Error> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| Error::Config("HOME environment variable is not set".into()))
}
