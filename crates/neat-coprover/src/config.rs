//! Chain configuration, verified Railgun `V2_PoseidonMerkle` addresses, and node policy constants.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Arbitrum One chain ID.
pub const CHAIN_ID_ARBITRUM: u64 = 42161;
/// Ethereum Mainnet chain ID.
pub const CHAIN_ID_ETHEREUM: u64 = 1;

/// Railgun `V2_PoseidonMerkle` (`RailgunSmartWallet`) proxy address — identical on Arbitrum & Ethereum.
pub const RAILGUN_SMART_WALLET_HEX: &str = "0xFA7093CDD9EE6932B4eb2c9e1cde7CE00B1FA4b9";
/// Production `01x02` verifying key IPFS hash stored on-chain on both Arbitrum and Ethereum.
pub const RAILGUN_01X02_VKEY_IPFS: &str = "QmWFEVTTH3kdFxA8GLUKnCNZe5JwTVy7nJi2HgnzbVBLF4";

/// Circle Native USDC on Arbitrum One (EIP-3009 `transferWithAuthorization`).
pub const ARBITRUM_NATIVE_USDC_HEX: &str = "0xaf88d065e77c8cC2239327C5EDb3A432268e5831";
/// Circle Native USDC on Ethereum Mainnet (EIP-3009 `transferWithAuthorization`).
pub const ETHEREUM_NATIVE_USDC_HEX: &str = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";

/// Hard minimum dwell window enforced by every `neat-coprover` node (Railgun 1-hour PPOI standby).
pub const MIN_DWELL_SECS: u64 = 3600;
/// Minimum Mode B stealth exit jitter between vanilla Railgun unshield and `NeatExitRouter.executeWithAuth`.
pub const MIN_EXIT_JITTER_SECS: u64 = 120;
/// Maximum Mode B stealth exit jitter (15 minutes).
pub const MAX_EXIT_JITTER_SECS: u64 = 900;

/// Expected Railgun shield & unshield fee basis points (`0.25%` = `25 / 10_000`), also verified live on-chain.
pub const RAILGUN_FEE_BASIS_POINTS: u64 = 25;
pub const RAILGUN_FEE_DENOMINATOR: u64 = 10_000;

/// Neat v2 Leg 1 transparent bridge `appFees` (`15 bps`).
pub const NEAT_V2_LEG1_APP_FEE_BPS: u16 = 15;
/// Neat v2 Leg 2 Mayan SWIFT referrer MUST be zero address (`0 bps`, zero exit fingerprint).
pub const NEAT_V2_MAYAN_REFERRER_HEX: &str = "0x0000000000000000000000000000000000000000";

/// Threshold (in USDC 6-decimal micro-units, `$500.00`) above which Ethereum Mainnet USDC is preferred.
pub const ETHEREUM_PREFERRED_THRESHOLD_USDC: u128 = 500_000_000;
/// Ethereum L1 base fee ceiling (`0.5 gwei` in wei) below which `< $500` transfers also route via Ethereum USDC.
pub const ETHEREUM_LOW_GAS_THRESHOLD_WEI: u128 = 500_000_000;

/// Supported EVM execution chains for Neat v2 Native USDC Rail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SupportedChain {
    Arbitrum,
    Ethereum,
}

impl SupportedChain {
    pub fn from_chain_id(chain_id: u64) -> Option<Self> {
        match chain_id {
            CHAIN_ID_ARBITRUM => Some(Self::Arbitrum),
            CHAIN_ID_ETHEREUM => Some(Self::Ethereum),
            _ => None,
        }
    }

    pub fn chain_id(self) -> u64 {
        match self {
            Self::Arbitrum => CHAIN_ID_ARBITRUM,
            Self::Ethereum => CHAIN_ID_ETHEREUM,
        }
    }

    pub fn native_usdc_hex(self) -> &'static str {
        match self {
            Self::Arbitrum => ARBITRUM_NATIVE_USDC_HEX,
            Self::Ethereum => ETHEREUM_NATIVE_USDC_HEX,
        }
    }

    pub fn native_usdc_bytes(self) -> [u8; 20] {
        parse_evm_address(self.native_usdc_hex()).expect("const native USDC address is valid")
    }

    pub fn railgun_smart_wallet_bytes(self) -> [u8; 20] {
        parse_evm_address(RAILGUN_SMART_WALLET_HEX).expect("const RailgunSmartWallet is valid")
    }

    pub fn default_private_rpc(self) -> &'static str {
        match self {
            Self::Arbitrum => "https://arb1.arbitrum.io/rpc",
            Self::Ethereum => "https://rpc.flashbots.net/fast",
        }
    }
}

/// Choose the default Neat v2 USDC chain per the Architecture Constitution:
/// - `>= $500`: Ethereum USDC
/// - `< $500` and L1 base fee `< 0.5 gwei`: Ethereum USDC
/// - otherwise: Arbitrum USDC
pub fn select_default_usdc_chain(amount_usdc_micro: u128, eth_l1_base_fee_wei: u128) -> SupportedChain {
    if amount_usdc_micro >= ETHEREUM_PREFERRED_THRESHOLD_USDC
        || eth_l1_base_fee_wei < ETHEREUM_LOW_GAS_THRESHOLD_WEI
    {
        SupportedChain::Ethereum
    } else {
        SupportedChain::Arbitrum
    }
}

/// Parse a `0x`-prefixed 20-byte EVM address (case-insensitive).
pub fn parse_evm_address(addr: &str) -> Result<[u8; 20], String> {
    let trimmed = addr.strip_prefix("0x").or_else(|| addr.strip_prefix("0X")).unwrap_or(addr);
    let raw = hex::decode(trimmed).map_err(|e| format!("invalid hex address: {e}"))?;
    if raw.len() != 20 {
        return Err(format!("expected 20-byte EVM address, got {} bytes", raw.len()));
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Parse a `0x`-prefixed 32-byte hex string.
pub fn parse_bytes32(h: &str) -> Result<[u8; 32], String> {
    let trimmed = h.strip_prefix("0x").or_else(|| h.strip_prefix("0X")).unwrap_or(h);
    let raw = hex::decode(trimmed).map_err(|e| format!("invalid hex bytes32: {e}"))?;
    if raw.len() != 32 {
        return Err(format!("expected 32 bytes, got {}", raw.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Configuration for one of the 3 `neat-coprover` operator nodes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeConfig {
    /// Party index: `0`, `1`, or `2`.
    pub party_id: u8,
    /// HTTPS bind address for `POST /v1/jobs`, `GET /v1/jobs/:id`, `GET /health`.
    pub http_bind: String,
    /// Mutual-TLS bind address for inter-party Rep3 MPC traffic.
    pub mpc_bind: String,
    /// All 3 party MPC addresses indexed by party ID `[0, 1, 2]`.
    pub mpc_peers: [String; 3],
    /// Local SQLite WAL database path for crash-safe encrypted job storage.
    pub db_path: PathBuf,
    /// 32-byte hex key (or file) for AES-256-GCM encryption at rest of Rep3 shares in SQLite.
    pub storage_key_hex: String,
    /// Arbitrum RPC URL (read + sequencer private submission).
    pub arbitrum_rpc_url: String,
    /// Ethereum RPC URL (read).
    pub ethereum_rpc_url: String,
    /// Ethereum private submission RPC URL (e.g. Flashbots Protect).
    pub ethereum_private_rpc_url: String,
    /// Railgun PPOI aggregator URLs (e.g. `https://ppoi.fdi.network`) for mandatory clean-set verification.
    pub ppoi_aggregator_urls: Vec<String>,
    /// Grace window (seconds) after `target_dwell_unix` to wait for PPOI inclusion before hard-aborting to origin.
    pub ppoi_grace_window_secs: u64,
    /// Path to `co-circom v0.10.0` binary (Track A prover).
    pub co_circom_bin: Option<PathBuf>,
    /// Path to Railgun `01x02.circom` source (`circuits-v2/src/generated/01x02.circom`).
    pub circuit_01x02_path: Option<PathBuf>,
    /// Path to Railgun `circomlib` link directory (`circuits-v2/node_modules`).
    pub circom_link_dir: Option<PathBuf>,
    /// Path to unmodified production Railgun `01x02.zkey`.
    pub zkey_01x02_path: Option<PathBuf>,
    /// PEM/DER mTLS certificate & private key paths for this party + peer CA/certs.
    pub tls_cert_der: Option<PathBuf>,
    pub tls_key_der: Option<PathBuf>,
    pub tls_peer_certs_der: Vec<PathBuf>,
    /// Allow test-only shorter dwell enforcement when running local `--dry-run-fork`.
    #[serde(default)]
    pub allow_short_dwell_for_test: bool,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            party_id: 0,
            http_bind: "127.0.0.1:9100".to_string(),
            mpc_bind: "127.0.0.1:12100".to_string(),
            mpc_peers: [
                "127.0.0.1:12100".to_string(),
                "127.0.0.1:12101".to_string(),
                "127.0.0.1:12102".to_string(),
            ],
            db_path: PathBuf::from("neat-coprover-p0.sqlite"),
            storage_key_hex: "00".repeat(32),
            arbitrum_rpc_url: "https://arb1.arbitrum.io/rpc".to_string(),
            ethereum_rpc_url: "https://ethereum-rpc.publicnode.com".to_string(),
            ethereum_private_rpc_url: "https://rpc.flashbots.net/fast".to_string(),
            ppoi_aggregator_urls: vec!["https://ppoi.fdi.network".to_string()],
            ppoi_grace_window_secs: 600,
            co_circom_bin: None,
            circuit_01x02_path: None,
            circom_link_dir: None,
            zkey_01x02_path: None,
            tls_cert_der: None,
            tls_key_der: None,
            tls_peer_certs_der: Vec::new(),
            allow_short_dwell_for_test: false,
        }
    }
}
