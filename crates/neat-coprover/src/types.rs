//! Wire schemas for `POST /v1/jobs`, Rep3 secret shares, Mode B EIP-3009 / EIP-712 authorizations,
//! job lifecycle checkpoints, and Compliance & Tax Proof export bundles.

use crate::bjj::BabyJubFr;
use crate::config::{
    parse_bytes32, parse_evm_address, SupportedChain, MAX_EXIT_JITTER_SECS, MIN_DWELL_SECS,
    MIN_EXIT_JITTER_SECS, NEAT_V2_MAYAN_REFERRER_HEX,
};
use ark_bn254::Fr as Bn254Fr;
use ark_ff::PrimeField;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Canonical 32-byte little-endian hex representation of a prime field element (`Bn254Fr` or `BabyJubFr`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rep3ShareHex {
    /// Party `i`'s additive share `a_i` (32-byte LE hex).
    pub a_hex: String,
    /// Party `(i-1)`'s additive share `a_{i-1}` (32-byte LE hex).
    pub b_hex: String,
}

impl Zeroize for Rep3ShareHex {
    fn zeroize(&mut self) {
        self.a_hex.zeroize();
        self.b_hex.zeroize();
    }
}

/// Generic Rep3 replicated secret share `(a_i, a_{i-1})` over prime field `F`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rep3Share<F: PrimeField> {
    pub a: F,
    pub b: F,
}

impl<F: PrimeField> Rep3Share<F> {
    pub fn new(a: F, b: F) -> Self {
        Self { a, b }
    }

    pub fn zero_share() -> Self {
        Self {
            a: F::zero(),
            b: F::zero(),
        }
    }

    pub fn to_hex(&self) -> Rep3ShareHex {
        let mut a_bytes = Vec::with_capacity(32);
        let mut b_bytes = Vec::with_capacity(32);
        self.a
            .serialize_uncompressed(&mut a_bytes)
            .expect("field serialize");
        self.b
            .serialize_uncompressed(&mut b_bytes)
            .expect("field serialize");
        Rep3ShareHex {
            a_hex: hex::encode(a_bytes),
            b_hex: hex::encode(b_bytes),
        }
    }

    pub fn from_hex(h: &Rep3ShareHex) -> Result<Self, String> {
        let a_raw = hex::decode(h.a_hex.strip_prefix("0x").unwrap_or(&h.a_hex))
            .map_err(|e| format!("invalid share.a hex: {e}"))?;
        let b_raw = hex::decode(h.b_hex.strip_prefix("0x").unwrap_or(&h.b_hex))
            .map_err(|e| format!("invalid share.b hex: {e}"))?;
        if a_raw.len() != 32 || b_raw.len() != 32 {
            return Err("Rep3 share components must be 32 bytes each".to_string());
        }
        let a = F::deserialize_uncompressed(a_raw.as_slice())
            .map_err(|e| format!("invalid field element in share.a: {e}"))?;
        let b = F::deserialize_uncompressed(b_raw.as_slice())
            .map_err(|e| format!("invalid field element in share.b: {e}"))?;
        Ok(Self { a, b })
    }

    /// Encode to 64 canonical little-endian bytes (`a || b`), matching `co-circom v0.10.0`.
    pub fn to_le_bytes_64(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let mut a_buf = &mut out[..32];
        self.a
            .serialize_uncompressed(&mut a_buf)
            .expect("field serialize");
        let mut b_buf = &mut out[32..64];
        self.b
            .serialize_uncompressed(&mut b_buf)
            .expect("field serialize");
        out
    }
}

/// Helper to split a plaintext secret into 3 Rep3 shares `(P0, P1, P2)` using an RNG.
pub fn split_secret<F: PrimeField, R: rand_core::RngCore>(
    secret: F,
    rng: &mut R,
) -> [Rep3Share<F>; 3] {
    let mut b0 = [0u8; 32];
    let mut b1 = [0u8; 32];
    rng.fill_bytes(&mut b0);
    rng.fill_bytes(&mut b1);
    let a0 = F::from_le_bytes_mod_order(&b0);
    let a1 = F::from_le_bytes_mod_order(&b1);
    let a2 = secret - a0 - a1;
    [
        Rep3Share::new(a0, a2),
        Rep3Share::new(a1, a0),
        Rep3Share::new(a2, a1),
    ]
}

/// Circle Native USDC EIP-3009 `transferWithAuthorization` off-chain authorization signed by `exitEOA`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Eip3009Authorization {
    pub from: String,
    pub to: String,
    pub value: u128,
    pub valid_after: u64,
    pub valid_before: u64,
    pub nonce: String,
    pub v: u8,
    pub r: String,
    pub s: String,
}

/// Mode B EIP-712 `ExitIntent` parameters signed by `exitEOA` binding `Wallet B`, slippage, tip, and `referrer = 0x0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitParams {
    /// Destination Solana `Wallet B` base58 address.
    pub wallet_b_solana: String,
    /// Minimum SOL lamports (or destination token units) accepted by `NeatExitRouter`.
    pub min_out_lamports: u64,
    /// Keeper tip paid in USDC micro-units (`6` decimals) to the deterministically rotated submitter.
    pub keeper_tip_usdc: u128,
    /// Hard expiration unix timestamp for the exit intent.
    pub deadline_unix: u64,
    /// Mayan SWIFT referrer address — MUST be `0x0000...0000` per Neat v2 Constitution.
    pub mayan_referrer: String,
    /// Target `NeatExitRouter` contract address on the execution chain.
    pub exit_router_contract: String,
}

/// One party's isolated Rep3 secret share payload for a single transfer job.
/// Never contains plaintext keys; encrypted at rest in SQLite via AES-256-GCM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobSecretShares {
    /// Rep3 share of BabyJubJub clamped spending scalar `s_raw mod l` in `BabyJubFr`.
    pub spending_key_scalar: Rep3ShareHex,
    /// Rep3 share of BabyJubJub public key `A.x` in `Bn254Fr`.
    pub public_key_x: Rep3ShareHex,
    /// Rep3 share of BabyJubJub public key `A.y` in `Bn254Fr`.
    pub public_key_y: Rep3ShareHex,
    /// Rep3 share of Railgun `nullifyingKey` in `Bn254Fr`.
    pub nullifying_key: Rep3ShareHex,
    /// Rep3 share of input note `npk = Poseidon(mpk, randomIn)` in `Bn254Fr` (used for Oblivious Shield Scan).
    pub npk: Rep3ShareHex,
    /// Rep3 share of input note `randomIn` in `Bn254Fr`.
    pub random_in: Rep3ShareHex,
    /// Rep3 share of private change output `randomChange` in `Bn254Fr` (for `01x02` output `[0]`).
    pub random_change: Rep3ShareHex,
}

impl Zeroize for JobSecretShares {
    fn zeroize(&mut self) {
        self.spending_key_scalar.zeroize();
        self.public_key_x.zeroize();
        self.public_key_y.zeroize();
        self.nullifying_key.zeroize();
        self.npk.zeroize();
        self.random_in.zeroize();
        self.random_change.zeroize();
    }
}

/// Parsed in-memory Rep3 shares ready for MPC execution.
#[derive(Debug, Clone)]
pub struct DecodedJobShares {
    pub spending_key_scalar: Rep3Share<BabyJubFr>,
    pub public_key_x: Rep3Share<Bn254Fr>,
    pub public_key_y: Rep3Share<Bn254Fr>,
    pub nullifying_key: Rep3Share<Bn254Fr>,
    pub npk: Rep3Share<Bn254Fr>,
    pub random_in: Rep3Share<Bn254Fr>,
    pub random_change: Rep3Share<Bn254Fr>,
}

impl JobSecretShares {
    pub fn decode(&self) -> Result<DecodedJobShares, String> {
        Ok(DecodedJobShares {
            spending_key_scalar: Rep3Share::<BabyJubFr>::from_hex(&self.spending_key_scalar)?,
            public_key_x: Rep3Share::<Bn254Fr>::from_hex(&self.public_key_x)?,
            public_key_y: Rep3Share::<Bn254Fr>::from_hex(&self.public_key_y)?,
            nullifying_key: Rep3Share::<Bn254Fr>::from_hex(&self.nullifying_key)?,
            npk: Rep3Share::<Bn254Fr>::from_hex(&self.npk)?,
            random_in: Rep3Share::<Bn254Fr>::from_hex(&self.random_in)?,
            random_change: Rep3Share::<Bn254Fr>::from_hex(&self.random_change)?,
        })
    }
}

/// Request payload accepted by `POST /v1/jobs` over TLS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitJobRequest {
    /// 32-byte hex unique job identifier (first 8 bytes determine submitter rotation `u64::from_le_bytes % 3`).
    pub job_id: String,
    /// Target EVM chain (`42161` Arbitrum One or `1` Ethereum Mainnet).
    pub chain_id: u64,
    /// Token contract address — MUST match Circle Native USDC for `chain_id`.
    pub token: String,
    /// Railgun Merkle tree number containing the user's shield deposit.
    pub tree_number: u16,
    /// Optional start/end leaf scan window hint (public batch bounds for Stage 2A-1).
    pub scan_window_start: u32,
    pub scan_window_end: u32,
    /// Target unix timestamp when dwell completes (node policy enforces `>= now + 3600s`).
    pub target_dwell_unix: u64,
    /// Randomized Mode B jitter delay in seconds (`120..=900`).
    pub exit_jitter_secs: u64,
    /// Exact rounded net USDC micro-units (`6` decimals) landing at `exit_eoa` after Railgun's `0.25%` unshield fee.
    pub tranche_usdc: u128,
    /// Fresh Mode B stealth exit EOA (`m/44'/60'/1'/0/i`).
    pub exit_eoa: String,
    /// Pre-signed EIP-3009 authorization moving `tranche_usdc` from `exit_eoa` to `NeatExitRouter`.
    pub eip3009_auth: Eip3009Authorization,
    /// EIP-712 `ExitIntent` signature (`65`-byte hex) from `exit_eoa`.
    pub exit_intent_sig: String,
    /// Bound Mode B exit parameters.
    pub exit_params: ExitParams,
    /// Origin recovery address strictly used if mandatory PPOI compliance gate aborts the exit (`unshieldToOrigin`).
    pub unshield_to_origin_addr: String,
    /// This party's isolated Rep3 secret share payload.
    pub shares: JobSecretShares,
}

impl SubmitJobRequest {
    /// Validate every Neat v2 Constitution node policy before persisting the job.
    pub fn validate(&self, now_unix: u64, allow_short_dwell: bool) -> Result<SupportedChain, String> {
        let _job_id = parse_bytes32(&self.job_id)?;
        let chain = SupportedChain::from_chain_id(self.chain_id)
            .ok_or_else(|| format!("unsupported chain_id {} (only 42161 and 1)", self.chain_id))?;

        // Native USDC rail enforcement
        let token_addr = parse_evm_address(&self.token)?;
        if token_addr != chain.native_usdc_bytes() {
            return Err(format!(
                "token {} is not native USDC ({}) for chain {}",
                self.token,
                chain.native_usdc_hex(),
                self.chain_id
            ));
        }

        // Minimum 1-hour PPOI dwell enforcement
        let min_dwell = if allow_short_dwell { 0 } else { MIN_DWELL_SECS };
        if self.target_dwell_unix < now_unix.saturating_add(min_dwell) {
            return Err(format!(
                "target_dwell_unix {} violates minimum {}s PPOI dwell policy (now={})",
                self.target_dwell_unix, min_dwell, now_unix
            ));
        }

        // Mode B stealth jitter bounds (2-15 minutes)
        if !(MIN_EXIT_JITTER_SECS..=MAX_EXIT_JITTER_SECS).contains(&self.exit_jitter_secs) {
            return Err(format!(
                "exit_jitter_secs {} outside allowed [{MIN_EXIT_JITTER_SECS}, {MAX_EXIT_JITTER_SECS}]",
                self.exit_jitter_secs
            ));
        }

        if self.tranche_usdc == 0 {
            return Err("tranche_usdc must be > 0".to_string());
        }

        let exit_eoa = parse_evm_address(&self.exit_eoa)?;
        let origin_addr = parse_evm_address(&self.unshield_to_origin_addr)?;
        let zero = [0u8; 20];
        if exit_eoa == zero || origin_addr == zero {
            return Err("exit_eoa and unshield_to_origin_addr must be non-zero".to_string());
        }
        if exit_eoa == origin_addr {
            return Err(
                "exit_eoa MUST be strictly distinct from unshield_to_origin_addr".to_string(),
            );
        }

        // Enforce zero Mayan referrer (zero exit fingerprint)
        let ref_addr = parse_evm_address(&self.exit_params.mayan_referrer)?;
        let expected_ref = parse_evm_address(NEAT_V2_MAYAN_REFERRER_HEX)?;
        if ref_addr != expected_ref {
            return Err("exit_params.mayan_referrer MUST be 0x0 (zero exit fingerprint)".to_string());
        }

        // Verify EIP-3009 authorization matches exit_eoa, exit_router, and tranche_usdc
        let auth_from = parse_evm_address(&self.eip3009_auth.from)?;
        let auth_to = parse_evm_address(&self.eip3009_auth.to)?;
        let router = parse_evm_address(&self.exit_params.exit_router_contract)?;
        if auth_from != exit_eoa {
            return Err("eip3009_auth.from must equal exit_eoa".to_string());
        }
        if auth_to != router {
            return Err("eip3009_auth.to must equal exit_params.exit_router_contract".to_string());
        }
        if self.eip3009_auth.value != self.tranche_usdc {
            return Err("eip3009_auth.value must equal tranche_usdc".to_string());
        }
        let _ = parse_bytes32(&self.eip3009_auth.nonce)?;
        let _ = parse_bytes32(&self.eip3009_auth.r)?;
        let _ = parse_bytes32(&self.eip3009_auth.s)?;

        // Verify Rep3 shares decode cleanly into valid field elements
        let _ = self.shares.decode()?;
        Ok(chain)
    }

    /// Deterministic submitter rotation: `u64::from_le_bytes(job_id[..8]) % 3`.
    pub fn primary_submitter_party(&self) -> Result<u8, String> {
        let id = parse_bytes32(&self.job_id)?;
        Ok(primary_submitter_for_job_id(&id))
    }
}

/// Deterministic primary submitter index (`0`, `1`, or `2`) for a 32-byte `job_id`.
pub fn primary_submitter_for_job_id(job_id: &[u8; 32]) -> u8 {
    let mut first8 = [0u8; 8];
    first8.copy_from_slice(&job_id[..8]);
    (u64::from_le_bytes(first8) % 3) as u8
}

/// Lifecycle state of a co-prover job persisted in SQLite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    /// Waiting for `now >= target_dwell_unix`.
    Dwelling,
    /// Running Stage 2A/2B + PPOI gate + Stage 1 `01x02` proving.
    Proving,
    /// PPOI clean-set passed; vanilla Mode B unshield proof generated and ready/broadcast.
    UnshieldSubmitted,
    /// Waiting `exit_jitter_secs` after vanilla unshield confirmation before `NeatExitRouter.executeWithAuth`.
    JitterWaiting,
    /// Mode B stealth exit (`NeatExitRouter.executeWithAuth`) broadcast via private RPC.
    Completed,
    /// HARD COMPLIANCE GATE ABORT: deposit flagged or absent from PPOI clean-set after grace window;
    /// ONLY an `unshieldToOrigin` proof back to `unshield_to_origin_addr` was generated.
    AbortedToOrigin,
    /// Terminal non-recoverable failure (e.g., insufficient shielded balance for `gross_unshield`).
    Failed,
}

/// Public (non-secret) status response returned by `GET /v1/jobs/:id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobStatusView {
    pub job_id: String,
    pub chain_id: u64,
    pub status: JobStatus,
    pub primary_submitter: u8,
    pub target_dwell_unix: u64,
    pub exit_jitter_secs: u64,
    pub tranche_usdc: u128,
    pub ppoi_verdict: Option<String>,
    pub unshield_tx_hash: Option<String>,
    pub exit_tx_hash: Option<String>,
    pub error_message: Option<String>,
    pub updated_at_unix: u64,
}

/// User-controlled 1-click Compliance & Tax Proof export structure (assembled client-side).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceTaxProofBundle {
    pub schema_version: String,
    pub chain_id: u64,
    pub token_usdc: String,
    pub railgun_contract: String,
    pub shield_tx_hash: String,
    pub unshield_tx_hash: String,
    pub exit_tx_hash: Option<String>,
    pub ppoi_clean_set_root: String,
    pub ppoi_providers: Vec<String>,
    pub viewing_key_disclosure_hex: String,
    pub tranche_usdc: u128,
    pub exported_at_unix: u64,
}
