//! Track A `co-circom v0.10.0` Prover Driver + Static 10,184-Wire Projection (`-O0 → circom 2.0.6 -O2`)
//! + Exact Railgun `0.25%` (`25 bps`) Unshield Fee Math.

use crate::config::RAILGUN_FEE_DENOMINATOR;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::process::Command;

/// Embedded production Railgun `01x02` verifying key (verified byte-for-byte against Arbitrum & Ethereum).
pub const EMBEDDED_01X02_VKEY_JSON: &str = include_str!("../data/01x02.vkey.json");

/// Embedded static 10,184-entry `u32` little-endian wire projection table mapping
/// `co-circom -O0` private witness indices -> Railgun `circom 2.0.6 -O2` `01x02.zkey` indices.
const PROJECTION_01X02_BYTES: &[u8] = include_bytes!("../data/proj_01x02_o0_to_o2.bin");

/// Number of private wires in Railgun's production `01x02` R1CS / `.zkey` (`10,190 - 1 - 5`).
pub const RAILGUN_01X02_PRIVATE_WIRES: usize = 10_184;

/// Groth16 proof JSON emitted by `co-circom generate-proof groth16` (snarkjs format).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Groth16ProofJson {
    pub pi_a: [String; 3],
    pub pi_b: [[String; 2]; 3],
    pub pi_c: [String; 3],
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub curve: String,
}

/// Compute the exact `gross_unshield` amount required so that after Railgun deducts its
/// integer floor unshield fee `floor(gross * fee_bps / 10_000)`, the recipient receives
/// **EXACTLY** `net_tranche` (or returns an error if no exact pre-fee integer exists).
pub fn compute_gross_for_net_tranche(net_tranche: u128, fee_bps: u64) -> Result<u128, String> {
    if net_tranche == 0 {
        return Err("net_tranche must be > 0".to_string());
    }
    let denom = RAILGUN_FEE_DENOMINATOR as u128;
    let bps = fee_bps as u128;
    if bps >= denom {
        return Err(format!("invalid fee_bps {fee_bps}"));
    }
    let keep = denom - bps;
    // Candidate gross = ceil(net_tranche * denom / keep)
    let base = (net_tranche * denom).div_ceil(keep);
    for candidate in [base.saturating_sub(1), base, base + 1] {
        let fee = (candidate * bps) / denom;
        if candidate.saturating_sub(fee) == net_tranche {
            return Ok(candidate);
        }
    }
    Err(format!(
        "no exact gross_unshield yields net_tranche={net_tranche} at fee_bps={fee_bps}"
    ))
}

/// Strictly verify `gross_unshield - floor(gross_unshield * fee_bps / 10_000) == net_tranche`.
pub fn verify_railgun_unshield_fee(
    gross_unshield: u128,
    expected_net_tranche: u128,
    fee_bps: u64,
) -> Result<u128, String> {
    let fee = (gross_unshield * fee_bps as u128) / (RAILGUN_FEE_DENOMINATOR as u128);
    let actual_net = gross_unshield
        .checked_sub(fee)
        .ok_or_else(|| "fee underflow".to_string())?;
    if actual_net != expected_net_tranche {
        return Err(format!(
            "Railgun unshield fee mismatch: gross={gross_unshield}, fee={fee} ({fee_bps} bps) -> net={actual_net}, expected={expected_net_tranche}"
        ));
    }
    Ok(fee)
}

/// Load the 10,184-entry static `-O0 -> 2.0.6 -O2` wire projection table.
pub fn load_01x02_projection_table() -> Vec<u32> {
    assert_eq!(
        PROJECTION_01X02_BYTES.len(),
        RAILGUN_01X02_PRIVATE_WIRES * 4,
        "embedded projection table size mismatch"
    );
    PROJECTION_01X02_BYTES
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

/// Apply the zero-communication, input-independent static wire projection directly to a party's
/// `co-circom -O0` `Rep3SharedWitness` binary file, producing a `Rep3SharedWitness` matching
/// Railgun's unmodified `circom 2.0.6 -O2` `01x02.zkey` wire layout (`10,184` private wires).
///
/// Binary layout (verified against `co-circom v0.10.0`):
/// - `[0..8]`: `pub_bytes: u64` (`8 + pub_len * 32`)
/// - `[8..8+pub_bytes]`: `pub_len: u64` + `pub_len * 32` bytes LE `Bn254Fr`
/// - `[off..off+4]`: `discriminant: u32` (`0` = `Rep3Dense`)
/// - `[off+4..off+12]`: `wit_bytes: u64` (`8 + wit_len * 64`)
/// - `[off+12..off+20]`: `wit_len: u64`
/// - `[off+20..]`: `wit_len * 64` bytes LE `(a || b)`
pub fn project_o0_witness_bytes(o0_bytes: &[u8]) -> Result<Vec<u8>, String> {
    if o0_bytes.len() < 32 {
        return Err("truncated o0 Rep3SharedWitness".to_string());
    }
    let pub_bytes = u64::from_le_bytes(o0_bytes[0..8].try_into().unwrap()) as usize;
    let off = 8 + pub_bytes;
    if off + 20 > o0_bytes.len() {
        return Err("invalid public_inputs header in Rep3SharedWitness".to_string());
    }
    let disc = u32::from_le_bytes(o0_bytes[off..off + 4].try_into().unwrap());
    if disc != 0 {
        return Err(format!("expected Rep3Dense discriminant 0, got {disc}"));
    }
    let o0_wit_len = u64::from_le_bytes(o0_bytes[off + 12..off + 20].try_into().unwrap()) as usize;
    let wit_data_start = off + 20;
    if wit_data_start + o0_wit_len * 64 > o0_bytes.len() {
        return Err("truncated o0 witness payload".to_string());
    }

    let proj = load_01x02_projection_table();
    let out_wit_bytes = (8 + RAILGUN_01X02_PRIVATE_WIRES * 64) as u64;
    let mut out = Vec::with_capacity(off + 20 + RAILGUN_01X02_PRIVATE_WIRES * 64);
    out.extend_from_slice(&o0_bytes[0..off]);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&out_wit_bytes.to_le_bytes());
    out.extend_from_slice(&(RAILGUN_01X02_PRIVATE_WIRES as u64).to_le_bytes());

    for &src_idx in &proj {
        let idx = src_idx as usize;
        if idx >= o0_wit_len {
            return Err(format!(
                "projection source index {idx} out of bounds (o0_wit_len={o0_wit_len})"
            ));
        }
        let s = wit_data_start + idx * 64;
        out.extend_from_slice(&o0_bytes[s..s + 64]);
    }
    Ok(out)
}

/// Project a `co-circom -O0` witness file on disk to the `01x02.zkey` layout.
pub fn project_o0_witness_file(src_o0: &Path, dst_o2: &Path) -> Result<(), String> {
    let raw = fs::read(src_o0).map_err(|e| format!("read {}: {e}", src_o0.display()))?;
    let projected = project_o0_witness_bytes(&raw)?;
    fs::write(dst_o2, projected).map_err(|e| format!("write {}: {e}", dst_o2.display()))
}

/// Paths required to invoke Track A (`co-circom v0.10.0` `-O0` + projection + `co-groth16`).
#[derive(Debug, Clone)]
pub struct CoCircomRuntimePaths {
    pub co_circom_bin: std::path::PathBuf,
    pub circuit_01x02: std::path::PathBuf,
    pub zkey_01x02: std::path::PathBuf,
    pub party_config_toml: std::path::PathBuf,
}

/// Execute Stage 1A (`generate-witness -O0`) -> Stage 1B (static 10,184-wire projection) ->
/// Stage 1C (`generate-proof groth16` on unmodified `01x02.zkey`) for a single party.
pub fn run_co_circom_01x02_party(
    paths: &CoCircomRuntimePaths,
    work_dir: &Path,
    party_id: u8,
    shared_input_json: &serde_json::Value,
) -> Result<(Groth16ProofJson, Vec<String>), String> {
    fs::create_dir_all(work_dir).map_err(|e| format!("mkdir {}: {e}", work_dir.display()))?;
    let input_path = work_dir.join(format!("input.{party_id}.shared"));
    let wit_o0_path = work_dir.join(format!("wit_o0.{party_id}.shared"));
    let wit_o2_path = work_dir.join(format!("wit_o2.{party_id}.shared"));
    let proof_path = work_dir.join(format!("proof.{party_id}.json"));
    let pub_path = work_dir.join(format!("public.{party_id}.json"));

    fs::write(
        &input_path,
        serde_json::to_vec(shared_input_json).map_err(|e| format!("serialize input: {e}"))?,
    )
    .map_err(|e| format!("write shared input: {e}"))?;

    // Stage 1A: co-circom generate-witness -O0
    let wit_out = Command::new(&paths.co_circom_bin)
        .args([
            "generate-witness",
            "--input",
            input_path.to_str().ok_or("non-utf8 input path")?,
            "--circuit",
            paths.circuit_01x02.to_str().ok_or("non-utf8 circuit path")?,
            "--protocol",
            "REP3",
            "--curve",
            "BN254",
            "--config",
            paths.party_config_toml.to_str().ok_or("non-utf8 config path")?,
            "--out",
            wit_o0_path.to_str().ok_or("non-utf8 wit_o0 path")?,
            "-O0",
        ])
        .output()
        .map_err(|e| format!("spawn co-circom generate-witness: {e}"))?;
    if !wit_out.status.success() {
        return Err(format!(
            "co-circom generate-witness failed (party {party_id}): {}",
            String::from_utf8_lossy(&wit_out.stderr)
        ));
    }

    // Stage 1B: Static 10,184-wire projection (-O0 -> circom 2.0.6 -O2, 0 bytes network, <1 ms)
    project_o0_witness_file(&wit_o0_path, &wit_o2_path)?;

    // Stage 1C: co-circom generate-proof groth16 on unmodified Railgun 01x02.zkey
    let mut prove_args = vec![
        "generate-proof".to_string(),
        "groth16".to_string(),
        "--witness".to_string(),
        wit_o2_path.to_string_lossy().into_owned(),
        "--zkey".to_string(),
        paths.zkey_01x02.to_string_lossy().into_owned(),
        "--protocol".to_string(),
        "REP3".to_string(),
        "--curve".to_string(),
        "BN254".to_string(),
        "--config".to_string(),
        paths.party_config_toml.to_string_lossy().into_owned(),
        "--out".to_string(),
        proof_path.to_string_lossy().into_owned(),
        "--public-input".to_string(),
        pub_path.to_string_lossy().into_owned(),
    ];
    let _ = &mut prove_args;
    let prove_out = Command::new(&paths.co_circom_bin)
        .args(&prove_args)
        .output()
        .map_err(|e| format!("spawn co-circom generate-proof: {e}"))?;
    if !prove_out.status.success() {
        return Err(format!(
            "co-circom generate-proof failed (party {party_id}): {}",
            String::from_utf8_lossy(&prove_out.stderr)
        ));
    }

    let proof: Groth16ProofJson = serde_json::from_str(
        &fs::read_to_string(&proof_path).map_err(|e| format!("read proof: {e}"))?,
    )
    .map_err(|e| format!("parse proof json: {e}"))?;
    let pub_inputs: Vec<String> = serde_json::from_str(
        &fs::read_to_string(&pub_path).map_err(|e| format!("read public inputs: {e}"))?,
    )
    .map_err(|e| format!("parse public inputs json: {e}"))?;

    Ok((proof, pub_inputs))
}
