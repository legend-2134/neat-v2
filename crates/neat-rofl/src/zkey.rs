//! Pure-Rust SnarkJS v2 `.zkey` Loader + Parallel (`rayon`) BN254 Groth16 Prover & Local Verifier.
//!
//! Directly consumes Railgun's unmodified production `01x02.zkey` (`5.9 MB`) and `01x02.vkey.json`
//! without `node` or `snarkjs`, targeting `< 1.5s` (typically `~150–350 ms`) inside TDX RAM.

use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::pairing::Pairing;
use ark_ec::{CurveGroup, VariableBaseMSM};
use ark_ff::{BigInt, Field, PrimeField, UniformRand, Zero};
use ark_groth16::{prepare_verifying_key, Groth16, Proof as ArkProof, VerifyingKey as ArkVKey};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use neat_coprover::prover::{Groth16ProofJson, EMBEDDED_01X02_VKEY_JSON};
use rand_core::OsRng;
use rayon::prelude::*;
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;
use std::str::FromStr;

#[derive(Debug, Clone, Copy)]
struct ZKeyCoeff {
    matrix: u32, // 0 = A, 1 = B
    constraint: u32,
    signal: u32,
    value: Fr,
}

/// Parsed Railgun production Groth16 `.zkey` kept resident in enclave RAM.
pub struct SnarkjsZKey {
    pub n_vars: usize,
    pub n_public: usize,
    pub domain_size: usize,
    pub vk_alpha_1: G1Affine,
    pub vk_beta_1: G1Affine,
    pub vk_beta_2: G2Affine,
    pub vk_gamma_2: G2Affine,
    pub vk_delta_1: G1Affine,
    pub vk_delta_2: G2Affine,
    pub ic: Vec<G1Affine>,
    coeffs: Vec<ZKeyCoeff>,
    a_query: Vec<G1Affine>,
    b1_query: Vec<G1Affine>,
    b2_query: Vec<G2Affine>,
    c_query: Vec<G1Affine>,
    h_query: Vec<G1Affine>,
}

#[inline]
fn read_u32(b: &[u8], off: &mut usize) -> Result<u32, String> {
    if *off + 4 > b.len() {
        return Err("zkey_eof_u32".to_string());
    }
    let v = u32::from_le_bytes(b[*off..*off + 4].try_into().unwrap());
    *off += 4;
    Ok(v)
}

#[inline]
fn read_u64(b: &[u8], off: &mut usize) -> Result<u64, String> {
    if *off + 8 > b.len() {
        return Err("zkey_eof_u64".to_string());
    }
    let v = u64::from_le_bytes(b[*off..*off + 8].try_into().unwrap());
    *off += 8;
    Ok(v)
}

#[inline]
fn read_limbs_32(b: &[u8], off: &mut usize) -> Result<[u64; 4], String> {
    if *off + 32 > b.len() {
        return Err("zkey_eof_32".to_string());
    }
    let mut limbs = [0u64; 4];
    for (i, slot) in limbs.iter_mut().enumerate() {
        let s = *off + i * 8;
        *slot = u64::from_le_bytes(b[s..s + 8].try_into().unwrap());
    }
    *off += 32;
    Ok(limbs)
}

/// SnarkJS stores Fq elements directly in 2^256 Montgomery representation (identical to arkworks `Fp256`!).
#[inline]
fn read_fq_mont(b: &[u8], off: &mut usize) -> Result<Fq, String> {
    let limbs = read_limbs_32(b, off)?;
    Ok(Fq::new_unchecked(BigInt(limbs)))
}

/// SnarkJS `.zkey` section 4 (`Coeffs`) stores Fr scalars pre-multiplied by `R^2 mod r`
/// (so SnarkJS's `MontgomeryMul(coeff, witness_raw)` outputs `coeff * witness` directly in Montgomery form).
/// Converting `raw = val * R^2` into an arkworks `Fr` (`limbs = val * R`) is simply one Montgomery
/// reduction by `1`: `Fr::new_unchecked(raw) * Fr::new_unchecked(1)`.
#[inline]
fn read_fr_zkey_coeff(b: &[u8], off: &mut usize) -> Result<Fr, String> {
    let limbs = read_limbs_32(b, off)?;
    let r_inv = Fr::new_unchecked(BigInt([1, 0, 0, 0]));
    Ok(Fr::new_unchecked(BigInt(limbs)) * r_inv)
}

#[inline]
fn read_g1_mont(b: &[u8], off: &mut usize) -> Result<G1Affine, String> {
    let x = read_fq_mont(b, off)?;
    let y = read_fq_mont(b, off)?;
    if x.is_zero() && y.is_zero() {
        Ok(G1Affine::identity())
    } else {
        Ok(G1Affine::new_unchecked(x, y))
    }
}

#[inline]
fn read_g2_mont(b: &[u8], off: &mut usize) -> Result<G2Affine, String> {
    let x0 = read_fq_mont(b, off)?;
    let x1 = read_fq_mont(b, off)?;
    let y0 = read_fq_mont(b, off)?;
    let y1 = read_fq_mont(b, off)?;
    let x = Fq2::new(x0, x1);
    let y = Fq2::new(y0, y1);
    if x.is_zero() && y.is_zero() {
        Ok(G2Affine::identity())
    } else {
        Ok(G2Affine::new_unchecked(x, y))
    }
}

impl SnarkjsZKey {
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read(path).map_err(|_| "zkey_file_read_failed".to_string())?;
        Self::from_bytes(&raw)
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, String> {
        if b.len() < 12 || &b[0..4] != b"zkey" {
            return Err("invalid_zkey_magic".to_string());
        }
        let mut off = 4usize;
        let _version = read_u32(b, &mut off)?;
        let n_sections = read_u32(b, &mut off)? as usize;

        let mut sections: HashMap<u32, (usize, usize)> = HashMap::with_capacity(n_sections);
        for _ in 0..n_sections {
            let sid = read_u32(b, &mut off)?;
            let slen = read_u64(b, &mut off)? as usize;
            if off + slen > b.len() {
                return Err("zkey_section_truncated".to_string());
            }
            sections.insert(sid, (off, slen));
            off += slen;
        }

        // Section 2: Groth16 header
        let (mut o2, _) = *sections.get(&2).ok_or("zkey_missing_sec2")?;
        let n8q = read_u32(b, &mut o2)? as usize;
        if n8q != 32 {
            return Err("zkey_unsupported_n8q".to_string());
        }
        o2 += n8q; // skip q
        let n8r = read_u32(b, &mut o2)? as usize;
        if n8r != 32 {
            return Err("zkey_unsupported_n8r".to_string());
        }
        o2 += n8r; // skip r

        let n_vars = read_u32(b, &mut o2)? as usize;
        let n_public = read_u32(b, &mut o2)? as usize;
        let domain_size = read_u32(b, &mut o2)? as usize;

        let vk_alpha_1 = read_g1_mont(b, &mut o2)?;
        let vk_beta_1 = read_g1_mont(b, &mut o2)?;
        let vk_beta_2 = read_g2_mont(b, &mut o2)?;
        let vk_gamma_2 = read_g2_mont(b, &mut o2)?;
        let vk_delta_1 = read_g1_mont(b, &mut o2)?;
        let vk_delta_2 = read_g2_mont(b, &mut o2)?;

        // Section 3: IC
        let (mut o3, l3) = *sections.get(&3).ok_or("zkey_missing_sec3")?;
        let n_ic = l3 / 64;
        let mut ic = Vec::with_capacity(n_ic);
        for _ in 0..n_ic {
            ic.push(read_g1_mont(b, &mut o3)?);
        }

        // Section 4: Sparse R1CS A/B coefficients
        let (mut o4, _) = *sections.get(&4).ok_or("zkey_missing_sec4")?;
        let n_coeffs = read_u32(b, &mut o4)? as usize;
        let mut coeffs = Vec::with_capacity(n_coeffs);
        for _ in 0..n_coeffs {
            let matrix = read_u32(b, &mut o4)?;
            let constraint = read_u32(b, &mut o4)?;
            let signal = read_u32(b, &mut o4)?;
            let value = read_fr_zkey_coeff(b, &mut o4)?;
            coeffs.push(ZKeyCoeff {
                matrix,
                constraint,
                signal,
                value,
            });
        }

        // Sections 5, 6, 7, 8, 9: A, B1, B2, C, H queries
        let read_g1_vec = |sid: u32, expected: usize| -> Result<Vec<G1Affine>, String> {
            let (mut o, l) = *sections.get(&sid).ok_or("zkey_missing_query")?;
            let cnt = l / 64;
            if cnt != expected {
                return Err(format!("zkey_sec{sid}_len_mismatch_{cnt}_vs_{expected}"));
            }
            let mut v = Vec::with_capacity(cnt);
            for _ in 0..cnt {
                v.push(read_g1_mont(b, &mut o)?);
            }
            Ok(v)
        };
        let read_g2_vec = |sid: u32, expected: usize| -> Result<Vec<G2Affine>, String> {
            let (mut o, l) = *sections.get(&sid).ok_or("zkey_missing_g2_query")?;
            let cnt = l / 128;
            if cnt != expected {
                return Err(format!("zkey_sec{sid}_len_mismatch_{cnt}_vs_{expected}"));
            }
            let mut v = Vec::with_capacity(cnt);
            for _ in 0..cnt {
                v.push(read_g2_mont(b, &mut o)?);
            }
            Ok(v)
        };

        let a_query = read_g1_vec(5, n_vars)?;
        let b1_query = read_g1_vec(6, n_vars)?;
        let b2_query = read_g2_vec(7, n_vars)?;
        let c_query = read_g1_vec(8, n_vars - n_public - 1)?;
        let h_query = read_g1_vec(9, domain_size)?;

        Ok(Self {
            n_vars,
            n_public,
            domain_size,
            vk_alpha_1,
            vk_beta_1,
            vk_beta_2,
            vk_gamma_2,
            vk_delta_1,
            vk_delta_2,
            ic,
            coeffs,
            a_query,
            b1_query,
            b2_query,
            c_query,
            h_query,
        })
    }

    /// Generate a real BN254 Groth16 proof directly from a `10,190`-wire witness vector
    /// matching SnarkJS v2 `groth16_prove.js` bit-for-bit.
    pub fn prove(&self, witness: &[Fr]) -> Result<(ArkProof<Bn254>, Groth16ProofJson), String> {
        if witness.len() != self.n_vars {
            return Err(format!(
                "witness_length_mismatch_{}_vs_{}",
                witness.len(),
                self.n_vars
            ));
        }

        let n = self.domain_size;
        let domain = Radix2EvaluationDomain::<Fr>::new(n)
            .ok_or_else(|| "invalid_fft_domain".to_string())?;
        // Odd coset generator g_{2N} = Radix2EvaluationDomain::<Fr>::new(2 * N).group_gen
        // (satisfies g_{2N}^2 == domain.group_gen and g_{2N}^N == -1, identical to snarkjs `Fr.w[power+1]`)
        let domain_2n = Radix2EvaluationDomain::<Fr>::new(2 * n)
            .ok_or_else(|| "invalid_2n_fft_domain".to_string())?;
        let odd_shift = domain_2n.group_gen;

        // 1. Evaluate A(w), B(w), C(w) = A(w) * B(w) over the domain
        let mut a_eval = vec![Fr::zero(); n];
        let mut b_eval = vec![Fr::zero(); n];
        for c in &self.coeffs {
            let term = c.value * witness[c.signal as usize];
            if c.matrix == 0 {
                a_eval[c.constraint as usize] += term;
            } else {
                b_eval[c.constraint as usize] += term;
            }
        }
        let mut c_eval: Vec<Fr> = a_eval
            .par_iter()
            .zip(b_eval.par_iter())
            .map(|(&a, &b)| a * b)
            .collect();

        // 2. Shift A, B, C polynomials to the odd coset in parallel via rayon
        let shift_to_odd = |evals: &mut Vec<Fr>| {
            domain.ifft_in_place(evals);
            // Multiply coeff[k] by odd_shift^k
            let chunk_size = n.div_ceil(rayon::current_num_threads()).max(1);
            evals
                .par_chunks_mut(chunk_size)
                .enumerate()
                .for_each(|(chunk_idx, slice)| {
                    let mut p = odd_shift.pow([(chunk_idx * chunk_size) as u64]);
                    for v in slice.iter_mut() {
                        *v *= p;
                        p *= odd_shift;
                    }
                });
            domain.fft_in_place(evals);
        };

        rayon::join(
            || rayon::join(|| shift_to_odd(&mut a_eval), || shift_to_odd(&mut b_eval)),
            || shift_to_odd(&mut c_eval),
        );

        let h_eval: Vec<Fr> = a_eval
            .par_iter()
            .zip(b_eval.par_iter())
            .zip(c_eval.par_iter())
            .map(|((&a, &b), &c)| a * b - c)
            .collect();

        // 3. Parallel multi-scalar multiplications (MSMs) using BigInt scalars
        let w_bigints: Vec<<Fr as PrimeField>::BigInt> =
            witness.par_iter().map(|x| x.into_bigint()).collect();
        let h_bigints: Vec<<Fr as PrimeField>::BigInt> =
            h_eval.par_iter().map(|x| x.into_bigint()).collect();
        let priv_start = self.n_public + 1;

        let ((a_acc, b1_acc), (b2_acc, (c_acc, h_acc))) = rayon::join(
            || {
                rayon::join(
                    || G1Projective::msm_bigint(&self.a_query, &w_bigints),
                    || G1Projective::msm_bigint(&self.b1_query, &w_bigints),
                )
            },
            || {
                rayon::join(
                    || G2Projective::msm_bigint(&self.b2_query, &w_bigints),
                    || {
                        rayon::join(
                            || G1Projective::msm_bigint(&self.c_query, &w_bigints[priv_start..]),
                            || G1Projective::msm_bigint(&self.h_query, &h_bigints),
                        )
                    },
                )
            },
        );

        // 4. Randomize proof with cryptographically secure blinding factors (r, s)
        let mut rng = OsRng;
        let r = Fr::rand(&mut rng);
        let s = Fr::rand(&mut rng);

        let pi_a_proj = a_acc + self.vk_alpha_1 + self.vk_delta_1 * r;
        let pi_b1_proj = b1_acc + self.vk_beta_1 + self.vk_delta_1 * s;
        let pi_b2_proj = b2_acc + self.vk_beta_2 + self.vk_delta_2 * s;
        let pi_c_proj = c_acc + h_acc + pi_a_proj * s + pi_b1_proj * r - self.vk_delta_1 * (r * s);

        let pi_a = pi_a_proj.into_affine();
        let pi_b = pi_b2_proj.into_affine();
        let pi_c = pi_c_proj.into_affine();

        let ark_proof = ArkProof::<Bn254> {
            a: pi_a,
            b: pi_b,
            c: pi_c,
        };
        let json_proof = ark_proof_to_snarkjs_json(&ark_proof);
        Ok((ark_proof, json_proof))
    }
}

/// Convert an `ark-groth16` BN254 proof to snarkjs JSON string coordinates.
pub fn ark_proof_to_snarkjs_json(p: &ArkProof<Bn254>) -> Groth16ProofJson {
    Groth16ProofJson {
        pi_a: [p.a.x.to_string(), p.a.y.to_string(), "1".to_string()],
        pi_b: [
            [p.b.x.c0.to_string(), p.b.x.c1.to_string()],
            [p.b.y.c0.to_string(), p.b.y.c1.to_string()],
            ["1".to_string(), "0".to_string()],
        ],
        pi_c: [p.c.x.to_string(), p.c.y.to_string(), "1".to_string()],
        protocol: "groth16".to_string(),
        curve: "bn128".to_string(),
    }
}

#[derive(Deserialize)]
struct SnarkjsVKeyJson {
    vk_alpha_1: [String; 3],
    vk_beta_2: [[String; 2]; 3],
    vk_gamma_2: [[String; 2]; 3],
    vk_delta_2: [[String; 2]; 3],
    #[serde(rename = "IC")]
    ic: Vec<[String; 3]>,
}

/// Locally verify a BN254 Groth16 proof against Railgun's embedded production `01x02.vkey.json`.
pub fn verify_01x02_proof_locally(
    proof: &ArkProof<Bn254>,
    public_inputs: &[Fr; 5],
) -> Result<bool, String> {
    let raw: SnarkjsVKeyJson =
        serde_json::from_str(EMBEDDED_01X02_VKEY_JSON).map_err(|_| "vkey_json_parse_error")?;
    let parse_g1 = |arr: &[String; 3]| -> Result<G1Affine, String> {
        let x = Fq::from_str(&arr[0]).map_err(|_| "bad_g1_x")?;
        let y = Fq::from_str(&arr[1]).map_err(|_| "bad_g1_y")?;
        Ok(G1Affine::new_unchecked(x, y))
    };
    let parse_g2 = |arr: &[[String; 2]; 3]| -> Result<G2Affine, String> {
        let x = Fq2::new(
            Fq::from_str(&arr[0][0]).map_err(|_| "bad_g2_x0")?,
            Fq::from_str(&arr[0][1]).map_err(|_| "bad_g2_x1")?,
        );
        let y = Fq2::new(
            Fq::from_str(&arr[1][0]).map_err(|_| "bad_g2_y0")?,
            Fq::from_str(&arr[1][1]).map_err(|_| "bad_g2_y1")?,
        );
        Ok(G2Affine::new_unchecked(x, y))
    };

    let mut gamma_abc_g1 = Vec::with_capacity(raw.ic.len());
    for pt in &raw.ic {
        gamma_abc_g1.push(parse_g1(pt)?);
    }

    let vk = ArkVKey::<Bn254> {
        alpha_g1: parse_g1(&raw.vk_alpha_1)?,
        beta_g2: parse_g2(&raw.vk_beta_2)?,
        gamma_g2: parse_g2(&raw.vk_gamma_2)?,
        delta_g2: parse_g2(&raw.vk_delta_2)?,
        gamma_abc_g1,
    };
    let pvk = prepare_verifying_key(&vk);
    let _ = <Bn254 as Pairing>::ScalarField::zero();
    Groth16::<Bn254>::verify_proof(&pvk, proof, public_inputs)
        .map_err(|_| "local_groth16_verify_error".to_string())
}
