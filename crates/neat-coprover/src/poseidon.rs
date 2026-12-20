//! Circomlib-exact BN254 `Poseidon(2)` (`t=3`), `Poseidon(3)` (`t=4`), and `Poseidon(5)` (`t=6`).
//! Constants are loaded once from the embedded circomlib 2.0.5 table (`data/poseidon_t3_t4_t6.json`).

use ark_bn254::Fr as Bn254Fr;
use ark_ff::Zero;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::OnceLock;

const POSEIDON_JSON: &str = include_str!("../data/poseidon_t3_t4_t6.json");

#[derive(Deserialize)]
struct RawPoseidonParams {
    #[serde(rename = "C")]
    c: Vec<String>,
    #[serde(rename = "S")]
    s: Vec<String>,
    #[serde(rename = "M")]
    m: Vec<Vec<String>>,
    #[serde(rename = "P")]
    p: Vec<Vec<String>>,
}

/// Parsed circomlib Poseidon parameters for state width `T`.
pub struct PoseidonParams<const T: usize> {
    pub n_rounds_f: usize,
    pub n_rounds_p: usize,
    pub c: Vec<Bn254Fr>,
    pub s: Vec<Bn254Fr>,
    pub m: [[Bn254Fr; T]; T],
    pub p: [[Bn254Fr; T]; T],
}

pub struct PoseidonTables {
    pub t3: PoseidonParams<3>, // Poseidon(2): Merkle tree, npk, nullifier
    pub t4: PoseidonParams<4>, // Poseidon(3): mpk, note commitment
    pub t6: PoseidonParams<6>, // Poseidon(5): sighash, EdDSA h
}

fn parse_bn(s: &str) -> Bn254Fr {
    Bn254Fr::from_str(s).expect("valid embedded BN254 decimal constant")
}

fn parse_params<const T: usize>(raw: &RawPoseidonParams, n_rounds_p: usize) -> PoseidonParams<T> {
    let mut m = [[Bn254Fr::zero(); T]; T];
    let mut p = [[Bn254Fr::zero(); T]; T];
    for i in 0..T {
        for j in 0..T {
            m[i][j] = parse_bn(&raw.m[i][j]);
            p[i][j] = parse_bn(&raw.p[i][j]);
        }
    }
    PoseidonParams {
        n_rounds_f: 8,
        n_rounds_p,
        c: raw.c.iter().map(|s| parse_bn(s)).collect(),
        s: raw.s.iter().map(|s| parse_bn(s)).collect(),
        m,
        p,
    }
}

pub fn tables() -> &'static PoseidonTables {
    static TABLES: OnceLock<PoseidonTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let map: BTreeMap<String, RawPoseidonParams> =
            serde_json::from_str(POSEIDON_JSON).expect("valid embedded poseidon constants");
        // Circomlib N_ROUNDS_P[t-2]: t=3 -> 57, t=4 -> 56, t=6 -> 60
        PoseidonTables {
            t3: parse_params::<3>(&map["3"], 57),
            t4: parse_params::<4>(&map["4"], 56),
            t6: parse_params::<6>(&map["6"], 60),
        }
    })
}

#[inline]
fn pow5(x: Bn254Fr) -> Bn254Fr {
    let x2 = x * x;
    x2 * x2 * x
}

fn poseidon_plain<const T: usize>(
    inputs: &[Bn254Fr],
    params: &PoseidonParams<T>,
) -> Bn254Fr {
    debug_assert_eq!(inputs.len() + 1, T);
    let mut st = [Bn254Fr::zero(); T];
    st[1..T].copy_from_slice(inputs);

    // ark[0]
    for (j, slot) in st.iter_mut().enumerate() {
        *slot += params.c[j];
    }

    let mix = |st: &[Bn254Fr; T], mat: &[[Bn254Fr; T]; T]| -> [Bn254Fr; T] {
        let mut out = [Bn254Fr::zero(); T];
        for (i, out_i) in out.iter_mut().enumerate() {
            let mut acc = Bn254Fr::zero();
            for (j, st_j) in st.iter().enumerate() {
                acc += mat[j][i] * *st_j;
            }
            *out_i = acc;
        }
        out
    };

    let half_f = params.n_rounds_f / 2;
    for r in 0..(half_f - 1) {
        for (j, slot) in st.iter_mut().enumerate() {
            *slot = pow5(*slot) + params.c[(r + 1) * T + j];
        }
        st = mix(&st, &params.m);
    }

    for (j, slot) in st.iter_mut().enumerate() {
        *slot = pow5(*slot) + params.c[half_f * T + j];
    }
    st = mix(&st, &params.p);

    for r in 0..params.n_rounds_p {
        st[0] = pow5(st[0]) + params.c[(half_f + 1) * T + r];
        let base = (T * 2 - 1) * r;
        let mut new0 = Bn254Fr::zero();
        for (i, st_i) in st.iter().enumerate() {
            new0 += params.s[base + i] * *st_i;
        }
        let s0 = st[0];
        let mut next = [Bn254Fr::zero(); T];
        next[0] = new0;
        for i in 1..T {
            next[i] = st[i] + s0 * params.s[base + T + i - 1];
        }
        st = next;
    }

    for r in 0..(half_f - 1) {
        for (j, slot) in st.iter_mut().enumerate() {
            *slot = pow5(*slot) + params.c[(half_f + 1) * T + params.n_rounds_p + r * T + j];
        }
        st = mix(&st, &params.m);
    }

    let mut out = Bn254Fr::zero();
    for (j, st_j) in st.iter().enumerate() {
        out += params.m[j][0] * pow5(*st_j);
    }
    out
}

/// Circomlib-exact `Poseidon(2)` (Merkle internal hash, `npk`, `nullifier`).
pub fn poseidon2(a: Bn254Fr, b: Bn254Fr) -> Bn254Fr {
    poseidon_plain(&[a, b], &tables().t3)
}

/// Circomlib-exact `Poseidon(3)` (`mpk`, note commitment).
pub fn poseidon3(a: Bn254Fr, b: Bn254Fr, c: Bn254Fr) -> Bn254Fr {
    poseidon_plain(&[a, b, c], &tables().t4)
}

/// Circomlib-exact `Poseidon(5)` (`01x02` `sighash`, EdDSA challenge `h`).
pub fn poseidon5(inputs: [Bn254Fr; 5]) -> Bn254Fr {
    poseidon_plain(&inputs, &tables().t6)
}
