#![allow(unexpected_cfgs)]
//! BabyJubJub twisted Edwards curve arithmetic over BN254 `Fr` and the 251-bit prime subgroup scalar field `BabyJubFr`.

use ark_bn254::Fr as Bn254Fr;
use ark_ff::{Field, Fp256, MontBackend, MontConfig, One, PrimeField, Zero};
use std::str::FromStr;

/// BabyJubJub prime subgroup order `l = 2736030358979909402780800718157159386076813972158567259200215660948447373041`.
#[derive(MontConfig)]
#[modulus = "2736030358979909402780800718157159386076813972158567259200215660948447373041"]
#[generator = "31"]
pub struct BabyJubFrConfig;

/// Scalar field `F_l` of the BabyJubJub prime-order subgroup (251 bits).
pub type BabyJubFr = Fp256<MontBackend<BabyJubFrConfig, 4>>;

/// Twisted Edwards curve coefficient `a = 168700`.
pub const BJJ_A: u64 = 168_700;
/// Twisted Edwards curve coefficient `d = 168696`.
pub const BJJ_D: u64 = 168_696;

/// Subgroup generator `BASE8 = 8 * Base` (circomlib `eddsaposeidon.circom` exact coordinates).
pub const BASE8_X_DEC: &str =
    "5299619240641551281634865583518297030282874472190772894086521144482721001553";
pub const BASE8_Y_DEC: &str =
    "16950150798460657717958625567821834550301663161624707787222815936182638968203";

/// BabyJubJub subgroup order `l` as a decimal string (for `S < l` checks in BN254 `Fr`).
pub const SUBGROUP_ORDER_L_DEC: &str =
    "2736030358979909402780800718157159386076813972158567259200215660948447373041";

/// Affine point on BabyJubJub (`a*x^2 + y^2 = 1 + d*x^2*y^2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BjjPoint {
    pub x: Bn254Fr,
    pub y: Bn254Fr,
}

impl BjjPoint {
    pub fn identity() -> Self {
        Self {
            x: Bn254Fr::zero(),
            y: Bn254Fr::one(),
        }
    }

    pub fn base8() -> Self {
        Self {
            x: Bn254Fr::from_str(BASE8_X_DEC).expect("valid BASE8_X"),
            y: Bn254Fr::from_str(BASE8_Y_DEC).expect("valid BASE8_Y"),
        }
    }

    /// Verify point satisfies `a*x^2 + y^2 == 1 + d*x^2*y^2`.
    pub fn is_on_curve(self) -> bool {
        let a = Bn254Fr::from(BJJ_A);
        let d = Bn254Fr::from(BJJ_D);
        let x2 = self.x * self.x;
        let y2 = self.y * self.y;
        a * x2 + y2 == Bn254Fr::one() + d * x2 * y2
    }

    /// Complete twisted Edwards addition.
    pub fn add_point(self, rhs: Self) -> Self {
        let a = Bn254Fr::from(BJJ_A);
        let d = Bn254Fr::from(BJJ_D);
        let x1y2 = self.x * rhs.y;
        let y1x2 = self.y * rhs.x;
        let y1y2 = self.y * rhs.y;
        let x1x2 = self.x * rhs.x;
        let dx = d * x1x2 * y1y2;
        let x3 = (x1y2 + y1x2)
            * (Bn254Fr::one() + dx)
                .inverse()
                .expect("BabyJubJub complete addition denominator non-zero");
        let y3 = (y1y2 - a * x1x2)
            * (Bn254Fr::one() - dx)
                .inverse()
                .expect("BabyJubJub complete addition denominator non-zero");
        Self { x: x3, y: y3 }
    }

    /// Scalar multiplication by a 256-bit little-endian limb array.
    pub fn mul_limbs(self, limbs: &[u64; 4]) -> Self {
        let mut acc = Self::identity();
        let mut cur = self;
        for limb in limbs.iter() {
            for bit in 0..64 {
                if (limb >> bit) & 1 == 1 {
                    acc = acc.add_point(cur);
                }
                cur = cur.add_point(cur);
            }
        }
        acc
    }

    pub fn mul_bjj_scalar(self, s: BabyJubFr) -> Self {
        self.mul_limbs(&s.into_bigint().0)
    }

    pub fn mul_bn_scalar(self, s: Bn254Fr) -> Self {
        self.mul_limbs(&s.into_bigint().0)
    }

    /// Multiply by the cofactor 8 (three doublings, matching `eddsaposeidon.circom`).
    pub fn mul8(self) -> Self {
        let p2 = self.add_point(self);
        let p4 = p2.add_point(p2);
        p4.add_point(p4)
    }
}

/// Verify Railgun's `EdDSAPoseidonVerifier` equation:
/// `S < l` AND `S * BASE8 == R8 + h * (8 * A)`.
pub fn verify_eddsa_equation(
    pub_key: BjjPoint,
    r8: BjjPoint,
    s_fp: Bn254Fr,
    h_fp: Bn254Fr,
) -> bool {
    let l_bn = Bn254Fr::from_str(SUBGROUP_ORDER_L_DEC).expect("valid l");
    if s_fp >= l_bn {
        return false;
    }
    if !pub_key.is_on_curve() || !r8.is_on_curve() {
        return false;
    }
    let lhs = BjjPoint::base8().mul_bn_scalar(s_fp);
    let rhs = r8.add_point(pub_key.mul8().mul_bn_scalar(h_fp));
    lhs == rhs
}

/// Convert a `BabyJubFr` element (always `< l < p`) into `Bn254Fr`.
pub fn bjj_to_bn254(x: BabyJubFr) -> Bn254Fr {
    let bi = x.into_bigint();
    Bn254Fr::from_bigint(ark_ff::BigInt(bi.0)).expect("BabyJubFr < Bn254Fr modulus")
}

/// Reduce a `Bn254Fr` integer modulo BabyJubJub subgroup order `l`.
pub fn bn254_mod_l(x: Bn254Fr) -> BabyJubFr {
    let limbs = x.into_bigint().0;
    let shift = BabyJubFr::from(u64::MAX) + BabyJubFr::one();
    let mut acc = BabyJubFr::zero();
    for &limb in limbs.iter().rev() {
        acc = acc * shift + BabyJubFr::from(limb);
    }
    acc
}
