//! Statistical check of the wallet2 gamma picker on a synthetic uniform chain (100 rct outputs
//! per 120 s block, 300k blocks). Deterministic seed.
//!
//! With `G ~ Gamma(shape 19.28, scale 1/1.61)` and `X` the age (seconds before the newest
//! spendable output) wallet2 targets:
//!   `X = e^G - 1200` when `e^G > 1200`, else uniform in `[0, 1800)`,
//! so for any `t >= 1800`: `P(X < t) = F_G(ln(t + 1200))`. On a uniform chain the picked block's
//! age in blocks is `floor(X / 120)` (wallet2's lower_bound boundary quirk moves 1% of picks one
//! block older, irrelevant at these tolerances). Picks older than the chain (wallet2 "bad picks")
//! are counted as "older than t".
//!
//! Tolerance: 5 binomial standard deviations at N = 50,000 draws, plus the 1-block (120 s)
//! discretization bound `f_X(t) * 120` (<= 2e-3 for the thresholds used).

mod common;

use common::*;
use xmr_signer_wasm::decoys::{GammaPicker, GAMMA_SCALE, GAMMA_SHAPE};

fn ln_gamma(x: f64) -> f64 {
    // Lanczos, g = 7, n = 9
    const C: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    let x = x - 1.0;
    let mut a = C[0];
    let t = x + 7.5;
    for (i, c) in C.iter().enumerate().skip(1) {
        a += c / (x + i as f64);
    }
    0.5 * (2.0 * std::f64::consts::PI).ln() + (x + 0.5) * t.ln() - t + a.ln()
}

/// Regularized lower incomplete gamma P(a, x) by series.
fn gamma_p(a: f64, x: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    let (mut sum, mut term, mut n) = (1.0 / a, 1.0 / a, 0.0);
    while term > sum * 1e-15 {
        n += 1.0;
        term *= x / (a + n);
        sum += term;
    }
    (sum.ln() - x + a * x.ln() - ln_gamma(a)).exp()
}

/// CDF of G = ln(age seconds).
fn f_g(g: f64) -> f64 {
    gamma_p(GAMMA_SHAPE, g / GAMMA_SCALE)
}

/// P(X < t) for t >= 1800 s.
fn p_age_below(t: f64) -> f64 {
    f_g((t + 1200.0).ln())
}

#[test]
fn gamma_helpers_are_sane() {
    assert!((ln_gamma(5.0) - 24f64.ln()).abs() < 1e-12);
    // mean of Gamma(k, theta) = k * theta; CDF at the mean of a k=19.28 gamma is ~0.53
    let mean = GAMMA_SHAPE * GAMMA_SCALE;
    let c = f_g(mean);
    assert!(c > 0.52 && c < 0.54, "{c}");
}

#[test]
fn picks_follow_wallet2_gamma_within_tolerance() {
    const N: usize = 50_000;
    let dist = distribution();
    let picker = GammaPicker::new(&dist).unwrap();
    assert!((picker.average_output_time() - 1.2).abs() < 1e-12, "120 s / 100 outputs");
    let last_spendable_block = dist.height_of(picker.num_rct_outputs() - 1).unwrap();

    let mut r = rng(0x5eed_d3c0);
    let ages: Vec<Option<u64>> = (0..N)
        .map(|_| picker.pick(&mut r).map(|i| last_spendable_block - dist.height_of(i).unwrap()))
        .collect();
    let frac_below = |blocks: u64| ages.iter().filter(|a| a.is_some_and(|a| a < blocks)).count() as f64 / N as f64;
    let tol = |p: f64| 5.0 * (p * (1.0 - p) / N as f64).sqrt() + 2e-3;

    // "recent": within RECENT_SPEND_WINDOW (15 blocks) of the spendable tip
    let p_recent = p_age_below(1800.0);
    let got = frac_below(15);
    assert!((got - p_recent).abs() < tol(p_recent), "recent {got} vs {p_recent}");
    assert!(p_recent > 0.04 && p_recent < 0.08, "{p_recent}");

    // median: t_med with F_G(ln(t_med + 1200)) = 1/2
    let (mut lo, mut hi) = (0.0f64, 40.0f64);
    for _ in 0..200 {
        let mid = (lo + hi) / 2.0;
        if f_g(mid) < 0.5 { lo = mid } else { hi = mid }
    }
    let t_med = lo.exp() - 1200.0;
    assert!(t_med > 1.3 * 86_400.0 && t_med < 1.7 * 86_400.0, "median ~1.5 days, got {t_med}");
    let med_blocks = (t_med / 120.0).round() as u64;
    let got = frac_below(med_blocks);
    assert!((got - 0.5).abs() < tol(0.5), "median {got}");
    eprintln!("recent: theory {p_recent:.4} observed {:.4}; median age {:.0} s, observed CDF there {got:.4}", frac_below(15), t_med);

    // one day and one week
    for t in [86_400.0, 7.0 * 86_400.0] {
        let p = p_age_below(t);
        let got = frac_below((t / 120.0) as u64);
        assert!((got - p).abs() < tol(p), "t={t}: {got} vs {p}");
    }
}
