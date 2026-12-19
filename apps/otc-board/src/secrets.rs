//! Secret-spend-scalar detector.
//!
//! The board must never hold a secret spend share. Every relayed body is parsed as JSON
//! and scanned:
//!
//! * object keys that name a secret (`s_a`, `s_b`, `spend_key`, `seed`, `mnemonic`,
//!   `private_key`, ...) are rejected outright;
//! * every string is split into tokens; each token is decoded as hex, base58 and base64
//!   (standard / URL-safe, padded or not), and arrays of byte-valued integers are taken as
//!   raw bytes. Every 32-byte window of every decoding (little- and big-endian) that is a
//!   canonical scalar `x` is multiplied out: if `x·G` equals a protected point (either
//!   party's announced spend point `S_a` / `S_b`, or `P_swap = S_a + S_b`) the message is
//!   rejected.
//!
//! The detector costs one fixed-base multiplication per canonical window; the work per
//! message is capped and an over-cap message is rejected rather than half-scanned.

use base64::Engine as _;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use serde_json::Value;

/// Key names that may never appear in a relayed body (compared after lowercasing and
/// mapping `-` to `_`).
pub const FORBIDDEN_KEYS: &[&str] = &[
    "s_a",
    "s_b",
    "spend_key",
    "spend_secret",
    "spend_share",
    "secret_spend",
    "secret_key",
    "private_key",
    "privkey",
    "priv_key",
    "secret",
    "seed",
    "seed_phrase",
    "mnemonic",
    "keypair",
];

/// Upper bound on scalar-candidate windows examined per message.
pub const MAX_WINDOWS: usize = 200_000;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SecretError {
    #[error("forbidden secret field name `{0}`: secret keys must never be sent to the board")]
    ForbiddenField(String),
    #[error("message contains a secret spend scalar (x·G equals {0}); the board refuses to relay or store it")]
    SpendScalar(&'static str),
    #[error("message too complex to scan for secrets")]
    TooComplex,
}

/// Points whose discrete log must never pass through the board.
pub struct Protected {
    pts: Vec<(EdwardsPoint, &'static str)>,
}

impl Protected {
    pub fn new() -> Self {
        Protected { pts: Vec::new() }
    }

    pub fn push(&mut self, p: EdwardsPoint, label: &'static str) {
        if !self.pts.iter().any(|(q, _)| *q == p) {
            self.pts.push((p, label));
        }
    }

    /// Decodes and adds a compressed point (ignored if it does not decode).
    pub fn push_bytes(&mut self, b: &[u8; 32], label: &'static str) {
        if let Some(p) = curve25519_dalek::edwards::CompressedEdwardsY(*b).decompress() {
            self.push(p, label);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.pts.is_empty()
    }

    fn hit(&self, x: &Scalar) -> Option<&'static str> {
        let p = EdwardsPoint::mul_base(x);
        self.pts.iter().find(|(q, _)| *q == p).map(|(_, l)| *l)
    }
}

impl Default for Protected {
    fn default() -> Self {
        Self::new()
    }
}

fn normalize_key(k: &str) -> String {
    k.to_ascii_lowercase().replace('-', "_")
}

/// Checks only the field names (no curve work).
pub fn check_field_names(v: &Value) -> Result<(), SecretError> {
    match v {
        Value::Object(m) => {
            for (k, child) in m {
                let n = normalize_key(k);
                if FORBIDDEN_KEYS.contains(&n.as_str()) {
                    return Err(SecretError::ForbiddenField(k.clone()));
                }
                check_field_names(child)?;
            }
            Ok(())
        }
        Value::Array(a) => a.iter().try_for_each(check_field_names),
        _ => Ok(()),
    }
}

struct Scanner<'a> {
    protected: &'a Protected,
    windows: usize,
}

impl Scanner<'_> {
    fn bytes(&mut self, b: &[u8]) -> Result<(), SecretError> {
        if b.len() < 32 {
            return Ok(());
        }
        for w in b.windows(32) {
            let mut le: [u8; 32] = w.try_into().expect("32-byte window");
            let mut be = le;
            be.reverse();
            for cand in [&mut le, &mut be] {
                self.windows += 1;
                if self.windows > MAX_WINDOWS {
                    return Err(SecretError::TooComplex);
                }
                // Cheap filter: a canonical scalar has its top byte <= 0x10.
                if cand[31] > 0x10 {
                    continue;
                }
                if let Some(x) = Option::<Scalar>::from(Scalar::from_canonical_bytes(*cand)) {
                    if let Some(label) = self.protected.hit(&x) {
                        return Err(SecretError::SpendScalar(label));
                    }
                }
            }
        }
        Ok(())
    }

    fn token(&mut self, t: &str) -> Result<(), SecretError> {
        if t.len() < 32 {
            return Ok(());
        }
        // hex: every maximal run of >= 64 hex digits, both nibble alignments
        for run in t.split(|c: char| !c.is_ascii_hexdigit()).filter(|r| r.len() >= 64) {
            for off in 0..2 {
                let s = &run[off..];
                let even = &s[..s.len() - s.len() % 2];
                if let Ok(b) = hex::decode(even) {
                    self.bytes(&b)?;
                }
            }
        }
        // base58
        if let Ok(b) = bs58::decode(t).into_vec() {
            self.bytes(&b)?;
        }
        // base64 variants
        let trimmed = t.trim_end_matches('=');
        for eng in [
            &base64::engine::general_purpose::STANDARD_NO_PAD,
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        ] {
            if let Ok(b) = eng.decode(trimmed) {
                self.bytes(&b)?;
            }
        }
        Ok(())
    }

    fn string(&mut self, s: &str) -> Result<(), SecretError> {
        let is_tok = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '_' | '-');
        for tok in s.split(|c: char| !is_tok(c)) {
            self.token(tok)?;
            // A '-'/'_' separated id may hide a hex secret in a segment.
            if tok.contains(['-', '_']) {
                for seg in tok.split(['-', '_']) {
                    self.token(seg)?;
                }
            }
        }
        Ok(())
    }

    fn value(&mut self, v: &Value) -> Result<(), SecretError> {
        match v {
            Value::String(s) => self.string(s),
            Value::Object(m) => {
                for (k, child) in m {
                    self.string(k)?;
                    self.value(child)?;
                }
                Ok(())
            }
            Value::Array(a) => {
                // Byte arrays: every element an integer in 0..=255.
                let bytes: Option<Vec<u8>> = a.iter().map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok())).collect();
                if let Some(b) = bytes {
                    self.bytes(&b)?;
                }
                a.iter().try_for_each(|x| self.value(x))
            }
            _ => Ok(()),
        }
    }
}

/// Full check of a parsed body: forbidden names, then the scalar scan.
pub fn scan_value(v: &Value, protected: &Protected) -> Result<(), SecretError> {
    check_field_names(v)?;
    if protected.is_empty() {
        return Ok(());
    }
    Scanner { protected, windows: 0 }.value(v)
}

/// Scans raw text (for bodies that are not JSON, or as a belt-and-braces pass).
pub fn scan_text(s: &str, protected: &Protected) -> Result<(), SecretError> {
    if protected.is_empty() {
        return Ok(());
    }
    Scanner { protected, windows: 0 }.string(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;
    use serde_json::json;
    use xmr_core::scalar::random_nonzero_scalar;

    fn setup() -> (Scalar, Protected) {
        let s = *random_nonzero_scalar(&mut OsRng);
        let mut p = Protected::new();
        p.push(EdwardsPoint::mul_base(&s), "S_a");
        (s, p)
    }

    #[test]
    fn detects_every_encoding() {
        let (s, p) = setup();
        let le = s.to_bytes();
        let mut be = le;
        be.reverse();
        let b64 = base64::engine::general_purpose::STANDARD.encode(le);
        let b64u = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(le);
        let cases = vec![
            json!({"note": hex::encode(le)}),
            json!({"note": hex::encode(le).to_uppercase()}),
            json!({"note": hex::encode(be)}),
            json!({"note": bs58::encode(le).into_string()}),
            json!({"note": b64}),
            json!({"note": b64u}),
            json!({"note": format!("prefix {} suffix", hex::encode(le))}),
            json!({"note": format!("ab{}cd", hex::encode(le))}),
            json!({"note": format!("a{}", hex::encode(le))}),
            json!({"note": format!("zz{}qq", hex::encode(le))}),
            json!({"nested": [{"deep": hex::encode(le)}]}),
            json!({"bytes": le.to_vec()}),
            json!({ hex::encode(le): 1 }),
            json!({"id": format!("swap-{}-x", hex::encode(le))}),
        ];
        for c in cases {
            assert_eq!(scan_value(&c, &p), Err(SecretError::SpendScalar("S_a")), "{c}");
        }
    }

    #[test]
    fn forbidden_names() {
        let p = Protected::new();
        for k in ["s_a", "S_B", "spend-key", "seed", "mnemonic", "private_key"] {
            let v = json!({"ok": {k: "x"}});
            assert!(matches!(scan_value(&v, &p), Err(SecretError::ForbiddenField(_))), "{k}");
        }
        scan_value(&json!({"s_a_point": "x", "view_share": "y"}), &p).unwrap();
    }

    #[test]
    fn public_values_pass() {
        let (s, p) = setup();
        let pt = EdwardsPoint::mul_base(&s).compress().to_bytes();
        let other = *random_nonzero_scalar(&mut OsRng);
        scan_value(
            &json!({"spend_pub": hex::encode(pt), "view_share": hex::encode(other.to_bytes()), "n": 5}),
            &p,
        )
        .unwrap();
    }
}
