use crate::{fees::BPS_DENOM, Direction, Error, Result};

/// Exact rational exchange rate: `num / den` piconero per lamport.
///
/// Example: 1 XMR = 2.5 SOL means 1e12 piconero = 2.5e9 lamports, i.e.
/// `Price { num: 1_000_000_000_000, den: 2_500_000_000 }` (400 piconero per lamport).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Price {
    pub num: u128,
    pub den: u128,
}

impl Price {
    pub fn new(num: u128, den: u128) -> Result<Self> {
        let p = Price { num, den };
        p.check()?;
        Ok(p)
    }

    pub(crate) fn check(&self) -> Result<()> {
        if self.num == 0 || self.den == 0 {
            return Err(Error::InvalidPrice);
        }
        Ok(())
    }

    /// Ratio `(out_per, in_per)` such that `output = input * out_per / in_per` for `dir`.
    pub(crate) fn ratio(&self, dir: Direction) -> (u128, u128) {
        match dir {
            Direction::SolToXmr => (self.num, self.den), // lamports -> piconero
            Direction::XmrToSol => (self.den, self.num), // piconero -> lamports
        }
    }

    /// `floor(input * rate * (10_000 - fee_bps) / 10_000)`: single floor, maker-favourable.
    pub fn output_after_fee(&self, dir: Direction, input: u64, fee_bps: u16) -> Result<u64> {
        self.check()?;
        let keep = BPS_DENOM.checked_sub(u128::from(fee_bps)).ok_or(Error::Arithmetic)?;
        let (o, i) = self.ratio(dir);
        let numer = u128::from(input)
            .checked_mul(o)
            .and_then(|x| x.checked_mul(keep))
            .ok_or(Error::Arithmetic)?;
        let denom = i.checked_mul(BPS_DENOM).ok_or(Error::Arithmetic)?;
        let out = numer / denom;
        u64::try_from(out).map_err(|_| Error::Arithmetic)
    }

    /// Exact test `lamports_notional(input) <= cap_lamports` without rounding.
    pub(crate) fn notional_le_lamports(&self, dir: Direction, input: u64, cap_lamports: u64) -> Result<bool> {
        self.check()?;
        Ok(match dir {
            Direction::SolToXmr => input <= cap_lamports,
            Direction::XmrToSol => {
                // input_pico * den / num <= cap  <=>  input_pico * den <= cap * num
                let lhs = u128::from(input).checked_mul(self.den).ok_or(Error::Arithmetic)?;
                let rhs = u128::from(cap_lamports).checked_mul(self.num).ok_or(Error::Arithmetic)?;
                lhs <= rhs
            }
        })
    }
}
