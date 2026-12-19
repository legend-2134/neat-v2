use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha512};

use crate::{
    fees::MAX_ALL_IN_BPS, Direction, Error, Price, QuoteRequest, Result, SignedQuote, Tier,
    FAST_CONFS_MAX, FAST_CONFS_MIN, INSTANT_MAKER_CONFS, QUOTE_ID_DOMAIN_TAG, WHALE_CONFS,
};

/// A maker's pricing policy. Fees are in bps of output; caps are protocol-enforced.
#[derive(Clone)]
pub struct MakerConfig {
    pub signing_key: SigningKey,
    /// Largest notional (in lamports, SOL-equivalent at mid) eligible for FastTrack.
    /// e.g. 25 SOL = 25_000_000_000.
    pub fast_fill_cap_lamports: u64,
    /// Spread charged on WhaleStandard, and the base of FastTrack (e.g. 20-30).
    pub base_spread_bps: u16,
    /// Extra charged on FastTrack for 1-2 conf reorg risk (e.g. 10-15).
    pub fast_fill_premium_bps: u16,
    /// Spread charged on Instant (SOL -> XMR).
    pub instant_spread_bps: u16,
    /// Monero confs required on FastTrack: 1 or 2.
    pub fast_confs: u8,
    /// Monero confs required on WhaleStandard: must be 10.
    pub standard_confs: u8,
    /// Maker's own ceiling on any fee it quotes; must be <= `MAX_ALL_IN_BPS`.
    pub max_fee_bps: u16,
    /// Quote lifetime.
    pub quote_ttl_ms: u64,
}

impl MakerConfig {
    pub fn validate(&self) -> Result<()> {
        if self.max_fee_bps > MAX_ALL_IN_BPS {
            return Err(Error::InvalidConfig("max_fee_bps above protocol all-in cap"));
        }
        if !(FAST_CONFS_MIN..=FAST_CONFS_MAX).contains(&self.fast_confs) {
            return Err(Error::InvalidConfig("fast_confs must be 1 or 2"));
        }
        if self.standard_confs != WHALE_CONFS {
            return Err(Error::InvalidConfig("standard_confs must be 10"));
        }
        if self.quote_ttl_ms == 0 {
            return Err(Error::InvalidConfig("quote_ttl_ms must be non-zero"));
        }
        let fast = self.fast_fee_bps()?;
        for fee in [self.instant_spread_bps, self.base_spread_bps, fast] {
            if fee > self.max_fee_bps {
                return Err(Error::InvalidConfig("tier fee above max_fee_bps"));
            }
        }
        Ok(())
    }

    fn fast_fee_bps(&self) -> Result<u16> {
        self.base_spread_bps
            .checked_add(self.fast_fill_premium_bps)
            .ok_or(Error::Arithmetic)
    }
}

pub struct Maker {
    cfg: MakerConfig,
}

impl Maker {
    pub fn new(cfg: MakerConfig) -> Result<Self> {
        cfg.validate()?;
        Ok(Maker { cfg })
    }

    pub fn config(&self) -> &MakerConfig {
        &self.cfg
    }

    pub fn pubkey(&self) -> [u8; 32] {
        self.cfg.signing_key.verifying_key().to_bytes()
    }

    /// Picks `(tier, fee_bps, confs)` for a request.
    ///
    /// Policy: an explicit FastTrack request above the cap is REJECTED rather than silently
    /// downgraded, because the taker asked for a latency guarantee the maker cannot give;
    /// the taker can re-request with `desired_tier: None` or `Some(WhaleStandard)`.
    /// WhaleStandard may be chosen voluntarily below the cap (cheaper, slower).
    pub fn select_tier(&self, req: &QuoteRequest, mid: &Price) -> Result<(Tier, u16, u8)> {
        let c = &self.cfg;
        match req.direction {
            Direction::SolToXmr => match req.desired_tier {
                None | Some(Tier::Instant) => {
                    Ok((Tier::Instant, c.instant_spread_bps, INSTANT_MAKER_CONFS))
                }
                Some(tier) => Err(Error::TierNotAllowed { direction: req.direction, tier }),
            },
            Direction::XmrToSol => {
                let within_cap =
                    mid.notional_le_lamports(req.direction, req.base_amount, c.fast_fill_cap_lamports)?;
                let fast = (Tier::FastTrack, c.fast_fee_bps()?, c.fast_confs);
                let whale = (Tier::WhaleStandard, c.base_spread_bps, c.standard_confs);
                match req.desired_tier {
                    None => Ok(if within_cap { fast } else { whale }),
                    Some(Tier::FastTrack) if within_cap => Ok(fast),
                    Some(Tier::FastTrack) => Err(Error::FastFillCapExceeded),
                    Some(Tier::WhaleStandard) => Ok(whale),
                    Some(Tier::Instant) => {
                        Err(Error::TierNotAllowed { direction: req.direction, tier: Tier::Instant })
                    }
                }
            }
        }
    }

    /// Produces a signed quote for `req` at reference `mid` (piconero per lamport).
    pub fn quote(&self, req: &QuoteRequest, mid: &Price, now_ms: u64) -> Result<SignedQuote> {
        if req.base_amount == 0 {
            return Err(Error::InvalidRequest("zero amount"));
        }
        mid.check()?;
        let (tier, fee_bps, confs) = self.select_tier(req, mid)?;
        if fee_bps > self.cfg.max_fee_bps || fee_bps > MAX_ALL_IN_BPS {
            return Err(Error::FeeAboveCap { fee_bps: fee_bps.into(), cap_bps: self.cfg.max_fee_bps });
        }
        let output_amount = mid.output_after_fee(req.direction, req.base_amount, fee_bps)?;
        if output_amount == 0 {
            return Err(Error::ZeroOutput);
        }
        let expiry_unix_ms = now_ms.checked_add(self.cfg.quote_ttl_ms).ok_or(Error::Arithmetic)?;

        let mut q = SignedQuote {
            maker_pubkey: self.pubkey(),
            quote_id: [0u8; 32],
            request_id: req.request_id,
            direction: req.direction,
            tier,
            input_amount: req.base_amount,
            output_amount,
            fee_bps,
            required_xmr_confs: confs,
            expiry_unix_ms,
            signature: [0u8; 64],
        };
        // quote_id commits to every term (with a zeroed id slot), so it is unique per offer.
        let mut h = Sha512::new();
        h.update(QUOTE_ID_DOMAIN_TAG);
        h.update(q.body_bytes());
        q.quote_id.copy_from_slice(&h.finalize()[..32]);

        q.signature = self.cfg.signing_key.sign(&q.signing_bytes()).to_bytes();
        Ok(q)
    }
}
