use ed25519_dalek::{Signature, VerifyingKey};

use crate::{
    fees::{all_in_bps, BPS_DENOM},
    Direction, Error, Price, QuoteRequest, Result, SignedQuote, Tier, FAST_CONFS_MAX,
    FAST_CONFS_MIN, INSTANT_MAKER_CONFS, WHALE_CONFS,
};

/// Ed25519 strict verification of the quote over its domain-separated canonical bytes.
/// `verify_strict` rejects small-order keys and non-canonical signatures (no malleability).
pub fn verify_signature(q: &SignedQuote) -> Result<()> {
    let vk = VerifyingKey::from_bytes(&q.maker_pubkey).map_err(|_| Error::BadPublicKey)?;
    let sig = Signature::from_bytes(&q.signature);
    vk.verify_strict(&q.signing_bytes(), &sig).map_err(|_| Error::BadSignature)
}

/// Full router-side check with no router fee. See [`verify_quote_with_router_fee`].
pub fn verify_quote(q: &SignedQuote, req: &QuoteRequest, mid: &Price, now_ms: u64) -> Result<()> {
    verify_quote_with_router_fee(q, req, mid, now_ms, 0)
}

/// Checks, in order: signature, request binding, expiry, tier/conf consistency,
/// all-in fee cap and the taker's slippage bound vs `mid`. The slippage bound is applied
/// to the output net of `router_fee_bps`.
///
/// `fee_bps` is the maker's declared spread over ITS OWN mid, which the router cannot
/// observe, so it is capped but not re-derived from `output_amount`. The economic
/// guarantee the taker relies on is the all-in slippage check against the reference mid.
pub fn verify_quote_with_router_fee(
    q: &SignedQuote,
    req: &QuoteRequest,
    mid: &Price,
    now_ms: u64,
    router_fee_bps: u16,
) -> Result<()> {
    verify_signature(q)?;
    if q.request_id != req.request_id {
        return Err(Error::RequestIdMismatch);
    }
    if q.direction != req.direction {
        return Err(Error::DirectionMismatch);
    }
    if q.input_amount != req.base_amount {
        return Err(Error::AmountMismatch);
    }
    if now_ms >= q.expiry_unix_ms {
        return Err(Error::Expired);
    }
    check_tier(q)?;
    if let Some(want) = req.desired_tier {
        if want != q.tier {
            return Err(Error::TierInconsistent("tier differs from desired_tier"));
        }
    }
    all_in_bps(q.fee_bps, router_fee_bps)?;
    if q.output_amount == 0 {
        return Err(Error::ZeroOutput);
    }
    if u128::from(req.max_slippage_bps) > BPS_DENOM {
        return Err(Error::InvalidRequest("max_slippage_bps above 10_000"));
    }
    mid.check()?;

    // The router fee comes out of the taker's output, so slippage is judged on what the
    // taker actually receives: floor(output * (10_000 - router_fee) / 10_000).
    let taker_out = if router_fee_bps == 0 {
        u128::from(q.output_amount)
    } else {
        u128::from(q.output_amount)
            .checked_mul(BPS_DENOM - u128::from(router_fee_bps))
            .ok_or(Error::Arithmetic)?
            / BPS_DENOM
    };

    // ideal = input * o / i (no fee). Compare cross-multiplied so nothing is rounded.
    let (o, i) = mid.ratio(q.direction);
    let ideal_scaled = u128::from(q.input_amount).checked_mul(o).ok_or(Error::Arithmetic)?;
    let out_scaled = taker_out
        .checked_mul(i)
        .and_then(|x| x.checked_mul(BPS_DENOM))
        .ok_or(Error::Arithmetic)?;
    // Slippage is all-in: output * i * 10_000 >= input * o * (10_000 - max_slippage).
    let keep_slip = BPS_DENOM - u128::from(req.max_slippage_bps);
    let floor_scaled = ideal_scaled.checked_mul(keep_slip).ok_or(Error::Arithmetic)?;
    if out_scaled < floor_scaled {
        return Err(Error::SlippageExceeded);
    }
    Ok(())
}

fn check_tier(q: &SignedQuote) -> Result<()> {
    match (q.tier, q.direction) {
        (Tier::Instant, Direction::SolToXmr) => {
            if q.required_xmr_confs != INSTANT_MAKER_CONFS {
                return Err(Error::TierInconsistent("Instant must carry 0 maker-side confs"));
            }
        }
        (Tier::Instant, Direction::XmrToSol) => {
            return Err(Error::TierInconsistent("Instant implies SolToXmr"));
        }
        (_, Direction::SolToXmr) => {
            return Err(Error::TierInconsistent("SolToXmr must be Instant"));
        }
        (Tier::FastTrack, Direction::XmrToSol) => {
            if !(FAST_CONFS_MIN..=FAST_CONFS_MAX).contains(&q.required_xmr_confs) {
                return Err(Error::TierInconsistent("FastTrack confs must be 1 or 2"));
            }
        }
        (Tier::WhaleStandard, Direction::XmrToSol) => {
            if q.required_xmr_confs != WHALE_CONFS {
                return Err(Error::TierInconsistent("WhaleStandard confs must be 10"));
            }
        }
    }
    Ok(())
}
