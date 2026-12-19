use crate::{Error, Result};

/// Domain tag prefixed to every signed quote body. Bump the version on any layout change.
pub const QUOTE_DOMAIN_TAG: &[u8] = b"xmr-sol-ptlc/rfq/quote/v1";
/// Domain tag for deriving `quote_id`.
pub const QUOTE_ID_DOMAIN_TAG: &[u8] = b"xmr-sol-ptlc/rfq/quote-id/v1";

/// Monero confirmations a FastTrack quote may require (inclusive range).
pub const FAST_CONFS_MIN: u8 = 1;
pub const FAST_CONFS_MAX: u8 = 2;
/// Monero confirmations required by WhaleStandard (the standard 10-block lock).
pub const WHALE_CONFS: u8 = 10;
/// Instant quotes carry 0: the maker's trigger is a FINALIZED Solana `init_escrow`,
/// not a Monero confirmation, so the maker locks XMR immediately.
pub const INSTANT_MAKER_CONFS: u8 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Direction {
    /// Taker sells SOL, receives XMR. Input is lamports, output piconero.
    SolToXmr,
    /// Taker sells XMR, receives SOL. Input is piconero, output lamports.
    XmrToSol,
}

impl Direction {
    pub(crate) fn to_byte(self) -> u8 {
        match self {
            Direction::SolToXmr => 0,
            Direction::XmrToSol => 1,
        }
    }
    pub(crate) fn from_byte(b: u8) -> Result<Self> {
        match b {
            0 => Ok(Direction::SolToXmr),
            1 => Ok(Direction::XmrToSol),
            _ => Err(Error::Decode("direction")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Tier {
    /// SOL -> XMR. Maker broadcasts the Monero lock as soon as the taker's Solana
    /// `init_escrow` is FINALIZED; no Monero confirmations gate the maker (confs = 0).
    Instant,
    /// XMR -> SOL at or below the maker's fast-fill cap; 1-2 Monero confs, priced with a
    /// reorg-risk premium on top of the base spread.
    FastTrack,
    /// XMR -> SOL above the cap (or by choice); full 10-conf Monero lock, base spread only.
    WhaleStandard,
}

impl Tier {
    pub(crate) fn to_byte(self) -> u8 {
        match self {
            Tier::Instant => 0,
            Tier::FastTrack => 1,
            Tier::WhaleStandard => 2,
        }
    }
    pub(crate) fn from_byte(b: u8) -> Result<Self> {
        match b {
            0 => Ok(Tier::Instant),
            1 => Ok(Tier::FastTrack),
            2 => Ok(Tier::WhaleStandard),
            _ => Err(Error::Decode("tier")),
        }
    }
}

/// Size of [`QuoteRequest::to_canonical_bytes`].
pub const REQUEST_CANONICAL_LEN: usize = 1 + 8 + 2 + 1 + 32;

/// What the router broadcasts to makers.
///
/// Privacy invariant: this struct deliberately carries NO Solana or Monero address (nor
/// any other identifier of the taker beyond a random `request_id`). Destination addresses
/// are exchanged peer-to-peer only after a maker is selected, so neither the router nor
/// losing makers ever learn them. Adding a field here breaks a compile-time test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuoteRequest {
    pub direction: Direction,
    /// Input amount in base units of the asset being sold (lamports or piconero).
    pub base_amount: u64,
    /// All-in tolerance (fees included) vs the reference mid.
    pub max_slippage_bps: u16,
    pub desired_tier: Option<Tier>,
    /// Random per-request nonce; quotes are bound to it by signature.
    pub request_id: [u8; 32],
}

impl QuoteRequest {
    /// Fixed-width little-endian encoding: direction | base_amount | slippage | tier | request_id.
    pub fn to_canonical_bytes(&self) -> [u8; REQUEST_CANONICAL_LEN] {
        let mut out = [0u8; REQUEST_CANONICAL_LEN];
        out[0] = self.direction.to_byte();
        out[1..9].copy_from_slice(&self.base_amount.to_le_bytes());
        out[9..11].copy_from_slice(&self.max_slippage_bps.to_le_bytes());
        out[11] = match self.desired_tier {
            None => 0xff,
            Some(t) => t.to_byte(),
        };
        out[12..44].copy_from_slice(&self.request_id);
        out
    }
}

/// Signed body length (excluding domain tag and signature).
pub(crate) const QUOTE_BODY_LEN: usize = 32 + 32 + 32 + 1 + 1 + 8 + 8 + 2 + 1 + 8;
/// Wire length: body followed by the 64-byte signature.
pub const QUOTE_WIRE_LEN: usize = QUOTE_BODY_LEN + 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedQuote {
    pub maker_pubkey: [u8; 32],
    pub quote_id: [u8; 32],
    pub request_id: [u8; 32],
    pub direction: Direction,
    pub tier: Tier,
    pub input_amount: u64,
    pub output_amount: u64,
    pub fee_bps: u16,
    pub required_xmr_confs: u8,
    pub expiry_unix_ms: u64,
    pub signature: [u8; 64],
}

impl SignedQuote {
    pub(crate) fn body_bytes(&self) -> [u8; QUOTE_BODY_LEN] {
        let mut b = [0u8; QUOTE_BODY_LEN];
        let mut w = Writer { buf: &mut b, pos: 0 };
        w.put(&self.maker_pubkey);
        w.put(&self.quote_id);
        w.put(&self.request_id);
        w.put(&[self.direction.to_byte(), self.tier.to_byte()]);
        w.put(&self.input_amount.to_le_bytes());
        w.put(&self.output_amount.to_le_bytes());
        w.put(&self.fee_bps.to_le_bytes());
        w.put(&[self.required_xmr_confs]);
        w.put(&self.expiry_unix_ms.to_le_bytes());
        debug_assert_eq!(w.pos, QUOTE_BODY_LEN);
        b
    }

    /// Exact bytes the maker signs: `QUOTE_DOMAIN_TAG || body`.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(QUOTE_DOMAIN_TAG.len() + QUOTE_BODY_LEN);
        v.extend_from_slice(QUOTE_DOMAIN_TAG);
        v.extend_from_slice(&self.body_bytes());
        v
    }

    /// Transport encoding: `body || signature`, fixed length [`QUOTE_WIRE_LEN`].
    pub fn to_wire_bytes(&self) -> [u8; QUOTE_WIRE_LEN] {
        let mut out = [0u8; QUOTE_WIRE_LEN];
        out[..QUOTE_BODY_LEN].copy_from_slice(&self.body_bytes());
        out[QUOTE_BODY_LEN..].copy_from_slice(&self.signature);
        out
    }

    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != QUOTE_WIRE_LEN {
            return Err(Error::Decode("length"));
        }
        let mut r = Reader { buf: bytes, pos: 0 };
        let maker_pubkey = r.arr::<32>();
        let quote_id = r.arr::<32>();
        let request_id = r.arr::<32>();
        let direction = Direction::from_byte(r.arr::<1>()[0])?;
        let tier = Tier::from_byte(r.arr::<1>()[0])?;
        let input_amount = u64::from_le_bytes(r.arr());
        let output_amount = u64::from_le_bytes(r.arr());
        let fee_bps = u16::from_le_bytes(r.arr());
        let required_xmr_confs = r.arr::<1>()[0];
        let expiry_unix_ms = u64::from_le_bytes(r.arr());
        let signature = r.arr::<64>();
        Ok(SignedQuote {
            maker_pubkey,
            quote_id,
            request_id,
            direction,
            tier,
            input_amount,
            output_amount,
            fee_bps,
            required_xmr_confs,
            expiry_unix_ms,
            signature,
        })
    }
}

struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}
impl Writer<'_> {
    fn put(&mut self, s: &[u8]) {
        self.buf[self.pos..self.pos + s.len()].copy_from_slice(s);
        self.pos += s.len();
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}
impl Reader<'_> {
    // Length is checked once up front, so slicing cannot go out of bounds.
    fn arr<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        a.copy_from_slice(&self.buf[self.pos..self.pos + N]);
        self.pos += N;
        a
    }
}
