//! THORNode REST client over a [`Transport`], with base-URL fallback and a 1 req/s limiter
//! on `/thorchain/quote/swap`. Pure path builders live in [`paths`] and JSON parsers in
//! [`parse`] so a wasm/JS layer can do its own `fetch` and reuse them.

use serde::de::DeserializeOwned;

use crate::address::XmrAddressPolicy;
use crate::error::{Error, Result};
use crate::quote::QuoteSwapParams;
use crate::transport::{Clock, HttpResponse, RateLimiter, Transport};
use crate::types::*;

pub const MAINNET_LIQUIFY: &str = "https://gateway.liquify.com/chain/thorchain_api";
pub const MAINNET_COSMOS_DIRECTORY: &str = "https://rest.cosmos.directory/thorchain";
pub const STAGENET_NINEREALMS: &str = "https://stagenet-thornode.ninerealms.com";
/// THORChain's approximate block time (`common.THORChain.ApproximateBlockMilliseconds`).
pub const THORCHAIN_BLOCK_SECS: u64 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThorNetwork {
    Mainnet,
    Stagenet,
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub network: ThorNetwork,
    /// Tried in order; the next one is used on transport errors, 429 and 5xx.
    pub base_urls: Vec<String>,
    pub quote_min_interval_ms: u64,
    pub xmr_policy: XmrAddressPolicy,
}

impl ClientConfig {
    pub fn mainnet() -> Self {
        Self {
            network: ThorNetwork::Mainnet,
            base_urls: vec![MAINNET_LIQUIFY.into(), MAINNET_COSMOS_DIRECTORY.into()],
            quote_min_interval_ms: 1_000,
            xmr_policy: XmrAddressPolicy::default(),
        }
    }

    pub fn stagenet() -> Self {
        Self {
            network: ThorNetwork::Stagenet,
            base_urls: vec![STAGENET_NINEREALMS.into()],
            quote_min_interval_ms: 1_000,
            xmr_policy: XmrAddressPolicy::default(),
        }
    }

    pub fn with_base_urls(mut self, urls: Vec<String>) -> Self {
        self.base_urls = urls;
        self
    }
}

/// Endpoint paths (relative to a base URL), as in openapi/openapi.yaml.
pub mod paths {
    use super::*;
    use crate::quote::url_encode;

    pub fn pools() -> String {
        "/thorchain/pools".into()
    }
    pub fn pool(asset: &str) -> String {
        format!("/thorchain/pool/{}", url_encode(asset))
    }
    pub fn inbound_addresses() -> String {
        "/thorchain/inbound_addresses".into()
    }
    pub fn lastblock() -> String {
        "/thorchain/lastblock".into()
    }
    pub fn mimir_key(key: &str) -> String {
        format!("/thorchain/mimir/key/{}", url_encode(key))
    }
    pub fn constants() -> String {
        "/thorchain/constants".into()
    }
    pub fn quote_swap(p: &QuoteSwapParams) -> String {
        format!("/thorchain/quote/swap?{}", p.to_query())
    }
    pub fn reference_memo(asset: &str, reference: &str) -> String {
        format!("/thorchain/memo/{}/{}", url_encode(asset), url_encode(reference))
    }
    pub fn reference_memo_by_hash(hash: &str) -> String {
        format!("/thorchain/memo/{}", url_encode(hash))
    }
    pub fn reference_memo_check(asset: &str, amount_1e8: u64) -> String {
        format!("/thorchain/memo/check/{}/{amount_1e8}", url_encode(asset))
    }
}

/// JSON parsers for each endpoint's success body.
pub mod parse {
    use super::*;

    pub fn json<T: DeserializeOwned>(body: &[u8]) -> Result<T> {
        serde_json::from_slice(body).map_err(|e| Error::Decode(e.to_string()))
    }
    pub fn pools(body: &[u8]) -> Result<Vec<Pool>> {
        json(body)
    }
    pub fn inbound_addresses(body: &[u8]) -> Result<Vec<InboundAddress>> {
        json(body)
    }
    pub fn quote_swap(body: &[u8]) -> Result<QuoteSwapResponse> {
        json(body)
    }
    pub fn reference_memo(body: &[u8]) -> Result<ReferenceMemoResponse> {
        json(body)
    }
    pub fn reference_memo_check(body: &[u8]) -> Result<ReferenceMemoPreflightResponse> {
        json(body)
    }
    /// Extracts THORNode's `message` from an error body, falling back to the raw text.
    pub fn error_message(body: &[u8]) -> String {
        serde_json::from_slice::<ThorNodeErrorBody>(body)
            .ok()
            .filter(|e| !e.message.is_empty())
            .map(|e| e.message)
            .unwrap_or_else(|| String::from_utf8_lossy(body).chars().take(500).collect())
    }
}

/// Effective memoless parameters (mimir overrides constants when >= 0, as
/// `GetConfigInt64Ref` does).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemolessConfig {
    pub ttl_blocks: i64,
    pub ref_count: i64,
    pub max_use: i64,
    pub halted: bool,
}

pub struct ThorClient<T: Transport, C: Clock> {
    cfg: ClientConfig,
    transport: T,
    clock: C,
    quote_limiter: RateLimiter,
}

impl<T: Transport, C: Clock> ThorClient<T, C> {
    pub fn new(cfg: ClientConfig, transport: T, clock: C) -> Self {
        let quote_limiter = RateLimiter::new(cfg.quote_min_interval_ms);
        Self { cfg, transport, clock, quote_limiter }
    }

    pub fn config(&self) -> &ClientConfig {
        &self.cfg
    }
    pub fn transport(&self) -> &T {
        &self.transport
    }
    pub fn clock(&self) -> &C {
        &self.clock
    }

    /// GET with fallback. 4xx (other than 429) is returned immediately: another node
    /// would give the same answer.
    pub fn get_raw(&self, path: &str) -> Result<HttpResponse> {
        if self.cfg.base_urls.is_empty() {
            return Err(Error::param("no base URLs configured"));
        }
        let mut errs = Vec::new();
        for base in &self.cfg.base_urls {
            let url = format!("{}{}", base.trim_end_matches('/'), path);
            match self.transport.get(&url) {
                Ok(r) if (200..300).contains(&r.status) => return Ok(r),
                Ok(r) if r.status == 429 || r.status >= 500 => {
                    errs.push(format!("{url}: HTTP {} {}", r.status, parse::error_message(&r.body)));
                }
                Ok(r) => return Err(Error::Http { status: r.status, url, message: parse::error_message(&r.body) }),
                Err(e) => errs.push(format!("{url}: {e}")),
            }
        }
        Err(Error::AllEndpointsFailed(errs.join("; ")))
    }

    pub fn get_json<D: DeserializeOwned>(&self, path: &str) -> Result<D> {
        parse::json(&self.get_raw(path)?.body)
    }

    pub fn pools(&self) -> Result<Vec<Pool>> {
        self.get_json(&paths::pools())
    }

    pub fn pool(&self, asset: &str) -> Result<Pool> {
        self.get_json(&paths::pool(asset))
    }

    /// `None` if the asset has no pool (404 or not listed).
    pub fn find_pool(&self, asset: &str) -> Result<Option<Pool>> {
        Ok(self.pools()?.into_iter().find(|p| p.asset.eq_ignore_ascii_case(asset)))
    }

    pub fn inbound_addresses(&self) -> Result<Vec<InboundAddress>> {
        self.get_json(&paths::inbound_addresses())
    }

    /// ALWAYS refetches (vault addresses rotate on churn; never cache). Errors when the
    /// chain is absent, halted, trading-paused, new-swaps-paused or has no address.
    pub fn fresh_inbound(&self, chain: &str) -> Result<InboundAddress> {
        let list = self.inbound_addresses()?;
        select_inbound(&list, chain)
    }

    /// Rate-limited (<= 1/s) and validated client-side before the request is made.
    pub fn quote_swap(&self, p: &QuoteSwapParams) -> Result<QuoteSwapResponse> {
        p.validate(&self.cfg.xmr_policy)?;
        self.quote_limiter.acquire(&self.clock);
        self.get_json(&paths::quote_swap(p))
    }

    pub fn reference_memo(&self, asset: &str, reference: &str) -> Result<ReferenceMemoResponse> {
        self.get_json(&paths::reference_memo(asset, reference))
    }

    pub fn reference_memo_by_hash(&self, hash: &str) -> Result<ReferenceMemoResponse> {
        self.get_json(&paths::reference_memo_by_hash(hash))
    }

    pub fn reference_memo_check(&self, asset: &str, amount_1e8: u64) -> Result<ReferenceMemoPreflightResponse> {
        self.get_json(&paths::reference_memo_check(asset, amount_1e8))
    }

    /// `-1` when the key is unset (upstream behaviour).
    pub fn mimir_key(&self, key: &str) -> Result<i64> {
        self.get_json(&paths::mimir_key(key))
    }

    pub fn constants(&self) -> Result<ConstantsResponse> {
        self.get_json(&paths::constants())
    }

    pub fn lastblock(&self) -> Result<Vec<LastBlock>> {
        self.get_json(&paths::lastblock())
    }

    /// Current THORChain height (max `thorchain` across lastblock entries).
    pub fn thorchain_height(&self) -> Result<i64> {
        self.lastblock()?
            .iter()
            .map(|b| b.thorchain)
            .max()
            .ok_or_else(|| Error::Decode("empty lastblock response".into()))
    }

    pub fn memoless_config(&self) -> Result<MemolessConfig> {
        let consts = self.constants()?;
        let eff = |key: &str| -> Result<i64> {
            let m = self.mimir_key(key)?;
            if m >= 0 {
                return Ok(m);
            }
            consts
                .int_64_values
                .get(key)
                .copied()
                .ok_or_else(|| Error::Decode(format!("constant {key} missing")))
        };
        Ok(MemolessConfig {
            ttl_blocks: eff("MemolessTxnTTL")?,
            ref_count: eff("MemolessTxnRefCount")?,
            max_use: eff("MemolessTxnMaxUse")?,
            halted: self.mimir_key("HaltMemoless")? > 0,
        })
    }
}

/// Picks `chain` from an inbound_addresses list and applies the swap-availability rules.
pub fn select_inbound(list: &[InboundAddress], chain: &str) -> Result<InboundAddress> {
    let ia = list
        .iter()
        .find(|i| i.chain.eq_ignore_ascii_case(chain))
        .ok_or_else(|| Error::ChainNotFound(chain.to_string()))?;
    if let Some(reason) = ia.swap_unavailable_reason() {
        return Err(Error::ChainUnavailable { chain: chain.to_string(), reason });
    }
    Ok(ia.clone())
}
