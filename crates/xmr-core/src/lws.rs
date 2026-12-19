//! Light Wallet Server (MyMonero REST API) client surface.
//!
//! [`LwsClient`] is the abstraction the swap code uses. [`HttpLwsClient`] maps it onto any
//! [`HttpTransport`] (native HTTP, Tor, browser `fetch`), and [`LocalLwsStub`] is an in-memory
//! server that scans [`crate::l1`] outputs with the real view key, for tests and simulation.
//!
//! An LWS learns the private view key by design. Clients must still re-verify every returned
//! output with [`verify_unspent_outs`] rather than trust server-reported amounts.

use core::cell::RefCell;
use core::fmt;
use std::collections::BTreeMap;

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::l1::{scan_output, ScannedOutput, TxOutput};
use crate::monero::MoneroAddress;
use crate::scalar::canonical_nonzero;
use crate::{Error, Result};

// ---------------------------------------------------------------- config

/// LWS endpoint configuration. Deliberately a separate type from any Solana RPC config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LwsConfig {
    endpoint_url: String,
    tor_socks_proxy: Option<String>,
}

fn normalize_url(u: &str) -> String {
    let t = u.trim().trim_end_matches('/');
    match t.split_once("://") {
        Some((scheme, rest)) => {
            let (host, path) = rest.split_once('/').map_or((rest, ""), |(h, p)| (h, p));
            let mut out = format!("{}://{}", scheme.to_ascii_lowercase(), host.to_ascii_lowercase());
            if !path.is_empty() {
                out.push('/');
                out.push_str(path);
            }
            out
        }
        None => t.to_ascii_lowercase(),
    }
}

fn host_of(normalized: &str) -> &str {
    let rest = normalized.split_once("://").map_or(normalized, |(_, r)| r);
    let host_port = rest.split('/').next().unwrap_or("");
    let host_port = host_port.rsplit('@').next().unwrap_or(host_port);
    host_port.split(':').next().unwrap_or(host_port)
}

impl LwsConfig {
    /// Validates the endpoint and refuses one that coincides with any configured Solana RPC
    /// URL (same URL, or same host), so the Monero view key never reaches Solana infra.
    pub fn new(
        endpoint_url: &str,
        tor_socks_proxy: Option<String>,
        solana_rpc_urls: &[&str],
    ) -> Result<Self> {
        let ep = normalize_url(endpoint_url);
        if !(ep.starts_with("https://") || ep.starts_with("http://")) || host_of(&ep).is_empty() {
            return Err(Error::Lws("endpoint must be an http(s) URL".into()));
        }
        let host = host_of(&ep).to_string();
        for sol in solana_rpc_urls {
            let s = normalize_url(sol);
            if s == ep || host_of(&s) == host {
                return Err(Error::Lws("LWS endpoint must not share a host with Solana RPC".into()));
            }
        }
        if host.ends_with(".onion") && tor_socks_proxy.is_none() {
            return Err(Error::Lws(".onion endpoint requires a Tor SOCKS proxy".into()));
        }
        if ep.starts_with("http://") && !host.ends_with(".onion") && host != "localhost" && host != "127.0.0.1" {
            return Err(Error::Lws("plain http only allowed for .onion or localhost".into()));
        }
        Ok(Self { endpoint_url: ep, tor_socks_proxy })
    }

    pub fn endpoint_url(&self) -> &str {
        &self.endpoint_url
    }

    pub fn tor_socks_proxy(&self) -> Option<&str> {
        self.tor_socks_proxy.as_deref()
    }

    pub fn url_for(&self, path: &str) -> String {
        format!("{}/{}", self.endpoint_url, path.trim_start_matches('/'))
    }
}

// ---------------------------------------------------------------- API types

/// `POST /login`
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct LoginRequest {
    pub address: String,
    pub view_key: String,
    pub create_account: bool,
    pub generated_locally: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginResponse {
    pub new_address: bool,
    pub generated_locally: bool,
    pub start_height: u64,
}

/// `POST /get_address_info`
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AddressInfoRequest {
    pub address: String,
    pub view_key: String,
}

/// Amounts are decimal strings (atomic units), as in the MyMonero API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressInfoResponse {
    pub locked_funds: String,
    pub total_received: String,
    pub total_sent: String,
    pub scanned_height: u64,
    pub scanned_block_height: u64,
    pub start_height: u64,
    pub transaction_height: u64,
    pub blockchain_height: u64,
}

/// `POST /get_unspent_outs`
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct UnspentOutsRequest {
    pub address: String,
    pub view_key: String,
    pub amount: String,
    pub mixin: u32,
    pub use_dust: bool,
    pub dust_threshold: String,
}

macro_rules! redacted_debug {
    ($($t:ty),*) => {$(
        impl fmt::Debug for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($t))
                    .field("address", &self.address)
                    .field("view_key", &"<redacted>")
                    .finish_non_exhaustive()
            }
        }
    )*};
}
redacted_debug!(LoginRequest, AddressInfoRequest, UnspentOutsRequest);

/// One unspent output. `rct` is hex of `commitment(32) || encrypted_amount(8)`.
/// `view_tag` is one hex byte (as monerod prints it) and absent for pre-HF15 outputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnspentOutput {
    pub amount: String,
    pub public_key: String,
    pub index: u64,
    pub global_index: u64,
    pub rct: String,
    pub tx_hash: String,
    pub tx_pub_key: String,
    pub height: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view_tag: Option<String>,
}

impl UnspentOutput {
    fn hex32(s: &str) -> Result<[u8; 32]> {
        let v = hex::decode(s).map_err(|_| Error::Lws("bad hex".into()))?;
        v.try_into().map_err(|_| Error::Lws("bad key length".into()))
    }

    /// Rebuilds the on-chain output fields so they can be re-verified locally.
    pub fn to_tx_output(&self) -> Result<TxOutput> {
        let rct = hex::decode(&self.rct).map_err(|_| Error::Lws("bad rct hex".into()))?;
        if rct.len() != 40 {
            return Err(Error::Lws("bad rct length".into()));
        }
        let mut commitment = [0u8; 32];
        let mut amount_xor = [0u8; 8];
        commitment.copy_from_slice(&rct[..32]);
        amount_xor.copy_from_slice(&rct[32..]);
        let view_tag = match &self.view_tag {
            None => None,
            Some(t) => match hex::decode(t).map_err(|_| Error::Lws("bad view tag hex".into()))?.as_slice() {
                [b] => Some(*b),
                _ => return Err(Error::Lws("bad view tag length".into())),
            },
        };
        Ok(TxOutput {
            tx_pubkey: Self::hex32(&self.tx_pub_key)?,
            index: self.index,
            one_time_key: Self::hex32(&self.public_key)?,
            amount_xor,
            commitment,
            height: self.height,
            view_tag,
        })
    }

    fn from_scanned(s: &ScannedOutput, global_index: u64, tx_hash: &[u8; 32]) -> Self {
        let mut rct = s.output.commitment.to_vec();
        rct.extend_from_slice(&s.output.amount_xor);
        Self {
            amount: s.amount.to_string(),
            public_key: hex::encode(s.output.one_time_key),
            index: s.output.index,
            global_index,
            rct: hex::encode(rct),
            tx_hash: hex::encode(tx_hash),
            tx_pub_key: hex::encode(s.output.tx_pubkey),
            height: s.output.height,
            view_tag: s.output.view_tag.map(|t| hex::encode([t])),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnspentOutsResponse {
    pub amount: String,
    pub outputs: Vec<UnspentOutput>,
    pub per_byte_fee: u64,
    pub fee_mask: u64,
}

// ---------------------------------------------------------------- builders

/// Request builders. The view key is hex-encoded into a zeroizing request struct.
pub mod requests {
    use super::*;

    pub fn login(address: &MoneroAddress, view_secret: &Scalar, create_account: bool) -> LoginRequest {
        LoginRequest {
            address: address.to_base58(),
            view_key: hex::encode(view_secret.as_bytes()),
            create_account,
            generated_locally: true,
        }
    }

    pub fn address_info(address: &MoneroAddress, view_secret: &Scalar) -> AddressInfoRequest {
        AddressInfoRequest { address: address.to_base58(), view_key: hex::encode(view_secret.as_bytes()) }
    }

    pub fn unspent_outs(address: &MoneroAddress, view_secret: &Scalar, min_amount: u64, dust_threshold: u64) -> UnspentOutsRequest {
        UnspentOutsRequest {
            address: address.to_base58(),
            view_key: hex::encode(view_secret.as_bytes()),
            amount: min_amount.to_string(),
            mixin: 15,
            use_dust: false,
            dust_threshold: dust_threshold.to_string(),
        }
    }

    /// JSON body for an HTTP transport.
    pub fn to_json<T: Serialize>(req: &T) -> Result<Zeroizing<String>> {
        serde_json::to_string(req)
            .map(Zeroizing::new)
            .map_err(|e| Error::Lws(e.to_string()))
    }
}

// ---------------------------------------------------------------- client traits

/// Light Wallet Server operations used by the swap client.
pub trait LwsClient {
    fn login(&self, req: &LoginRequest) -> Result<LoginResponse>;
    fn get_address_info(&self, req: &AddressInfoRequest) -> Result<AddressInfoResponse>;
    fn get_unspent_outs(&self, req: &UnspentOutsRequest) -> Result<UnspentOutsResponse>;
}

/// Minimal HTTP abstraction (implement with ureq/reqwest natively, `fetch` in the browser).
pub trait HttpTransport {
    fn post_json(&self, url: &str, body: &str) -> Result<String>;
}

/// [`LwsClient`] over any [`HttpTransport`].
pub struct HttpLwsClient<T: HttpTransport> {
    pub config: LwsConfig,
    pub transport: T,
}

impl<T: HttpTransport> HttpLwsClient<T> {
    pub fn new(config: LwsConfig, transport: T) -> Self {
        Self { config, transport }
    }

    fn call<Q: Serialize, R: for<'de> Deserialize<'de>>(&self, path: &str, req: &Q) -> Result<R> {
        let body = requests::to_json(req)?;
        let resp = self.transport.post_json(&self.config.url_for(path), &body)?;
        serde_json::from_str(&resp).map_err(|e| Error::Lws(format!("bad response: {e}")))
    }
}

impl<T: HttpTransport> LwsClient for HttpLwsClient<T> {
    fn login(&self, req: &LoginRequest) -> Result<LoginResponse> {
        self.call("login", req)
    }
    fn get_address_info(&self, req: &AddressInfoRequest) -> Result<AddressInfoResponse> {
        self.call("get_address_info", req)
    }
    fn get_unspent_outs(&self, req: &UnspentOutsRequest) -> Result<UnspentOutsResponse> {
        self.call("get_unspent_outs", req)
    }
}

/// Client-side re-verification of LWS outputs with our own view key: ownership, exact
/// commitment, that the server-reported amount matches the decrypted one, and that no
/// one-time key is counted twice (a reused tx key yields duplicate, singly-spendable outputs).
///
/// This does NOT prove the outputs exist on-chain or their heights: the LWS holds the view
/// key and could fabricate outputs that pass these checks. Before Bob co-signs `lock_claim`
/// (approving the claim path), inclusion and confirmation depth must be checked against an
/// independent node or verified block headers; LWS answers are a convenience, not proof.
pub fn verify_unspent_outs(
    view_secret: &Scalar,
    spend_pub: &EdwardsPoint,
    resp: &UnspentOutsResponse,
) -> Result<Vec<ScannedOutput>> {
    let mut seen: Vec<[u8; 32]> = Vec::with_capacity(resp.outputs.len());
    resp.outputs
        .iter()
        .map(|o| {
            let scanned = scan_output(view_secret, spend_pub, &o.to_tx_output()?)?;
            if o.amount != scanned.amount.to_string() {
                return Err(Error::Lws("server amount disagrees with commitment".into()));
            }
            if seen.contains(&scanned.output.one_time_key) {
                return Err(Error::Lws("duplicate one-time key".into()));
            }
            seen.push(scanned.output.one_time_key);
            Ok(scanned)
        })
        .collect()
}

// ---------------------------------------------------------------- local stub

/// (verified output, global index, tx hash)
type Found = (ScannedOutput, u64, [u8; 32]);

struct Account {
    start_height: u64,
}

/// In-memory LWS that scans its chain of [`TxOutput`]s with the caller's real view key.
#[derive(Default)]
pub struct LocalLwsStub {
    chain: RefCell<Vec<(TxOutput, [u8; 32])>>,
    tip_height: RefCell<u64>,
    accounts: RefCell<BTreeMap<String, Account>>,
}

impl LocalLwsStub {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a mined output (and advances the tip to at least its height).
    pub fn push_output(&self, out: TxOutput, tx_hash: [u8; 32]) {
        let mut tip = self.tip_height.borrow_mut();
        *tip = (*tip).max(out.height);
        self.chain.borrow_mut().push((out, tx_hash));
    }

    pub fn set_tip_height(&self, h: u64) {
        *self.tip_height.borrow_mut() = h;
    }

    pub fn tip_height(&self) -> u64 {
        *self.tip_height.borrow()
    }

    fn auth(address: &str, view_key: &str) -> Result<(EdwardsPoint, Zeroizing<Scalar>)> {
        let addr = MoneroAddress::from_base58(address)?;
        let raw = Zeroizing::new(hex::decode(view_key).map_err(|_| Error::Lws("bad view key".into()))?);
        let bytes: [u8; 32] = raw.as_slice().try_into().map_err(|_| Error::Lws("bad view key".into()))?;
        let v = Zeroizing::new(canonical_nonzero(&bytes).ok_or(Error::InvalidScalar)?);
        if EdwardsPoint::mul_base(&v) != addr.view_point()? {
            return Err(Error::Lws("view key does not match address".into()));
        }
        Ok((addr.spend_point()?, v))
    }

    fn scan(&self, address: &str, view_key: &str) -> Result<(Vec<Found>, u64)> {
        let start = self
            .accounts
            .borrow()
            .get(address)
            .map(|a| a.start_height)
            .ok_or_else(|| Error::Lws("account not logged in".into()))?;
        let (spend, v) = Self::auth(address, view_key)?;
        let mut found = Vec::new();
        for (gi, (out, txh)) in self.chain.borrow().iter().enumerate() {
            if out.height < start {
                continue;
            }
            // Outputs that are not ours, or malformed, are skipped: one bad
            // output on the chain must not break every account's scan.
            if let Ok(s) = scan_output(&v, &spend, out) {
                found.push((s, gi as u64, *txh));
            }
        }
        Ok((found, start))
    }
}

impl LwsClient for LocalLwsStub {
    fn login(&self, req: &LoginRequest) -> Result<LoginResponse> {
        Self::auth(&req.address, &req.view_key)?;
        let mut accts = self.accounts.borrow_mut();
        if let Some(a) = accts.get(&req.address) {
            return Ok(LoginResponse { new_address: false, generated_locally: req.generated_locally, start_height: a.start_height });
        }
        if !req.create_account {
            return Err(Error::Lws("account does not exist".into()));
        }
        // Fresh swap addresses can only receive funds after creation; scan from genesis anyway.
        accts.insert(req.address.clone(), Account { start_height: 0 });
        Ok(LoginResponse { new_address: true, generated_locally: req.generated_locally, start_height: 0 })
    }

    fn get_address_info(&self, req: &AddressInfoRequest) -> Result<AddressInfoResponse> {
        let (found, start) = self.scan(&req.address, &req.view_key)?;
        let tip = self.tip_height();
        let total: u128 = found.iter().map(|(s, _, _)| u128::from(s.amount)).sum();
        let locked: u128 = found
            .iter()
            .filter(|(s, _, _)| !crate::l1::Confirmations::default().is_final(tip, s.output.height))
            .map(|(s, _, _)| u128::from(s.amount))
            .sum();
        Ok(AddressInfoResponse {
            locked_funds: locked.to_string(),
            total_received: total.to_string(),
            total_sent: "0".into(),
            scanned_height: tip,
            scanned_block_height: tip,
            start_height: start,
            transaction_height: tip,
            blockchain_height: tip + 1,
        })
    }

    fn get_unspent_outs(&self, req: &UnspentOutsRequest) -> Result<UnspentOutsResponse> {
        let min: u64 = req.amount.parse().map_err(|_| Error::Lws("bad amount".into()))?;
        let dust: u64 = req.dust_threshold.parse().map_err(|_| Error::Lws("bad dust threshold".into()))?;
        let (found, _) = self.scan(&req.address, &req.view_key)?;
        let outputs: Vec<UnspentOutput> = found
            .iter()
            .filter(|(s, _, _)| req.use_dust || s.amount >= dust)
            .map(|(s, gi, txh)| UnspentOutput::from_scanned(s, *gi, txh))
            .collect();
        let total: u128 = outputs.iter().map(|o| o.amount.parse::<u128>().unwrap_or(0)).sum();
        if total < u128::from(min) {
            return Err(Error::Lws("insufficient unspent outputs".into()));
        }
        Ok(UnspentOutsResponse { amount: total.to_string(), outputs, per_byte_fee: 20_000, fee_mask: 10_000 })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l1::create_output;
    use crate::monero::{MoneroKeys, Network};
    use crate::scalar::random_nonzero_scalar;
    use rand_core::OsRng;

    struct Loopback<'a>(&'a LocalLwsStub, RefCell<Vec<String>>);

    impl HttpTransport for Loopback<'_> {
        fn post_json(&self, url: &str, body: &str) -> Result<String> {
            self.1.borrow_mut().push(url.to_string());
            let path = url.rsplit('/').next().unwrap_or("");
            let parse = |e: serde_json::Error| Error::Transport(e.to_string());
            let out = match path {
                "login" => serde_json::to_string(&self.0.login(&serde_json::from_str(body).map_err(parse)?)?),
                "get_address_info" => serde_json::to_string(&self.0.get_address_info(&serde_json::from_str(body).map_err(parse)?)?),
                "get_unspent_outs" => serde_json::to_string(&self.0.get_unspent_outs(&serde_json::from_str(body).map_err(parse)?)?),
                _ => return Err(Error::Transport("404".into())),
            };
            out.map_err(parse)
        }
    }

    fn chain_with(keys: &MoneroKeys, amounts: &[u64]) -> LocalLwsStub {
        let stub = LocalLwsStub::new();
        let other = MoneroKeys::from_seed(&[3u8; 32]);
        for (i, amt) in amounts.iter().enumerate() {
            let r = random_nonzero_scalar(&mut OsRng);
            stub.push_output(create_output(&r, &keys.spend_pub(), &keys.view_pub(), 0, *amt, 100 + i as u64), [i as u8; 32]);
            // noise output for someone else in the same tx
            stub.push_output(create_output(&r, &other.spend_pub(), &other.view_pub(), 1, 777, 100 + i as u64), [i as u8; 32]);
        }
        stub
    }

    #[test]
    fn config_refuses_solana_rpc_endpoint() {
        let sol = ["https://api.mainnet-beta.solana.com", "https://my-rpc.example.com/abc"];
        assert!(LwsConfig::new("https://api.mainnet-beta.solana.com/", None, &sol).is_err());
        assert!(LwsConfig::new("HTTPS://API.MAINNET-BETA.SOLANA.COM", None, &sol).is_err());
        assert!(LwsConfig::new("https://my-rpc.example.com/lws", None, &sol).is_err());
        assert!(LwsConfig::new("ftp://lws.example.org", None, &sol).is_err());
        assert!(LwsConfig::new("http://lws.example.org", None, &sol).is_err());
        assert!(LwsConfig::new("http://abcdef.onion", None, &sol).is_err());
        let ok = LwsConfig::new("http://abcdef.onion/", Some("socks5h://127.0.0.1:9050".into()), &sol).unwrap();
        assert_eq!(ok.url_for("/login"), "http://abcdef.onion/login");
        let ok = LwsConfig::new("https://lws.example.org/", None, &sol).unwrap();
        assert_eq!(ok.endpoint_url(), "https://lws.example.org");
    }

    #[test]
    fn stub_scans_with_real_view_key() {
        let keys = MoneroKeys::from_seed(&[1u8; 32]);
        let addr = keys.address(Network::Stagenet);
        let stub = chain_with(&keys, &[1_000_000, 2_500_000]);
        stub.set_tip_height(105);

        assert!(stub.get_address_info(&requests::address_info(&addr, &keys.view)).is_err(), "must login first");
        let login = stub.login(&requests::login(&addr, &keys.view, true)).unwrap();
        assert!(login.new_address);

        let info = stub.get_address_info(&requests::address_info(&addr, &keys.view)).unwrap();
        assert_eq!(info.total_received, "3500000");
        assert_eq!(info.locked_funds, "3500000");

        let resp = stub.get_unspent_outs(&requests::unspent_outs(&addr, &keys.view, 0, 0)).unwrap();
        assert_eq!(resp.outputs.len(), 2);
        let verified = verify_unspent_outs(&keys.view, &keys.spend_pub(), &resp).unwrap();
        assert_eq!(verified.iter().map(|s| s.amount).sum::<u64>(), 3_500_000);
        verified[0].one_time_spend_key(&keys.spend).unwrap();

        // wrong view key is refused by the server
        let wrong = random_nonzero_scalar(&mut OsRng);
        assert!(stub.get_unspent_outs(&requests::unspent_outs(&addr, &wrong, 0, 0)).is_err());
        assert!(stub.get_unspent_outs(&requests::unspent_outs(&addr, &keys.view, 10_000_000, 0)).is_err());
    }

    #[test]
    fn client_detects_lying_server() {
        let keys = MoneroKeys::from_seed(&[1u8; 32]);
        let addr = keys.address(Network::Mainnet);
        let stub = chain_with(&keys, &[1_000]);
        stub.login(&requests::login(&addr, &keys.view, true)).unwrap();
        let mut resp = stub.get_unspent_outs(&requests::unspent_outs(&addr, &keys.view, 0, 0)).unwrap();
        resp.outputs[0].amount = "1000000".into();
        assert!(verify_unspent_outs(&keys.view, &keys.spend_pub(), &resp).is_err());
        let mut resp2 = resp.clone();
        resp2.outputs[0].amount = "1000".into();
        let mut rct = hex::decode(&resp2.outputs[0].rct).unwrap();
        rct[33] ^= 1;
        resp2.outputs[0].rct = hex::encode(rct);
        assert!(verify_unspent_outs(&keys.view, &keys.spend_pub(), &resp2).is_err());
    }

    #[test]
    fn view_tag_roundtrips_and_is_checked() {
        let keys = MoneroKeys::from_seed(&[4u8; 32]);
        let addr = keys.address(Network::Mainnet);
        let stub = chain_with(&keys, &[9_000]);
        stub.login(&requests::login(&addr, &keys.view, true)).unwrap();
        let resp = stub.get_unspent_outs(&requests::unspent_outs(&addr, &keys.view, 0, 0)).unwrap();
        let tag = resp.outputs[0].view_tag.clone().expect("tagged");
        assert_eq!(tag.len(), 2);
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains(&format!("\"view_tag\":\"{tag}\"")));
        // server omitting the tag (legacy output form) still verifies fully
        let mut untagged = resp.clone();
        untagged.outputs[0].view_tag = None;
        assert!(!serde_json::to_string(&untagged).unwrap().contains("view_tag"));
        assert_eq!(verify_unspent_outs(&keys.view, &keys.spend_pub(), &untagged).unwrap().len(), 1);
        // a wrong or malformed tag is rejected
        let mut bad = resp.clone();
        let flipped = hex::decode(&tag).unwrap()[0] ^ 0x80;
        bad.outputs[0].view_tag = Some(hex::encode([flipped]));
        assert_eq!(verify_unspent_outs(&keys.view, &keys.spend_pub(), &bad).map(|_| ()), Err(Error::NotOurOutput));
        bad.outputs[0].view_tag = Some("0102".into());
        assert!(verify_unspent_outs(&keys.view, &keys.spend_pub(), &bad).is_err());
    }

    #[test]
    fn duplicate_one_time_keys_are_rejected() {
        let keys = MoneroKeys::from_seed(&[2u8; 32]);
        let addr = keys.address(Network::Mainnet);
        let stub = chain_with(&keys, &[5_000]);
        stub.login(&requests::login(&addr, &keys.view, true)).unwrap();
        let mut resp = stub.get_unspent_outs(&requests::unspent_outs(&addr, &keys.view, 0, 0)).unwrap();
        assert_eq!(verify_unspent_outs(&keys.view, &keys.spend_pub(), &resp).unwrap().len(), 1);
        let dup = resp.outputs[0].clone();
        resp.outputs.push(dup);
        assert!(verify_unspent_outs(&keys.view, &keys.spend_pub(), &resp).is_err());
    }

    #[test]
    fn http_client_over_loopback_transport() {
        let keys = MoneroKeys::from_seed(&[5u8; 32]);
        let addr = keys.address(Network::Mainnet);
        let stub = chain_with(&keys, &[42, 43]);
        let cfg = LwsConfig::new("https://lws.example.org", None, &["https://rpc.solana.example"]).unwrap();
        let client = HttpLwsClient::new(cfg, Loopback(&stub, RefCell::new(Vec::new())));
        client.login(&requests::login(&addr, &keys.view, true)).unwrap();
        let resp = client.get_unspent_outs(&requests::unspent_outs(&addr, &keys.view, 0, 0)).unwrap();
        let verified = verify_unspent_outs(&keys.view, &keys.spend_pub(), &resp).unwrap();
        assert_eq!(verified.iter().map(|s| s.amount).collect::<Vec<_>>(), vec![42, 43]);
        let info = client.get_address_info(&requests::address_info(&addr, &keys.view)).unwrap();
        assert_eq!(info.total_received, "85");
        assert_eq!(
            client.transport.1.borrow().as_slice(),
            ["https://lws.example.org/login", "https://lws.example.org/get_unspent_outs", "https://lws.example.org/get_address_info"]
        );
        let dbg = format!("{:?}", requests::login(&addr, &keys.view, true));
        assert!(!dbg.contains(&hex::encode(keys.view.as_bytes())));
    }
}
