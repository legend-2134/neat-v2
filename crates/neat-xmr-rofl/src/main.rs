//! `neat-xmr-rofl` CLI daemon for Neat v3.2 Post-Quantum Native Monero (XMR) TDX Enclave.
//! Derives independent domain-separated KMS keys (`neat-xmr-pq-v3`, `neat-xmr-sol-v3`) strictly
//! from Oasis ROFL `/run/rofl-appd.sock` in production (hard-refusing dev mock seeds if the
//! production socket exists — fixes Neon C1 / Claude C1).

use clap::Parser;
use neat_xmr_rofl::http::{
    build_xmr_relay_router, EnclaveSolSeed, HashedIpRateLimiter, XmrRelayState, DEFAULT_XMR_POW_BITS,
};
use neat_xmr_rofl::pq_crypto::HybridPqKeypair;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use zeroize::Zeroize;

const DEFAULT_APPD_SOCKET: &str = "/run/rofl-appd.sock";
const KEY_ID_XMR_PQ_SEED: &str = "neat-xmr-pq-v3";
const KEY_ID_XMR_SOL_SEED: &str = "neat-xmr-sol-v3";

#[derive(Debug, Parser)]
#[command(
    name = "neat-xmr-rofl",
    version,
    about = "Neat v3.2 Post-Quantum Native Monero (XMR) Oasis ROFL TDX Enclave Supervisor"
)]
struct Cli {
    #[arg(long, default_value = "127.0.0.1:8081")]
    http_bind: String,

    #[arg(long, default_value = DEFAULT_APPD_SOCKET)]
    appd_socket: PathBuf,

    #[arg(long, default_value_t = DEFAULT_XMR_POW_BITS)]
    pow_difficulty_bits: u32,

    #[arg(long, default_value = "http://127.0.0.1:12700")]
    basicswap_url: String,

    /// Local dev mock mode ONLY (hard-rejected if `/run/rofl-appd.sock` exists).
    #[arg(long)]
    local_dev_mock: bool,
}

#[derive(Serialize)]
struct AppdKeyGenReq<'a> {
    key_id: &'a str,
    kind: &'a str,
}

#[derive(Deserialize)]
struct AppdKeyGenResp {
    key: String,
}

async fn fetch_appd_kms_key_32(sock: &Path, key_id: &str) -> Result<[u8; 32], &'static str> {
    let body = serde_json::to_vec(&AppdKeyGenReq {
        key_id,
        kind: "raw-256",
    })
    .map_err(|_| "appd_encode_err")?;
    let mut stream = UnixStream::connect(sock)
        .await
        .map_err(|_| "appd_connect_err")?;
    let req = format!(
        "POST /rofl/v1/keys/generate HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|_| "appd_write_err")?;
    stream.write_all(&body).await.map_err(|_| "appd_write_err")?;
    stream.flush().await.map_err(|_| "appd_flush_err")?;

    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .await
        .map_err(|_| "appd_read_err")?;
    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("appd_http_malformed")?;
    let header_str = String::from_utf8_lossy(&resp[..split]);
    let status = header_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status) {
        return Err("appd_http_error");
    }
    let parsed: AppdKeyGenResp =
        serde_json::from_slice(&resp[split + 4..]).map_err(|_| "appd_json_err")?;
    let mut raw = hex::decode(parsed.key.strip_prefix("0x").unwrap_or(&parsed.key))
        .map_err(|_| "appd_hex_err")?;
    if raw.len() != 32 {
        raw.zeroize();
        return Err("appd_key_len_err");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    raw.zeroize();
    Ok(out)
}

/// Strict loopback URL validation blocking `http://127.0.0.1:@evil.com/` userinfo SSRF (Neon M4 / Claude M10).
fn is_strict_loopback_http_url(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("http://") else {
        return false;
    };
    if rest.contains('@') {
        return false;
    }
    let authority = rest.split('/').next().unwrap_or("");
    let (host, port_str) = match authority.split_once(':') {
        Some((h, p)) => (h, p),
        None => return false,
    };
    (host == "127.0.0.1" || host == "localhost") && port_str.parse::<u16>().is_ok()
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    if !is_strict_loopback_http_url(&cli.basicswap_url) {
        eprintln!("neat-xmr-rofl: basicswap_url must be strict http://127.0.0.1:<port>");
        return ExitCode::FAILURE;
    }

    let socket_present = cli.appd_socket.exists();
    if cli.local_dev_mock && socket_present {
        eprintln!("neat-xmr-rofl: REFUSING --local-dev-mock while production rofl-appd socket exists");
        return ExitCode::FAILURE;
    }

    let (mut pq_seed, mut sol_seed) = if cli.local_dev_mock {
        let mut p = [0u8; 32];
        p.copy_from_slice(&Sha256::digest(b"neat-xmr-local-dev-pq-seed"));
        let mut s = [0u8; 32];
        s.copy_from_slice(&Sha256::digest(b"neat-xmr-local-dev-sol-seed"));
        (p, s)
    } else {
        if !socket_present {
            eprintln!("neat-xmr-rofl: missing rofl-appd socket (fail closed)");
            return ExitCode::FAILURE;
        }
        let Ok(p) = fetch_appd_kms_key_32(&cli.appd_socket, KEY_ID_XMR_PQ_SEED).await else {
            eprintln!("neat-xmr-rofl: failed to derive PQ KMS seed from rofl-appd");
            return ExitCode::FAILURE;
        };
        let Ok(s) = fetch_appd_kms_key_32(&cli.appd_socket, KEY_ID_XMR_SOL_SEED).await else {
            eprintln!("neat-xmr-rofl: failed to derive SOL KMS seed from rofl-appd");
            return ExitCode::FAILURE;
        };
        (p, s)
    };

    let Ok(pq_kp) = HybridPqKeypair::from_kms_seed(&pq_seed) else {
        pq_seed.zeroize();
        sol_seed.zeroize();
        return ExitCode::FAILURE;
    };
    pq_seed.zeroize();

    let sol_seed_arc = Arc::new(EnclaveSolSeed::new(sol_seed));
    sol_seed.zeroize();

    // Non-blocking loopback probe with 2s timeout (never blocks Tokio executor — Neon M4)
    let bs_url = format!("{}/json/state", cli.basicswap_url.trim_end_matches('/'));
    let _ = tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout(std::time::Duration::from_secs(2))
            .build();
        let _ = agent.get(&bs_url).call();
    })
    .await;

    let state = XmrRelayState {
        pq_keypair: Arc::new(pq_kp),
        enclave_sol_seed: sol_seed_arc,
        pow_difficulty_bits: cli.pow_difficulty_bits,
        rate_limiter: Arc::new(Mutex::new(HashedIpRateLimiter::new(5, 60))),
        pending_jobs: Arc::new(Mutex::new(HashMap::new())),
    };

    let router = build_xmr_relay_router(state);
    let Ok(listener) = tokio::net::TcpListener::bind(&cli.http_bind).await else {
        return ExitCode::FAILURE;
    };
    if axum::serve(listener, router).await.is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
