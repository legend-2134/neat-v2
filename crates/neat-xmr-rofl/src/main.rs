//! `neat-xmr-rofl` CLI daemon for Neat v3.3 Post-Quantum Native Monero (XMR) TDX Enclave.
//! Derives independent domain-separated KMS keys (`neat-xmr-pq-v3`, `neat-xmr-sol-v3`,
//! `neat-xmr-read-auth-v3`, `neat-xmr-cursor-v3`) strictly from Oasis ROFL `/run/rofl-appd.sock`
//! in production (hard-refusing `--local-dev-mock` if the production socket exists), registers
//! `setEnclaveConfig(authHash, pqPubkeyCommitment)` on `NeatXmrJobQueue.sol`, runs the crash-safe
//! persisted-cursor background worker loop, and serves the zero-PII HTTPS relay.

use clap::Parser;
use neat_xmr_rofl::appd::{XmrAppdClient, DEFAULT_APPD_SOCKET};
use neat_xmr_rofl::churn_policy::{JobMoneroIsolationGuard, MultiGatewayBroadcastRotator};
use neat_xmr_rofl::drivers::{
    LiveBasicSwapDriver, LiveSapphireQueueDriver, LiveSolanaExecutionDriver, SealedCursorStore,
};
use neat_xmr_rofl::http::{
    build_xmr_relay_router, EnclaveSolSeed, HashedIpRateLimiter, XmrRelayState, DEFAULT_XMR_POW_BITS,
};
use neat_xmr_rofl::pq_crypto::HybridPqKeypair;
use neat_xmr_rofl::worker::{
    advance_xmr_job_step, CoarseFinalizeBatcher, JobStepCursor, JobStepOutcome, WorkerExecContext,
};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroize;

const KEY_ID_XMR_PQ_SEED: &str = "neat-xmr-pq-v3";
const KEY_ID_XMR_SOL_SEED: &str = "neat-xmr-sol-v3";
const KEY_ID_XMR_READ_AUTH: &str = "neat-xmr-read-auth-v3";
const KEY_ID_XMR_CURSOR_KEY: &str = "neat-xmr-cursor-v3";

#[derive(Debug, Parser)]
#[command(
    name = "neat-xmr-rofl",
    version,
    about = "Neat v3.3 Post-Quantum Native Monero (XMR) Oasis ROFL TDX Enclave Supervisor"
)]
struct Cli {
    #[arg(long, env = "HTTP_BIND", default_value = "0.0.0.0:8080")]
    http_bind: String,

    #[arg(long, env = "ROFL_APPD_SOCKET", default_value = DEFAULT_APPD_SOCKET)]
    appd_socket: PathBuf,

    #[arg(long, env = "POW_DIFFICULTY_BITS", default_value_t = DEFAULT_XMR_POW_BITS)]
    pow_difficulty_bits: u32,

    #[arg(long, env = "BASICSWAP_URL", default_value = "http://127.0.0.1:12700")]
    basicswap_url: String,

    #[arg(
        long,
        env = "SAPPHIRE_RPC_URL",
        default_value = "https://sapphire.oasis.io,https://1rpc.io/oasis/sapphire"
    )]
    sapphire_rpc_url: String,

    #[arg(long, env = "SAPPHIRE_XMR_JOB_QUEUE", default_value = "")]
    sapphire_job_queue: String,

    #[arg(
        long,
        env = "SOLANA_RPC_URL",
        default_value = "https://solana-rpc.publicnode.com,https://api.mainnet-beta.solana.com"
    )]
    solana_rpc_url: String,

    #[arg(
        long,
        env = "MONERO_RPC_URLS",
        default_value = "https://node.sethforprivacy.com:443,https://xmr-node.cakewallet.com:18081,https://nodes.hashvault.pro:18081,https://node.moneroworld.com:18089"
    )]
    monero_rpc_urls: String,

    #[arg(long, env = "STATE_DIR", default_value = "/tmp/neat-xmr-state")]
    state_dir: PathBuf,

    #[arg(long, env = "POLL_INTERVAL_SECS", default_value_t = 15)]
    poll_interval_secs: u64,

    /// Local dev mock mode ONLY (hard-rejected if `/run/rofl-appd.sock` exists).
    #[arg(long)]
    local_dev_mock: bool,
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

/// Strict loopback URL validation blocking `http://127.0.0.1:@evil.com/` userinfo SSRF.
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
        eprintln!(
            "neat-xmr-rofl: REFUSING --local-dev-mock while production rofl-appd socket exists"
        );
        return ExitCode::FAILURE;
    }
    if !cli.local_dev_mock && !socket_present {
        eprintln!("neat-xmr-rofl: missing rofl-appd socket (fail closed)");
        return ExitCode::FAILURE;
    }

    let appd = if cli.local_dev_mock {
        XmrAppdClient::local_dev_mock()
    } else {
        XmrAppdClient::unix(&cli.appd_socket)
    };

    let Ok(mut pq_seed) = appd.fetch_kms_key_32(KEY_ID_XMR_PQ_SEED) else {
        eprintln!("neat-xmr-rofl: failed to derive PQ KMS seed from rofl-appd");
        return ExitCode::FAILURE;
    };
    let Ok(mut sol_seed) = appd.fetch_kms_key_32(KEY_ID_XMR_SOL_SEED) else {
        pq_seed.zeroize();
        eprintln!("neat-xmr-rofl: failed to derive SOL KMS seed from rofl-appd");
        return ExitCode::FAILURE;
    };
    let Ok(mut read_auth_token) = appd.fetch_kms_key_32(KEY_ID_XMR_READ_AUTH) else {
        pq_seed.zeroize();
        sol_seed.zeroize();
        return ExitCode::FAILURE;
    };
    let Ok(mut cursor_key) = appd.fetch_kms_key_32(KEY_ID_XMR_CURSOR_KEY) else {
        pq_seed.zeroize();
        sol_seed.zeroize();
        read_auth_token.zeroize();
        return ExitCode::FAILURE;
    };

    let Ok(pq_kp) = HybridPqKeypair::from_kms_seed(&pq_seed) else {
        pq_seed.zeroize();
        sol_seed.zeroize();
        read_auth_token.zeroize();
        cursor_key.zeroize();
        return ExitCode::FAILURE;
    };
    pq_seed.zeroize();

    let pq_kp_arc = Arc::new(pq_kp);
    let sol_seed_arc = Arc::new(EnclaveSolSeed::new(sol_seed));
    sol_seed.zeroize();

    let sapphire_rpcs = split_csv(&cli.sapphire_rpc_url);
    let solana_rpcs = split_csv(&cli.solana_rpc_url);
    let monero_rpcs = split_csv(&cli.monero_rpc_urls);

    let sapphire_driver = if !cli.sapphire_job_queue.trim().is_empty() {
        match LiveSapphireQueueDriver::new(
            appd.clone(),
            sapphire_rpcs,
            cli.sapphire_job_queue.trim(),
            read_auth_token,
        ) {
            Ok(drv) => Some(Arc::new(drv)),
            Err(e) => {
                eprintln!("neat-xmr-rofl: invalid SAPPHIRE_XMR_JOB_QUEUE ({e})");
                read_auth_token.zeroize();
                cursor_key.zeroize();
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };
    read_auth_token.zeroize();

    // Publish ROFL on-chain metadata & bind `setEnclaveConfig(authHash, pqPubkeyCommitment)` on boot.
    let pq_commitment = pq_kp_arc.pq_pubkey_commitment();
    let mut meta = BTreeMap::new();
    meta.insert(
        "neat_xmr_x25519_pubkey".to_string(),
        format!("0x{}", hex::encode(pq_kp_arc.public_key.x25519_public_key)),
    );
    meta.insert(
        "neat_xmr_pq_commitment".to_string(),
        format!("0x{}", hex::encode(pq_commitment)),
    );
    if let Some(ref s) = sapphire_driver {
        meta.insert("neat_xmr_job_queue".to_string(), s.contract_hex().to_string());
    }
    let _ = appd.publish_metadata(&meta);

    if let Some(ref s) = sapphire_driver {
        if !cli.local_dev_mock {
            if let Err(e) = s.ensure_enclave_config(&pq_commitment) {
                eprintln!("neat-xmr-rofl: warning — setEnclaveConfig deferred ({e})");
            }
        }
    }

    let cursor_store = match SealedCursorStore::new(&cli.state_dir, cursor_key) {
        Ok(st) => Arc::new(st),
        Err(e) => {
            eprintln!("neat-xmr-rofl: failed to initialize sealed cursor store ({e})");
            cursor_key.zeroize();
            return ExitCode::FAILURE;
        }
    };
    cursor_key.zeroize();

    let initial_cursors = cursor_store.load().unwrap_or_default();
    let job_cursors = Arc::new(Mutex::new(initial_cursors));
    let basicswap_ready = Arc::new(AtomicBool::new(false));

    // Spawn background supervisor loop: polls BasicSwap health + Sapphire pending jobs and advances
    // every job by one crash-safe persisted-cursor FSM transition per cycle.
    {
        let pq_for_bg = Arc::clone(&pq_kp_arc);
        let sol_seed_for_bg = Arc::clone(&sol_seed_arc);
        let cursors_for_bg = Arc::clone(&job_cursors);
        let store_for_bg = Arc::clone(&cursor_store);
        let sapphire_for_bg = sapphire_driver.clone();
        let bs_ready_for_bg = Arc::clone(&basicswap_ready);
        let bs_url_for_bg = cli.basicswap_url.clone();
        let poll_secs = cli.poll_interval_secs.max(5);
        let local_mock = cli.local_dev_mock;

        tokio::spawn(async move {
            let mut isolation = JobMoneroIsolationGuard::default();
            let mut gateways = MultiGatewayBroadcastRotator::new(monero_rpcs.clone())
                .unwrap_or_else(|_| {
                    MultiGatewayBroadcastRotator::new(vec![
                        "https://node.sethforprivacy.com:443".to_string(),
                        "https://xmr-node.cakewallet.com:18081".to_string(),
                        "https://nodes.hashvault.pro:18081".to_string(),
                        "https://node.moneroworld.com:18089".to_string(),
                    ])
                    .expect("static gateway list")
                });
            let mut finalizer = CoarseFinalizeBatcher::default();
            let mut config_synced = local_mock;

            loop {
                let bs_probe_url = bs_url_for_bg.clone();
                let monero_probe = monero_rpcs.clone();
                let ready = tokio::task::spawn_blocking(move || {
                    LiveBasicSwapDriver::new(bs_probe_url, monero_probe).probe_ready()
                })
                .await
                .unwrap_or(false);
                bs_ready_for_bg.store(ready, Ordering::Relaxed);

                if let Some(sapphire_arc) = sapphire_for_bg.clone() {
                    if !config_synced {
                        let s_cfg = Arc::clone(&sapphire_arc);
                        let comm = pq_for_bg.pq_pubkey_commitment();
                        if tokio::task::spawn_blocking(move || s_cfg.ensure_enclave_config(&comm))
                            .await
                            .ok()
                            .and_then(Result::ok)
                            .is_some()
                        {
                            config_synced = true;
                        }
                    }

                    let s_poll = Arc::clone(&sapphire_arc);
                    let fetched = tokio::task::spawn_blocking(move || {
                        let now = s_poll.latest_sapphire_timestamp();
                        let jobs = s_poll.fetch_pending_jobs(0, 64).unwrap_or_default();
                        (now, jobs)
                    })
                    .await;

                    if let Ok((sapphire_now, jobs)) = fetched {
                        let mut sapphire_mut = (*sapphire_arc).clone();
                        let fallback_refund = sol_seed_for_bg
                            .derive_job_key(&[0x55u8; 32])
                            .map(|k| k.address_base58())
                            .unwrap_or_default();
                        let mut sol_drv = LiveSolanaExecutionDriver::new(
                            solana_rpcs.clone(),
                            bs_url_for_bg.clone(),
                            fallback_refund,
                        );
                        let mut bs_drv =
                            LiveBasicSwapDriver::new(bs_url_for_bg.clone(), monero_rpcs.clone());

                        let exec_ctx = WorkerExecContext {
                            pq_keypair: &pq_for_bg,
                            enclave_sol_seed: sol_seed_for_bg.seed_bytes(),
                            sapphire_now_unix: sapphire_now,
                            mode_b_bucket_k: 0,
                            lease_duration_secs: 1800,
                            expected_min_lock_confs: 2,
                        };

                        let mut dirty = false;
                        for job in jobs {
                            let cur = cursors_for_bg
                                .lock()
                                .ok()
                                .and_then(|m| m.get(&job.job_id).cloned())
                                .unwrap_or(JobStepCursor::AwaitingDeposit);
                            if let Ok(JobStepOutcome::Progressed { next_cursor }) =
                                advance_xmr_job_step(
                                    &exec_ctx,
                                    job.job_id,
                                    job.lease_epoch,
                                    &job.encrypted_payload,
                                    &cur,
                                    &mut sapphire_mut,
                                    &mut sol_drv,
                                    &mut bs_drv,
                                    &mut isolation,
                                    &mut gateways,
                                    &mut finalizer,
                                )
                            {
                                if let Ok(mut m) = cursors_for_bg.lock() {
                                    m.insert(job.job_id, next_cursor);
                                    dirty = true;
                                }
                            }
                        }
                        let _ = finalizer.maybe_flush(&mut sapphire_mut, sapphire_now);
                        if dirty {
                            if let Ok(snapshot) = cursors_for_bg.lock().map(|m| m.clone()) {
                                let _ = store_for_bg.save(&snapshot);
                            }
                        }
                    }
                }

                tokio::time::sleep(Duration::from_secs(poll_secs)).await;
            }
        });
    }

    let state = XmrRelayState {
        pq_keypair: pq_kp_arc,
        enclave_sol_seed: sol_seed_arc,
        pow_difficulty_bits: cli.pow_difficulty_bits,
        rate_limiter: Arc::new(Mutex::new(HashedIpRateLimiter::new(5, 60))),
        pending_jobs: Arc::new(Mutex::new(HashMap::new())),
        job_cursors,
        sapphire: sapphire_driver,
        basicswap_ready,
        mode_b_enabled: false,
        quantum_shield_enabled: false,
    };

    let router = build_xmr_relay_router(state);
    let Ok(listener) = tokio::net::TcpListener::bind(&cli.http_bind).await else {
        eprintln!("neat-xmr-rofl: failed to bind {}", cli.http_bind);
        return ExitCode::FAILURE;
    };
    if axum::serve(listener, router).await.is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
