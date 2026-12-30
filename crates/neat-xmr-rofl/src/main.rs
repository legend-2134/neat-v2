//! `neat-xmr-rofl` (`v3.4`) CLI daemon for Neat Post-Quantum Native Monero (XMR) TDX Enclave.
//! Hardened against ALL Claude Code & Gemini Neon v3.3 live-stack red-team findings:
//!   - Refuses to start in production without `SAPPHIRE_XMR_JOB_QUEUE` or `pow_difficulty_bits >= 16`.
//!   - Fails closed if persisted `cursors.sealed` or `ledger.sealed` exists and fails AEAD decryption.
//!   - Runs the entire supervisor worker loop on a dedicated `std::thread::spawn` (zero blocking I/O
//!     on Tokio async executor threads).
//!   - Paginates `getPendingJobHeaders` across the full queue + expires unfunded 2h-old jobs +
//!     proactively renews leases within 450s of expiry + persists `PendingFinalize` with `fsync`
//!     immediately after EVERY single job transition (`Progressed` OR `ReadyToFinalize` — kills
//!     60x repeat withdrawal!) and rebuilds `CoarseFinalizeBatcher` from disk on boot!

use clap::Parser;
use neat_xmr_rofl::appd::{XmrAppdClient, DEFAULT_APPD_SOCKET};
use neat_xmr_rofl::churn_policy::{JobMoneroIsolationGuard, MultiGatewayBroadcastRotator};
use neat_xmr_rofl::drivers::{
    LiveBasicSwapDriver, LiveSapphireQueueDriver, LiveSolanaExecutionDriver, SealedBridgeLedger,
    SealedCursorStore,
};
use neat_xmr_rofl::http::{
    build_xmr_relay_router, EnclaveSolSeed, HashedIpRateLimiter, XmrRelayState,
    DEFAULT_XMR_POW_BITS, MIN_PROD_XMR_POW_BITS,
};
use neat_xmr_rofl::pq_crypto::{open_hybrid_pq_bytes, HybridPqKeypair, PqEnvelopeContext};
use neat_xmr_rofl::sapphire_queue::{
    XMR_FINALIZE_EPOCH_SECS, XMR_STATUS_ABORTED_TO_ORIGIN, XMR_STATUS_COMPLETED, XMR_STATUS_NONE,
    XMR_UNFUNDED_TTL_SECS,
};
use neat_xmr_rofl::sol_splitter::{SOLANA_BASE_TX_FEE_LAMPORTS, SOLANA_RENT_EXEMPT_MIN_LAMPORTS};
use neat_xmr_rofl::wal::XmrJobPayload;
use neat_xmr_rofl::worker::{
    advance_xmr_job_step, CoarseFinalizeBatcher, JobStepCursor, JobStepOutcome,
    SapphireQueueDriver, SolanaExecutionDriver, WorkerExecContext,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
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
const KEY_ID_XMR_LEDGER_KEY: &str = "neat-xmr-ledger-v3";

#[derive(Debug, Parser)]
#[command(
    name = "neat-xmr-rofl",
    version,
    about = "Neat v3.4 Post-Quantum Native Monero (XMR) Oasis ROFL TDX Enclave Supervisor"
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

    #[arg(long, env = "BASICSWAP_DB_PATH", default_value = "/coindata/db.sqlite")]
    basicswap_db_path: PathBuf,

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
        default_value = "https://xmr-node.cakewallet.com:18081,https://monero.stackwallet.com:18081,https://node2.monerodevs.org:18089,https://node.monerodevs.org:18089,https://node.sethforprivacy.com:443"
    )]
    monero_rpc_urls: String,

    #[arg(long, env = "STATE_DIR", default_value = "/data")]
    state_dir: PathBuf,

    #[arg(long, env = "POLL_INTERVAL_SECS", default_value_t = 15)]
    poll_interval_secs: u64,

    /// Optional comma-separated sanctioned Solana addresses (blocks & refunds flagged deposits).
    #[arg(long, env = "SANCTIONED_SOL_ADDRS", default_value = "")]
    sanctioned_sol_addrs: String,

    /// Local dev mock mode ONLY (hard-rejected if `/run/rofl-appd.sock` exists).
    #[arg(long)]
    local_dev_mock: bool,
}

fn cursor_diag_tag(cur: &JobStepCursor) -> &'static str {
    match cur {
        JobStepCursor::AwaitingDeposit => "await",
        JobStepCursor::LeaseClaimed { .. } => "lease",
        JobStepCursor::SplitBroadcast { .. } => "split",
        JobStepCursor::WalCheckpointed { .. } => "wal",
        JobStepCursor::LockABroadcast { .. } => "lock_a",
        JobStepCursor::ModeBChurning { .. }
        | JobStepCursor::ModeBExitWalCheckpointed { .. }
        | JobStepCursor::ModeBExitSwapped { .. }
        | JobStepCursor::ModeBResidualHandled { .. } => "mode_b",
        JobStepCursor::PendingFinalize { .. } => "finalize",
    }
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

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
    if !cli.local_dev_mock {
        if !socket_present {
            eprintln!("neat-xmr-rofl: missing rofl-appd socket (fail closed)");
            return ExitCode::FAILURE;
        }
        // Fail closed in production without Sapphire queue or adequate PoW (fixes H10 & L-3)
        if cli.sapphire_job_queue.trim().is_empty() {
            eprintln!("neat-xmr-rofl: missing SAPPHIRE_XMR_JOB_QUEUE in production (fail closed)");
            return ExitCode::FAILURE;
        }
        if cli.pow_difficulty_bits < MIN_PROD_XMR_POW_BITS {
            eprintln!(
                "neat-xmr-rofl: POW_DIFFICULTY_BITS must be >= {MIN_PROD_XMR_POW_BITS} in production"
            );
            return ExitCode::FAILURE;
        }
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
    let Ok(mut ledger_key) = appd.fetch_kms_key_32(KEY_ID_XMR_LEDGER_KEY) else {
        pq_seed.zeroize();
        sol_seed.zeroize();
        read_auth_token.zeroize();
        cursor_key.zeroize();
        return ExitCode::FAILURE;
    };

    let Ok(pq_kp) = HybridPqKeypair::from_kms_seed(&pq_seed) else {
        pq_seed.zeroize();
        sol_seed.zeroize();
        read_auth_token.zeroize();
        cursor_key.zeroize();
        ledger_key.zeroize();
        return ExitCode::FAILURE;
    };
    pq_seed.zeroize();

    let pq_kp_arc = Arc::new(pq_kp);
    let sol_seed_arc = Arc::new(EnclaveSolSeed::new(sol_seed));
    sol_seed.zeroize();

    let sapphire_rpcs = split_csv(&cli.sapphire_rpc_url);
    let solana_rpcs = split_csv(&cli.solana_rpc_url);
    let monero_rpcs = split_csv(&cli.monero_rpc_urls);
    let sanctioned_addrs: HashSet<String> = split_csv(&cli.sanctioned_sol_addrs).into_iter().collect();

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
                ledger_key.zeroize();
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };
    read_auth_token.zeroize();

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

    // Fail closed if existing cursors.sealed or ledger.sealed fails AEAD decryption (fixes H4/M-2!)
    let cursor_store = match SealedCursorStore::new(&cli.state_dir, cursor_key) {
        Ok(st) => Arc::new(st),
        Err(e) => {
            eprintln!("neat-xmr-rofl: failed to initialize sealed cursor store ({e})");
            cursor_key.zeroize();
            ledger_key.zeroize();
            return ExitCode::FAILURE;
        }
    };
    cursor_key.zeroize();

    let initial_cursors = match cursor_store.load() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("neat-xmr-rofl: REFUSING boot on corrupted sealed cursor store ({e})");
            ledger_key.zeroize();
            return ExitCode::FAILURE;
        }
    };

    let bridge_ledger = match SealedBridgeLedger::open(&cli.state_dir, ledger_key) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("neat-xmr-rofl: REFUSING boot on corrupted sealed bridge ledger ({e})");
            ledger_key.zeroize();
            return ExitCode::FAILURE;
        }
    };
    ledger_key.zeroize();

    // Rebuild CoarseFinalizeBatcher from persisted PendingFinalize cursors on boot (fixes C-3!)
    let mut initial_finalizer = CoarseFinalizeBatcher::default();
    for (&jid, cur) in &initial_cursors {
        if let JobStepCursor::PendingFinalize {
            lease_epoch,
            final_status,
            completed_epoch,
        } = *cur
        {
            initial_finalizer.push_with_epoch(jid, lease_epoch, final_status, completed_epoch);
        }
    }

    let job_cursors = Arc::new(Mutex::new(initial_cursors));
    let basicswap_ready = Arc::new(AtomicBool::new(false));
    let basicswap_diag = Arc::new(Mutex::new("starting".to_string()));
    let last_worker_code = Arc::new(Mutex::new("idle".to_string()));

    // Dedicated OS supervisor thread so blocking RPC/SQLite/confirmation waits NEVER stall Tokio (fixes H-6/M4!)
    {
        let pq_for_bg = Arc::clone(&pq_kp_arc);
        let sol_seed_for_bg = Arc::clone(&sol_seed_arc);
        let cursors_for_bg = Arc::clone(&job_cursors);
        let store_for_bg = Arc::clone(&cursor_store);
        let ledger_for_bg = bridge_ledger.clone();
        let sapphire_for_bg = sapphire_driver.clone();
        let bs_ready_for_bg = Arc::clone(&basicswap_ready);
        let bs_diag_for_bg = Arc::clone(&basicswap_diag);
        let worker_code_for_bg = Arc::clone(&last_worker_code);
        let bs_url_for_bg = cli.basicswap_url.clone();
        let bs_db_for_bg = cli.basicswap_db_path.clone();
        let poll_secs = cli.poll_interval_secs.max(5);
        let local_mock = cli.local_dev_mock;

        std::thread::spawn(move || {
            let mut isolation = JobMoneroIsolationGuard::default();
            let mut gateways = MultiGatewayBroadcastRotator::new(monero_rpcs.clone())
                .unwrap_or_else(|_| {
                    MultiGatewayBroadcastRotator::new(vec![
                        "https://xmr-node.cakewallet.com:18081".to_string(),
                        "https://monero.stackwallet.com:18081".to_string(),
                        "https://node2.monerodevs.org:18089".to_string(),
                        "https://node.monerodevs.org:18089".to_string(),
                    ])
                    .expect("static gateway list")
                });
            let mut finalizer = initial_finalizer;
            let mut config_synced = local_mock;
            let mut payload_cache: HashMap<[u8; 32], Vec<u8>> = HashMap::new();

            loop {
                let probe_bs = LiveBasicSwapDriver::new(
                    bs_url_for_bg.clone(),
                    bs_db_for_bg.clone(),
                    monero_rpcs.clone(),
                    ledger_for_bg.clone(),
                    0,
                );
                let (ready, diag_s) = probe_bs.probe_ready_diag();
                bs_ready_for_bg.store(ready, Ordering::Relaxed);
                if let Ok(mut d) = bs_diag_for_bg.lock() {
                    *d = diag_s;
                }

                if let Some(ref sapphire_arc) = sapphire_for_bg {
                    if !config_synced
                        && sapphire_arc
                            .ensure_enclave_config(&pq_for_bg.pq_pubkey_commitment())
                            .is_ok()
                    {
                        config_synced = true;
                    }

                    let sapphire_now = sapphire_arc.latest_sapphire_timestamp();
                    let mut sapphire_mut = (**sapphire_arc).clone();

                    match sapphire_arc.fetch_all_pending_headers() {
                        Ok(headers) => {
                            let active_ids: HashSet<[u8; 32]> =
                                headers.iter().map(|h| h.job_id).collect();
                            // Prune ONLY jobs confirmed terminal on Sapphire (prevents swap-and-pop pagination wipe — HIGH-4 / H3!)
                            payload_cache.retain(|id, _| active_ids.contains(id));
                            let candidate_prune: Vec<[u8; 32]> = cursors_for_bg
                                .lock()
                                .map(|g| {
                                    g.keys()
                                        .copied()
                                        .filter(|id| !active_ids.contains(id))
                                        .collect()
                                })
                                .unwrap_or_default();
                            if !candidate_prune.is_empty() {
                                let mut confirmed_terminal = Vec::new();
                                for id in candidate_prune {
                                    if let Ok(info) = sapphire_arc.get_job_status_info(&id) {
                                        if matches!(
                                            info.status,
                                            XMR_STATUS_NONE
                                                | XMR_STATUS_COMPLETED
                                                | XMR_STATUS_ABORTED_TO_ORIGIN
                                        ) {
                                            confirmed_terminal.push(id);
                                        }
                                    }
                                }
                                if !confirmed_terminal.is_empty() {
                                    if let Ok(mut guard) = cursors_for_bg.lock() {
                                        for id in &confirmed_terminal {
                                            guard.remove(id);
                                            let _ = ledger_for_bg.remove(id);
                                        }
                                        if let Err(e) = store_for_bg.save(&guard) {
                                            eprintln!("neat-xmr-rofl: FATAL cursor store save error ({e})");
                                            std::process::exit(1);
                                        }
                                    }
                                }
                            }

                            let min_refund_lamports = SOLANA_RENT_EXEMPT_MIN_LAMPORTS
                                .saturating_add(SOLANA_BASE_TX_FEE_LAMPORTS);

                            let mut tick_codes: Vec<String> = Vec::new();

                            for hdr in headers {
                                let mut cur = cursors_for_bg
                                    .lock()
                                    .ok()
                                    .and_then(|m| m.get(&hdr.job_id).cloned())
                                    .unwrap_or(JobStepCursor::AwaitingDeposit);

                                // Expire abandoned unfunded OR unrefundable-dust (< min_refund) jobs after 2h TTL
                                // (kills CRITICAL-7 / Claude H6 $60 permanent 500-slot queue bricking!)
                                if hdr.lease_epoch == 0
                                    && matches!(cur, JobStepCursor::AwaitingDeposit)
                                    && hdr.created_at > 0
                                    && sapphire_now >= hdr.created_at.saturating_add(XMR_UNFUNDED_TTL_SECS)
                                {
                                    if let Ok(ik) = sol_seed_for_bg.derive_job_key(&hdr.job_id) {
                                        let mut chk_sol = LiveSolanaExecutionDriver::new(
                                            solana_rpcs.clone(),
                                            bs_url_for_bg.clone(),
                                            hdr.job_id,
                                            String::new(),
                                            String::new(),
                                            sapphire_now,
                                            ledger_for_bg.clone(),
                                            sanctioned_addrs.clone(),
                                        );
                                        if matches!(
                                            chk_sol.observed_balance(&ik.address_base58()),
                                            Ok(b) if b < min_refund_lamports
                                        ) {
                                            let _ = sapphire_arc.expire_unfunded_job(&hdr.job_id);
                                            let _ = ledger_for_bg.remove(&hdr.job_id);
                                            continue;
                                        }
                                    }
                                }

                                // Lease management for ALL active AND PendingFinalize cursors (fixes CRITICAL-6 #3 / H2 / M5!):
                                // 1) Proactively renew unexpired leases within 600s of expiry (including PendingFinalize!)
                                // 2) If a locally-tracked in-flight job's lease lapsed (>30m downtime), recover via claimLease!
                                if hdr.lease_epoch > 0 {
                                    if hdr.lease_expires_at > sapphire_now {
                                        if sapphire_now.saturating_add(600) >= hdr.lease_expires_at {
                                            let _ = sapphire_mut.renew_lease(&hdr.job_id, hdr.lease_epoch, 1800);
                                        }
                                    } else if !matches!(cur, JobStepCursor::AwaitingDeposit) {
                                        if let Ok(new_epoch) =
                                            sapphire_mut.claim_lease(&hdr.job_id, hdr.lease_epoch, 1800)
                                        {
                                            cur = cur.with_updated_lease_epoch(new_epoch);
                                            if let Ok(mut m) = cursors_for_bg.lock() {
                                                m.insert(hdr.job_id, cur.clone());
                                                if let Err(e) = store_for_bg.save(&m) {
                                                    eprintln!("neat-xmr-rofl: FATAL cursor store save error ({e})");
                                                    std::process::exit(1);
                                                }
                                            }
                                            if let JobStepCursor::PendingFinalize {
                                                lease_epoch,
                                                final_status,
                                                completed_epoch,
                                            } = cur
                                            {
                                                finalizer.push_with_epoch(
                                                    hdr.job_id,
                                                    lease_epoch,
                                                    final_status,
                                                    completed_epoch,
                                                );
                                            }
                                        }
                                    }
                                }

                                let payload = if let Some(p) = payload_cache.get(&hdr.job_id) {
                                    p.clone()
                                } else {
                                    match sapphire_arc.fetch_job_payload(&hdr.job_id) {
                                        Ok(p) if !p.is_empty() => {
                                            payload_cache.insert(hdr.job_id, p.clone());
                                            p
                                        }
                                        Ok(_) => {
                                            tick_codes.push(format!("{}:payload_empty", cursor_diag_tag(&cur)));
                                            continue;
                                        }
                                        Err(e) => {
                                            tick_codes.push(format!("{}:payload_err:{e}", cursor_diag_tag(&cur)));
                                            continue;
                                        }
                                    }
                                };

                                // Extract user's hidden destination XMR addr in RAM for Mode A direct redeem
                                let dest_xmr_addr = open_hybrid_pq_bytes(
                                    &pq_for_bg,
                                    &hdr.job_id,
                                    &payload,
                                    PqEnvelopeContext::Job,
                                )
                                .ok()
                                .and_then(|pt| serde_json::from_slice::<XmrJobPayload>(&pt).ok())
                                .and_then(|j| j.dest_xmr_address.clone())
                                .unwrap_or_default();

                                let refund_addr = sol_seed_for_bg
                                    .derive_leg1_refund_key(&hdr.job_id)
                                    .map(|k| k.address_base58())
                                    .unwrap_or_default();

                                let mut sol_drv = LiveSolanaExecutionDriver::new(
                                    solana_rpcs.clone(),
                                    bs_url_for_bg.clone(),
                                    hdr.job_id,
                                    refund_addr,
                                    dest_xmr_addr,
                                    sapphire_now,
                                    ledger_for_bg.clone(),
                                    sanctioned_addrs.clone(),
                                );
                                let mut bs_drv = LiveBasicSwapDriver::new(
                                    bs_url_for_bg.clone(),
                                    bs_db_for_bg.clone(),
                                    monero_rpcs.clone(),
                                    ledger_for_bg.clone(),
                                    sapphire_now,
                                );

                                let exec_ctx = WorkerExecContext {
                                    pq_keypair: &pq_for_bg,
                                    enclave_sol_seed: sol_seed_for_bg.seed_bytes(),
                                    sapphire_now_unix: sapphire_now,
                                    mode_b_bucket_k: 0,
                                    lease_duration_secs: 1800,
                                    expected_min_lock_confs: 2,
                                };

                                let cur_tag = cursor_diag_tag(&cur);
                                // Persist immediately after EVERY single Progressed OR ReadyToFinalize (fixes C1/C-3/H4!)
                                match advance_xmr_job_step(
                                    &exec_ctx,
                                    hdr.job_id,
                                    hdr.lease_epoch,
                                    &payload,
                                    &cur,
                                    &mut sapphire_mut,
                                    &mut sol_drv,
                                    &mut bs_drv,
                                    &mut isolation,
                                    &mut gateways,
                                    &mut finalizer,
                                ) {
                                    Ok(JobStepOutcome::Progressed { next_cursor }) => {
                                        let next_tag = cursor_diag_tag(&next_cursor);
                                        tick_codes.push(format!("{cur_tag}->{next_tag}"));
                                        if let Ok(mut m) = cursors_for_bg.lock() {
                                            m.insert(hdr.job_id, next_cursor);
                                            if let Err(e) = store_for_bg.save(&m) {
                                                eprintln!("neat-xmr-rofl: FATAL cursor store save error ({e})");
                                                std::process::exit(1);
                                            }
                                        }
                                    }
                                    Ok(JobStepOutcome::ReadyToFinalize {
                                        lease_epoch,
                                        final_status,
                                        ..
                                    }) => {
                                        tick_codes.push(format!("{cur_tag}->finalize({final_status})"));
                                        if !matches!(cur, JobStepCursor::PendingFinalize { .. }) {
                                            let pf = JobStepCursor::PendingFinalize {
                                                lease_epoch,
                                                final_status,
                                                completed_epoch: sapphire_now
                                                    / XMR_FINALIZE_EPOCH_SECS,
                                            };
                                            if let Ok(mut m) = cursors_for_bg.lock() {
                                                m.insert(hdr.job_id, pf);
                                                if let Err(e) = store_for_bg.save(&m) {
                                                    eprintln!("neat-xmr-rofl: FATAL cursor store save error ({e})");
                                                    std::process::exit(1);
                                                }
                                            }
                                        }
                                    }
                                    Ok(_) => {
                                        tick_codes.push(format!("{cur_tag}:wait"));
                                    }
                                    Err(e) => {
                                        tick_codes.push(format!("{cur_tag}:err:{e}"));
                                    }
                                }
                            }
                            if let Ok(mut c) = worker_code_for_bg.lock() {
                                *c = if tick_codes.is_empty() {
                                    "headers=0".to_string()
                                } else {
                                    let joined = tick_codes.join(",");
                                    joined.chars().take(160).collect()
                                };
                            }
                        }
                        Err(e) => {
                            if let Ok(mut c) = worker_code_for_bg.lock() {
                                *c = format!("headers_err:{e}");
                            }
                            eprintln!("neat-xmr-rofl: fetch_all_pending_headers error ({e})");
                        }
                    }

                    let _ = finalizer.maybe_flush(&mut sapphire_mut, sapphire_now);
                }

                std::thread::sleep(Duration::from_secs(poll_secs));
            }
        });
    }

    let state = XmrRelayState {
        pq_keypair: pq_kp_arc,
        enclave_sol_seed: sol_seed_arc,
        pow_difficulty_bits: cli.pow_difficulty_bits,
        // Generous post-PoW aggregate bucket so single-IP Oasis TLS proxy never DoS's valid users (HIGH-2)
        rate_limiter: Arc::new(Mutex::new(HashedIpRateLimiter::new(60, 1))),
        inflight_submits: Arc::new(Mutex::new(HashMap::new())),
        job_cursors,
        sapphire: sapphire_driver,
        status_semaphore: Arc::new(tokio::sync::Semaphore::new(16)),
        basicswap_ready,
        basicswap_diag,
        last_worker_code,
        require_basicswap_ready: !cli.local_dev_mock,
        mode_b_enabled: false,
        quantum_shield_enabled: false,
    };

    let router = build_xmr_relay_router(state);
    let Ok(listener) = tokio::net::TcpListener::bind(&cli.http_bind).await else {
        eprintln!("neat-xmr-rofl: failed to bind {}", cli.http_bind);
        return ExitCode::FAILURE;
    };
    if axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .is_err()
    {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
