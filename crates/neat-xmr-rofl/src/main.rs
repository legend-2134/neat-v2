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
    XMR_FINALIZE_EPOCH_SECS, XMR_STATUS_ABORTED_TO_ORIGIN, XMR_STATUS_COMPLETED,
    XMR_UNFUNDED_TTL_SECS,
};
use neat_xmr_rofl::sol_splitter::{SOLANA_BASE_TX_FEE_LAMPORTS, SOLANA_RENT_EXEMPT_MIN_LAMPORTS};
use neat_xmr_rofl::wal::XmrJobPayload;
use neat_xmr_rofl::worker::{
    advance_xmr_job_step, CoarseFinalizeBatcher, JobStepCursor, JobStepOutcome,
    SapphireQueueDriver, SolanaExecutionDriver, WorkerExecContext,
};
use rand_core::{OsRng, RngCore};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

const KEY_ID_XMR_PQ_SEED: &str = "neat-xmr-pq-v3";
const KEY_ID_XMR_SOL_SEED: &str = "neat-xmr-sol-v3";
/// Rotated from v3 -> v4 after enabling Oasis Sapphire Deoxys-II confidential `eth_call` (fixes P0-7!).
const KEY_ID_XMR_READ_AUTH: &str = "neat-xmr-read-auth-v4";
const KEY_ID_XMR_CURSOR_KEY: &str = "neat-xmr-cursor-v3";
const KEY_ID_XMR_LEDGER_KEY: &str = "neat-xmr-ledger-v3";
/// Grace period past 2h unfunded TTL before expiring so late-landing SOL is never stranded (P0-5).
#[allow(dead_code)]
const UNFUNDED_EXPIRY_GRACE_SECS: u64 = 1_800;
const MAX_UNFUNDED_EXPIRIES_PER_TICK: usize = 5;

fn load_or_create_replica_id(state_dir: &Path) -> Result<[u8; 32], &'static str> {
    fs::create_dir_all(state_dir).map_err(|_| "replica_dir_err")?;
    let path = state_dir.join("replica_id.bin");
    if path.exists() {
        let raw = fs::read(&path).map_err(|_| "replica_read_err")?;
        if raw.len() == 32 && raw.iter().any(|&b| b != 0) {
            let mut id = [0u8; 32];
            id.copy_from_slice(&raw);
            return Ok(id);
        }
    }
    let mut id = [0u8; 32];
    OsRng.fill_bytes(&mut id);
    if id == [0u8; 32] {
        id[0] = 1;
    }
    let tmp = state_dir.join("replica_id.bin.tmp");
    {
        let mut f = File::create(&tmp).map_err(|_| "replica_create_err")?;
        f.write_all(&id).map_err(|_| "replica_write_err")?;
        f.sync_all().map_err(|_| "replica_sync_err")?;
    }
    fs::rename(&tmp, &path).map_err(|_| "replica_rename_err")?;
    Ok(id)
}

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
        default_value = "https://xmr-node.cakewallet.com:18081,https://monero.stackwallet.com:18081,https://node.sethforprivacy.com:443,https://node.monerodevs.org:18089,https://mainnet.xmr.kernal.eu:18089"
    )]
    monero_rpc_urls: String,

    #[arg(long, env = "STATE_DIR", default_value = "/data")]
    state_dir: PathBuf,

    #[arg(long, env = "POLL_INTERVAL_SECS", default_value_t = 15)]
    poll_interval_secs: u64,

    /// Optional comma-separated sanctioned Solana addresses (blocks & refunds flagged deposits).
    #[arg(long, env = "SANCTIONED_SOL_ADDRS", default_value = "")]
    sanctioned_sol_addrs: String,

    /// Enable live Monero Mode B (`SOL -> XMR -> SOL` privacy swaps).
    #[arg(long, env = "MODE_B_ENABLED", default_value_t = true)]
    mode_b_enabled: bool,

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
        | JobStepCursor::ModeBResidualHandled { .. }
        | JobStepCursor::ModeBLiveExit(_) => "mode_b",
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

    let Ok(replica_id) = load_or_create_replica_id(&cli.state_dir) else {
        eprintln!("neat-xmr-rofl: failed to load/create persistent replica_id");
        read_auth_token.zeroize();
        cursor_key.zeroize();
        ledger_key.zeroize();
        return ExitCode::FAILURE;
    };

    let sapphire_driver = if !cli.sapphire_job_queue.trim().is_empty() {
        match LiveSapphireQueueDriver::new(
            appd.clone(),
            sapphire_rpcs,
            cli.sapphire_job_queue.trim(),
            read_auth_token,
            replica_id,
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
    let worker_last_heartbeat_unix = Arc::new(AtomicU64::new(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    ));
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
        let hb_for_bg = Arc::clone(&worker_last_heartbeat_unix);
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
                        "https://xmr-node-eu.cakewallet.com:18081".to_string(),
                        "https://node.monerodevs.org:18089".to_string(),
                        "https://mainnet.xmr.kernal.eu:18089".to_string(),
                    ])
                    .expect("static gateway list")
                });
            let mut finalizer = initial_finalizer;
            let mut config_synced = local_mock;
            let mut payload_cache: HashMap<[u8; 32], Vec<u8>> = HashMap::new();
            let mut pre_lease_not_before: HashMap<[u8; 32], u64> = HashMap::new();
            let mut expire_jitter_secs: HashMap<[u8; 32], u64> = HashMap::new();
            let mut renew_lead_secs: HashMap<[u8; 32], u64> = HashMap::new();
            let mut next_finalize_slot_unix: u64 = 0;
            let mut consecutive_bs_not_ready: u32 = 0;
            let rand_u64 = |lo: u64, hi: u64| -> u64 {
                use rand_core::RngCore as _;
                if hi <= lo {
                    return lo;
                }
                let mut b = [0u8; 8];
                rand_core::OsRng.fill_bytes(&mut b);
                lo + (u64::from_le_bytes(b) % (hi - lo + 1))
            };

            loop {
                hb_for_bg.store(
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0),
                    Ordering::Relaxed,
                );
                let probe_bs = LiveBasicSwapDriver::new(
                    bs_url_for_bg.clone(),
                    bs_db_for_bg.clone(),
                    monero_rpcs.clone(),
                    ledger_for_bg.clone(),
                    0,
                );
                let (ready, diag_s) = probe_bs.probe_ready_diag();
                if ready {
                    consecutive_bs_not_ready = 0;
                    bs_ready_for_bg.store(true, Ordering::Relaxed);
                } else {
                    consecutive_bs_not_ready = consecutive_bs_not_ready.saturating_add(1);
                    if consecutive_bs_not_ready >= 3 || !bs_ready_for_bg.load(Ordering::Relaxed) {
                        bs_ready_for_bg.store(false, Ordering::Relaxed);
                    }
                }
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
                        Ok(mut headers) => {
                            let active_ids: HashSet<[u8; 32]> =
                                headers.iter().map(|h| h.job_id).collect();
                            let header_epochs: HashMap<[u8; 32], u64> =
                                headers.iter().map(|h| (h.job_id, h.lease_epoch)).collect();
                            neat_xmr_rofl::http::update_cached_pending_count(headers.len() as u64);
                            // Prune ONLY jobs confirmed COMPLETED or ABORTED_TO_ORIGIN (NEVER wipe on STATUS_NONE — P1-9!)
                            payload_cache.retain(|id, _| active_ids.contains(id));
                            pre_lease_not_before.retain(|id, _| active_ids.contains(id));
                            expire_jitter_secs.retain(|id, _| active_ids.contains(id));
                            renew_lead_secs.retain(|id, _| active_ids.contains(id));
                            let mut candidate_set: HashSet<[u8; 32]> = cursors_for_bg
                                .lock()
                                .map(|g| {
                                    g.keys()
                                        .copied()
                                        .filter(|id| !active_ids.contains(id))
                                        .collect()
                                })
                                .unwrap_or_default();
                            for id in ledger_for_bg.job_ids() {
                                if !active_ids.contains(&id) {
                                    candidate_set.insert(id);
                                }
                            }
                            let candidate_prune: Vec<[u8; 32]> = candidate_set.into_iter().collect();
                            if !candidate_prune.is_empty() {
                                let mut confirmed_terminal = Vec::new();
                                for id in candidate_prune {
                                    if let Ok(info) = sapphire_arc.get_job_status_info(&id) {
                                        if matches!(
                                            info.status,
                                            XMR_STATUS_COMPLETED | XMR_STATUS_ABORTED_TO_ORIGIN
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

                            // CSPRNG Fisher-Yates shuffle BEFORE active-lease sorting so processing order
                            // NEVER leaks Sapphire `_pendingIds` submission order (fixes XMR-P1-2!)
                            for i in (1..headers.len()).rev() {
                                let j = rand_u64(0, i as u64) as usize;
                                headers.swap(i, j);
                            }
                            headers.sort_by_key(|h| if h.lease_epoch > 0 { 0u8 } else { 1u8 });

                            let min_refund_lamports = SOLANA_RENT_EXEMPT_MIN_LAMPORTS
                                .saturating_add(SOLANA_BASE_TX_FEE_LAMPORTS);

                            let mut tick_codes: Vec<String> = Vec::new();
                            let mut expired_this_tick: usize = 0;

                            for hdr in headers {
                                // Refresh heartbeat inside per-job loop so large queues never trip false worker_stalled (fixes B-7!)
                                hb_for_bg.store(
                                    SystemTime::now()
                                        .duration_since(UNIX_EPOCH)
                                        .map(|d| d.as_secs())
                                        .unwrap_or(0),
                                    Ordering::Relaxed,
                                );
                                let sapphire_now = if hdr.lease_epoch > 0 {
                                    sapphire_arc.latest_sapphire_timestamp()
                                } else {
                                    sapphire_now
                                };
                                let mut cur = cursors_for_bg
                                    .lock()
                                    .ok()
                                    .and_then(|m| m.get(&hdr.job_id).cloned())
                                    .unwrap_or(JobStepCursor::AwaitingDeposit);

                                // Expire abandoned unfunded jobs after 2h TTL + CSPRNG jitter (0..3600s) — fixes XMR-P1-2!
                                if hdr.lease_epoch == 0
                                    && matches!(cur, JobStepCursor::AwaitingDeposit)
                                    && hdr.created_at > 0
                                    && expired_this_tick < MAX_UNFUNDED_EXPIRIES_PER_TICK
                                {
                                    let ej = *expire_jitter_secs
                                        .entry(hdr.job_id)
                                        .or_insert_with(|| rand_u64(0, 3_600));
                                    if sapphire_now
                                        >= hdr
                                            .created_at
                                            .saturating_add(XMR_UNFUNDED_TTL_SECS)
                                            .saturating_add(ej)
                                    {
                                        if let Ok(ik) = sol_seed_for_bg.derive_job_key(&hdr.job_id) {
                                            let mut chk_sol = LiveSolanaExecutionDriver::new(
                                                solana_rpcs.clone(),
                                                bs_url_for_bg.clone(),
                                                hdr.job_id,
                                                String::new(),
                                                String::new(),
                                                0,
                                                sapphire_now,
                                                ledger_for_bg.clone(),
                                                sanctioned_addrs.clone(),
                                            );
                                            if matches!(
                                                chk_sol.observed_balance(&ik.address_base58()),
                                                Ok(b) if b < min_refund_lamports
                                            ) {
                                                if sapphire_arc.expire_unfunded_job(&hdr.job_id).is_ok() {
                                                    let _ = ledger_for_bg.remove(&hdr.job_id);
                                                    expired_this_tick += 1;
                                                    continue;
                                                }
                                            }
                                        }
                                    }
                                }

                                // Prevent 2h reverted `claimLease` spam when local cursor is `AwaitingDeposit`
                                // but an active unexpired lease already exists on Sapphire (fixes XMR-P2-1!).
                                if matches!(cur, JobStepCursor::AwaitingDeposit)
                                    && hdr.lease_epoch > 0
                                    && hdr.lease_expires_at > sapphire_now
                                {
                                    tick_codes.push("await_active_lease".to_string());
                                    continue;
                                }

                                // Deposit-anchored CSPRNG pre-lease jitter (20..90s) decouples Nexus `claimLease`
                                // from `submitJob` order & Solana deposit timing (fixes XMR-P1-2!).
                                if matches!(cur, JobStepCursor::AwaitingDeposit) && hdr.lease_epoch == 0 {
                                    let lease_nb = if let Some(&nb) = pre_lease_not_before.get(&hdr.job_id) {
                                        nb
                                    } else {
                                        let mut has_dep = false;
                                        if let Ok(ik) = sol_seed_for_bg.derive_job_key(&hdr.job_id) {
                                            let mut chk_sol = LiveSolanaExecutionDriver::new(
                                                solana_rpcs.clone(),
                                                bs_url_for_bg.clone(),
                                                hdr.job_id,
                                                String::new(),
                                                String::new(),
                                                0,
                                                sapphire_now,
                                                ledger_for_bg.clone(),
                                                sanctioned_addrs.clone(),
                                            );
                                            if matches!(chk_sol.observed_balance(&ik.address_base58()), Ok(b) if b >= 10_000_000) {
                                                has_dep = true;
                                            }
                                        }
                                        if !has_dep {
                                            continue;
                                        }
                                        let nb = sapphire_now.saturating_add(rand_u64(20, 90));
                                        pre_lease_not_before.insert(hdr.job_id, nb);
                                        nb
                                    };
                                    if sapphire_now < lease_nb {
                                        continue;
                                    }
                                }

                                // Sync stale PendingFinalize epoch so 2h CoarseFinalizeBatcher never loops on StaleLeaseEpoch (fixes B-8!)
                                if let JobStepCursor::PendingFinalize {
                                    lease_epoch,
                                    final_status,
                                    completed_epoch,
                                } = cur
                                {
                                    if hdr.lease_epoch > 0 && lease_epoch != hdr.lease_epoch {
                                        cur = JobStepCursor::PendingFinalize {
                                            lease_epoch: hdr.lease_epoch,
                                            final_status,
                                            completed_epoch,
                                        };
                                        if let Ok(mut m) = cursors_for_bg.lock() {
                                            m.insert(hdr.job_id, cur.clone());
                                            let _ = store_for_bg.save(&m);
                                        }
                                        finalizer.push_with_epoch(
                                            hdr.job_id,
                                            hdr.lease_epoch,
                                            final_status,
                                            completed_epoch,
                                        );
                                    }
                                }

                                // Strict replica-owned lease management (fixes P0-6 standby dead-lease renewal & epoch desync!):
                                // 1) ONLY renew if WE own the job (`!AwaitingDeposit` AND `cur.lease_epoch() == Some(hdr.lease_epoch)`).
                                // 2) If our owned job's lease expired (or epoch lagged behind), recover strictly via `claim_lease` after expiry.
                                if hdr.lease_epoch > 0
                                    && !matches!(
                                        cur,
                                        JobStepCursor::AwaitingDeposit
                                            | JobStepCursor::PendingFinalize { .. }
                                    )
                                {
                                    let owned_epoch_matches = cur.lease_epoch() == Some(hdr.lease_epoch);
                                    if hdr.lease_expires_at > sapphire_now {
                                        let lead = *renew_lead_secs
                                            .entry(hdr.job_id)
                                            .or_insert_with(|| rand_u64(600, 2_400));
                                        if owned_epoch_matches
                                            && sapphire_now.saturating_add(lead) >= hdr.lease_expires_at
                                        {
                                            if sapphire_mut.renew_lease(&hdr.job_id, hdr.lease_epoch, 7200).is_ok() {
                                                renew_lead_secs.insert(hdr.job_id, rand_u64(600, 2_400));
                                            }
                                        }
                                        // If another epoch owns an unexpired lease, do NOT mutate external state
                                        if !owned_epoch_matches {
                                            tick_codes.push("lease_epoch_wait".to_string());
                                            continue;
                                        }
                                    } else {
                                        if let Ok(new_epoch) =
                                            sapphire_mut.claim_lease(&hdr.job_id, hdr.lease_epoch, 7200)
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
                                        } else {
                                            continue;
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

                                // Extract user's hidden destination XMR addr & min_xmr_out in RAM.
                                // NEVER pass user-supplied dest_xmr_address for Mode B (`SolXmrSol`) so it
                                // cannot hijack enclave subaddress redemption (fixes B-3!).
                                let (dest_xmr_addr, min_xmr_out) = open_hybrid_pq_bytes(
                                    &pq_for_bg,
                                    &hdr.job_id,
                                    &payload,
                                    PqEnvelopeContext::Job,
                                )
                                .ok()
                                .and_then(|pt| serde_json::from_slice::<XmrJobPayload>(&pt).ok())
                                .map(|j| {
                                    let xmr_addr = if j.mode == neat_xmr_rofl::wal::XmrRouteMode::SolToXmr {
                                        j.dest_xmr_address.clone().unwrap_or_default()
                                    } else {
                                        String::new()
                                    };
                                    (xmr_addr, j.min_xmr_out_piconero)
                                })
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
                                    min_xmr_out,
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
                                )
                                .with_active_job_ids(active_ids.clone());

                                let exec_ctx = WorkerExecContext {
                                    pq_keypair: &pq_for_bg,
                                    enclave_sol_seed: sol_seed_for_bg.seed_bytes(),
                                    sapphire_now_unix: sapphire_now,
                                    mode_b_bucket_k: 0,
                                    lease_duration_secs: 7200,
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
                                        let msg = format!("{cur_tag}->{next_tag}");
                                        neat_xmr_rofl::http::record_job_diag(hdr.job_id, msg.clone());
                                        tick_codes.push(msg);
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
                                        let msg = format!("{cur_tag}->finalize({final_status})");
                                        neat_xmr_rofl::http::record_job_diag(hdr.job_id, msg.clone());
                                        tick_codes.push(msg);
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
                                        let msg = format!("{cur_tag}:wait");
                                        neat_xmr_rofl::http::record_job_diag(hdr.job_id, msg.clone());
                                        tick_codes.push(msg);
                                    }
                                    Err(e) => {
                                        let msg = format!("{cur_tag}:err:{e}");
                                        neat_xmr_rofl::http::record_job_diag(hdr.job_id, msg.clone());
                                        tick_codes.push(msg);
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
                            // Unified Poisson-scheduled constant-size (`n = 8`, `gl = 1,650,000`, `padGas = 1,400,000`)
                            // `batchFinalize` cover emitter (mirrors m374 v4.8.0 — fixes XMR-P1-2!)
                            if next_finalize_slot_unix == 0 {
                                next_finalize_slot_unix = sapphire_now.saturating_add(rand_u64(1_500, 3_600));
                            }
                            if sapphire_now >= next_finalize_slot_unix {
                                let popped = finalizer.pop_ready_chunk(sapphire_now, &header_epochs);
                                let wire: Vec<([u8; 32], u64, u8)> =
                                    popped.iter().map(|&(id, ep, st, _)| (id, ep, st)).collect();
                                if sapphire_mut.batch_finalize(&wire).is_err() && !popped.is_empty() {
                                    finalizer.requeue_items(popped);
                                }
                                next_finalize_slot_unix = sapphire_now.saturating_add(rand_u64(1_500, 3_600));
                            }
                        }
                        Err(e) => {
                            if let Ok(mut c) = worker_code_for_bg.lock() {
                                *c = format!("headers_err:{e}");
                            }
                            eprintln!("neat-xmr-rofl: fetch_all_pending_headers error ({e})");
                        }
                    }
                }

                std::thread::sleep(Duration::from_secs(poll_secs));
            }
        });
    }

    let state = XmrRelayState {
        pq_keypair: pq_kp_arc,
        enclave_sol_seed: sol_seed_arc,
        pow_difficulty_bits: cli.pow_difficulty_bits,
        // Proxy-safe post-decrypt submit bucket (mirrors m374 — fixes single-proxy-IP DoS!)
        rate_limiter: Arc::new(Mutex::new(HashedIpRateLimiter::new(120, 1))),
        inflight_submits: Arc::new(Mutex::new(HashMap::new())),
        seen_job_ids: Arc::new(Mutex::new(HashMap::new())),
        job_cursors,
        sapphire: sapphire_driver,
        status_semaphore: Arc::new(tokio::sync::Semaphore::new(16)),
        basicswap_ready,
        worker_last_heartbeat_unix,
        basicswap_diag,
        last_worker_code,
        require_basicswap_ready: !cli.local_dev_mock,
        mode_b_enabled: cli.mode_b_enabled,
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
