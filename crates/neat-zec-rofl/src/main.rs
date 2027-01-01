//! `neat-zec-rofl` Oasis ROFL TDX Enclave Binary:
//! High-volume Zcash Ironwood (NU8 / ZIP-326 / ZIP-320 TEX) privacy router for Solana.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::Parser;
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use neat_zec_rofl::appd::{XmrAppdClient, DEFAULT_APPD_SOCKET};
use neat_zec_rofl::drivers::{LiveSapphireZecDriver, LiveZecExecutionDriver};
use neat_zec_rofl::http::{build_zec_relay_router, ZecRelayState};
use neat_zec_rofl::pq_crypto::derive_hybrid_pq_keypair;
use neat_zec_rofl::sapphire_queue::{XMR_STATUS_ABORTED_TO_ORIGIN, XMR_STATUS_COMPLETED};
use neat_zec_rofl::sol_splitter::EnclaveSolIngressSeed;
use neat_zec_rofl::worker::{
    advance_zec_job_step, CoarseFinalizeBatcher, SealedZecCursorStore, ZecJobCursor,
    ZecSapphireQueuePort, ZecStepContext, ZecStepOutcome, COARSE_FINALIZE_EPOCH_SECS,
    DEFAULT_LEASE_SECS, UNFUNDED_EXPIRY_SECS,
};

const KEY_ID_ZEC_PQ: &str = "neat-zec-pq-v1";
const KEY_ID_ZEC_SOL_INGRESS: &str = "neat-zec-sol-ingress-v1";
const KEY_ID_ZEC_SOL_EXIT: &str = "neat-zec-sol-exit-v1";
const KEY_ID_ZEC_EXIT_SPONSOR: &str = "neat-zec-exit-sponsor-v1";
const KEY_ID_ZEC_IRONWOOD_MASTER: &str = "neat-zec-ironwood-master-v1";
const KEY_ID_ZEC_READ_AUTH: &str = "neat-zec-read-auth-v1";
const KEY_ID_ZEC_CURSOR_AEAD: &str = "neat-zec-cursor-aead-v1";

#[derive(Parser, Debug)]
#[command(name = "neat-zec-rofl", about = "Neat v4.0 Zcash Ironwood ROFL TDX Enclave")]
struct Cli {
    #[arg(long, env = "HTTP_BIND", default_value = "0.0.0.0:8080")]
    http_bind: String,

    #[arg(long, env = "ROFL_APPD_SOCKET", default_value = DEFAULT_APPD_SOCKET)]
    appd_socket: String,

    #[arg(long, env = "SAPPHIRE_RPC_URL", default_value = "https://sapphire.oasis.io,https://1rpc.io/oasis/sapphire")]
    sapphire_rpc_url: String,

    #[arg(long, env = "SAPPHIRE_ZEC_JOB_QUEUE")]
    sapphire_zec_job_queue: Option<String>,

    #[arg(long, env = "SOLANA_RPC_URL", default_value = "https://solana-rpc.publicnode.com,https://api.mainnet-beta.solana.com")]
    solana_rpc_url: String,

    #[arg(long, env = "ZINGO_CLI_BIN", default_value = "/usr/local/bin/zingolib-cli")]
    zingo_cli_bin: PathBuf,

    #[arg(long, env = "ZCASH_INDEXER_URLS", default_value = "https://zec.rocks:443,https://na.zec.rocks:443,https://eu.zec.rocks:443")]
    zcash_indexer_urls: String,

    #[arg(long, env = "ONECLICK_API_BASE", default_value = "https://1click.chaindefuser.com")]
    oneclick_api_base: String,

    #[arg(long, env = "JUPITER_API_BASE", default_value = "https://lite-api.jup.ag")]
    jupiter_api_base: String,

    #[arg(long, env = "STATE_DIR", default_value = "/data")]
    state_dir: PathBuf,

    #[arg(long, env = "POW_DIFFICULTY_BITS", default_value_t = 22)]
    pow_difficulty_bits: u32,

    #[arg(long, env = "POLL_INTERVAL_SECS", default_value_t = 15)]
    poll_interval_secs: u64,

    #[arg(long, env = "MODE_B_ENABLED", default_value_t = true)]
    mode_b_enabled: bool,

    #[arg(long, env = "LOCAL_DEV_MOCK", default_value_t = false)]
    local_dev_mock: bool,
}

fn load_or_create_replica_id(state_dir: &PathBuf) -> [u8; 32] {
    let p = state_dir.join("zec_replica_id.bin");
    if let Ok(raw) = fs::read(&p) {
        if raw.len() == 32 && raw.iter().any(|&b| b != 0) {
            let mut id = [0u8; 32];
            id.copy_from_slice(&raw);
            return id;
        }
    }
    let mut id = [0u8; 32];
    OsRng.fill_bytes(&mut id);
    if id == [0u8; 32] {
        id[0] = 1;
    }
    let _ = fs::create_dir_all(state_dir);
    let _ = fs::write(&p, &id);
    id
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let appd = if cli.local_dev_mock {
        XmrAppdClient::local_dev_mock()
    } else {
        if !std::path::Path::new(&cli.appd_socket).exists() {
            eprintln!("neat-zec-rofl: FATAL appd socket missing: {}", cli.appd_socket);
            return ExitCode::FAILURE;
        }
        XmrAppdClient::unix(&cli.appd_socket)
    };

    let fetch_key = |kid: &str| -> Result<Zeroizing<[u8; 32]>, &'static str> {
        appd.fetch_kms_key_32(kid).map(Zeroizing::new)
    };

    let Ok(pq_seed) = fetch_key(KEY_ID_ZEC_PQ) else {
        eprintln!("neat-zec-rofl: FATAL pq key derive");
        return ExitCode::FAILURE;
    };
    let pq_kp = match derive_hybrid_pq_keypair(&pq_seed) {
        Ok(kp) => Arc::new(kp),
        Err(e) => {
            eprintln!("neat-zec-rofl: FATAL pq keypair: {e}");
            return ExitCode::FAILURE;
        }
    };
    let (
        Ok(sol_ingress_raw),
        Ok(sol_exit_seed),
        Ok(exit_sponsor_sk),
        Ok(zec_master_seed),
        Ok(read_auth_token),
        Ok(cursor_key),
    ) = (
        fetch_key(KEY_ID_ZEC_SOL_INGRESS),
        fetch_key(KEY_ID_ZEC_SOL_EXIT),
        fetch_key(KEY_ID_ZEC_EXIT_SPONSOR),
        fetch_key(KEY_ID_ZEC_IRONWOOD_MASTER),
        fetch_key(KEY_ID_ZEC_READ_AUTH),
        fetch_key(KEY_ID_ZEC_CURSOR_AEAD),
    )
    else {
        eprintln!("neat-zec-rofl: FATAL KMS key derivation failed (fail closed)");
        return ExitCode::FAILURE;
    };
    let sol_ingress_seed = Arc::new(EnclaveSolIngressSeed::from_bytes(*sol_ingress_raw));

    let replica_id = load_or_create_replica_id(&cli.state_dir);
    let cursor_store = match SealedZecCursorStore::open(&cli.state_dir, *cursor_key) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("neat-zec-rofl: FATAL cursor store: {e}");
            return ExitCode::FAILURE;
        }
    };

    let sapphire_urls: Vec<String> = cli
        .sapphire_rpc_url
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    let sol_urls: Vec<String> = cli
        .solana_rpc_url
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    let indexer_urls: Vec<String> = cli
        .zcash_indexer_urls
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();

    let sapphire_driver = cli.sapphire_zec_job_queue.as_deref().and_then(|addr| {
        LiveSapphireZecDriver::new(appd.clone(), sapphire_urls.clone(), addr, *read_auth_token, replica_id)
            .ok()
            .map(Arc::new)
    });

    let exec_driver = LiveZecExecutionDriver {
        solana_rpc_urls: sol_urls.clone(),
        zingo_cli_bin: cli.zingo_cli_bin.clone(),
        zcash_indexer_urls: indexer_urls,
        wallets_root_dir: cli.state_dir.join("zec_wallets"),
        ingress_sol_seed: (*sol_ingress_seed).clone(),
        exit_sol_seed: sol_exit_seed,
        exit_gas_sponsor_sk: exit_sponsor_sk,
        zec_master_seed,
        oneclick_api_base: cli.oneclick_api_base.clone(),
        jupiter_api_base: cli.jupiter_api_base.clone(),
    };
    let exit_gas_sponsor_sol = "none_direct_native_sol".to_string();

    let initial_cursors = match cursor_store.load() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("neat-zec-rofl: REFUSING boot on corrupted sealed cursor store ({e})");
            return ExitCode::FAILURE;
        }
    };
    let mut initial_finalizer = CoarseFinalizeBatcher::default();
    for (&jid, cur) in &initial_cursors {
        if let ZecJobCursor::PendingFinalize {
            lease_epoch,
            final_status,
            completed_epoch,
        } = *cur
        {
            initial_finalizer.push_with_epoch(jid, lease_epoch, final_status, completed_epoch);
        }
    }

    let job_cursors = Arc::new(Mutex::new(initial_cursors));
    let zingo_ready = Arc::new(AtomicBool::new(exec_driver.probe_zingo_ready()));
    let worker_hb = Arc::new(AtomicU64::new(
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
    ));

    // Dedicated OS supervisor thread (identical non-blocking pattern to neat-xmr-rofl v3.6)
    {
        let pq_bg = Arc::clone(&pq_kp);
        let cursors_bg = Arc::clone(&job_cursors);
        let store_bg = Arc::clone(&cursor_store);
        let sap_bg = sapphire_driver.clone();
        let zingo_bg = Arc::clone(&zingo_ready);
        let hb_bg = Arc::clone(&worker_hb);
        let mut exec_bg = exec_driver.clone();
        let poll_secs = cli.poll_interval_secs.max(5);
        let local_mock = cli.local_dev_mock;

        std::thread::spawn(move || {
            let mut finalizer = initial_finalizer;
            let mut config_synced = local_mock;
            let mut payload_cache: HashMap<[u8; 32], Vec<u8>> = HashMap::new();
            let mut expire_attempt_unix: HashMap<[u8; 32], u64> = HashMap::new();
            let mut expire_jitter_secs: HashMap<[u8; 32], u64> = HashMap::new();
            let mut renew_lead_secs: HashMap<[u8; 32], u64> = HashMap::new();
            let mut pre_lease_not_before: HashMap<[u8; 32], u64> = HashMap::new();
            let mut next_finalize_slot_unix: u64 = 0;

            loop {
                let now_sys = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                hb_bg.store(now_sys, Ordering::Relaxed);
                zingo_bg.store(exec_bg.probe_zingo_ready(), Ordering::Relaxed);

                if let Some(ref sap_arc) = sap_bg {
                    if !config_synced && sap_arc.ensure_enclave_config(&pq_bg.pq_pubkey_commitment()).is_ok() {
                        config_synced = true;
                    }
                    let sapphire_now = sap_arc.latest_sapphire_timestamp();
                    let mut sap_mut = (**sap_arc).clone();

                    if let Ok(mut headers) = sap_arc.fetch_all_pending_headers() {
                        let active_ids: HashSet<[u8; 32]> = headers.iter().map(|h| h.job_id).collect();
                        let header_epochs: HashMap<[u8; 32], u64> =
                            headers.iter().map(|h| (h.job_id, h.lease_epoch)).collect();
                        payload_cache.retain(|id, _| active_ids.contains(id));
                        expire_attempt_unix.retain(|id, _| active_ids.contains(id));
                        expire_jitter_secs.retain(|id, _| active_ids.contains(id));
                        renew_lead_secs.retain(|id, _| active_ids.contains(id));
                        pre_lease_not_before.retain(|id, _| active_ids.contains(id));
                        neat_zec_rofl::http::update_cached_pending_count(headers.len() as u64);

                        // Prune confirmed terminal jobs locally (do NOT emit immediate standalone
                        // `pruneCompletedTranscript` gl=1.5M on Nexus — fixes ZEC-P1-3 abort tagging!)
                        let stale_ids: Vec<[u8; 32]> = cursors_bg
                            .lock()
                            .map(|g| g.keys().copied().filter(|id| !active_ids.contains(id)).collect())
                            .unwrap_or_default();
                        for id in stale_ids {
                            if let Ok(info) = sap_arc.get_job_status_info(&id) {
                                if matches!(info.status, XMR_STATUS_COMPLETED | XMR_STATUS_ABORTED_TO_ORIGIN) {
                                    if let Ok(mut g) = cursors_bg.lock() {
                                        g.remove(&id);
                                        let _ = store_bg.save(&g);
                                    }
                                }
                            }
                        }

                        // CSPRNG Fisher-Yates shuffle BEFORE phase-separated scheduling so concurrent
                        // jobs sharing a poll tick / dwell epoch NEVER leak Sapphire `_pendingIds` order!
                        for i in (1..headers.len()).rev() {
                            let mut r = [0u8; 8];
                            OsRng.fill_bytes(&mut r);
                            let j = (u64::from_le_bytes(r) as usize) % (i + 1);
                            headers.swap(i, j);
                        }
                        // Active-lease priority scheduling (prevents unfunded spam starving active swaps)
                        headers.sort_by_key(|h| if h.lease_epoch > 0 { 0u8 } else { 1u8 });

                        // Fetch payloads + handle expiry/renewals + collect Phase A / B / C worklists.
                        // Phase A (sequential Sapphire txs): `AwaitingDeposit -> LeaseClaimed` & `LeaseClaimed -> WalletCheckpointed`
                        // Phase B (PARALLEL up to 8 threads, fresh CSPRNG shuffle!): `WalletCheckpointed -> IngressDispatched`
                        //   -> eliminates 23.5-min serial spot drift, eliminates dwell-epoch spillover, AND severs
                        //      Sapphire WAL <-> Solana SBF 1-to-1 timing order!
                        // Phase C (PARALLEL up to 4 threads, fresh CSPRNG shuffle!): `IngressDispatched` & `IronwoodDwellingAndExiting`
                        let mut phase_b_jobs: Vec<(neat_zec_rofl::sapphire_queue::PendingSapphireXmrJobHeader, Vec<u8>)> = Vec::new();
                        let mut phase_c_jobs: Vec<(neat_zec_rofl::sapphire_queue::PendingSapphireXmrJobHeader, Vec<u8>)> = Vec::new();

                        for mut hdr in headers {
                            let tick_now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(now_sys);
                            hb_bg.store(tick_now, Ordering::Relaxed);
                            let jid = hdr.job_id;
                            let cur = cursors_bg
                                .lock()
                                .ok()
                                .and_then(|g| g.get(&jid).cloned())
                                .unwrap_or(ZecJobCursor::AwaitingDeposit);

                            // Expire unfunded or sub-minimum never-leased jobs past 2h Solidity UNFUNDED_TTL_SECS
                            // + CSPRNG jitter (0..3600s). Refunds any sub-minimum deposit (`[rent+fee, 0.10 SOL)`)
                            // back to its depositor first before expiring — closes ZEC-P0-1 0.50 SOL queue-lock DoS!
                            if matches!(cur, ZecJobCursor::AwaitingDeposit) && hdr.lease_epoch == 0 {
                                let ej = *expire_jitter_secs.entry(jid).or_insert_with(|| {
                                    neat_zec_rofl::worker::sample_csprng_jitter_secs(0, 3_600)
                                });
                                if sapphire_now >= hdr.created_at.saturating_add(UNFUNDED_EXPIRY_SECS).saturating_add(ej) {
                                    let last_try = expire_attempt_unix.get(&jid).copied().unwrap_or(0);
                                    if sapphire_now >= last_try.saturating_add(600) {
                                        // Record attempt timestamp unconditionally so RPC errors back off 600s (C-1!)
                                        expire_attempt_unix.insert(jid, sapphire_now);
                                        if let Ok(true) = exec_bg.refund_sub_min_deposit_if_needed(&jid) {
                                            let _ = sap_arc.expire_unfunded_job(&jid);
                                            continue;
                                        }
                                    }
                                }
                            }

                            // Proactive lease renewal with CSPRNG jitter (600..2400s before expiry) so Helius
                            // 1-3h jobs never emit deterministic T+6600s renewLease beacons (fixes ZEC-P1-3!).
                            if !matches!(cur, ZecJobCursor::PendingFinalize { .. }) {
                                if let Some(local_ep) = cur.lease_epoch() {
                                    let lead = *renew_lead_secs.entry(jid).or_insert_with(|| {
                                        neat_zec_rofl::worker::sample_csprng_jitter_secs(600, 2_400)
                                    });
                                    if local_ep == hdr.lease_epoch && hdr.lease_expires_at <= sapphire_now.saturating_add(lead) {
                                        if hdr.lease_expires_at > sapphire_now {
                                            if sap_mut.renew_lease(&jid, local_ep, DEFAULT_LEASE_SECS).is_ok() {
                                                renew_lead_secs.insert(
                                                    jid,
                                                    neat_zec_rofl::worker::sample_csprng_jitter_secs(600, 2_400),
                                                );
                                            }
                                        } else if let Ok(new_ep) =
                                            sap_mut.claim_lease(&jid, hdr.lease_epoch, DEFAULT_LEASE_SECS)
                                        {
                                            hdr.lease_epoch = new_ep;
                                            finalizer.update_epoch(&jid, new_ep);
                                            if let Ok(mut g) = cursors_bg.lock() {
                                                if let Some(c) = g.remove(&jid) {
                                                    g.insert(jid, c.with_updated_lease_epoch(new_ep));
                                                    let _ = store_bg.save(&g);
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            let sealed = match payload_cache.get(&jid) {
                                Some(ct) => ct.clone(),
                                None => match sap_arc.fetch_job_payload(&jid) {
                                    Ok(ct) => {
                                        payload_cache.insert(jid, ct.clone());
                                        ct
                                    }
                                    Err(_) => continue,
                                },
                            };

                            let cur_latest = cursors_bg
                                .lock()
                                .ok()
                                .and_then(|g| g.get(&jid).cloned())
                                .unwrap_or(ZecJobCursor::AwaitingDeposit);

                            match cur_latest {
                                ZecJobCursor::AwaitingDeposit => {
                                    // Stage-1 CSPRNG pre-lease jitter (20..90s) anchored to FIRST SOLANA DEPOSIT
                                    // observation (not submitJob arrival!) so slow wallet approvals NEVER collapse
                                    // Stage-1 jitter to 0s (fixes ZEC-P1-3!).
                                    let lease_nb = if let Some(&nb) = pre_lease_not_before.get(&jid) {
                                        nb
                                    } else {
                                        let bal = exec_bg.get_sol_balance_for_job(&jid).unwrap_or(0);
                                        if bal < neat_zec_rofl::worker::ZEC_MIN_DEPOSIT_LAMPORTS {
                                            continue;
                                        }
                                        let nb = sapphire_now.saturating_add(
                                            neat_zec_rofl::worker::sample_csprng_jitter_secs(
                                                neat_zec_rofl::worker::PRE_LEASE_JITTER_MIN_SECS,
                                                neat_zec_rofl::worker::PRE_LEASE_JITTER_MAX_SECS,
                                            ),
                                        );
                                        pre_lease_not_before.insert(jid, nb);
                                        nb
                                    };
                                    if sapphire_now < lease_nb {
                                        continue;
                                    }
                                    let mut step_ctx = ZecStepContext::default_with(&pq_bg, sapphire_now);
                                    step_ctx.job_created_at = hdr.created_at;
                                    match advance_zec_job_step(
                                        &step_ctx,
                                        jid,
                                        hdr.lease_epoch,
                                        &sealed,
                                        &cur_latest,
                                        &mut sap_mut,
                                        &mut exec_bg,
                                        &mut finalizer,
                                    ) {
                                        Ok(ZecStepOutcome::Progressed { next_cursor }) => {
                                            pre_lease_not_before.remove(&jid);
                                            if let Ok(mut g) = cursors_bg.lock() {
                                                g.insert(jid, next_cursor);
                                                let _ = store_bg.save(&g);
                                            }
                                        }
                                        Ok(ZecStepOutcome::ReadyToFinalize { lease_epoch, final_status }) => {
                                            pre_lease_not_before.remove(&jid);
                                            let completed_epoch = sapphire_now / COARSE_FINALIZE_EPOCH_SECS;
                                            if let Ok(mut g) = cursors_bg.lock() {
                                                g.insert(
                                                    jid,
                                                    ZecJobCursor::PendingFinalize {
                                                        lease_epoch,
                                                        final_status,
                                                        completed_epoch,
                                                    },
                                                );
                                                let _ = store_bg.save(&g);
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                                ZecJobCursor::LeaseClaimed { wal_not_before_unix, .. } => {
                                    // Stage-2 CSPRNG pre-WAL jitter (15..75s): decouples `claimLease` from `checkpointTranscript`!
                                    if sapphire_now < wal_not_before_unix {
                                        continue;
                                    }
                                    let mut step_ctx = ZecStepContext::default_with(&pq_bg, sapphire_now);
                                    step_ctx.job_created_at = hdr.created_at;
                                    match advance_zec_job_step(
                                        &step_ctx,
                                        jid,
                                        hdr.lease_epoch,
                                        &sealed,
                                        &cur_latest,
                                        &mut sap_mut,
                                        &mut exec_bg,
                                        &mut finalizer,
                                    ) {
                                        Ok(ZecStepOutcome::Progressed { next_cursor }) => {
                                            // Do NOT chain directly into Phase B on the same tick!
                                            // `WalletCheckpointed` holds `ingress_not_before_unix` (45..210s CSPRNG)
                                            // so Solana shield timing is completely unaligned with Sapphire txs.
                                            if let Ok(mut g) = cursors_bg.lock() {
                                                g.insert(jid, next_cursor);
                                                let _ = store_bg.save(&g);
                                            }
                                        }
                                        Ok(ZecStepOutcome::ReadyToFinalize { lease_epoch, final_status }) => {
                                            let completed_epoch = sapphire_now / COARSE_FINALIZE_EPOCH_SECS;
                                            if let Ok(mut g) = cursors_bg.lock() {
                                                g.insert(
                                                    jid,
                                                    ZecJobCursor::PendingFinalize {
                                                        lease_epoch,
                                                        final_status,
                                                        completed_epoch,
                                                    },
                                                );
                                                let _ = store_bg.save(&g);
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                                ZecJobCursor::WalletCheckpointed { ingress_not_before_unix, .. } => {
                                    // Stage-3 CSPRNG pre-shield gate: only dispatch into Phase B once jitter elapsed!
                                    if sapphire_now >= ingress_not_before_unix {
                                        phase_b_jobs.push((hdr, sealed));
                                    }
                                }
                                ZecJobCursor::IngressDispatched { .. } | ZecJobCursor::IronwoodDwellingAndExiting { .. } => {
                                    phase_c_jobs.push((hdr, sealed));
                                }
                                ZecJobCursor::PendingFinalize {
                                    lease_epoch,
                                    final_status,
                                    completed_epoch,
                                } => {
                                    // Preserve original `completed_epoch` across restarts (fixes Codex crash-safety finding!)
                                    finalizer.push_with_epoch(jid, lease_epoch, final_status, completed_epoch);
                                }
                            }
                        }

                        // Shared 15s heartbeat ticker covering BOTH Phase B & Phase C so long RPC/zingo calls
                        // can NEVER trip the 120s health-check timeout (closes Claude P2!).
                        let hb_stop = Arc::new(AtomicBool::new(false));
                        let hb_ticker = if !phase_b_jobs.is_empty() || !phase_c_jobs.is_empty() {
                            let hb_t = Arc::clone(&hb_bg);
                            let stop_t = Arc::clone(&hb_stop);
                            Some(std::thread::spawn(move || {
                                while !stop_t.load(Ordering::Relaxed) {
                                    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                                    hb_t.store(now, Ordering::Relaxed);
                                    std::thread::sleep(Duration::from_secs(15));
                                }
                            }))
                        } else {
                            None
                        };

                        // Phase B: PARALLEL shuffled Solana SBF + Jupiter + 1Click ingress execution (max 8 concurrent!)
                        if !phase_b_jobs.is_empty() {
                            for i in (1..phase_b_jobs.len()).rev() {
                                let mut r = [0u8; 8];
                                OsRng.fill_bytes(&mut r);
                                let j = (u64::from_le_bytes(r) as usize) % (i + 1);
                                phase_b_jobs.swap(i, j);
                            }
                            const MAX_CONCURRENT_INGRESS: usize = 8;
                            for chunk in phase_b_jobs.chunks(MAX_CONCURRENT_INGRESS) {
                                let tick_now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(now_sys);
                                hb_bg.store(tick_now, Ordering::Relaxed);
                                let mut handles = Vec::with_capacity(chunk.len());
                                for (hdr, sealed) in chunk {
                                    let hdr_c = hdr.clone();
                                    let sealed_c = sealed.clone();
                                    let pq_c = Arc::clone(&pq_bg);
                                    let cursors_c = Arc::clone(&cursors_bg);
                                    let store_c = Arc::clone(&store_bg);
                                    let hb_c = Arc::clone(&hb_bg);
                                    let mut sap_c = (**sap_arc).clone();
                                    let mut exec_c = exec_bg.clone();
                                    handles.push(std::thread::spawn(move || {
                                        let jid = hdr_c.job_id;
                                        let cur = cursors_c
                                            .lock()
                                            .ok()
                                            .and_then(|g| g.get(&jid).cloned())
                                            .unwrap_or(ZecJobCursor::AwaitingDeposit);
                                        if !matches!(cur, ZecJobCursor::WalletCheckpointed { .. }) {
                                            return;
                                        }
                                        let mut step_ctx = ZecStepContext::default_with(&pq_c, sapphire_now);
                                        step_ctx.job_created_at = hdr_c.created_at;
                                        let mut local_fin = CoarseFinalizeBatcher::default();
                                        if let Ok(ZecStepOutcome::Progressed { next_cursor }) = advance_zec_job_step(
                                            &step_ctx,
                                            jid,
                                            hdr_c.lease_epoch,
                                            &sealed_c,
                                            &cur,
                                            &mut sap_c,
                                            &mut exec_c,
                                            &mut local_fin,
                                        ) {
                                            if let Ok(mut g) = cursors_c.lock() {
                                                g.insert(jid, next_cursor);
                                                let _ = store_c.save(&g);
                                            }
                                        }
                                        let done_now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(sapphire_now);
                                        hb_c.store(done_now, Ordering::Relaxed);
                                    }));
                                }
                                for h in handles {
                                    let _ = h.join();
                                }
                            }
                        }

                        // Phase C: PARALLEL shuffled Ironwood sync & multi-leg exit execution (max 4 concurrent `zingolib-cli` workers!)
                        if !phase_c_jobs.is_empty() {
                            for i in (1..phase_c_jobs.len()).rev() {
                                let mut r = [0u8; 8];
                                OsRng.fill_bytes(&mut r);
                                let j = (u64::from_le_bytes(r) as usize) % (i + 1);
                                phase_c_jobs.swap(i, j);
                            }
                            // Cap concurrent zingolib-cli Halo2 provers to 2 inside 4 GiB / 2-CPU TDX VM (fixes P1-5!).
                            const MAX_CONCURRENT_EXITS: usize = 2;
                            for chunk in phase_c_jobs.chunks(MAX_CONCURRENT_EXITS) {
                                let tick_now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(now_sys);
                                hb_bg.store(tick_now, Ordering::Relaxed);
                                let mut handles = Vec::with_capacity(chunk.len());
                                for (hdr, sealed) in chunk {
                                    let hdr_c = hdr.clone();
                                    let sealed_c = sealed.clone();
                                    let pq_c = Arc::clone(&pq_bg);
                                    let cursors_c = Arc::clone(&cursors_bg);
                                    let store_c = Arc::clone(&store_bg);
                                    let hb_c = Arc::clone(&hb_bg);
                                    let mut sap_c = (**sap_arc).clone();
                                    let mut exec_c = exec_bg.clone();
                                    handles.push(std::thread::spawn(move || {
                                        let jid = hdr_c.job_id;
                                        let cur = cursors_c
                                            .lock()
                                            .ok()
                                            .and_then(|g| g.get(&jid).cloned())
                                            .unwrap_or(ZecJobCursor::AwaitingDeposit);
                                        // Use fresh wall-clock time per Phase C thread so Helius jitter & 95s pending window
                                        // are never shortened by stale `sapphire_now` from before Phase A/B (fixes P2-7!).
                                        let thread_now = SystemTime::now()
                                            .duration_since(UNIX_EPOCH)
                                            .map(|d| d.as_secs())
                                            .unwrap_or(sapphire_now);
                                        let mut step_ctx = ZecStepContext::default_with(&pq_c, thread_now);
                                        step_ctx.job_created_at = hdr_c.created_at;
                                        let mut local_fin = CoarseFinalizeBatcher::default();
                                        let ready = match advance_zec_job_step(
                                            &step_ctx,
                                            jid,
                                            hdr_c.lease_epoch,
                                            &sealed_c,
                                            &cur,
                                            &mut sap_c,
                                            &mut exec_c,
                                            &mut local_fin,
                                        ) {
                                            Ok(ZecStepOutcome::Progressed { next_cursor }) => {
                                                if let Ok(mut g) = cursors_c.lock() {
                                                    g.insert(jid, next_cursor);
                                                    let _ = store_c.save(&g);
                                                }
                                                None
                                            }
                                            Ok(ZecStepOutcome::ReadyToFinalize { lease_epoch, final_status }) => {
                                                let completed_epoch = thread_now / COARSE_FINALIZE_EPOCH_SECS;
                                                if let Ok(mut g) = cursors_c.lock() {
                                                    g.insert(
                                                        jid,
                                                        ZecJobCursor::PendingFinalize {
                                                            lease_epoch,
                                                            final_status,
                                                            completed_epoch,
                                                        },
                                                    );
                                                    let _ = store_c.save(&g);
                                                }
                                                Some((jid, lease_epoch, final_status, completed_epoch))
                                            }
                                            _ => None,
                                        };
                                        let done_now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(sapphire_now);
                                        hb_c.store(done_now, Ordering::Relaxed);
                                        ready
                                    }));
                                }
                                for h in handles {
                                    if let Ok(Some((jid, le, st, ce))) = h.join() {
                                        finalizer.push_with_epoch(jid, le, st, ce);
                                    }
                                }
                            }
                        }
                        hb_stop.store(true, Ordering::Relaxed);
                        if let Some(t) = hb_ticker {
                            let _ = t.join();
                        }

                        // Unified Poisson-scheduled constant-size (`n = 8`, `gl = 1,650,000`, `padGas = 1,400,000`)
                        // `batchFinalize` emitter: fires EVERY 25..60 min with EITHER `1..=8` ready real jobs padded
                        // to `8` OR `0` real jobs (`8` CSPRNG dummy IDs) as indistinguishable cover traffic!
                        // Completely eliminates Oasis Nexus batch-size (`gasUsed`/`gasLimit`) & epoch-activity leaks.
                        if next_finalize_slot_unix == 0 {
                            next_finalize_slot_unix = sapphire_now.saturating_add(
                                neat_zec_rofl::worker::sample_csprng_jitter_secs(
                                    neat_zec_rofl::worker::POISSON_FINALIZE_MIN_SECS,
                                    neat_zec_rofl::worker::POISSON_FINALIZE_MAX_SECS,
                                ),
                            );
                        }
                        if sapphire_now >= next_finalize_slot_unix {
                            // Resolve (status, lease_epoch) strictly from `header_epochs` already in RAM
                            // (eliminates the M pre-finalize `getJobStatus` RPC count oracle — fixes ZEC-P1-2!).
                            let batch = finalizer.ready_batch(sapphire_now);
                            let mut valid_items = Vec::with_capacity(batch.len());
                            let mut stale_drop = Vec::new();
                            for (jid, le, st) in batch {
                                match header_epochs.get(&jid).copied() {
                                    Some(onchain_le) if onchain_le == le => {
                                        valid_items.push((jid, le, st));
                                    }
                                    Some(onchain_le) if onchain_le > 0 => {
                                        finalizer.update_epoch(&jid, onchain_le);
                                        if let Ok(mut g) = cursors_bg.lock() {
                                            if let Some(c) = g.remove(&jid) {
                                                g.insert(jid, c.with_updated_lease_epoch(onchain_le));
                                                let _ = store_bg.save(&g);
                                            }
                                        }
                                        valid_items.push((jid, onchain_le, st));
                                    }
                                    None => {
                                        stale_drop.push(jid);
                                    }
                                    _ => {}
                                }
                            }
                            if !stale_drop.is_empty() {
                                finalizer.remove_many(&stale_drop);
                            }
                            // Fisher-Yates shuffle ready items before taking at most 1 chunk of 8 per Poisson tick
                            // (prevents a large batch from leaking batch size via back-to-back finalize bursts!).
                            for i in (1..valid_items.len()).rev() {
                                let mut r = [0u8; 8];
                                OsRng.fill_bytes(&mut r);
                                let j = (u64::from_le_bytes(r) as usize) % (i + 1);
                                valid_items.swap(i, j);
                            }
                            let take = valid_items.len().min(8);
                            let chunk = &valid_items[..take];
                            if sap_arc.batch_finalize(chunk).is_ok() && !chunk.is_empty() {
                                let done_ids: Vec<[u8; 32]> = chunk.iter().map(|b| b.0).collect();
                                finalizer.remove_many(&done_ids);
                            }
                            next_finalize_slot_unix = sapphire_now.saturating_add(
                                neat_zec_rofl::worker::sample_csprng_jitter_secs(
                                    neat_zec_rofl::worker::POISSON_FINALIZE_MIN_SECS,
                                    neat_zec_rofl::worker::POISSON_FINALIZE_MAX_SECS,
                                ),
                            );
                        }
                    }
                }
                std::thread::sleep(Duration::from_secs(poll_secs));
            }
        });
    }

    // Background oblivious Helius UserRegistry snapshot refresher (bulk getProgramAccounts every 120s)
    // Rejects empty cold-start snapshots and >50% shrink vs rolling high-watermark (fixes ZEC-P2-1 / M-3!).
    let helius_registry_snapshot = neat_zec_rofl::helius_ring::new_helius_registry_snapshot();
    {
        let snap_bg = Arc::clone(&helius_registry_snapshot);
        let urls_bg = sol_urls.clone();
        std::thread::spawn(move || {
            let mut high_water: usize = 0;
            loop {
                if let Ok(owners) = neat_zec_rofl::helius_ring::fetch_bulk_helius_registered_owners(&urls_bg) {
                    if !owners.is_empty() && (high_water == 0 || owners.len().saturating_mul(2) >= high_water) {
                        high_water = high_water.max(owners.len());
                        if let Ok(mut w) = snap_bg.write() {
                            *w = Some(owners);
                        }
                    }
                }
                std::thread::sleep(Duration::from_secs(120));
            }
        });
    }

    let state = ZecRelayState {
        pq_keypair: pq_kp,
        enclave_sol_seed: sol_ingress_seed,
        pow_difficulty_bits: cli.pow_difficulty_bits,
        inflight_submits: Arc::new(Mutex::new(HashMap::new())),
        seen_job_ids: Arc::new(Mutex::new(HashMap::new())),
        job_cursors,
        sapphire: sapphire_driver,
        zingo_ready,
        worker_last_heartbeat_unix: worker_hb,
        exit_gas_sponsor_sol,
        mode_b_enabled: cli.mode_b_enabled,
        solana_rpc_urls: sol_urls,
        helius_registry_snapshot,
    };

    let router = build_zec_relay_router(state);
    let Ok(listener) = tokio::net::TcpListener::bind(&cli.http_bind).await else {
        eprintln!("neat-zec-rofl: failed to bind {}", cli.http_bind);
        return ExitCode::FAILURE;
    };
    if axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>())
        .await
        .is_err()
    {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
