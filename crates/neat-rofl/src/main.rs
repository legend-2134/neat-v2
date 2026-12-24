//! `neat-rofl` CLI: Oasis ROFL enclave daemon (`--local-dev-mock` or `/run/rofl-appd.sock`)
//! and `--dry-run-fork` Arbitrum E2E verification harness.

use clap::Parser;
use neat_coprover::config::RAILGUN_01X02_VKEY_IPFS;
use neat_rofl::appd::{RoflAppdClient, DEFAULT_APPD_SOCKET};
use neat_rofl::daemon::{spawn_worker_loop, DaemonConfig, DEFAULT_PPOI_AGGREGATOR_URL};
use neat_rofl::logging::AuditLogger;
use neat_rofl::queue::{
    build_relay_router, IpRateLimiter, RelayApiState, SapphireRelayForwarder,
    DEFAULT_POW_DIFFICULTY_BITS, DEFAULT_RATE_LIMIT_BURST, DEFAULT_RATE_LIMIT_REFILL_SECS,
};
use neat_rofl::solana_screen::{
    SolanaScreenConfig, SolanaScreeningEngine, DEFAULT_GOPLUS_SOLANA_API_BASE,
    DEFAULT_OFAC_SOLANA_FEED_URL, SOLANA_MAINNET_RPC_FALLBACKS,
};
use neat_rofl::worker::{
    run_full_arbitrum_pipeline_fork_e2e, run_rofl_dry_run_fork, RoflDryRunForkOpts,
    RoflProverEngine,
};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

#[derive(Debug, Parser)]
#[command(
    name = "neat-rofl",
    version,
    about = "Neat v2 hardened multi-replica Oasis ROFL TDX prover daemon"
)]
struct Cli {
    /// Run full `--dry-run-fork` E2E verification (X25519 + PPOI gate + 01x02.zkey prove + Arbitrum fork verify + Zero-PII audit).
    #[arg(long)]
    dry_run_fork: bool,

    /// Run complete unbroken Arbitrum One Anvil fork pipeline (`deployAndShield -> Railgun Shield -> +3600s -> transact -> NeatExitRouter -> MayanForwarder2 -> MayanSwift V2`).
    #[arg(long)]
    full_pipeline_e2e: bool,

    /// Path to compiled `contracts/evm/out` artifacts for `--full-pipeline-e2e`.
    #[arg(long, default_value = "contracts/evm/out")]
    contracts_out_dir: PathBuf,

    /// Use deterministic in-memory mock instead of `/run/rofl-appd.sock` (dev/test ONLY).
    #[arg(long)]
    local_dev_mock: bool,

    /// Path to Oasis ROFL `appd` Unix Domain Socket.
    #[arg(long, default_value = DEFAULT_APPD_SOCKET)]
    appd_socket: PathBuf,

    /// Replica index for deterministic submission staggering (`replica_index * 15s`).
    #[arg(long, default_value_t = 0)]
    replica_index: u32,

    /// Optional HTTPS/HTTP relay bind address for `POST /v1/jobs`.
    #[arg(long, default_value = "0.0.0.0:8080")]
    http_bind: String,

    /// Stateless SHA-256 Hashcash PoW difficulty (`X-Neat-Pow` leading zero bits) for `POST /v1/jobs`.
    #[arg(long, default_value_t = DEFAULT_POW_DIFFICULTY_BITS)]
    pow_difficulty_bits: u32,

    /// Arbitrum Anvil fork RPC URL for `--dry-run-fork` (e.g. `http://127.0.0.1:18545`).
    #[arg(long)]
    fork_rpc_url: Option<String>,

    /// Path to unmodified Railgun `01x02.wasm`.
    #[arg(long, default_value = "/app/artifacts/01x02.wasm")]
    wasm_01x02: PathBuf,

    /// Path to unmodified Railgun `01x02.zkey`.
    #[arg(long, default_value = "/app/artifacts/01x02.zkey")]
    zkey_01x02: PathBuf,

    /// Oasis Sapphire RPC URL for `NeatJobQueue.getPendingJobs` polling.
    #[arg(long, env = "SAPPHIRE_RPC_URL")]
    sapphire_rpc_url: Option<String>,

    /// Oasis Sapphire `NeatJobQueue.sol` contract address.
    #[arg(long, env = "SAPPHIRE_JOB_QUEUE")]
    sapphire_job_queue: Option<String>,

    /// Arbitrum One RPC URL for ingress shielding, Merkle sync, and Mode B submission.
    #[arg(long, env = "ARB_RPC_URL", default_value = "https://arb1.arbitrum.io/rpc")]
    arb_rpc_url: String,

    /// Ethereum Mainnet read RPC URL for balance/code/rootHistory/receipt queries.
    #[arg(long, env = "ETH_RPC_URL", default_value = "https://ethereum-rpc.publicnode.com")]
    eth_rpc_url: String,

    /// Ethereum Mainnet private RPC URL (Flashbots Protect) for Mode B submission.
    #[arg(long, env = "ETH_PRIVATE_RPC_URL", default_value = "https://rpc.flashbots.net/fast")]
    eth_private_rpc_url: String,

    /// Railgun PPOI aggregator URL (fail-closed compliance gate).
    #[arg(long, env = "PPOI_URL", default_value = DEFAULT_PPOI_AGGREGATOR_URL)]
    ppoi_url: String,

    /// Solana Mainnet RPC URL(s) (comma-separated) for enclave 0-hop + 1-hop deposit origin resolution.
    #[arg(long, env = "SOLANA_RPC_URL", default_value = SOLANA_MAINNET_RPC_FALLBACKS[0])]
    solana_rpc_url: String,

    /// Optional external Solana KYT API URL (e.g., Range Risk API, TRM Labs, Chainalysis, or gateway).
    #[arg(long, env = "SOLANA_KYT_URL")]
    solana_kyt_url: Option<String>,

    /// Optional `X-API-KEY` header sent to `SOLANA_KYT_URL`.
    #[arg(long, env = "SOLANA_KYT_API_KEY")]
    solana_kyt_api_key: Option<String>,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    if cli.full_pipeline_e2e {
        let rpc = match cli.fork_rpc_url {
            Some(r) => r,
            None => {
                eprintln!("--full-pipeline-e2e requires --fork-rpc-url http://127.0.0.1:18545");
                return ExitCode::FAILURE;
            }
        };
        match run_full_arbitrum_pipeline_fork_e2e(
            &rpc,
            &cli.wasm_01x02,
            &cli.zkey_01x02,
            &cli.contracts_out_dir,
        )
        .await
        {
            Ok(rep) => {
                println!("NEAT-ROFL --full-pipeline-e2e PASSED");
                println!("  factory_addr               : {}", rep.factory_addr);
                println!("  router_addr                : {}", rep.router_addr);
                println!("  predicted_forwarder        : {}", rep.predicted_forwarder);
                println!("  ingress_submitter_addr     : {}", rep.ingress_submitter_addr);
                println!("  egress_submitter_addr      : {}", rep.egress_submitter_addr);
                println!("  sapphire_submitter_addr    : {}", rep.sapphire_submitter_addr);
                println!("  shield_tx_from             : {}", rep.shield_tx_from);
                println!("  transact_tx_from           : {}", rep.transact_tx_from);
                println!("  exit_tx_from               : {}", rep.exit_tx_from);
                println!(
                    "  railgun_shield             : tree={} leaf={} value={} change_utxo={}",
                    rep.shield_tree_number,
                    rep.shield_leaf_index,
                    rep.shielded_value_usdc,
                    rep.change_utxo_usdc
                );
                println!("  effective_dwell_unix       : {}", rep.effective_dwell_unix);
                println!("  witness_ms                 : {:.2} ms", rep.witness_ms);
                println!("  groth16_prove_ms           : {:.2} ms", rep.prove_ms);
                println!("  transact_tx_hash           : {}", rep.transact_tx_hash);
                println!("  exit_tx_hash               : {}", rep.exit_tx_hash);
                println!("  mayan_order_hash           : {}", rep.mayan_order_hash);
                println!(
                    "  mayan_events               : ForwardedERC20={} OrderCreated={}",
                    rep.forwarded_erc20_emitted, rep.order_created_emitted
                );
                println!(
                    "  zero_balance_invariants    : fwd_usdc={} router_usdc={} exit_eoa_eth={}",
                    rep.forwarder_usdc_after, rep.router_usdc_after, rep.exit_eoa_eth_wei
                );
                println!(
                    "  zero_pii_log_audit_passed  : {}",
                    rep.zero_pii_log_audit_passed
                );
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("NEAT-ROFL --full-pipeline-e2e FAILED: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    if cli.dry_run_fork {
        let opts = RoflDryRunForkOpts {
            fork_rpc_url: cli.fork_rpc_url,
            wasm_01x02: cli.wasm_01x02,
            zkey_01x02: cli.zkey_01x02,
        };
        match run_rofl_dry_run_fork(&opts).await {
            Ok(rep) => {
                println!("NEAT-ROFL --dry-run-fork PASSED");
                println!("  live_unshield_fee_bps      : {}", rep.live_unshield_fee_bps);
                println!("  x25519_pubkey              : {}", rep.x25519_pubkey_hex);
                println!("  ingress_submitter_addr     : {}", rep.ingress_submitter_addr_hex);
                println!("  egress_submitter_addr      : {}", rep.egress_submitter_addr_hex);
                println!("  sapphire_submitter_addr    : {}", rep.sapphire_submitter_addr_hex);
                println!("  clean_witness_ms           : {:.2} ms", rep.clean_witness_ms);
                println!("  clean_groth16_prove_ms     : {:.2} ms", rep.clean_prove_ms);
                println!(
                    "  clean_total_prove_ms       : {:.2} ms",
                    rep.clean_witness_ms + rep.clean_prove_ms
                );
                println!(
                    "  clean_local_verify_ms      : {:.2} ms",
                    rep.clean_local_verify_ms
                );
                println!("  clean_fork_verify          : {:?}", rep.clean_fork_verify);
                println!(
                    "  clean_fork_tamper_rejected : {:?}",
                    rep.clean_fork_tamper_rejected
                );
                println!(
                    "  flagged_aborted_to_origin  : {}",
                    rep.flagged_aborted_to_origin
                );
                println!(
                    "  flagged_sapphire_status    : {}",
                    rep.flagged_sapphire_status
                );
                println!(
                    "  flagged_router_forbidden   : {}",
                    rep.flagged_router_forbidden
                );
                println!("  flagged_fork_verify        : {:?}", rep.flagged_fork_verify);
                println!(
                    "  zero_pii_log_audit_passed  : {}",
                    rep.zero_pii_log_audit_passed
                );
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("NEAT-ROFL --dry-run-fork FAILED: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    let logger = AuditLogger::stdout();
    let appd = if cli.local_dev_mock {
        RoflAppdClient::local_dev_mock("local-daemon")
    } else {
        RoflAppdClient::unix(&cli.appd_socket)
    };

    let mut keys_opt = None;
    for attempt in 1..=5u32 {
        match appd.derive_enclave_keys().await {
            Ok(k) => {
                keys_opt = Some(k);
                break;
            }
            Err(e) => {
                logger.log("0x00000000", 0, "boot_keys", &e);
                if attempt < 5 {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                }
            }
        }
    }
    let Some(keys) = keys_opt else {
        return ExitCode::FAILURE;
    };

    let mut metadata_ok = false;
    for attempt in 1..=5u32 {
        match appd
            .publish_boot_metadata(&keys, RAILGUN_01X02_VKEY_IPFS)
            .await
        {
            Ok(_) => {
                metadata_ok = true;
                break;
            }
            Err(e) => {
                logger.log("0x00000000", 0, "boot_metadata", &e);
                if attempt < 5 {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                }
            }
        }
    }
    if !metadata_ok {
        return ExitCode::FAILURE;
    }
    logger.log("0x00000000", 0, "boot", "ready");
    let keys = Arc::new(keys);
    let relayed_jobs = Arc::new(Mutex::new(Vec::new()));
    let solana_screen = Arc::new(SolanaScreeningEngine::new(SolanaScreenConfig {
        solana_rpc_url: cli.solana_rpc_url.clone(),
        goplus_api_base: DEFAULT_GOPLUS_SOLANA_API_BASE.to_string(),
        ofac_feed_url: DEFAULT_OFAC_SOLANA_FEED_URL.to_string(),
        external_kyt_url: cli.solana_kyt_url.clone(),
        external_kyt_api_key: cli.solana_kyt_api_key.clone(),
    }));

    let sapphire_relay = cli
        .sapphire_job_queue
        .as_ref()
        .filter(|q| !q.trim().is_empty())
        .map(|q| SapphireRelayForwarder {
            appd: appd.clone(),
            queue_contract_hex: q.trim().to_string(),
        });

    if let (Some(sapphire_rpc), Some(sapphire_queue)) = (
        cli.sapphire_rpc_url
            .as_ref()
            .filter(|s| !s.trim().is_empty()),
        cli.sapphire_job_queue
            .as_ref()
            .filter(|s| !s.trim().is_empty()),
    ) {
        match RoflProverEngine::load(&cli.wasm_01x02, &cli.zkey_01x02) {
            Ok(engine) => {
                logger.log("0x00000000", 0, "boot_prover", "ready");
                let _worker = spawn_worker_loop(
                    DaemonConfig {
                        sapphire_rpc_url: sapphire_rpc.trim().to_string(),
                        sapphire_job_queue: sapphire_queue.trim().to_string(),
                        arb_rpc_url: cli.arb_rpc_url.clone(),
                        eth_rpc_url: cli.eth_rpc_url.clone(),
                        eth_private_rpc_url: cli.eth_private_rpc_url.clone(),
                        ppoi_url: cli.ppoi_url.clone(),
                        replica_index: cli.replica_index,
                        poll_interval_secs: 15,
                        ppoi_grace_window_secs: 900,
                    },
                    appd.clone(),
                    keys.clone(),
                    Arc::new(engine),
                    solana_screen.clone(),
                    relayed_jobs.clone(),
                    logger.clone(),
                );
            }
            Err(e) => {
                logger.log("0x00000000", 0, "boot_prover", &e);
                return ExitCode::FAILURE;
            }
        }
    }

    let app = build_relay_router(RelayApiState {
        replica_index: cli.replica_index,
        x25519_pubkey_hex: keys.x25519_pubkey_hex(),
        ingress_submitter_addr_hex: keys.ingress_submitter_address_hex(),
        egress_submitter_addr_hex: keys.egress_submitter_address_hex(),
        sapphire_submitter_addr_hex: keys.sapphire_submitter_address_hex(),
        pow_difficulty_bits: cli.pow_difficulty_bits,
        rate_limiter: Arc::new(Mutex::new(IpRateLimiter::new(
            DEFAULT_RATE_LIMIT_BURST,
            DEFAULT_RATE_LIMIT_REFILL_SECS,
        ))),
        logger: logger.clone(),
        relayed_jobs,
        sapphire_relay,
        solana_screen: Some(solana_screen),
    });

    let listener = match tokio::net::TcpListener::bind(&cli.http_bind).await {
        Ok(l) => l,
        Err(_) => {
            logger.log("0x00000000", 0, "boot_bind", "bind_failed");
            return ExitCode::FAILURE;
        }
    };
    if axum::serve(listener, app).await.is_err() {
        logger.log("0x00000000", 0, "serve", "terminated");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
