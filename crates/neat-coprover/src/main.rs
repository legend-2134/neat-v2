//! `neat-coprover` CLI: runs a production 3-party Rep3 co-prover operator node OR the
//! self-contained `--dry-run-fork` Arbitrum E2E integration harness.

use clap::Parser;
use neat_coprover::api::{build_router, ApiState};
use neat_coprover::config::NodeConfig;
use neat_coprover::dry_run_fork::{run_dry_run_fork, DryRunForkOpts};
use neat_coprover::store::JobStore;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Parser)]
#[command(
    name = "neat-coprover",
    version,
    about = "Neat v2 3-party Rep3 mTLS co-prover daemon (Arbitrum/Ethereum Native USDC + Railgun 01x02)"
)]
struct Cli {
    /// Path to JSON node configuration file (daemon mode).
    #[arg(long)]
    config: Option<PathBuf>,

    /// Run self-contained 3-party mTLS E2E dry-run harness (tests Clean PPOI PASS + Flagged ABORT-to-origin).
    #[arg(long)]
    dry_run_fork: bool,

    /// Arbitrum Anvil fork RPC URL for `--dry-run-fork` (e.g. `http://127.0.0.1:18545`).
    #[arg(long)]
    fork_rpc_url: Option<String>,

    /// Path to Track A `co-circom v0.10.0` binary for full Groth16 proving in `--dry-run-fork`.
    #[arg(long)]
    co_circom_bin: Option<PathBuf>,

    /// Path to Railgun `01x02.circom` (`circuits-v2/src/generated/01x02.circom`).
    #[arg(long)]
    circuit_01x02: Option<PathBuf>,

    /// Path to Railgun `circomlib` `node_modules` directory.
    #[arg(long)]
    circom_link_dir: Option<PathBuf>,

    /// Path to unmodified production Railgun `01x02.zkey`.
    #[arg(long)]
    zkey_01x02: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    if cli.dry_run_fork {
        let opts = DryRunForkOpts {
            fork_rpc_url: cli.fork_rpc_url,
            co_circom_bin: cli.co_circom_bin,
            circuit_01x02: cli.circuit_01x02,
            circom_link_dir: cli.circom_link_dir,
            zkey_01x02: cli.zkey_01x02,
        };
        match run_dry_run_fork(&opts).await {
            Ok(rep) => {
                println!("NEAT-COPROVER --dry-run-fork PASSED");
                println!("  live_unshield_fee_bps      : {}", rep.live_unshield_fee_bps);
                println!("  clean_primary_submitter    : party {}", rep.clean_job_primary_submitter);
                println!("  clean_mpc_rounds           : {}", rep.clean_mpc_rounds);
                println!("  clean_mpc_bytes_sent       : {} B", rep.clean_mpc_bytes_sent);
                println!("  clean_fork_verify          : {:?}", rep.clean_fork_verify_passed);
                println!("  clean_fork_tamper_rejected : {:?}", rep.clean_fork_tamper_rejected);
                println!("  flagged_aborted_to_origin  : {}", rep.flagged_aborted_to_origin);
                println!("  flagged_router_forbidden   : {}", rep.flagged_router_forbidden);
                println!("  flagged_fork_verify        : {:?}", rep.flagged_fork_verify_passed);
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("NEAT-COPROVER --dry-run-fork FAILED: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    let cfg: NodeConfig = match &cli.config {
        Some(path) => match std::fs::read_to_string(path)
            .map_err(|e| e.to_string())
            .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
        {
            Ok(c) => c,
            Err(e) => {
                eprintln!("failed to load config {}: {e}", path.display());
                return ExitCode::FAILURE;
            }
        },
        None => NodeConfig::default(),
    };

    let store = match JobStore::open(&cfg.db_path, &cfg.storage_key_hex) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to open SQLite job store {}: {e}", cfg.db_path.display());
            return ExitCode::FAILURE;
        }
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    match store.recover_interrupted_jobs(now) {
        Ok(n) if n > 0 => eprintln!("recovered {n} interrupted Proving jobs back to Dwelling"),
        Ok(_) => {}
        Err(e) => eprintln!("warning: job recovery check failed: {e}"),
    }

    let app = build_router(ApiState {
        party_id: cfg.party_id,
        store,
        allow_short_dwell: cfg.allow_short_dwell_for_test,
    });
    let listener = match tokio::net::TcpListener::bind(&cfg.http_bind).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("failed to bind {}: {e}", cfg.http_bind);
            return ExitCode::FAILURE;
        }
    };
    println!(
        "neat-coprover party={} listening on http://{} (MPC peer bind={})",
        cfg.party_id, cfg.http_bind, cfg.mpc_bind
    );
    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("server error: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
