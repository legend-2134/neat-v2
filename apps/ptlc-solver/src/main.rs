//! `ptlc-solver` daemon binary.
//!
//! Defaults to `--dry-run` (paper mode): fetches live multi-source XMR/SOL prices, runs the
//! fail-closed circuit breaker, checks `neat-otc-board` / Solana RPC / Monero node health,
//! and logs simulated signed quotes without posting offers or spending a single lamport.
//!
//! Flip to `--live` only after inspecting dry-run logs and funding the dedicated isolated
//! solver wallet (`~/.config/xmr-sol-ptlc/secrets/ptlc-solver-sol.json`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use clap::{Parser, Subcommand};
use maker_daemon::board_client::BoardClient;
use maker_daemon::monero::UreqTransport;
use solana_address::Address;
use xmr_core::monero::Network;
use xmr_core::node_rpc::MoneroNodeRpc;

use ptlc_solver::chain::JsonRpcSolverChain;
use ptlc_solver::config::{
    format_sol, format_xmr, home_dir, load_env_file, parse_sol_to_lamports, parse_xmr_to_piconeros,
    redact_url, RunMode, SolverConfig, DEFAULT_MONEROD_URL, DEFAULT_OTC_BOARD_URL,
    DEFAULT_PROGRAM_ID, DEFAULT_SOLANA_RPC_URL,
};
use ptlc_solver::oracle::{MultiSourceOracle, UreqGet};
use ptlc_solver::solver::PtlcSolver;
use ptlc_solver::store::SolverStore;
use ptlc_solver::wallet::{init_isolated_wallets, load_isolated_wallets};
use ptlc_solver::Error;

#[derive(Parser, Debug)]
#[command(
    name = "ptlc-solver",
    about = "Automated xmr-ptlc Liquidity Solver Daemon for Neat (dry-run by default; pass --live to quote & execute)."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Command>,

    /// Path to 0600 env file (default: ~/.config/xmr-sol-ptlc/solver.env).
    #[arg(long)]
    env_file: Option<PathBuf>,

    /// Run in dry-run / paper mode (default; never posts offers or broadcasts txs).
    #[arg(long, conflicts_with = "live")]
    dry_run: bool,

    /// Enable live offer publishing and atomic PTLC execution.
    #[arg(long)]
    live: bool,

    /// Run a single tick and exit (useful for smoke tests).
    #[arg(long)]
    once: bool,

    /// Local neat-otc-board URL (default: http://127.0.0.1:8787).
    #[arg(long)]
    otc_board_url: Option<String>,

    /// Solana RPC URL (also read from SOLANA_RPC_URL in solver.env).
    #[arg(long)]
    solana_rpc_url: Option<String>,

    /// Monero daemon URL (also read from MONEROD_URL in solver.env).
    #[arg(long)]
    monerod_url: Option<String>,

    /// xmr-ptlc program id (default: 69SqWpCE3NTdFzAQ7hrJrtADp8akAPhasDpCXs7FLK8c).
    #[arg(long)]
    program_id: Option<String>,

    /// Monero network: mainnet | stagenet | testnet.
    #[arg(long)]
    network: Option<String>,

    /// Dedicated isolated Solana solver wallet path (0600).
    #[arg(long)]
    sol_wallet: Option<PathBuf>,

    /// Dedicated isolated Monero solver wallet path (0600).
    #[arg(long)]
    xmr_wallet: Option<PathBuf>,

    /// SQLite crash-safe journal path (default: ~/.local/share/neat-ptlc-solver/solver.db).
    #[arg(long)]
    db: Option<PathBuf>,

    /// Spread over mid in bps (default: 50).
    #[arg(long)]
    spread_bps: Option<u32>,

    /// Minimum fill size in XMR (default: 0.05).
    #[arg(long)]
    min_fill_xmr: Option<String>,

    /// Maximum single fill in SOL (default: 2.0).
    #[arg(long)]
    max_fill_sol: Option<String>,

    /// Maximum concurrent active escrows (default: 2).
    #[arg(long)]
    max_concurrent_escrows: Option<usize>,

    /// Maximum daily SOL volume (default: 10.0).
    #[arg(long)]
    max_daily_volume_sol: Option<String>,

    /// Untouched SOL gas reserve (default: 0.15).
    #[arg(long)]
    min_sol_reserve: Option<String>,

    /// Quote expiry TTL in seconds (default: 120).
    #[arg(long)]
    quote_ttl_secs: Option<u64>,

    /// Enable optional SOL_TO_XMR side quoting in addition to XMR_TO_SOL.
    #[arg(long)]
    enable_sol_to_xmr: bool,

    /// Poll interval in seconds (default: 5).
    #[arg(long)]
    poll_secs: Option<u64>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Generate dedicated isolated 0600 SOL + XMR solver hot wallets (never overwrites, never prints keys).
    InitWallets {
        #[arg(long)]
        sol_wallet: Option<PathBuf>,
        #[arg(long)]
        xmr_wallet: Option<PathBuf>,
        #[arg(long, default_value = "mainnet")]
        network: String,
    },
}

fn main() {
    if let Err(e) = run(Cli::parse()) {
        eprintln!("[ptlc-solver] fatal: {e}");
        std::process::exit(1);
    }
}

fn parse_network(s: &str) -> Result<Network, Error> {
    match s {
        "mainnet" => Ok(Network::Mainnet),
        "stagenet" => Ok(Network::Stagenet),
        "testnet" => Ok(Network::Testnet),
        other => Err(Error::Config(format!("unknown network {other:?}"))),
    }
}

fn get_opt<'a>(cli_val: Option<&'a str>, env_file: &'a HashMap<String, String>, key: &str) -> Option<String> {
    if let Some(v) = cli_val {
        return Some(v.to_string());
    }
    if let Ok(v) = std::env::var(key) {
        if !v.trim().is_empty() {
            return Some(v);
        }
    }
    env_file.get(key).filter(|v| !v.trim().is_empty()).cloned()
}

fn run(cli: Cli) -> Result<(), Error> {
    let home = home_dir()?;
    let default_cfg = SolverConfig::default_with_home(&home)?;

    if let Some(Command::InitWallets { sol_wallet, xmr_wallet, network }) = cli.cmd {
        let sol_path = sol_wallet.unwrap_or(default_cfg.sol_wallet_path);
        let xmr_path = xmr_wallet.unwrap_or(default_cfg.xmr_wallet_path);
        let net = parse_network(&network)?;
        let (sol_pub, xmr_addr) = init_isolated_wallets(&sol_path, &xmr_path, net)?;
        println!("initialized dedicated isolated solver wallets (0600):");
        println!("  SOL wallet : {} ({})", sol_path.display(), sol_pub);
        println!("  XMR wallet : {} ({})", xmr_path.display(), xmr_addr);
        return Ok(());
    }

    let env_path = cli
        .env_file
        .clone()
        .unwrap_or_else(|| home.join(".config/xmr-sol-ptlc/solver.env"));
    let env_map = load_env_file(&env_path)?;

    let cfg = build_config(&cli, &env_map, default_cfg)?;
    cfg.validate()?;

    let wallets = load_isolated_wallets(&cfg.sol_wallet_path, &cfg.xmr_wallet_path, cfg.network)?;
    let seal_key = wallets.db_seal_key();
    let store = SolverStore::open(&cfg.db_path, seal_key)?;

    let board = BoardClient::new(&cfg.otc_board_url);
    let chain = JsonRpcSolverChain::new(&cfg.solana_rpc_url, cfg.mode == RunMode::DryRun);
    let node = MoneroNodeRpc::new(&cfg.monerod_url, UreqTransport::new())
        .map_err(|e| Error::Node(e.to_string()))?;
    let oracle = MultiSourceOracle::new(cfg.oracle.clone(), UreqGet::new());

    println!(
        "[ptlc-solver] starting mode={:?} sol_wallet={} xmr_sweep_addr={} program={} board={} solana_rpc={} monerod={} db={} env_file={}",
        cfg.mode,
        wallets.sol_pubkey(),
        wallets.xmr_wallet.address(),
        cfg.program_id,
        cfg.otc_board_url,
        redact_url(&cfg.solana_rpc_url),
        redact_url(&cfg.monerod_url),
        cfg.db_path.display(),
        env_display(&env_path),
    );
    println!(
        "[ptlc-solver] risk_caps max_fill={} SOL max_concurrent={} max_daily={} SOL min_reserve={} SOL spread={} bps ttl={}s confs={} max_div={} bps max_stale={}s max_vol24h={} bps",
        format_sol(cfg.risk.max_fill_sol_lamports),
        cfg.risk.max_concurrent_escrows,
        format_sol(cfg.risk.max_daily_volume_lamports),
        format_sol(cfg.risk.min_sol_reserve_lamports),
        cfg.spread_bps,
        cfg.quote_ttl_secs,
        cfg.required_xmr_confs,
        cfg.oracle.max_divergence_bps,
        cfg.oracle.max_staleness_secs,
        cfg.oracle.max_24h_volatility_bps,
    );

    if cfg.mode == RunMode::DryRun {
        println!("[ptlc-solver] DRY-RUN / PAPER MODE ACTIVE: zero offers posted, zero transactions signed or broadcast.");
    }

    // Startup connectivity summary (read-only).
    match board.list_offers() {
        Ok(o) => println!("[ptlc-solver] startup board=ok live_offers={}", o.len()),
        Err(e) => eprintln!("[ptlc-solver] startup board=warn ({e})"),
    }
    match node.get_info() {
        Ok(i) => println!(
            "[ptlc-solver] startup monerod=ok height={} synced={} network={:?}",
            i.height, i.synchronized, i.network
        ),
        Err(e) => eprintln!("[ptlc-solver] startup monerod=warn ({e})"),
    }

    let mut solver = PtlcSolver::new(cfg, wallets, board, chain, node, oracle, store)?;
    let poll_secs = solver.cfg.poll_secs.max(1);
    let mut first = true;

    loop {
        let res = if first {
            first = false;
            solver.tick_force_oracle()
        } else {
            solver.tick()
        };
        match res {
            Ok(rep) => {
                if let Some(q) = &rep.oracle_quote {
                    let xmr_per_sol = (q.median_rate_piconeros_per_sol as f64) / 1e12;
                    let sol_per_xmr = if xmr_per_sol > 0.0 { 1.0 / xmr_per_sol } else { 0.0 };
                    println!(
                        "[ptlc-solver] tick ts={} mode={:?} oracle=HEALTHY sources=[{}] xmr_usd={:.2} sol_usd={:.2} mid_xmr_per_sol={:.6} mid_sol_per_xmr={:.4} div={}bps vol24h={}bps bal={} SOL active_swaps={} daily_vol={} SOL",
                        rep.now_unix,
                        rep.mode,
                        q.sources.join(","),
                        q.median_xmr_usd,
                        q.median_sol_usd,
                        xmr_per_sol,
                        sol_per_xmr,
                        q.divergence_bps,
                        q.max_volatility_24h_bps,
                        format_sol(rep.wallet_balance_lamports),
                        rep.active_swaps,
                        format_sol(rep.daily_volume_lamports),
                    );
                } else if let Some(trip) = &rep.breaker_trip {
                    eprintln!(
                        "[ptlc-solver] tick ts={} mode={:?} oracle=CIRCUIT_OPEN reason=\"{trip}\" pulled_offers={} active_swaps={}",
                        rep.now_unix,
                        rep.mode,
                        rep.cancelled_offers.len(),
                        rep.active_swaps,
                    );
                }

                for sim in &rep.simulated_quotes {
                    let min_xmr = otc_board::wire::xmr_for(sim.rate_piconeros_per_sol, sim.min_sol_lamports).unwrap_or(0);
                    let max_xmr = otc_board::wire::xmr_for(sim.rate_piconeros_per_sol, sim.max_sol_lamports).unwrap_or(0);
                    println!(
                        "[ptlc-solver] DRY-RUN simulated_quote side={} offer_id={} rate={} XMR/SOL min={} SOL ({} XMR) max={} SOL ({} XMR) confs={} ttl={}s expires={}",
                        sim.side.as_str(),
                        sim.offer_id,
                        format_xmr(sim.rate_piconeros_per_sol),
                        format_sol(sim.min_sol_lamports),
                        format_xmr(min_xmr),
                        format_sol(sim.max_sol_lamports),
                        format_xmr(max_xmr),
                        sim.required_xmr_confs,
                        sim.expires_at_unix.saturating_sub(rep.now_unix),
                        sim.expires_at_unix,
                    );
                }

                for pub_o in &rep.published_offers {
                    println!(
                        "[ptlc-solver] LIVE published_offer side={} offer_id={} rate={} XMR/SOL min={} SOL max={} SOL expires={}",
                        pub_o.side.as_str(),
                        pub_o.offer_id,
                        format_xmr(pub_o.rate_piconeros_per_sol),
                        format_sol(pub_o.min_sol_lamports),
                        format_sol(pub_o.max_sol_lamports),
                        pub_o.expires_at_unix,
                    );
                }

                for c in &rep.cancelled_offers {
                    println!("[ptlc-solver] cancelled_offer offer_id={c}");
                }
                for (sid, why) in &rep.rejected_rooms {
                    eprintln!("[ptlc-solver] rejected_room swap_id={sid} reason=\"{why}\"");
                }
                for sw in solver.swaps().filter(|s| !s.phase.is_terminal()) {
                    println!(
                        "[ptlc-solver] swap id={} phase={:?} sol={} pda={} note=\"{}\"",
                        sw.room.swap_id,
                        sw.phase,
                        format_sol(sw.room.sol_lamports),
                        sw.escrow_pda,
                        sw.last_note,
                    );
                }
            }
            Err(e) => {
                eprintln!("[ptlc-solver] tick error: {e}");
            }
        }

        if cli.once {
            break;
        }
        std::thread::sleep(Duration::from_secs(poll_secs));
    }

    Ok(())
}

fn env_display(p: &Path) -> String {
    if p.exists() {
        p.display().to_string()
    } else {
        format!("{} (absent)", p.display())
    }
}

fn build_config(
    cli: &Cli,
    env_map: &HashMap<String, String>,
    mut cfg: SolverConfig,
) -> Result<SolverConfig, Error> {
    cfg.mode = if cli.live && !cli.dry_run {
        RunMode::Live
    } else {
        RunMode::DryRun
    };

    cfg.otc_board_url = get_opt(cli.otc_board_url.as_deref(), env_map, "OTC_BOARD_URL")
        .unwrap_or_else(|| DEFAULT_OTC_BOARD_URL.to_string());
    cfg.solana_rpc_url = get_opt(cli.solana_rpc_url.as_deref(), env_map, "SOLANA_RPC_URL")
        .unwrap_or_else(|| DEFAULT_SOLANA_RPC_URL.to_string());
    cfg.monerod_url = get_opt(cli.monerod_url.as_deref(), env_map, "MONEROD_URL")
        .unwrap_or_else(|| DEFAULT_MONEROD_URL.to_string());

    let pid_str = get_opt(cli.program_id.as_deref(), env_map, "XMR_PTLC_PROGRAM_ID")
        .unwrap_or_else(|| DEFAULT_PROGRAM_ID.to_string());
    cfg.program_id = Address::from_str(&pid_str)
        .map_err(|e| Error::Config(format!("invalid program_id {pid_str:?}: {e:?}")))?;

    if let Some(net) = get_opt(cli.network.as_deref(), env_map, "MONERO_NETWORK") {
        cfg.network = parse_network(&net)?;
    }

    if let Some(p) = cli
        .sol_wallet
        .clone()
        .or_else(|| get_opt(None, env_map, "SOLVER_SOL_WALLET").map(PathBuf::from))
    {
        cfg.sol_wallet_path = p;
    }
    if let Some(p) = cli
        .xmr_wallet
        .clone()
        .or_else(|| get_opt(None, env_map, "SOLVER_XMR_WALLET").map(PathBuf::from))
    {
        cfg.xmr_wallet_path = p;
    }
    if let Some(p) = cli
        .db
        .clone()
        .or_else(|| get_opt(None, env_map, "SOLVER_DB_PATH").map(PathBuf::from))
    {
        cfg.db_path = p;
    }

    if let Some(v) = cli.spread_bps {
        cfg.spread_bps = v;
    } else if let Some(s) = get_opt(None, env_map, "SPREAD_BPS") {
        cfg.spread_bps = s
            .parse()
            .map_err(|_| Error::Config(format!("bad SPREAD_BPS {s:?}")))?;
    }

    if let Some(s) = get_opt(cli.min_fill_xmr.as_deref(), env_map, "MIN_FILL_XMR") {
        cfg.min_fill_xmr_piconeros = parse_xmr_to_piconeros(&s)?;
    }
    if let Some(s) = get_opt(cli.max_fill_sol.as_deref(), env_map, "MAX_FILL_SOL") {
        cfg.risk.max_fill_sol_lamports = parse_sol_to_lamports(&s)?;
    }
    if let Some(v) = cli.max_concurrent_escrows {
        cfg.risk.max_concurrent_escrows = v;
    } else if let Some(s) = get_opt(None, env_map, "MAX_CONCURRENT_ESCROWS") {
        cfg.risk.max_concurrent_escrows = s
            .parse()
            .map_err(|_| Error::Config(format!("bad MAX_CONCURRENT_ESCROWS {s:?}")))?;
    }
    if let Some(s) = get_opt(cli.max_daily_volume_sol.as_deref(), env_map, "MAX_DAILY_VOLUME_SOL") {
        cfg.risk.max_daily_volume_lamports = parse_sol_to_lamports(&s)?;
    }
    if let Some(s) = get_opt(cli.min_sol_reserve.as_deref(), env_map, "MIN_SOL_RESERVE") {
        cfg.risk.min_sol_reserve_lamports = parse_sol_to_lamports(&s)?;
    }
    if let Some(v) = cli.quote_ttl_secs {
        cfg.quote_ttl_secs = v;
    } else if let Some(s) = get_opt(None, env_map, "QUOTE_TTL_SECS") {
        cfg.quote_ttl_secs = s
            .parse()
            .map_err(|_| Error::Config(format!("bad QUOTE_TTL_SECS {s:?}")))?;
    }
    if cli.enable_sol_to_xmr
        || get_opt(None, env_map, "ENABLE_SOL_TO_XMR")
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    {
        cfg.enable_sol_to_xmr = true;
    }
    if let Some(v) = cli.poll_secs {
        cfg.poll_secs = v;
    } else if let Some(s) = get_opt(None, env_map, "POLL_SECS") {
        cfg.poll_secs = s
            .parse()
            .map_err(|_| Error::Config(format!("bad POLL_SECS {s:?}")))?;
    }
    if let Some(s) = get_opt(None, env_map, "MAX_DIVERGENCE_BPS") {
        cfg.oracle.max_divergence_bps = s
            .parse()
            .map_err(|_| Error::Config(format!("bad MAX_DIVERGENCE_BPS {s:?}")))?;
    }
    if let Some(s) = get_opt(None, env_map, "MAX_STALENESS_SECS") {
        cfg.oracle.max_staleness_secs = s
            .parse()
            .map_err(|_| Error::Config(format!("bad MAX_STALENESS_SECS {s:?}")))?;
    }
    if let Some(s) = get_opt(None, env_map, "MAX_24H_VOLATILITY_BPS") {
        cfg.oracle.max_24h_volatility_bps = s
            .parse()
            .map_err(|_| Error::Config(format!("bad MAX_24H_VOLATILITY_BPS {s:?}")))?;
    }

    Ok(cfg)
}
