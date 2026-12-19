//! `otc-board` server binary.

use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use otc_board::api::{router, spawn_pruner, system_clock, AppState};
use otc_board::board::{Board, BoardConfig};
use otc_board::rpc::JsonRpcSolana;
use solana_address::Address;

#[derive(Parser, Debug)]
#[command(name = "otc-board", about = "Neat OTC board: zero-custody XMR<->SOL offer board and handshake relay")]
struct Cli {
    /// Listen address.
    #[arg(long, env = "OTC_BIND", default_value = "127.0.0.1:8787")]
    bind: String,
    /// SQLite database path.
    #[arg(long, env = "OTC_DB", default_value = "otc-board.sqlite3")]
    db: String,
    /// Solana JSON-RPC URL (read-only: getBalance / getSlot).
    #[arg(long, env = "OTC_SOLANA_RPC", default_value = "http://127.0.0.1:8899")]
    solana_rpc: String,
    /// xmr-ptlc escrow program id (base58).
    #[arg(long, env = "OTC_PROGRAM_ID")]
    program_id: String,
    /// Trust the left-most X-Forwarded-For entry as the client IP (only behind your own proxy).
    #[arg(long, env = "OTC_TRUST_XFF", default_value_t = false)]
    trust_forwarded_for: bool,
    /// Pruning interval in seconds.
    #[arg(long, env = "OTC_PRUNE_SECS", default_value_t = 30)]
    prune_secs: u64,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let program_id = Address::from_str(&cli.program_id).map_err(|e| format!("--program-id: {e:?}"))?;
    let conn = otc_board::db::open(&cli.db)?;
    let rpc = Arc::new(JsonRpcSolana::new(&cli.solana_rpc));
    let board = Arc::new(Board::new(conn, rpc, BoardConfig::new(program_id)).map_err(|e| e.to_string())?);
    let clock = system_clock();
    spawn_pruner(board.clone(), clock.clone(), Duration::from_secs(cli.prune_secs.max(1)));
    let app = router(AppState { board, trust_forwarded_for: cli.trust_forwarded_for, clock });
    let addr: SocketAddr = cli.bind.parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    eprintln!("otc-board listening on http://{addr} (program {program_id})");
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
