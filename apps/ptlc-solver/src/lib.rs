//! Automated `xmr-ptlc` Liquidity Solver Daemon for Neat's Asymmetric Private Route.
//!
//! | module | purpose |
//! |---|---|
//! | [`config`] | solver configuration, `~/.config/xmr-sol-ptlc/solver.env` loader, defaults |
//! | [`wallet`] | isolated SOL + XMR wallet loader/init with `0600` & forbidden-key guards |
//! | [`oracle`] | multi-source XMR/SOL reference pricing (Kraken, Bitfinex, CoinGecko) + fail-closed circuit breaker |
//! | [`risk`] | hard config-enforced risk caps (`MAX_FILL_SOL`, concurrency, daily volume, SOL reserve) |
//! | [`store`] | crash-safe SQLite WAL state journal with AEAD-encrypted per-swap secrets |
//! | [`chain`] | Solana RPC trait + JSON-RPC impl with dry-run broadcast hard-block |
//! | [`monero`] | Monero node lock verification (`get_transactions` + `get_outs` + >= 10 confs) & `monero-oxide` sweep |
//! | [`solver`] | automated quote publisher + full atomic PTLC maker state machine |

pub mod chain;
pub mod config;
pub mod monero;
pub mod oracle;
pub mod risk;
pub mod solver;
pub mod store;
pub mod wallet;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("config: {0}")]
    Config(String),
    #[error("wallet guard: {0}")]
    WalletGuard(String),
    #[error("oracle: {0}")]
    Oracle(String),
    #[error("board: {0}")]
    Board(String),
    #[error("solana: {0}")]
    Chain(String),
    #[error("monerod: {0}")]
    Node(String),
    #[error("monero sweep: {0}")]
    Sweep(String),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("store: {0}")]
    Store(String),
    #[error("dry-run blocked: {0}")]
    DryRun(String),
}

impl From<maker_daemon::Error> for Error {
    fn from(e: maker_daemon::Error) -> Self {
        match e {
            maker_daemon::Error::BoardApi { status, code, message } => {
                Error::Board(format!("api {status} {code}: {message}"))
            }
            maker_daemon::Error::Board(s) => Error::Board(s),
            maker_daemon::Error::Chain(s) => Error::Chain(s),
            maker_daemon::Error::Node(s) => Error::Node(s),
            maker_daemon::Error::Protocol(s) => Error::Protocol(s),
            maker_daemon::Error::Journal(s) => Error::Store(s),
            maker_daemon::Error::Config(s) => Error::Config(s),
            maker_daemon::Error::DryRun(s) => Error::DryRun(s),
        }
    }
}

impl From<otc_board::wire::WireError> for Error {
    fn from(e: otc_board::wire::WireError) -> Self {
        Error::Protocol(e.to_string())
    }
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Store(e.to_string())
    }
}
