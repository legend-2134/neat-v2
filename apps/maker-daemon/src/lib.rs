//! OTC maker daemon for XMR_TO_SOL offers (maker = escrow Bob, the SOL funder).
//!
//! | module | purpose |
//! |---|---|
//! | [`maker`] | per-swap state machine (handshake, escrow, lock check, co-sign, sweep, refund) |
//! | [`escrow`] | self-contained escrow layout + instruction / transaction builders |
//! | [`chain`] | Solana access trait + JSON-RPC impl (refuses to broadcast in dry-run) |
//! | [`board_client`] | blocking OTC board API client |
//! | [`monero`] | own-monerod lock verification (view-key scan + inclusion depth) |
//! | [`keys`] | keypair file, board signer, encrypted journal store |
//! | [`offer_spec`] | `--offer` parser |

pub mod board_client;
pub mod chain;
pub mod escrow;
pub mod keys;
pub mod maker;
pub mod monero;
pub mod offer_spec;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("board api {status} {code}: {message}")]
    BoardApi { status: u16, code: String, message: String },
    #[error("board: {0}")]
    Board(String),
    #[error("solana: {0}")]
    Chain(String),
    #[error("monerod: {0}")]
    Node(String),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("journal: {0}")]
    Journal(String),
    #[error("config: {0}")]
    Config(String),
    #[error("dry-run: {0}")]
    DryRun(String),
}

impl From<otc_board::wire::WireError> for Error {
    fn from(e: otc_board::wire::WireError) -> Self {
        Error::Protocol(e.to_string())
    }
}
