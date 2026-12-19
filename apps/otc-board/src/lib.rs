//! Zero-custody OTC board for XMR <-> SOL PTLC swaps.
//!
//! The board holds no funds and no private keys. It stores signed offers (with
//! balance-based anti-spam), binds swap rooms to `(swap_id, maker, taker, offer_id)`,
//! and relays signed, typed handshake messages between the two parties. Every relayed
//! body is scanned and any secret spend scalar (`x` with `x·G` = `S_a`, `S_b` or
//! `P_swap`) or secret-named field is hard-rejected before it is stored.
//!
//! | module | purpose |
//! |---|---|
//! | [`wire`] | JSON types, domain-separated signed encodings (shared with clients) |
//! | [`secrets`] | secret-spend-scalar / secret-field detector |
//! | [`txcheck`] | structural check of the partially signed `lock_claim` transaction |
//! | [`rpc`] | read-only Solana RPC (`getBalance`, `getSlot`) + mock |
//! | [`db`] | SQLite schema + migrations |
//! | [`board`] | core logic (offers, rooms, message rounds, pruning, rate limits) |
//! | [`api`] | axum routes |

pub mod api;
pub mod board;
pub mod db;
pub mod rpc;
pub mod secrets;
pub mod txcheck;
pub mod wire;
