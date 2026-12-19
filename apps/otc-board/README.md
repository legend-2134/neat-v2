# Neat OTC board

Zero-custody offer board and handshake relay for Neat's P2P swaps over the `xmr-ptlc` escrow. It stores signed maker offers
(balance-checked against Solana) and relays only public handshake messages between taker and maker. It never holds keys or funds,
and it rejects any message that contains a spend secret in any encoding. Routes under `/api/otc`; see `src/api.rs`.

```bash
cargo test -p otc-board
cargo run -p otc-board -- --bind 127.0.0.1:8787 --db board.db --solana-rpc <url> --program-id <xmr-ptlc id>
```
Serve it from the web app's own origin (it sends no CORS headers).
