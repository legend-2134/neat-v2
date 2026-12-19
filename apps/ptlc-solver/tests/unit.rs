//! Unit tests for `ptlc-solver`: oracle parsing, circuit breaker, spread/dust math,
//! risk caps, wallet safety guards, `solver.env` loading, and SQLite secret encryption.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use otc_board::wire::{Side, LAMPORTS_PER_SOL};
use rand_core::{OsRng, RngCore};
use serde_json::json;
use solana_address::Address;
use solana_hash::Hash;
use solana_keypair::Keypair;
use solana_signer::Signer;
use xmr_core::monero::Network;
use zeroize::Zeroizing;

use ptlc_solver::chain::{JsonRpcSolverChain, SolverChain};
use ptlc_solver::config::{
    load_env_file, parse_env_str, parse_sol_to_lamports, parse_xmr_to_piconeros, redact_url,
    DEFAULT_MIN_FILL_XMR_PICONEROS,
};
use ptlc_solver::oracle::{
    evaluate_samples, min_sol_lamports_for_xmr, parse_bitfinex, parse_coingecko, parse_kraken,
    quoted_rate_piconeros_per_sol, BreakerTrip, FeedSample, HttpGet, MultiSourceOracle,
    OracleConfig, OracleDecision, BITFINEX_TICKER_URL, COINGECKO_TICKER_URL, KRAKEN_TICKER_URL,
};
use ptlc_solver::risk::{utc_date_key, RiskCaps, RiskRejection, RiskSnapshot};
use ptlc_solver::store::{SolverStore, SwapPhase, SwapRecord, SwapSecrets};
use ptlc_solver::wallet::{
    init_isolated_wallets_inner, load_isolated_wallets_inner, validate_wallet_path,
    write_secret_file_0600,
};
use ptlc_solver::Error;

fn temp_dir_unique(tag: &str) -> PathBuf {
    let mut d = std::env::temp_dir();
    d.push(format!("ptlc-solver-unit-{tag}-{}", hex::encode(OsRng.next_u64().to_le_bytes())));
    fs::create_dir_all(&d).unwrap();
    d
}

struct MockGet(HashMap<String, Result<String, String>>);

impl HttpGet for MockGet {
    fn get_text(&self, url: &str) -> Result<String, Error> {
        match self.0.get(url) {
            Some(Ok(body)) => Ok(body.clone()),
            Some(Err(e)) => Err(Error::Oracle(e.clone())),
            None => Err(Error::Oracle(format!("unmocked url {url}"))),
        }
    }
}

fn sample_kraken(xmr: f64, sol: f64, open_xmr: f64) -> String {
    json!({
        "error": [],
        "result": {
            "XXMRZUSD": {
                "a": [format!("{:.2}", xmr + 0.1), "1", "1"],
                "b": [format!("{:.2}", xmr - 0.1), "1", "1"],
                "c": [format!("{:.2}", xmr), "1"],
                "h": [format!("{:.2}", xmr), format!("{:.2}", xmr)],
                "l": [format!("{:.2}", xmr), format!("{:.2}", xmr)],
                "o": format!("{:.2}", open_xmr)
            },
            "SOLUSD": {
                "a": [format!("{:.2}", sol + 0.01), "1", "1"],
                "b": [format!("{:.2}", sol - 0.01), "1", "1"],
                "c": [format!("{:.2}", sol), "1"],
                "h": [format!("{:.2}", sol), format!("{:.2}", sol)],
                "l": [format!("{:.2}", sol), format!("{:.2}", sol)],
                "o": format!("{:.2}", sol)
            }
        }
    })
    .to_string()
}

fn sample_bitfinex(xmr: f64, sol: f64, rel_chg: f64) -> String {
    json!([
        ["tXMRUSD", xmr - 0.1, 10.0, xmr + 0.1, 10.0, 1.0, rel_chg, xmr, 100.0, xmr, xmr, 0],
        ["tSOLUSD", sol - 0.01, 10.0, sol + 0.01, 10.0, 0.5, 0.01, sol, 100.0, sol, sol, 0]
    ])
    .to_string()
}

fn sample_coingecko(xmr: f64, sol: f64, chg_pct: f64, ts: u64) -> String {
    json!({
        "monero": { "usd": xmr, "usd_24h_change": chg_pct, "last_updated_at": ts },
        "solana": { "usd": sol, "usd_24h_change": 2.0, "last_updated_at": ts }
    })
    .to_string()
}

#[test]
fn oracle_parses_all_three_feeds_and_computes_median() {
    let now = 1_800_000_000u64;
    let mut map = HashMap::new();
    map.insert(KRAKEN_TICKER_URL.into(), Ok(sample_kraken(380.0, 60.0, 375.0)));
    map.insert(BITFINEX_TICKER_URL.into(), Ok(sample_bitfinex(381.0, 60.2, 0.03)));
    map.insert(COINGECKO_TICKER_URL.into(), Ok(sample_coingecko(379.5, 60.1, 3.5, now - 10)));

    let mut oracle = MultiSourceOracle::new(OracleConfig::default(), MockGet(map));
    match oracle.evaluate(now, true) {
        OracleDecision::Healthy(q) => {
            assert_eq!(q.sources.len(), 3);
            // 60.2/381 = 0.158005..., 60/380 = 0.157894..., 60.1/379.5 = 0.158366...
            // Median is bitfinex (~158_005_249_344 piconeros/SOL)
            assert!(q.median_rate_piconeros_per_sol > 157_000_000_000);
            assert!(q.median_rate_piconeros_per_sol < 159_000_000_000);
            assert!(q.divergence_bps <= 150);
        }
        OracleDecision::CircuitOpen(trip) => panic!("expected healthy oracle, got {trip}"),
    }
}

#[test]
fn oracle_survives_single_feed_outage_but_fails_closed_below_two() {
    let now = 1_800_000_000u64;
    let mut map = HashMap::new();
    map.insert(KRAKEN_TICKER_URL.into(), Ok(sample_kraken(380.0, 60.0, 380.0)));
    map.insert(BITFINEX_TICKER_URL.into(), Ok(sample_bitfinex(380.5, 60.05, 0.02)));
    map.insert(COINGECKO_TICKER_URL.into(), Err("429 rate limited".into()));

    let mut oracle = MultiSourceOracle::new(OracleConfig::default(), MockGet(map));
    assert!(matches!(oracle.evaluate(now, true), OracleDecision::Healthy(_)));

    // Only 1 healthy feed -> MUST trip fail-closed.
    let mut map2 = HashMap::new();
    map2.insert(KRAKEN_TICKER_URL.into(), Ok(sample_kraken(380.0, 60.0, 380.0)));
    map2.insert(BITFINEX_TICKER_URL.into(), Err("timeout".into()));
    map2.insert(COINGECKO_TICKER_URL.into(), Err("429".into()));
    let mut oracle2 = MultiSourceOracle::new(OracleConfig::default(), MockGet(map2));
    assert!(matches!(
        oracle2.evaluate(now, true),
        OracleDecision::CircuitOpen(BreakerTrip::InsufficientFeeds { healthy: 1, required: 2, .. })
    ));
}

#[test]
fn oracle_circuit_breaker_trips_on_divergence_staleness_and_volatility() {
    let cfg = OracleConfig::default();
    let now = 1_800_000_000u64;

    // 1. Divergence > 1.5% (150 bps): 200_000_000_000 vs 203_500_000_000 (+1.75% = 175 bps)
    let div_samples = vec![
        FeedSample {
            source: "kraken".into(),
            xmr_usd: 300.0,
            sol_usd: 60.0,
            rate_piconeros_per_sol: 200_000_000_000,
            volatility_24h_bps: 300,
            observed_at_unix: now,
        },
        FeedSample {
            source: "bitfinex".into(),
            xmr_usd: 294.84,
            sol_usd: 60.0,
            rate_piconeros_per_sol: 203_500_000_000,
            volatility_24h_bps: 300,
            observed_at_unix: now,
        },
    ];
    assert!(matches!(
        evaluate_samples(&cfg, &div_samples, &[], now),
        OracleDecision::CircuitOpen(BreakerTrip::FeedDivergence { divergence_bps: 175, max_bps: 150, .. })
    ));

    // 2. Stale feed (> 60s old)
    let stale_samples = vec![
        FeedSample {
            source: "kraken".into(),
            xmr_usd: 300.0,
            sol_usd: 60.0,
            rate_piconeros_per_sol: 200_000_000_000,
            volatility_24h_bps: 200,
            observed_at_unix: now - 5,
        },
        FeedSample {
            source: "coingecko".into(),
            xmr_usd: 300.0,
            sol_usd: 60.0,
            rate_piconeros_per_sol: 200_000_000_000,
            volatility_24h_bps: 200,
            observed_at_unix: now - 61,
        },
    ];
    assert!(matches!(
        evaluate_samples(&cfg, &stale_samples, &[], now),
        OracleDecision::CircuitOpen(BreakerTrip::StaleFeed { age_secs: 61, max_secs: 60, .. })
    ));

    // 3. 24h volatility ceiling exceeded (> 2000 bps = 20%)
    let vol_samples = vec![
        FeedSample {
            source: "kraken".into(),
            xmr_usd: 300.0,
            sol_usd: 60.0,
            rate_piconeros_per_sol: 200_000_000_000,
            volatility_24h_bps: 2_500,
            observed_at_unix: now,
        },
        FeedSample {
            source: "bitfinex".into(),
            xmr_usd: 300.0,
            sol_usd: 60.0,
            rate_piconeros_per_sol: 200_000_000_000,
            volatility_24h_bps: 500,
            observed_at_unix: now,
        },
    ];
    assert!(matches!(
        evaluate_samples(&cfg, &vol_samples, &[], now),
        OracleDecision::CircuitOpen(BreakerTrip::VolatilityExceeded { volatility_bps: 2_500, max_bps: 2_000, .. })
    ));
}

#[test]
fn spread_and_min_fill_math_preserve_maker_edge_and_dust_floor() {
    let mid = 158_000_000_000u64; // ~0.158 XMR per SOL
    let x2s = quoted_rate_piconeros_per_sol(mid, 50, Side::XmrToSol).unwrap();
    let s2x = quoted_rate_piconeros_per_sol(mid, 50, Side::SolToXmr).unwrap();
    assert_eq!(x2s, 158_790_000_000); // mid * 1.005
    assert_eq!(s2x, 157_210_000_000); // mid * 0.995

    let min_sol = min_sol_lamports_for_xmr(DEFAULT_MIN_FILL_XMR_PICONEROS, x2s).unwrap();
    let got_xmr = otc_board::wire::xmr_for(x2s, min_sol).unwrap();
    assert!(got_xmr >= DEFAULT_MIN_FILL_XMR_PICONEROS);
    // One lamport less would drop below 0.05 XMR
    let prev_xmr = otc_board::wire::xmr_for(x2s, min_sol - 1).unwrap();
    assert!(prev_xmr < DEFAULT_MIN_FILL_XMR_PICONEROS);
}

#[test]
fn risk_caps_enforce_every_hard_limit() {
    let caps = RiskCaps::default();
    let healthy_snap = RiskSnapshot {
        circuit_open: false,
        active_escrows: 0,
        pending_unfunded_lamports: 0,
        daily_volume_lamports: 0,
        wallet_balance_lamports: 5 * LAMPORTS_PER_SOL,
    };
    assert_eq!(caps.effective_max_fill_lamports(&healthy_snap), 2 * LAMPORTS_PER_SOL);
    assert!(caps.check_new_fill(&healthy_snap, 2 * LAMPORTS_PER_SOL).is_ok());

    // Exceeds MAX_FILL_SOL (2.0 SOL)
    assert!(matches!(
        caps.check_new_fill(&healthy_snap, 2 * LAMPORTS_PER_SOL + 1),
        Err(RiskRejection::ExceedsMaxFill { .. })
    ));

    // Reaches MAX_CONCURRENT_ESCROWS (2)
    let full_conc = RiskSnapshot { active_escrows: 2, ..healthy_snap };
    assert_eq!(caps.effective_max_fill_lamports(&full_conc), 0);
    assert!(matches!(
        caps.check_new_fill(&full_conc, LAMPORTS_PER_SOL),
        Err(RiskRejection::MaxConcurrentEscrows { active: 2, cap: 2 })
    ));

    // Exceeds MAX_DAILY_VOLUME_SOL (10.0 SOL)
    let high_vol = RiskSnapshot { daily_volume_lamports: 9 * LAMPORTS_PER_SOL, ..healthy_snap };
    assert_eq!(caps.effective_max_fill_lamports(&high_vol), LAMPORTS_PER_SOL);
    assert!(matches!(
        caps.check_new_fill(&high_vol, LAMPORTS_PER_SOL + 1),
        Err(RiskRejection::ExceedsDailyVolume { .. })
    ));

    // Protects MIN_SOL_RESERVE (0.15 SOL + overhead)
    let low_bal = RiskSnapshot { wallet_balance_lamports: 1_000_000_000, ..healthy_snap };
    assert_eq!(
        caps.effective_max_fill_lamports(&low_bal),
        1_000_000_000 - caps.min_sol_reserve_lamports - caps.escrow_overhead_lamports
    );
    assert!(matches!(
        caps.check_new_fill(&low_bal, 900_000_000),
        Err(RiskRejection::InsufficientSolReserve { .. })
    ));

    // Circuit breaker open -> 0 capacity
    let tripped = RiskSnapshot { circuit_open: true, ..healthy_snap };
    assert_eq!(caps.effective_max_fill_lamports(&tripped), 0);
    assert!(matches!(
        caps.check_new_fill(&tripped, 100_000_000),
        Err(RiskRejection::CircuitBreakerOpen)
    ));
}

#[test]
fn wallet_guards_reject_forbidden_files_insecure_perms_and_git_repo() {
    // 1. Forbidden filenames
    for name in ["thor-owner.json", "thor-relay.json", "xmr_ptlc-program.json", "id.json"] {
        let p = PathBuf::from(format!("/tmp/somewhere/{name}"));
        assert!(
            matches!(validate_wallet_path(&p, "test", false), Err(Error::WalletGuard(_))),
            "must reject {name}"
        );
    }

    // 2. Inside git repo rejected
    let in_repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("ptlc-solver-sol.json");
    assert!(matches!(
        validate_wallet_path(&in_repo, "test", true),
        Err(Error::WalletGuard(_))
    ));

    // 3. Init + load round-trip and no-overwrite protection
    let dir = temp_dir_unique("wallets");
    let sol_p = dir.join("ptlc-solver-sol.json");
    let xmr_p = dir.join("ptlc-solver-xmr.json");
    let (sol_pk, xmr_addr) = init_isolated_wallets_inner(&sol_p, &xmr_p, Network::Mainnet, false).unwrap();
    assert!(xmr_addr.starts_with('4'));
    // Second init refuses to overwrite
    assert!(matches!(
        init_isolated_wallets_inner(&sol_p, &xmr_p, Network::Mainnet, false),
        Err(Error::WalletGuard(_))
    ));
    let loaded = load_isolated_wallets_inner(&sol_p, &xmr_p, Network::Mainnet, false).unwrap();
    assert_eq!(loaded.sol_pubkey(), sol_pk);
    assert_eq!(loaded.xmr_wallet.address(), xmr_addr);
    // Debug must redact seed
    let dbg = format!("{:?}", loaded.xmr_wallet);
    assert!(dbg.contains("<redacted>"));

    // 4. Insecure permissions (0644) rejected on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sol_p, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            load_isolated_wallets_inner(&sol_p, &xmr_p, Network::Mainnet, false),
            Err(Error::WalletGuard(_))
        ));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn env_file_loader_enforces_0600_and_redacts_rpc_keys() {
    let dir = temp_dir_unique("env");
    let env_p = dir.join("solver.env");
    write_secret_file_0600(
        &env_p,
        b"# comment\nSOLANA_RPC_URL=\"https://mainnet.helius-rpc.com/?api-key=supersecret123\"\nMAX_FILL_SOL=2.0\n",
    )
    .unwrap();
    let parsed = load_env_file(&env_p).unwrap();
    assert_eq!(
        parsed.get("SOLANA_RPC_URL").map(String::as_str),
        Some("https://mainnet.helius-rpc.com/?api-key=supersecret123")
    );
    assert_eq!(
        redact_url(parsed.get("SOLANA_RPC_URL").unwrap()),
        "https://mainnet.helius-rpc.com/?<redacted>"
    );
    assert!(!redact_url(parsed.get("SOLANA_RPC_URL").unwrap()).contains("supersecret123"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&env_p, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(load_env_file(&env_p), Err(Error::WalletGuard(_))));
    }
    let _ = fs::remove_dir_all(&dir);

    assert!(parse_env_str("BAD LINE WITHOUT EQUALS").is_err());
    assert_eq!(parse_sol_to_lamports("2.0").unwrap(), 2_000_000_000);
    assert_eq!(parse_sol_to_lamports("0.15").unwrap(), 150_000_000);
    assert_eq!(parse_xmr_to_piconeros("0.05").unwrap(), 50_000_000_000);
    assert_eq!(utc_date_key(1_700_000_000), "2023-11-14");
}

#[test]
fn sqlite_store_encrypts_secrets_and_persists_volume_atomically() {
    let dir = temp_dir_unique("store");
    let db_path = dir.join("solver.db");
    let key = Zeroizing::new([0x42u8; 32]);
    let mut store = SolverStore::open(&db_path, key.clone()).unwrap();

    let s_b = [0x11u8; 32];
    let v_b = [0x22u8; 32];
    let s_a = [0x33u8; 32];
    let swap_id = [0x99u8; 32];
    let kp = Keypair::new();
    let offer_terms = otc_board::wire::OfferTerms {
        offer_id: [0xaa; 16],
        maker: kp.pubkey().to_bytes(),
        side: Side::XmrToSol,
        min_sol_lamports: LAMPORTS_PER_SOL / 2,
        max_sol_lamports: 2 * LAMPORTS_PER_SOL,
        rate_piconeros_per_sol: 158_000_000_000,
        required_xmr_confs: 10,
        t1_window_slots: 1_500,
        t2_window_slots: 18_000,
        expires_at_unix: 1_800_000_120,
    };
    let room = otc_board::wire::RoomView {
        swap_id: hex::encode(swap_id),
        offer_id: hex::encode(offer_terms.offer_id),
        side: Side::XmrToSol,
        maker_sol_pubkey: kp.pubkey().to_string(),
        taker_sol_pubkey: Keypair::new().pubkey().to_string(),
        alice_sol_pubkey: Keypair::new().pubkey().to_string(),
        bob_sol_pubkey: kp.pubkey().to_string(),
        sol_lamports: LAMPORTS_PER_SOL,
        xmr_piconeros: 158_000_000_000,
        required_xmr_confs: 10,
        t1_window_slots: 1_500,
        t2_window_slots: 18_000,
        created_at_unix: 1_800_000_000,
        expires_at_unix: 1_800_003_600,
        status: "handshake".into(),
        escrow_pda: None,
        t2_slash_start: None,
    };
    let rec = SwapRecord {
        swap_id,
        offer_id: room.offer_id.clone(),
        room,
        terms: offer_terms,
        escrow_pda: Address::new_from_array([7u8; 32]).to_string(),
        phase: SwapPhase::Handshake,
        secrets: SwapSecrets { s_b, v_b, v_a: None, s_a: Some(s_a) },
        taker_ann: None,
        init_args: None,
        init_tx_sig: None,
        xmr_lock_tx: None,
        lock_output: None,
        xmr_sweep_tx: None,
        xmr_swept: false,
        escrow_closed: false,
        cosigned_at_slot: 0,
        board_since: 0,
        posted_r1: false,
        posted_r2: false,
        lock_rejected: None,
        last_note: "test".into(),
        created_at: 1_800_000_000,
        updated_at: 1_800_000_000,
    };

    store.insert_swap_and_add_volume(&rec, "2026-12-19", LAMPORTS_PER_SOL).unwrap();
    let blobs = store.dump_all_text_and_blobs().unwrap();
    for secret in [s_b, v_b, s_a] {
        let hex_s = hex::encode(secret);
        for b in &blobs {
            assert!(!b.windows(32).any(|w| w == secret), "raw secret leaked in SQLite");
            assert!(!String::from_utf8_lossy(b).contains(&hex_s), "hex secret leaked in SQLite");
        }
    }
    drop(store);

    // Wrong key fails AEAD decryption
    let bad_store = SolverStore::open(&db_path, Zeroizing::new([0x99u8; 32])).unwrap();
    assert!(bad_store.load_all_swaps().is_err());
    drop(bad_store);

    // Reopen with right key restores exact swap & daily volume
    let reopened = SolverStore::open(&db_path, key).unwrap();
    assert_eq!(reopened.daily_volume_lamports("2026-12-19").unwrap(), LAMPORTS_PER_SOL);
    let swaps = reopened.load_all_swaps().unwrap();
    assert_eq!(swaps.len(), 1);
    assert_eq!(swaps[0].secrets.s_b, s_b);
    assert_eq!(swaps[0].secrets.s_a, Some(s_a));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn dry_run_solana_chain_refuses_broadcast() {
    let kp = Keypair::new();
    let chain = JsonRpcSolverChain::new("http://127.0.0.1:1", true);
    let ix = maker_daemon::escrow::op_ix(
        &Address::new_from_array([1; 32]),
        maker_daemon::escrow::tag::CLOSE_ESCROW,
        &kp.pubkey(),
        &Address::new_from_array([2; 32]),
        None,
    );
    let tx = maker_daemon::escrow::signed_tx(ix, &kp, Hash::new_from_array([0; 32]));
    assert!(matches!(chain.send_transaction(&tx), Err(Error::DryRun(_))));
}

#[test]
fn parse_feed_helpers_reject_bad_payloads() {
    assert!(parse_kraken("{}", 100).is_err());
    assert!(parse_bitfinex("[]", 100).is_err());
    assert!(parse_coingecko("{}", 100).is_err());
}
