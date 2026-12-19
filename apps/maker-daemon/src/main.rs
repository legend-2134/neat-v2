//! `maker-daemon` binary. Dry-run by default: signs and prints offers and performs
//! read-only connectivity checks; nothing is posted or broadcast without `--live`.

use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use clap::Parser;
use maker_daemon::board_client::BoardClient;
use maker_daemon::chain::{JsonRpcChain, SolanaChain};
use maker_daemon::keys::{journal_key, read_keypair, JournalStore, KeypairSigner};
use maker_daemon::maker::{system_now, Maker, MakerConfig};
use maker_daemon::monero::UreqTransport;
use maker_daemon::offer_spec::parse_offer_spec;
use solana_address::Address;
use solana_signer::Signer;
use xmr_core::monero::Network;
use xmr_core::node_rpc::MoneroNodeRpc;

#[derive(Parser, Debug)]
#[command(name = "maker-daemon", about = "XMR_TO_SOL OTC maker (escrow Bob). Dry-run unless --live.")]
struct Cli {
    #[arg(long, env = "OTC_BOARD_URL")]
    otc_board_url: String,
    #[arg(long, env = "SOLANA_RPC")]
    solana_rpc: String,
    /// Your OWN monerod (lock inclusion / depth is never taken from the taker or an LWS).
    #[arg(long, env = "MONEROD_URL")]
    monerod_url: String,
    /// Solana CLI keypair file (JSON array of 64 bytes).
    #[arg(long)]
    keypair: PathBuf,
    /// xmr-ptlc escrow program id (base58).
    #[arg(long, env = "XMR_PTLC_PROGRAM_ID")]
    program_id: String,
    /// Offer spec, repeatable: `side=XMR_TO_SOL,min_sol=1,max_sol=25,xmr_per_sol=0.45,confs=10,t1=1500,t2=18000,ttl=3600`.
    #[arg(long = "offer")]
    offers: Vec<String>,
    /// Monero network of --monerod-url: mainnet | stagenet | testnet.
    #[arg(long, default_value = "mainnet")]
    network: String,
    /// Encrypted swap journal path (key derived from the keypair).
    #[arg(long, default_value = "maker-journal.bin")]
    journal: PathBuf,
    /// Explicit dry-run (the default).
    #[arg(long, conflicts_with = "live")]
    dry_run: bool,
    /// Actually post offers and broadcast transactions.
    #[arg(long)]
    live: bool,
    /// Required with --live when --solana-rpc looks like mainnet.
    #[arg(long)]
    allow_mainnet: bool,
    #[arg(long, default_value_t = 5)]
    poll_secs: u64,
}

fn main() {
    if let Err(e) = run(Cli::parse()) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let live = cli.live && !cli.dry_run;
    let network = match cli.network.as_str() {
        "mainnet" => Network::Mainnet,
        "stagenet" => Network::Stagenet,
        "testnet" => Network::Testnet,
        other => return Err(format!("unknown --network {other}").into()),
    };
    let program_id = Address::from_str(&cli.program_id).map_err(|e| format!("--program-id: {e:?}"))?;
    let kp = read_keypair(&cli.keypair)?;
    let now = system_now();
    let terms = cli
        .offers
        .iter()
        .map(|s| parse_offer_spec(s, kp.pubkey().to_bytes(), now))
        .collect::<Result<Vec<_>, _>>()?;

    let board = BoardClient::new(&cli.otc_board_url);
    let chain = JsonRpcChain::new(&cli.solana_rpc, !live);
    let node = MoneroNodeRpc::new(&cli.monerod_url, UreqTransport::new())?;

    if !live {
        eprintln!("DRY RUN (default): nothing is posted or broadcast. Use --live to run.");
        eprintln!("maker: {}", kp.pubkey());
        for t in &terms {
            println!("{}", serde_json::to_string_pretty(&t.sign(&KeypairSigner(&kp)))?);
        }
        match board.list_offers() {
            Ok(o) => eprintln!("board: reachable ({} offers listed)", o.len()),
            Err(e) => eprintln!("board: {e}"),
        }
        match chain.slot() {
            Ok(s) => eprintln!("solana: slot {s}"),
            Err(e) => eprintln!("solana: {e}"),
        }
        match node.get_info() {
            Ok(i) => eprintln!("monerod: height {} synchronized={} network={:?}", i.height, i.synchronized, i.network),
            Err(e) => eprintln!("monerod: {e}"),
        }
        return Ok(());
    }

    if cli.solana_rpc.contains("mainnet") && !cli.allow_mainnet {
        return Err("refusing --live against a mainnet RPC without --allow-mainnet".into());
    }
    let journal = JournalStore::open(Some(cli.journal.clone()), journal_key(&kp))?;
    let mut maker = Maker::new(MakerConfig::new(program_id, network), kp, board, chain, node, journal);
    maker.cfg.long_poll_ms = 0;
    for t in terms {
        let o = maker.post_offer(t)?;
        eprintln!("posted offer {}", o.offer_id);
    }
    loop {
        if let Err(e) = maker.tick() {
            eprintln!("tick: {e}");
        }
        for s in maker.swaps() {
            eprintln!("swap {} phase={:?} {}", s.room.swap_id, s.phase, s.last_note);
        }
        std::thread::sleep(Duration::from_secs(cli.poll_secs.max(1)));
    }
}
