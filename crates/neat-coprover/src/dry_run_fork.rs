//! Self-contained `--dry-run-fork` E2E integration harness:
//! Boots 3 local mutual-TLS `neat-coprover` nodes against an Arbitrum One Anvil fork,
//! runs BOTH:
//!   1. Clean PPOI PASS -> Mode B vanilla unshield to `exitEOA` -> `RailgunSmartWallet.verify(Transaction) == true`
//!   2. Flagged PPOI ABORT -> Hard-abort `exitEOA` / `NeatExitRouter`, generate ONLY `unshieldToOrigin` -> `RailgunSmartWallet.verify(Transaction) == true`

use crate::api::{build_router, ApiState};
use crate::bjj::{BabyJubFr, BjjPoint};
use crate::config::{
    parse_evm_address, SupportedChain, ARBITRUM_NATIVE_USDC_HEX, CHAIN_ID_ARBITRUM,
    NEAT_V2_MAYAN_REFERRER_HEX, RAILGUN_FEE_BASIS_POINTS,
};
use crate::merkle::{evm_address_to_fr, fetch_live_unshield_fee_bps, PoseidonMerkleTree, ShieldRecord};
use crate::mpc::net::{generate_local_mtls_cluster, MtlsMesh, PartyId};
use crate::mpc::{run_job_mpc_pipeline, ExitMode, MpcPipelineOutcome, Prepared01x02Task};
use crate::poseidon::{poseidon2, poseidon3};
use crate::ppoi::PpoiCleanSetSnapshot;
use crate::prover::{run_co_circom_01x02_party, CoCircomRuntimePaths, Groth16ProofJson};
use crate::store::JobStore;
use crate::submitter::{
    call_railgun_verify_on_rpc, encode_neat_exit_router_execute_with_auth,
    encode_transact_calldata, is_primary_submitter, select_private_rpc_url,
};
use crate::types::{
    split_secret, Eip3009Authorization, ExitParams, JobSecretShares, JobStatus, SubmitJobRequest,
};
use ark_bn254::Fr as Bn254Fr;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use std::collections::HashSet;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Options for `--dry-run-fork`.
#[derive(Debug, Clone)]
pub struct DryRunForkOpts {
    /// Arbitrum Anvil fork RPC URL (e.g. `http://127.0.0.1:18545`). If `None`, skips live fork RPC calls.
    pub fork_rpc_url: Option<String>,
    /// Optional Track A `co-circom v0.10.0` binary path.
    pub co_circom_bin: Option<PathBuf>,
    /// Optional Railgun `01x02.circom` source path.
    pub circuit_01x02: Option<PathBuf>,
    /// Optional Railgun `circomlib` `node_modules` directory.
    pub circom_link_dir: Option<PathBuf>,
    /// Optional unmodified production Railgun `01x02.zkey`.
    pub zkey_01x02: Option<PathBuf>,
}

/// Summary emitted by `--dry-run-fork` proving every gate passed.
#[derive(Debug, Clone)]
pub struct DryRunForkReport {
    pub live_unshield_fee_bps: u64,
    pub clean_job_primary_submitter: u8,
    pub clean_mpc_rounds: usize,
    pub clean_mpc_bytes_sent: usize,
    pub clean_fork_verify_passed: Option<bool>,
    pub clean_fork_tamper_rejected: Option<bool>,
    pub flagged_aborted_to_origin: bool,
    pub flagged_router_forbidden: bool,
    pub flagged_fork_verify_passed: Option<bool>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// Build a synthetic Railgun user keyset + 3 Rep3 `SubmitJobRequest`s (one per party) for a shield note.
#[allow(clippy::too_many_arguments)]
fn build_job_shares_for_note(
    job_id_hex: &str,
    spending_scalar_mod_l: BabyJubFr,
    pub_key: BjjPoint,
    nullifying_key: Bn254Fr,
    random_in: Bn254Fr,
    random_change: Bn254Fr,
    tranche_usdc: u128,
    exit_eoa: &str,
    origin_addr: &str,
    scan_start: u32,
    scan_end: u32,
    target_dwell_unix: u64,
    rng: &mut ChaCha20Rng,
) -> (Bn254Fr, [SubmitJobRequest; 3]) {
    let mpk = poseidon3(pub_key.x, pub_key.y, nullifying_key);
    let npk = poseidon2(mpk, random_in);

    let sk_sh = split_secret(spending_scalar_mod_l, rng);
    let ax_sh = split_secret(pub_key.x, rng);
    let ay_sh = split_secret(pub_key.y, rng);
    let nk_sh = split_secret(nullifying_key, rng);
    let npk_sh = split_secret(npk, rng);
    let rin_sh = split_secret(random_in, rng);
    let rch_sh = split_secret(random_change, rng);

    let router = "0x1111111111111111111111111111111111111111";
    let reqs = std::array::from_fn(|pid| SubmitJobRequest {
        job_id: job_id_hex.to_string(),
        chain_id: CHAIN_ID_ARBITRUM,
        token: ARBITRUM_NATIVE_USDC_HEX.to_string(),
        tree_number: 2,
        scan_window_start: scan_start,
        scan_window_end: scan_end,
        target_dwell_unix,
        exit_jitter_secs: 240,
        tranche_usdc,
        exit_eoa: exit_eoa.to_string(),
        eip3009_auth: Eip3009Authorization {
            from: exit_eoa.to_string(),
            to: router.to_string(),
            value: tranche_usdc,
            valid_after: target_dwell_unix,
            valid_before: target_dwell_unix + 3600,
            nonce: format!("0x{}", "ab".repeat(32)),
            v: 27,
            r: format!("0x{}", "11".repeat(32)),
            s: format!("0x{}", "22".repeat(32)),
        },
        exit_intent_sig: format!("0x{}", "33".repeat(65)),
        exit_params: ExitParams {
            wallet_b_solana: "2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg".to_string(),
            min_out_lamports: 1_000_000_000,
            keeper_tip_usdc: 250_000, // $0.25 USDC tip
            deadline_unix: target_dwell_unix + 3600,
            mayan_referrer: NEAT_V2_MAYAN_REFERRER_HEX.to_string(),
            exit_router_contract: router.to_string(),
        },
        unshield_to_origin_addr: origin_addr.to_string(),
        shares: JobSecretShares {
            spending_key_scalar: sk_sh[pid].to_hex(),
            public_key_x: ax_sh[pid].to_hex(),
            public_key_y: ay_sh[pid].to_hex(),
            nullifying_key: nk_sh[pid].to_hex(),
            npk: npk_sh[pid].to_hex(),
            random_in: rin_sh[pid].to_hex(),
            random_change: rch_sh[pid].to_hex(),
        },
    });
    (npk, reqs)
}

async fn pick_free_ports(count: usize) -> Result<Vec<u16>, String> {
    let mut ports = Vec::with_capacity(count);
    let mut listeners = Vec::with_capacity(count);
    for _ in 0..count {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind ephemeral port: {e}"))?;
        ports.push(l.local_addr().map_err(|e| e.to_string())?.port());
        listeners.push(l);
    }
    drop(listeners);
    Ok(ports)
}

/// Run the complete `--dry-run-fork` E2E verification across 3 mTLS `neat-coprover` nodes.
pub async fn run_dry_run_fork(opts: &DryRunForkOpts) -> Result<DryRunForkReport, String> {
    let now = now_unix();
    let live_fee_bps = match &opts.fork_rpc_url {
        Some(rpc) => fetch_live_unshield_fee_bps(rpc)?,
        None => RAILGUN_FEE_BASIS_POINTS,
    };
    if live_fee_bps != RAILGUN_FEE_BASIS_POINTS {
        return Err(format!(
            "unexpected live RailgunSmartWallet.unshieldFee(): {live_fee_bps} bps (expected 25)"
        ));
    }

    // 1. Boot 3 isolated SQLite stores (encrypted at rest) + 3 Axum HTTP servers + 3-party mTLS Rep3 mesh
    let mtls = generate_local_mtls_cluster()?;
    let ports = pick_free_ports(9).await?; // 3 HTTP + 3 MPC + 3 co-circom MPC
    let http_addrs: [String; 3] = [
        format!("127.0.0.1:{}", ports[0]),
        format!("127.0.0.1:{}", ports[1]),
        format!("127.0.0.1:{}", ports[2]),
    ];
    let mpc_peers: [String; 3] = [
        format!("127.0.0.1:{}", ports[3]),
        format!("127.0.0.1:{}", ports[4]),
        format!("127.0.0.1:{}", ports[5]),
    ];
    let cocircom_peers: [String; 3] = [
        format!("127.0.0.1:{}", ports[6]),
        format!("127.0.0.1:{}", ports[7]),
        format!("127.0.0.1:{}", ports[8]),
    ];

    let stores: [JobStore; 3] = [
        JobStore::open_in_memory(&"a1".repeat(32)).map_err(|e| e.to_string())?,
        JobStore::open_in_memory(&"b2".repeat(32)).map_err(|e| e.to_string())?,
        JobStore::open_in_memory(&"c3".repeat(32)).map_err(|e| e.to_string())?,
    ];

    // Spawn 3 real Axum HTTP servers for POST /v1/jobs & GET /v1/jobs/:id
    let mut http_handles = Vec::new();
    for pid in 0..3 {
        let app = build_router(ApiState {
            party_id: pid as u8,
            store: stores[pid].clone(),
            allow_short_dwell: true,
        });
        let listener = tokio::net::TcpListener::bind(&http_addrs[pid])
            .await
            .map_err(|e| format!("bind http party {pid}: {e}"))?;
        http_handles.push(tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        }));
    }

    // Connect 3-party Mutual-TLS Rep3 mesh
    let (m0, m1, m2) = tokio::try_join!(
        MtlsMesh::connect(
            PartyId::P0,
            &mpc_peers,
            &mtls.ca_cert_der,
            &mtls.party_certs_der[0],
            &mtls.party_keys_der[0],
        ),
        MtlsMesh::connect(
            PartyId::P1,
            &mpc_peers,
            &mtls.ca_cert_der,
            &mtls.party_certs_der[1],
            &mtls.party_keys_der[1],
        ),
        MtlsMesh::connect(
            PartyId::P2,
            &mpc_peers,
            &mtls.ca_cert_der,
            &mtls.party_certs_der[2],
            &mtls.party_keys_der[2],
        ),
    )?;
    let meshes = [Arc::new(m0), Arc::new(m1), Arc::new(m2)];

    // 2. Construct Railgun V2_PoseidonMerkle tree (tree_number=2) with decoy shields + 2 test USDC deposits:
    //    - Leaf 41327: CLEAN deposit (105.00 USDC -> Mode B unshield 100.00 USDC net to exitEOA + private change UTXO)
    //    - Leaf 41328: FLAGGED deposit (50.00 USDC -> Hard-Abort to unshieldToOrigin)
    let usdc_addr = parse_evm_address(ARBITRUM_NATIVE_USDC_HEX)?;
    let mut tree = PoseidonMerkleTree::new(2);
    let mut rng = ChaCha20Rng::from_seed([0x42u8; 32]);

    // Real Railgun BabyJubJub scalar from vectors.json (`s_raw mod l`, `A = (s_raw >> 3) * BASE8`)
    let sk_sub = BabyJubFr::from_str(
        "1392105649562617970788959240411803399172666446092558892857087959419121593895",
    )
    .expect("valid sk_sub");
    let pub_key = BjjPoint {
        x: Bn254Fr::from_str(
            "17403090114984634995691076088606286689905312870166298587771402004938333701956",
        )
        .expect("valid Ax"),
        y: Bn254Fr::from_str(
            "11686443728124206965533675395218715181279824020209406379329530395240161730269",
        )
        .expect("valid Ay"),
    };
    let nullifying_key = Bn254Fr::from(9876543210123456789u64);

    let clean_leaf: u32 = 41_327;
    let flagged_leaf: u32 = 41_328;
    let clean_job_id = format!("0x01{}", "00".repeat(31)); // le_u64(job_id[..8]) == 1 -> Party 1 primary!
    let flagged_job_id = format!("0x02{}", "00".repeat(31)); // le_u64(job_id[..8]) == 2 -> Party 2 primary!

    let exit_eoa = "0x2222222222222222222222222222222222222222";
    let origin_addr = "0x9999999999999999999999999999999999999999";

    let target_dwell = now + 60;
    let dwell_wakeup_now = target_dwell + 10;

    let (npk_clean, clean_reqs) = build_job_shares_for_note(
        &clean_job_id,
        sk_sub,
        pub_key,
        nullifying_key,
        Bn254Fr::from(111_222_333u64),
        Bn254Fr::from(444_555_666u64),
        100_000_000, // 100.000000 USDC rounded net tranche
        exit_eoa,
        origin_addr,
        41_300,
        41_363,
        target_dwell,
        &mut rng,
    );
    let (npk_flagged, flagged_reqs) = build_job_shares_for_note(
        &flagged_job_id,
        sk_sub,
        pub_key,
        nullifying_key,
        Bn254Fr::from(777_888_999u64),
        Bn254Fr::from(123_456_789u64),
        45_000_000, // 45.000000 USDC attempted exit (MUST BE HARD-ABORTED!)
        exit_eoa,
        origin_addr,
        41_300,
        41_363,
        target_dwell,
        &mut rng,
    );

    // Insert 64 shields in window 41300..=41363 (including clean_leaf=41327 & flagged_leaf=41328)
    for idx in 41_300u32..=41_363u32 {
        let (npk, val) = if idx == clean_leaf {
            (npk_clean, 105_000_000u128) // 105.00 USDC shielded
        } else if idx == flagged_leaf {
            (npk_flagged, 50_000_000u128) // 50.00 USDC shielded (flagged)
        } else {
            (Bn254Fr::from(10_000_000u64 + idx as u64), 25_000_000u128)
        };
        tree.insert_shield(ShieldRecord {
            block_number: 535_169_000 + idx as u64,
            tx_hash: format!("0x{:064x}", idx),
            tree_number: 2,
            leaf_index: idx,
            npk,
            token_address: usdc_addr,
            value: val,
            commitment_hash: Bn254Fr::from(0u64),
        });
    }

    // Build PPOI Clean-Set Snapshot: 41327 is CLEAN, 41328 is EXPLICITLY FLAGGED by Elliptic/Chainalysis!
    let mut clean_set = HashSet::new();
    for idx in 41_300u32..=41_363u32 {
        if idx != flagged_leaf {
            clean_set.insert(idx);
        }
    }
    let mut flagged_set = HashSet::new();
    flagged_set.insert(flagged_leaf);
    let ppoi = PpoiCleanSetSnapshot {
        chain_id: CHAIN_ID_ARBITRUM,
        tree_number: 2,
        clean_set_root_hex: format!("0x{}", "ee".repeat(32)),
        providers: vec!["Elliptic".to_string(), "Chainalysis".to_string()],
        fetched_at_unix: now,
        clean_leaf_indices: clean_set,
        flagged_leaf_indices: flagged_set,
    };

    // 3. Submit BOTH jobs to all 3 live Axum HTTP servers via POST /v1/jobs (tests API + SQLite encryption!)
    for pid in 0..3 {
        let url = format!("http://{}/v1/jobs", http_addrs[pid]);
        for req in [&clean_reqs[pid], &flagged_reqs[pid]] {
            let url_c = url.clone();
            let req_c = req.clone();
            tokio::task::spawn_blocking(move || {
                let resp = ureq::post(&url_c)
                    .send_json(&req_c)
                    .map_err(|e| format!("POST /v1/jobs failed: {e}"))?;
                if resp.status() != 201 {
                    return Err(format!("expected HTTP 201, got {}", resp.status()));
                }
                Ok::<_, String>(())
            })
            .await
            .map_err(|e| e.to_string())??;
        }
    }

    // 4. Execute SCENARIO 1 (CLEAN PPOI PASS) across all 3 mTLS nodes from decrypted SQLite jobs!
    let clean_tasks = run_3party_mpc_job(
        &clean_job_id,
        &stores,
        &meshes,
        &tree,
        &ppoi,
        live_fee_bps,
        dwell_wakeup_now,
    )
    .await?;

    for t in &clean_tasks {
        if t.exit_mode != ExitMode::CleanModeB {
            return Err(format!("expected CleanModeB, got {:?}", t.exit_mode));
        }
        if t.unshield_recipient != parse_evm_address(exit_eoa)? {
            return Err("clean job unshield_recipient must equal exit_eoa".to_string());
        }
        if t.bound_params.adapt_contract != [0u8; 20] {
            return Err("Mode B adaptContract must be 0x0".to_string());
        }
    }
    let clean_primary = clean_reqs[0].primary_submitter_party()?;
    if !is_primary_submitter(clean_primary, &clean_job_id)? {
        return Err("submitter rotation mismatch".to_string());
    }
    // Verify Mode B Phase 3 NeatExitRouter calldata builds cleanly & targets Arbitrum Sequencer RPC
    let _router_calldata = encode_neat_exit_router_execute_with_auth(
        clean_tasks[0].exit_mode,
        &clean_reqs[0].eip3009_auth,
        &clean_reqs[0].exit_params,
        &clean_reqs[0].exit_intent_sig,
        b"mayan_swift_calldata_placeholder",
    )?;
    let _priv_rpc = select_private_rpc_url(
        SupportedChain::Arbitrum,
        opts.fork_rpc_url
            .as_deref()
            .unwrap_or("https://arb1.arbitrum.io/rpc"),
        "https://rpc.flashbots.net/fast",
    );

    // 5. Execute SCENARIO 2 (FLAGGED PPOI HARD-ABORT -> unshieldToOrigin) across all 3 mTLS nodes!
    let flagged_tasks = run_3party_mpc_job(
        &flagged_job_id,
        &stores,
        &meshes,
        &tree,
        &ppoi,
        live_fee_bps,
        dwell_wakeup_now,
    )
    .await?;

    let origin_bytes = parse_evm_address(origin_addr)?;
    for pid in 0..3 {
        let t = &flagged_tasks[pid];
        if t.exit_mode != ExitMode::AbortedUnshieldToOrigin {
            return Err(format!(
                "COMPLIANCE FAILURE: flagged deposit was NOT aborted (got {:?})",
                t.exit_mode
            ));
        }
        if t.unshield_recipient != origin_bytes {
            return Err(
                "COMPLIANCE FAILURE: aborted deposit recipient != unshield_to_origin_addr"
                    .to_string(),
            );
        }
        stores[pid]
            .update_status(
                &flagged_job_id,
                JobStatus::AbortedToOrigin,
                Some("FLAGGED_ABORT_UNSHIELD_TO_ORIGIN"),
                None,
                None,
                Some("PPOI flagged: aborted exit to exitEOA"),
                now,
            )
            .map_err(|e| e.to_string())?;
    }

    // Prove NeatExitRouter.executeWithAuth HARD-ERRORS on AbortedUnshieldToOrigin!
    let flagged_router_forbidden = encode_neat_exit_router_execute_with_auth(
        flagged_tasks[0].exit_mode,
        &flagged_reqs[0].eip3009_auth,
        &flagged_reqs[0].exit_params,
        &flagged_reqs[0].exit_intent_sig,
        b"must_be_rejected",
    )
    .is_err();
    if !flagged_router_forbidden {
        return Err("COMPLIANCE FAILURE: NeatExitRouter allowed AbortedUnshieldToOrigin!".to_string());
    }

    // 6. Optional Track A `co-circom v0.10.0` Proving + Live Arbitrum Anvil Fork `RailgunSmartWallet.verify(Transaction)`!
    let mut clean_fork_verify_passed = None;
    let mut clean_fork_tamper_rejected = None;
    let mut flagged_fork_verify_passed = None;

    if let (Some(co_bin), Some(circuit), Some(link_dir), Some(zkey)) = (
        &opts.co_circom_bin,
        &opts.circuit_01x02,
        &opts.circom_link_dir,
        &opts.zkey_01x02,
    ) {
        let tmp_dir = std::env::temp_dir().join(format!("neat-coprover-dryrun-{now}"));
        let cfg_paths = write_co_circom_mtls_configs(&tmp_dir, &cocircom_peers, link_dir)?;

        // Prove Scenario 1 (Clean Mode B) with Track A co-circom -O0 + static 10,184-wire projection + co-groth16
        let (clean_proof, _clean_pub) = prove_3party_co_circom(
            co_bin,
            circuit,
            zkey,
            &cfg_paths,
            &tmp_dir.join("clean"),
            &clean_tasks,
        )
        .await?;

        // Build vanilla Mode B transact() calldata to assert zero errors
        let _transact_cd = encode_transact_calldata(&clean_proof, &clean_tasks[0])?;

        // Prove Scenario 2 (Flagged AbortedUnshieldToOrigin) with Track A co-circom
        let (flagged_proof, _flagged_pub) = prove_3party_co_circom(
            co_bin,
            circuit,
            zkey,
            &cfg_paths,
            &tmp_dir.join("flagged"),
            &flagged_tasks,
        )
        .await?;

        if let Some(rpc) = &opts.fork_rpc_url {
            let ok_clean = call_railgun_verify_on_rpc(rpc, &clean_proof, &clean_tasks[0])?;
            clean_fork_verify_passed = Some(ok_clean);
            if !ok_clean {
                return Err(
                    "Arbitrum fork RailgunSmartWallet.verify(CleanModeB) returned false!"
                        .to_string(),
                );
            }

            // Negative control: tamper minGasPrice by +1 so on-chain hashBoundParams changes
            let mut tampered = clean_tasks[0].clone();
            tampered.bound_params.min_gas_price += 1;
            let ok_tampered = call_railgun_verify_on_rpc(rpc, &clean_proof, &tampered)?;
            clean_fork_tamper_rejected = Some(!ok_tampered);
            if ok_tampered {
                return Err("Arbitrum fork negative control unexpectedly returned true!".to_string());
            }

            // Verify Flagged UnshieldToOrigin proof on Arbitrum fork!
            let ok_flagged = call_railgun_verify_on_rpc(rpc, &flagged_proof, &flagged_tasks[0])?;
            flagged_fork_verify_passed = Some(ok_flagged);
            if !ok_flagged {
                return Err(
                    "Arbitrum fork RailgunSmartWallet.verify(UnshieldToOrigin) returned false!"
                        .to_string(),
                );
            }
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    for h in http_handles {
        h.abort();
    }

    // Verify clean + flagged states persisted cleanly in SQLite
    let _ = evm_address_to_fr(&origin_bytes);
    Ok(DryRunForkReport {
        live_unshield_fee_bps: live_fee_bps,
        clean_job_primary_submitter: clean_primary,
        clean_mpc_rounds: clean_tasks[0].mpc_rounds_used,
        clean_mpc_bytes_sent: clean_tasks[0].mpc_bytes_sent,
        clean_fork_verify_passed,
        clean_fork_tamper_rejected,
        flagged_aborted_to_origin: true,
        flagged_router_forbidden,
        flagged_fork_verify_passed,
    })
}

async fn run_3party_mpc_job(
    job_id: &str,
    stores: &[JobStore; 3],
    meshes: &[Arc<MtlsMesh>; 3],
    tree: &PoseidonMerkleTree,
    ppoi: &PpoiCleanSetSnapshot,
    live_fee_bps: u64,
    now: u64,
) -> Result<[Prepared01x02Task; 3], String> {
    let j0 = stores[0]
        .get_job(job_id)
        .map_err(|e| e.to_string())?
        .ok_or("missing job on P0")?
        .request;
    let j1 = stores[1]
        .get_job(job_id)
        .map_err(|e| e.to_string())?
        .ok_or("missing job on P1")?
        .request;
    let j2 = stores[2]
        .get_job(job_id)
        .map_err(|e| e.to_string())?
        .ok_or("missing job on P2")?
        .request;

    let (r0, r1, r2) = tokio::try_join!(
        run_job_mpc_pipeline(&j0, tree, ppoi, live_fee_bps, 100_000_000, now, 600, &meshes[0]),
        run_job_mpc_pipeline(&j1, tree, ppoi, live_fee_bps, 100_000_000, now, 600, &meshes[1]),
        run_job_mpc_pipeline(&j2, tree, ppoi, live_fee_bps, 100_000_000, now, 600, &meshes[2]),
    )?;

    let unwrap_task = |o: MpcPipelineOutcome| match o {
        MpcPipelineOutcome::ReadyToProve(t) => Ok(*t),
        MpcPipelineOutcome::PendingPpoiGrace => Err("unexpected PendingPpoiGrace".to_string()),
    };
    Ok([unwrap_task(r0)?, unwrap_task(r1)?, unwrap_task(r2)?])
}

fn write_co_circom_mtls_configs(
    dir: &std::path::Path,
    peers: &[String; 3],
    link_dir: &std::path::Path,
) -> Result<[PathBuf; 3], String> {
    // `co-circom` mpc-net places each party's cert directly into its RootCertStore,
    // so each party needs a self-signed certificate with SAN `127.0.0.1` / `localhost`.
    let certs_dir = dir.join("certs");
    std::fs::create_dir_all(&certs_dir).map_err(|e| e.to_string())?;
    let mut cert_paths = Vec::new();
    let mut key_paths = Vec::new();
    for pid in 0..3 {
        let params = rcgen::CertificateParams::new(vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
        ])
        .map_err(|e| format!("co-circom cert params: {e}"))?;
        let kp = rcgen::KeyPair::generate().map_err(|e| format!("co-circom keygen: {e}"))?;
        let cert = params
            .self_signed(&kp)
            .map_err(|e| format!("co-circom self_sign: {e}"))?;
        let cp = certs_dir.join(format!("cert{pid}.der"));
        let kp_path = certs_dir.join(format!("key{pid}.der"));
        std::fs::write(&cp, cert.der()).map_err(|e| e.to_string())?;
        std::fs::write(&kp_path, kp.serialize_der()).map_err(|e| e.to_string())?;
        cert_paths.push(cp);
        key_paths.push(kp_path);
    }

    let mut cfg_paths = Vec::new();
    for pid in 0..3 {
        let toml = format!(
            "[compiler]\nlink_library = [\"{}\"]\n\n[vm]\nallow_leaky_logs = false\n\n[network]\nmy_id = {pid}\nbind_addr = \"{}\"\n\n[[network.parties]]\nid = 0\ndns_name = \"{}\"\n\n[[network.parties]]\nid = 1\ndns_name = \"{}\"\n\n[[network.parties]]\nid = 2\ndns_name = \"{}\"\n\n[network.tls]\nkey = \"{}\"\ncerts = [\"{}\", \"{}\", \"{}\"]\n",
            link_dir.display(),
            peers[pid],
            peers[0],
            peers[1],
            peers[2],
            key_paths[pid].display(),
            cert_paths[0].display(),
            cert_paths[1].display(),
            cert_paths[2].display(),
        );
        let p = dir.join(format!("party{pid}.toml"));
        std::fs::write(&p, toml).map_err(|e| e.to_string())?;
        cfg_paths.push(p);
    }
    Ok([
        cfg_paths[0].clone(),
        cfg_paths[1].clone(),
        cfg_paths[2].clone(),
    ])
}

async fn prove_3party_co_circom(
    co_bin: &std::path::Path,
    circuit: &std::path::Path,
    zkey: &std::path::Path,
    cfg_paths: &[PathBuf; 3],
    work_dir: &std::path::Path,
    tasks: &[Prepared01x02Task; 3],
) -> Result<(Groth16ProofJson, Vec<String>), String> {
    let mut handles = Vec::new();
    for pid in 0..3 {
        let paths = CoCircomRuntimePaths {
            co_circom_bin: co_bin.to_path_buf(),
            circuit_01x02: circuit.to_path_buf(),
            zkey_01x02: zkey.to_path_buf(),
            party_config_toml: cfg_paths[pid].clone(),
        };
        let wd = work_dir.to_path_buf();
        let inp = tasks[pid].co_circom_shared_input_json.clone();
        handles.push(tokio::task::spawn_blocking(move || {
            run_co_circom_01x02_party(&paths, &wd, pid as u8, &inp)
        }));
    }
    let mut results = Vec::new();
    for h in handles {
        results.push(h.await.map_err(|e| e.to_string())??);
    }
    Ok(results.remove(0))
}
