//! Replay `formal/vectors.json` (exported from the Lean spec) against the real
//! SBPFv3 program and compare every step: accept/reject, error code, party
//! balances, escrow state, escrow lamports, amount and revealed secret.

use std::collections::BTreeMap;

use serde_json::Value;
use solana_address::Address;
use solana_keypair::Keypair;
use solana_signer::Signer;

use crate::chain::{tag, Chain, InitArgs, TxOutcome};
use crate::points::{dec_to_le32, lift_point};

pub fn vectors_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../formal/vectors.json")
}

/// Per-instruction compute units observed on successful steps.
#[derive(Default, Debug)]
pub struct CuStats {
    pub by_op: BTreeMap<String, Vec<u64>>,
}

impl CuStats {
    pub fn record(&mut self, op: &str, cu: u64) {
        self.by_op.entry(op.to_string()).or_default().push(cu);
    }
    pub fn table(&self) -> String {
        let mut s = String::from("| instruction | samples | min CU | max CU |\n|---|---|---|---|\n");
        for (op, v) in &self.by_op {
            s += &format!("| {op} | {} | {} | {} |\n", v.len(), v.iter().min().unwrap(), v.iter().max().unwrap());
        }
        s
    }
}

pub struct Report {
    pub scenarios: usize,
    pub steps: usize,
    pub mismatches: Vec<String>,
    pub cu: CuStats,
}

struct Parties {
    by_id: BTreeMap<u64, Keypair>,
}

impl Parties {
    fn key(&self, id: u64) -> &Keypair {
        &self.by_id[&id]
    }
    fn addr(&self, id: u64) -> Address {
        self.by_id[&id].pubkey()
    }
}

pub fn replay_all() -> Report {
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(vectors_path()).expect("vectors.json"))
        .expect("json");
    let rent_lean = doc["rent"].as_u64().unwrap();
    let alice_id = doc["parties"]["alice"].as_u64().unwrap();
    let bob_id = doc["parties"]["bob"].as_u64().unwrap();
    let mallory_id = doc["parties"]["mallory"].as_u64().unwrap();
    let mut report = Report { scenarios: 0, steps: 0, mismatches: vec![], cu: CuStats::default() };

    for (si, sc) in doc["scenarios"].as_array().unwrap().iter().enumerate() {
        let name = sc["name"].as_str().unwrap();
        let mut chain = Chain::new();
        let rent_chain = chain.rent_exempt_escrow();
        assert_eq!(rent_chain, rent_lean, "Lean RENT constant differs from the chain's Rent sysvar");

        let parties = Parties {
            by_id: [alice_id, bob_id, mallory_id].into_iter().map(|id| (id, Keypair::new())).collect(),
        };
        chain.fund(&parties.addr(alice_id), sc["balA"].as_u64().unwrap());
        chain.fund(&parties.addr(bob_id), sc["balB"].as_u64().unwrap());
        chain.fund(&parties.addr(mallory_id), 1_000_000_000);
        let swap_id = {
            let mut id = [0u8; 32];
            id[..name.len().min(32)].copy_from_slice(&name.as_bytes()[..name.len().min(32)]);
            id[31] = si as u8;
            id
        };
        let bob = parties.addr(bob_id);
        let (pda, _) = chain.escrow_pda(&swap_id, &bob);

        for (i, step) in sc["steps"].as_array().unwrap().iter().enumerate() {
            report.steps += 1;
            let slot = step["slot"].as_u64().unwrap();
            chain.warp(slot);
            let ixv = &step["ix"];
            let op = ixv["op"].as_str().unwrap();
            let signer_id = ixv["signer"].as_u64().unwrap();
            let signer = parties.key(signer_id);
            let secret = ixv.get("secret").and_then(|s| s.as_str()).map(dec_to_le32);

            let cosigner = ixv.get("cosigner").and_then(|c| c.as_u64()).map(|c| parties.key(c));
            let ix = if op == "init" {
                let args = InitArgs {
                    swap_id,
                    alice: parties.addr(ixv["alice"].as_u64().unwrap()),
                    s_a: lift_point(&ixv["sa"]),
                    s_b: lift_point(&ixv["sb"]),
                    amount: ixv["amount"].as_u64().unwrap(),
                    t1c: ixv["t1c"].as_u64().unwrap(),
                    t1r: ixv["t1r"].as_u64().unwrap(),
                    t2: ixv["t2"].as_u64().unwrap(),
                };
                chain.init_ix(&bob, &signer.pubkey(), &args)
            } else if op == "lock_claim" {
                chain.lock_claim_ix(&signer.pubkey(), &pda, &cosigner.unwrap().pubkey())
            } else {
                let t = match op {
                    "finalize_claim" => tag::FINALIZE_CLAIM,
                    "expire_claim_lock" => tag::EXPIRE_CLAIM_LOCK,
                    "lock_cancel" => tag::LOCK_CANCEL,
                    "execute_refund" => tag::EXECUTE_REFUND,
                    "slash_grief" => tag::SLASH_GRIEF,
                    "close_escrow" => tag::CLOSE_ESCROW,
                    o => panic!("unknown op {o}"),
                };
                chain.op_ix(t, &signer.pubkey(), &pda, secret)
            };
            let outcome = match cosigner {
                Some(c) if c.pubkey() != signer.pubkey() => chain.send(ix, &[signer, c]),
                _ => chain.send(ix, &[signer]),
            };
            let ctx = format!("{name}#{i} {op}@{slot}");

            // Verdict.
            let exp = &step["expect"];
            match (exp["ok"].as_bool().unwrap(), &outcome) {
                (true, TxOutcome::Ok { cu }) => report.cu.record(op, *cu),
                (false, TxOutcome::Custom { code, .. }) if *code as u64 == exp["code"].as_u64().unwrap() => {}
                _ => report.mismatches.push(format!("{ctx}: expected {exp}, got {outcome:?}")),
            }

            // Post-state.
            let after = &step["after"];
            let got_a = chain.lamports(&parties.addr(alice_id));
            let got_b = chain.lamports(&bob);
            if got_a != after["balA"].as_u64().unwrap() || got_b != after["balB"].as_u64().unwrap() {
                report.mismatches.push(format!(
                    "{ctx}: balances alice={got_a} bob={got_b}, Lean {}/{}",
                    after["balA"], after["balB"]
                ));
            }
            match (&after["escrow"], chain.escrow(&pda)) {
                (Value::Null, None) => {
                    if chain.lamports(&pda) != 0 {
                        report.mismatches.push(format!("{ctx}: closed escrow still holds lamports"));
                    }
                }
                (Value::Null, Some(e)) => report.mismatches.push(format!("{ctx}: escrow exists on chain: {e:?}")),
                (ev, None) => report.mismatches.push(format!("{ctx}: escrow missing on chain, Lean {ev}")),
                (ev, Some(e)) => {
                    let rev = match ev["revealed"].as_str() {
                        Some(d) => dec_to_le32(d),
                        None => [0u8; 32],
                    };
                    if e.state as u64 != ev["state"].as_u64().unwrap()
                        || e.lamports != ev["bal"].as_u64().unwrap()
                        || e.amount != ev["amount"].as_u64().unwrap()
                        || e.revealed_secret != rev
                    {
                        report.mismatches.push(format!("{ctx}: escrow {e:?} vs Lean {ev}"));
                    }
                }
            }
        }
        report.scenarios += 1;
    }
    report
}
