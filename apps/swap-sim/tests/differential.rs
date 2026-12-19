//! GATE 2: every Lean vector replays identically on the SBPFv3 program.

use swap_sim::{chain::Chain, vectors::replay_all};

#[test]
fn lean_vectors_replay_exactly() {
    let r = replay_all();
    let so = Chain::so_len();
    println!("program .so: {so} bytes");
    println!("replayed {} scenarios / {} steps", r.scenarios, r.steps);
    println!("{}", r.cu.table());
    let cu_json: serde_json::Value = r.cu.by_op.iter()
        .map(|(k, v)| (k.clone(), serde_json::json!({"min": v.iter().min(), "max": v.iter().max(), "n": v.len()})))
        .collect::<serde_json::Map<_, _>>().into();
    let out = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/cu_report.json");
    std::fs::write(out, serde_json::to_string_pretty(&cu_json).unwrap()).unwrap();
    assert!(r.steps > 0);
    assert!(r.mismatches.is_empty(), "{} mismatches:\n{}", r.mismatches.len(), r.mismatches.join("\n"));
}
