//! Pure-Rust Circom 2.0.6 WASM witness calculator (`wasmi`) for unmodified Railgun `01x02.wasm`.
//! Zero external Node/snarkjs runtime required inside the Oasis ROFL TDX enclave.

use ark_bn254::Fr as Bn254Fr;
use ark_ff::{BigInt, PrimeField};
use std::path::Path;
use wasmi::{Caller, Engine, Linker, Module, Store};

/// Flattened input map for Railgun's `01x02` (`JoinSplit(1, 2, 16)`) circuit.
#[derive(Debug, Clone)]
pub struct Railgun01x02Inputs {
    pub merkle_root: Bn254Fr,
    pub bound_params_hash: Bn254Fr,
    pub nullifier: Bn254Fr,
    pub commitments_out: [Bn254Fr; 2],
    pub token: Bn254Fr,
    pub public_key: [Bn254Fr; 2],
    pub signature: [Bn254Fr; 3],
    pub random_in: Bn254Fr,
    pub value_in: Bn254Fr,
    pub path_elements: [Bn254Fr; 16],
    pub leaf_index: Bn254Fr,
    pub nullifying_key: Bn254Fr,
    pub npk_out: [Bn254Fr; 2],
    pub value_out: [Bn254Fr; 2],
}

/// Pre-compiled Circom 2.0.6 WASM witness calculator (reused across all jobs in enclave RAM).
pub struct CircomWasmWitnessCalc {
    engine: Engine,
    module: Module,
}

#[derive(Default)]
struct WasmHostState {
    exception_code: Option<i32>,
}

/// Circom 2.0.6 exact 64-bit FNV-1a signal-name hash (`witness_calculator.js`).
fn fnv1a_64(name: &str) -> (i32, i32) {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in name.as_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x00000100000001b3);
    }
    ((hash >> 32) as i32, (hash & 0xffff_ffff) as i32)
}

fn fr_to_u32_le(x: Bn254Fr) -> [u32; 8] {
    let limbs = x.into_bigint().0;
    [
        limbs[0] as u32,
        (limbs[0] >> 32) as u32,
        limbs[1] as u32,
        (limbs[1] >> 32) as u32,
        limbs[2] as u32,
        (limbs[2] >> 32) as u32,
        limbs[3] as u32,
        (limbs[3] >> 32) as u32,
    ]
}

fn u32_le_to_fr(words: [u32; 8]) -> Result<Bn254Fr, String> {
    let limbs = [
        (words[0] as u64) | ((words[1] as u64) << 32),
        (words[2] as u64) | ((words[3] as u64) << 32),
        (words[4] as u64) | ((words[5] as u64) << 32),
        (words[6] as u64) | ((words[7] as u64) << 32),
    ];
    Bn254Fr::from_bigint(BigInt(limbs)).ok_or_else(|| "witness_wire_exceeds_modulus".to_string())
}

impl CircomWasmWitnessCalc {
    pub fn from_file(wasm_path: &Path) -> Result<Self, String> {
        let bytes = std::fs::read(wasm_path).map_err(|_| "wasm_file_read_failed".to_string())?;
        Self::from_bytes(&bytes)
    }

    pub fn from_bytes(wasm_bytes: &[u8]) -> Result<Self, String> {
        let engine = Engine::default();
        let module = Module::new(&engine, wasm_bytes)
            .map_err(|e| format!("wasm_compile_failed: {e}"))?;
        Ok(Self { engine, module })
    }

    /// Calculate the full `10,190`-wire BN254 `Fr` witness for Railgun's `01x02` circuit.
    pub fn calculate_01x02_witness(&self, inp: &Railgun01x02Inputs) -> Result<Vec<Bn254Fr>, String> {
        let mut store = Store::new(&self.engine, WasmHostState::default());
        let mut linker = Linker::<WasmHostState>::new(&self.engine);

        // Register Circom 2.0.6 runtime host stubs (zero-PII: never print witness/signal values!)
        linker
            .func_wrap(
                "runtime",
                "exceptionHandler",
                |mut caller: Caller<'_, WasmHostState>, code: i32| {
                    caller.data_mut().exception_code = Some(code);
                },
            )
            .map_err(|_| "wasm_link_error")?;
        linker
            .func_wrap("runtime", "printErrorMessage", || {})
            .map_err(|_| "wasm_link_error")?;
        linker
            .func_wrap("runtime", "writeBufferMessage", || {})
            .map_err(|_| "wasm_link_error")?;
        linker
            .func_wrap("runtime", "showSharedRWMemory", || {})
            .map_err(|_| "wasm_link_error")?;

        let instance = linker
            .instantiate(&mut store, &self.module)
            .map_err(|e| format!("wasm_instantiate_failed: {e}"))?
            .start(&mut store)
            .map_err(|e| format!("wasm_start_failed: {e}"))?;

        let init = instance
            .get_typed_func::<i32, ()>(&store, "init")
            .map_err(|_| "wasm_missing_init")?;
        let get_n32 = instance
            .get_typed_func::<(), i32>(&store, "getFieldNumLen32")
            .map_err(|_| "wasm_missing_n32")?;
        let write_rw = instance
            .get_typed_func::<(i32, i32), ()>(&store, "writeSharedRWMemory")
            .map_err(|_| "wasm_missing_write_rw")?;
        let read_rw = instance
            .get_typed_func::<i32, i32>(&store, "readSharedRWMemory")
            .map_err(|_| "wasm_missing_read_rw")?;
        let set_input = instance
            .get_typed_func::<(i32, i32, i32), ()>(&store, "setInputSignal")
            .map_err(|_| "wasm_missing_set_input")?;
        let get_wit_size = instance
            .get_typed_func::<(), i32>(&store, "getWitnessSize")
            .map_err(|_| "wasm_missing_witness_size")?;
        let get_witness = instance
            .get_typed_func::<i32, ()>(&store, "getWitness")
            .map_err(|_| "wasm_missing_get_witness")?;

        let n32 = get_n32
            .call(&mut store, ())
            .map_err(|_| "wasm_get_n32_failed")?;
        if n32 != 8 {
            return Err(format!("expected BN254 n32=8, got {n32}"));
        }

        // Initialize with sanityCheck = 1 so circuit assertions are enforced
        init.call(&mut store, 1)
            .map_err(|_| "wasm_init_failed")?;

        let signals: [(&str, &[Bn254Fr]); 14] = [
            ("merkleRoot", std::slice::from_ref(&inp.merkle_root)),
            ("boundParamsHash", std::slice::from_ref(&inp.bound_params_hash)),
            ("nullifiers", std::slice::from_ref(&inp.nullifier)),
            ("commitmentsOut", &inp.commitments_out),
            ("token", std::slice::from_ref(&inp.token)),
            ("publicKey", &inp.public_key),
            ("signature", &inp.signature),
            ("randomIn", std::slice::from_ref(&inp.random_in)),
            ("valueIn", std::slice::from_ref(&inp.value_in)),
            ("pathElements", &inp.path_elements),
            ("leavesIndices", std::slice::from_ref(&inp.leaf_index)),
            ("nullifyingKey", std::slice::from_ref(&inp.nullifying_key)),
            ("npkOut", &inp.npk_out),
            ("valueOut", &inp.value_out),
        ];

        for (name, values) in signals {
            let (h_msb, h_lsb) = fnv1a_64(name);
            for (pos, &val) in values.iter().enumerate() {
                let words = fr_to_u32_le(val);
                for (j, &w) in words.iter().enumerate() {
                    write_rw
                        .call(&mut store, (j as i32, w as i32))
                        .map_err(|_| "wasm_write_rw_failed")?;
                }
                set_input
                    .call(&mut store, (h_msb, h_lsb, pos as i32))
                    .map_err(|_| "wasm_set_input_failed")?;
                if let Some(code) = store.data().exception_code {
                    return Err(format!("circom_constraint_assertion_failed_code_{code}"));
                }
            }
        }

        let wit_size = get_wit_size
            .call(&mut store, ())
            .map_err(|_| "wasm_witness_size_failed")? as usize;
        let mut witness = Vec::with_capacity(wit_size);
        for i in 0..wit_size {
            get_witness
                .call(&mut store, i as i32)
                .map_err(|_| "wasm_get_witness_failed")?;
            if let Some(code) = store.data().exception_code {
                return Err(format!("circom_witness_assertion_failed_code_{code}"));
            }
            let mut words = [0u32; 8];
            for (j, slot) in words.iter_mut().enumerate() {
                *slot = read_rw
                    .call(&mut store, j as i32)
                    .map_err(|_| "wasm_read_rw_failed")? as u32;
            }
            witness.push(u32_le_to_fr(words)?);
        }

        Ok(witness)
    }
}
