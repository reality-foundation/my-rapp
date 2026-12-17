//! Shared WASM execution and commitment conventions (Option B, design §4).
//!
//! This crate is compiled twice: natively into the sidecar (journal checks) and to riscv into
//! the RISC Zero guest. Both paths run EXACTLY this code, which is what makes the
//! fast-path-vs-proof divergence check meaningful and keeps the commitment preimages
//! identical everywhere.
//!
//! The string conventions are mirrored in `org.reality.dag.l1.zk.Commitments` on the JVM and
//! pinned by tests on both sides (`SidecarWireFormatSuite`, `commitments::tests`). Change
//! them in lockstep or every proof stops verifying.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// What the prover guest executes. `values` are the raw i64 values crossing the WASM
/// boundary — the only input encoding the JVM and the circuit can hash identically.
///
/// There are three calling conventions. The first two commit over `function` + `values`:
///   - arguments (`memory_args` false, e.g. `add`): `values` map 1:1 to the function's
///     parameters (fixed arity).
///   - values in memory (`memory_args` true, e.g. `sum`): `values` are written little-endian
///     into the module's exported linear memory and the function is called as
///     `f(ptr=0, len=values.len())`, so a single execution reduces a partition of ANY size.
///
/// The third is for input that is not integers, a string for one:
///   - bytes in memory (`bytes` present): the bytes are written into the module's exported
///     linear memory as they are and the function is called as `f(ptr=0, len=bytes.len())`.
///     It commits over `function` + the bytes under a tag of its own (`input_commitment_bytes`),
///     so a proof of a call with bytes is never a proof of a call with values. `values` is
///     empty and `memory_args` false.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GuestInput {
    pub wasm: Vec<u8>,
    pub function: String,
    pub values: Vec<i64>,
    #[serde(default)]
    pub memory_args: bool,
    #[serde(default)]
    pub bytes: Option<Vec<u8>>,
}

/// Committed to the proof journal; must match the JVM's `PublicValues` JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicValues {
    pub image_hash: String,
    pub input_commitment: String,
    pub output_commitment: String,
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// sha256Hex("zk-input-v1:" + function + ":" + values joined with ','). The function name is
/// part of the preimage so a proof of `add(10,20)` cannot pass as a proof of `multiply(10,20)`.
pub fn input_commitment(function: &str, values: &[i64]) -> String {
    sha256_hex(format!("zk-input-v1:{}:{}", function, join_values(values)).as_bytes())
}

/// sha256Hex("zk-input-bytes-v1:" + function + ":" + sha256Hex(bytes)): the commitment of a
/// call whose input is bytes. The tag differs from `input_commitment`'s, so the two never
/// agree, whatever the function is called.
pub fn input_commitment_bytes(function: &str, bytes: &[u8]) -> String {
    sha256_hex(format!("zk-input-bytes-v1:{}:{}", function, sha256_hex(bytes)).as_bytes())
}

/// sha256Hex("zk-output-v1:" + values joined with ',').
pub fn output_commitment(values: &[i64]) -> String {
    sha256_hex(format!("zk-output-v1:{}", join_values(values)).as_bytes())
}

fn join_values(values: &[i64]) -> String {
    values.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(",")
}

/// Execute `input.function` from `input.wasm` on `input.values` with wasmi and return the
/// public values plus the raw outputs. Everything committed is computed HERE, from the bytes
/// actually executed — never echoed from the job — so a dishonest job cannot influence the
/// journal (design §6.3).
pub fn execute_and_commit(input: &GuestInput) -> Result<(PublicValues, Vec<i64>), String> {
    let image_hash = sha256_hex(&input.wasm);

    let engine = wasmi::Engine::default();
    let module = wasmi::Module::new(&engine, &input.wasm[..]).map_err(|e| format!("invalid wasm module: {e}"))?;
    let mut store = wasmi::Store::new(&engine, ());
    let linker: wasmi::Linker<()> = wasmi::Linker::new(&engine);
    let instance = linker
        .instantiate(&mut store, &module)
        .map_err(|e| format!("instantiation failed: {e}"))?
        .start(&mut store)
        .map_err(|e| format!("start failed: {e}"))?;

    let func = instance
        .get_func(&store, &input.function)
        .ok_or_else(|| format!("function '{}' not found", input.function))?;
    let func_ty = func.ty(&store);

    // (ptr, len) of data written at the start of the module's exported memory.
    let mut in_memory = |convention: &str, bytes: &[u8], len: usize| -> Result<Vec<wasmi::Val>, String> {
        let memory = instance
            .get_memory(&store, "memory")
            .ok_or_else(|| format!("{convention} function '{}' requires an exported 'memory'", input.function))?;
        if func_ty.params() != [wasmi::core::ValType::I32, wasmi::core::ValType::I32] {
            return Err(format!(
                "{convention} function '{}' must take (i32 ptr, i32 len), got {:?}",
                input.function,
                func_ty.params()
            ));
        }
        memory
            .write(&mut store, 0, bytes)
            .map_err(|e| format!("writing {} bytes to memory: {e}", bytes.len()))?;
        let len = i32::try_from(len).map_err(|_| format!("{len} does not fit the i32 length"))?;
        Ok(vec![wasmi::Val::I32(0), wasmi::Val::I32(len)])
    };

    let params: Vec<wasmi::Val> = if let Some(bytes) = &input.bytes {
        // Bytes convention: the input is the bytes themselves, and the commitment binds them.
        if input.memory_args || !input.values.is_empty() {
            return Err(format!(
                "function '{}' is called with bytes or with values, and the job gives both",
                input.function
            ));
        }
        in_memory("bytes", bytes, bytes.len())?
    } else if input.memory_args {
        // Variadic convention: write the values into linear memory and pass (ptr, len), so a
        // partition of any size is one execution. The commitment still binds `function` + the
        // data `values` (below), not the ptr/len passed here.
        let mut bytes = Vec::with_capacity(input.values.len() * 8);
        for v in &input.values {
            bytes.extend_from_slice(&v.to_le_bytes());
        }
        in_memory("memory-args", &bytes, input.values.len())?
    } else {
        // Args convention: values map 1:1 to the function's parameters.
        let params: Vec<wasmi::Val> = func_ty
            .params()
            .iter()
            .zip(input.values.iter())
            .map(|(ty, v)| match ty {
                wasmi::core::ValType::I32 => i32::try_from(*v)
                    .map(wasmi::Val::I32)
                    .map_err(|_| format!("value {v} does not fit the i32 parameter")),
                wasmi::core::ValType::I64 => Ok(wasmi::Val::I64(*v)),
                other => Err(format!("unsupported parameter type {other:?} (only i32/i64)")),
            })
            .collect::<Result<_, _>>()?;
        if params.len() != func_ty.params().len() || input.values.len() != func_ty.params().len() {
            return Err(format!(
                "function '{}' expects {} parameters, got {}",
                input.function,
                func_ty.params().len(),
                input.values.len()
            ));
        }
        params
    };

    let mut results: Vec<wasmi::Val> = func_ty
        .results()
        .iter()
        .map(|ty| match ty {
            wasmi::core::ValType::I32 => Ok(wasmi::Val::I32(0)),
            wasmi::core::ValType::I64 => Ok(wasmi::Val::I64(0)),
            other => Err(format!("unsupported result type {other:?} (only i32/i64)")),
        })
        .collect::<Result<_, _>>()?;

    func.call(&mut store, &params, &mut results)
        .map_err(|e| format!("execution trapped: {e}"))?;

    let outputs: Vec<i64> = results
        .iter()
        .map(|v| match v {
            wasmi::Val::I32(x) => Ok(*x as i64),
            wasmi::Val::I64(x) => Ok(*x),
            other => Err(format!("unsupported result value {other:?}")),
        })
        .collect::<Result<_, _>>()?;

    let public_values = PublicValues {
        image_hash,
        input_commitment: match &input.bytes {
            Some(bytes) => input_commitment_bytes(&input.function, bytes),
            None => input_commitment(&input.function, &input.values),
        },
        output_commitment: output_commitment(&outputs),
    };
    Ok((public_values, outputs))
}

#[cfg(test)]
mod tests {
    use super::*;

    // (module (func (export "add") (param i32 i32) (result i32) local.get 0 local.get 1 i32.add))
    const ADD_WAT: &str = r#"(module (func (export "add") (param i32 i32) (result i32) local.get 0 local.get 1 i32.add))"#;

    fn add_wasm() -> Vec<u8> {
        wat::parse_str(ADD_WAT).expect("valid wat")
    }

    // Combined ops module hosted by the WasmZk cluster: args-convention `add(i32,i32)->i32` plus the
    // variadic memory-convention `sum(ptr,len)->i64` (reads `len` little-endian i64s from exported
    // memory). One binary → one image hash serves the add-based tests and the variadic map-reduce.
    const SUM_WAT: &str = r#"(module
        (memory (export "memory") 1)
        (func (export "add") (param i32 i32) (result i32) local.get 0 local.get 1 i32.add)
        (func (export "sum") (param $ptr i32) (param $len i32) (result i64)
          (local $i i32) (local $acc i64)
          (block $done
            (loop $loop
              (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
              (local.set $acc
                (i64.add (local.get $acc)
                  (i64.load (i32.add (local.get $ptr) (i32.mul (local.get $i) (i32.const 8))))))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br $loop)))
          (local.get $acc)))"#;

    fn sum_wasm() -> Vec<u8> {
        wat::parse_str(SUM_WAT).expect("valid wat")
    }

    #[test]
    fn commitment_conventions_are_pinned() {
        // Mirrors SidecarWireFormatSuite on the JVM — same literals, same hashes.
        assert_eq!(
            input_commitment("add", &[10, 20]),
            "338f7961ef191778d296706efc0f7ff4f8a18fa9387152d58396d533d58a5c02"
        );
        assert_eq!(
            output_commitment(&[30]),
            "7dea44d10aa7c2cf10b510c6aa56e0854d6f0a31d69692976db51ac846ca02ec"
        );
    }

    #[test]
    fn executes_wasm_and_commits_computed_output() {
        let wasm = add_wasm();
        let input = GuestInput {
            wasm: wasm.clone(),
            function: "add".to_string(),
            values: vec![10, 20],
            memory_args: false,
            ..Default::default()
        };
        let (public_values, outputs) = execute_and_commit(&input).expect("executes");
        assert_eq!(outputs, vec![30]);
        assert_eq!(public_values.image_hash, sha256_hex(&wasm));
        assert_eq!(public_values.input_commitment, input_commitment("add", &[10, 20]));
        assert_eq!(public_values.output_commitment, output_commitment(&[30]));
    }

    // Generator (run with `cargo test -p wasm-exec emit_wasm_ops -- --ignored`): writes the canonical
    // combined add+sum binary from SUM_WAT to the hosting locations. SUM_WAT is the reproducible
    // source of truth for the committed wasm_ops.wasm.
    #[test]
    #[ignore]
    fn emit_wasm_ops() {
        let bytes = sum_wasm();
        for p in [
            "../../keys/wasm_ops.wasm",
            "../../modules/combined/src/test/resources/wasm/wasm_ops.wasm",
        ] {
            std::fs::write(p, &bytes).unwrap_or_else(|e| panic!("write {p}: {e}"));
            eprintln!("wrote {p} ({} bytes)", bytes.len());
        }
    }

    // The template's policy (policies/eligibility.wat), hosted by the WASM rApp template cluster.
    const ELIGIBILITY_WAT: &str = include_str!("../policies/eligibility.wat");

    fn eligibility_wasm() -> Vec<u8> {
        wat::parse_str(ELIGIBILITY_WAT).expect("valid wat")
    }

    // Generator (run with `cargo test -p wasm-exec emit_eligibility -- --ignored`): compiles
    // policies/eligibility.wat to the binary the template cluster hosts.
    #[test]
    #[ignore]
    fn emit_eligibility() {
        let p = "../../keys/eligibility.wasm";
        let bytes = eligibility_wasm();
        std::fs::write(p, &bytes).unwrap_or_else(|e| panic!("write {p}: {e}"));
        eprintln!("wrote {p} ({} bytes)", bytes.len());
    }

    #[test]
    fn the_hosted_eligibility_binary_is_the_policy_source_compiled() {
        let hosted = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../keys/eligibility.wasm")).expect("keys/eligibility.wasm");
        assert_eq!(hosted, eligibility_wasm(), "regenerate with `cargo test -p wasm-exec emit_eligibility -- --ignored`");
    }

    #[test]
    fn eligibility_policy_decides_and_commits_its_decision() {
        let wasm = eligibility_wasm();
        let decide = |age: i64, score: i64| {
            let input = GuestInput {
                wasm: wasm.clone(),
                function: "eligible".to_string(),
                values: vec![age, score],
                memory_args: false,
                ..Default::default()
            };
            execute_and_commit(&input).expect("executes")
        };
        for (age, score, decision) in [(25, 700, 1), (18, 650, 1), (17, 700, 0), (25, 649, 0)] {
            let (public_values, outputs) = decide(age, score);
            assert_eq!(outputs, vec![decision], "eligible({age}, {score})");
            assert_eq!(public_values.image_hash, sha256_hex(&wasm));
            assert_eq!(public_values.input_commitment, input_commitment("eligible", &[age, score]));
            assert_eq!(public_values.output_commitment, output_commitment(&[decision]));
        }
    }

    fn in_region(code: &[u8]) -> Result<(PublicValues, Vec<i64>), String> {
        execute_and_commit(&GuestInput {
            wasm: eligibility_wasm(),
            function: "in_region".to_string(),
            bytes: Some(code.to_vec()),
            ..Default::default()
        })
    }

    #[test]
    fn a_string_is_passed_as_bytes_in_memory_and_the_commitment_binds_them() {
        for (code, decision) in [("DE", 1), ("FR", 1), ("NL", 1), ("US", 0), ("D", 0), ("DEU", 0), ("", 0)] {
            let (public_values, outputs) = in_region(code.as_bytes()).expect("executes");
            assert_eq!(outputs, vec![decision], "in_region({code:?})");
            assert_eq!(public_values.input_commitment, input_commitment_bytes("in_region", code.as_bytes()));
            assert_eq!(public_values.output_commitment, output_commitment(&[decision]));
        }
    }

    #[test]
    fn bytes_commitment_convention_is_pinned() {
        // Mirrors SidecarWireFormatSuite on the JVM — same literals, same hash.
        assert_eq!(
            input_commitment_bytes("in_region", b"DE"),
            "16146e562231b6bd012011535bd2991a8dd2b44560e296196d7ad9522507215a"
        );
    }

    #[test]
    fn a_call_with_bytes_and_a_call_with_values_never_commit_alike() {
        // "DE" as bytes, and the same two bytes given as values: other tags, other commitments
        assert_ne!(input_commitment_bytes("in_region", b"DE"), input_commitment("in_region", &[0x44, 0x45]));
        // the bytes of one little-endian i64 are what the values convention writes for that value
        let as_value = 0x4544i64;
        assert_ne!(
            input_commitment_bytes("in_region", &as_value.to_le_bytes()),
            input_commitment("in_region", &[as_value])
        );
    }

    #[test]
    fn a_job_with_bytes_and_values_both_is_refused_and_bytes_need_memory_and_ptr_len() {
        let both = GuestInput {
            wasm: eligibility_wasm(),
            function: "in_region".to_string(),
            values: vec![1],
            bytes: Some(b"DE".to_vec()),
            ..Default::default()
        };
        assert!(execute_and_commit(&both).unwrap_err().contains("gives both"));

        let no_memory = GuestInput {
            wasm: add_wasm(),
            function: "add".to_string(),
            bytes: Some(b"DE".to_vec()),
            ..Default::default()
        };
        assert!(execute_and_commit(&no_memory).unwrap_err().contains("requires an exported 'memory'"));

        let not_ptr_len = GuestInput {
            wasm: sum_wasm(),
            function: "sum".to_string(),
            bytes: Some(vec![0u8; 70_000]),
            ..Default::default()
        };
        // more bytes than the module's one page of memory holds
        assert!(execute_and_commit(&not_ptr_len).unwrap_err().contains("writing 70000 bytes"));
    }

    #[test]
    fn variadic_sum_reduces_partitions_of_any_size_via_memory() {
        let wasm = sum_wasm();
        // Partitions of size 5, 1, and — critically — 2 (which count-based convention detection
        // would misread as args mode): memory_args makes the convention explicit and unambiguous.
        for values in [vec![1, 2, 3, 4, 5], vec![42], vec![10, 20]] {
            let input = GuestInput {
                wasm: wasm.clone(),
                function: "sum".to_string(),
                values: values.clone(),
                memory_args: true,
                ..Default::default()
            };
            let (public_values, outputs) = execute_and_commit(&input).expect("executes");
            assert_eq!(outputs, vec![values.iter().sum::<i64>()]);
            // Commitment binds the DATA values, not the ptr/len passed to the function.
            assert_eq!(public_values.input_commitment, input_commitment("sum", &values));
            assert_eq!(public_values.output_commitment, output_commitment(&outputs));
        }
    }

    #[test]
    fn memory_args_requires_ptr_len_signature_and_exported_memory() {
        // add (no exported memory, wrong signature) cannot be driven as a memory-args function.
        let input = GuestInput {
            wasm: add_wasm(),
            function: "add".to_string(),
            values: vec![1, 2, 3],
            memory_args: true,
            ..Default::default()
        };
        assert!(execute_and_commit(&input).is_err());
    }

    #[test]
    fn rejects_unknown_function_and_arity_mismatch() {
        let input = GuestInput {
            wasm: add_wasm(),
            function: "nope".to_string(),
            values: vec![1],
            memory_args: false,
            ..Default::default()
        };
        assert!(execute_and_commit(&input).is_err());

        let input = GuestInput {
            wasm: add_wasm(),
            function: "add".to_string(),
            values: vec![1],
            memory_args: false,
            ..Default::default()
        };
        assert!(execute_and_commit(&input).is_err());
    }
}
