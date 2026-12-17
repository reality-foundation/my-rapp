//! Proving backend: the wasmi WASM interpreter runs inside a RISC Zero guest, so ANY wasm —
//! whatever source language it was compiled from — is provable with no ABI constraints
//! (Option B, design §4). This is the ONLY backend: there is no dev/mock mode, and risc0's
//! own dev mode (fake receipts) is refused at startup.

use wasm_exec::PublicValues;

/// Result of a successful prove, including the zkVM session statistics used for
/// capacity/energy analysis (design: metrics are advisory and never consensus-bound).
pub struct ProveOutcome {
    pub public_values: PublicValues,
    pub proof_bytes: String,
    /// Number of zkVM segments the execution split into. 1 for small executions;
    /// >1 is the signal that segment-level distribution (design §8 Milestone 2)
    /// would have parallelism to exploit.
    pub segments: u64,
    /// Total cycles proven (user + paging + reserved) — the true computational cost.
    pub total_cycles: u64,
    /// Cycles spent executing the guest program itself.
    pub user_cycles: u64,
    /// Cycles spent paging the memory image in/out across segments.
    pub paging_cycles: u64,
    /// Cycles reserved by the prover (continuations bookkeeping).
    pub reserved_cycles: u64,
}

pub trait ProverBackend: Send + Sync {
    fn name(&self) -> &'static str;

    /// The image id of the guest this backend proves with and verifies receipts of, as 64
    /// lowercase hex digits. It is the trust anchor of every proof and it comes out of this
    /// build: a network pins the id it accepts in its genesis (CL_ZK_GUEST_IMAGE_ID), every
    /// proof states it, and a node compares the two. Served at `GET /guest`.
    fn guest_image_id(&self) -> String;

    /// Execute + prove. Returns the journal (public values, computed from the actual
    /// execution — never echoed from the job), the serialized proof bytes, and the
    /// session statistics.
    fn prove(&self, input: &wasm_exec::GuestInput) -> Result<ProveOutcome, String>;

    /// Deterministic verification of proof bytes against expected public values. Malformed or
    /// cryptographically invalid proofs are `Ok(false)`; `Err` is reserved for environmental
    /// failures so validators never disagree on a verdict.
    fn verify(&self, proof_bytes: &str, expected: &PublicValues) -> Result<bool, String>;
}

/// Real ZK proving: the guest (methods/guest) runs `wasm_exec::execute_and_commit` on the
/// hosted WASM inside the zkVM and commits the public values to the journal. The proof
/// statement is anchored by WASM_INTERP_ID — the hash of the interpreter guest itself — which
/// `verify` pins, so only executions by this exact interpreter build are accepted.
pub struct Risc0Backend;

impl ProverBackend for Risc0Backend {
    fn name(&self) -> &'static str {
        "risc0"
    }

    fn guest_image_id(&self) -> String {
        risc0_zkvm::sha::Digest::from(wasm_interp_methods::WASM_INTERP_ID).to_string()
    }

    fn prove(&self, input: &wasm_exec::GuestInput) -> Result<ProveOutcome, String> {
        let env = risc0_zkvm::ExecutorEnv::builder()
            .write(input)
            .map_err(|e| format!("building executor env: {e}"))?
            .build()
            .map_err(|e| format!("building executor env: {e}"))?;

        // Succinct receipts: recursion-compressed to one constant-size SNARK-friendly proof
        // (~100s of KB) instead of a composite receipt (MBs per segment) — these bytes are
        // embedded in block transactions, so size matters. Groth16 wrapping (~200 B) is a
        // further step once an x86 wrap environment is available (design §6.2).
        let prove_info = risc0_zkvm::default_prover()
            .prove_with_opts(env, wasm_interp_methods::WASM_INTERP_ELF, &risc0_zkvm::ProverOpts::succinct())
            .map_err(|e| format!("proving failed: {e}"))?;
        let stats = prove_info.stats;
        let receipt = prove_info.receipt;

        let public_values: PublicValues = receipt
            .journal
            .decode()
            .map_err(|e| format!("decoding journal: {e}"))?;
        let proof_bytes = hex::encode(bincode::serialize(&receipt).map_err(|e| format!("serializing receipt: {e}"))?);
        Ok(ProveOutcome {
            public_values,
            proof_bytes,
            segments: stats.segments as u64,
            total_cycles: stats.total_cycles,
            user_cycles: stats.user_cycles,
            paging_cycles: stats.paging_cycles,
            reserved_cycles: stats.reserved_cycles,
        })
    }

    fn verify(&self, proof_bytes: &str, expected: &PublicValues) -> Result<bool, String> {
        let raw = match hex::decode(proof_bytes) {
            Ok(raw) => raw,
            Err(_) => return Ok(false),
        };
        let receipt: risc0_zkvm::Receipt = match bincode::deserialize(&raw) {
            Ok(receipt) => receipt,
            Err(_) => return Ok(false),
        };
        if receipt.verify(wasm_interp_methods::WASM_INTERP_ID).is_err() {
            return Ok(false);
        }
        match receipt.journal.decode::<PublicValues>() {
            Ok(journal) => Ok(journal == *expected),
            Err(_) => Ok(false),
        }
    }
}

pub fn from_env() -> Result<Box<dyn ProverBackend>, String> {
    // Fail closed: RISC0_DEV_MODE makes risc0 mint fake receipts. A sidecar started that way
    // would sign off on executions it never proved, so refuse to start at all.
    if let Ok(v) = std::env::var("RISC0_DEV_MODE") {
        if matches!(v.to_lowercase().as_str(), "1" | "true" | "yes" | "on") {
            return Err("RISC0_DEV_MODE is enabled; refusing to start — fake receipts are not proofs".to_string());
        }
    }
    match std::env::var("CL_PROVER_BACKEND") {
        Err(_) => Ok(Box::new(Risc0Backend)),
        Ok(v) if v == "risc0" => Ok(Box::new(Risc0Backend)),
        Ok(other) => Err(format!(
            "unknown CL_PROVER_BACKEND '{other}': only 'risc0' exists (the mock 'dev' backend was removed)"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_exec::{input_commitment, output_commitment, sha256_hex, GuestInput};

    /// The binary the cluster tests host: exports `add(i64, i64)` and a variadic `sum`.
    fn wasm_ops() -> Vec<u8> {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../keys/wasm_ops.wasm");
        std::fs::read(path).unwrap_or_else(|e| panic!("read {path}: {e}"))
    }

    /// Prove, then verify, with no node and no cluster: one real zkVM proof of `add(10, 20)`
    /// binds the WASM binary's digest, the inputs and the output, and the same proof bytes are
    /// rejected when any one of the three is claimed to be something else.
    ///
    /// Proving is real, so this runs in release builds only (an unoptimised prover takes far
    /// too long): `cargo test --release -p prover-sidecar prove_then_verify`.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "real zkVM proving: run with `cargo test --release`")]
    fn prove_then_verify_binds_the_binary_the_inputs_and_the_output() {
        assert!(
            std::env::var("RISC0_DEV_MODE").is_err(),
            "RISC0_DEV_MODE makes fake receipts; this test is only meaningful with real ones"
        );
        let backend = Risc0Backend;
        let wasm = wasm_ops();
        let input = GuestInput {
            wasm: wasm.clone(),
            function: "add".to_string(),
            values: vec![10, 20],
            memory_args: false,
            ..Default::default()
        };

        let proven = backend.prove(&input).expect("proves");
        let proof = proven.proof_bytes;

        // what the proof states is computed by the execution inside the zkVM
        let claimed = PublicValues {
            image_hash: sha256_hex(&wasm),
            input_commitment: input_commitment("add", &[10, 20]),
            output_commitment: output_commitment(&[30]),
        };
        assert_eq!(proven.public_values, claimed);

        assert_eq!(backend.verify(&proof, &claimed), Ok(true), "the proof verifies for the output it computed");

        // the same proof, with only the claimed output flipped
        let other_output = PublicValues { output_commitment: output_commitment(&[31]), ..claimed.clone() };
        assert_eq!(backend.verify(&proof, &other_output), Ok(false), "a claimed output of 31 must be rejected");

        // and with only the inputs, or only the binary, claimed to be others
        let other_inputs = PublicValues { input_commitment: input_commitment("add", &[10, 21]), ..claimed.clone() };
        assert_eq!(backend.verify(&proof, &other_inputs), Ok(false), "other inputs must be rejected");
        let other_binary = PublicValues { image_hash: sha256_hex(b"another wasm binary"), ..claimed.clone() };
        assert_eq!(backend.verify(&proof, &other_binary), Ok(false), "another binary must be rejected");

        // proof bytes that are not this receipt are a verdict of false, not an error
        let truncated = &proof[..proof.len() - 64];
        assert_eq!(backend.verify(truncated, &claimed), Ok(false), "a truncated receipt must be rejected");
        let mut corrupted = proof.clone().into_bytes();
        let middle = corrupted.len() / 2;
        corrupted[middle] = if corrupted[middle] == b'0' { b'1' } else { b'0' };
        let corrupted = String::from_utf8(corrupted).expect("hex stays ascii");
        assert_eq!(backend.verify(&corrupted, &claimed), Ok(false), "a receipt with one digit changed must be rejected");
    }

    /// The same round trip for a function that takes a string: `in_region("DE")` of the
    /// template's policy. The proof binds the bytes of the string, so it is rejected for
    /// another string, for the same bytes given as integer values, and for the other decision.
    #[test]
    #[cfg_attr(debug_assertions, ignore = "real zkVM proving: run with `cargo test --release`")]
    fn prove_then_verify_binds_a_string_input() {
        assert!(std::env::var("RISC0_DEV_MODE").is_err(), "RISC0_DEV_MODE makes fake receipts");
        let backend = Risc0Backend;
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../keys/eligibility.wasm");
        let wasm = std::fs::read(path).unwrap_or_else(|e| panic!("read {path}: {e}"));
        let input = GuestInput {
            wasm: wasm.clone(),
            function: "in_region".to_string(),
            bytes: Some(b"DE".to_vec()),
            ..Default::default()
        };

        let proven = backend.prove(&input).expect("proves");
        let proof = proven.proof_bytes;

        let claimed = PublicValues {
            image_hash: sha256_hex(&wasm),
            input_commitment: wasm_exec::input_commitment_bytes("in_region", b"DE"),
            output_commitment: output_commitment(&[1]),
        };
        assert_eq!(proven.public_values, claimed);
        assert_eq!(backend.verify(&proof, &claimed), Ok(true), "the proof verifies for the string it was given");

        let other_string = PublicValues {
            input_commitment: wasm_exec::input_commitment_bytes("in_region", b"US"),
            ..claimed.clone()
        };
        assert_eq!(backend.verify(&proof, &other_string), Ok(false), "another string must be rejected");
        let as_values = PublicValues { input_commitment: input_commitment("in_region", &[0x44, 0x45]), ..claimed.clone() };
        assert_eq!(backend.verify(&proof, &as_values), Ok(false), "the same bytes claimed as values must be rejected");
        let other_output = PublicValues { output_commitment: output_commitment(&[0]), ..claimed.clone() };
        assert_eq!(backend.verify(&proof, &other_output), Ok(false), "the other decision must be rejected");
    }
}
