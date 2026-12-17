//! The zkVM guest: the wasmi interpreter running an arbitrary hosted WASM image (Option B).
//!
//! The proof statement this program anchors is: "the interpreter with this image ID, given
//! WASM whose bytes hash to `imageHash`, executed `function` on `values` and produced outputs
//! committing to `outputCommitment`". Everything committed to the journal is computed here,
//! inside the proven execution — the shared `wasm_exec::execute_and_commit` hashes the wasm
//! bytes it actually runs and the outputs it actually computed, so no claim from the job
//! submitter survives into the journal unchecked.

#![no_main]

risc0_zkvm::guest::entry!(main);

fn main() {
    let input: wasm_exec::GuestInput = risc0_zkvm::guest::env::read();

    let (public_values, _outputs) = wasm_exec::execute_and_commit(&input)
        .expect("guest wasm execution failed; the job is unprovable");

    risc0_zkvm::guest::env::commit(&public_values);
}
