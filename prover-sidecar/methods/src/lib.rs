//! Exports WASM_INTERP_ELF (the guest binary) and WASM_INTERP_ID (its image ID — the trust
//! anchor of every proof: validators only accept receipts from this exact interpreter build,
//! so pin and coordinate upgrades like any consensus-critical artifact).
include!(concat!(env!("OUT_DIR"), "/methods.rs"));
