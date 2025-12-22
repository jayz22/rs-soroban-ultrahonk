use std::{fs, path::Path};
use soroban_sdk::{Bytes, Env};
use ultrahonk_rust_verifier::UltraHonkVerifier;

fn run(dir: &str) -> Result<(), String> {
    let env = Env::default();
    env.cost_estimate().budget().reset_unlimited();

    let path = Path::new(dir);

    // Load VK bytes (1760 bytes BB binary format)
    let vk_raw = fs::read(path.join("vk")).map_err(|e| e.to_string())?;
    let vk_bytes = Bytes::from_slice(&env, &vk_raw);

    // Load proof bytes
    let proof_raw = fs::read(path.join("proof")).map_err(|e| e.to_string())?;
    let proof_bytes = Bytes::from_slice(&env, &proof_raw);

    // Load public inputs bytes
    let pub_inputs_raw = fs::read(path.join("public_inputs")).map_err(|e| e.to_string())?;
    let pub_inputs_bytes = Bytes::from_slice(&env, &pub_inputs_raw);

    // Create verifier and verify
    let verifier = UltraHonkVerifier::new(&env, &vk_bytes);
    verifier.verify(proof_bytes, pub_inputs_bytes).map_err(|e| format!("{:?}", e))?;

    Ok(())
}

#[test]
fn simple_circuit_proof_verifies() -> Result<(), String> {
    run("../../ultrahonk_soroban_contract-view-only/tests/simple_circuit/target")
}

#[test]
fn fib_chain_proof_verifies() -> Result<(), String> {
    run("../../ultrahonk_soroban_contract-view-only/tests/fib_chain/target")
}
