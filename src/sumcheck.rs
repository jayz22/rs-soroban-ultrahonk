//! Sum-check verifier
use soroban_sdk::{bytesn, Env, Vec};
use soroban_sdk::crypto::bn254::Fr;
use crate::{
    relations::accumulate_relation_evaluations,
    types::{Proof, Transcript, VerificationKey},
};
use core::clone::Clone;

/// 8-point barycentric coefficients
fn get_bary(env: &Env) -> [Fr; 8] {
    [
        Fr::from_bytes(bytesn!(env, 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593efffec51)),
        Fr::from_bytes(bytesn!(env, 0x00000000000000000000000000000000000000000000000000000000000002d0)),
        Fr::from_bytes(bytesn!(env, 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593efffff11)),
        Fr::from_bytes(bytesn!(env, 0x0000000000000000000000000000000000000000000000000000000000000090)),
        Fr::from_bytes(bytesn!(env, 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593efffff71)),
        Fr::from_bytes(bytesn!(env, 0x00000000000000000000000000000000000000000000000000000000000000f0)),
        Fr::from_bytes(bytesn!(env, 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593effffd31)),
        Fr::from_bytes(bytesn!(env, 0x00000000000000000000000000000000000000000000000000000000000013b0)),
    ]
}

/// Check if the sum of two univariates equals the target value
#[inline(always)]
fn check_round_sum(u: &Vec<Fr>, target: &Fr) -> bool {
    let sum = u.get(0).unwrap() + u.get(1).unwrap();
    sum == target.clone()
}

/// Calculate next target value for the sum-check (barycentric interpolation)
#[inline(always)]
fn next_target(env: &Env, u: &Vec<Fr>, chi: Fr) -> Fr {
    let bary = get_bary(env);

    // B(χ) = ∏ (χ - i)
    let mut b = Fr::one(env);
    for i in 0..8u32 {
        b = b * (chi.clone() - Fr::from_u32(env, i));
    }

    // Σ u_i / (BARY[i] * (χ - i))
    let mut acc = Fr::zero(env);
    for i in 0..8u32 {
        let bary_val = bary[i as usize].clone();
        let denom = bary_val * (chi.clone() - Fr::from_u32(env, i));
        let inv = denom.inv();
        acc = acc + (u.get(i).unwrap() * inv);
    }

    b * acc
}

#[inline(always)]
fn update_pow(env: &Env, pow: Fr, gate_ch: Fr, chi: Fr) -> Fr {
    let one = Fr::one(env);
    pow * (one.clone() + chi * (gate_ch - one))
}

pub fn verify_sumcheck(
    env: &Env,
    proof: &Proof,
    tx: &Transcript,
    vk: &VerificationKey,
) -> Result<(), crate::verifier::VerifyError> {
    let log_n = vk.log_circuit_size as usize;
    let mut target = Fr::zero(env);
    let mut pow_par = Fr::one(env);

    // 1) Each round sum check and next target/pow calculation
    for r in 0..log_n {
        let uni = proof.sumcheck_univariates.get(r as u32).unwrap();
        // println!("{:?}", target);
        // println!("{:?}", uni);

        if !check_round_sum(&uni, &target) {
            return Err(crate::verifier::VerifyError::SumcheckFailed);
        }

        let chi = tx.sumcheck_u_challenges.get(r as u32).unwrap();
        target = next_target(env, &uni, chi.clone());
        let gate_ch = tx.gate_challenges.get(r as u32).unwrap();
        pow_par = update_pow(env, pow_par, gate_ch, chi);
    }

    // 2) Final relation summation
    let grand = accumulate_relation_evaluations(
        env,
        &proof.sumcheck_evaluations,
        &tx.rel_params,
        &tx.alphas,
        pow_par,
    );

    if grand == target {
        Ok(())
    } else {
        Err(crate::verifier::VerifyError::SumcheckFailed)
    }
}
