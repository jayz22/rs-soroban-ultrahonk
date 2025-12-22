//! UltraHonk verifier

use soroban_sdk::{crypto::bn254::Fr, Bytes, Env, Vec};
use crate::{
    types::VerificationKey,
    shplemini::verify_shplemini, sumcheck::verify_sumcheck,
    transcript::generate_transcript, utils::{load_proof, load_public_inputs, load_vk},
};
use core::clone::Clone;

// ===============================================

/// Error type describing the specific reason verification failed.
#[derive(Debug)]
pub enum VerifyError {
    InvalidInput,
    SumcheckFailed,
    ShplonkFailed,
}

pub struct UltraHonkVerifier {
    env: Env,
    vk: VerificationKey,
}

impl UltraHonkVerifier {
    /// Create a new verifier from VK bytes (barretenberg binary format, 1760 bytes)
    pub fn new(env: &Env, vk_bytes: &Bytes) -> Self {
        let vk = load_vk(env, vk_bytes);
        Self { env: env.clone(), vk }
    }

    /// Expose a reference to the parsed VK for debugging/inspection.
    pub fn get_vk(&self) -> &VerificationKey {
        &self.vk
    }

    /// Top-level verify; return type changed from String to the concrete VerifyError.
    pub fn verify(
        &self,
        proof_bytes: Bytes,
        public_inputs_bytes: Bytes,
    ) -> Result<(), VerifyError> {
        // 1) parse proof
        let proof = load_proof(&self.env, &proof_bytes);
        let public_inputs = load_public_inputs(&self.env, &public_inputs_bytes);

        // 2) sanity on public inputs
        if self.vk.public_inputs_size != 0 {
            let expected = self.vk.public_inputs_size.saturating_sub(16);
            let provided = public_inputs.len();
            if expected != provided {
                return Err(VerifyError::InvalidInput);
            }
        }        

        // 3) Fiat–Shamir transcript
        // In bb v0.87.0, publicInputsSize includes pairing point object (16 elements)
        let pis_total = public_inputs.len() + 16;
        let pub_offset = if self.vk.pub_inputs_offset != 0 {
            self.vk.pub_inputs_offset
        } else {
            1
        };
        let mut tx = generate_transcript(
            &self.env,
            &proof,
            public_inputs.clone(),
            self.vk.circuit_size,
            pis_total,
            pub_offset, // pubInputsOffset
        );

        // 4) compute Δₚᵢ and inject
        tx.rel_params.public_inputs_delta = self.public_inputs_delta(
            &public_inputs,
            &proof.pairing_point_object,
            tx.rel_params.beta.clone(),
            tx.rel_params.gamma.clone(),
            pub_offset,
            self.vk.circuit_size,
        );

        verify_sumcheck(&self.env, &proof, &tx, &self.vk)?;

        // 6) Shplonk (batch opening): returns ShplonkFailed when this stage fails.
        verify_shplemini(&self.env, &proof, &self.vk, &tx)?;

        Ok(())
    }

    fn public_inputs_delta(
        &self,
        public_inputs: &Vec<Fr>,
        pairing_point_object: &Vec<Fr>,
        beta: Fr,
        gamma: Fr,
        offset: u32,
        n: u32,
    ) -> Fr {
        let mut num = Fr::one(&self.env);
        let mut den = Fr::one(&self.env);

        // gamma + beta * (n + offset)
        let n_plus_offset = Fr::from_u32(&self.env, n + offset);
        let mut num_acc = gamma.clone() + beta.clone() * n_plus_offset;

        // gamma - beta * (offset + 1)
        let offset_plus_one = Fr::from_u32(&self.env, offset + 1);
        let mut den_acc = gamma - beta.clone() * offset_plus_one;

        // Iterate over public_inputs
        for i in 0..public_inputs.len() {
            let pi = public_inputs.get(i).unwrap();
            num = num * (num_acc.clone() + pi.clone());
            den = den * (den_acc.clone() + pi.clone());
            num_acc = num_acc + beta.clone();
            den_acc = den_acc - beta.clone();
        }

        // Iterate over pairing_point_object
        for i in 0..pairing_point_object.len() {
            let pi = pairing_point_object.get(i).unwrap();
            num = num * (num_acc.clone() + pi.clone());
            den = den * (den_acc.clone() + pi.clone());
            num_acc = num_acc + beta.clone();
            den_acc = den_acc - beta.clone();
        }

        let den_inv = den.inv();
        num * den_inv
    }
}
