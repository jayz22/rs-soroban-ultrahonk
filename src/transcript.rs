//! Fiat–Shamir transcript for UltraHonk

use soroban_sdk::{Bytes, BytesN, Env, U256, Vec};
use soroban_sdk::crypto::bn254::{Bn254G1Affine, Fr};
use crate::types::{Proof, RelationParameters, Transcript, CONST_PROOF_SIZE_LOG_N};
use crate::utils::eth_g1_to_bb_g1;
use core::{convert::Into, clone::Clone};

/// Push a G1 point to the buffer in 128-byte bb format for Fiat-Shamir hashing
fn push_point(buf: &mut Bytes, pt: &Bn254G1Affine) {
    let eth_bytes = pt.to_array();  // [u8; 64] ETH format
    let bb_bytes = eth_g1_to_bb_g1(&eth_bytes);  // [u8; 128] bb format
    buf.extend_from_slice(&bb_bytes);
}

/// Split a 256-bit Fr into two 128-bit halves (lo, hi)
fn split(env: &Env, fr: Fr) -> (Fr, Fr) {
    let b = fr.to_bytes().to_array();
    let mut lo = [0u8; 32];
    lo[16..].copy_from_slice(&b[16..]);
    let mut hi = [0u8; 32];
    hi[16..].copy_from_slice(&b[..16]);
    (
        Fr::from_bytes(BytesN::from_array(env, &lo)),
        Fr::from_bytes(BytesN::from_array(env, &hi))
    )
}

/// Hash bytes to Fr using Soroban keccak256
#[inline(always)]
fn hash_to_fr(env: &Env, data: &Bytes) -> Fr {
    let hash = env.crypto().keccak256(data);
    // println!("hash {:?}", hash.to_bytes());
    Fr::from_bytes_checked(hash.into())
}

/// Convert u32 to 32-byte big-endian representation
fn u32_to_be_bytes(env: &Env, val: u32) -> Bytes {
    U256::from_u32(env, val).to_be_bytes()
}

fn gen_eta(
    env: &Env,
    proof: &Proof,
    pub_inputs: &Vec<Fr>,
    cs: u32,
    pis_total: u32,
    offset: u32,
) -> (RelationParameters, Fr) {
    let mut data = Bytes::new(env);
    data.append(&u32_to_be_bytes(env, cs));
    data.append(&u32_to_be_bytes(env, pis_total));
    data.append(&u32_to_be_bytes(env, offset));

    // Serialize public inputs
    for pi in pub_inputs.iter() {
        data.append(&pi.to_bytes().into());
    }

    // Append pairing point object (16 Fr) after public inputs
    for fr in proof.pairing_point_object.iter() {
        data.append(&fr.to_bytes().into());
    }

    // Serialize w1, w2, w3
    push_point(&mut data, &proof.w1);
    push_point(&mut data, &proof.w2);
    push_point(&mut data, &proof.w3);

    
    // println!("before hash {:?}", data);
    let h = hash_to_fr(env, &data);
    // println!("after hash {:?}", h);
    let (eta, eta_two) = split(env, h.clone());

    let h_bytes: Bytes = h.to_bytes().into();
    let h2 = hash_to_fr(env, &h_bytes);
    let (eta_three, _) = split(env, h2.clone());

    (
        RelationParameters {
            eta,
            eta_two,
            eta_three,
            beta: Fr::zero(env),
            gamma: Fr::zero(env),
            public_inputs_delta: Fr::zero(env),
        },
        h2,
    )
}

fn gen_beta_gamma(env: &Env, prev: Fr, proof: &Proof) -> (Fr, Fr, Fr) {
    let mut data: Bytes = prev.to_bytes().into();

    // Serialize lookup_read_counts, lookup_read_tags, w4
    push_point(&mut data, &proof.lookup_read_counts);
    push_point(&mut data, &proof.lookup_read_tags);
    push_point(&mut data, &proof.w4);

    let h = hash_to_fr(env, &data);
    let (beta, gamma) = split(env, h.clone());
    (beta, gamma, h)
}

fn gen_alphas(env: &Env, prev: Fr, proof: &Proof) -> (Vec<Fr>, Fr) {
    let mut data: Bytes = prev.to_bytes().into();

    // Serialize lookup_inverses, z_perm
    push_point(&mut data, &proof.lookup_inverses);
    push_point(&mut data, &proof.z_perm);

    let mut cur = hash_to_fr(env, &data);

    let mut alphas: Vec<Fr> = Vec::new(env);
    let (a0, a1) = split(env, cur.clone());
    alphas.push_back(a0);
    alphas.push_back(a1);

    while alphas.len() < 25 {
        let cur_bytes: Bytes = cur.to_bytes().into();
        cur = hash_to_fr(env, &cur_bytes);
        let (lo, hi) = split(env, cur.clone());
        alphas.push_back(lo);
        if alphas.len() < 25 {
            alphas.push_back(hi);
        }
    }
    (alphas, cur)
}

fn gen_challenges(env: &Env, mut cur: Fr, rounds: u32) -> (Vec<Fr>, Fr) {
    let mut out: Vec<Fr> = Vec::new(env);
    for _ in 0..rounds {
        let cur_bytes: Bytes = cur.to_bytes().into();
        cur = hash_to_fr(env, &cur_bytes);
        let (lo, _) = split(env, cur.clone());
        out.push_back(lo);
    }
    (out, cur)
}

pub fn generate_transcript(
    env: &Env,
    proof: &Proof,
    pub_inputs: Vec<Fr>,
    cs: u32,
    pis_total: u32,
    offset: u32,
) -> Transcript {
    // 1) η
    let (mut rp, mut cur) = gen_eta(env, proof, &pub_inputs, cs, pis_total, offset);

    // 2) β, γ
    let (beta, gamma, tmp) = gen_beta_gamma(env, cur, proof);
    rp.beta = beta;
    rp.gamma = gamma;
    cur = tmp;

    // 3) α's
    let (alphas, tmp) = gen_alphas(env, cur, proof);
    cur = tmp;

    // 4) gate challenges (padded to constant proof size)
    let (gate_chals, tmp) = gen_challenges(env, cur, CONST_PROOF_SIZE_LOG_N as u32);
    cur = tmp;

    // 5) sumcheck challenges - sumcheckUnivariates
    let (u_chals, tmp) = {
        let mut t = cur;
        let mut vs: Vec<Fr> = Vec::new(env);
        for row in proof.sumcheck_univariates.iter() {
            let mut d: Bytes = t.to_bytes().into();
            for c in row.iter() {
                d.append(&c.to_bytes().into());
            }
            t = hash_to_fr(env, &d);
            let (lo, _) = split(env, t.clone());
            vs.push_back(lo);
        }
        (vs, t)
    };
    cur = tmp;

    // 6) ρ
    let mut data: Bytes = cur.to_bytes().into();
    for e in proof.sumcheck_evaluations.iter() {
        data.append(&e.to_bytes().into());
    }
    let (rho, _) = split(env, hash_to_fr(env, &data));
    cur = hash_to_fr(env, &data);

    // 7) gemini_r
    let mut data: Bytes = cur.to_bytes().into();
    for pt in proof.gemini_fold_comms.iter() {
        push_point(&mut data, &pt);
    }
    let (gemini_r, _) = split(env, hash_to_fr(env, &data));
    cur = hash_to_fr(env, &data);

    // 8) shplonk_nu
    let mut data: Bytes = cur.to_bytes().into();
    for a in proof.gemini_a_evaluations.iter() {
        data.append(&a.to_bytes().into());
    }
    let (shplonk_nu, _) = split(env, hash_to_fr(env, &data));
    cur = hash_to_fr(env, &data);

    // 9) shplonk_z
    let mut data: Bytes = cur.to_bytes().into();
    push_point(&mut data, &proof.shplonk_q);
    let (shplonk_z, _) = split(env, hash_to_fr(env, &data));

    Transcript {
        rel_params: rp,
        alphas,
        gate_challenges: gate_chals,
        sumcheck_u_challenges: u_chals,
        rho,
        gemini_r,
        shplonk_nu,
        shplonk_z,
    }
}
