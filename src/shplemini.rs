//! Shplemini batch-opening verifier for BN254
use soroban_sdk::{bytesn, Env, Vec};
use soroban_sdk::crypto::bn254::{Bn254G1Affine, Bn254G2Affine, Fr};
use crate::types::{Proof, Transcript, VerificationKey, CONST_PROOF_SIZE_LOG_N};
use crate::verifier::VerifyError;
use core::clone::Clone;
use core::iter::Iterator;

const NUMBER_UNSHIFTED: u32 = 35; // = 40 – 5
const NUMBER_SHIFTED: u32 = 5; // Final 5 are shifted
const NUMBER_OF_ENTITIES: u32 = NUMBER_UNSHIFTED + NUMBER_SHIFTED; // 40

/// RHS G2 point for pairing check (pre-converted from little-endian arkworks format)
fn rhs_g2(env: &Env) -> Bn254G2Affine {
    Bn254G2Affine::from_bytes(bytesn!(env, 0x198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c21800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa))
}

/// LHS G2 point for pairing check (pre-converted from little-endian arkworks format)
fn lhs_g2(env: &Env) -> Bn254G2Affine {
    Bn254G2Affine::from_bytes(bytesn!(env, 0x260e01b251f6f1c7e7ff4e580791dee8ea51d87a358e038b4efe30fac09383c10118c4d5b837bcc2bc89b5b398b5974e9f5944073b32078b7e231fec938883b004fc6369f7110fe3d25156c1bb9a72859cf2a04641f99ba4ee413c80da6a5fe422febda3c0c0632a56475b4214e5615e11e6dd3f96e6cea2854a87d4dacc5e55))
}

/// Perform pairing check: e(p0, rhs_g2) * e(p1, lhs_g2) == 1
fn do_pairing_check(env: &Env, p0: &Bn254G1Affine, p1: &Bn254G1Affine) -> bool {
    let g1s = soroban_sdk::vec![env, p0.clone(), p1.clone()];
    let g2s = soroban_sdk::vec![env, rhs_g2(env), lhs_g2(env)];
    env.crypto().bn254().pairing_check(g1s, g2s)
}

/// Shplemini verification
pub fn verify_shplemini(
    env: &Env,
    proof: &Proof,
    vk: &VerificationKey,
    tx: &Transcript,
) -> Result<(), VerifyError> {
    // 1) r^{2^i}
    let log_n = vk.log_circuit_size;
    let mut r_pows: Vec<Fr> = Vec::new(env);
    r_pows.push_back(tx.gemini_r.clone());
    for i in 1..log_n {
        let prev = r_pows.get(i - 1).unwrap();
        r_pows.push_back(prev.clone() * prev);
    }
    // 2) allocate arrays
    // Match Solidity sizing: NUMBER_OF_ENTITIES + CONST_PROOF_SIZE_LOG_N + 2
    // Layout:
    //   [0]                 = shplonk_Q
    //   [1..=40]            = VK + proof entities (NUMBER_OF_ENTITIES)
    //   [41..=67]           = gemini_fold_comms (CONST_PROOF_SIZE_LOG_N - 1 = 27)
    //   [68]                = generator (1,2) with const_acc scalar
    //   [69]                = kzg_quotient with scalar z
    let total = 1 + NUMBER_OF_ENTITIES + CONST_PROOF_SIZE_LOG_N + 1;
    let mut scalars: Vec<Fr> = Vec::new(env);
    let mut coms: Vec<Bn254G1Affine> = Vec::new(env);
    for _ in 0..total {
        scalars.push_back(Fr::zero(env));
        coms.push_back(Bn254G1Affine::generator(env)); // placeholder
    }

    // 3) compute shplonk weights
    // Note: inv() will panic if value is zero - this is a verification failure
    let r_pow_0 = r_pows.get(0).unwrap();
    let pos0 = (tx.shplonk_z.clone() - r_pow_0.clone()).inv();
    let neg0 = (tx.shplonk_z.clone() + r_pow_0).inv();
    let unshifted = pos0.clone() + tx.shplonk_nu.clone() * neg0.clone();
    let gemini_r_inv = tx.gemini_r.clone().inv();
    let shifted = gemini_r_inv * (pos0.clone() - tx.shplonk_nu.clone() * neg0.clone());
    // 4) shplonk_Q
    scalars.set(0, Fr::one(env));
    coms.set(0, proof.shplonk_q.clone());

    // 5) weight sumcheck evals
    let mut rho_pow = Fr::one(env);
    let mut eval_acc = Fr::zero(env);
    for idx in 0..NUMBER_OF_ENTITIES {
        let eval = proof.sumcheck_evaluations.get(idx).unwrap();
        let scalar = if idx < NUMBER_UNSHIFTED {
            Fr::zero(env) - unshifted.clone()
        } else {
            Fr::zero(env) - shifted.clone()
        } * rho_pow.clone();
        scalars.set(1 + idx, scalar);
        eval_acc = eval_acc + eval * rho_pow.clone();
        rho_pow = rho_pow * tx.rho.clone();
    }
    // 6) load VK & proof
    {
        let mut j: u32 = 1;
        macro_rules! push {
            ($f:ident) => {{
                coms.set(j, vk.$f.clone());
                j += 1;
            }};
        }
        push!(qm);
        push!(qc);
        push!(ql);
        push!(qr);
        push!(qo);
        push!(q4);
        // Match Solidity VK commitment order strictly
        // 7..13: qLookup, qArith, qDeltaRange, qElliptic, qAux (q_memory), qPoseidon2External, qPoseidon2Internal
        push!(q_lookup);
        push!(q_arith);
        push!(q_delta_range);
        push!(q_elliptic);
        push!(q_memory); // qAux in Solidity
        push!(q_poseidon2_external);
        push!(q_poseidon2_internal);
        push!(s1);
        push!(s2);
        push!(s3);
        push!(s4);
        push!(id1);
        push!(id2);
        push!(id3);
        push!(id4);
        push!(t1);
        push!(t2);
        push!(t3);
        push!(t4);
        push!(lagrange_first);
        push!(lagrange_last);

        coms.set(j, proof.w1.clone());
        j += 1;
        coms.set(j, proof.w2.clone());
        j += 1;
        coms.set(j, proof.w3.clone());
        j += 1;
        coms.set(j, proof.w4.clone());
        j += 1;
        coms.set(j, proof.z_perm.clone());
        j += 1;
        coms.set(j, proof.lookup_inverses.clone());
        j += 1;
        coms.set(j, proof.lookup_read_counts.clone());
        j += 1;
        coms.set(j, proof.lookup_read_tags.clone());
        j += 1;

        coms.set(j, proof.w1.clone());
        j += 1;
        coms.set(j, proof.w2.clone());
        j += 1;
        coms.set(j, proof.w3.clone());
        j += 1;
        coms.set(j, proof.w4.clone());
        j += 1;
        coms.set(j, proof.z_perm.clone());
        j += 1;
        let _ = j; // silence "assigned but never read" in non-trace builds
    }

    // 7) folding rounds
    let mut fold_pos: Vec<Fr> = Vec::new(env);
    for _ in 0..log_n {
        fold_pos.push_back(Fr::zero(env));
    }
    let mut cur = eval_acc;
    for j in (1..=log_n).rev() {
        let r2 = r_pows.get(j - 1).unwrap();
        let u = tx.sumcheck_u_challenges.get(j - 1).unwrap();
        let gemini_eval = proof.gemini_a_evaluations.get(j - 1).unwrap();
        let one = Fr::one(env);
        let two = Fr::from_u32(env, 2);
        let num = r2.clone() * cur.clone() * two
            - gemini_eval * (r2.clone() * (one.clone() - u.clone()) - u.clone());
        let den = r2 * (one - u.clone()) + u;
        let den_inv = den.inv();
        cur = num * den_inv;
        fold_pos.set(j - 1, cur.clone());
    }
    // 8) accumulate constant term
    let fold_pos_0 = fold_pos.get(0).unwrap();
    let gemini_eval_0 = proof.gemini_a_evaluations.get(0).unwrap();
    let mut const_acc = fold_pos_0 * pos0.clone() + gemini_eval_0 * tx.shplonk_nu.clone() * neg0;
    let mut v_pow = tx.shplonk_nu.clone() * tx.shplonk_nu.clone();
    // 9) further folding + commit
    // Base index where fold commitments start
    let base = 1 + NUMBER_OF_ENTITIES;
    for j in 1..log_n {
        let r_pow_j = r_pows.get(j).unwrap();
        let pos_inv = (tx.shplonk_z.clone() - r_pow_j.clone()).inv();
        let neg_inv = (tx.shplonk_z.clone() + r_pow_j).inv();
        let sp = v_pow.clone() * pos_inv;
        let sn = v_pow.clone() * tx.shplonk_nu.clone() * neg_inv;

        let scalar_neg = Fr::zero(env) - (sp.clone() + sn.clone());
        scalars.set(base + j - 1, scalar_neg);

        let gemini_eval_j = proof.gemini_a_evaluations.get(j).unwrap();
        let fold_pos_j = fold_pos.get(j).unwrap();
        const_acc = const_acc + gemini_eval_j * sn + fold_pos_j * sp;

        v_pow = v_pow * tx.shplonk_nu.clone() * tx.shplonk_nu.clone();

        let fold_comm = proof.gemini_fold_comms.get(j - 1).unwrap();
        coms.set(base + j - 1, fold_comm);
    }

    // Fill remaining (dummy) fold commitments so MSM layout matches Solidity (total 27 entries)
    for i in (log_n - 1)..(CONST_PROOF_SIZE_LOG_N - 1) {
        let fold_comm = proof.gemini_fold_comms.get(i).unwrap();
        coms.set(base + i, fold_comm);
    }

    // 10) add generator
    // Generator goes right after all fold commitments (27 entries)
    let one_idx = base + CONST_PROOF_SIZE_LOG_N - 1;
    let gen = Bn254G1Affine::generator(env);
    coms.set(one_idx, gen);
    scalars.set(one_idx, const_acc);

    // 11) add quotient
    let q_idx = one_idx + 1;
    coms.set(q_idx, proof.kzg_quotient.clone());
    scalars.set(q_idx, tx.shplonk_z.clone());

    // 12) MSM + pairing
    let p0 = env.crypto().bn254().g1_msm(coms, scalars);
    let p1 = -&proof.kzg_quotient;

    if do_pairing_check(env, &p0, &p1) {
        Ok(())
    } else {
        Err(VerifyError::ShplonkFailed)
    }
}
