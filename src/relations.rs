//!
//! This module accumulates all of the UltraHonk relations (arithmetic, permutation,
//! lookup, range, elliptic, auxiliary, Poseidon external/internal) into a single
//! scalar which is then batched with the alpha challenges.

use soroban_sdk::{bytesn, Env, Vec};
use soroban_sdk::crypto::bn254::Fr;
use crate::types::{RelationParameters, Wire};

/// Precomputed NEG_HALF = (p - 1)/2 in BN254 scalar field.
fn neg_half(env: &Env) -> Fr {
    Fr::from_bytes(bytesn!(env, 0x183227397098d014dc2822db40c0ac2e9419f4243cdcb848a1f0fac9f8000000))
}

/// Internal matrix diagonal values for Poseidon hash
fn internal_matrix_diagonal(env: &Env) -> [Fr; 4] {
    [
        Fr::from_bytes(bytesn!(env, 0x10dc6e9c006ea38b04b1e03b4bd9490c0d03f98929ca1d7fb56821fd19d3b6e7)),
        Fr::from_bytes(bytesn!(env, 0x0c28145b6a44df3e0149b3d0a30b3bb599df9756d4dd9b84a86b38cfb45a740b)),
        Fr::from_bytes(bytesn!(env, 0x00544b8338791518b2c7645a50392798b21f75bb60e3596170067d00141cac15)),
        Fr::from_bytes(bytesn!(env, 0x222c01175718386f2e2e82eb122789e352e105a3b8fa852613bc534433ee428b)),
    ]
}

/// Helper to index into the wire array.
fn wire(vals: &Vec<Fr>, w: Wire) -> Fr {
    vals.get(w as u32).unwrap()
}

/// Accumulate the two arithmetic subrelations (indices 0 and 1).
fn accumulate_arithmetic(env: &Env, vals: &Vec<Fr>, out: &mut Vec<Fr>, d: Fr) {
    // Subrelation 0: quadratic gate combination
    {
        let q = wire(vals, Wire::QArith);
        let mut acc = (q.clone() - Fr::from_u32(env, 3))
            * wire(vals, Wire::Qm)
            * wire(vals, Wire::Wr)
            * wire(vals, Wire::Wl)
            * neg_half(env);
        acc = acc
            + wire(vals, Wire::Ql) * wire(vals, Wire::Wl)
            + wire(vals, Wire::Qr) * wire(vals, Wire::Wr)
            + wire(vals, Wire::Qo) * wire(vals, Wire::Wo)
            + wire(vals, Wire::Q4) * wire(vals, Wire::W4)
            + wire(vals, Wire::Qc);
        acc = (acc + (q.clone() - Fr::one(env)) * wire(vals, Wire::W4Shift)) * q * d.clone();
        out.set(0, acc);
    }
    // Subrelation 1: indicator for q_m
    {
        let q = wire(vals, Wire::QArith);
        let mut acc = wire(vals, Wire::Wl) + wire(vals, Wire::W4) - wire(vals, Wire::WlShift)
            + wire(vals, Wire::Qm);
        acc = acc * (q.clone() - Fr::from_u32(env, 2)) * (q.clone() - Fr::from_u32(env, 1)) * q * d;
        out.set(1, acc);
    }
}

/// Accumulate the two permutation subrelations (indices 2 and 3).
fn accumulate_permutation(vals: &Vec<Fr>, rp: &RelationParameters, out: &mut Vec<Fr>, d: Fr) {
    let mut num = wire(vals, Wire::Wl) + wire(vals, Wire::Id1) * rp.beta.clone() + rp.gamma.clone();
    num = num
        * (wire(vals, Wire::Wr) + wire(vals, Wire::Id2) * rp.beta.clone() + rp.gamma.clone())
        * (wire(vals, Wire::Wo) + wire(vals, Wire::Id3) * rp.beta.clone() + rp.gamma.clone())
        * (wire(vals, Wire::W4) + wire(vals, Wire::Id4) * rp.beta.clone() + rp.gamma.clone());

    let mut den = wire(vals, Wire::Wl) + wire(vals, Wire::Sigma1) * rp.beta.clone() + rp.gamma.clone();
    den = den
        * (wire(vals, Wire::Wr) + wire(vals, Wire::Sigma2) * rp.beta.clone() + rp.gamma.clone())
        * (wire(vals, Wire::Wo) + wire(vals, Wire::Sigma3) * rp.beta.clone() + rp.gamma.clone())
        * (wire(vals, Wire::W4) + wire(vals, Wire::Sigma4) * rp.beta.clone() + rp.gamma.clone());

    let val2 = (wire(vals, Wire::ZPerm) + wire(vals, Wire::LagrangeFirst)) * num
        - (wire(vals, Wire::ZPermShift) + wire(vals, Wire::LagrangeLast) * rp.public_inputs_delta.clone())
            * den;
    out.set(2, val2 * d.clone());
    out.set(3, wire(vals, Wire::LagrangeLast) * wire(vals, Wire::ZPermShift) * d);
}

/// Accumulate the two lookup log‐derivative subrelations (indices 4 and 5).
fn accumulate_lookup(vals: &Vec<Fr>, rp: &RelationParameters, out: &mut Vec<Fr>, d: Fr) {
    let write_term = wire(vals, Wire::Table1)
        + rp.gamma.clone()
        + wire(vals, Wire::Table2) * rp.eta.clone()
        + wire(vals, Wire::Table3) * rp.eta_two.clone()
        + wire(vals, Wire::Table4) * rp.eta_three.clone();

    let derived_entry_2 = wire(vals, Wire::Wr) + wire(vals, Wire::Qm) * wire(vals, Wire::WrShift);
    let derived_entry_3 = wire(vals, Wire::Wo) + wire(vals, Wire::Qc) * wire(vals, Wire::WoShift);

    let read_term = wire(vals, Wire::Wl)
        + rp.gamma.clone()
        + wire(vals, Wire::Qr) * wire(vals, Wire::WlShift)
        + derived_entry_2 * rp.eta.clone()
        + derived_entry_3 * rp.eta_two.clone()
        + wire(vals, Wire::Qo) * rp.eta_three.clone();

    let inv = wire(vals, Wire::LookupInverses);
    let inv_exists = wire(vals, Wire::LookupReadTags) + wire(vals, Wire::QLookup)
        - wire(vals, Wire::LookupReadTags) * wire(vals, Wire::QLookup);

    out.set(4, (read_term.clone() * write_term.clone() * inv.clone() - inv_exists) * d.clone());
    out.set(5, wire(vals, Wire::QLookup) * (write_term * inv.clone())
        - wire(vals, Wire::LookupReadCounts) * (read_term * inv));
}

/// Accumulate the four range‐check subrelations (indices 6..9).
fn accumulate_range(env: &Env, vals: &Vec<Fr>, out: &mut Vec<Fr>, d: Fr) {
    let deltas = [
        wire(vals, Wire::Wr) - wire(vals, Wire::Wl),
        wire(vals, Wire::Wo) - wire(vals, Wire::Wr),
        wire(vals, Wire::W4) - wire(vals, Wire::Wo),
        wire(vals, Wire::WlShift) - wire(vals, Wire::W4),
    ];
    // Negation: Fr::zero(env) - x
    let neg1 = Fr::zero(env) - Fr::from_u32(env, 1);
    let neg2 = Fr::zero(env) - Fr::from_u32(env, 2);
    let neg3 = Fr::zero(env) - Fr::from_u32(env, 3);
    let negs = [neg1, neg2, neg3];
    for i in 0..4 {
        let mut acc = deltas[i].clone();
        for n in &negs {
            acc = acc * (deltas[i].clone() + n.clone());
        }
        out.set((6 + i) as u32, acc * wire(vals, Wire::QRange) * d.clone());
    }
}

/// Accumulate elliptic‐curve subrelations (indices 10..11).
fn accumulate_elliptic(env: &Env, vals: &Vec<Fr>, out: &mut Vec<Fr>, d: Fr) {
    let x1 = wire(vals, Wire::Wr);
    let y1 = wire(vals, Wire::Wo);
    let x2 = wire(vals, Wire::WlShift);
    let y2 = wire(vals, Wire::W4Shift);
    let x3 = wire(vals, Wire::WrShift);
    let y3 = wire(vals, Wire::WoShift);

    let q_sign = wire(vals, Wire::Ql);
    let q_double = wire(vals, Wire::Qm);
    let q_gate = wire(vals, Wire::QElliptic);

    let delta_x = x2.clone() - x1.clone();
    let y1_sq = y1.clone() * y1.clone();

    let x_add_id = {
        let y2_sq = y2.clone() * y2.clone();
        let y1y2 = y1.clone() * y2.clone() * q_sign.clone();
        (x3.clone() + x2.clone() + x1.clone()) * delta_x.clone() * delta_x.clone() - y2_sq - y1_sq.clone() + y1y2.clone() + y1y2
    };
    let y_add_id = {
        let y_diff = y2 * q_sign - y1.clone();
        (y1.clone() + y3.clone()) * delta_x + (x3.clone() - x1.clone()) * y_diff
    };

    let b_neg = Fr::from_u32(env, 17);

    let x_double_id = {
        let x_pow_4 = (y1_sq.clone() + b_neg) * x1.clone();
        let y1_sqr_mul_4 = y1_sq.clone() + y1_sq.clone() + y1_sq.clone() + y1_sq.clone();
        let x_pow_4_mul_9 = x_pow_4 * Fr::from_u32(env, 9);
        (x3.clone() + x1.clone() + x1.clone()) * y1_sqr_mul_4 - x_pow_4_mul_9
    };
    let y_double_id = {
        let x1_sqr_mul_3 = (x1.clone() + x1.clone() + x1.clone()) * x1.clone();
        x1_sqr_mul_3 * (x1 - x3) - (y1.clone() + y1.clone()) * (y1 + y3)
    };

    let add_factor = (Fr::one(env) - q_double.clone()) * q_gate.clone() * d.clone();
    let double_factor = q_double * q_gate * d;

    out.set(10, x_add_id * add_factor.clone() + x_double_id * double_factor.clone());
    out.set(11, y_add_id * add_factor + y_double_id * double_factor);
}

/// Accumulate auxiliary subrelations (indices 12..17).
fn accumulate_aux(env: &Env, vals: &Vec<Fr>, rp: &RelationParameters, out: &mut Vec<Fr>, d: Fr) {
    // limb_size = 2^72
    let limb_size = Fr::from_bytes(bytesn!(env, 0x0000000000000000000000000000000000000000000000100000000000000000));
    // sublimb_shift = 2^14
    let sublimb_shift = Fr::from_u32(env, 1 << 14);

    let mut limb_subproduct = wire(vals, Wire::Wl) * wire(vals, Wire::WrShift)
        + wire(vals, Wire::WlShift) * wire(vals, Wire::Wr);

    let mut gate2 = wire(vals, Wire::Wl) * wire(vals, Wire::W4)
        + wire(vals, Wire::Wr) * wire(vals, Wire::Wo)
        - wire(vals, Wire::WoShift);
    gate2 = gate2 * limb_size.clone() - wire(vals, Wire::W4Shift) + limb_subproduct.clone();
    gate2 = gate2 * wire(vals, Wire::Q4);

    limb_subproduct =
        limb_subproduct * limb_size + wire(vals, Wire::WlShift) * wire(vals, Wire::WrShift);

    let gate1 =
        (limb_subproduct.clone() - (wire(vals, Wire::Wo) + wire(vals, Wire::W4))) * wire(vals, Wire::Qo);

    let gate3 = (limb_subproduct + wire(vals, Wire::W4)
        - (wire(vals, Wire::WoShift) + wire(vals, Wire::W4Shift)))
        * wire(vals, Wire::Qm);

    let non_native_field_identity = (gate1 + gate2 + gate3) * wire(vals, Wire::Qr);

    let mut limb_acc_1 = wire(vals, Wire::WrShift) * sublimb_shift.clone() + wire(vals, Wire::WlShift);
    limb_acc_1 = limb_acc_1 * sublimb_shift.clone() + wire(vals, Wire::Wo);
    limb_acc_1 = limb_acc_1 * sublimb_shift.clone() + wire(vals, Wire::Wr);
    limb_acc_1 = limb_acc_1 * sublimb_shift.clone() + wire(vals, Wire::Wl);
    limb_acc_1 = (limb_acc_1 - wire(vals, Wire::W4)) * wire(vals, Wire::Q4);

    let mut limb_acc_2 = wire(vals, Wire::WoShift) * sublimb_shift.clone() + wire(vals, Wire::WrShift);
    limb_acc_2 = limb_acc_2 * sublimb_shift.clone() + wire(vals, Wire::WlShift);
    limb_acc_2 = limb_acc_2 * sublimb_shift.clone() + wire(vals, Wire::W4);
    limb_acc_2 = limb_acc_2 * sublimb_shift + wire(vals, Wire::Wo);
    limb_acc_2 = (limb_acc_2 - wire(vals, Wire::W4Shift)) * wire(vals, Wire::Qm);

    let limb_acc_identity = (limb_acc_1 + limb_acc_2) * wire(vals, Wire::Qo);

    let mut mr = wire(vals, Wire::Wo) * rp.eta_three.clone()
        + wire(vals, Wire::Wr) * rp.eta_two.clone()
        + wire(vals, Wire::Wl) * rp.eta.clone()
        + wire(vals, Wire::Qc);
    let partial = mr.clone();
    mr = mr - wire(vals, Wire::W4);

    let idx_delta = wire(vals, Wire::WlShift) - wire(vals, Wire::Wl);
    let rec_delta = wire(vals, Wire::W4Shift) - wire(vals, Wire::W4);

    let idx_inc = idx_delta.clone() * idx_delta.clone() - idx_delta.clone();
    let adj_match = (Fr::one(env) - idx_delta.clone()) * rec_delta;

    out.set(13, adj_match * wire(vals, Wire::Ql) * wire(vals, Wire::Qr) * wire(vals, Wire::QAux) * d.clone());
    out.set(14, idx_inc.clone() * wire(vals, Wire::Ql) * wire(vals, Wire::Qr) * wire(vals, Wire::QAux) * d.clone());

    let access_type = wire(vals, Wire::W4) - partial;
    let access_check = access_type.clone() * access_type.clone() - access_type;

    let mut next_gate = wire(vals, Wire::WoShift) * rp.eta_three.clone()
        + wire(vals, Wire::WrShift) * rp.eta_two.clone()
        + wire(vals, Wire::WlShift) * rp.eta.clone();
    next_gate = wire(vals, Wire::W4Shift) - next_gate;

    let val_delta = wire(vals, Wire::WoShift) - wire(vals, Wire::Wo);
    let adj_match2 = (Fr::one(env) - idx_delta.clone()) * val_delta * (Fr::one(env) - next_gate.clone());

    out.set(15, adj_match2 * wire(vals, Wire::QArith) * wire(vals, Wire::QAux) * d.clone());
    out.set(16, idx_inc * wire(vals, Wire::QArith) * wire(vals, Wire::QAux) * d.clone());
    out.set(17, (next_gate.clone() * next_gate.clone() - next_gate) * wire(vals, Wire::QArith) * wire(vals, Wire::QAux) * d.clone());

    let rom_consistency = mr.clone() * wire(vals, Wire::Ql) * wire(vals, Wire::Qr);
    let ram_timestamp = (Fr::one(env) - idx_delta)
        * (wire(vals, Wire::WrShift) - wire(vals, Wire::Wr))
        - wire(vals, Wire::Wo);
    let ram_consistency = access_check * wire(vals, Wire::QArith);

    let memory_identity = rom_consistency
        + ram_timestamp * wire(vals, Wire::Q4) * wire(vals, Wire::Ql)
        + mr * wire(vals, Wire::Qm) * wire(vals, Wire::Ql)
        + ram_consistency;

    out.set(12, (memory_identity + non_native_field_identity + limb_acc_identity)
        * wire(vals, Wire::QAux)
        * d);
}

/// Accumulate Poseidon external (18..21) and internal (22..25) subrelations.
fn accumulate_poseidon(env: &Env, vals: &Vec<Fr>, out: &mut Vec<Fr>, d: Fr) {
    let s1 = wire(vals, Wire::Wl) + wire(vals, Wire::Ql);
    let s2 = wire(vals, Wire::Wr) + wire(vals, Wire::Qr);
    let s3 = wire(vals, Wire::Wo) + wire(vals, Wire::Qo);
    let s4 = wire(vals, Wire::W4) + wire(vals, Wire::Q4);

    let u1_ext = s1.pow(5);
    let u2_ext = s2.pow(5);
    let u3_ext = s3.pow(5);
    let u4_ext = s4.pow(5);

    let u1_int = u1_ext.clone(); // s1^5 reused as-is
    let u2_int = wire(vals, Wire::Wr); // *No S-box*, *No Q_R*
    let u3_int = wire(vals, Wire::Wo);
    let u4_int = wire(vals, Wire::W4);

    let t0 = u1_ext.clone() + u2_ext.clone();
    let t1 = u3_ext.clone() + u4_ext.clone();
    let t2 = u2_ext.clone() + u2_ext + t1.clone();
    let t3 = u4_ext.clone() + u4_ext + t0.clone();

    let v4 = t1.clone() + t1.clone() + t1.clone() + t1 + t3.clone();
    let v2 = t0.clone() + t0.clone() + t0.clone() + t0 + t2.clone();
    let v1 = t3 + v2.clone();
    let v3 = t2 + v4.clone();

    let qpos = wire(vals, Wire::QPoseidon2External);
    out.set(18, (v1 - wire(vals, Wire::WlShift)) * qpos.clone() * d.clone());
    out.set(19, (v2 - wire(vals, Wire::WrShift)) * qpos.clone() * d.clone());
    out.set(20, (v3 - wire(vals, Wire::WoShift)) * qpos.clone() * d.clone());
    out.set(21, (v4 - wire(vals, Wire::W4Shift)) * qpos * d.clone());

    let ipos = wire(vals, Wire::QPoseidon2Internal);
    let u_sum = u1_int.clone() + u2_int.clone() + u3_int.clone() + u4_int.clone();
    let diag = internal_matrix_diagonal(env);

    let w1 = u1_int * diag[0].clone() + u_sum.clone();
    let w2 = u2_int * diag[1].clone() + u_sum.clone();
    let w3 = u3_int * diag[2].clone() + u_sum.clone();
    let w4 = u4_int * diag[3].clone() + u_sum;

    out.set(22, (w1 - wire(vals, Wire::WlShift)) * ipos.clone() * d.clone());
    out.set(23, (w2 - wire(vals, Wire::WrShift)) * ipos.clone() * d.clone());
    out.set(24, (w3 - wire(vals, Wire::WoShift)) * ipos.clone() * d.clone());
    out.set(25, (w4 - wire(vals, Wire::W4Shift)) * ipos * d);
}

/// Batch all NUM_SUBRELATIONS = 26 subrelations with the alpha challenges.
/// evals[0] has implicit coefficient 1, evals[1..26] are weighted by alphas[0..25].
fn batch_subrelations(evals: &Vec<Fr>, alphas: &Vec<Fr>) -> Fr {
    let mut acc = evals.get(0).unwrap();
    for i in 0..alphas.len() {
        acc = acc + evals.get(i + 1).unwrap() * alphas.get(i).unwrap();
    }
    acc
}

/// Main entrypoint: accumulate all subrelations and batch with alphas.
pub fn accumulate_relation_evaluations(
    env: &Env,
    vals: &Vec<Fr>,
    rp: &RelationParameters,
    alphas: &Vec<Fr>,
    pow_partial: Fr,
) -> Fr {
    let mut out: Vec<Fr> = Vec::new(env);
    for _ in 0..26u32 {
        out.push_back(Fr::zero(env));
    }
    let d = pow_partial;

    accumulate_arithmetic(env, vals, &mut out, d.clone());
    accumulate_permutation(vals, rp, &mut out, d.clone());
    accumulate_lookup(vals, rp, &mut out, d.clone());
    accumulate_range(env, vals, &mut out, d.clone());
    accumulate_elliptic(env, vals, &mut out, d.clone());
    accumulate_aux(env, vals, rp, &mut out, d.clone());
    accumulate_poseidon(env, vals, &mut out, d);

    batch_subrelations(&out, alphas)
}
