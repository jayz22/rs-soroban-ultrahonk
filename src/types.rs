use soroban_sdk::{crypto::bn254::{Bn254G1Affine, Fr}, Vec};


/// Number of subrelations in the Ultra Honk protocol.
pub const CONST_PROOF_SIZE_LOG_N: u32 = 28;

/// Wire indices for the Ultra Honk protocol.
#[derive(Copy, Clone, Debug)]
#[repr(u32)]
pub enum Wire {
    Qm = 0,
    Qc = 1,
    Ql = 2,
    Qr = 3,
    Qo = 4,
    Q4 = 5,
    QLookup = 6,
    QArith = 7,
    QRange = 8,
    QElliptic = 9,
    QAux = 10,
    QPoseidon2External = 11,
    QPoseidon2Internal = 12,
    Sigma1 = 13,
    Sigma2 = 14,
    Sigma3 = 15,
    Sigma4 = 16,
    Id1 = 17,
    Id2 = 18,
    Id3 = 19,
    Id4 = 20,
    Table1 = 21,
    Table2 = 22,
    Table3 = 23,
    Table4 = 24,
    LagrangeFirst = 25,
    LagrangeLast = 26,
    Wl = 27,
    Wr = 28,
    Wo = 29,
    W4 = 30,
    ZPerm = 31,
    LookupInverses = 32,
    LookupReadCounts = 33,
    LookupReadTags = 34,
    WlShift = 35,
    WrShift = 36,
    WoShift = 37,
    W4Shift = 38,
    ZPermShift = 39,
}

/// The verification key structure
#[derive(Clone, Debug)]
pub struct VerificationKey {
    pub circuit_size: u32,
    pub log_circuit_size: u32,
    pub public_inputs_size: u32,
    pub pub_inputs_offset: u32,
    // Selectors and wire commitments:
    pub qm: Bn254G1Affine,
    pub qc: Bn254G1Affine,
    pub ql: Bn254G1Affine,
    pub qr: Bn254G1Affine,
    pub qo: Bn254G1Affine,
    pub q4: Bn254G1Affine,
    pub q_lookup: Bn254G1Affine,
    pub q_arith: Bn254G1Affine,
    pub q_delta_range: Bn254G1Affine,
    pub q_elliptic: Bn254G1Affine,
    pub q_memory: Bn254G1Affine,
    pub q_nnf: Bn254G1Affine,
    pub q_poseidon2_external: Bn254G1Affine,
    pub q_poseidon2_internal: Bn254G1Affine,
    // Copy constraints:
    pub s1: Bn254G1Affine,
    pub s2: Bn254G1Affine,
    pub s3: Bn254G1Affine,
    pub s4: Bn254G1Affine,
    pub id1: Bn254G1Affine,
    pub id2: Bn254G1Affine,
    pub id3: Bn254G1Affine,
    pub id4: Bn254G1Affine,
    // Lookup table commitments:
    pub t1: Bn254G1Affine,
    pub t2: Bn254G1Affine,
    pub t3: Bn254G1Affine,
    pub t4: Bn254G1Affine,
    // Fixed first/last
    pub lagrange_first: Bn254G1Affine,
    pub lagrange_last: Bn254G1Affine,
}

/// The Proof structure
#[derive(Clone, Debug)]
pub struct Proof {
    // Pairing point object (16 Fr elements)
    pub pairing_point_object: Vec<Fr>,
    // Wire commitments
    pub w1: Bn254G1Affine,
    pub w2: Bn254G1Affine,
    pub w3: Bn254G1Affine,
    pub w4: Bn254G1Affine,
    // Lookup helpers
    pub lookup_read_counts: Bn254G1Affine,
    pub lookup_read_tags: Bn254G1Affine,
    pub lookup_inverses: Bn254G1Affine,
    pub z_perm: Bn254G1Affine,
    // Sumcheck polynomials
    pub sumcheck_univariates: Vec<Vec<Fr>>, // 28 × 8
    // TODO: verify 40 vs 41 evaluations - current proof files have exactly 40 evals,
    // matching NUMBER_OF_ENTITIES in shplemini.rs. The 41 may have been a future-proofing
    // that never materialized, or for a different circuit configuration.
    pub sumcheck_evaluations: Vec<Fr>,      // NUMBER_OF_ENTITIES (35 unshifted + 5 shifted)
    // Gemini fold commitments
    pub gemini_fold_comms: Vec<Bn254G1Affine>, // 27
    pub gemini_a_evaluations: Vec<Fr>,   // 28
    // Shplonk
    pub shplonk_q: Bn254G1Affine,
    pub kzg_quotient: Bn254G1Affine,
}

/// Relation parameters (η, η₂, η₃, β, γ, public_inputs_delta).
#[derive(Clone, Debug)]
pub struct RelationParameters {
    pub eta: Fr,
    pub eta_two: Fr,
    pub eta_three: Fr,
    pub beta: Fr,
    pub gamma: Fr,
    pub public_inputs_delta: Fr,
}

/// The transcript holding all Fiat–Shamir challenges.
#[derive(Clone, Debug)]
pub struct Transcript {
    pub rel_params: RelationParameters,
    pub alphas: Vec<Fr>,                // 25
    pub gate_challenges: Vec<Fr>,       // logN (28)
    pub sumcheck_u_challenges: Vec<Fr>, // 28
    pub rho: Fr,
    pub gemini_r: Fr,
    pub shplonk_nu: Fr,
    pub shplonk_z: Fr,
}
