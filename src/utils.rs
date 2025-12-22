//! Utilities for loading Proof from bytes.

use crate::types::{Proof, VerificationKey};
use soroban_sdk::{crypto::bn254::{Bn254G1Affine, Fr}, Bytes, BytesN, Env, Vec};

/// BB binary VK format: 32-byte header (4 x u64) + 27 G1 points (64 bytes each) = 1760 bytes
/// Note: q_nnf is not in BB format, we use generator as placeholder
const VK_BB_SIZE: u32 = 32 + 27 * 64; // 1760


// Conversion Logic
// BB format (128 bytes):     [x_lo: 32][x_hi: 32][y_lo: 32][y_hi: 32]
//                               │         │         │         │
//                               ▼         ▼         ▼         ▼
//                            136 bits  118 bits  136 bits  118 bits
//                            (17 bytes)(15 bytes)(17 bytes)(15 bytes)

// ETH format (64 bytes):     [────── x: 32 ──────][────── y: 32 ──────]

// Reconstruction:            x = x_lo | (x_hi << 136)
//                            y = y_lo | (y_hi << 136)
/// Convert barretenberg 128-byte G1 (4 limbs) to Ethereum 64-byte G1 (x||y BE)
fn bb_g1_to_eth_g1(bb: &[u8; 128]) -> [u8; 64] {
    let mut out = [0u8; 64];

    // x_lo | (x_hi << 136)  where 136 bits = 17 bytes
    // High 15 bytes of x come from x_hi[17..32]
    // Low 17 bytes of x come from x_lo[15..32]
    out[0..15].copy_from_slice(&bb[32 + 17..64]);   // x_hi[17..32]
    out[15..32].copy_from_slice(&bb[15..32]);       // x_lo[15..32]

    // Same for y
    out[32..47].copy_from_slice(&bb[96 + 17..128]); // y_hi[17..32]
    out[47..64].copy_from_slice(&bb[64 + 15..96]);  // y_lo[15..32]

    out
}

/// Convert Ethereum 64-byte G1 to barretenberg 128-byte G1 (4 limbs)
pub(crate) fn eth_g1_to_bb_g1(eth: &[u8; 64]) -> [u8; 128] {
    let mut out = [0u8; 128];

    // x_lo = x & ((1 << 136) - 1)  →  lower 17 bytes
    // x_hi = x >> 136              →  upper 15 bytes
    out[15..32].copy_from_slice(&eth[15..32]);      // x_lo[15..32]
    out[32 + 17..64].copy_from_slice(&eth[0..15]);  // x_hi[17..32]

    // Same for y
    out[64 + 15..96].copy_from_slice(&eth[47..64]); // y_lo[15..32]
    out[96 + 17..128].copy_from_slice(&eth[32..47]);// y_hi[17..32]

    out
}

/// Load a VerificationKey from barretenberg's binary VK format (1760 bytes).
/// Format: [circuit_size: u64][log_circuit_size: u64][public_inputs_size: u64][pub_inputs_offset: u64][27 G1 points]
pub fn load_vk(env: &Env, bo: &Bytes) -> VerificationKey {
    assert!(bo.len() == VK_BB_SIZE, "VK size mismatch: expected {} got {}", VK_BB_SIZE, bo.len());

    let mut bytes = [0u8; VK_BB_SIZE as usize];
    bo.copy_into_slice(&mut bytes);

    let mut idx = 0usize;

    // Read u64 big-endian from bytes
    let mut read_u64 = || -> u64 {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&bytes[idx..idx + 8]);
        idx += 8;
        u64::from_be_bytes(arr)
    };

    // Header
    let circuit_size = read_u64() as u32;
    let log_circuit_size = read_u64() as u32;
    let public_inputs_size = read_u64() as u32;
    let pub_inputs_offset = read_u64() as u32;

    // Read G1 point (64 bytes)
    let mut read_point = || -> Bn254G1Affine {
        let mut arr = [0u8; 64];
        arr.copy_from_slice(&bytes[idx..idx + 64]);
        idx += 64;
        Bn254G1Affine::from_bytes(BytesN::from_array(env, &arr))
    };

    // Read 27 points in BB order (q_nnf not included)
    let qm = read_point();
    let qc = read_point();
    let ql = read_point();
    let qr = read_point();
    let qo = read_point();
    let q4 = read_point();
    let q_lookup = read_point();
    let q_arith = read_point();
    let q_delta_range = read_point();
    let q_elliptic = read_point();
    let q_memory = read_point();
    let q_poseidon2_external = read_point();
    let q_poseidon2_internal = read_point();
    let s1 = read_point();
    let s2 = read_point();
    let s3 = read_point();
    let s4 = read_point();
    let id1 = read_point();
    let id2 = read_point();
    let id3 = read_point();
    let id4 = read_point();
    let t1 = read_point();
    let t2 = read_point();
    let t3 = read_point();
    let t4 = read_point();
    let lagrange_first = read_point();
    let lagrange_last = read_point();

    // q_nnf not in BB format - use generator as placeholder
    let q_nnf = Bn254G1Affine::zero(env);

    VerificationKey {
        circuit_size,
        log_circuit_size,
        public_inputs_size,
        pub_inputs_offset,
        qm,
        qc,
        ql,
        qr,
        qo,
        q4,
        q_lookup,
        q_arith,
        q_delta_range,
        q_elliptic,
        q_memory,
        q_nnf,
        q_poseidon2_external,
        q_poseidon2_internal,
        s1,
        s2,
        s3,
        s4,
        id1,
        id2,
        id3,
        id4,
        t1,
        t2,
        t3,
        t4,
        lagrange_first,
        lagrange_last,
    }
}


/// Load a Proof from a byte array (e.g. read from proof.bin).
///
/// Note (bb v0.87.0): G1 coordinates are encoded as two limbs per coordinate
/// using the (lo136, hi<=118) split and stored in the order (x_lo, x_hi, y_lo, y_hi).
/// TODO: the conversion from bb internal format to a Soroban/Ethereum compatible point
/// serialization format really should've been done off-chain.
pub fn load_proof(env: &Env, proof_bytes: &Bytes) -> Proof {
    use soroban_sdk::Vec;

    let mut cursor: u32 = 0;

    // Helper: read next 128 bytes as Bn254G1Affine using 136-bit limb split
    let read_g1 = |cur: &mut u32| -> Bn254G1Affine {
        let slice = proof_bytes.slice(*cur..*cur + 128);
        let mut bb_bytes = [0u8; 128];
        slice.copy_into_slice(&mut bb_bytes);
        *cur += 128;

        // Convert to Ethereum format (64 bytes)
        let eth_bytes = bb_g1_to_eth_g1(&bb_bytes);

        Bn254G1Affine::from_bytes(BytesN::from_array(env, &eth_bytes))
    };

    // Helper: read next 32 bytes as Fr
    let read_fr = |cur: &mut u32| -> Fr {
        let slice = proof_bytes.slice(*cur..*cur + 32);
        let mut arr = [0u8; 32];
        slice.copy_into_slice(&mut arr);
        *cur += 32;
        Fr::from_bytes(BytesN::from_array(env, &arr))
    };

    // 0) pairing point object: 16 Fr elements
    let mut pairing_point_object: Vec<Fr> = Vec::new(env);
    for _ in 0..16 {
        pairing_point_object.push_back(read_fr(&mut cursor));
    }

    // 1) w1, w2, w3
    let w1 = read_g1(&mut cursor);
    let w2 = read_g1(&mut cursor);
    let w3 = read_g1(&mut cursor);

    // 2) lookup_read_counts, lookup_read_tags
    let lookup_read_counts = read_g1(&mut cursor);
    let lookup_read_tags = read_g1(&mut cursor);

    // 3) w4
    let w4 = read_g1(&mut cursor);

    // 4) lookup_inverses, z_perm
    let lookup_inverses = read_g1(&mut cursor);
    let z_perm = read_g1(&mut cursor);

    // 5) sumcheck_univariates: 28 rounds × 8 Fr each
    let mut sumcheck_univariates: Vec<Vec<Fr>> = Vec::new(env);
    for _ in 0..28 {
        let mut row: Vec<Fr> = Vec::new(env);
        for _ in 0..8 {
            row.push_back(read_fr(&mut cursor));
        }
        sumcheck_univariates.push_back(row);
    }

    // 6) sumcheck_evaluations: 40 entries
    // TODO: verify evaluation count - currently 40 based on proof file size analysis:
    // 14592 bytes = 16*32 + 8*128 + 28*8*32 + 40*32 + 27*128 + 28*32 + 2*128
    let mut sumcheck_evaluations: Vec<Fr> = Vec::new(env);
    for _ in 0..40 {
        sumcheck_evaluations.push_back(read_fr(&mut cursor));
    }

    // 7) gemini_fold_comms: 27 G1 points
    let mut gemini_fold_comms: Vec<Bn254G1Affine> = Vec::new(env);
    for _ in 0..27 {
        gemini_fold_comms.push_back(read_g1(&mut cursor));
    }

    // 8) gemini_a_evaluations: 28 Fr
    let mut gemini_a_evaluations: Vec<Fr> = Vec::new(env);
    for _ in 0..28 {
        gemini_a_evaluations.push_back(read_fr(&mut cursor));
    }

    // 9) shplonk_q, kzg_quotient
    let shplonk_q = read_g1(&mut cursor);
    let kzg_quotient = read_g1(&mut cursor);

    Proof {
        pairing_point_object,
        w1,
        w2,
        w3,
        w4,
        lookup_read_counts,
        lookup_read_tags,
        lookup_inverses,
        z_perm,
        sumcheck_univariates,
        sumcheck_evaluations,
        gemini_fold_comms,
        gemini_a_evaluations,
        shplonk_q,
        kzg_quotient,
    }
}


/// Load public inputs from bytes. Each input is 32 bytes big-endian Fr.
pub fn load_public_inputs(env: &Env, public_inputs_bytes: &Bytes) -> Vec<Fr> {
    let len = public_inputs_bytes.len();
    let num_inputs = len / 32;
    // Ensure exact chunks (no partial inputs)
    assert!(len == num_inputs * 32, "public inputs must be exact 32-byte chunks");

    let mut result: Vec<Fr> = Vec::new(env);
    for i in 0..num_inputs {
        let start = i * 32;
        let slice = public_inputs_bytes.slice(start..start + 32);
        let mut arr = [0u8; 32];
        slice.copy_into_slice(&mut arr);
        result.push_back(Fr::from_bytes(BytesN::from_array(env, &arr)));
    }

    result
}

