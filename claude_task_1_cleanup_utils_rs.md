# Task 1: Cleanup utils.rs - Replace Arkworks with Soroban Types

## Goal
Refactor `load_proof` function in `utils.rs` to use only Soroban SDK types, removing arkworks dependencies. This is part of a larger effort to make the ultrahonk-rust-verifier Soroban-focused.

## Key Type Mappings

| Arkworks Type | Soroban Type |
|---------------|--------------|
| `ark_bn254::Fr` | `soroban_sdk::crypto::bn254::Fr` |
| `ark_bn254::G1Affine` / custom `G1Point` | `soroban_sdk::crypto::bn254::Bn254G1Affine` |
| `ark_bn254::Fq` | Not directly available - use byte representations |
| `alloc::vec::Vec` | `soroban_sdk::Vec` |
| `[T; N]` fixed arrays | `soroban_sdk::Vec<T>` (for now) |

## Encoding Formats

### G1 Point Encoding

**Barretenberg (bb v0.87.0) format - 128 bytes:**
```
[x_lo: 32 bytes][x_hi: 32 bytes][y_lo: 32 bytes][y_hi: 32 bytes]
```
- Uses 136-bit split: `x = x_lo | (x_hi << 136)`
- 136 bits = 17 bytes exactly
- x_hi contains upper 118 bits (15 bytes of actual data)
- x_lo contains lower 136 bits (17 bytes of actual data)

**Ethereum/Soroban format - 64 bytes:**
```
[x: 32 bytes BE][y: 32 bytes BE]
```
- Simple concatenation of big-endian coordinates
- This is what `Bn254G1Affine::from_bytes(BytesN<64>)` expects

### Conversion Code (bb → ETH)
```rust
fn bb_g1_to_eth_g1(bb: &[u8; 128]) -> [u8; 64] {
    let mut out = [0u8; 64];

    // x = x_lo | (x_hi << 136), where 136 bits = 17 bytes
    // High 15 bytes of x come from x_hi[17..32]
    // Low 17 bytes of x come from x_lo[15..32]
    out[0..15].copy_from_slice(&bb[32 + 17..64]);   // x_hi[17..32]
    out[15..32].copy_from_slice(&bb[15..32]);       // x_lo[15..32]

    // Same for y
    out[32..47].copy_from_slice(&bb[96 + 17..128]); // y_hi[17..32]
    out[47..64].copy_from_slice(&bb[64 + 15..96]);  // y_lo[15..32]

    out
}
```

### Fr Scalar Encoding
- Both bb and Soroban use 32-byte big-endian
- Can use `Fr::from_bytes(BytesN::from_array(env, &arr))` directly

## Proof Structure Analysis

Proof file size: **14592 bytes** with this layout:
```
16 * 32   = 512   bytes  (pairing_point_object: 16 Fr)
8 * 128   = 1024  bytes  (8 G1 points: w1, w2, w3, lookup_read_counts, lookup_read_tags, w4, lookup_inverses, z_perm)
28 * 8 * 32 = 7168 bytes (sumcheck_univariates: 28 rounds × 8 Fr)
40 * 32   = 1280  bytes  (sumcheck_evaluations: 40 Fr)
27 * 128  = 3456  bytes  (gemini_fold_comms: 27 G1)
28 * 32   = 896   bytes  (gemini_a_evaluations: 28 Fr)
2 * 128   = 256   bytes  (shplonk_q + kzg_quotient: 2 G1)
─────────────────────────
Total     = 14592 bytes
```

**Important:** The proof has exactly **40 evaluations**, not 41. The types.rs had `[Fr; 41]` which was incorrect.

## User Feedback & Preferences

1. **Use `bytes.slice()` not `get()` in a loop:**
   ```rust
   // BAD - inefficient
   for i in 0..128 {
       bb_bytes[i] = bytes.get(*cur + i as u32).unwrap();
   }

   // GOOD - use slice
   let slice = proof_bytes.slice(*cur..*cur + 128);
   slice.copy_into_slice(&mut bb_bytes);
   ```

2. **Use `soroban_sdk::Vec` instead of fixed arrays:**
   - User rejected `core::array::from_fn` approach
   - User rejected verbose array initialization with zeros
   - Preferred: Just use `soroban_sdk::Vec` and update types later

3. **Keep gated functions:**
   - `load_vk_from_json` is gated with `#[cfg(feature = "serde_json")]`
   - Since the feature is disabled in Cargo.toml, it won't compile
   - User said to leave it as-is

4. **Add TODO comments for uncertain values:**
   - Added TODO about 40 vs 41 evaluations
   - Include proof size calculation in comment for verification

## Patterns Used

### Reading G1 from Bytes
```rust
let read_g1 = |cur: &mut u32| -> Bn254G1Affine {
    let slice = proof_bytes.slice(*cur..*cur + 128);
    let mut bb_bytes = [0u8; 128];
    slice.copy_into_slice(&mut bb_bytes);
    *cur += 128;

    let eth_bytes = bb_g1_to_eth_g1(&bb_bytes);
    Bn254G1Affine::from_bytes(BytesN::from_array(env, &eth_bytes))
};
```

### Reading Fr from Bytes
```rust
let read_fr = |cur: &mut u32| -> Fr {
    let slice = proof_bytes.slice(*cur..*cur + 32);
    let mut arr = [0u8; 32];
    slice.copy_into_slice(&mut arr);
    *cur += 32;
    Fr::from_bytes(BytesN::from_array(env, &arr))
};
```

### Building Vec Collections
```rust
let mut collection: Vec<Fr> = Vec::new(env);
for _ in 0..N {
    collection.push_back(read_fr(&mut cursor));
}
```

## Files Modified

1. **`types.rs`:**
   - Changed `Proof` struct to use `Vec<Fr>`, `Vec<Vec<Fr>>`, `Vec<Bn254G1Affine>` instead of fixed arrays
   - Changed `Transcript` struct similarly
   - Updated import to include `Vec` from `soroban_sdk`

2. **`utils.rs`:**
   - Removed dead functions: `biguint_to_fq_mod`, `bytes_to_fr`, `fq_to_be_bytes`, `fq_to_halves_be`
   - Kept conversion functions: `bb_g1_to_eth_g1`, `eth_g1_to_bb_g1` (marked with `#[allow(dead_code)]`)
   - Rewrote `load_proof` completely
   - Changed function signature: `proof_bytes: Bytes` → `proof_bytes: &Bytes`

## Remaining Work

Other files still using arkworks that need cleanup:
- `ec.rs` - EC operations (MSM, pairing)
- `field.rs` - Fr wrapper
- `shplemini.rs` - Shplonk verification
- `sumcheck.rs` - Sumcheck verification
- `relations.rs` - Relation evaluations
- `transcript.rs` - Fiat-Shamir transcript
- `debug.rs` - Debug utilities

## Gotchas

1. **Cursor type:** Use `u32` for Soroban `Bytes` indexing, not `usize`

2. **Closures vs nested functions:** Closures can capture `env` and `proof_bytes`, nested `fn` cannot

3. **Vec initialization:** `Vec::new(env)` requires the env reference

4. **Proof size detection:** The old code auto-detected 40 or 41 evals - this was unnecessary since proofs always have 40

5. **The 136-bit split:** This is because BN254's base field Fq is 254 bits which doesn't fit in the scalar field Fr (also 254 bits but different modulus). The 136-bit split at byte boundary (17 bytes) allows pure byte-copy operations without big number arithmetic.

## Commands for Testing

```bash
# Build the contract
stellar contract build

# Run tests
cargo test

# Check specific test
cargo test load_proof -- --nocapture
```
