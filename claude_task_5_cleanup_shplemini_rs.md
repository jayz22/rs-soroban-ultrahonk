# Task 5: Cleanup shplemini.rs - Replace Arkworks with Soroban Types

## Goal
Refactor `shplemini.rs` to use only Soroban SDK types, removing arkworks and ec.rs dependencies. Key requirements:
- Replace arkworks types (`Fq`, `G1Affine`, `G1Projective`) with Soroban types
- Replace `crate::field::Fr` with `soroban_sdk::crypto::bn254::Fr`
- Replace `G1Point` with `Bn254G1Affine`
- Inline all crypto operations (MSM, pairing) using Soroban SDK directly
- Remove ec.rs dependency entirely (keep file but don't include it)
- Add `&Env` parameter to function signature
- Use Soroban `Vec` instead of Rust `vec![]`

## Key Decisions Made

### 1. Error Handling Approach
- **Decision**: Use `Result<(), VerifyError>` with `VerifyError::ShplonkFailed`
- **Reason**: Consistent with rest of verifier (sumcheck uses same pattern)
- **Implementation**:
```rust
pub fn verify_shplemini(
    env: &Env,
    proof: &Proof,
    vk: &VerificationKey,
    tx: &Transcript,
) -> Result<(), VerifyError>

// At pairing check:
if do_pairing_check(env, &p0, &p1) {
    Ok(())
} else {
    Err(VerifyError::ShplonkFailed)
}
```

### 2. ec.rs Handling
- **Decision**: Keep ec.rs file but comment out `mod ec;` in lib.rs
- **Reason**: User wanted to preserve the file but not include it in compilation
- **Implementation**: Inline all crypto calls directly in shplemini.rs using Soroban SDK

### 3. Generator Point
- **Decision**: Use `Bn254G1Affine::generator(env)` from Soroban SDK
- **Reason**: SDK provides built-in generator function returning standard BN254 generator (1, 2)
- **Implementation**:
```rust
// Before: G1Projective::generator().into_affine()
// After:
let gen = Bn254G1Affine::generator(env);
```

### 4. MSM (Multi-Scalar Multiplication)
- **Decision**: Use `env.crypto().bn254().g1_msm()` directly
- **Reason**: Soroban SDK provides native MSM operation
- **Implementation**:
```rust
// Before: g1_msm(&coms, &scalars)?
// After:
let p0 = env.crypto().bn254().g1_msm(coms, scalars);
```

### 5. G1 Negation
- **Decision**: Use Neg trait directly with `-&point`
- **Reason**: Soroban's `Bn254G1Affine` implements the `Neg` trait (unlike Fr!)
- **Key Discovery**: G1 points support `-` operator, Fr does not
- **Implementation**:
```rust
// Before: negate(&proof.kzg_quotient)
// After:
let p1 = -&proof.kzg_quotient;
```

### 6. Fr Negation (Different from G1!)
- **Decision**: Use `Fr::zero(env) - x` pattern
- **Reason**: Soroban Fr does NOT implement Neg trait
- **Implementation**:
```rust
// Cannot do: -unshifted
// Must do:
let scalar = Fr::zero(env) - unshifted.clone();
```

### 7. G2 Point Encoding
- **Critical Learning**: G2 encoding format for Soroban SDK
- **Format**: 128 bytes as `x_c1 || x_c0 || y_c1 || y_c0` (imaginary component c1 FIRST, then real c0)
- **User Provided Pre-converted Constants**: To avoid manual conversion errors, user provided already-converted G2 points
```rust
fn rhs_g2(env: &Env) -> Bn254G2Affine {
    Bn254G2Affine::from_bytes(bytesn!(env, 0x198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c21800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa))
}

fn lhs_g2(env: &Env) -> Bn254G2Affine {
    Bn254G2Affine::from_bytes(bytesn!(env, 0x260e01b251f6f1c7e7ff4e580791dee8ea51d87a358e038b4efe30fac09383c10118c4d5b837bcc2bc89b5b398b5974e9f5944073b32078b7e231fec938883b004fc6369f7110fe3d25156c1bb9a72859cf2a04641f99ba4ee413c80da6a5fe422febda3c0c0632a56475b4214e5615e11e6dd3f96e6cea2854a87d4dacc5e55))
}
```

### 8. Small Vec Initialization
- **User Feedback**: For small vectors (2-4 elements), use `soroban_sdk::vec![env, item1, item2]` macro
- **Reason**: More concise than creating empty Vec and pushing
- **Implementation**:
```rust
// For small vecs:
let g1s = soroban_sdk::vec![env, p0.clone(), p1.clone()];
let g2s = soroban_sdk::vec![env, rhs_g2(env), lhs_g2(env)];

// For large vecs (70 elements), use loop:
let mut scalars: Vec<Fr> = Vec::new(env);
for _ in 0..total {
    scalars.push_back(Fr::zero(env));
}
```

### 9. Constant Types - Prefer u32
- **User Feedback**: Change constants from `usize` to `u32` to minimize `as` casts
- **Reason**: Soroban Vec uses u32 for indexing, so u32 constants avoid conversions
- **Implementation**:
```rust
// Before:
pub const NUMBER_UNSHIFTED: usize = 35;
const NUMBER_OF_ENTITIES: usize = 40;
pub const CONST_PROOF_SIZE_LOG_N: usize = 28;

// After:
const NUMBER_UNSHIFTED: u32 = 35;
const NUMBER_OF_ENTITIES: u32 = 40;
pub const CONST_PROOF_SIZE_LOG_N: u32 = 28;
```

### 10. Inverse Operation
- **Decision**: Use `.inv()` directly (no Option handling)
- **Reason**: Soroban's `Fr::inv()` panics on zero rather than returning Option
- **Implication**: Verification failure on zero input manifests as panic (acceptable for verification)
```rust
// Before: .inverse().ok_or_else(|| String::from("..."))?
// After:
let pos0 = (tx.shplonk_z.clone() - r_pow_0.clone()).inv();
```

### 11. Placeholder Values for Pre-allocated Arrays
- **Question Asked**: Is using `Bn254G1Affine::generator(env)` as placeholder safe?
- **Answer**: Yes, all 70 elements are eventually overwritten:
  - Index 0: shplonk_q
  - Indices 1-40: VK + proof commitments
  - Indices 41-67: gemini_fold_comms
  - Index 68: Actual generator point (so placeholder doesn't matter here anyway)
  - Index 69: kzg_quotient

### 12. Incremental Editing Preference
- **User Feedback**: "please make the changes incrementally"
- **Reason**: User prefers reviewing changes step-by-step rather than full file rewrites
- **Approach**: Use Edit tool for each logical change rather than Write for whole file

## Soroban SDK BN254 API Reference

### Fr (Scalar Field Element)
```rust
Fr::from_bytes(BytesN<32>) -> Self     // 32-byte big-endian
fr.to_bytes() -> BytesN<32>            // 32-byte big-endian
Fr::from_u32(env: &Env, u: u32) -> Self
Fr::zero(env: &Env), Fr::one(env: &Env)
fr.inv() -> Self                        // Panics on zero!
fr.pow(exp: u64) -> Self
+, -, * (consume operands, need .clone() for reuse)
// NOTE: Fr does NOT implement Neg trait, use Fr::zero(env) - x
```

### Bn254G1Affine (G1 Point)
```rust
Bn254G1Affine::from_bytes(BytesN<64>) -> Self  // 64 bytes: x || y (32 bytes each, big-endian)
Bn254G1Affine::generator(env: &Env) -> Self    // Returns (1, 2)
g1.to_bytes() -> BytesN<64>
// Operator overloading:
g1 + g2      // Point addition
g1 * scalar  // Scalar multiplication
-g1          // Negation (Neg trait IS implemented!)
```

### Bn254G2Affine (G2 Point)
```rust
Bn254G2Affine::from_bytes(BytesN<128>) -> Self
// Encoding: x_c1 || x_c0 || y_c1 || y_c0 (c1 = imaginary, c0 = real)
// Each component is 32 bytes big-endian
```

### Crypto Operations
```rust
// MSM
env.crypto().bn254().g1_msm(points: Vec<Bn254G1Affine>, scalars: Vec<Fr>) -> Bn254G1Affine

// Pairing check: e(g1s[0], g2s[0]) * e(g1s[1], g2s[1]) * ... == 1
env.crypto().bn254().pairing_check(g1s: Vec<Bn254G1Affine>, g2s: Vec<Bn254G2Affine>) -> bool

// Individual operations (less commonly needed with MSM available)
env.crypto().bn254().g1_add(&p0, &p1) -> Bn254G1Affine
env.crypto().bn254().g1_mul(&p0, &scalar) -> Bn254G1Affine
```

### Vec (Soroban Dynamic Array)
```rust
Vec::new(env: &Env) -> Vec<T>
vec.push_back(item)                    // Append
vec.get(index: u32) -> Option<T>       // Returns owned value, not reference!
vec.set(index: u32, value: T)          // Set at index
vec.len() -> u32

// Small vec initialization macro:
soroban_sdk::vec![env, item1, item2, item3]
```

## Files Modified

### 1. `shplemini.rs` - Complete Rewrite

**Updated Imports:**
```rust
use soroban_sdk::{bytesn, Env, Vec};
use soroban_sdk::crypto::bn254::{Bn254G1Affine, Bn254G2Affine, Fr};
use crate::types::{Proof, Transcript, VerificationKey, CONST_PROOF_SIZE_LOG_N};
use crate::verifier::VerifyError;
```

**Removed:**
- `use crate::ec::helpers::{affine_checked, negate};`
- `use crate::ec::{g1_msm, pairing_check};`
- `use crate::field::Fr;`
- `use crate::trace;`
- All `ark_*` imports
- `#[cfg(not(feature = "std"))] use alloc::{...};`
- `trace!()` macro calls

**Added Helper Functions:**
```rust
fn rhs_g2(env: &Env) -> Bn254G2Affine { ... }
fn lhs_g2(env: &Env) -> Bn254G2Affine { ... }
fn do_pairing_check(env: &Env, p0: &Bn254G1Affine, p1: &Bn254G1Affine) -> bool {
    let g1s = soroban_sdk::vec![env, p0.clone(), p1.clone()];
    let g2s = soroban_sdk::vec![env, rhs_g2(env), lhs_g2(env)];
    env.crypto().bn254().pairing_check(g1s, g2s)
}
```

### 2. `types.rs` - Constant Type Change
```rust
// Before:
pub const CONST_PROOF_SIZE_LOG_N: usize = 28;

// After:
pub const CONST_PROOF_SIZE_LOG_N: u32 = 28;
```

### 3. `verifier.rs` - Call Site Update
```rust
// Before:
verify_shplemini(&proof, &self.vk, &tx).map_err(VerifyError::ShplonkFailed)?;

// After:
verify_shplemini(&self.env, &proof, &self.vk, &tx)?;
```

### 4. `lib.rs` - Already Had ec Commented Out
```rust
// pub mod ec;  // Already commented out from previous tasks
```

## Key Patterns Used

### Array Initialization with Placeholders
```rust
let total = 1 + NUMBER_OF_ENTITIES + CONST_PROOF_SIZE_LOG_N + 1;  // 70
let mut scalars: Vec<Fr> = Vec::new(env);
let mut coms: Vec<Bn254G1Affine> = Vec::new(env);
for _ in 0..total {
    scalars.push_back(Fr::zero(env));
    coms.push_back(Bn254G1Affine::generator(env)); // placeholder
}
```

### Vec Element Access
```rust
// Get (returns owned value, not reference)
let val = vec.get(idx).unwrap();

// Set
vec.set(idx, new_value);

// In loops with clone for reuse
let r_pow_j = r_pows.get(j).unwrap();
let result = r_pow_j.clone() * something + r_pow_j;  // clone needed for first use
```

### Macro for VK Loading
```rust
let mut j: u32 = 1;
macro_rules! push {
    ($f:ident) => {{
        coms.set(j, vk.$f.clone());
        j += 1;
    }};
}
push!(qm);
push!(qc);
// ... etc
```

### Fr Negation Pattern
```rust
// Single negation
let neg_unshifted = Fr::zero(env) - unshifted.clone();

// In expression
let scalar = if idx < NUMBER_UNSHIFTED {
    Fr::zero(env) - unshifted.clone()
} else {
    Fr::zero(env) - shifted.clone()
} * rho_pow.clone();
```

### G1 Negation (Uses Neg Trait)
```rust
let p1 = -&proof.kzg_quotient;
```

## Removed Code

- `use crate::ec::*` - ec module no longer used
- `use crate::field::Fr` - replaced with soroban_sdk Fr
- `use crate::trace` - debug module not included
- All `ark_*` imports
- `alloc` imports for vec!, format!, String
- `trace!()` macro calls
- `.inverse().ok_or_else(...)` error handling
- `G1Point` type (replaced with `Bn254G1Affine`)
- `.map_err(VerifyError::ShplonkFailed)` in caller (function now returns VerifyError directly)

## User Feedback Summary

1. **Incremental changes**: User prefers step-by-step edits over full file rewrites
2. **Small vec syntax**: Use `soroban_sdk::vec![env, ...]` for 2-4 element vectors
3. **u32 constants**: Change usize constants to u32 to minimize `as` casts
4. **Pre-converted G2 points**: User provided already-converted G2 constants to avoid encoding errors
5. **Generator function**: User added `Bn254G1Affine::generator(env)` to SDK
6. **MSM from SDK**: Use `env.crypto().bn254().g1_msm()` not custom implementation
7. **ec.rs handling**: Keep file but don't include it (comment out mod declaration)

## Critical Differences: Fr vs G1 Operations

| Operation | Fr | Bn254G1Affine |
|-----------|-----|---------------|
| Negation | `Fr::zero(env) - x` | `-&point` (Neg trait) |
| Inverse | `fr.inv()` (panics on 0) | N/A |
| Add | `fr1 + fr2` | `env.crypto().bn254().g1_add()` or `p1 + p2` |
| Mul | `fr1 * fr2` | `env.crypto().bn254().g1_mul()` or `p * scalar` |
| Generator | N/A | `Bn254G1Affine::generator(env)` |
| MSM | N/A | `env.crypto().bn254().g1_msm(points, scalars)` |

## Remaining Work

All main verifier modules have been cleaned up:
- ✅ Task 1: utils.rs
- ✅ Task 2: verifier.rs
- ✅ Task 3: transcript.rs
- ✅ Task 4: sumcheck.rs, relations.rs
- ✅ Task 5: shplemini.rs

Files still containing arkworks code (but commented out / not included):
- `ec.rs` - kept but not included via `// pub mod ec;`
- `field.rs` - kept but not included via `// pub mod field;`
- `debug.rs` - kept but not included via `// pub mod debug;`
- `hash.rs` - kept but not included via `// pub mod hash;`

## Commands for Testing

```bash
# Check for compile errors
cd ultrahonk-rust-verifier && cargo check

# Build the contract
stellar contract build

# Run tests (with std features for json parsing)
cargo test --features "std"
```
