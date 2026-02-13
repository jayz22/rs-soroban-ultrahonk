# Task 2: Cleanup verifier.rs - Replace Arkworks with Soroban Types

## Goal
Refactor `verifier.rs` to use only Soroban SDK types, removing arkworks dependencies. Fix the implementation to match the updated function signatures.

**Scope:** Only fix the verifier logic and loading functions. Do NOT touch: `generate_transcript`, `verify_sumcheck`, `verify_shplemini` - those will be handled in later tasks.

## Key Type Mappings (from Task 1)

| Arkworks Type | Soroban Type |
|---------------|--------------|
| `ark_bn254::Fr` | `soroban_sdk::crypto::bn254::Fr` |
| `ark_bn254::G1Affine` | `soroban_sdk::crypto::bn254::Bn254G1Affine` |
| `alloc::vec::Vec` | `soroban_sdk::Vec` |
| `&[T]` (Rust slice) | `&Vec<T>` (Soroban Vec reference) |

## Soroban Fr API

### Creation Methods
| Method | Signature | Notes |
|--------|-----------|-------|
| `Fr::one(env)` | `pub fn one(env: &Env) -> Self` | Requires `&Env` |
| `Fr::zero(env)` | `pub fn zero(env: &Env) -> Self` | Requires `&Env` |
| `Fr::from_u32(env, val)` | `pub fn from_u32(env: &Env, u: u32) -> Self` | Requires `&Env` |
| `Fr::from_bytes(bytes)` | `pub fn from_bytes(bytes: BytesN<32>) -> Self` | 32-byte BE |

### Operations
| Method | Notes |
|--------|-------|
| `fr1 + fr2` | Consumes both operands |
| `fr1 - fr2` | Consumes both operands |
| `fr1 * fr2` | Consumes both operands |
| `fr.inv()` | Returns multiplicative inverse |
| `fr.clone()` | Clone before operations if value reused |

### Important: No Neg Trait
There is **NO `Neg` trait** for Soroban's Fr. For negation, use:
```rust
Fr::zero(env) - fr
```

## Files Modified

### 1. `utils.rs` - Added `load_public_inputs`
```rust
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
```

### 2. `verifier.rs` - Multiple fixes

**a. Updated imports:**
```rust
use soroban_sdk::{crypto::bn254::Fr, Bytes, Env, Vec};
use crate::{
    types::VerificationKey,
    shplemini::verify_shplemini, sumcheck::verify_sumcheck,
    transcript::generate_transcript, utils::{load_proof, load_public_inputs},
};
```

**b. Fixed typo:**
```rust
// FROM: let public_inptus = load_public_inputs(...);
// TO:   let public_inputs = load_public_inputs(...);
```

**c. Fixed `public_inputs_delta` call site:**
```rust
// FROM:
tx.rel_params.public_inputs_delta = self.public_inputs_delta(
    public_inputs_bytes,  // Wrong: was passing Bytes, not Vec<Fr>
    ...
)
.map_err(VerifyError::InvalidInput)?;  // Wrong: InvalidInput has no string

// TO:
tx.rel_params.public_inputs_delta = self.public_inputs_delta(
    &public_inputs,  // Correct: pass reference to Vec<Fr>
    &proof.pairing_point_object,
    tx.rel_params.beta.clone(),
    tx.rel_params.gamma.clone(),
    pub_offset,
    self.vk.circuit_size,
);  // No .map_err() - function now returns Fr directly
```

**d. Rewrote `public_inputs_delta` function:**
```rust
fn public_inputs_delta(
    &self,
    public_inputs: &Vec<Fr>,        // Changed from &[Fr]
    pairing_point_object: &Vec<Fr>, // Changed from &[Fr]
    beta: Fr,
    gamma: Fr,
    offset: u32,
    n: u32,
) -> Fr {  // Changed from Result<Fr, VerifyError>
    let mut num = Fr::one(&self.env);
    let mut den = Fr::one(&self.env);

    // gamma + beta * (n + offset)
    let n_plus_offset = Fr::from_u32(&self.env, n + offset);
    let mut num_acc = gamma.clone() + beta.clone() * n_plus_offset;

    // gamma - beta * (offset + 1)
    let offset_plus_one = Fr::from_u32(&self.env, offset + 1);
    let mut den_acc = gamma - beta.clone() * offset_plus_one;

    // Iterate over public_inputs using index-based access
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
```

### 3. `types.rs` - VK types changed to u32
The user also updated VerificationKey to use u32 instead of u64:
```rust
pub struct VerificationKey {
    pub circuit_size: u32,       // Was u64
    pub log_circuit_size: u32,   // Was u64
    pub public_inputs_size: u32, // Was u64
    pub pub_inputs_offset: u32,  // Was u64
    // ... G1 points unchanged
}
```

## Key Learnings

### 1. Soroban Vec Iteration
Cannot use `for x in vec` directly with Soroban Vec. Must use index-based access:
```rust
// WRONG - won't compile
for pi in public_inputs { ... }

// CORRECT
for i in 0..public_inputs.len() {
    let pi = public_inputs.get(i).unwrap();
    ...
}
```

### 2. Ownership and Cloning
Soroban Fr arithmetic consumes operands. Clone before reuse:
```rust
// Need to clone beta each iteration since it's used multiple times
num_acc = num_acc + beta.clone();
```

### 3. Environment Threading
All Fr creation requires `&Env`:
```rust
Fr::one(&self.env)
Fr::from_u32(&self.env, value)
```

### 4. Simplify Return Types
When a function can't fail, return the value directly instead of Result:
```rust
// Before: fn foo() -> Result<Fr, VerifyError>
// After:  fn foo() -> Fr
```

### 5. VerifyError Changes
The VerifyError enum has unit variants now (no String payload):
```rust
pub enum VerifyError {
    InvalidInput,    // Not InvalidInput(String)
    SumcheckFailed,
    ShplonkFailed,
}
```

### 6. Prefer u32 for Sizes
VK size fields are now u32 instead of u64. This simplifies usage with `Fr::from_u32()`.

## Patterns Used

### Reading Public Inputs from Bytes
```rust
pub fn load_public_inputs(env: &Env, bytes: &Bytes) -> Vec<Fr> {
    let len = bytes.len();
    let num_inputs = len / 32;
    assert!(len == num_inputs * 32);

    let mut result: Vec<Fr> = Vec::new(env);
    for i in 0..num_inputs {
        let start = i * 32;
        let slice = bytes.slice(start..start + 32);
        let mut arr = [0u8; 32];
        slice.copy_into_slice(&mut arr);
        result.push_back(Fr::from_bytes(BytesN::from_array(env, &arr)));
    }
    result
}
```

### Iterating Over Soroban Vec
```rust
for i in 0..vec.len() {
    let item = vec.get(i).unwrap();
    // use item...
}
```

## Remaining Work

Files that still need cleanup (will be handled in later tasks):
- `generate_transcript` in `transcript.rs`
- `verify_sumcheck` in `sumcheck.rs`
- `verify_shplemini` in `shplemini.rs`
- `ec.rs` - EC operations (MSM, pairing)
- `field.rs` - Fr wrapper (may be removable)
- `relations.rs` - Relation evaluations
- `debug.rs` - Debug utilities

## Commands for Testing

```bash
# Check for compile errors
cd ultrahonk-rust-verifier && cargo check

# Build the contract
stellar contract build

# Run tests
cargo test
```
