# Task 4: Cleanup sumcheck.rs and relations.rs - Replace Arkworks with Soroban Types

## Goal
Refactor `sumcheck.rs` and `relations.rs` to use only Soroban SDK types, removing arkworks/field.rs dependencies. Key requirements:
- Replace `Fr::from_str("0x...")` with `bytesn!(env, 0x...)` pattern
- Remove `std` feature dependencies (lazy_static, OnceBox, vec!, println, hex)
- Add `&Env` parameter to functions that need Fr creation
- Use Soroban `Vec<Fr>` instead of Rust slices `&[Fr]`

## Key Decisions Made

### 1. BARY Constants Approach
- **Decision**: Replace lazy_static/OnceBox with inline function `get_bary(env: &Env) -> [Fr; 8]`
- **Reason**: No lazy_static in no_std, and constants need `&Env` for Fr creation
- **Implementation**:
```rust
fn get_bary(env: &Env) -> [Fr; 8] {
    [
        Fr::from_bytes(bytesn!(env, 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593efffec51)),
        Fr::from_bytes(bytesn!(env, 0x00000000000000000000000000000000000000000000000000000000000002d0)),
        // ... 6 more constants
    ]
}
```

### 2. Output Array Type
- **Decision**: Use `&mut Vec<Fr>` instead of `&mut [Fr]` for subrelation outputs
- **Reason**: User preference for Soroban Vec consistency; `vec![]` macro not available in no_std
- **Implementation**: Initialize with loop, use `.set()` for assignment
```rust
let mut out: Vec<Fr> = Vec::new(env);
for _ in 0..26u32 {
    out.push_back(Fr::zero(env));
}
// Later: out.set(index, value);
```

### 3. Wire Enum Indexing
- **Decision**: Make Wire enum `#[repr(u32)]` and cast with `w as u32`
- **Reason**: User wanted to remove redundant `Wire::index()` method
- **Implementation**:
```rust
#[derive(Copy, Clone, Debug)]
#[repr(u32)]
pub enum Wire {
    Qm = 0,
    Qc = 1,
    // ...
}

fn wire(vals: &Vec<Fr>, w: Wire) -> Fr {
    vals.get(w as u32).unwrap()
}
```

### 4. Negation Without Neg Trait
- **Decision**: Use `Fr::zero(env) - x` pattern
- **Reason**: Soroban Fr doesn't implement Neg trait
- **Implementation**:
```rust
let neg1 = Fr::zero(env) - Fr::from_u32(env, 1);
let neg2 = Fr::zero(env) - Fr::from_u32(env, 2);
let neg3 = Fr::zero(env) - Fr::from_u32(env, 3);
```

### 5. Limb Size Constant
- **User Correction**: `0x100000000000000000` is 2^72, not 2^68
- **Calculation**: 18 hex digits × 4 bits = 72 bits
- **Implementation**:
```rust
// limb_size = 2^72 (18 hex digits = 72 bits)
let limb_size = Fr::from_bytes(bytesn!(env, 0x0000000000000000000000000000000000000000000000100000000000000000));
```

### 6. Return Type for verify_sumcheck
- **Evolution**: User went through several iterations:
  1. First wanted `Result<(), ()>` - rejected
  2. Then wanted no return (panics with assert) - rejected
  3. Final: `Result<(), crate::verifier::VerifyError>` with `VerifyError::SumcheckFailed`
- **Reason**: Consistent error handling with rest of verifier

### 7. Alpha vs Evals Count Mismatch
- **User Question**: "is the alphas size different than evals?"
- **Answer**: Yes! 26 subrelations but only 25 alpha challenges
- **Explanation**: In Fiat-Shamir batching:
  - `batch = evals[0] + α₀·evals[1] + α₁·evals[2] + ... + α₂₄·evals[25]`
  - First term has implicit coefficient 1, so N-1 alphas needed for N values

## Soroban API Reference

### Fr (Scalar Field Element)
```rust
Fr::from_bytes(BytesN<32>) -> Self     // 32-byte big-endian
fr.to_bytes() -> BytesN<32>            // 32-byte big-endian
Fr::from_u32(env: &Env, u: u32) -> Self
Fr::zero(env: &Env), Fr::one(env: &Env)
fr.inv() -> Self
fr.pow(exp: u64) -> Self               // Exponentiation (e.g., s1.pow(5))
+, -, * (consume operands, need .clone() for reuse)
```

### bytesn! Macro
```rust
// Creates BytesN<32> from hex literal
bytesn!(env, 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593efffec51)

// Combined with Fr::from_bytes for constants:
Fr::from_bytes(bytesn!(env, 0x183227397098d014dc2822db40c0ac2e9419f4243cdcb848a1f0fac9f8000000))
```

### Vec<Fr> (Soroban Dynamic Array)
```rust
Vec::new(env: &Env) -> Vec<T>
vec.push_back(item)                    // Append
vec.get(index: u32) -> Option<T>       // Access by index (returns owned value)
vec.set(index: u32, value: T)          // Set at index
vec.len() -> u32
```

**Important**: `.get()` returns owned `T`, not reference. No need to clone the result.

## Files Modified

### 1. `sumcheck.rs` - Complete Rewrite

**Updated Imports:**
```rust
use soroban_sdk::{bytesn, Env, Vec};
use soroban_sdk::crypto::bn254::Fr;
use crate::{
    relations::accumulate_relation_evaluations,
    types::{Proof, Transcript, VerificationKey},
};
```

**Removed:**
- `lazy_static!` macro and BARY static
- `#[cfg(feature = "std")]` conditional blocks
- `OnceBox` for no_std BARY

**Key Functions Updated:**
```rust
fn get_bary(env: &Env) -> [Fr; 8] { ... }

fn check_round_sum(u: &Vec<Fr>, target: &Fr) -> bool {
    let sum = u.get(0).unwrap() + u.get(1).unwrap();
    sum == target.clone()
}

fn next_target(env: &Env, u: &Vec<Fr>, chi: Fr) -> Fr { ... }

fn update_pow(env: &Env, pow: Fr, gate_ch: Fr, chi: Fr) -> Fr {
    let one = Fr::one(env);
    pow * (one.clone() + chi * (gate_ch - one))
}

pub fn verify_sumcheck(
    env: &Env,
    proof: &Proof,
    tx: &Transcript,
    vk: &VerificationKey,
) -> Result<(), crate::verifier::VerifyError>
```

### 2. `relations.rs` - Complete Rewrite

**Updated Imports:**
```rust
use soroban_sdk::{bytesn, Env, Vec};
use soroban_sdk::crypto::bn254::Fr;
use crate::types::{RelationParameters, Wire};
```

**Constant Functions:**
```rust
fn neg_half(env: &Env) -> Fr {
    Fr::from_bytes(bytesn!(env, 0x183227397098d014dc2822db40c0ac2e9419f4243cdcb848a1f0fac9f8000000))
}

fn internal_matrix_diagonal(env: &Env) -> [Fr; 4] {
    [
        Fr::from_bytes(bytesn!(env, 0x10dc6e9c006ea38b04b1e03b4bd9490c0d03f98929ca1d7fb56821fd19d3b6e7)),
        Fr::from_bytes(bytesn!(env, 0x0c28145b6a44df3e0149b3d0a30b3bb599df9756d4dd9b84a86b38cfb45a740b)),
        Fr::from_bytes(bytesn!(env, 0x00544b8338791518b2c7645a50392798b21f75bb60e3596170067d00141cac15)),
        Fr::from_bytes(bytesn!(env, 0x222c01175718386f2e2e82eb122789e352e105a3b8fa852613bc534433ee428b)),
    ]
}
```

**All accumulate_* Function Signature Pattern:**
```rust
fn accumulate_arithmetic(env: &Env, vals: &Vec<Fr>, out: &mut Vec<Fr>, d: Fr)
fn accumulate_permutation(vals: &Vec<Fr>, rp: &RelationParameters, out: &mut Vec<Fr>, d: Fr)
fn accumulate_lookup(vals: &Vec<Fr>, rp: &RelationParameters, out: &mut Vec<Fr>, d: Fr)
fn accumulate_range(env: &Env, vals: &Vec<Fr>, out: &mut Vec<Fr>, d: Fr)
fn accumulate_elliptic(env: &Env, vals: &Vec<Fr>, out: &mut Vec<Fr>, d: Fr)
fn accumulate_aux(env: &Env, vals: &Vec<Fr>, rp: &RelationParameters, out: &mut Vec<Fr>, d: Fr)
fn accumulate_poseidon(env: &Env, vals: &Vec<Fr>, out: &mut Vec<Fr>, d: Fr)
```

**Note**: Not all functions need `env` - only those that create new Fr constants.

**batch_subrelations:**
```rust
fn batch_subrelations(evals: &Vec<Fr>, alphas: &Vec<Fr>) -> Fr {
    let mut acc = evals.get(0).unwrap();
    for i in 0..alphas.len() {
        acc = acc + evals.get(i + 1).unwrap() * alphas.get(i).unwrap();
    }
    acc
}
```

**Main Entry Point:**
```rust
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
```

### 3. `types.rs` - Wire Enum Update

```rust
#[derive(Copy, Clone, Debug)]
#[repr(u32)]
pub enum Wire {
    Qm = 0,
    Qc = 1,
    // ... all variants with explicit u32 values
}
// Removed: impl Wire { fn index(&self) -> usize }
```

### 4. `verifier.rs` - Call Site Update

```rust
// Before:
verify_sumcheck(&proof, &tx, &self.vk).map_err(VerifyError::SumcheckFailed)?;

// After:
verify_sumcheck(&self.env, &proof, &tx, &self.vk)?;
```

## Key Learnings

### 1. Vec.set() vs Array Indexing
- Soroban Vec uses `.set(index, value)` not `vec[index] = value`
- Index type is `u32`, not `usize`
- For loops with index: `out.set((6 + i) as u32, value)`

### 2. Vec.get() Returns Owned Value
- `.get(index)` returns `Option<T>`, not `Option<&T>`
- No need to clone the result: `vals.get(w as u32).unwrap()` gives owned Fr
- This is different from Rust std Vec which returns references

### 3. Clone Requirements
- Fr arithmetic operations consume operands
- Clone when value is used multiple times:
```rust
let d = pow_partial;
accumulate_arithmetic(env, vals, &mut out, d.clone());
accumulate_permutation(vals, rp, &mut out, d.clone());
// ... last use doesn't need clone
accumulate_poseidon(env, vals, &mut out, d);
```

### 4. Hex Constant Bit Counting
- Count hex digits and multiply by 4 to get bits
- `0x100000000000000000` = 18 hex digits = 72 bits = 2^72
- Always pad to 32 bytes (64 hex chars) for Fr constants

### 5. When Functions Need &Env
- Functions creating Fr constants (Fr::zero, Fr::one, Fr::from_u32, bytesn!)
- Functions calling other functions that need env
- Functions NOT needing env: those only doing arithmetic on passed-in Fr values

### 6. Sumcheck Protocol Understanding
- `check_round_sum` only checks first two elements because:
  - Univariate polynomial g(X) is degree ≤ d
  - Verifier checks g(0) + g(1) = target
  - This is the core sumcheck linear check

## Patterns Used

### Creating Fr Constants from Hex
```rust
Fr::from_bytes(bytesn!(env, 0x183227397098d014dc2822db40c0ac2e9419f4243cdcb848a1f0fac9f8000000))
```

### Negation Pattern
```rust
let neg_x = Fr::zero(env) - x;
```

### Initializing Vec with Zeros
```rust
let mut out: Vec<Fr> = Vec::new(env);
for _ in 0..26u32 {
    out.push_back(Fr::zero(env));
}
```

### Accessing Vec Elements
```rust
// Get (returns owned value)
let val = vec.get(index).unwrap();

// Set
vec.set(index, new_value);
```

### Wire Indexing
```rust
fn wire(vals: &Vec<Fr>, w: Wire) -> Fr {
    vals.get(w as u32).unwrap()
}
```

## Removed Code

- `lazy_static!` blocks for BARY constants
- `OnceBox` for no_std BARY alternative
- `#[cfg(feature = "std")]` conditional blocks
- `dump_subrelations` function (used `println!` and `hex::encode`)
- `Wire::index()` method (redundant with `#[repr(u32)]`)
- `.map_err(VerifyError::SumcheckFailed)` (verify_sumcheck now returns VerifyError directly)

## Remaining Work

Files still needing cleanup (for future tasks):
- `shplemini.rs` - Shplonk + Gemini verification
- `ec.rs` - EC operations (MSM, pairing)
- Any remaining files with arkworks dependencies

## Commands for Testing

```bash
# Check for compile errors
cd ultrahonk-rust-verifier && cargo check

# Build the contract
stellar contract build

# Run tests (with std features for json parsing)
cargo test --features "std"
```

## User Feedback Patterns

1. **Prefer Soroban types**: User wanted `Vec<Fr>` over fixed arrays when possible
2. **Remove redundancy**: User noticed Wire::index() was redundant with repr(u32)
3. **Ask for understanding**: User asked "why does this only look at the first two elements" - always explain protocol logic
4. **Iterative refinement**: User refined return type through several iterations before settling on final design
5. **Bit counting correction**: User caught 68 vs 72 bit error - always double-check hex calculations
