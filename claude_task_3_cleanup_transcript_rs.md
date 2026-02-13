# Task 3: Cleanup transcript.rs - Replace Arkworks with Soroban Types

## Goal
Refactor `transcript.rs` to use only Soroban SDK types, removing arkworks dependencies. Use Soroban keccak256 directly for hashing instead of the hash module.

**Scope:** Fix `generate_transcript` and all helper functions in `transcript.rs`. Also update the call site in `verifier.rs`.

## Key Decisions Made

### 1. G1 Serialization Format
- **Decision**: Keep 128-byte barretenberg (bb) format for Fiat-Shamir hashing
- **Reason**: Changing the serialization would change hash outputs and break the protocol
- **Implementation**: Use `eth_g1_to_bb_g1(&[u8; 64]) -> [u8; 128]` from `utils.rs` to convert from ETH format

### 2. Hashing Approach
- **Decision**: Use Soroban keccak256 directly via `env.crypto().keccak256()`
- **Reason**: User preference; simpler than maintaining the hash module abstraction
- **Implementation**: Pass `&Env` to all functions that need hashing

### 3. u64 → u32 Conversion
- **Decision**: Use u32 for size parameters (circuit_size, pis_total, offset)
- **Implementation**: `U256::from_u32(env, val).to_be_bytes()` for 32-byte BE encoding

## Soroban API Reference

### Fr (Scalar Field Element)
```rust
Fr::from_bytes(BytesN<32>) -> Self     // 32-byte big-endian
fr.to_bytes() -> BytesN<32>            // 32-byte big-endian
Fr::from_u32(env: &Env, u: u32) -> Self
Fr::zero(env: &Env), Fr::one(env: &Env)
fr.inv() -> Self
+, -, * (consume operands, need .clone() for reuse)
```

### Bn254G1Affine (Elliptic Curve Point)
```rust
g1.to_array() -> [u8; 64]   // 64-byte ETH format (x||y big-endian)
g1.to_bytes() -> BytesN<64>
```

### U256
```rust
U256::from_u32(env, val).to_be_bytes() -> Bytes  // 32 bytes
```

### Bytes (Dynamic Byte Buffer)
```rust
Bytes::new(env: &Env)                    // create empty
Bytes::from_slice(env: &Env, &[u8])      // create from slice
bytes.append(&other_bytes: &Bytes)       // append Bytes
bytes.extend_from_slice(&[u8])           // append slice
```

### BytesN<N> ↔ Bytes Conversion
```rust
let bytes: Bytes = bytesn.into();        // BytesN -> Bytes
let arr: [u8; N] = bytesn.to_array();    // BytesN -> fixed array
```

### Vec (Soroban Dynamic Array)
```rust
Vec::new(env: &Env) -> Vec<T>
vec.push_back(item)
vec.len() -> u32
for item in vec.iter() { ... }           // Iterator pattern
```

### Crypto
```rust
env.crypto().keccak256(&bytes: &Bytes) -> Hash<32>
// Hash<32> can be converted to BytesN<32> via .into()
```

## Files Modified

### 1. `transcript.rs` - Complete Rewrite

**Updated Imports:**
```rust
use soroban_sdk::{Bytes, BytesN, Env, U256, Vec};
use soroban_sdk::crypto::bn254::{Bn254G1Affine, Fr};
use crate::types::{Proof, RelationParameters, Transcript, CONST_PROOF_SIZE_LOG_N};
use crate::utils::eth_g1_to_bb_g1;
```

**`push_point` function:**
```rust
fn push_point(buf: &mut Bytes, pt: &Bn254G1Affine) {
    let eth_bytes = pt.to_array();  // [u8; 64] ETH format
    let bb_bytes = eth_g1_to_bb_g1(&eth_bytes);  // [u8; 128] bb format
    buf.extend_from_slice(&bb_bytes);
}
```

**`split` function:**
```rust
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
```

**`hash_to_fr` function:**
```rust
fn hash_to_fr(env: &Env, data: &Bytes) -> Fr {
    let hash = env.crypto().keccak256(data);
    Fr::from_bytes(hash.into())
}
```

**`u32_to_be_bytes` function:**
```rust
fn u32_to_be_bytes(env: &Env, val: u32) -> Bytes {
    U256::from_u32(env, val).to_be_bytes()
}
```

**All gen_* functions:** Added `env: &Env` as first parameter

**`generate_transcript` function:** Added `env: &Env` as first parameter, updated all internal calls

### 2. `verifier.rs` - Call Site Update

```rust
// Added &self.env as first argument and clone public_inputs
let mut tx = generate_transcript(
    &self.env,
    &proof,
    public_inputs.clone(),  // Clone because it's used later
    self.vk.circuit_size,
    pis_total,
    pub_offset,
);
```

## Key Learnings

### 1. Environment Threading
All Fr creation and hashing requires `&Env`. This must be passed through the entire call chain.

### 2. BytesN vs Bytes Conversion
- `BytesN<N>.into()` converts to `Bytes`
- `BytesN<N>.to_array()` converts to `[u8; N]`
- Use `.into()` when appending to Bytes buffer

### 3. Consistent API Usage
User preference: Use `append(&bytes)` consistently instead of mixing `append` and `extend_from_slice`. When appending BytesN to Bytes:
```rust
data.append(&fr.to_bytes().into());  // BytesN -> Bytes -> append
```

### 4. Vec Iteration
Soroban Vec supports `.iter()` method:
```rust
for item in vec.iter() { ... }  // Cleaner than index-based
```

### 5. Ownership with Clone
When a value is needed after being passed by value, clone it:
```rust
public_inputs.clone()  // Soroban Vec clone is cheap (reference-counted)
```

### 6. G1 Format Conversion
- Proof stores G1 in ETH format (64 bytes)
- For Fiat-Shamir hashing, convert to bb format (128 bytes) using `eth_g1_to_bb_g1`
- This maintains compatibility with the original protocol

## Patterns Used

### Creating Bytes Buffer from Fr
```rust
let data: Bytes = fr.to_bytes().into();
```

### Appending Fr to Bytes Buffer
```rust
data.append(&fr.to_bytes().into());
```

### Appending G1 to Bytes Buffer (128-byte bb format)
```rust
push_point(&mut data, &g1_point);
```

### Hashing and Splitting
```rust
let h = hash_to_fr(env, &data);
let (lo, hi) = split(env, h.clone());  // Clone if h is reused
```

## Removed Code

- `trace!` macros (debug statements using hex::encode, not available in Soroban)
- Comments referencing arkworks types
- `u64_to_be32` function (replaced with `u32_to_be_bytes`)

## Remaining Work

Files still needing cleanup (for future tasks):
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
