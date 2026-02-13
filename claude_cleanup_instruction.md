this repo contains an implementation of an UltraHonk verifier. 

I want you help me clean it up. The main goal is to make it Soroban smart contract focused.
In the end, I want it to only depend on soroban_sdk, no other dependencies, in particular arkworks. There may be json dependency but **only** for testing.

This code base implements delicate cryptographic relations that are easy to break. So I want you to be
very careful when making changes
- do **not** make unvalidated assumptions, such as encoding format, size of buffer etc. anything unclear, ask!!!
- try **not** change any actual logic. assume the logic is correct/as-is, only do structure/surface/conversion types of cleanup. if you're unsure about any logic, ask!
- do **not** remove any assertion code or sanity checking code in your refactor path

The main task is to replace all cryptographic types (internally defined, wrapping over arkworks) with Soroban dependencies. Here are some mappings 

arkworks::Fr should be switched to soroban_sdk::crypto::bn254::Fr. 
arkworks::G1 should be switched to soroban_sdk::crypto::bn254::Bn254G1Affine. 

`soroban_sdk` is your source of truth. refer to the local copy in `../priv-soroban-sdk`.

plan as a whole. but make your changes incrementally (unless told explicitly).

## Task 1
You've already completed task 1. Read the detailed summary and learnings in [claude_task_1_cleanup_utils_rs.md](./claude_task_1_cleanup_utils_rs.md) before proceeding. 

## Task 2
You've already completed task 2. Read the detailed summary and learnings in [claude_task_2_cleanup_verifier_rs.md](./claude_task_2_cleanup_verifier_rs.md) before proceeding. 

## Task 3
You've already completed task 2. Read the detailed summary and learnings in [claude_task_3_cleanup_transcript_rs.md](./claude_task_3_cleanup_transcript_rs.md) before proceeding. 

## Task 4
You've already completed task 4. Read the detailed summary and learnings in [claude_task_4_cleanup_sumcheck_relations_rs.md](./claude_task_4_cleanup_sumcheck_relations_rs.md) before proceeding.

## Task 5
You've already completed task 5. Read the detailed summary and learnings in [claude_task_5_cleanup_shplemini_rs.md](./claude_task_5_cleanup_shplemini_rs.md) before proceeding.

## Task 6
I want you to help me fix the contract build. The contract is in lib.rs, and its test in in integration_tests.rs
First thing is to remove all invocation dependencies to old code. 

<!-- ## Task 7
Now help me fix all the json paths. Reinclude the json feature, reenabled necessry previously unincluded/comemented out codeif they are nessary.
for this step the goal is to simply reenable and make it buildable, do not make logic changes or enhancements unless neccessary.
the goal at the end of this is to make ultrahonk-rust-verifier buildable and able to run verify_test -->
