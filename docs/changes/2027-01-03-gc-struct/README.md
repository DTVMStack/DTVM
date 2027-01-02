# Change: Stack-allocated immutable Wasm GC structs

- **Status**: Implemented
- **Date**: 2027-01-03
- **Tier**: Full

## Motivation and scope

Run Wasmtime's one-field i32 struct construction and projection pattern in
community mode. No mutation, identity tests, nulls, recursion or escaping
references. This is not a general GC heap.

## Impact and implementation plan

1. Gate the shape and instructions in common, runtime and CLI. Preserve
   type indices but exclude structs from function signature canonicalization.
2. Validate a distinct stack type in action. All accepted shapes are
   structurally equivalent. Reuse the initializer cell as the whole object
   and consume the immediates in interpreter, JIT traversal and block scans.
3. Compare the original probe against Wasmtime v52 and test malformed
   modules, engine parity, Wasm 1.0 and dWasm restrictions.

## Risks

The representation is sound only while identity is unobservable and the
value cannot escape. Reject reference storage and untyped select. Keep
precompiled artifacts with different feature settings incompatible.
