# Change: Native MultiPass reference values and tables

- **Status**: Proposed
- **Date**: 2027-01-03
- **Tier**: Full

## Overview

Compile the validated reference-types subset in eager and lazy MultiPass.

## Motivation

The interpreter fallback hides missing lowering. A fixed inline table base
cannot represent nonzero tables or storage relocated by growth.

## Impact

### Affected Modules

Action visitor, compiler Wasm frontend, runtime dispatch, native entry and tests.

### Affected Contracts

Keep Wasm operand types while passing 32-bit handles through the integer ABI.
Use the interpreter's null and table encodings. Read size and elements from
the selected instance table at each access, including indirect calls.

### Compatibility

No feature default, validation rule or artifact ABI changes.

## Implementation Plan

1. Decode reference and table instructions and lower checked accesses.
2. Enable MultiPass dispatch, preserving strict profiles and cache exclusions.
3. Test native entry, mutation, relocation, bounds and signature traps.

## Compatibility Notes

Reference modules remain unsupported for precompile and artifact loading.
MVP modules retain inline table addressing. SinglePass is independent.

## Risks

Do not defer mutable reads across calls or cache pointers across growth.
Keep the numeric-only inliner out of reference modules.
