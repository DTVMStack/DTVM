# Change: Streamline x64 Singlepass floating-point operands

- **Status**: Implemented
- **Date**: 2026-11-30
- **Tier**: Light

## Overview

Pool up to eight scalar floating-point literals per function and reference
their exact bits through read-only operands. Additional distinct literals
use a full-width store to a temporary stack slot.

## Motivation

Singlepass currently materializes each floating-point literal on the host stack
at its Wasm instruction. Repeated stores in hot loops consume execution resources
and can delay a subsequent wider load of the same slot.

## Impact

The changes apply to x64 Singlepass. Immutable literals use first occurrence
order. Literal references fit in the existing compact operand representation.

## Checklist

- [x] Compare literal pooling and the adjacent-load candidate separately
- [x] Verify exact literal bits, operand order, memory traps and gas
- [x] Run Wasm and dMIR verification
- [x] Compare the paper cases with upstream and Wasmtime
