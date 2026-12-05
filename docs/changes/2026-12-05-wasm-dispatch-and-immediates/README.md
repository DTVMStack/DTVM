# Reduce Wasm dispatch and immediate decoding overhead

- **Status**: Implemented
- **Date**: 2026-12-05
- **Tier**: Full

## Overview

Use per-handler branch sites and a relative-offset table in the interpreter. Decode one-byte LEB128 operands inline and share the bounded slow path for longer encodings across Wasm bytecode visitors.

## Motivation

Original PolyBench interpreter profiles concentrate in the opcode loop and integer immediate decoder. A single switch branch must predict transitions between many opcode pairs. A handler-specific branch can learn the successors of that opcode.

## Compatibility

The interpreter keeps its existing handler bodies, evaluation stack, gas operations and trap paths. Instruction tracing and SGX use the switch. Immediate decoding retains the existing byte limits and signed values. See the [action module specification](../../modules/action/spec.md#core-concepts).

## Verification

- [x] Compare dispatch and decoder changes separately and together on original workloads.
- [x] Check Singlepass, eager Multipass and Lazy cold-start controls against main and Wasmtime.
- [x] Run Wasm Spec tests, checked arithmetic and dWASM validation.
- [x] Compare normalized dMIR stages across eager and Lazy modes.

On the Linux x86-64 Release build, four original PolyBench interpreter cases
ran in 34.6%–41.0% less time. The WAPM `figlet` interpreter case ran in 26.6%
less time. These are paired measurements against `f04d73c` from independent
processes. The JIT controls included Singlepass, eager Multipass and Lazy
Multipass. Two initial JIT regression signals did not reproduce on retest.

The safe decoder matched 263,172 baseline cases for values, consumed bytes and
error codes. The normalized dMIR probe matched 5,184 per-function stage pairs
across 294 processes, including eager and Lazy Multipass.
