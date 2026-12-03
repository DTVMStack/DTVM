# Change: Lower Wasm selects without branches and index long FastRA loops

- **Status**: Proposed
- **Date**: 2026-12-03
- **Tier**: Full

## Overview

Use conditional moves for fused integer comparison and select in x64
Singlepass. Preserve the original choice of values and operand evaluation
order.

Index the original instructions of a long self-loop block while FastRA
allocates it. Use the index for its repeated relative-order queries.
Instructions introduced during allocation can use the existing list walk.

## Motivation

Unpredictable comparisons can make a fused select on the x64 Singlepass
path spend much of its execution time recovering from branch mispredictions.
FastRA scans from the beginning of a self-loop for each dominance query.
In a long basic block with many definitions and uses these walks compound
and can dominate first-call compilation.

## Impact

The [Singlepass backend](../../modules/singlepass/spec.md) reuses its integer
conditional move machinery. The [compiler](../../modules/compiler/spec.md)
uses an instruction-order index only during allocation of long self-loops.
Public APIs, guest bytecode, and dMIR passes are unchanged.

## Verification

- [x] Measure the two effects independently against the same baseline
- [x] Compare the combined release with main and the Wasmtime baselines
- [x] Verify live select operands, operand order, and trap behavior
- [x] Compare dMIR and machine code for the FastRA change
- [x] Run release, software-bounds, and DWasm checks
- [x] Run the EVM JIT frontend and differential checks
