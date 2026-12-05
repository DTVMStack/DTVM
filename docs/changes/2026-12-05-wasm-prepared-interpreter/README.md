# Prepare common Wasm operations for interpreter execution

- **Status**: Implemented
- **Date**: 2026-12-05
- **Tier**: Full

## Overview

Use the existing loader validation to resolve short local indices to stack
cell offsets inside loops. Combine adjacent local reads with `i32.add` and
full-width loads. Decode ordinary memory operands together when their
alignment and offset fit in one byte.

## Compatibility

Apply internal opcodes to same-size execution copies only after validating
the entire function. Control-flow offsets and stack size requirements come
from validation of the Wasm input. The interpreter shares the copies
read-only across instances. JIT bytecode and dMIR use the validated Wasm
body. Instruction tracing and SGX use the ordinary opcode path.

Preparation is limited to bodies of at most 256 KiB and to 16 MiB of copies
per module. The limits are evaluated in module order and use byte sizes.

## Verification

- [x] Measure direct local reads, fusion and memory decoding separately.
- [x] Compare the Release build with main and Wasmtime on original PolyBench and WAPM workloads.
- [x] Cover normal and wide locals, signed constant adds, nested branches, and memory traps.
- [x] Verify Singlepass, eager Multipass and Lazy startup and dMIR stage fingerprints.

The Release interpreter cut process time by 41.4%–45.9% on the four original
PolyBench cases compared with main `66fc9f1`. Preparing every eligible
operation increased validation and startup time on short WAPM commands. The
final policy prepares operations inside loops and retains the steady execution
benefit.
