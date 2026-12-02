# Change: Reduce Wasm JIT setup and scalar execution costs

- **Status**: Implemented
- **Date**: 2026-12-01
- **Tier**: Full

## Overview

Initialize only the ELF text section for Linux Lazy Wasm compilation in the
ordinary non-diagnostic configuration. Keep signed and unsigned Wasm
instruction semantics and the emitted ELF relocation format.

Extend the x64 Singlepass compact unsigned constant-division sequence to
positive `i64` literals that fit the existing immediate operand. Use the
ordinary division instruction when the reciprocal would need a correction.

Extend the existing float loop-local hint to `f32` recurrences. Preserve
the priority and ranking of the existing `f64` selection.

## Motivation

Independent Lazy WAPM measurements attribute a material part of foreground
compilation to rebuilding LLVM section metadata for each function. The
compiled objects contain text and relocation metadata. Singlepass also
performs repeated native division while formatting unsigned 64-bit values
and repeatedly transfers scalar `f32` recurrence state through the native
stack in Deriche.

## Impact

The [compiler](../../modules/compiler/spec.md) owns object-file metadata
for its Lazy Wasm streamer. The [action loader](../../modules/action/spec.md)
and [Singlepass compiler](../../modules/singlepass/spec.md) share the static
loop-local hint. The compilation choices do not depend on measured runtime
timing. Public APIs, mode flags, and encoded Wasm remain unchanged.

## Verification

- [x] Measure section setup and verify ELF objects, relocations and dMIR
  on the isolated Lazy implementation
- [x] Separate general-register homes, local operand folding, and floating
  loop-local homes with independent Singlepass probes
- [x] Compare the combined release with main and Wasmtime using matching inputs
- [x] Run Wasm spec, software-bounds, DWasm, and deterministic dMIR checks
