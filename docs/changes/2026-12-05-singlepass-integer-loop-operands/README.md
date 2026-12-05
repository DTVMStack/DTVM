# Reduce x64 Singlepass integer loop work

- **Status**: Implemented
- **Date**: 2026-12-05
- **Tier**: Full

## Overview

Keep one integer loop-carried local in a callee-saved register when linear memory uses hardware bounds checks. Fold adjacent full-width integer loads into additions and reuse a `local.tee` result when the same local immediately supplies a load address.

## Motivation

In PolyBench integer loops, Singlepass reloads loop counters and emits separate instructions to load an operand and add it. A preserved register and x86 memory-operand addition remove part of this work.

## Compatibility

The loader selects register homes by loop depth, access count and local index. Singlepass saves and restores the selected register per function. With hardware bounds checks, `memory.size` reads the instance and `memory.grow` leaves the register available for locals. Software bounds checks use the cached size register.

Adjacent load fusions use the ordinary load address and bounds check. Multipass uses the existing bytecode visitor instantiation and dMIR pipeline. See the [compiler specification](../../modules/compiler/spec.md#singlepass-integer-loop-operands).

## Verification

- [x] Hardware and software bounds checks, including memory growth across calls
- [x] WAPM and PolyBench performance against main and Wasmtime
- [x] Normalized dMIR fingerprints across eager and Lazy Multipass
