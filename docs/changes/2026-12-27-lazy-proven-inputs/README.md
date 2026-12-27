# Reuse proven inputs in Lazy JIT calls and loops

- **Status**: Implemented
- **Date**: 2026-12-27
- **Tier**: Full

## Motivation

Composed integer wrappers repeat masks and shifts. Small integer helpers
lose constant divisors across calls. Fixed-address loops reload the low
bits of a value that may still be in another register.

## Changes

- [x] Factor adjacent shifts and a shared masked XOR in bounded x64 Lazy
      Tier-0 wrappers. Keep the existing limits on symbolic evaluation.
- [x] Preserve immediate arguments on repeated reads. Prove division and
      remainder safe at the call site or keep the original call.
- [x] Extend x64 Multipass loop forwarding to narrow values in a second
      register and to one independent leading read. Keep the first loads
      in order and retain all stores, trap points and live exit values.
- [x] Cover signed overflow, divide by zero, masked calls, aliasing,
      register clobbers and loop exits in WAST and machine tests.

## Constraints and validation

Each decision uses function-local state and fixed work limits. No new
runtime counters, code publication paths, shared caches or dMIR changes.
The loop rule assumes ordinary unshared memory. Unknown store aliases,
partial overlaps and changes to address registers reject the rewrite.

Compare the interpreter, Singlepass, eager and Lazy Multipass under both
bounds modes. Repeat the OSR tests and run the dWasm matrix. Measure the
three rules separately and compare the combined build with main on
CoreMark, WAPM, PolyBench and long-list kernels.
