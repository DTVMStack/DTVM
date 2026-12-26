# Shorten recurrent paths in x64 Lazy code

- **Status**: Implemented
- **Date**: 2026-12-25
- **Tier**: Light

## Motivation

A branch in a state machine may lead to a transition whose successor returns
to the branch. Copying both transitions inline can force the recurring path
to jump around the other copy. Scalar reductions can also spend substantial
time updating a counter that the body never reads.

## Plan

Measure each change after register allocation and then the combined build.
Keep the original memory access order and exit semantics. Reject fusion
when a later load can alias an earlier store or trap after it. Exercise
fallthrough, exceptional exits, register overlap and odd trip counts.
Compare CoreMark, WAPM and PolyBench with the merged baseline.

## Dependence checks

Searching for a key and reversing a list are not generally interchangeable.
A later key may be read through an alias of an earlier link. A trap in that
read must expose the original links. Keep the loops separate. Instead,
forward a loop-carried accumulator on a proven exact-address backedge.
A load in the next body may observe the previous store, so retain that
store even when the accumulator stays in its original register.

Only ordinary unshared Wasm memory is supported. The loader rejects
shared-memory flags. The forwarding rule is disabled in dWasm builds.
The other transformations preserve the sequence of memory accesses.
No runtime counters or shared compilation state are added. The cost is
extra native text for a second reduction body and possible longer jumps.
See the compiler specification for applicability and limits.

## Verification

The native lowering tests check an outlined transition beyond short jump
range, a flag-dependent destination, address-register aliases, a second
store, and odd-entry reduction encoding with low and extended registers.
The loop_traces Wasm fixture checks aliasing, committed stores on a later
trap, odd and even counts, and out-of-bounds accesses in each half of a pair.
The local Linux x64 run passed 165 compiler tests, 840 ordinary spec entries,
428 dWasm CTests and six additional dWasm runs of the new fixture.
