# Change: Keep integer inputs live in x64 arithmetic leaves

- **Status**: Implemented
- **Date**: 2026-12-25
- **Tier**: Light

## Overview

Reuse the bounded Tier-0 fixed-register check to identify incoming values
that can be discarded and arguments that can stay in registers. Share a
repeated XOR in the existing Singlepass bit-affine lowering and combine
copies of one input bit that differ only in their output position.

## Motivation

In a short arithmetic callback, saving every parameter and clearing every
local can cost more than computing the result. A folded prefix can also
reload and combine the same pair of inputs for several terms.

## Impact

The register optimization uses the same straight-line proof and hardware
stack probe as the fixed-register optimization. Keep the normal ABI, frame
size and stack slots. A read before the first write needs the entry value.
An untracked local retains its initialization. The prefix transformation
changes only x64 Singlepass emission, including Tier-0. Both optimizations
are disabled for dWasm. No changes to dMIR, OSR or shared compilation state.

## Checklist

- [x] Check temporary register ownership and local write semantics.
- [x] Test direct and indirect calls, mixed signatures, fallback paths,
      stack snapshots and broadcasts to bit 31.
- [x] Update the Singlepass module specification.
- [x] Build and run the core and extra suites with both memory check modes.
