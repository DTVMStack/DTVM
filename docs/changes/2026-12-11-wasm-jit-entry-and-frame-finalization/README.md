# Reduce Wasm JIT entry and stack-frame overhead

- **Status**: Implemented
- **Date**: 2026-12-11
- **Tier**: Full

## Overview

Skip the signal-mask snapshot on Linux JIT entries when the module has no
native function imports and the tracing hook is disabled. A trap restores
the pre-delivery mask recorded by the kernel. Other configurations take an
entry snapshot, including virtual-stack builds.

Resolve x86 frame indices in basic-block order. Remove call-frame pseudos
during the sizing scan, and rewrite frame operands in place once the frame
layout is fixed. The change runs after register allocation.

## Verification

- [x] Compare repeated entry and original cold WAPM and PolyBench workloads.
- [x] Verify signal masks after repeated traps, with and without native imports.
- [x] Compare dMIR and sampled native code against the baseline.
- [x] Run Release CTest and the Wasm Spec suite across the execution modes.

Against main `5932092`, 100,000 calls to the C Fibonacci export in
Singlepass take 19.2 ms, down from 32.6 ms. The separate host-import
and trap checks pass, along with 5,184 normalized dMIR comparisons.
