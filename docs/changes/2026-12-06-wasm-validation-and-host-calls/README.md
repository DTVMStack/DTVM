# Reduce Wasm validation and interpreter host-call overhead

- **Status**: Implemented
- **Date**: 2026-12-06
- **Tier**: Light

## Overview

Decode short LEB128 operands inline in the loader. Use the existing validating
decoder for longer encodings. Read branch and block result types directly from
the top of the validator's operand stack.

Reuse the argument and result vectors across interpreter host calls within
one Wasm invocation. The same host ABI receives the validated arguments.

## Verification

- [x] Compare validation phases, whole-process Wasm workloads and host calls.
- [x] Check normal, padded and malformed LEB128 values against the baseline.
- [x] Run the Wasm Spec suite and original contracts with the shared host mock.
- [x] Compare dMIR stage fingerprints across eager and Lazy compilation.

On Linux x86-64 Release, a two-million-call WASI workload fell from 183.8 ms
to 127.1 ms against main `67b7a8b`. The Lazy module-load phase for IRB fell
from 62.4 ms to 53.9 ms. All 5,178 compared dMIR stage fingerprints matched
across 294 compiler processes.
