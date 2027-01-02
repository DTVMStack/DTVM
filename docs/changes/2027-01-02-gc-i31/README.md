# Change: Core GC stack-only i31 references

- **Status**: Implemented
- **Date**: 2027-01-02
- **Tier**: Full

## Overview and motivation

Make a bounded step toward Wasmtime v52.0.1 GC behavior without introducing
a heap or exposing references through the host ABI. Support only ref.i31,
i31.get_s and i31.get_u on non-null operand-stack values.

## Impact and compatibility

Common defines the validation type and CommunityDefault feature. Action
validates the GC prefix, interprets it and lowers it to existing integer
shifts for JITs. Utils scans the prefix and runtime keys precompiled images
by feature (bit 12). Move the private i64.ne/br_if fusion to 0x19 to free 0xfb.
Wasm 1.0 and dWasm reject the prefix. No new value type encodings, locals,
signatures, globals, constant expressions, tables, nulls, casts, structs,
arrays, heap allocation or collection. Other GC subopcodes remain invalid.

## Implementation plan

- [x] Gate and validate a distinct one-cell stack type.
- [x] Decode u32 subopcodes in scanners, interpreter and JIT visitor.
- [x] Exercise the upstream get_s/get_u vectors and negative validation cases.

## Verification and risks

The [upstream GC i31 cases](https://github.com/WebAssembly/spec/blob/7296ef2a49f97948933a429d754ef3beb4a132ac/test/core/gc/i31.wast)
are transcribed into WasmGcI31.UpstreamGetSignedAndUnsigned: all eight
input patterns for each getter, using the original binary instruction
sequence. The full file needs unsupported features and is not a passing
suite. Run `wasmBoundaryGlobalTests --gtest_filter=WasmGcI31.*` and
`ctest -R precompiledWasm` in a spec-test build with SinglePass.

A collision with prepared opcodes would change loop control flow; a loop
test exercises both the relocated fusion and padded GC subopcodes. The
precompiled test varies only GcI31 on an otherwise identical module.
