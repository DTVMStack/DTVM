# Change: Core Wasm wide arithmetic

- **Status**: Implemented
- **Date**: 2027-01-02
- **Tier**: Full

## Overview and motivation

Match Wasmtime v52.0.1's default wide arithmetic support without changing
the native ABI. Values are pairs of i64 words, low word first.

## Impact and compatibility

The community feature profile enables the four instructions. Wasm 1.0 and
strict dWasm exclude them. The loader records use even in unreachable code;
the runtime must not compile, cache or install native code for such modules.

## Implementation plan

1. Validate the four FC instructions and their stack effects.
2. Execute in the interpreter, including whole-module fallback for JIT modes.
3. Exercise proposal, profile, execution control and artifact boundaries.

## Risks and exclusions

Unsigned arithmetic avoids signed overflow. Correctly skipping padded LEB
encodings matters in untaken branches. SinglePass and MultiPass lowering,
mixed native/interpreted functions within a module and precompiled wide
modules are out of scope. Ordinary modules retain their selected backend.

## Verification

The [upstream test](https://github.com/WebAssembly/testsuite/blob/92a3d806c7d70f5b63f125e6155b8d76304509f1/proposals/wide-arithmetic/wide-arithmetic.wast)
is the unmodified Apache-2.0 fixture from Wasmtime v52.0.1's testsuite
revision (99 returns including padded subopcodes, 8 validation failures).
WABT 1.0.27 cannot parse these opcodes. To include the fixture in the normal
spec runner, pass the path to wasm-tools (tested with 1.264.0). The scalar
profile and fuel test runs even without wasm-tools.

```sh
wasmtime wast tests/wast/wide-arithmetic/wide-arithmetic.wast
cmake -B build -DZEN_ENABLE_SPEC_TEST=ON -DZEN_ENABLE_SINGLEPASS_JIT=ON \
  -DZEN_ENABLE_MULTIPASS_JIT=ON -DZEN_WASM_TOOLS="$(command -v wasm-tools)"
cmake --build build --target specUnitTests
for mode in interpreter singlepass multipass; do
  build/specUnitTests -c proposals wide-arithmetic -m "$mode"
done
build/specUnitTests -c proposals wide-arithmetic -m multipass --enable-multipass-lazy
```
