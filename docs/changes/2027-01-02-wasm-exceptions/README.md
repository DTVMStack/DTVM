# Change: Core Wasm exceptions in the interpreter

- **Status**: Implemented
- **Date**: 2027-01-02
- **Tier**: Full

## Overview and motivation

Run structured Wasm error paths without confusing exceptions with VM traps.
Target Wasmtime v52.0.1's modern exceptions proposal, not legacy try/delegate.

## Impact and compatibility

Common and runtime expose the community Exceptions flag (precompiled bit 14).
Action validates local tags and interprets throw and try_table. CLI provides
--disable-exceptions. Strict, Wasm 1.0 and dWasm builds retain rejection.
Native modes reject EH at load time. Existing community images must be rebuilt.

## Implementation plan

- [x] Gate tag sections and instructions and validate branch signatures.
- [x] Search active handlers in order, unwinding only Wasm frames.
- [x] Compare with the pinned testsuite and test exclusions and profile gates.

## Risks

Restrict unwinding to the current interpreter invocation. Reuse validated
branch cell counts and overlapping copies; never catch host or VM failures.

## Verification

With `ZEN_ENABLE_SPEC_TEST=ON`, CTest's `wasmExceptions` uses inline binaries
without requiring proposal-aware WABT. For the differential run, put Wasmtime
52.0.1 and wasm-tools 1.245.1 on PATH and use a build with both JITs:

```sh
suite=$(mktemp -d)
rev=92a3d806c7d70f5b63f125e6155b8d76304509f1
for name in tag throw try_table; do
  curl -fsSL "https://raw.githubusercontent.com/WebAssembly/testsuite/$rev/$name.wast" -o "$suite/$name.wast"
done
python3 tests/wast/exceptions.py build/dtvm community singlepass multipass --testsuite "$suite"
```

The revision is the [Wasmtime v52.0.1 testsuite gitlink](https://github.com/bytecodealliance/wasmtime/tree/v52.0.1/tests).
The runner checks source hashes and executes 44 upstream assertions: all 12
from `throw.wast`, the local invalid-result case from `tag.wast`, and 31
from `try_table.wast` with unrelated declarations removed. It normalizes
two validator diagnostics to “type mismatch” for Wasmtime, not the inputs
or expected outcomes. A separate local stress case branches back to a loop
20,000 times across two calls.

Excluded: linking and imported/exported tags, recursive types, reference
payloads and exception references (including `throw_ref.wast`), tail calls,
and text parser assertions. These results do not imply complete proposal
coverage or native execution.

For a combined interpreter with tail calls enabled, append `--tail-calls`
to the differential command. This adds two upstream assertions for direct
and indirect tail calls inside a try, plus two local assertions for a wider
replacement frame. The replaced frame loses its handlers; a surviving
parent can still catch the payload. The standalone EH build does not
enable tail calls.
