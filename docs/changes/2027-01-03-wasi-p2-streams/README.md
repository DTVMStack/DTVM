# Change: bounded Preview 2 stream writes

- **Status**: Implemented
- **Date**: 2027-01-03
- **Tier**: Light

## Motivation and scope

The finite [host](../../modules/host/spec.md) supports byte writes but
lacks both zero-fill methods and accepts oversized blocking writes. Support
the standard 0.2.0 stream calls without new ambient capabilities.

## Plan

1. Share quota and permit handling across byte and zero-fill writes.
2. Exercise typed stdio resources, bounds and drops in a standalone component.
3. Compare the same binary with Wasmtime and run strict feature controls.

## Reproduction

From `src/tests/components`, use wasm-tools 1.245.1 to reproduce the
checked-in component and Wasmtime 52.0.1 to check the command:

```sh
wasm-tools parse wasi-p2-streams.wat -o rebuilt.wasm
cmp rebuilt.wasm wasi-p2-streams.wasm
wasm-tools validate wasi-p2-streams.wasm
printf A | wasmtime wasi-p2-streams.wasm >out.bin 2>err.bin
od -An -tx1 out.bin  # 41 00 00
od -An -tx1 err.bin  # 00 00 00
wasmtime wasi-p2-streams.wasm </dev/null  # exit 1, no output
wasmtime --invoke 'padding(4096)' wasi-p2-streams.wasm | wc -c  # 4096 NULs + "0\n"
wasmtime --invoke 'padding(4097)' wasi-p2-streams.wasm  # trap
wasmtime --invoke 'oversize()' wasi-p2-streams.wasm  # trap
```

Run `wasmBoundaryGlobalTests --gtest_filter='*WasiComponent.*Stream*'`
in a non-dWasm spec-test build. The shared capture budget and enforcement
of single-use permits are DTVM policies, not assertions about host pipes.
