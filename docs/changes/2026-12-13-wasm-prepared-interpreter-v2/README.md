# Change Proposal: Wasm Prepared Interpreter v2 (Register-Pinned Dispatch & Superinstructions)

- **Status**: Completed
- **Tier**: Light
- **Date**: 2026-12-13
- **Module**: [`docs/modules/action/spec.md`](../../modules/action/spec.md)

## Summary

Accelerate DTVM's Wasm prepared interpreter (`src/action/interpreter.{h,cpp}`, `src/action/interp_opcode.def`, `src/action/function_loader.{h,cpp}`) by eliminating register spills and redundant per-opcode checks in the threaded dispatch loop, caching `BLOCK`/`IF` targets in a direct-mapped L1 table, inlining hot bytecode call/return frame transitions, and expanding same-size in-place superinstructions (`0xd1..0xff`) with pre-decoded multi-byte constants and fused loop latches.

## Motivation

Inspecting Release x86-64 codegen of `BaseInterpreterImpl::interpret()` revealed three primary bottlenecks:
1. Hot loop pointers (`Ip`, `ValStackPtr`, `LocalPtr`, `ControlStackPtr`, `Frame`, `IpEnd`) were passed by non-const reference to out-of-line call/frame helpers, forcing GCC to spill all of them to stack slots on every opcode dispatch.
2. `ZEN_ASSERT` is active in `NDEBUG` builds, emitting 3 redundant `Frame` bounds checks per binary operation on already-validated Wasm bytecode, and `BREAK` checked `Ip >= IpEnd` on every instruction despite validated functions ending in `END`.
3. Same-size bytecode preparation (`#681`) only fused 4 `i32` patterns, leaving `i64`/`f64` loops, multi-byte LEB128 constants, compare+branch pairs, and counted loop latches unfused and leaving `BLOCK`/`IF` hitting `std::unordered_map` on every iteration.

## Design

- **Register-pinned dispatch & cold outlining (`src/action/interpreter.{h,cpp}`)**:
  - Pack hot state into a local `InterpState` struct only across `CALL`/`CALL_INDIRECT`/`BR_TABLE`, return by-value `{Ip, Val}` structs from slow LEB/memarg decoders, and keep the dispatch opcode local to `BREAK` (logging `Ip[-1]` on invalid opcodes), keeping `Ip`, `ValStackPtr`, `LocalPtr`, `ControlStackPtr`, `Frame`, `OpcodeOffsets`, and `Invalid` in registers.
  - Gate redundant validated stack/local/control invariants in `InterpFrame` to Debug builds (`interpAssert`), remove redundant `Ip >= IpEnd` check in threaded `BREAK`, use `std::memcpy` for strict-aliasing-safe 64-bit stack accesses, outline cold traps (`throwTrap`) and `binaryOpMathSlow`/`binaryOpCount`/`truncate`/`handleCallIndirect`/`handleBrTable`/`handleMemoryGrow`, and use compiler bit-count builtins (`__builtin_clz/ctz/popcount`).
  - Cache `Memory->MemBase` alongside `LinearMemSize` (refreshed on `MEMORY_GROW` and native host calls), add a 256-entry direct-mapped `FastBlockCache` fronting `BlockAddrCache`, optimize `blockPop`/return-value copies for 0/1/2 cells, and inline hot bytecode frame allocation/teardown.
- **Expanded same-size superinstructions (`src/action/interp_opcode.def`, `src/action/function_loader.{h,cpp}`)**:
  - Replace ad-hoc 2-byte patching with a 4-token basic-block sliding window (`InterpWindow`) that strictly resets on control flow and unreachable/polymorphic regions (`StackPolymorphic`), rolling back superseded patches via `PatchStart` so original Wasm bytes remain pristine if unfused.
  - Add private opcodes `0xd1..0xff` covering local copy/const-set, pre-decoded multi-byte `i32`/`i64` constants (`I32_CONST_RAW2/3/4`, `I64_CONST_RAW8/N`), fused `i32`/`i64` arithmetic+set/tee/load, two-step IEEE-754 `F64_MUL_ADD`/`F64_MUL_SUB`/`F64_MUL_ADD_SET_LOCAL64`/`F64_MUL_ADD_STORE`/`TEE_LOCAL64_STORE64`, `cmp + br_if`, direct loop backedges (`BR_LOOP0`, `BR_IF_LOOP0`, `I32_CONST_NE_BR_LOOPN`), and full loop latches (`LOCAL_ADD_IMM8_TEE_NE_CONST_BR_LOOP`, `LOCAL_ADD_IMM8_TEE_BR_LOOP`).
  - Gate preparation strictly to `LOOP` bodies (plus `<=64B` functions containing both `LOOP` and `CALL`) with a compile-time 256-bit `isInterpFusionOpcode` bitset to preserve WAPM cold-start load speed.

## Verification

- Release (`ZEN_ENABLE_CHECKED_ARITHMETIC=ON`): `specUnitTests` across `interpreter`, `singlepass`, and `multipass` modes (including extended `tests/wast/spec_extra/interpreter_prepared_locals.wast`), plus full `ctest`.
- Debug dWasm (`ZEN_ENABLE_DWASM=ON`, `CPU_EXCEPTION=ON` and `CPU_EXCEPTION=OFF`): full interpreter spec and dWasm conformance suites (`interpAssert` active).
- Non-threaded switch dispatch (`ZEN_ENABLE_DEBUG_INTERP=ON`) build check.
- 12-round interleaved ABBA benchmarks (`taskset -c 0`, exact stdout SHA-256 `match=True`): 3.26x compute geomean (`wide_compare` 3.95x, `fib_iter_unrolled` 3.57x, `fib_iter` 3.43x, `fib_recursive` 2.35x), 2.73x PolyBench geomean (`atax` 3.32x, `durbin` 2.80x, `bicg` 2.68x, `trisolv` 2.23x), 1.15x WAPM geomean (`figlet` 1.83x, `md5` 1.01x, `cowsay` 1.00x).
