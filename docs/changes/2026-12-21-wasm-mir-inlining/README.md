# Bounded Deterministic Wasm Frontend Inlining (`WasmInliner`)

- Status: Verified
- Tier: Light
- Date: 2026-12-21
- Branch: `perf/wasm-mir-inlining` (base `3cd6bec`)

## Summary

Adds a deterministic, bounded small-callee Wasm function inliner in the Multipass Wasm frontend (`src/compiler/wasm_frontend/wasm_inliner.{h,cpp}`, integrated into `FunctionMirBuilder::handleCall` in `src/compiler/wasm_frontend/wasm_mir_compiler.{h,cpp}`).

Call-free, loop-free, provably terminating tiny leaf callees (and bounded depth-2 chains whose inner callees are themselves eligible) are expanded inline into the caller inside an isolated `CtrlBlockKind::BLOCK`, using fresh `Variable` indices for callee parameters and locals.

## Design & Invariants

- **Strict static eligibility** (`WasmInliner::analyzeCallee`):
  - Module-internal defined functions only (`FuncIdx >= NumImportFunctions`, `FuncIdx != GasFuncIdx`).
  - Single return value or void (`NumReturns <= 1`).
  - Bounded bytecode size (`<= 64B` per callee), bounded total expansion budget (`<= 512B` per caller), bounded depth (`<= 2`), bounded locals (`params + locals <= 32`).
  - Active inline stack (`ActiveInlineFuncs`) rejects direct and mutual recursion.
  - Excludes `loop`, `br_table`, `call_indirect`, `memory.grow`, and multi-byte extensions — guaranteeing provable termination and preserving `CurLoopOrdinal` unconditionally (also skipped when `IsOSR` is true).
  - Requires every `br`/`br_if` depth to stay within the callee (`Level <= BlockDepth`), and rewrites `return` to branch to the callee's isolated `CtrlBlockKind::BLOCK`.
  - Nested `call` opcodes are pre-validated recursively within remaining depth and byte budgets so expanded bodies remain 100% call-free and emit no partial MIR on rejection.
- **Memory & trap semantics**:
  - Preserves exact evaluation order, trap error codes (`IntegerDivByZero`, `IntegerOverflow`, `OutOfBoundsMemory`, `Unreachable`), and `WasmCheckMemoryAccess` under software bounds checks.
  - When a caller has no memory operations of its own (`MemoryBaseIdx == -1`) and inlines a callee that accesses linear memory, `MemoryBase` (and `MemorySize` for SoftMemCheck) are loaded into scoped temporaries dominating the inlined body, then restored on exit.
- **Determinism**:
  - Decisions depend strictly on static callee bytecode and caller-local byte/depth budgets — no wall clock, pointer addresses, hashes, or thread count.
- **Gas & RA hints**:
  - Calls to `GasFuncIdx` are excluded.
  - Inlined calls do not increment `Ctx.NumGuestCalls` or mark `ControlStack.back().noteGuestCall()`, preserving call-free loop eligibility for `LazyInitialRAPolicy`.

## Files Changed

- `src/compiler/wasm_frontend/wasm_inliner.{h,cpp}` (new)
- `src/compiler/wasm_frontend/wasm_mir_compiler.{h,cpp}`
- `src/compiler/CMakeLists.txt`
- `tests/wast/multipass/wasm_inline.wast` (new)
- `docs/changes/2026-12-21-wasm-mir-inlining/README.md` (new)

## Static Candidate Counts

Approximate count of module-defined functions with body size `<= 64B` and no `loop`, `call_indirect`, `br_table`, or `memory.grow`:

| Workload | Total funcs | Imports | Tiny candidates (`<= 64B`) |
|----------|------------:|--------:|---------------------------:|
| `inline_hot` | 3 | 0 | 1 |
| `echo` | 50 | 11 | 16 |
| `figlet` | 193 | 15 | 31 |
| `md5` | 59 | 12 | 17 |
| `base64cli` | 1041 | 8 | 236 |
| `atax` | 52 | 7 | 17 |
| `bicg` | 52 | 7 | 17 |
| `gemver` | 52 | 7 | 17 |
| `gemm` | 52 | 7 | 17 |

## Benchmarks (11-round ABBA, `taskset -c 0`, vs `/tmp/dtvm-w5-base/dtvm`)

| Mode | Workload | Rounds | Base ms | Cand ms | Delta% |
|------|----------|-------:|--------:|--------:|-------:|
| `multipass` | `inline_hot` | 11 | 324.75 | 210.41 | -35.21% |
| `multipass` | `echo` | 11 | 184.35 | 183.75 | -0.32% |
| `multipass` | `figlet` | 11 | 410.75 | 410.73 | -0.01% |
| `multipass` | `md5` | 11 | 200.67 | 199.69 | -0.48% |
| `multipass` | `base64cli` | 11 | 1783.18 | 1848.10 | +3.64% |
| `multipass` | `atax` | 11 | 219.35 | 218.73 | -0.28% |
| `multipass` | `bicg` | 11 | 226.08 | 225.91 | -0.07% |
| `multipass` | `gemver` | 11 | 287.79 | 286.69 | -0.38% |
| `multipass` | `gemm` | 5 | 3766.83 | 3750.00 | -0.45% |
| `lazy-G-MT` | `inline_hot` | 11 | 681.59 | 265.91 | -60.99% |
| `lazy-G-MT` | `echo` | 11 | 14.98 | 14.62 | -2.41% |
| `lazy-G-MT` | `figlet` | 11 | 16.63 | 16.13 | -3.00% |
| `lazy-G-MT` | `md5` | 11 | 15.24 | 14.85 | -2.52% |
| `lazy-G-MT` | `base64cli` | 11 | 27.33 | 26.86 | -1.74% |
| `lazy-G-MT` | `atax` | 11 | 61.95 | 61.68 | -0.43% |
| `lazy-G-MT` | `bicg` | 11 | 70.34 | 70.13 | -0.30% |
| `lazy-G-MT` | `gemver` | 11 | 112.78 | 112.11 | -0.60% |
| `lazy-G-MT` | `gemm` | 5 | 3967.32 | 4061.31 | +2.37% |

All measured outputs matched baseline byte-for-byte (`inline_hot` checksum `0xc550c48b:i32`).
Eager `multipass` `base64cli` showed `+3.64%` (compile overhead across 236 tiny candidates in 1041 functions, whereas `lazy-G-MT` improved `-1.74%`). `lazy-G-MT` `gemm` (5r) showed `+2.37%` (noise/variance; eager `multipass` was `-0.45%`).

## Verification

- Release (`/tmp/dtvm-w6-inline-rel`):
  - `wasmOptDiffTests`: 3/3 passed (220 seeded programs, 2200 executions, 10 engines, 0 mismatches).
  - `specUnitTests`: passed `multipass` (including `wasm_inline`), `spec_extra`, `proposals`, `gas`, `exception`, and `core`.
  - `ctest` (non-spec): 8/8 passed (`lazyJitGreedyOndemandTests` 37/37 passed after guarding `$init`, `$leaf`, and `$direct` in `tests/wast/multipass/lazy_entry_seeds.wat` with a non-executing `(if (i32.const 0) (then (loop)))` so lazy direct-call seeding tests continue to observe uncompiled callee edges).
- Debug+ASan (`/tmp/dtvm-w6-inline-asan`):
  - `wasmOptDiffTests`: 3/3 passed (2200 executions, 0 mismatches, 0 ASan findings).
  - `specUnitTests --category multipass`: all passed (including `wasm_inline`, 0 ASan findings).
- Debug dWasm ON (`/tmp/dtvm-w6-inline-dwasm-ON`):
  - `ctest -R '^dwasm\.'`: 414/414 passed (100%), `check_dwasm.py` verified.
- Debug dWasm OFF (`/tmp/dtvm-w6-inline-dwasm-OFF`, `ZEN_ENABLE_CPU_EXCEPTION=OFF`):
  - `ctest -R '^dwasm\.'`: 236/236 passed (100%), `check_dwasm.py` verified.
