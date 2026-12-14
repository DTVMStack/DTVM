# dWasm Exact Gas Loop Batching and Linear-Memory Range Proof

- **Status**: Implemented
- **Date**: 2026-12-13
- **Tier**: Light
- **Module Spec**: [docs/modules/compiler/spec.md](../../modules/compiler/spec.md)

## Motivation

In dWasm / gas-instrumented WebAssembly, every basic-block/loop iteration invokes `(call $__instrumented_use_gas (i64.const C))`, which `FunctionMirBuilder::handleGasCall` lowers to a per-iteration `load [Instance+GasOffset] -> cmp -> jb GasLimitExceeded -> sub -> store [Instance+GasOffset]` sequence. On x86-64, back-to-back store-to-load forwarding on `Instance::Gas` imposes a 5–6 cycle loop-carried dependency chain every iteration (and software-bounds-checked builds additionally run per-iteration `WasmCheckMemoryAccess` checks).

## Summary of Changes

1. **Header-only dMIR gas loop batching pass (`src/compiler/mir/pass/dwasm_gas_batch.h`)**:
   - Invoked deterministically at the end of `FunctionMirBuilder::compile()` (`src/compiler/wasm_frontend/wasm_mir_compiler.{h,cpp}`) strictly when `Mod.getGasFuncIdx() != -1u`, `Ctx.NumWasmLoops > 0`, and `Ctx.LoopTick == nullptr` (`ZEN_UNLIKELY` + `noinline` for zero overhead on non-gas modules).
   - Matches single-block bottom-tested (`@L -> @L / @Exit`) and two-block top-tested (`@H -> @B -> @H, @H -> @Exit`) counted loops containing one or more constant gas-charge triples summing to `PerIterGas > 0` without `uint64_t` overflow in `K * PerIterGas` (`K = 64`, selected via empirical ablation over `K ∈ {16, 32, 64, 128}`).
   - Enforces a fail-closed whitelist of strictly non-trapping opcodes (excluding `div`/`rem`, `wasm_fptosi`/`fptoui`, checked-overflow opcodes, calls, `memory.grow`, and indirect/non-affine memory addressing) and supports intra-block DAG sharing (`local.tee`) via block-scoped memoization.
   - Infers constant-stepped induction variables (`i32`/`i64`, positive/negative step, `<u`, `<=u`, `<s`, `<=s`, `>u`, `>=u`, `>s`, `>=s`, `!=`, and `i32.eqz` wrappers) and affine linear-memory addresses (`Scale * Entry(Var) + InvScale * Entry(InvVar) + Const` mod `2^32`, including `i64 -> i32` truncation and large `memarg.offset > INT32_MAX`).
   - Emits a batch dispatcher checking:
     1. Exact remaining trip count `>= K` (or `> K` for strict bottom-tested predicates) with zero wraparound,
     2. `Instance::Gas >=u K * PerIterGas`,
     3. Exact 64-bit unsigned range proof for every linear-memory access (`zext64(addr0) + (K-1)*stride + memarg_offset + access_size <= MemSize` for `stride >= 0`; `zext64(addr0) >= (K-1)*|stride|` and `zext64(addr0) + memarg_offset + access_size <= MemSize` for `stride < 0`).
   - On admission, deducts `K * PerIterGas` once on `Instance::Gas` (keeping `Gas` and `MemSize` dead across the hot inner loop to prevent register spills), computes `v_end = v + K * Step`, and enters `FastBodyBB` with zero per-iteration gas checks, zero per-iteration software `WasmCheckMemoryAccess` checks, pruned dead compiler-temp branch copies, and a 1-target `br_if` backedge enabling `X86CgLoopOpt` 32B branch-boundary alignment.
   - On any precondition failure (`Rem < K`, `Gas < K * C`, or OOB/wraparound imminent), branches directly to the unmodified original per-iteration scalar loop, preserving bit-exact return values, trap priority, remaining `Instance::Gas`, globals, and linear memory.

2. **Benchmarks and Verification Suites**:
   - `src/tests/dwasm_gas_batch_tests.cpp` (registered as `dwasmGasBatchTests` in `src/tests/CMakeLists.txt`): MIR transformation & strict rejection tests, `MVerifier` + `MIRPeephole` + `DeadMBasicBlockElim` checks, ST/MT dMIR determinism checks, >200,000 bounded exhaustive IV & memory range-proof model checks, and >12,900 real DTVM VM differential executions across 9 engine configs (Interpreter, Singlepass guarded/soft, Multipass Eager Greedy guarded/soft, Eager FastRA guarded/soft, Lazy MT guarded/soft) asserting 0 discrepancies in return value, error code, exact remaining gas, globals, and full 64 KiB linear memory.
   - `tests/wast/dwasm/loop_gas_batching.wast`: dWasm spec test covering bottom-tested, top-tested `i64`, mid-batch-2 `OutOfGas`, forward/backward overlapping memory, mid-batch-2 `OutOfBoundsMemory` & `uint32` wraparound, `div_s` trap priority, `u64` gas multiplication overflow, and post-trap recovery.
   - `benchmarks/dwasm/`: 5 gas-metered dWasm `.wat` benchmarks (`gas_hash_acc`, `gas_array_dot`, `gas_memcpy_fwd`, `gas_memcpy_bwd`, `gas_fib_iter`) and ABBA runner (`run_gas_bench.py`).

## Performance Summary (11-Round ABBA, `K = 64`, `taskset -c 0`, Release dWasm)

| Benchmark | Eager Greedy (Guarded) | Eager Greedy (Software) | Eager FastRA (Guarded) |
|---|---|---|---|
| `gas_hash_acc` | `49.65 -> 39.37 ms` (**-20.7%**, 1.26x) | `48.91 -> 38.80 ms` (**-20.7%**, 1.26x) | `69.72 -> 55.29 ms` (**-20.7%**, 1.26x) |
| `gas_array_dot` | `58.40 -> 35.36 ms` (**-39.5%**, 1.65x) | `77.38 -> 35.87 ms` (**-53.7%**, 2.16x) | `69.72 -> 44.48 ms` (**-36.2%**, 1.57x) |
| `gas_memcpy_fwd` | `38.64 -> 23.56 ms` (**-39.0%**, 1.64x) | `39.08 -> 24.24 ms` (**-38.0%**, 1.61x) | `65.15 -> 43.51 ms` (**-33.2%**, 1.50x) |
| `gas_memcpy_bwd` | `37.68 -> 23.75 ms` (**-37.0%**, 1.59x) | `40.63 -> 24.61 ms` (**-39.4%**, 1.65x) | `63.78 -> 35.46 ms` (**-44.4%**, 1.80x) |
| `gas_fib_iter` | `51.08 -> 29.49 ms` (**-42.3%**, 1.73x) | `51.34 -> 29.84 ms` (**-41.9%**, 1.72x) | `88.80 -> 35.32 ms` (**-60.2%**, 2.51x) |

Non-gas regression check (`ZEN_ENABLE_DWASM=OFF`, Eager Greedy vs `00fbc7d` baseline): `fib_iter_dev` -0.37%, `pi` +0.10%, `figlet` +0.66%, `md5` -0.86% (0% overhead when `GasFuncIdx == -1u`).

## Verification

- Release dWasm (`CPU_EXCEPTION=ON`): `dwasmGasBatchTests` 5/5 (12,906 differential VM executions, 0 discrepancies), `ctest -L dwasm` 393/393 + `.ci/check_dwasm.py ON` passed.
- Debug dWasm (`CPU_EXCEPTION=ON`, full `MVerifier`): full `ctest` 400/400 + `.ci/check_dwasm.py ON` passed.
- Debug + ASan dWasm (`CPU_EXCEPTION=OFF`, full `MVerifier` + ASan): full `ctest` 231/231 + `.ci/check_dwasm.py OFF` passed.
- Release non-dWasm (`ZEN_ENABLE_DWASM=OFF`): `dwasmGasBatchTests`, `mirPeepholeTests`, and `lazyJitGreedyOndemandTests` all passed; non-gas ABBA regression check passed.
