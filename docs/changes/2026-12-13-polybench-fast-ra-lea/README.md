# Multipass FastRA Global Register Pinning, Loop-Aware Spill Weights, and x86 Three-Address LEA Lowering

- **Status**: Implemented
- **Date**: 2026-12-13
- **Tier**: Light
- **Module Spec**: [docs/modules/compiler/spec.md](../../modules/compiler/spec.md)

## Motivation

Profiling PolyBench/C (`gemm`, `syrk`, `jacobi-2d`, `atax`, `bicg`, `durbin`, `gemver`, `gesummv`, `jacobi_1d`, `mvt`, `trisolv`) and compute kernels (`fib_iter`, `wide_compare`) in DTVM Multipass identified three high-leverage steady-state bottlenecks:

1. **FastRA cross-block spill/reload overhead**: `FastRA` spilled and reloaded every `MayLiveAcrossBlocks` virtual register at basic-block boundaries, including loop-carried induction variables, linear-memory base pointers, and dead single-block `local.tee` address temporaries reused across separate loops. This affected both `-m multipass --disable-multipass-greedyra` and large libc formatting functions (`vfprintf`/`fmt_fp`) compiled via FastRA under `--enable-multipass-lazy`.
2. **Flat Greedy RA loop frequencies and spill weights**: `CgBlockFrequencyInfo` constructed `CgBranchProbabilityInfo` without `CgLoopInfo`, leaving every loop backedge at 50/50 probability, while `CgVirtRegAuxInfo::isRematerializable` unconditionally returned `true` for non-PHI intervals (halving their spill weights).
3. **Two-address `i32.add` copy overhead**: Non-self-assigning `i32.add(a, b)` and scaled `i32.add(base, i32.shl(idx, 1|2|3))` emitted two-address `MOV + ADD` / `SHL + ADD` sequences instead of wrap32-exact two-component/scaled `LEA64_32r`.

## Summary of Changes

1. **FastRA dead-liveout pruning, loop-gated global pinning, and O(N) coalescing (`src/compiler/cgir/pass/fast_ra.cpp`)**:
   - Intersects `MayLiveAcrossBlocks` with `ReadBeforeDefInSomeBB` in the existing linear pre-scan so temporaries always defined before use in every block are never spilled.
   - For functions containing at least one loop backedge (`HasAnyLoop`), deterministically pins up to 5 hot cross-block 32/64-bit virtual registers into free, non-clobbered callee-saved registers (preferring non-`disp8=0` base encodings) plus up to 8 unused caller-saved GPR/XMM registers in call-free functions (preserving >5 unpinned registers per class). Loop-free functions skip pinning entirely.
   - Before reverse allocation of each block, an O(N) position-indexed pass folds single-block `COPY` and `SUBREG_TO_REG` chains reading pinned registers, 3-instruction 2-address self-updates, and non-tied single-def writes into root pinned registers.
2. **Loop-aware `CgBranchProbabilityInfo` and `isRematerializable` (`src/compiler/cgir/pass/cg_branch_probability_info.{h,cpp}`, `cg_block_frequency_info.cpp`, `calc_spill_weights.cpp`)**:
   - Passes `CgLoopInfo` into `CgBranchProbabilityInfo` for standard LLVM static loop branch probabilities (124/128 stay vs 4/128 exit on 2-successor loop exiting blocks).
   - Restores `LLVMWorkaround::isTriviallyReMaterializable` in `CgVirtRegAuxInfo::isRematerializable`.
3. **Wrap32-safe two-component and scaled `LEA64_32r` lowering (`src/compiler/target/x86/x86lowering.cpp`)**:
   - Lowers non-self-assigning `i32.add(a, b)`, `i32.add(base, shl(idx, 1|2|3))`, and `add/sub(shl(idx, 1|2|3), disp32)` via wrap32-safe `LEA64_32r` while avoiding 3-component `[base + idx + disp]` slow LEAs on Intel Haswell/Skylake and preserving 2-address `ADD32rr` for self-assigning `x = x + y` and `i64` carry semantics.

## Negative Results Reverted During Hillclimbing

- **Indexed VEX/SSE scalar load folding (`X86CgPeephole` + `X86CgLoopOpt`)**: Regressed `jacobi-2d` (-4.9%) and `gemm` (+6.0% -> +3.1%) on Haswell due to indexed-addressing VEX unlamination and load serialization with FP chains; reverted.
- **4x MIR counted inner-loop unrolling**: Regressed `gemm` (+7.6% -> +4.2%) by exceeding Haswell's 28-uop Loop Stream Detector (LSD) window and added compile time on short PolyBench kernels; reverted.

## Verification

- Regression test: `tests/wast/multipass/polybench_fast_ra_lea.wast` (passes across interpreter, singlepass, and all multipass modes).
- Release non-spec CTests (6/6), full `specUnitTests`, and Debug dWasm CI matrix (`CPU_EXCEPTION=ON` 392/392 + `check_dwasm.py` 386/386, `CPU_EXCEPTION=OFF` 226/226 + `check_dwasm.py` 220/220).
- Determinism preserved: deterministic vreg tie-breaking, zero non-deterministic state, exact wrap32 and IEEE-754 semantics.
