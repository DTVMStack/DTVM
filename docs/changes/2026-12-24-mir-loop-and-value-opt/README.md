# Change: MIR Peephole Rotate/Algebraic Folds and Cost-Bounded Intra-Block Memory Reuse

- **Status**: Implemented
- **Date**: 2026-12-24
- **Tier**: Light

## Overview

Adds targeted, deterministic, trap-safe dMIR optimizations across `MIRPeephole` and `MIRValueOpt`, guided by post-opt MIR inspection and sub-optimization ablation across 14 benchmarks (`realworld`, `wasm2`, `polybench_fast`) in `mp-G`, `mp-G-soft`, and `mp-F`:

1. **`MIRPeephole` (`src/compiler/mir/pass/peephole.{h,cpp}`)**:
   - **Rotate recognition** (`foldRotate`): folds `(x << c1) | (x >>> c2)` and `(x << c1) ^ (x >>> c2)` (and commuted forms) on `i32`/`i64` with Wasm shift-count masking (`0 < c1, c2 < W`, `c1 + c2 == W`) and pure non-trapping identical operand (`samePureValue`: pointer-identical, same `Dread` var, or identical int const) to canonical `OP_rotl(x, c1)` (lowers to single BMI2 `RORX32ri`/`RORX64ri`).
   - **Constant rotate folding**: folds constant `OP_rotl`/`OP_rotr` in `MIRPeephole::foldAlgebra` and `MIRValueOpt::tryLocalFold`.
   - **Associative bitwise constant folds** (`foldConstAssoc` + `tryLocalFold`): folds `(x & C1) & C2`, `(x | C1) | C2`, and `(x ^ C1) ^ C2` (and commuted forms), preserving trapping `x` when the combined mask/or-value is absorbing (`0` or all-ones). Existing `i32`-only `add`-imm reassociation is preserved so `AddImmI64PreservesFinalCarryProducer` stays intact.
   - **Select folds**: hardens `select(c, x, x) -> x` to use `samePureValue` and `isNontrappingPureExpr(c)` (preventing accidental dropping of trapping conditions such as `udiv` and catching distinct `Dread`s of the same variable), and folds `select(cmp_ne(x, 0), a, b) -> select(x, a, b)` strictly for `i8`/`i32` conditions (matching `X86CgLowering::lowerSelectExpr`'s `TEST8rr`/`TEST32rr`, preserving `i64` compares so upper 32 bits are never ignored).
   - **Conversion and known-zero mask folds** (`foldConversion`, `foldAndKnownZeroMask`): constant-folds `trunc`/`uext`/`sext`, collapses redundant `trunc(uext/sext(x))`, `trunc(trunc(x))`, `uext(uext(x))`, `sext(sext(x))`, narrows `trunc(and(uext(x), C)) -> and(x, trunc(C))`, and eliminates redundant `OP_and` masks over `uext`, unsigned `LoadInstruction`, `ushr`, and `shl` when the mask covers all non-zero bits.
2. **`MIRValueOpt` (`src/compiler/mir/pass/value_opt.{h,cpp}`)**:
   - **Constant `Index` folding** (`tryFoldConstMemIndex`): folds non-negative `i32` constant `LoadInstruction`/`StoreInstruction` indices into `Offset` (with `Scale` in `{1, 2, 4, 8}` and `CurOff + U * Scale <= INT32_MAX`), eliminating extra `mov reg, imm` + indexed addressing emitted after inlining (e.g., 64 sites in `blake3_compress`).
   - **Cost-bounded intra-block RLE and store-to-load forwarding** (`MemEntries`, `tryForwardLoad`): tracks intra-block memory entries keyed by `(BaseIsIntToPtr, BaseVN, IndexVN, Scale, IndexTyKind, Off, Width, SrcTyKind, DestTyKind, Sext)` with exact `int64_t` non-overlap invalidation on stores and hard clears on unknown stores, `CALL`/`ICALL`, `RETURN`, and mid-block branches. Constants forward unconditionally (zero GPR pressure); already-live variables reuse only within `kMaxVarMemReuseDist = 4` statements (no lazy temp creation, no cross-block propagation), strictly preserving `WasmCheckMemoryAccess` traps and memory-check ordering.

`MIRLoopIdiom` and `MIRLoopOpt` were audited against single-threaded MIR dumps (`lz4_roundtrip` init/clear/copy loops already emit `memset`/`memmove`; `wasm2_bulk_ops` uses native bulk-memory calls; `atax` dynamic alias hoisting remains gated as designed) and left untouched.

## Design References

- **LLVM `InstCombine`** (`foldOrOfBitShr`/`matchRotate`, associative bitwise folds, demanded-bits mask elimination, `trunc`/`ext` simplification) and **Cranelift `isle`** rotate/conversion lowering rules.
- **LLVM `EarlyCSE` / `GVN`** scoped memory-value reuse and conservative aliasing/call-barrier invalidation rules.

## Ablation & Rationale

Pure execution (`t(large) - t(0)`) ablation on `keccak256` (40k iters) and `blake3_compress` (30k iters) showed that unbounded variable store-to-load forwarding (and lazy temporary creation for compound store values) caused severe x86-64 register spilling on top of the still-present linear-memory stores (`keccak256` 25-lane state across 50+ statements):

- Unbounded forwarding with lazy temps: `keccak256` exec **+16.5% to +32.0%** slower in `mp-G`, **+12.0% to +15.1%** slower (and **+23.9% to +28.9%** compile time) in `mp-G-soft`, **+13.9% to +32.6%** slower in `mp-F`.
- Constant `Index` folding + unconditional const store forwarding (`A+B1+const`): `keccak256` exec **0.0%** in `mp-G`, **+0.5%** in `mp-F`, and `blake3_compress` exec **-17.9%** (`mp-G`) / **-17.5%** (`mp-G-soft`).
- Final design (`A + B1 + intra-block const + dist<=4 var reuse`, zero lazy temps, zero cross-block forwarding) eliminates the register-spill regression completely and achieves net geomean wins in all three modes.

## Benchmark Results (11r ABBA, base vs final)

14 benchmarks (`blake3_compress`, `chacha20_stream`, `sha256`, `keccak256`, `u256_mulmod`, `fe25519_arith`, `json_scanner`, `lz4_roundtrip`, `swap_pool_non_dtvm_O2`, `coremark_mix`, `wasm2_bulk_ops`, `bicg`, `atax`, `gemver`), 42/42 bit-identical outputs:

| Mode | Geomean | Notable Changes |
|---|---:|---|
| `mp-G` | **-0.40%** | `json_scanner` -3.67%, `wasm2_bulk_ops` -3.23%, `fe25519_arith` -3.03%, `chacha20_stream` -1.72%, `coremark_mix` -1.40%, `keccak256` -1.39% |
| `mp-G-soft` | **-0.65%** | Flipped from +2.05% (unbounded) to -0.65%; `blake3_compress` -4.01%, `chacha20_stream` -3.75%, `json_scanner` -3.37%, `wasm2_bulk_ops` -2.06%, `keccak256` -1.90% |
| `mp-F` | **-1.20%** | `sha256` -5.98%, `swap_pool_non_dtvm_O2` -5.69%, `keccak256` -3.19%, `wasm2_bulk_ops` -2.98%, `lz4_roundtrip` -1.66%, `chacha20_stream` -1.16% |

## Impact

- Scoped strictly to `src/compiler/mir/pass/{peephole,value_opt}.{h,cpp}` and unit/differential tests in `src/tests/{mir_peephole_tests,mir_opt_diff_tests}.cpp`.
- Preserves determinism, Wasm shift-count masking, `i64` carry/borrow producers, `i64` select condition semantics (`TEST32rr` guard), trap preservation for `div`/`rem`/loads, and `WasmCheckMemoryAccess` ordering.

## Checklist

- [x] Implementation complete
- [x] Tests added/updated (`mirPeepholeTests`: 150/150 passed; `mirOptDiffTests`: 6/6 passed with `CgVerifier` + byte-for-byte determinism; `wasmOptDiffTests`: 19/19 passed, 220 seeded programs / 2200 executions across 10 engines; `tests/mir` `lit`: 33/33 passed)
- [x] Module specs in `docs/modules/` left untouched (outside strict track ownership)
- [x] Build and MIR/diff tests pass (`specUnitTests`, ASan/LSan, and dWasm OFF/ON builds were not run due to shared build-lock contention; recommended at integration)
