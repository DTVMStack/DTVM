# Wasm 2.0 Multi-Value Block Types (Phase 1)

- **Status**: Verified
- **Tier**: Full
- **Owner**: Wave 12 Track 4 (`w12-multivalue`)
- **Date**: 2026-12-24
- **Branch**: `feat/core-wasm2-multi-value-blocks` (base `6139e40`)

## Motivation & Scope

Implement **Phase 1** of the WebAssembly 2.0 Core Specification Multi-Value Proposal (W3C): typed `block`, `loop`, and `if` instructions using signed 33-bit LEB128 type indices (`blocktype ::= 0x40 | valtype | s33`, `s33 >= 0`), gated behind `common::WasmFeatures::MultiValue`.

- `DWasmStrict` and `Wasm1_0`: `MultiValue = false` (strictly rejects `s33` block types and multi-result type entries).
- `CommunityDefault`: `MultiValue = true`.
- **Deferred to Phase 2**: multi-return function signatures (`NumReturns > 1` on `IMPORT_FUNC`, `loadFunctionSection`, and `CALL_INDIRECT`) remain rejected with `ErrorCode::TooManyReturns` until cross-function multi-return calling convention support lands.

## Design References

- WebAssembly 2.0 Core Specification — Multi-Value Proposal (W3C): `blocktype ::= 0x40 | valtype | s33` with `s33 >= 0`, structured block parameter/result typing, balanced `if` without `else`, polymorphic stack checking, and `br_table` target compatibility.
- Wasmtime `wasmparser::WasmFeatures::MULTI_VALUE` and `BinaryReader::read_block_type`: strict feature gating and `s33` validation.
- Wasmtime `cranelift-wasm` / Winch: canonical block parameter/result slots and alias-safe parallel copies on branch merges.

## Summary of Changes

1. **Feature flag & type limits** (`src/common/wasm_features.h`, `src/common/defines.h`, `src/runtime/module.{h,cpp}`, `src/action/module_loader.cpp`):
   - Added `WasmFeatures::MultiValue` (`false` in `dwasmStrict()` / `wasm1_0()`, `true` in `communityDefault()`).
   - Kept `PresetMaxNumReturns = 1` for function signatures (`IMPORT_FUNC`, `loadFunctionSection`, `CALL_INDIRECT`) while adding `PresetMaxBlockReturns = PresetMaxNumParams` and `PresetMaxBlockReturnCells = PresetMaxNumParamCells` for type-section entries when `MultiValue` is enabled.
   - Widened `TypeEntry::NumReturns` / `NumReturnCells` to `uint16_t`, kept inline `WASMType ReturnTypes[2]` for `FunctionInstance` compatibility (`src/action/instantiator.cpp` unchanged), added `WASMType *ExtReturnTypes` for `NumReturns > 2` (freed in `Module::destroyTypeTable()`), and added `TypeEntry::getReturnTypes()`.
   - Recorded `NumParams` / `NumReturns` immediately after out-of-line allocation so `destroyTypeTable()` frees cleanly if loading throws mid-entry.
2. **Decoding & Validation** (`src/action/loader_common.h`, `src/action/function_loader.cpp`, `src/utils/wasm.cpp`):
   - Fixed `utils::skipBlockType` (removed `Ip--` bug, skips up to 5-byte `s33`) and wired it into `utils::skipCurrentBlock` and `FunctionLoader::checkSingleLoopCarriedCandidate`.
   - Added `readS33LEB` and `BlockTypeDesc` decoding in `LoaderCommon::readBlockType()` with single-byte MVP fast path, strict `s33` high-bit validation, rejection of negative `s33` (including non-minimal negative encodings such as `0xff 0x7f` and `0xc0 0x7f`), and bounds check against `Mod.isValidType()`.
   - Updated `FunctionLoader` to pop `NumParams` from outer stack before `pushBlock`, re-push `NumParams` inside the block, fix polymorphic `checkTopTypes` indexing (`ValueTypes[Base + I]`), fix `BR_TABLE` to check all target label types (using loop `ParamTypes` and `sizeof(WASMType)` in `memcmp`) before validating the value stack so wider mismatched targets report `TypeMismatchBrTableTargets`, disable interpreter bytecode preparation/fusion permanently once an `s33` block is seen in a function, and guard `CALL_INDIRECT` against `NumReturns > PresetMaxNumReturns`.
3. **Interpreter** (`src/action/interpreter.cpp`):
   - Packed `(ParamCells << 16) | ReturnCells` in `BlockInfo::CellNum` (zero `BlockInfo` layout change, `src/action/interpreter.h` untouched).
   - Added `readBlockCellPack` / `readBlockCellPackSlow` and `interpBlockPop` copying `ParamCells` for `LABEL_LOOP` and `ReturnCells` for `LABEL_BLOCK`/`LABEL_IF`/`LABEL_FUNCTION`.
   - Preserved `ParamCells` below block frame on `BLOCK`/`LOOP`/`IF` and across balanced `if` false-skip with no `else`.
4. **Shared Bytecode Visitor & Singlepass** (`src/action/bytecode_visitor.h`, `src/singlepass/common/codegen.h`, `src/singlepass/x64/codegen.h`):
   - Added `BlockTypeDesc` `s33` decoding and multi-value control handlers in `WASMByteCodeVisitor`, keeping MVP fast paths and guarding `compare+if` (single-byte blocktype only) and `compare+br_if` (skip multi-value or loop-param branches) fusion.
   - Generalized `OnePassCodeGen::BlockInfo` with `Params`, `Results`, and `EntryTempMem` (preserving `OnePassDataLayout`'s strict LIFO temp-mem allocator invariant), alias-safe staged parallel copies for `count > 1`, `if`-without-`else` false-path copy stub, and `br_table` staging across mixed targets.
   - Marked multi-value loops (`NumParams > 0 || NumReturns > 1`) ineligible for x64 Singlepass->Multipass OSR in `onLoopHeader` while still advancing `CurLoopOrdinal`.
   - Audited `src/singlepass/a64/codegen.h` for compile-clean parity with `src/singlepass/x64/codegen.h` (no AArch64-specific edits required; `TypeEntry::ExtReturnTypes` is placed after `SmallestTypeIdx` so existing aggregate initializers remain valid and zero-initialized; AArch64 runtime not executed on x86-64 host).
5. **Multipass** (`src/compiler/wasm_frontend/wasm_mir_compiler.{h,cpp}`):
   - Replaced single `Result` in `FunctionMirBuilder::BlockInfo` with `llvm::SmallVector<Operand, 2> ParamVars` and `ResultVars` plus `HasElseBlock`, keeping `getResult()` / `getType()` / MVP overloads intact so `wasm_inliner.cpp` stays untouched (inliner already rejects non-single-byte blocktypes in `analyzeCallee`).
   - Added alias-safe staged parallel copies, `protectUnsafeValue`-wrapped `pushParamReads`, balanced `if`-without-`else` false-path copy stub, mixed-target `br_table` staging, and OSR exclusion for multi-value loops.
6. **Tests** (`tests/wast/proposals/multi-value-blocks.wast`, `src/tests/spec_unit_tests.cpp`):
   - Covers `block`/`loop`/`if` with params+results, `>2`-return blocks (`ExtReturnTypes` and unwind-on-error cleanup), mixed `i32`/`i64`/`f32`/`f64`, loop-param Fibonacci & swaps, `FLAG_TEMP_MEM` chains, balanced `if` without `else` (with and without `br 0`), mixed-target `br_table`, polymorphic/unreachable stack & `skipCurrentBlock`, interpreter fusion guard, valid non-minimal positive `s33` (`0x80 0x00`, 5-byte `0x80*4 0x00`), and `assert_invalid` cases (type mismatches, unbalanced `if`, `br_table` mismatch, extra value after `unreachable`, OOB/negative/non-minimal-negative/overlong `s33`, Phase 1 multi-return function/import/`call_indirect` rejections).
   - Updated `src/tests/spec_unit_tests.cpp` (under `#ifndef ZEN_ENABLE_DWASM`) to run Wasm 1.0 MVP units `core/type` (`type.wast:52-59`) and `core/binary` (`binary.wast:761`, trailing `0x02 0x0b`) with `WasmFeatures::wasm1_0()`, leaving `tests/wast/spec.patch` untouched.

## Follow-up Note (Out of Scope)

- `src/runtime/config.h:94-96` (unowned in this track): `RuntimeConfig::validate()` under `ZEN_ENABLE_DWASM` does not yet include `Features.MultiValue` when rejecting explicit feature overrides. `WasmFeatures::defaultForBuild()` sets `MultiValue = false` under dWasm, so default dWasm builds strictly reject multi-value; a follow-up should add `|| Features.MultiValue` to `config.h:96`.

## Verification

- Release (`MULTIPASS+SINGLEPASS+WASI+SPEC_TEST`, with `tests/wast/spec.patch` temporarily applied and reverted): **145/145** valid spec units passed identically across all 6 modes (`interpreter`, `singlepass`, `multipass` GreedyRA, `multipass` FastRA, `multipass` lazy 1t, `multipass` lazy 2t), including `proposals/multi-value-blocks`, `core/type`, and `core/binary` (the 2 remaining names `core/imports` and `core/linking` were deleted by `spec.patch` after configure).
- Release+ASan+LSan (`-DZEN_ENABLE_ASAN=ON`, `ASAN_OPTIONS=detect_leaks=1`): **0 leaks, 0 ASan errors** across all 6 modes of `proposals/multi-value-blocks` (including `>2`-return `ExtReturnTypes` allocation, destruction, and mid-load error unwind), all `proposals/*`, `core/type`, and `core/binary`.
- Debug dWasm `CPU_EXCEPTION=OFF`: `ctest -R "^dwasm\."` **244/244** passed (`check_dwasm.py OFF` verified 244); `dtvm` strictly rejected multi-result type entry `mv_r2.wasm` (`invalid result arity`) and `s33` blocktype `mv_s33.wasm` (`error_code: 10097 / WasmModuleFormatInvalid`).
- Debug dWasm `CPU_EXCEPTION=ON`: `ctest -R "^dwasm\."` **428/428** passed (`check_dwasm.py ON` verified 428).
- Format & whitespace: `clang-format --dry-run --Werror` on all 16 modified C/C++ files and `git diff --check` passed (0 issues).
- Not executed on this host: AArch64 runtime tests (`src/singlepass/a64/codegen.h` audited for compile-clean parity and `.ExtReturnTypes = nullptr` added to all 8 `SigBuf` initializers).
