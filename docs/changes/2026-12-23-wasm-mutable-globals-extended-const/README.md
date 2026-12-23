# Wasm `MutableGlobals`, `ExtendedConst`, and Typed `select` (`0x1c`)

- **Status**: Verified
- **Tier**: Light
- **Date**: 2026-12-23

## Summary

Expand DTVM's community WebAssembly standards behind `zen::common::WasmFeatures` while keeping `dwasmStrict()` and `wasm1_0()` strictly locked to deterministic Wasm 1.0 (+ `SignExt`):

1. **`MutableGlobals`**: enable mutable global imports in `ModuleLoader::loadImportSection()` under `Features.MutableGlobals` (still rejecting mutable globals in constant expressions and invalid mutability flags), remove the temporary non-dWasm rejection in `RuntimeConfig::validate()`, and fix the pre-existing `Instantiator::instantiateGlobals()` bug where `GET_GLOBAL` read from `Mod.InternalGlobalTable[GlobalIdx]` instead of `Inst.Globals[GlobalIdx]` in `Inst.GlobalVarData`.
2. **`ExtendedConst`** (Wasm 3.0): allow bounded (`<= 64` ops / stack depth) constant expressions using literals, immutable imported `global.get`, and wrapping `i32`/`i64.{add,sub,mul}` ending in `END`. Pure constant sequences fold at load time into plain `I32_CONST`/`I64_CONST`/`F32_CONST`/`F64_CONST` (preserving the shared mmap initial memory image cache). Sequences referencing `global.get` store a compact `{Offset, Len}` slice (`InitExprKindExtendedConst = 0xff`, keeping `sizeof(InitExpr) == 8`), bypass the mmap image cache in `src/runtime/memory.cpp`, and evaluate deterministically via `evalConstExpr` across globals, tables, and data segments.
3. **Typed `select` (`0x1c`)**: define `SELECT_T = 0x1c` in `src/common/wasm_defs/opcode.def` (no collision with `interp_opcode.def`), gate on `Features.TypedSelect` in `FunctionLoader` (requiring `NumTypes == 1` and numeric `WASMType`, resetting `PrepareInterpreter`'s window), execute 32-bit/64-bit select in `Interpreter` via `getWASMValTypeFromOpcode`, skip immediates in `findBlockAddrSlow` and `utils::skipCurrentBlock`, and dispatch to existing `handleSelect()` in `WASMByteCodeVisitor` (requiring zero edits to Singlepass or Multipass backends).

## Design & Compatibility Notes

- Feature gates live in `src/common/wasm_features.h`, `src/runtime/config.h`, and `src/cli/dtvm.cpp` (`--enable-`/`--disable-mutable-globals`, `--enable-`/`--disable-extended-const`, `--enable-`/`--disable-typed-select`).
- `ZEN_ENABLE_DWASM` rejects enabling any of `NonTrappingFloatToInt`, `BulkMemory`, `MutableGlobals`, `ExtendedConst`, or `TypedSelect`.
- `loadExportSection()` continues allowing export of internal mutable globals as expected by Wasm `core/global.wast`.
- Caveat: cross-module runtime global linking and `global.get`/`global.set` of imported globals inside function bodies remain unsupported (`UnsupportedImport`, as `Module::InstanceLayout::getGlobalTypeAndOffset` in `src/runtime/module.cpp` only indexes internal globals).

## Cross-References

- Module specs: [action](../../modules/action/spec.md), [runtime](../../modules/runtime/spec.md).
- Tests: `tests/wast/proposals/mutable-globals.wast`, `tests/wast/proposals/extended-const.wast`, `tests/wast/proposals/typed-select.wast`.
