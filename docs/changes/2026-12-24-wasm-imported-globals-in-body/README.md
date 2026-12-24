# Wasm Imported Globals in Function Bodies (`global.get` / `global.set`)

- **Status**: Verified
- **Tier**: Light
- **Date**: 2026-12-24

## Summary

Enable `global.get` and `global.set` on imported globals inside Wasm function bodies across all three execution engines (`interpreter`, `singlepass`, `multipass`) while preserving strict dWasm deterministic Wasm 1.0 isolation:

1. **`Module::InstanceLayout::getGlobalTypeAndOffset`** (`src/runtime/module.cpp`): handle `GlobalIdx < Mod.getNumImportGlobals()` via `Mod.getImportGlobal(GlobalIdx)` and return `{Global->Type, GlobalVarBaseOffset + Global->Offset}`, using unsigned arithmetic for internal global indices. `Module::InstanceLayout::compute()` and `ModuleLoader::loadImportSection()` / `loadGlobalSection()` already allocate `GlobalVarSize` and assign contiguous offsets covering both imported and internal globals.
2. **`FunctionLoader`** (`src/action/function_loader.cpp`): remove the `UnsupportedImport` rejection for imported globals in `GET_GLOBAL` and `SET_GLOBAL`. `GET_GLOBAL` resolves the value type via `Mod.getGlobalType(GlobalIdx)`. `SET_GLOBAL` checks `Global->Mutable` for imported globals (and `Global.Mutable` for internal globals), throwing `ErrorCode::GlobalIsImmutable` on immutable globals.

## Read-Only Backend Audit

- `src/action/interpreter.cpp`: `GET_GLOBAL`, `SET_GLOBAL`, `GET_GLOBAL_64`, and `SET_GLOBAL_64` all index `ModInst->getGlobalAddr(GlobalIdx)` / `ModInst->getGlobalType(GlobalIdx)` over the unified `Inst.Globals[0..NumTotalGlobals-1]` array (and `GET_GLOBAL_64`/`SET_GLOBAL_64` are not emitted by `FunctionLoader`).
- `src/singlepass/`: `DataLayout::initModule()` populates `Globals` with both imported and internal globals; `X64OnePassDataLayout::getGlobal()` and `A64OnePassDataLayout::getGlobal()` index `Globals[GlobalIdx]` relative to `ABI.getGlobalDataBase()` (`Instance::GlobalVarData`).
- `src/compiler/`: `FunctionMirBuilder::handleGetGlobal()` and `handleSetGlobal()` delegate to `Module::InstanceLayout::getGlobalTypeAndOffset(GlobalIdx)`; `wasm_inliner.cpp` forwards `GET_GLOBAL`/`SET_GLOBAL` directly to those handlers; `dwasm_gas_batch.h` matches `[GlobalVarBaseOffset, GlobalVarBaseOffset + GlobalVarSize)` which spans both imported and internal globals.
- No changes required in `src/action/module_loader.cpp`, `src/singlepass/`, or `src/compiler/`.

## Feature Gating & dWasm Isolation

- `ModuleLoader::loadImportSection()` keeps `IMPORT_GLOBAL` gated behind `ZEN_ENABLE_SPEC_TEST` (non-spec builds still reject with `ErrorCode::UnsupportedImport`).
- Mutable imported globals remain gated behind `Features.MutableGlobals` (`ErrorCode::InvalidMutability` when disabled), and `ZEN_ENABLE_DWASM` forbids enabling `MutableGlobals` in `RuntimeConfig::validate()`.
- Caveat: cross-module runtime global linking remains unimplemented; imported global slots are zero-initialized per instance in `Instantiator::instantiateGlobals()`.

## Cross-References

- Prior proposal: [2026-12-23-wasm-mutable-globals-extended-const](../2026-12-23-wasm-mutable-globals-extended-const/README.md).
- Module specs: [action](../../modules/action/spec.md), [runtime](../../modules/runtime/spec.md).
- Tests: `tests/wast/proposals/mutable-globals.wast`.
