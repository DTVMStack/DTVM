# WasmFeatures Profile Gating and Wasm 2.0 Core Proposals

- **Status**: Verified
- **Tier**: Full
- **Date**: 2026-12-23

## Summary

Add a centralized `zen::common::WasmFeatures` profile and feature-gating layer (modeled after Wasmtime's `wasmparser::WasmFeatures` and `wasmtime::Config`) that preserves strict deterministic WebAssembly 1.0 under `ZEN_ENABLE_DWASM` while enabling two WebAssembly 2.0 core proposals by default in community builds across Interpreter, Singlepass (x86-64 and AArch64), and Multipass (x86-64 dMIR):

1. **Non-trapping float-to-int conversions** (`0xFC 0x00..0x07`)
2. **Bulk memory operations** (`0xFC 0x08..0x0E`, passive/extended data and element segments, `DataCount` section validation)

## Motivation

- Community Wasm toolchains (Rust/LLVM, Clang, Zig) increasingly emit `trunc_sat`, `memory.copy`, `memory.fill`, `memory.init`, and passive data/elem segments by default.
- Deterministic blockchain execution (`ZEN_ENABLE_DWASM`) must remain locked to strict Wasm 1.0 semantics and reject unapproved extensions at configuration and module-loading time.

## Design

### Feature Gating

- `src/common/wasm_features.h`: defines `WasmProfile` (`DWasmStrict`, `Wasm1_0`, `CommunityDefault`) and `WasmFeatures` (`SignExt`, `NonTrappingFloatToInt`, `BulkMemory`, `MutableGlobals`).
- `RuntimeConfig::Features` defaults to `dwasmStrict()` under `ZEN_ENABLE_DWASM` and `communityDefault()` otherwise. `RuntimeConfig::validate()` rejects enabling disallowed overrides under `ZEN_ENABLE_DWASM` and rejects unimplemented `MutableGlobals`.
- CLI exposes `--wasm-profile`, `--enable-bulk-memory`/`--disable-bulk-memory`, and `--enable-nontrapping-fptoint`/`--disable-nontrapping-fptoint`.

### Dispatch & Validation

- `src/common/wasm_defs/opcode.def` and `src/common/enums.h` keep `0x00..0xc6` contiguous and define `PREFIX_FC = 0xfc` plus `WasmFCOpcode` (`0x00..0x0E`).
- `src/action/interp_opcode.def` reassigns the prepared interpreter superinstruction `I64_GE_U_BR_IF` from `0xfc` to unused reserved slot `0x12`, freeing `0xfc` for raw `PREFIX_FC` in the threaded dispatch table.
- `ModuleLoader` gates `SEC_DATACOUNT`, passive/explicit-memidx data segments (`flag == 1, 2`), and passive/explicit-tableidx/declarative elem segments (`flag == 1, 2, 3`) on `Features.BulkMemory`, and validates `DataCount` consistency even when the Data section is absent.
- `FunctionLoader` validates `0xFC` sub-opcodes against `Features`, checks `DataCount` presence and index bounds, resets the `PrepareInterpreter` sliding window on `PREFIX_FC`, and updates `FunctionSummary`/`Stats`.
- `src/runtime/memory.cpp` skips passive data segments in the shared mmap initial linear-memory image cache.

### Execution Across All 3 Engines

- **Non-trapping float-to-int**:
  - Interpreter: exact IEEE-754 `truncateSat` helper using `±0x1p31`, `0x1p32`, `±0x1p63`, `0x1p64` thresholds.
  - Singlepass x64: inline SSE range checks with 64-bit `cvtt` for unsigned `i32` and non-clobbering high-range subtraction for unsigned `i64`.
  - Singlepass a64: native `fcvtzs`/`fcvtzu` hardware instructions.
  - Multipass: explicit MIR control-flow diamond guarding `OP_wasm_fptosi`/`OP_wasm_fptoui` with zero helper calls and zero changes to `opcodes.def`, `verifier.cpp`, `x86lowering.cpp`, or `loop_opt.cpp`.
- **Bulk memory operations**:
  - Per-instance `DataSegDropped` and `ElemSegDropped` flags live in trailing `InstanceLayout` storage behind `Instance` pointers appended after `DataSegsInited`, preserving fixed `callNative_{x86_64,aarch64}.S` offsets (`0x40`, `0x50`, `0x68`, `0x70`).
  - `Instantiator` skips passive/declarative segments at instantiation and marks active and declarative segments as implicitly dropped (even when mmap initial images pre-fill active data segments).
  - `Instance::memoryInit`/`dataDrop`/`memoryCopy`/`memoryFill`/`tableInit`/`elemDrop`/`tableCopy` enforce overflow-free 64-bit bounds checks even when `Len == 0` and use `std::memmove` for overlapping copies; `*OnJIT` wrappers propagate traps via `triggerInstanceExceptionOnJIT` and `checkCallException(true)` across both `CPU_EXCEPTION=ON` and `OFF`.

## Cross-References

- Module specs: [action](../../modules/action/spec.md), [runtime](../../modules/runtime/spec.md), [compiler](../../modules/compiler/spec.md).
- Tests: `tests/wast/proposals/nontrapping-fptoint.wast`, `tests/wast/proposals/bulk-memory.wast`.
