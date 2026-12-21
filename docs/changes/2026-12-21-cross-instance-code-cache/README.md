# Change: Cross-Instance Wasm JIT Code Cache

- **Status**: Implemented
- **Date**: 2026-12-21
- **Tier**: Light

## Overview

Add `zen::runtime::ModuleCodeCache` (`src/runtime/code_cache.{h,cpp}`), an opt-in (`RuntimeConfig::EnableModuleCodeCache`, default `false`; CLI `--enable-module-code-cache`), thread-safe, bounded-LRU, content-addressed in-process code cache for compiled Eager Singlepass and Eager Multipass Wasm modules.

Compiled machine code lives in an immutable `RX` `common::CodeMemPool` held via `std::shared_ptr<const CachedJITArtifact>`, allowing distinct `Module` instances across multiple `Runtime` and `Isolation` lifecycles to share compiled code even after the original creator `Module` and `Runtime` are destroyed.

## Motivation

Repeatedly deploying the same Wasm module across independent `Runtime` or `Isolation` instances previously re-ran full JIT compilation on every `Module::newModule()` call (up to 99.7% of wall time for Eager Multipass and 28–78% for Singlepass on WAPM workloads). Caching finalized immutable `RX` code by exact module content, resolved import pointers, and compilation configuration eliminates redundant JIT compilation while preserving isolation and determinism.

## Design & Pointer Audit Summary

- **Eager Singlepass & Eager Multipass**: Audited `src/singlepass/` and `src/compiler/`. Machine code embeds no mutable per-`Module*` or per-`Instance*` pointers (guest state is accessed via `Instance*` in the ABI register using `InstanceLayout` offsets; internal calls use PC-relative `rel32`; runtime helpers are process-static `Instance::*` functions).
- **Resolved imports**: Eager codegen embeds `ImportFunctionTable[i].FuncPtr` directly, so the exact vector of resolved import function pointers is hashed into the 256-bit BLAKE2b key and compared byte-for-byte on lookup.
- **Lazy modes excluded**: `EnableMultipassLazy` (`LazyJITCompiler`) and `LazySinglepassCompiler` mutate per-module stubs/metadata and are excluded from shared caching. When `EnableModuleCodeCache` is enabled in Singlepass mode, Singlepass compiles eagerly into an immutable `RX` pool instead of emitting mutable lazy stubs.
- **No disk AOT cache**: Cross-process serialization (`--aot-cache-dir`) is intentionally omitted because compiled Eager code embeds process-local ASLR addresses for C++ runtime helpers and resolved host import functions without a full external relocation table.

## Impact

- `src/runtime/code_cache.{h,cpp}`: `ModuleCodeCache`, `CachedJITArtifact`, `CodeCacheConfigKey`, BLAKE2b-256 + exact byte verification, bounded LRU eviction.
- `src/runtime/config.h`: `RuntimeConfig::EnableModuleCodeCache` (default `false`).
- `src/runtime/module.{h,cpp}`: `std::shared_ptr<common::CodeMemPool>` and `std::shared_ptr<const CachedJITArtifact>` lifetime management, `ModuleType::AOT` on cache hit, and `SortedJITFuncPtrs` reconstruction for call-stack dumps.
- `src/action/compiler.cpp`, `src/singlepass/singlepass.cpp`: Cache lookup/publish hooks and eager Singlepass selection when caching is enabled.
- `src/cli/dtvm.cpp`: `--enable-module-code-cache` and `--num-extra-runtime-runs`.

## Checklist

- [x] Implementation complete
- [x] Tests added/updated (`src/tests/statistics_tests.cpp`)
- [x] Module specs in `docs/modules/runtime/spec.md` updated
- [x] Build and tests pass

## Verification Summary

- Release (`statisticsTests`, `mempoolTests`, `cAPITests`, `lazyJitStubTests`, `lazyJitGreedyOndemandTests`, `mirPeepholeTests`, `dwasmGasBatchTests`, `wasmOptDiffTests`, `specUnitTests`): all passed.
- Debug + ASan (`statisticsTests`, `mempoolTests`, `cAPITests`, `lazyJitStubTests`): all passed.
- Debug dWasm matrix (`ZEN_ENABLE_CPU_EXCEPTION=ON`: 422/422 passed, 414 dWasm verified; `ZEN_ENABLE_CPU_EXCEPTION=OFF`: 244/244 passed, 236 dWasm verified).
- 11-round ABBA multi-Runtime deployments (`taskset -c 0`, `match=True` across all cases):
  - Singlepass: `echo` 1.751x, `figlet` 1.486x, `cowsay` 1.573x, `base64cli` 1.260x, `viu` 1.113x, `atax` 1.024x, `irb` (4x) 1.004x.
  - Eager Multipass: `echo` 8.898x, `figlet` 5.350x, `cowsay` 2.833x, `base64cli` 2.927x, `atax` 3.115x, `viu` (2x) 1.974x; `irb` (6x single-sample) 5.58x (amortized hit ~65.6x faster than miss).
