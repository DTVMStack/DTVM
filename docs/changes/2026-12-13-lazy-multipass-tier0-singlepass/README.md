# Change: Self-Contained Singlepass Tier-0 for Lazy Multipass

- **Status**: Implemented
- **Date**: 2026-12-13
- **Tier**: Light

## Overview

In multithreaded Lazy Multipass (`--enable-multipass-lazy`) on x86-64 Linux, compile demanded cold functions with a SysV-self-contained Singlepass Tier-0 backend (`Tier0SinglepassCompiler`) instead of Multipass FastRA, while preserving Multipass Initial Loop Greedy (plus scalar AVX) for qualifying numeric/word/loop-carried kernels, Multipass codegen for looping exported/start entries, and monotonic background GreedyRA stub upgrades. Also right-size `LazyJITCompiler`'s background `ThreadPool` to the number of seed tasks when private tiering is inactive.

## Motivation

Profiling Lazy Multipass across WAPM CLI applications (`echo`, `md5`, `figlet`, `qr2text`, `base64cli`, `cowsay`, `uuid`, `viu`, `irb`) showed that 77%–93% of wall-clock latency was spent in foreground on-demand FastRA compilation (dMIR construction, CgIR lowering, FastRA, LLVM MC emission, and per-function 4 KiB page allocation + `mprotect`), leaving a 3x–5x cold-start gap versus Singlepass and Wasmtime Winch.

## Impact

- **`src/singlepass/`**:
  - Adds `SelfContainedABI` mode to x86-64 `OnePassCompiler` (`X64OnePassCodeGenImpl`, `X64OnePassDataLayout`, `X64CodePatcher`), which saves/restores all SysV callee-saved GPRs (`rbx`, `r12`–`r15`), loads `Instance*` from `rdi`, updates `Instance::Gas` directly in memory for exact trap/interop gas accounting, checks `Instance::Err.ErrCode` for exception propagation, reloads linear-memory base/size after guest/host calls, and patches direct internal calls to the module's lazy stubs.
  - Exposes `Tier0SinglepassCompiler` backed by 64 KiB RWX code slabs inside `Module::getJITCodeMemPool()`.
- **`src/compiler/`**:
  - `LazyJITCompiler::compileFunctionOnRequest` uses a linear Wasm bytecode prescan (`mayQualifyForInitialGreedy`) mirroring `LazyInitialRAPolicy` plus a looping-export guard to route cold demanded functions to `Tier0SinglepassCompiler` and publish monotonically via `tryUpdateStubJmpTargetIfTrampoline`.
  - Background GreedyRA, Initial Loop Greedy, single-function lazy modules, serial lazy, eager multipass, opt-in private tiering, and dMIR generation/determinism remain unchanged.
  - `LazyJITCompiler` caps its background `ThreadPool` worker count to the seed export/start task count when private tiering is disabled.
- **Specs & Tests**:
  - Updated `docs/modules/singlepass/spec.md`.
  - Added `tests/wast/multipass/lazy_tier0_singlepass.wast` and unit tests in `src/tests/lazy_jit_greedy_ondemand_tests.cpp`.

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [x] Module specs in `docs/modules/` updated (if affected)
- [x] Build and tests pass
