# Change: Deterministic loop and constant-argument cost-benefit model for `WasmInliner`

- **Status**: Verified
- **Date**: 2026-12-23
- **Tier**: Light

## Overview

Extend `WasmInliner` in `src/compiler/wasm_frontend/` with a deterministic, static cost-benefit bonus for straight-line, call-free leaf callees invoked inside loops, inspired by Nick Fitzgerald's Wasmtime/Cranelift Wasm-level inliner ("A Function Inliner for Wasmtime and Cranelift", Bytecode Alliance Blog, Nov 2025, https://fitzgen.com/2025/11/19/inliner.html).

## Motivation

Under the previous uniform 64 B callee limit and 512 B per-caller budget, hot straight-line leaf helpers that take constant indices (such as `blake3_compress::$g` at 187 code bytes / 190 body bytes) remained out-of-line inside tight loops, preventing downstream constant propagation and address folding (`128 + (a << 2)`). Cold and non-loop call sites should remain strictly at 64 B / 512 B so compile time and code size do not regress on startup-sensitive workloads.

## Impact

- Module: `compiler` (`src/compiler/wasm_frontend/wasm_inliner.h`, `src/compiler/wasm_frontend/wasm_inliner.cpp`, `FunctionMirBuilder::tryInlineCall` in `src/compiler/wasm_frontend/wasm_mir_compiler.cpp`).
- Determinism: purely a function of module bytecode and static call-site context (`ControlStack` loop nesting and `ConstantInstruction` arguments). No timers, counters, or host-dependent state.
- Budgets:
  - Cold / non-loop call sites and non-straight-line or call-containing callees: unchanged (`MaxCalleeCodeSize = 64`, `MaxCallerInlinedBytes = 512`, `MaxInlineDepth = 2`).
  - Straight-line, call-free leaf callees in a loop (`InlineDepth == 0`, `StraightLine && !HasCalls`): up to `MaxStraightLineLoopCalleeSize = 224` B when `HasConstArg` is true, or `MaxLoopCalleeCodeSize = 96` B otherwise; separate per-caller cap `MaxLoopCallerInlinedBytes = 2048` B; `RemainingDepth` capped to `1` for callees larger than `64` B.
- Tests: `tests/wast/spec_extra/wasm_inliner_const_loop.wast`.

## Measured Impact

- `blake3_compress` (`$g` = 187 code B, 8 calls = 1496 B inlined into `func 1`; all 64 lane offsets fold to constants `128..188` in post-RA CgIR):
  - `multipass` `300k` iters (11r ABBA): `172.53ms -> 146.90ms` (`-14.86%`, `1.1745x`, `ci95=[-18.16%, -13.11%]`); paired `--enable-statistics` `Execution` `153.448ms -> 123.581ms` (`-19.46%`).
  - `multipass` `3k` iters (compile-dominated, 11r ABBA): `18.64ms -> 20.60ms` (`+10.51%`, `ci95=[+3.70%, +16.61%]`; paired compile `8.065ms -> 9.091ms`, exec `1.516ms -> 1.213ms`).
- `figlet` (1 call, 114 B) and `viu`: no compile-time regression in paired medians (`figlet` mp `-1.00%`, lazy Fg `-15.18%`; `viu` mp `-5.69%`, lazy Fg `+1.43%` / Bg `+0.46%`).

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [x] Module specs in `docs/modules/` updated (if affected; existing `WasmInliner` contract unchanged)
- [x] Build and tests pass
