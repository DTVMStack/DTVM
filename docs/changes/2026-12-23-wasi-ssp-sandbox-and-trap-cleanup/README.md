# Change: WASI SSP Sandbox Fixes, Trap-Safe `callNativeGeneral` Cleanup, and EVM CI Timeouts

- **Status**: Verified
- **Date**: 2026-12-23
- **Tier**: Light
- **Scope**: `src/host/wasi/`, `src/common/traphandler.h`, `src/entrypoint/entrypoint.cpp`, `src/runtime/runtime.cpp`, `src/tests/wasi_tests.cpp`, `.github/workflows/dtvm_evm_test_x86.yml`

## Overview

Fixes the remaining WASI `sandboxed-system-primitives` (`posix.c`) sandbox containment, FD/refcount leak, and errno bugs identified in [the prior WASI hardening change](../2026-12-23-wasi-sandbox-determinism/README.md); implements deterministic trap-safe cleanup for heap-allocated `ArgvNative` buffers in `entrypoint::callNativeGeneral` for arbitrary argument counts (`> 23` args); and adds explicit `timeout-minutes: 45` bounds to all EVM x86-64 CI jobs lacking timeouts.

## Motivation

1. **Preopen `host::guest` mismatch**: `struct fd_prestat` stored only `dir` (the guest virtual path), causing `validate_path()` in `posix.c` to validate `path_link` and `path_symlink` targets against the virtual guest name instead of the canonical host realpath.
2. **Sibling-directory prefix bypass**: `validate_path()` checked `strncmp(path_real, prestat_dir_real, strlen(prestat_dir_real)) == 0` without a component boundary, allowing `/tmp/sandbox_sibling` to match `/tmp/sandbox`.
3. **Relative, nonexistent, and dangling symlink targets**: `validate_path()` resolved relative targets against the host process CWD rather than the target directory FD, returned `true` unconditionally whenever `realpath()` failed (allowing `../escape`, `../sandbox_sibling/secret`, and `/nonexistent_outside/file`), and did not reject symlink chains escaping the preopened root. Per the WASI Preview 1 capability-based path containment model (as enforced by Wasmtime's `cap-std`), targets must stay contained within preopened `host_dir` roots.
4. **FD/refcount leaks and raw `-1` errno**: `wasmtime_ssp_path_link` and `wasmtime_ssp_path_symlink` returned early without calling `path_put()` when `validate_path()` failed, and `fd_table_insert_fd` / `wasmtime_ssp_poll_oneoff` returned `-1` on mutex/cond init failure.
5. **Trap-safe `callNativeGeneral` cleanup (`> 23` args)**: JIT traps unwind via `siglongjmp`, bypassing `MPool->deallocate(ArgvNative)` when calls exceed the 64-slot stack fast path.
6. **Unbounded EVM CI jobs**: 10 of 11 jobs in `.github/workflows/dtvm_evm_test_x86.yml` lacked `timeout-minutes` (only `build_test_release_evmone_statetests_on_x86` had `timeout-minutes: 90`).

## Impact

- See [host module specification](../../modules/host/spec.md) and [runtime module specification](../../modules/runtime/spec.md).
- **`src/host/wasi/sandboxed-system-primitives/src/posix.{h,c}` & `src/host/wasi/wasi.cpp`**:
  - Added `host_dir` to `struct fd_prestat` and `fd_prestats_insert_with_host()` (keeping `fd_prestats_insert()` compatible); `fd_prestat_dir_name` continues returning `dir` while `validate_path_at()` checks against `host_dir`. Freed `host_dir` in `fd_prestats_destroy()`.
  - Fixed component-boundary matching in `is_within_prestat_dir()` (`prestat_len == 1 && prestat_real[0] == '/'` or terminator `'\0'`/`'/'`).
  - Replaced `validate_path()` with `validate_path_at(dir_fd, path, pt)`: obtains canonical `dir_fd` path via `/proc/self/fd/%d` (Linux) or `F_GETPATH` (macOS), walks components while resolving existing symlinks via `lstat()` + `realpath()`, fails closed on dangling/looping symlinks, tracks containment across `..` steps for both existing and nonexistent tails (including `nonexistent_depth` so `future/../evil_symlink` still checks `lstat`), and allows legitimate in-sandbox relative/nonexistent targets (and absolute targets inside a preopened `host_dir`) while rejecting escaping `..`, sibling directories, host guest-virtual paths that do not exist under a host preopen, and out-of-sandbox absolute targets.
  - Added `path_put()` on all `validate_path_at()` failure exits in `wasmtime_ssp_path_link` (including the `ENOTSUP` symlink fallback) and `wasmtime_ssp_path_symlink`.
  - Replaced raw `-1` returns at `posix.c:652`, `2335`, `2338` (post-edit lines `678`, `2506`, `2509`) with `__WASI_ENOMEM` (`pthread_mutex_init` / `pthread_cond_init` return error codes directly rather than setting `errno`, and `locking.h` returns `bool`).
- **`src/common/traphandler.h`, `src/entrypoint/entrypoint.cpp`, `src/runtime/runtime.cpp`**:
  - Added `PendingNativeArgv` / `PendingNativeArgvPool` (plus `PendingNativeArgvOverflow` for nested `callNativeGeneral` frames sharing one `CallThreadState`) with `setPendingNativeArgv`, `clearPendingNativeArgv`, and `releasePendingNativeArgv()` under `ZEN_ENABLE_CPU_EXCEPTION`.
  - Preserved `ArgvBuf[64]` stack fast path; registered heap-allocated `ArgvNative` before `callNative_*`, cleared and freed it on normal return, and called `TLS.releasePendingNativeArgv()` in `sigsetjmp != 0` and `~CallThreadState()`.
  - Nested `callWasmFunction` frames own separate `CallThreadState` instances, so an inner trap frees only its own pending buffer.
- **`.github/workflows/dtvm_evm_test_x86.yml`**:
  - Added `timeout-minutes: 45` to the 10 jobs lacking a timeout; left `build_test_release_evmone_statetests_on_x86` at `timeout-minutes: 90`.
- **`src/tests/wasi_tests.cpp`**:
  - Added tests for sibling-directory escape rejection, `host::guest` `path_link` / `path_symlink` allow/reject matrix (relative `../escape`, sibling, nonexistent escape, absolute `/etc/passwd`, absolute sibling, guest virtual path, symlink traversal), `path_put` FD/memory leak regression, and a 30-argument Wasm module covering normal return and `unreachable` / `div_s(0)` / OOB traps (using `zen::common::getError(...).getCode()` for dWasm compatibility).

## Verification

- **Release** (`SINGLEPASS+MULTIPASS+WASI+SPEC_TEST`):
  - `wasiTests`: **27/27 PASS** (190 ms; Interpreter, Singlepass, Multipass).
  - `specUnitTests`: **64/64 PASS** in `interpreter` (65 ms), `singlepass` (87 ms), and `multipass` (542 ms) (`tests/wast/spec` submodule is uninitialized in this worktree).
  - WAPM smoke across `interpreter`, `singlepass`, and `multipass`: `echo` (`1234567890`), `md5` (`fc5e038d38a57032085441e7fe7010b0`), `figlet` plain (138 bytes, exact match), `figlet` `host::guest` (138 bytes, exact match), `viu` (74,434 bytes, exact match).
- **Debug+ASan** (`LSan` enabled, `MemPool` assertions active):
  - `wasiTests`: **27/27 PASS** (4,113 ms; 0 ASan/LSan errors, 0 `MemPool` leaks across 30-arg traps and 192-iteration `path_put` leak regression loops).
- **Build sanity**:
  - `ZEN_ENABLE_CPU_EXCEPTION=OFF` (Release): `wasiTests` **27/27 PASS** (160 ms).
  - `ZEN_ENABLE_BUILTIN_WASI=OFF` (Release): `dtvm` built, linked, and passed `--help` check.
- **dWasm Debug** (`ZEN_ENABLE_DWASM=ON`, `ZEN_ENABLE_CPU_EXCEPTION=ON`):
  - `wasiTests`: **27/27 PASS** (1,140 ms).
- **YAML & Format**:
  - Python `yaml.safe_load` validated all 11 jobs in `.github/workflows/dtvm_evm_test_x86.yml` (10 jobs `timeout-minutes: 45`, `build_test_release_evmone_statetests_on_x86` `timeout-minutes: 90`).
  - `./tools/format.sh check && git diff --check upstream/main..HEAD` exited 0.
- All temporary `/tmp/dtvm-w10-wasi*` build directories removed.

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [x] Module specs in `docs/modules/` checked (not modified per owned-file scope)
- [x] Build and tests pass
