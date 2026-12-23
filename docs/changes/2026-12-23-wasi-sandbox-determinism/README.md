# WASI Preview 1 Sandbox Hardening, Determinism Mode, and Test Suite

- **Status**: Verified
- **Tier**: Light
- **Date**: 2026-12-23
- **Scope**: `src/host/wasi/`, `src/runtime/runtime.h`, `src/tests/`, `docs/modules/host/spec.md`

## Motivation

An audit of DTVM's `wasi_snapshot_preview1` wrapper (`src/host/wasi/wasi.cpp`) uncovered several sandbox, correctness, and determinism gaps:

1. `wasi_poll_oneoff` only validated a single `wasi_subscription_t` and single `wasi_event_t` regardless of `nsubscriptions`, enabling out-of-bounds reads/writes on guest linear memory and host allocations when `nsubscriptions > 1` or huge, and failed to reject `nsubscriptions == 0` with `__WASI_EINVAL`.
2. Invalid guest addresses and missing contexts returned `(wasi_errno_t)-1` (65535) instead of spec-standard `__WASI_EFAULT` (21); host allocation failures returned `-1` instead of `__WASI_ENOMEM` (48).
3. Zero-length iovec calls (`fd_pread`, `fd_pwrite`, `fd_read`, `fd_write`, `sock_recv`, `sock_send`) called `runtime_malloc(0)` (which returns `nullptr` in `MemPool<SYS_POOL>`) and failed with `-1`.
4. `args_get` / `environ_get` validated `(count + 1) * 4` guest bytes (over-checking by 4 bytes relative to the WASI Preview 1 contract) and passed null source buffers to SSP `memcpy(..., 0)` when `count == 0 && buf_size == 0`.
5. `vnmi_init_ctx` left allocated structs uninitialized on partial-init error paths, leaked `raw_fd` when `fd_table_insert_existing` failed, and lacked `host::guest` virtual preopen mapping.
6. `fd_prestat_dir_name` allowed SSP (`posix.c:697`) to leak host POSIX `EINVAL` (22, colliding with `__WASI_EEXIST`) instead of `__WASI_EINVAL` (28).
7. `sock_accept` (the 46th `wasi_snapshot_preview1` function) was missing.
8. WASI clocks and `random_get` always read host wall-clock / entropy sources with no deterministic mode for reproducible execution.
9. DTVM had no dedicated `wasiTests` CTest suite.

## Summary of Changes

- See [host module specification](../../modules/host/spec.md) for updated module contracts, invariants, and error codes.
- **`src/host/wasi/wasi.h`**: Added per-instance `deterministic`, `det_base_time_ns`, `det_clock_tick`, and `det_rng_state` fields to `WASIContext`.
- **`src/runtime/runtime.h`**: Added `setWASIDeterministic(bool, uint64_t BaseTimeNs, uint64_t RandomSeed)` and getters on `Runtime` (guarded by `ZEN_ENABLE_BUILTIN_WASI`).
- **`src/host/wasi/wasi.cpp`**:
  - Added `validate_guest_addr` (guards `instance->hasMemory()` before `VALIDATE_APP_ADDR`), `is_valid_wasi_clock_id`, and SplitMix64 PRNG (Steele, Lea, and Flood, OOPSLA 2014).
  - Hardened `vnmi_init_ctx`: zero-initialization, init-state tracking before cleanup, `close(raw_fd)` on insert failure, `O_CLOEXEC`, null pointer / overflow checks, `host::guest` preopen mapping (rejecting empty segments or extra `::` in guest path), and deterministic mode initialization from `VNMIEnvInternal->_runtime`.
  - Fixed `wasi_poll_oneoff` (`nsubscriptions == 0 -> __WASI_EINVAL`, 64-bit `in_size`/`out_size < UINT32_MAX`, full-array `VALIDATE_APP_ADDR`).
  - Audited and updated all 45 existing functions to return `__WASI_EFAULT` / `__WASI_ENOMEM` / `__WASI_EOVERFLOW`, handle `iovs_len == 0` without `runtime_malloc(0)`, handle empty `args_get`/`environ_get` cleanly, validate exact `count * sizeof(uint32_t)` offsets, and return `__WASI_EINVAL` (28) on `fd_prestat_dir_name` length mismatch.
  - Added `wasi_sock_accept` (46th `wasi_snapshot_preview1` function) returning `__WASI_EBADF` for invalid descriptors and `__WASI_ENOSYS` for valid ones.
  - Implemented deterministic `clock_res_get` (fixed `1000` ns), `clock_time_get` (`BaseTimeNs + Tick++ * 1000`), and `random_get` (SplitMix64 little-endian bytes), citing Wasmtime/WASI Preview 1 and Steele et al. (OOPSLA 2014).
- **`src/tests/wasi_tests.cpp` & `src/tests/CMakeLists.txt`**: Added `wasiTests` CTest executable under `ZEN_ENABLE_SPEC_TEST` and `ZEN_ENABLE_BUILTIN_WASI`, covering Interpreter, Singlepass, and Multipass.
- **`src/entrypoint/entrypoint.cpp`**: Enlarged `callNativeGeneral`'s stack `ArgvBuf` from 32 to 64 `uint64_t` slots (covering up to 23 arguments) so 9-argument WASI calls such as `path_open` do not allocate `ArgvNative` from `MPool` and leak when a JIT trap unwinds via `siglongjmp` (full trap-safe cleanup for `> 23` arguments remains a follow-up).

## Audit Findings Outside Owned Scope (`sandboxed-system-primitives/src/posix.c`)

Left unmodified per ownership rules; recorded for follow-up:
- `validate_path()` (lines 1614–1637) compares `path_link`/`path_symlink` targets against `prestats[i].dir` (which is the guest path when `host::guest` mapping is used), uses a raw `strncmp` prefix match (e.g., `/tmp/a` matches `/tmp/ab`), and returns `true` for nonexistent symlink targets.
- `wasmtime_ssp_path_link` (line 1665) and `wasmtime_ssp_path_symlink` (line 2210) return without calling `path_put()` when `validate_path()` fails.
- `wasmtime_ssp_fd_prestat_dir_name` (line 697) returns raw POSIX `EINVAL` (masked by the pre-check added in `wasi.cpp`).
- `wasmtime_ssp_poll_oneoff` (lines 2335, 2338) returns `-1` on mutex/cond init failures when `CONFIG_HAS_CLOCK_NANOSLEEP` is disabled; `fd_table_insert_fd` (line 652) returns `(__wasi_errno_t)-1` on `mutex_init` failure.
- `wasmtime_ssp_args_get` / `wasmtime_ssp_environ_get` (lines 2683, 2711) call `memcpy(..., 0)` when buffer pointers may be `NULL` (bypassed in `wasi.cpp` when `count == 0 && buf_size == 0`).

## Verification

- **Release** (`SINGLEPASS+MULTIPASS+WASI+SPEC_TEST`):
  - `wasiTests`: **21/21 PASS** (102 ms; Interpreter, Singlepass, Multipass).
  - `specUnitTests`: **132/132 PASS** in Interpreter (304 ms), Singlepass (395 ms), and Multipass (1,790 ms), excluding the 3 unpatched `tests/wast/spec.patch` cases (`core/elem:366`, `core/imports:24`, `core/linking:9`).
  - WAPM smoke across Interpreter, Singlepass, and Multipass: `echo` (`1234567890`), `md5` (`fc5e038d38a57032085441e7fe7010b0`), `figlet` (138 bytes, exact match), `figlet` with `--dir <host>/fonts::fonts` (exact match), `viu` (74,434 bytes, exact match).
- **Debug+ASan**: `wasiTests` **21/21 PASS** (2,503 ms; 0 ASan errors, 0 `MemPool` leaks after the `ArgvBuf[32] -> ArgvBuf[64]` fix in `src/entrypoint/entrypoint.cpp`).
- **`ZEN_ENABLE_BUILTIN_WASI=OFF` (Release)**: `dtvm` compiles and links cleanly.
- **`ZEN_ENABLE_DWASM=ON` (Debug)**: `dtvm` builds cleanly and `wasiTests` **21/21 PASS** (886 ms; updated `OutOfBoundsMemory` assertion to compare via `zen::common::getError(...).getCode()` so it passes under dWasm remapping `90007`; note Release/ASan ran before that 1-line test assertion update).
- Note: `tests/wast/spec.patch` was not applied to the shared main repo submodule; `dtvm-w9-wasi-*` build directories were removed.
