# host Module Specification

> Directory: `src/host/` + `src/wni/`

## Boundaries and Responsibilities

The host module implements DTVM's **host environment interface**, bridging Wasm/EVM execution with the external world, including:

- **WASI (wasi_snapshot_preview1)**: System-call interface compatible with wasi-libc: file descriptors, paths, clocks, environment variables, process, random, sockets, etc.
- **env**: Base environment API (abort, and conditionally compiled libc built-ins or Mock Chain test stubs)
- **spectest**: Wasm spec test helper; debug output (`print`, `print_i32`, `print_f32`, etc.) and `call_wasm` invocation
- **evmabimock**: EVM ABI-compatible mock host; simulates on-chain environment (storage, call, block, transaction, crypto, etc.) for Wasm-EVM adapter tests
- **evm/crypto**: EVM crypto; Keccak-256 hash for EVM precompiled contracts
- **wni**: WNI (Wasm Native Interface) infrastructure; macros, type extraction, boilerplate generation for host modules

This module does not include: runtime instance management, JIT compilation, evmc Host implementation (evmc directory), VM entry.

## Core Concepts

### 1. WNI Host Module Registration

- Submodules define exports via `EXPORT_MODULE_NAME` + `AUTO_GENERATED_FUNCS_DECL` + `FUNCTION_LISTS`
- `wni/helper.h` provides `VALIDATE_APP_ADDR`, `ADDR_APP_TO_NATIVE`, `ADDR_NATIVE_TO_APP`, `FuncTypeExtracter`, `ExtractNativeFuncType`
- `wni/boilerplate.cpp` included to generate `loadNativeModule`, `unloadNativeModule`, and `BuiltinModuleDesc MODULE_DESC_NAME`
- Reserved functions `vnmi_init_ctx`, `vnmi_destroy_ctx` called by runtime at instantiation for module-level context create/destroy

### 2. WASI Implementation

- Based on Wasmtime’s sandboxed-system-primitives (SSP); types and functions from `wasmtime_ssp.h`
- Exports all 46 `wasi_snapshot_preview1` functions (including `sock_accept`, which validates context/output/fd and returns `__WASI_EBADF` or `__WASI_ENOSYS`)
- `WASIContext` holds `fd_table`, `fd_prestats`, `argv_environ_values`, `VNMIEnv*`, and per-instance deterministic virtual clock / SplitMix64 PRNG state
- Preopen directory entries support Wasmtime-style `host::guest` mapping in `vnmi_init_ctx` (plain paths remain backward-compatible; empty components or extra `::` separators in the guest path fail initialization cleanly)
- WASI functions receive app addresses in Wasm linear memory; validated via `hasMemory()` + `VALIDATE_APP_ADDR` (including full array byte sizes such as `nsubscriptions * sizeof(wasi_subscription_t)` / `sizeof(wasi_event_t)` in `poll_oneoff`) and converted with `ADDR_APP_TO_NATIVE` before access
- Zero-length iovec calls skip `runtime_malloc(0)`, and empty `args_get`/`environ_get` return early after address validation to avoid SSP null-pointer `memcpy`
- `fd_prestat_dir_name` validates name length before calling SSP so mismatched lengths return `__WASI_EINVAL` (28) rather than host POSIX `EINVAL` (22)
- Memory via `vmenv->allocMem()` / `vmenv->freeMem()` using runtime allocator

### 3. env Module Variants

- `ZEN_ENABLE_BUILTIN_LIBC`: libc.inc.cpp implementations of `strlen`, `puts`, `printf`, `memcpy`, etc.
- `ZEN_ENABLE_MOCK_CHAIN_TEST`: mock_chain.inc.cpp stubs for JIT compilation tests
- `ZEN_ENABLE_ASSEMBLYSCRIPT_TEST`: abort takes (a,b,c,d) four parameters
- `ZEN_ENABLE_BUILTIN_LIBC` or mock: abort takes single code parameter

### 4. spectest Module

- No context; `vnmi_init_ctx` returns `nullptr`
- `print` family: output i32/f32/f64 etc. in fixed format to stdout
- `call_wasm`: calls Wasm function at given index via `instance->getRuntime()->callWasmFunction()`

### 5. EVM ABI Mock

- `EVMAbiMockContext` holds current contract code (with 4-byte big-endian length prefix) and storage map (key hex => value bytes32)
- Associated with `Instance` via `instance->setCustomData()` / `instance->getCustomData()`
- All blockchain APIs (getAddress, getBlockHash, storageStore, etc.) return mock data; sub-contract call/create fails

### 6. EVM Crypto

- `CryptoInterface` defines pure virtual interface for `keccak256`
- `CryptoHost` implements it with `ethash::keccak256` (from keccak.hpp)
- `CryptoProvider` singleton; `getInstance()` and `setInstance()` for injection

## External Contracts

| Dependent Module | Contract |
|------------------|----------|
| runtime | `Instance` (getWASIContext, getCustomData, getRuntime, setExceptionByHostapi, exit, hasMemory, validatedAppAddr, getNativeMemoryAddr, getMemoryOffset), `Runtime` (WASI args/envs/dirs/deterministic config), `VNMIEnv`, `BuiltinModuleDesc`, `NativeFuncDesc` |
| common | `ErrorCode` (EnvAbort, WASIProcRaise, InstanceExit), `getErrorWithExtraMessage`, `TypedValue` |
| utils | `zen::utils::toHex` |
| wasmtime_ssp | `fd_table`, `fd_prestats`, `argv_environ_values`, `__wasi_*` types and `wasmtime_ssp_*` functions |
| ethash | `ethash::keccak256`, `ethash_hash256` |

## WASI 0.2.0 fixtures

The [component linker](../action/spec.md#wasi-020-component-imports) copies
`host::p2::Config` per instance. No Preview 1 module, environment, filesystem,
process stdio or network is inherited. Arguments, environment, cwd and stdin
are supplied as data. Finite streams and their pollables are synchronous.
Duration subscriptions count down in virtual nanoseconds per component.
Only blocking a pollable or polling a list advances time, by the minimum
wait needed. Poll returns all ready indices in input order. Terminal accessors
return none unless configured via `StdinIsTerminal`, `StdoutIsTerminal` or
`StderrIsTerminal`; each successful call owns a new typed handle. Neither
timers nor terminal detection access the OS.
`OutputLimit` caps combined stdout, stderr and TCP writes (default 64 KiB).
At most 1,024 live handles are allowed. Drop children before their parent;
wrong-kind and stale handles trap.

Set `options.PreopenedFiles.emplace().emplace("note", "abc")` to grant
one read-only directory named `.` with a regular file named `note`.
An absent map grants no directories; an empty map grants an empty directory.
Names must be nonempty UTF-8 leaf names, not `.` or `..`, with no slash,
backslash, colon or NUL. Invalid configuration fails at load. There is no
path normalization, host lookup or link resolution.

`get-directories` and `descriptor.open-at` return independently owned
descriptors. By default request exactly read access; write, directory mutation,
create and truncate return `read-only`. Neither symlink-follow setting can reach
outside the map. `get-type` distinguishes directories from regular files.
Positional `read` returns at most 16 KiB per call and signals EOF on a
zero-byte result. No directory iteration, stat, file streams, sync flags,
subdirectories, unlink or rename are supported.

For an independent writable snapshot on each load:

```cpp
zen::host::p2::Config options;
options.PreopenedFiles.emplace();
options.WritablePreopen = true;
```

Writable mode requires the map. It allows up to 64 files, 255 bytes per
leaf name and 65,536 bytes of total logical contents including initial files
and zero-filled gaps. Invalid seeds fail at load. These are storage limits,
not cumulative I/O limits or a bound on allocator overhead. They do not use
`OutputLimit`. Changes are visible across descriptors in the instance, not
written back to the configuration, captured output or host disk.

Request read, write or both. Create and truncate require write; exclusive
requires create and returns `exist` for an existing file. A positional
`descriptor.write` replaces the specified bytes without truncating the tail.
An empty write does not extend the file. Missing descriptor rights return
`bad-descriptor`. Nonempty writes past 65,536 return `file-too-large`;
aggregate storage or file-count exhaustion returns `quota`. Rejected writes
do not partially modify contents; an earlier successful open still applies.

Each DNS name grants one IPv4 answer, each IPv4 address/port grants a TCP
connection with canned input, and each exact authority/path-with-query grants
a GET response status. Permissions are independent and empty by default.
This is not an OS socket backend, HTTP server, or HTTP body implementation.
The binding table in `src/host/wasi_p2/host.cpp` lists accepted operations.

## Invariants and Permissions

- **Address validation**: All pointers/offsets/arrays from Wasm must be validated with `hasMemory()` and `VALIDATE_APP_ADDR(offset, full_size)` with 64-bit overflow checks before access
- **Determinism**: When `Runtime::setWASIDeterministic(true, ...)` is configured, `clock_res_get` returns fixed `1000` ns (valid clock IDs only, `__WASI_EINVAL` otherwise), `clock_time_get` advances a per-instance virtual clock (`BaseTimeNs + Tick++ * 1000`), and `random_get` fills bytes in little-endian order from per-instance SplitMix64 (Steele et al., OOPSLA 2014) with zero host entropy or wall-clock access
- **Context lifecycle**: Context allocated in `vnmi_init_ctx` must be fully freed in `vnmi_destroy_ctx`; partial initialization failures close opened directory fds and free only initialized structures
- **Known SSP caveats**: `sandboxed-system-primitives/src/posix.c` `validate_path()` compares `path_link`/`path_symlink` targets against `prestats[i].dir` (which holds the guest path when `host::guest` mapping is used), uses a raw `strncmp` prefix check, returns `true` for nonexistent symlink targets, and omits `path_put()` on some error returns
- **EVMAbiMockContext**: With evmabimock, `Instance` must have `EVMAbiMockContext*` set to CustomData before invocation

## Error Codes

| Error Code / Return | Source | Description |
|---------------------|--------|-------------|
| ErrorCode::EnvAbort | env, evmabimock | Host API abnormal termination with extra message |
| ErrorCode::WASIProcRaise | wasi | Set when process receives signal |
| ErrorCode::InstanceExit | wasi, evmabimock | proc_exit or finish causes instance exit |
| __WASI_EFAULT (21) | wasi | Address validation failure, overflowed array size, missing memory, or invalid context |
| __WASI_EINVAL (28) | wasi | Invalid argument (e.g., `poll_oneoff` with `nsubscriptions == 0`, invalid clock ID, mismatched `fd_prestat_dir_name` length) |
| __WASI_ENOMEM (48) | wasi | Host allocation failure in WASI wrapper |
| __WASI_EOVERFLOW (61) | wasi | Count or byte-size overflow beyond `uint32_t` |
| __WASI_ENOSYS (52) | wasi | Unimplemented API (`sock_accept` on a valid descriptor) |
| __WASI_ESUCCESS (0) | wasi | Success |
| __WASI_EBADF, etc. | wasmtime_ssp | Specific WASI errno; see wasmtime_ssp.h |

## Compatibility Strategy

- **WASI**: Match wasi-libc / WASI snapshot preview1 (46 functions); type definitions and layout from wasi/api.h
- **EVM ABI Mock**: Mocks EVM precompiled and blockchain environment; does not guarantee real-chain behavior; testing only
- **ethash**: Keccak-256 implementation follows Ethereum/Ethash specification

## Cross-References

| Dependency | Description |
|------------|-------------|
| [runtime](../runtime/spec.md) | Instance, VNMIEnv, BuiltinModuleDesc |
| [common](../common/spec.md) | ErrorCode, TypedValue |
| [utils](../utils/spec.md) | toHex |

| Depended By | Description |
|-------------|-------------|
| runtime | HostModule, BuiltinModuleDesc loading |
| evm | evmc::Host account/storage/call interface |
| cli | WASI, env, evmabimock host module assembly |
| tests | evm::crypto::keccak256, precompiled implementation |

- [host data model](./data-model.md)
