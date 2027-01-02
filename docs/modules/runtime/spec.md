# runtime Module Specification

> Directory: `src/runtime/` + `src/entrypoint/`

## Boundaries and Responsibilities

The runtime module is DTVM's **core runtime**, responsible for:

1. **Runtime lifecycle**: Create, initialize, and clean up singleton Runtime
2. **Module management**: Load, merge, and unload WASM modules (Module), EVM modules (EVMModule), and host modules (HostModule)
3. **Instance lifecycle**: Create and manage WASM Instance and EVMInstance through Isolation
4. **Memory**: WASM linear memory allocator (WasmMemoryAllocator) with heap and independently guarded mappings
5. **Isolation domain**: Instance isolation; manages instance pool and WNI environment
6. **VNMI / WNI interfaces**: VNMIEnv (native module interface) and WNIEnv (WASM native interface) for host functions and native modules
7. **JIT call bridging**: entrypoint provides `callNative` assembly stubs for call boundary between JIT code and host/instance

## Core Concepts

### Runtime

- **Creation**: `Runtime::newRuntime(Config)` / `Runtime::newEVMRuntime(Config, EVMHost)` (when ZEN_ENABLE_EVM)
- **Responsibilities**: Symbol pool, memory pool, module pool, Isolation pool, WASI environment (optional)
- **Thread safety**: Most methods marked `not thread-safe`; `createManagedIsolation` / `deleteManagedIsolation` guarded by `Mtx`

### LLVM Wasm traps

Physical-stack calls cap the guest budget by the remaining pthread stack with
128 KiB reserved for native work. With call stack dumping, explicit error
returns append up to 16 guest indexes leaf-first; clearing the instance error
also clears the trace. Native frame walking is not used for LLVM bodies.

### Module and Instance

- **Module**: Parsed WASM bytecode; type table, import/export table, code segment, data segment, JIT metadata. `Module::InstanceLayout::getGlobalTypeAndOffset(GlobalIdx)` resolves both imported globals (`GlobalIdx < Mod.getNumImportGlobals()`) and module-defined globals within the unified contiguous `Instance::GlobalVarData` region across Interpreter, Singlepass, and Multipass JITs. Host globals are copied before evaluating constant expressions; repeated imports of the same mutable global alias within an instance. `ZEN_ENABLE_DWASM` strictly rejects mutable global imports.
- **Host imports**: `Runtime::registerHostImport` takes a module name, field name and a `HostGlobal`, `HostMemory` or `HostTable` before module loading. Definitions are immutable for the runtime lifetime. Each instance gets independent memory bytes and funcref slots, initialized before active segments. Table entries are module function indices or `UINT32_MAX` for null. Missing maxima use `std::nullopt`; finite guest maxima require finite host maxima no larger than requested. This does not link live Wasm instances.
- **SIMD interpreter**: `Instance::registerVectorGlobals(name)` publishes only exported v128 globals before loading a consumer. Imports must match type and mutability. The registering isolation owns the cells, so writes are visible through re-exports and deleting the provider does not invalidate consumers. Another isolation cannot instantiate a module using those bindings. Names remain reserved for the runtime lifetime.
- **Export lookup**. At 64 or more exports a module builds a private symbol index in declaration order. Lookup verifies the full symbol and export kind. The index is read-only after loading. `Module::exportsDefaultMemory` checks for a named memory export at index zero without exposing the export table.
- **Interpreter bodies**. Modules loaded in interpreter mode may own same-size execution copies of validated bodies. Their lifetimes match the module. Instances read the copies without modifying them. JIT compilation uses the validated code entries.
- **HostModule**: Native host module; described by `BuiltinModuleDesc`; load/unload functions via VNMI
- **EVMModule**: EVM bytecode module; Code, CodeSize, evmc::Host, JIT code (optional)
- **Instance**: Instantiated Module; function table, tables, memory, globals, etc.
- **EVMInstance**: EVM-specific instance; EVM stack, memory, message stack, execution cache, etc.

### Wasm resource limits

- `RuntimeConfig::MaxWasmMemoryPages` counts 64 KiB pages per memory;
  `MaxWasmTableElements` counts entries per fixed-size table. Imported and
  internal minima are checked before allocating the instance layout.
  The effective maxima at instantiation cannot exceed module or VM limits.
  Denied growth returns false to the host and -1 to Wasm, without mutation.
- `MaxWasmInstancesPerIsolation` counts live Wasm instances across modules
  and pending starts in one isolation. Failed creation and deletion free
  capacity. Serialize access to an isolation as before.
- All three limits are inclusive and default to `UINT32_MAX`. Admission
  checks instance capacity, then tables, then memories. Failures return
  `WasmInstanceLimitExceeded`, `WasmTableLimitExceeded` or
  `WasmMemoryLimitExceeded` in the instantiation phase. These limits do not
  cover module loading, virtual address reservations, host memory or EVM.

### Isolation

- **Managed**: `createManagedIsolation` / `deleteManagedIsolation`; lifecycle owned by Runtime
- **Unmanaged**: `createUnmanagedIsolation`; caller must ensure lifecycle subset of Runtime
- **Instance pools**: `InstancePool`, `EVMInstancePool`; Isolation owns instances

### Memory

- **WasmMemoryAllocator**: Each hardware-checked memory owns an independent
  8 GiB virtual reservation, including a memory declared with zero initial
  pages. The live prefix is writable and the tail is inaccessible.
  Instances can privately map a shared file containing their initial data.
  Ordered segments may be batched. Overlapping segments retain declaration
  order. Images that cannot be prepared or mapped use normal initialization.
- **Software bounds checks**: Heap-backed memories use software checks in
  both JITs. This includes disabled memory mapping and SGX. When fallback
  `allocateZeros` returns null during `enlargeWasmMemory`, it returns empty
  `WasmMemoryData` without mutating `OldAddress` so `memory.grow` returns `-1`
  (note `SysMemPool::allocateZeros` itself aborts on host OOM).
- **4 GiB (`65536`-page) instantiation limit**: `ModuleLoader` accepts up to
  `65536` declared pages per the WebAssembly spec, while
  `Instantiator::instantiateMemories` rejects `TotalMemSize >= UINT32_MAX` with
  `ErrorCode::MmapFailed` (`ErrorPhase::Instantiation`), matching
  `Instance::growLinearMemory`'s `NewMemSize >= UINT32_MAX` rejection and
  DTVM's 32-bit `MemorySizeIdx` / `r12d` byte-size representation. Under
  default `ZEN_ENABLE_DWASM` builds (`DWASM_DEFAULT_MAX_VM_LINEAR_MEMORY_PAGES
  = 256`), `checkAndUpdateMemPages` rejects larger `CurPages` earlier with
  `DWasmModuleTooLargeInitMemoryPages` (10099).
- **dWasm memory growth**: Guest limit violations return `-1`. A host failure
  while opening pages for a permitted growth is fatal, matching host allocation
  failure for heap-backed memory.

### VNMI / WNI

- **VNMIEnv**: Runtime interface for host modules (HostModule); `allocMem`, `freeMem`, `newSymbol`, `freeSymbol`
- **WNIEnv**: Interface for native modules inside WASM instance; address conversion (`getNativeAddr` / `getAppAddr`), user context (`getUserDefinedCtx`), exception throw, etc.

### Entrypoint

- **callNative**: Assembly JIT call stub:
  - Save/restore callee-saved registers
  - Layout parameters by ABI (FP regs, GPRs, stack params)
  - Set Instance `JITStackBoundary`, `GlobalVarData`, `Memories`, etc. (Singlepass JIT)
- **Platforms**: x86_64 (`callNative_x86_64.S`), aarch64 (`callNative_aarch64.S`)
- **Helpers**: `rollbackWasmVirtualStack`, `startWasmFuncStack` (virtual stack)
- **Trap-safe argument buffer cleanup**: `callNativeGeneral` keeps up to 23 arguments on the stack; larger argument lists heap-allocate `ArgvNative` from `SysMemPool` and register it on `CallThreadState` (`setPendingNativeArgv` / `clearPendingNativeArgv` with an inline single slot plus overflow vector for nested calls). On `siglongjmp` unwinding, `~CallThreadState()` runs `releasePendingNativeArgv()` after `stopHandler()` to release pending buffers deterministically.

## External Contracts

- **Wasm results**: With `WasmFeatures::MultiValue`, the module's `TypeEntry`
  owns the full result vector. The interpreter copies packed cells. For two or
  more results, compiled functions and native imports return void and publish
  one eight-byte slot per value after instance globals. Callers copy slots in
  declaration order before another call. Void and scalar native ABIs are unchanged.

### Dependencies

- **common**: `Error`, `ErrorCode`, `TypedValue`, `WASMType`, `ConstStringPool`, `SysMemPool`
- **action**: `Interpreter`, `ModuleLoader`, `HostModuleLoader`, `FunctionLoader`, `Instantiator`, `performJITCompile`
- **platform**: `mapFile`, `unmapFile`, memory-related
- **evm** (optional): `evm::DEFAULT_REVISION`, `evm::Interpreter`, EVM execution logic
- **evmc** (optional): `evmc::Host`, `evmc::Result`, `evmc_message`

### Depended By

- **action**: Loading, instantiation, JIT compilation
- **host**: WASI, spectest host modules; VNMIEnv
- **compiler**: Multipass JIT uses Module JIT metadata, Instance layout
- **evm**: EVM interpreter and JIT use EVMInstance, EVMModule

## Invariants and Permissions

1. **Instance and Runtime**: Instance must be used within Runtime lifetime; Isolation lifetime must be subset of Runtime
2. **Module and Instance**: Instance holds read-only Module reference; before unloading Module, ensure no live Instance references
3. **Memory**. A module shares an immutable allocator and optional initial image across workers. The module serializes allocator creation. Mappings, growth and writes belong to each individual memory. Release the cache only after all users have quiesced.
4. **JIT calls**: `callNative` entry must satisfy ABI; `callNative` / `callNative_end` used for JIT stack unwinding
5. **Symbols**: `newSymbol` / `freeSymbol` not thread-safe; symbols released by `RuntimeObjectDestroyer` when unloading Module

The dWasm interpreter discards all frame charges and clears host-call state on a trap. Gas spent by the invocation remains charged.

## Error Codes

runtime propagates errors via `common::Error` / `common::ErrorCode`; common runtime-related:

- `InvalidFilePath`, `InvalidRawData`, `FileAccessFailed`: Load failures
- `OutOfBoundsMemory`, `CallStackExhausted`: Execution memory/stack overflow
- `GasLimitExceeded`: Gas exhausted
- `InstanceExit`: Instance exit via `Instance::exit`
- EVM: `EVMStackOverflow`, `EVMStackUnderflow`, `EVMBadJumpDestination`, `EVMInvalidInstruction`, `EVMStaticModeViolation`, etc.

## Compatibility Strategy

1. **Config**: `RuntimeConfig` controls RunMode (Interp / Singlepass / Multipass), WASI, statistics, JIT thread count; changes require `validate()`
2. **Compile options**: Behavior controlled by `ZEN_ENABLE_EVM`, `ZEN_ENABLE_JIT`, `ZEN_ENABLE_SINGLEPASS_JIT`, `ZEN_ENABLE_MULTIPASS_JIT`, `ZEN_ENABLE_BUILTIN_WASI`, `ZEN_ENABLE_CPU_EXCEPTION`, `ZEN_ENABLE_VIRTUAL_STACK`, `ZEN_ENABLE_DWASM`, etc.
3. **ABI**: entrypoint assembly depends on `Instance`, `MemoryInstance` layout; layout changes require offset updates in assembly

## Cross-References

| Dependency | Description |
|------------|-------------|
| [common](../common/) | Error codes and Error type |
| [action](../action/) | Loading, instantiation, JIT trigger |
| [evm](../evm/) | EVM execution and cache |
| [platform](../platform/) | Memory mapping and platform abstraction |
| [compiler](../compiler/) | Multipass JIT and EVM JIT |

| Depended By | Description |
|-------------|-------------|
| action | Loading, instantiation, JIT orchestration |
| host | HostModule, VNMIEnv, BuiltinModuleDesc |
| compiler | Module, Instance, EVMModule, CodeMemPool |
| evm | EVMInstance, EVMModule |
| cli | Runtime, Module, Instance, Isolation, HostModule |
| vm-interface | EVMModule, EVMInstance, managed isolation, callEVMMain |
| tests | Execution environment and instances |

### Loop OSR promotion limits

Outside dWasm the default whole-function promotion cap is 2048 Wasm
bytes. Functions larger than 768 bytes must also have multiple loops.
The size setting is an upper bound. Raising it does not bypass the
loop-count check. In dWasm the cap defaults to 768 bytes with no
additional loop-count check. The base threshold is 4096 ready OSR
re-entries by default. Outside dWasm, bodies over 768 bytes require
twice the configured count, saturating at UINT64_MAX. Setting the threshold or size cap to zero disables
whole-function promotion. Rejected continuations stay disabled.

### Private helper tiering configuration

Multipass `RuntimeConfig` offers opt-in `EnableLazyPrivateTiering` (default false)
and `LazyTierPolicy` (`Calls`, `Loops`, default `Budgeted`). Defaults: 10,000 calls,
1,000,000 estimated loop visits, 4 admitted functions, 16,384 source bytes,
768 bytes per helper, 20 ms soft elapsed compile time, benefit ratio 2.
Thresholds and ratio must be positive. Zero function/byte/time budgets disable
profiling. Serial, explicitly FastRA and SGX configurations do not activate it.
See the compiler specification for eligibility, lifetime and publication rules.

`Module::getBinarySize()` returns the byte size of its retained input binary.
Initial lazy allocation policy uses it for an optional whole-module size gate.

Guarded memory grows within its own reservation. The initial file-backed
prefix keeps its private writes. An anonymous tail supplies zeroed pages,
and the runtime opens only the newly added range after checking the page
limits. Each destroyed instance unmaps its reservation.

### Cross-instance Wasm JIT code cache

`RuntimeConfig::EnableModuleCodeCache` (default `false`) enables the
process-wide thread-safe bounded-LRU `ModuleCodeCache` (`src/runtime/code_cache.h`).
Keys combine a 256-bit BLAKE2b digest and exact byte comparison of the Wasm
bytecode, resolved import function pointers, table layout size, compilation mode/flags (SoftMemCheck,
GreedyRA, multithread, scalar AVX, checked arithmetic, dWasm gas function index),
build flags, and host CPU feature digest. Cached entries hold an immutable `RX`
`CodeMemPool` via `std::shared_ptr<const CachedJITArtifact>` so cached modules
(`ModuleType::AOT`) remain executable after creator `Module`/`Runtime` destruction
and cache eviction. Lazy compilation modes (`EnableMultipassLazy`, `LazySinglepass`)
are excluded from shared stub caching.

### Deterministic WASI

When `Runtime::setWASIDeterministic(true, base_time_ns, seed)` is enabled,
`wasi_snapshot_preview1` avoids host entropy and wall-clock nondeterminism
(cf. WASI Preview 1 and Wasmtime deterministic virtual clock guidance):

- `clock_res_get` returns a fixed `1000` ns (`1 us`) resolution for valid WASI
  clock IDs and `__WASI_EINVAL` otherwise.
- `clock_time_get` advances a per-instance monotonic virtual tick by `1 us` per
  call, saturating at `UINT64_MAX` to prevent `uint64_t` wraparound.
- `random_get` fills output bytes from a per-instance SplitMix64 PRNG seeded
  with `seed` in little-endian order.
- `poll_oneoff` validates all subscription tags (`CLOCK`, `FD_READ`, `FD_WRITE`,
  returning `__WASI_EINVAL` for unknown tags), snapshots overlapping input/output
  ranges, emits per-event `__WASI_EINVAL` errors immediately for invalid clock
  IDs without advancing virtual time, and never calls host `clock_nanosleep()`
  or blocking `poll(..., -1)`. For clock-only waits, it computes overflow-safe
  saturated deadlines, advances virtual time to the earliest deadline (rounding
  up to `1 us` ticks without overflow and saturating past `max_ticks` at
  `UINT64_MAX`), and emits all due events in input order with zeroed union and
  padding bytes. When FD subscriptions are present, it executes a strictly
  non-blocking (`timeout = 0`) SSP poll via a trailing synthetic `0`-ns
  relative clock subscription, returning ready/errored FD events immediately
  without advancing virtual time; if no FD is ready, clock-bearing calls fall
  through to deterministic clock advancement and FD-only calls return
  `__WASI_ENOSYS`.

## Precompiled Wasm

On Linux x86-64, Linux ARM64 and Apple Silicon outside SGX, SinglePass
exposes explicit precompile, save and trusted load APIs (see the
[user guide](../../user-guide.md#precompiled-wasm)).
V1 stores six little-endian u32 fields (DTVM magic, version, Wasm length, code
length, function count, fixup count), Wasm, the compatibility key, u32 entry
offsets, u32 fixup offsets, native code and a BLAKE2b-256 checksum covering all
preceding bytes. ARM64 inserts a u32 OS ID (Linux 1, Darwin 2) and the
AsmJit host feature bitmap immediately after the architecture ID in the key.
Rebuild on incompatibility. Only validated, relocated, RX
code is published. This path bypasses the process cache.
V1 images do not encode execution controls. Precompilation and loading reject
fuel or interruption; use the original Wasm for controlled execution.

## Wasm execution controls

Configure controls **before** creating the runtime:

```cpp
zen::runtime::RuntimeConfig Config;
Config.WasmFuel = 100000;
auto Cancel = std::make_shared<std::atomic<bool>>(false);
Config.WasmInterrupt = Cancel;
auto RT = zen::runtime::Runtime::newRuntime(Config);
// Another thread can request cancellation with Cancel->store(true).
```

Both options work in the interpreter, SinglePass and Multipass (including
lazy compilation). Configure them before loading: generated code for an
uncontrolled module contains no polls. Calling a controlled instance in a
different mode or on a module loaded without controls returns `InvalidArgument`.
Controlled JIT modules bypass the shared code cache in both directions.
Each instance copies the initial budget before its start function. Calls share
the remaining balance, visible via `Instance::getRemainingFuel()` while idle.
An unset budget is unlimited; zero traps before the next [operator](../action/spec.md#controlled-wasm-dispatch) with
`GasLimitExceeded`. Instrumented gas (`createInstance`'s gas argument) is a
separate counter: setting it alone does not meter raw Wasm.

Instances sharing the flag observe a level-triggered interrupt. A true flag
traps with `WasmInterrupted` before spending fuel, even at zero. Leave it set
until the invocation returns. Only the atomic flag may be accessed concurrently;
clear the flag and the instance error before retrying. Cancellation is cooperative,
not a wall-clock timeout: an in-progress host call or bulk operation must return
before the next check. Neither trap rolls back guest side effects.

## Cooperative asynchronous host calls

In C++ interpreter mode, link the module normally. Select one native import
by its Wasm function index for the duration of a guest invocation. Instead of
calling its synchronous binding, the interpreter returns a request to your
event loop. All other imports remain synchronous.

```cpp
using Status = zen::runtime::AsyncCallResult::Status;
auto Step = RT.startAsyncCall(Inst, GuestIndex, Args, ImportIndex);
if (Step.State == Status::Pending) {
  // Save this token with the I/O operation started using Token->Arguments.
  auto Token = Step.Request;
  // Later, on the instance owner thread, for an i32-returning import:
  Step = RT.resumeAsyncCall(Inst, Token, {{42, zen::common::WASMType::I32}});
  // Or, instead of resuming: RT.trapAsyncCall(Inst, Token, "cancelled");
}
```

- **Pending**: handle each new request, including one returned by resume.
  Arguments are copied; the token owns no guest pointers. Supply exactly
  one value of the requested numeric type, or an empty vector for VOID.
- **Completed**: read Results. Execution may finish without yielding.
- **Trapped**: inspect Instance::getError() and clear it before reuse.
  Explicit host failure records CustomHostError. No side effects roll back.
- **Rejected**: invalid entry, signature, mode, busy instance, stale token
  or invalid completion. A pending request remains valid after rejection.

Serialize all operations on the owner thread. Keep the runtime, module and
instance alive and unchanged until completion. The instance retains at most
one ordinary interpreter stack and one request; dropping a token alone
does not cancel it. Trap it or destroy the instance to abandon it. Never
send a late completion to a destroyed instance. No same-instance reentry.

The VM does not schedule I/O, wait, spawn threads or read clocks. Use
WasmFuel to bound guest work between yields. Interruption is checked at
the next dispatch, not while waiting. Deterministic hosts must provide
deterministic responses and cancellation decisions. No guest feature flags
change, including for dWasm and Wasm 1.0.

This API requires a bytecode entry and a linked native import with numeric
scalar parameters and zero or one numeric scalar result. It excludes
instrumentation hooks, GDB tracing, JIT suspension, start functions,
components, C/Rust bindings and stack serialization. Rebuild native clients
and regenerate precompiled images after instance layout changes.
