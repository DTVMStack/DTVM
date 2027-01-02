# action Module Specification

> Directory: `src/action/`

## Boundaries and Responsibilities

The action module is responsible for DTVM's **module loading**, **WASM interpretation execution**, **JIT orchestration entry**, and **bytecode traversal**; it is the hub connecting frontend bytecode with backend execution.

### Scope of Responsibilities

| Subdomain | Responsibility | Main Files |
|-----------|----------------|------------|
| WASM module loading | Parse WASM binary format, populate `runtime::Module` | `module_loader.h/cpp`, `function_loader.h/cpp` |
| Host module loading | Populate `runtime::HostModule` from C API or dynamically loaded functions | `module_loader.h/cpp` |
| EVM module loading | Copy EVM bytecode to `runtime::EVMModule` | `evm_module_loader.h` |
| WASM interpreter | Interpret WASM bytecode instruction-by-instruction, execute stack-based VM | `interpreter.h/cpp` |
| Instantiation | Create Instance from Module (globals, functions, tables, memory) | `instantiator.h/cpp` |
| JIT entry | Dispatch by run mode to Singlepass/Multipass/EVM JIT | `compiler.h/cpp` |
| WASM bytecode traversal | Decode WASM instructions and invoke `IRBuilder` to generate IR | `bytecode_visitor.h` |
| EVM bytecode traversal | Decode EVM instructions and invoke `IRBuilder` to generate IR | `evm_bytecode_visitor.h` |
| Arithmetic Hook | Parse checked arithmetic imports and hook to Module | `hook.h` |

### Responsibilities Outside This Module

- **compiler/**: dMIR generation, register allocation, machine code emission
- **runtime/**: Module / Instance data structures, memory allocation
- **evmc/**: EVM execution semantics, Host interface implementation

## Core Concepts

### 1. Module Loading Pipeline

```
WASM binary ──► ModuleLoader ──► runtime::Module
                                    │
                    FunctionLoader ──┴──► CodeEntry (per function)
Host module   ──► HostModuleLoader ──► runtime::HostModule

EVM bytecode ──► EVMModuleLoader ──► runtime::EVMModule
```

- **ModuleLoader**: Inherits from `LoaderCommon`, parses Type/Import/Func/Table/Memory/Global/Export/Start/Elem/DataCount/Code/Data sections in WASM specification order.
- **Export names**. Check each interned name against earlier declarations of every kind before reading its kind and index. Duplicate names retain error priority. The index never changes declaration order or JIT entry selection.
- **Function signatures**. Equal parameter and result sequences use the smallest declared type index. The loader checks a bounded table of canonical signatures first and sorts the remaining declarations by signature and index.
- **FunctionLoader**: Verifies control flow and stack types for each function body and computes `MaxStackSize`, `MaxBlockDepth`, and a compact immutable `FunctionSummary` stored on `CodeEntry`. `FunctionSummary` records exact reachable loop counts, maximum loop depth, memory/call/gas/checked-arithmetic flags, operation counters, and `LazyInitialRAPolicy` structural flags (`FS_initial_greedy_fp`, `FS_initial_greedy_word`, `FS_initial_greedy_loop_carried`) in the same validation pass without extra bytecode scans, and is published only after validation succeeds. For x64 Singlepass it also ranks non-parameter locals for register homes. It selects one `f64` local when eligible, or two to three `f32` locals with reads and writes in loops. With hardware bounds checks it can also select up to three integer locals with reads before updates inside loops. Loop depth, access count and local index determine the order. Imported globals share the unified global index space (`GlobalIdx < NumImportGlobals`) for `global.get`/`global.set` inside function bodies across all engines; writes to immutable imported globals throw `GlobalIsImmutable`.
- **Bounded memory64**: The community interpreter accepts a single defined
  i64-indexed memory (flags 4/5) with limits up to 65,536 pages. Scalar
  loads/stores use i64 addresses and u64 offsets. Size and grow use i64;
  growth to 4 GiB still fails under the runtime allocation limit. Both JITs,
  Wasm 1.0 and strict dWasm reject the declaration. Memory64 imports, active
  data, bulk memory operations and SIMD instructions are unsupported.
- **WasmFeatures gating**: `common::WasmFeatures` (`src/common/wasm_features.h`) centralizes profile-based feature checks (`WasmProfile::{DWasmStrict, Wasm1_0, CommunityDefault}`; `defaultForBuild()` selects `DWasmStrict` under `ZEN_ENABLE_DWASM` and `CommunityDefault` otherwise). Beyond `SignExt` (enabled in all profiles), `CommunityDefault` enables `NonTrappingFloatToInt`, `BulkMemory`, `MutableGlobals` (mutable imported/exported globals), `ExtendedConst` (constant expression arithmetic bounded by `MaxExtendedConstOps = 64` and `MaxExtendedConstStack = 64`), and `TypedSelect` (`0x1c`, result arity 1). `ModuleLoader::loadImportSection()` accepts table, memory and global imports in all builds. Mutable imported globals remain gated behind `Features.MutableGlobals` (`InvalidMutability` when disabled; `RuntimeConfig::validate()` forbids enabling `MutableGlobals` under `ZEN_ENABLE_DWASM`).
- **Validation hot paths**. The loader decodes one-byte LEB128 operands directly and uses the validating decoder for longer encodings. Branch and block type checks read the operand stack suffix in place.
- **EVMModuleLoader**: Copies raw EVM bytecode by length; supports empty bytecode (retains non-null code pointer).

### Closed component loader

`action/component_loader.h` exposes a separate internal C++ entry point for
Component Model version 0x0d, layer 1. For example, with a live Wasm runtime
`RT` and the increment fixture from `src/tests/component_loader_tests.cpp`:

```cpp
auto instance = zen::action::ComponentInstance::load(RT, data, size);
auto result = instance->call("increment", {uint32_t{41}});
assert(std::get<uint32_t>(result) == 42);
```

- Set `RuntimeConfig::DisableWASI = true` in built-in WASI builds. The caller
  keeps the runtime alive; the input bytes may be discarded after loading.
  An optional fourth argument passes a gas limit to core instantiation.
- The loader accepts custom sections, at most one embedded core module
  (no imports or start), one argument-free instantiation, core function and default
  memory export aliases, synchronous function types, `canon lift` and
  unannotated function, inline instance and record/variant/resource type exports. It checks indices
  in declaration order, including across repeated sections, before creating
  a private isolation.
  The embedded module follows the runtime's core validation profile.
- Function and parameter labels use lowercase kebab-case. The Canonical ABI
  subset supports up to 16 flattened parameter slots and zero or one result.
  Pass `bool`, `s32`, `u32`, `s64` and `u64` as the corresponding C++ types.
  No result maps to `std::monostate`. The component is limited to
  `PresetMaxModuleSize`, names to `PresetMaxNameLength` and vector sections
  to 65,536 definitions in total.
- Pass `string` as `std::string` (UTF-8, including embedded NUL) and
  `list<u8>` as `std::vector<uint8_t>`. Each is limited to 16 MiB. Strings
  use default or explicit UTF-8 and are validated in both directions.
  Buffer lifts require a `memory` alias for memory 0. Each buffer parameter
  uses two i32 slots (address, byte length) and requires a `realloc` option
  naming a core `(i32, i32, i32, i32) -> i32` function. After checking all
  arguments, the loader calls it with `(0, 0, 1, length)` per buffer, then
  checks the returned range against current memory before copying.
- A buffer result is one i32 pointing to a four-byte-aligned pair of
  little-endian u32s (address, byte length). The loader checks both ranges
  and returns an owning copy. The guest manages its memory, including reuse
  of return storage. Guest side effects are not rolled back on failure.
- Records have 1–16 `u32` fields. Pass `ComponentRecord{{42, 7}}` in
  declaration order, one i32 per field. Variants have 1–16 cases, each
  empty or carrying one `u32`. Pass a zero-based case index and optional
  payload, for example `ComponentVariant{0, std::nullopt}` or
  `ComponentVariant{1, UINT32_MAX}`. The payload must match the selected
  case. The i32 tag is followed by one i32 if **any** case has a payload;
  the loader supplies zero in that slot for an empty case.
- Member labels must be unique lowercase kebab-case within their type.
  Export the aggregate type before using its **new** type index in an
  exported function signature. Type and function export names cannot collide.
- A one-field record or payload-free variant returns one i32 directly.
  Other aggregate results require a memory alias but not realloc: the core
  result points to four-byte-aligned storage containing consecutive
  little-endian u32 fields or an eight-byte variant (byte tag, three padding
  bytes, little-endian u32 payload). The loader checks the entire range and
  tag, ignores inactive payloads, and returns an owning value.
- Validation and call failures throw `common::Error`. Unsupported forms
  such as imports, nested components,
  `canon lower`, post-return, other encodings or list elements, nested or
  non-u32 aggregate members, case refinements and indirect parameters
  are rejected, not executed as core Wasm.
  Neither the CLI nor
  `Runtime::loadModule` dispatches to this loader.

#### Local resources

For the `resources()` fixture in `src/tests/component_loader_tests.cpp`:

```cpp
auto owner = instance->call("make", {uint32_t{42}});
auto alias = owner;
auto result = instance->call("read", {alias}); // borrow, returns u32(42)
instance->call("close", {owner});              // consumes the owner
// A subsequent read or close through either copy throws common::Error.
```

- Define a local `(resource (rep i32))` without a destructor. Export the
  type and use the resulting type index in `own` and `borrow` types for
  flat exports. The alias retains the original resource identity.
- Direct, option-free lifts of `canon resource.new` and `canon resource.drop`
  must have signatures `u32 -> own<R>` and `own<R> -> ()` respectively,
  for the same resource R as the operation. The loader combines the
  intrinsic and lift without materializing a guest handle table.
- Each creation returns a distinct opaque `ComponentResource`, even for
  equal representations. Copies share one live state. Dropping it invalidates
  all copies; releasing the last copy frees the host state without guest
  execution. Handles do not keep the instance alive. Raw integers, consumed
  owners and handles from another type or instance are not valid arguments.
- A synchronous guest lift may take `borrow<R>` parameters. Pass a live
  owner; the defining instance receives its i32 representation for the call.
  No borrowed handle escapes. Calls on an instance must be serialized.
  Argument validation failures do not start a borrow. Once a borrowing
  call enters guest execution, a trap or failed result lift leaves the
  instance unusable; discard it instead of retrying or dropping through it.
- No borrowed results, guest functions taking or returning ownership,
  `resource.rep`, imports, destructors, handle contracts or inline interface
  handles. This is not a general resource ABI or WASI Preview 2 host.

#### WIT world exports

Describe required world exports in C++ rather than parsing WIT source.
For example, to require `export math: interface { next: func(x: u32) -> u32; }`:

```cpp
using Component = zen::action::ComponentInstance;
using Kind = Component::ValueType;
Component::WitWorld world;
world.Interfaces["math"]["next"] = {{{"x", Kind::U32}}, Kind::U32};
auto bound = Component::loadWorld(RT, data, size, world);
auto value = bound->callInterface("math", "next", {uint32_t{41}});
```

- Put freestanding functions in `world.Functions` and call them with `call`.
  Before core instantiation, `loadWorld` checks each required name in its
  own scope, ordered parameter names and types, and result type (default
  `Void`). Missing exports raise `CannotFindFunction`; mismatched signatures
  raise `TypeMismatch`. Extra exports remain accessible. Plain `load`
  requires no particular exports.
- An interface is a binary instance built from exports (section 5, form 1)
  and exported as kind 5. Members reference existing component functions
  without adding function indices. Instance exports add instance indices.
  Each member counts against the shared definition limit. Interface and
  member names follow the same label rules as freestanding functions.
- Only the scalar and buffer types above are supported in contracts and
  interface functions. Named aggregates remain available via flat calls
  without a contract. No WIT source/package resolution, qualified or
  versioned interface IDs or interface type members are supported here.
- Outside dWasm, a [stateless nested component](../../../src/tests/components/forward.wat)
  may import functions supplied by local lifts, re-export them by name and
  expose those functions through instance aliases. Only one nesting level
  is supported, with up to 256 forwarders and the shared definition budget.
  This does not enable external imports, executable nested modules or
  general component graphs.

### Explicit component linking

Outside dWasm, use `action/component_linker.h` instead of the closed loader
to provide application functions. For [this guest](../../../src/tests/components/link.wat):

```cpp
uint32_t step(uint32_t x) noexcept { return x + 1; }
uint32_t twice(uint32_t x) noexcept { return x * 2; }

void example(zen::runtime::Runtime &rt, const uint8_t *data, size_t size) {
  zen::action::ComponentLinker linker;
  linker.define<step>("", "step", {"x"});
  linker.define<twice>("example:tools/math@0.2.12", "step", {"x"});
  auto guest = linker.instantiate(rt, data, size);
  guest->callInterface("api", "run", {uint32_t(20)}); // 42
}
```

- The empty scope denotes a freestanding function. Match interface labels or
  `namespace:package/interface[@major.minor.patch]` exactly. Each declared
  member must match ordered labels and signed/unsigned 32/64-bit integer
  types (up to 16 parameters and one result or void). Canonical lowers
  require no options. Only explicit core arguments supply imports.
- Instead of a native entry, use
  `linker.defineExport<uint32_t, uint32_t>("", "step", source, "increment")`
  with a shared, import-free component on the same runtime. An optional
  final argument names the source interface. Consumers retain up to 16
  provider bindings independently of the linker. Providers keep their own
  state and gas budgets; serialize access and keep the runtime alive.
- Nested components can forward lifted functions by name without code or
  state. This is not arbitrary graph instantiation. Do not mix this mode
  with WASI or local resource definitions.

### WASI 0.2.0 component imports

Pass a non-null configuration to opt into a restricted linker instead of
the closed-component profile above. Local resource definitions cannot be
combined with WASI imports. Disable built-in core WASI as above.
For example, given the bytes of [this component](../../../src/tests/components/wasi-p2.wat):

```cpp
zen::host::p2::Config options;
options.Stdin = "abc";
auto command = zen::action::ComponentInstance::load(RT, data, size, 0, &options);
auto status = command->runCommand();
auto output = command->wasiOutput()->Stdout;
```

The linker accepts selected versioned instance imports, type/function aliases,
`canon lower`, resource drops and a `wasi:cli/run@0.2.0` instance exporting
`run: func() -> result`. It checks both interface shapes and flattened core
signatures. A command returns 0 for success and 1 for failure, including
explicit CLI exit. Do not reuse an instance after a trap or exit.

The supported layout has one executable guest with no start function.
In the original layout, memory-backed calls use a memory-only module exporting one fixed
64 KiB page as `memory`. Returned lists and strings additionally require
a standalone import-free, memoryless allocator exporting `cabi_realloc`.

In the [three-module layout](../../../src/tests/components/shim.wat), the
guest defines and exports its own memory. The second module exports numbered
forwarders and a fixed `$imports` table. The third imports the table and
initializes each slot once in order. The loader checks the forwarding code,
signatures (up to four i32/i64 arguments, no results), and element segment before
binding the guest directly to the lowered functions. It accepts 1–63 slots.
The interpreter can call the guest's type-checked `cabi_realloc` for host
results. WASI callbacks during allocation trap. Host code resolves offsets
again after allocation because guest memory can grow. Other engines trap on
nonempty guest allocations.
This does not support general toolchain adapters, arbitrary worlds or dWasm.
See the [host contract](../host/spec.md#wasi-020-fixtures) for capabilities.

Regenerate the test binary from the repository root with wasm-tools 1.239.0
(substitute `shim` or `shim-io` for `wasi-p2` for the three-module fixture):

```sh
wasm-tools parse src/tests/components/wasi-p2.wat -o /tmp/p2.wasm
wasm-tools strip /tmp/p2.wasm -o src/tests/components/wasi-p2.wasm
wasm-tools validate src/tests/components/wasi-p2.wasm
```

### 2. Interpretation Execution Model

- **InterpStack**: Interpreter value stack (`Bottom`/`Top`/`TopBoundary`), holds locals, frames, control stack, and value stack.
- **InterpFrame**: Single frame contains `FunctionInstance`, `Ip`, value stack pointer, control stack pointer, local pointer; supports `valuePeek`/`valuePush`/`valuePop`/`blockPush`/`blockPop`.
- **BaseInterpreter**: Main interpretation loop, driven by `InterpreterExecContext`; distinguishes Native/ByteCode calls via `callFuncInst`.
- **Host calls**. An interpreter invocation reuses its argument and result buffers across native calls. A nested Wasm entry creates its own interpreter and buffers.
- **Opcode dispatch**. GCC and Clang builds use a table of relative handler offsets with hot execution pointers (`Ip`, `ValStackPtr`, `LocalPtr`, `ControlStackPtr`) kept non-escaping across the dispatch loop, cold traps/helpers outlined, and a direct-mapped `FastBlockCache` fronting `BlockAddrCache` for `BLOCK`/`IF` targets. Reserved opcode bytes land on the invalid-opcode handler. The interpreter uses switch dispatch for instruction tracing, SGX, and other compilers.
- **Prepared function bodies**. In interpreter mode, validation records same-size in-place patches inside loops (and small `<=64B` loop+call functions) using a basic-block sliding window that resets on control flow and unreachable/polymorphic regions. Patches cover direct local offsets (`<256` cells), pre-decoded multi-byte `i32`/`i64` constants, fused `i32`/`i64`/`f64` local-arithmetic/load/store/branch superinstructions, and direct loop backedges/latches. Validation applies these edits to a same-size execution copy shared read-only across interpreter instances. The interpreter decodes one-byte alignment and offset memory operands together and refreshes cached linear memory base/size after `memory.grow` and native host calls.
- **BlockInfo**: Control structure info (`TargetAddr`, `ValueStackPtr`, `CellNum`, `LabelType`).

### 3. Instantiation Flow

After [Wasm resource admission](../runtime/spec.md#wasm-resource-limits),
`Instantiator::instantiate` applies the configured ceilings to instance
maxima without changing module declarations. Order:

1. `instantiateGlobals`: Copy import/internal globals, initialize per `InitExpr`.
2. `instantiateFunctions`: Fill `FunctionInstance` (Native uses FuncPtr, ByteCode uses CodePtr).
3. `instantiateTables`: Set table size, advance element slice pointer per table, and initialize element segments.
4. `instantiateMemories`: Allocate linear memory and run data segment initialization.
5. (Optional) `instantiateWasi`: If WASI is enabled, initialize WASI context.
6. If `StartFuncIdx` exists, execute start function.

### 4. JIT Orchestration

- **performJITCompile(runtime::Module &)**: Dispatch by `RunMode` to Singlepass or Multipass JIT; supports Lazy/Eager modes.
- **performEVMJITCompile(runtime::EVMModule &)** (`ZEN_ENABLE_EVM`): Multipass EVM JIT only; singlepass not supported.

### 5. Bytecode Visitors

- **WASMByteCodeVisitor&lt;IRBuilder&gt;**: Traverses WASM function body, invokes IRBuilder `handle*` for each opcode; supports macro fusion (Compare+If, Compare+BrIf, Compare+Select). On x64 outside dWasm, the Singlepass specialization can also fold masked selects and replace an eligible bit-affine prefix before continuing with ordinary decoding. The x64 Tier-0 visitor can compose small direct-call wrappers with fully proven bit-affine leaves and snapshot an adjacent final local.get directly from the local.tee input when the linear scan proves the local dead. See the [Singlepass specification](../singlepass/spec.md).
- **Immediate decoding**. The interpreter and JIT bytecode visitors decode one-byte LEB128 immediates inline. Longer inputs use the same bounded decoder, including its signed extension and error handling.
- **EVMByteCodeVisitor&lt;IRBuilder&gt;** (`COMPILER` namespace, defined in `action/`): Uses `EVMAnalyzer` for basic block analysis, handles JUMPDEST, dead code, stack-height checks; calls `handleUndefined` or fallback for undefined opcodes.

## External Contracts

### Dependent Modules

| Dependency | Use |
|------------|-----|
| `common` | `ErrorCode`, `WASMType`, `SectionType`, arithmetic/type utilities |
| `runtime` | `Module`, `Instance`, `HostModule`, `EVMModule`, `FunctionInstance`, etc. |
| `utils` | `readLEBNumber`, `validateUTF8String`, `addOverflow`, etc. |
| `entrypoint` | `callNativeGeneral` (Native calls) |
| `singlepass` (optional) | `JITCompiler::compile` |
| `compiler` (optional) | `EagerJITCompiler`, `EagerEVMJITCompiler`, `EVMAnalyzer`, `evm_mir_compiler` |

### Provided Interfaces

- `HostModuleLoader::load()`
- `ModuleLoader::load()`
- `EVMModuleLoader::load()` (`ZEN_ENABLE_EVM`)
- `FunctionLoader::load()`
- `Instantiator::instantiate(Instance &)`
- `performJITCompile(Module &)`, `performEVMJITCompile(EVMModule &)` (`ZEN_ENABLE_EVM`)
- `BaseInterpreter::interpret()`
- `WASMByteCodeVisitor::compile()`, `EVMByteCodeVisitor::compile()` (templates, used by compiler)
- `resolveCheckedArithmeticFunction()` (`ZEN_ENABLE_CHECKED_ARITHMETIC`)

## Invariants and Permissions

### Loading Phase

- `LoaderCommon`'s `Ptr` must not exceed `End`; out-of-bounds throws `UnexpectedEnd`.
- Sections must increase by `SectionOrder`; otherwise `JunkAfterLastSection`.
- Name section must follow Data section.
- `NumInternalFunctions` must equal `NumCodeSegments`; otherwise `FuncCodeInconsistent`.

### Interpretation Execution

- `InterpStack`'s `Top` must not exceed `TopBoundary`.
- Frame allocation failure (stack overflow) returns `nullptr`; caller throws `CallStackExhausted`.
- Under `ZEN_ENABLE_DWASM`, stack usage exceeding `PresetReservedStackSize` throws `DWasmCallStackExceed`.

### Instantiation

- Table/memory/global counts limited by Preset constants; excess throws `TooMany*`. Under `ZEN_ENABLE_DWASM`, `TooManyMemories` and `MemorySizeTooLarge` map to dWasm error codes (`DWasmModuleElementTooLarge` / `DWasmModuleTooLargeInitMemoryPages`) and are thrown via `getError(...)` rather than `getErrorWithPhase(...)` to satisfy `ZEN_ASSERT(!Err.isDWasm())`.
- Element/data segment offset and size must not be out of bounds; otherwise `ElementsSegmentDoesNotFit` / `DataSegmentDoesNotFit`.

## Error Codes

`common::ErrorCode` used by action module mainly from `Load`, `Instantiation`, `Execution` phases:

| Phase | Error Code Examples |
|-------|---------------------|
| Load | `MagicNotDetected`, `UnknownBinaryVersion`, `UnexpectedEnd`, `TooLongName`, `InvalidUTF8Encoding`, `UnknownTypeIdx`, `UnknownFunction`, `IncompatibleImportType`, `TypeMismatch*`, `FuncCodeInconsistent`, `SectionSizeTooLarge`, `ModuleSizeTooLarge`, `UnsupportedOpcode`, `InvalidRawData`, etc. |
| Instantiation | `DataSegmentDoesNotFit`, `ElementsSegmentDoesNotFit`, `MemorySizeTooLarge`, `TooManyMemories`, `MmapFailed`, `DWasmModuleFormatInvalid` |
| Execution | `IntegerOverflow`, `IntegerDivByZero`, `OutOfBoundsMemory`, `InvalidConversionToInteger`, `CallStackExhausted`, `IndirectCallTypeMismatch`, `UndefinedElement`, `Unreachable`, `UninitializedElement`, `GasLimitExceeded`, `EVMStackOverflow`, `EVMStackUnderflow`, `DWasmCallStackExceed` |

## Compatibility Strategy

- **WASM version**: Follow module magic and version fields; only accept `WasmVersion`-matching version.
- **EVM version**: Align `EVMAnalyzer::getRevision()` with EVMC instruction set; undefined opcodes handled by IRBuilder (fallback/interpreter).
- **Optional features**:
  - Host imports link after validation and before instance layout. Missing bindings yield `UnknownImport`; wrong kinds, incompatible limits, invalid initializers or mismatched global types/mutability yield `IncompatibleImportType`.
  - `ZEN_ENABLE_EVM`: `EVMModuleLoader`, `EVMByteCodeVisitor`, `performEVMJITCompile`.
  - `ZEN_ENABLE_CHECKED_ARITHMETIC`: `resolveCheckedArithmeticFunction` and arithmetic Hook.
  - `ZEN_ENABLE_BUILTIN_WASI`: `instantiateWasi`.
  - `ZEN_ENABLE_DWASM`: block depth, local count, opcode count limits and stack cost calculation.

## Cross-References

| Dependency | Description |
|------------|-------------|
| [compiler](../compiler/spec.md) | JIT implementation, IRBuilder, EVM frontend |
| [runtime](../runtime/spec.md) | Module, Instance, HostModule, EVMModule |
| [evm](../evm/spec.md) | EVM execution and Host interface |
| [common](../../../src/common/errors.def) | ErrorCode, WASMType, SectionType, etc. |

| Depended By | Description |
|-------------|-------------|
| runtime | Loading, instantiation, JIT orchestration |
| compiler | performJITCompile, performEVMJITCompile |
| singlepass | WASMByteCodeVisitor |
| evm | EVMModuleLoader |

## Controlled Wasm dispatch

With [execution controls](../runtime/spec.md#wasm-execution-controls), both
interpreter dispatchers and the JIT visitor check interruption and then
charge one fuel unit before each executed Wasm operator. A direct import
entry also costs one unit. Calls charge the call and any executed callee
operators. Loop backedges resume after `loop`. Fallthrough `end` counts;
an `end` used only to unwind a branch target or skip an else arm does not.

Controlled interpreter loads skip opcode fusion. Native code uses a trapping
runtime call; folding, compare fusion and inline decoding that could skip a
check are disabled. Uncontrolled runs keep their optimizations and omit polls.
Fuel is not a stable cross-version gas schedule.
