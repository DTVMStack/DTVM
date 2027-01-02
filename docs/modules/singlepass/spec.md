# singlepass Module Specification

> Directory: `src/singlepass/`

## Boundaries and Responsibilities

The singlepass module is DTVM's **single-pass JIT compiler**; responsibilities:

1. **Input**: Takes loaded WASM module (`runtime::Module`); compiles **internal functions** only (no imports)
2. **Output**: Generates directly executable native code in module's `JITCodeMemPool`; writes `CodeEntry::JITCodePtr` for each function entry
3. **Scope**: WASM only; no EVM/dMIR; uses AsmJit; x64 and AArch64 backends
4. **Compilation**: Single pass over WASM bytecode; driven by `action::WASMByteCodeVisitor`; generates while traversing; no intermediate IR
5. **Out of scope**: Module loading, verification, interpretation, EVM execution; handled by `runtime`, `compiler`, `evm`, etc.

## Core Concepts

### Compilation Pipeline

1. **Init**: `OnePassCompiler::initModule()` inits DataLayout, CodePatcher, ABI
2. **Per-function compilation**. Generate code via `WASMByteCodeVisitor` and the platform code generator. Record each function's entry offset within its `asmjit::CodeHolder`.
3. **Flatten**. Flatten each holder and resolve its label links.
4. **Memory allocation**. Allocate a buffer from `Mod->getJITCodeMemPool()`, relocate and copy each holder, and record the function entry points in module order.
5. **Code patching**: `CodePatcher::finalizeModule()` patches in-module `call` instructions (same-module calls)
6. **Execute permission**: After `mprotect(JITCode, CodeSize, PROT_READ | PROT_EXEC)`, set module JIT code and size

On Linux x64, modules with at least 128 internal functions group up to
64 consecutive functions or 512 KiB of Wasm into one holder. A function
larger than the byte limit gets its own holder. Sharing a holder lets its
functions share the code buffer, label allocator, and external address table.
Small modules, SGX, other platforms, and builds with instruction logging use
one holder per function.

Singlepass can compile two contiguous ranges of groups concurrently on
Linux x64. The split is between groups near the Wasm byte midpoint. Each
range owns its compiler and patch records. Group boundaries, native code
placement, and relocation order follow the module order for serial and
parallel compilation.

On Linux x64 (non-SGX, without Singlepass JIT logging or Linux perf),
modules with at least 64 internal functions use on-demand lazy Singlepass
compilation (`LazySinglepassCompiler`). `JITCompiler::compile()` emits a
shared x64 register-saving resolver (preserving all GPRs including `r12`–`r15`
and `rbx`, plus `fxsave64`/`fxrstor64` SSE/MXCSR state) and a 16-byte stub
array (`jmp +0` + `call Resolver`) pointing each `CodeEntry::JITCodePtr` to
its stub. On first call to a function, the resolver serializes compilation
under a module mutex, reuses a persistent `OnePassCompiler` and soft-reset
`asmjit::CodeHolder`, packs the compiled body at 16-byte alignment in 64 KiB
executable slabs (updating `Module::JITCodeSize` before publishing so trap
backtraces cover all compiled slabs), patches its direct calls, and atomically
rewrites the stub's 5-byte `jmp rel32` to the compiled body. Smaller modules
(< 64 internal functions), SGX, other platforms, and perf/logging builds retain
the eager compilation path.

### Architecture Abstraction

- **OnePassCompiler\<Impl\>**: Template-driven; `Impl` provides `OnePassABI`, `OnePassDataLayout`, `CodePatcher`, `OnePassCodeGenImpl`
- **x64**: `X86OnePassCompiler`; AMD64 SysV ABI; fixed regs (e.g. r15=instance, r14=global, r13=memory_base, r12=memory_size, rbx=gas)
- **a64**: `A64OnePassCompiler`; AArch64 ABI; corresponding regs (e.g. x28=instance, x27=global, x26=memory_base, x25=memory_size, x22=gas)

### Stack and Data Layout

- **Globals**: Laid out per Module import/internal order; accessed via `global_base + offset`
- **Locals**: DataLayout assigns parameters to ABI registers where available and gives other locals stack slots. On x64, selected floating-point loop locals can stay in XMM8 through XMM10 for the life of the function. The call sequence saves and restores those registers with the other occupied floating-point temporaries.
- **Temporary space**: Scoped temp regs (short-lived) vs Temp regs (across bytecode); stack temps from `getTempStackOperand`

On x64, each function pools the first eight distinct scalar floating-point
literals in first occurrence order. The pool follows the return and trap
paths. Consumers read pooled values through RIP-relative memory operands.
After the pool fills, later uses can reuse its entries. A new literal uses
one full-width store to a temporary stack slot. Both paths preserve exact
bits, including signed zeros and NaN payloads. Finalization binds all
literal labels before flattening and relocation.

On both backends, f32 and f64 add, sub, mul, div, min, max, sqrt, ceil,
floor, trunc, nearest, promote and demote produce positive canonical NaNs
(`0x7fc00000` or `0x7ff8000000000000`) before the next instruction can
observe the bits. Adjacent same-width add/sub/mul operations, optionally
separated by one constant of that width, can share the final NaN check:
the intermediate has one consumer and a NaN necessarily propagates.
No rounding steps are fused. Reinterpretation, abs, neg and copysign preserve payloads.

The x64 backend reduces unsigned `i32` and `i64` division and remainder by
eligible immediate constants to shifts, masks, or compact reciprocal
multiplication. For `i64` the optimized literal is positive and fits its
signed 32-bit immediate representation. Zero divisors retain the ordinary
trap path.

For signed integer division and remainder by a power of two that fits the
x64 immediate operand, the backend biases negative dividends to round
toward zero. Division by `-1` retains the overflow check. Remainder
by `1` or `-1` returns zero after evaluating the dividend.
For other nonzero signed immediates the backend multiplies by a rounded-up
reciprocal of the magnitude, corrects negative dividends toward zero,
and negates only the quotient for negative divisors.

The x64 backend can consume an integer comparison's flags directly in an
integer `select`. It shares conditional move lowering with ordinary
integer selects and preserves evaluation of both guest operands.
Outside dWasm, an immediate i32 mask applied to a temporary register
immediately before an untyped integer select can use TEST and CMOV.
Masks of at most 255 use the low byte, including the high bit of that byte.

#### Bit-affine integer prefixes

Outside dWasm, standalone x64 Singlepass and Lazy Tier-0 may combine a
straight-line sequence of conditional XORs in validated Wasm. Each bit
is represented by a constant and a set of input bits to XOR. A select
is eligible only when its operands differ by a constant and its
condition has at most one potentially nonzero bit. Equality uses the
same test on the XOR of its inputs. Shift counts wrap modulo 32.

Leaf analysis is bounded to 768 bytes, two i32 inputs, four locals including
parameters and eight stack values. The visitor requires at least 24
integer arithmetic instructions in the function, four selects before
the cut and a single stack result. Skipped local writes must be dead
before the first subsequent read. No guest memory operations, calls,
loops, gas charges or checked arithmetic are folded. The plan may
use one parity broadcast and up to six masked shifts. It must reduce
the estimated cost by at least half. It uses ordinary instruction
handlers, including the software fallback for POPCNT. Unsupported or
unprofitable input continues through ordinary decoding without
partially applying a plan.

If several masked terms use the same XOR of two inputs, retain one
temporary until the last term and copy it before masking. Terms that select
the same single bit can share a shift to bit zero. Multiplying that zero or
one by the union of distinct destination bits gives their exact XOR.

#### Composing integer calls

With hardware stack probes and checked arithmetic disabled, x64 Lazy
Tier-0 outside dWasm can apply the same analysis to a straight-line
wrapper of at most 64 bytes with one or two direct calls. Accept only
internal leaves satisfying the bounds above. Substitute the caller's
expressions for parameters so known zero bits and constants can prove
a select or equality. Require a single i32 result, complete evaluation
of each function through its final end, at least four selects in total
and the same cost threshold. Callee locals start fresh on each call.

Allow up to eight masked shifts for the composed result. Try the bitwise
majority of the three densest output rows as a shared parity. XOR out
that parity only where it reduces the residual input count. The entire
plan uses caller parameters and ordinary instruction handlers. No extra
frame, tier counter or call is emitted for these pure leaves. A rejected
plan emits nothing and ordinary decoding resumes at the wrapper entry.

If two or more pairs of shifts have identical input masks within
each pair and adjacent shift amounts, combine their lower terms with
XOR and apply the extra left shift once. Every masked bit already has
a valid destination in both terms. Keep single-bit broadcasts separate.
For a common mask K, require B = A & K for the two input masks A and B
in every term, including parity. Then x XOR (y & K) can be computed
once for all terms. Otherwise share only inputs with equal masks.

#### Fixed registers and return values

On x64 outside dWasm, Tier-0 initializes and preserves the memory and
global base registers only for functions with corresponding direct accesses
recorded during validation. The memory size register is needed only with
software bounds checks. Gas lives in the instance. The caller still reloads
its memory registers after any direct or indirect call when it uses them,
including a call to a wrapper whose callee may grow memory. The ABI,
reserved slots and offsets stay unchanged.

For both x64 Singlepass and Tier-0 outside dWasm, a single temporary
register result can pass directly from the final fallthrough to the epilog.
A branch targeting the function exit or any branch table retains the
original result slot. This keeps every edge of a join consistent.

#### Inline integer leaves

On x64 outside dWasm, Lazy Tier-0 may replay a validated direct callee
using the ordinary instruction handlers. Each candidate is at most 24
bytes and the caller spends up to 128 bytes scanning candidate bodies.
Accept up to four integer parameters, a single integer result, no declared
locals and only parameter reads, integer constants, wrapping add, subtract,
multiply, shifts, rotates and bitwise operations. Integer division and
remainder are also allowed immediately after a parameter read when the
caller supplies a nonzero immediate divisor. Signed division by -1 retains
the call because the minimum signed dividend would overflow. Repeated
reads of any immediate argument reuse the immediate. Calls, gas charges,
traps, globals and memory operations retain the original call path.

A temporary register remains owned until the final read, with copies made
for earlier reads. Unread arguments are released at entry. A spilled
argument forces a call to preserve LIFO allocation. The callee has no frame
or dispatch counter at that site. The caller retains stack checks and
accounts for any extra temporaries in its own frame.

#### Loop local registers

Standalone SinglePass can reserve a register for a single f32 loop local
as well as f64. On AArch64, functions with floating-point operations
outside the self-contained ABI and loop OSR can use v7 if not occupied
by parameters and x9–x11 for ranked integer locals with hardware bounds
checks. Calls preserve occupied temporaries.

A register local may be updated in place for a straight-line sequence
of same-width constant adds, subtracts and multiplies ending in a set
of that same local. No other operand can read the partially updated
value. The last operation still checks for NaN before the local write.

On x64 a register accumulator can also stay in its home while a read-only
right operand is computed. Only local reads, address adds, float loads and
multiplies are allowed. The final add consumes the accumulator and the
single right operand, immediately updating that same local. A tee is
allowed only before a store of the result. Loads retain their trap order.

With hardware bounds checks on x64, standalone Singlepass can keep up to
three integer locals read before an update in a loop in registers. The
callee preserves the first home (`r12`); calls save and restore `r10` and
`r11` as live temporaries when used for the other two.

On x64 outside dWasm, Tier-0 can reserve `r10` for the first declared
i32 local that advances through `local.get p`, `i32.load`, and
`local.set p` or `local.tee p` in a loop with single-byte immediates.
With hardware bounds checks, a second local used in a nearby equality
test, optionally after a constant mask, can occupy `r12`. The key may
change between iterations. Assignments still update the register. With
software checks, `r12` retains the memory size.

Calls preserve these homes and OSR copies their current values to the
continuation slots. An immediately following load can use the register
directly as its address index. This shortcut excludes ABI parameters and
inlined operands. Both memory modes retain the normal bounds checks.
No guest memory value is cached across blocks.

In software bounds-check mode (`UseSoftMemCheck`), both x64 and AArch64
backends elide dynamic bounds checks for constant-base accesses when the module
declares exactly one internal (non-imported) memory and
`zext64(Base) + Offset + AccessSize <= InitSize * 64 KiB` (static `min_size`
elimination, since linear memory can only grow). On x64, constant-base accesses
with `End > UINT32_MAX` emit an unconditional trap; accesses that fit in signed
32-bit immediate range compare 64-bit `r12` against `int32_t(End)` and larger
in-range constants compare `r12d` against `uint32_t(End)`.

### Exceptions and Traps

- **WASM traps**: Handled by software checks or CPU exception (`ZEN_ENABLE_CPU_EXCEPTION`)
- **Exception labels**: `CurFuncState.ExceptLabels` maps `ErrorCode` to `asmjit::Label`; `ExceptionExitLabel` for return to interpreter/parent frame
- **Stack overflow**: Prolog checks `JITStackBoundary` (or dWASM `StackCost`); overflow triggers `CallStackExhausted`

## External Contracts

### Dependent Modules

| Module | Use |
|--------|-----|
| `runtime` | `Module`, `Instance`, `CodeEntry`, `TypeEntry`, `MemoryInstance`, `TableInstance` |
| `action` | `WASMByteCodeVisitor`; traverses WASM bytecode and calls CodeGen |
| `common` | `ErrorCode`, `WASMType`, `BinaryOperator`, `CompareOperator`, `UnaryOperator`, type utilities |
| `platform` | `mprotect` for executable memory |
| `utils` | `Statistics`, `JitDumpWriter` (optional) |

### Instance Layout Assumptions

Module validates `Instance` key member offsets with `ZEN_STATIC_ASSERT`:

- `GlobalVarData` = 0x40
- `Memories` = 0x50
- `MemoryInstance::MemBase` = 0x10
- `MemoryInstance::MemSize` = 0x08
- `JITStackSize` = 0x68
- `JITStackBoundary` = 0x70

Update these assertions when changing `Instance` layout.

### Calling Convention

- First parameter is always `Instance*` (module instance pointer)
- Other params follow platform ABI (x64: SysV; a64: AArch64); integers and floats use corresponding param regs or stack

## Invariants and Permissions

### Compile-Time Invariants

- `NumInternalFunctions > 0`
- Each `CodeEntry` and `TypeEntry` non-null
- `CodeHolder` must have `flatten` and `resolveUnresolvedLinks` done before `compile()` returns
- Internal `call` targets known at `finalizeModule`; patch offset and target within `INT32_MAX`

### Runtime Assumptions

- JIT code pages already `mprotect`ed to `PROT_READ | PROT_EXEC`
- Before JIT call, `Instance`'s `Memories`, `Tables`, `JITFuncPtrs`, etc. correctly initialized
- Gas: `Instance::Gas` valid before call; JIT maintains via `loadGasVal`/`saveGasVal` and `subGasVal`

### Register Usage Convention

- **Fixed**: instance, global_base, memory_base, memory_size, gas, call_target assigned by ABI
- **Callee-saved**: Save in prolog, restore in epilog (x64 e.g. rbx, r12–r15)
- **Scoped / Temp**: Tracked by MachineState; avoid clobber across calls

## Error Codes

| Error Code | Meaning | Trigger |
|------------|---------|---------|
| `AsmJitFailed` | AsmJit emission failure | `OnePassErrorHandler::handleError` |
| `MmapFailed` | JIT code memory allocation failed | `CodeMemPool.allocate` returns null |
| `CallStackExhausted` | Stack overflow | Prolog stack boundary check |
| `OutOfBoundsMemory` | Memory out of bounds | load/store in software memory-check mode |
| `UndefinedElement` | Table out of bounds | call_indirect table index check |
| `UninitializedElement` | Table entry uninitialized | call_indirect entry is -1 |
| `IndirectCallTypeMismatch` | Indirect call type mismatch | call_indirect type check |
| `IntegerOverflow` | Integer overflow | checked arithmetic, div-by-zero paths |
| `IntegerDivByZero` | Integer division by zero | idiv/rem divisor 0 |
| `InvalidConversionToInteger` | Invalid float to integer | NaN or out of range |
| `GasLimitExceeded` | Gas exhausted | `handleGasCall` check |
| `Unreachable` | Unreachable instruction | `handleUnreachableImpl` |

## Compatibility Strategy

### Build Options

- **`ZEN_BUILD_TARGET_X86_64`**: x64 backend
- **`ZEN_BUILD_TARGET_AARCH64`**: AArch64 backend
- **`ZEN_ENABLE_SINGLEPASS_JIT`**: Enable singlepass JIT (CMake)
- **`ZEN_ENABLE_SINGLEPASS_JIT_LOGGING`**: AsmJit debug logs
- **`ZEN_ENABLE_CPU_EXCEPTION`**: CPU exception for WASM traps
- **`ZEN_ENABLE_DWASM`**: dWASM extensions (StackCost, InHostAPI)
- **`ZEN_ENABLE_STACK_CHECK_CPU`**: CPU-based stack overflow check (guard page pre-access)
- **`ZEN_ENABLE_LINUX_PERF`**: Generate perf JIT map

### Platform Differences

- x64: Uses LZCNT/TZCNT/POPCNT; software fallback if missing (e.g. BSR+cmov, SWAR popcount)
- AArch64: Similar structure; ABI and reg allocation implemented separately

### Relation to Multipass

- Eager/lazy Singlepass mode and Multipass mode remain separately selectable runtime modes
- On Linux x64 (without SGX, Linux perf, JIT logging, or call-stack dumping), multithreaded Lazy Multipass may use `Tier0SinglepassCompiler` as an on-demand Tier-0 backend for cold demanded functions that do not qualify for initial Multipass GreedyRA or looping export compilation, decided in O(1) from validation-stage `CodeEntry::Summary`
- Opt-in private tiering (`--enable-lazy-private-tiering`) cooperates with `Tier0SinglepassCompiler`: non-candidate cold helpers compile directly to Tier-0 without entry gates, while eligible private looping helpers start on Tier-0 behind an entry counter gate and promote to background Multipass profiling/GreedyRA when hot
- Continuation-based Loop OSR requires an empty evaluation stack. Eligible
  x64 Tier-0 loops use a countdown poll and a shared stub to marshal the
  current values of locals from their stack or register homes.
- Outside dWasm, a first loop with a nonempty evaluation stack can instead
  use a promotion-only site. Count entries before binding the backedge
  label, at most once per invocation. The entry budget comes from
  `osrPromotionReentries`, including the function-size and loop-count
  policy. The OSR iteration threshold is for continuations. The entry
  counter needs no continuation or per-iteration poll. The site is omitted
  when loop OSR or promotion is disabled, the site limit has been reached,
  the function uses indirect calls, or the policy declines the function.
  Only the thread decrementing to zero requests a background compile.
  The normal compile-status transition deduplicates requests with other
  promotion sites. The current call resumes in Tier-0 with its operands
  intact. Only later calls can use the new entry.
- `Tier0SinglepassCompiler` compiles with `SelfContainedABI = true`: it preserves SysV callee-saved GPRs (`rbx`, `r12`–`r15`), initializes pinned base registers from `rdi` (`Instance*`), updates `Instance::Gas` in memory, propagates traps via `Instance::Err.ErrCode`, reloads linear-memory base/size after calls, allocates bodies from `Module::getJITCodeMemPool()` in 64 KiB slabs, and patches direct internal calls to the Multipass lazy stubs so monotonic stub upgrades to background GreedyRA apply transparently
- With hardware stack probing and dWasm disabled, x64 Tier-0 may leave
  `rbx` and `r12` through `r15` untouched for validated leaves of at most
  768 bytes. The scan accepts only local access, integer constants, select
  and a subset of non-trapping integer operations. The temporary registers
  for these instructions are caller-saved. Calls, control flow, instance
  access and any unrecognized opcode use the normal frame setup. The frame
  size, stack probe, argument locations and result ABI stay unchanged.
  Both memory bounds modes use this rule.
- In those leaves, record reads before the first write for the first
  32 combined parameter and local indices. Omit parameter stores and
  zero initialization only for tracked entry values proven dead. Keep
  other slots and their offsets unchanged. Live integer parameters in
  RSI stay there. Move live RDX to R10 before using RDX as scratch.
  Both homes stay reserved for the function. Each local read still
  snapshots the value so a later assignment cannot alter a stack operand.

- The same bounded scan records the last read offset per tracked index
  in eligible leaves and straight-line wrappers. For a temporary integer
  register followed by local.tee and the final local.get of the same
  slot, copy the register into a distinct temporary for the second value.
  Omit the dead local write. Inline bodies, untracked indices, later reads
  and unsupported encodings use the ordinary visitor. This does not assume
  any register survives a call or a change of compilation tier.

## Cross-References

| Dependency | Description |
|------------|-------------|
| [compiler](../compiler/spec.md) | Compiler overview |
| [runtime](../runtime/spec.md) | Module, Instance, CodeEntry, TypeEntry |
| [action](../action/spec.md) | WASMByteCodeVisitor |
| [common](../common/spec.md) | ErrorCode, WASMType, operators |
| [platform](../platform/spec.md) | mprotect |
| [utils](../utils/spec.md) | Statistics, JitDumpWriter |

| Depended By | Description |
|-------------|-------------|
| action | performJITCompile, WASMByteCodeVisitor driver |

- Data model: `data-model.md`
- Build: `docs/start.md` (`ZEN_ENABLE_SINGLEPASS_JIT`)

### ARM64 loop OSR

Wasm-only builds with both JITs support opt-in loop OSR for private,
directly called helpers in multithreaded Lazy mode. Set
`RuntimeConfig::EnableLazyLoopOSR = true` (ARM64 default: false).
The optimized tier, worker pool and a nonzero site budget must be available.
As on x64, indirect calls, live evaluation operands, multi-value loop
parameters, oversized bodies and large local sets exclude transfers.
The threshold counts loop headers per activation, not across instances.
SinglePass spills parameters and locals in the frame. A cold poll requests
background compilation and resumes on a miss. On a hit the shared stub
passes the instance and raw eight-byte slots to LLVM, then returns directly
through the preserved frame. Direct calls use stable lazy stubs.

Build target `nativeLoopOSR` and pass it the output of
`wat2wasm tests/wast/multipass/arm_loop_osr.wat -o osr.wasm`.
It checks the LLVM entry counter as well as values and prints same-host
first-call medians. This is a synthetic loop comparison, not an
application-level performance claim.

## Precompiled Wasm

Linux x86-64 and native Linux/macOS ARM64 precompilation emit eager code
into a non-executable image. On x86-64 preserve relative calls, encode absolute
labels as tagged image offsets and use symbolic import indices and helper IDs
in external call slots. Rebase these before execution. Unknown relocations
fail compilation.

On ARM64, imports and internal calls use the instance function table. Helper
calls load inline symbolic slots with PC-relative addressing. Relocate these
slots and absolute branch table labels before flushing the instruction cache.

### Opt-in fixed-width SIMD

With `ZEN_ENABLE_WASM_SIMD`, the visitor consumes the same validated
immediates as the loader. Vector parameters use the FP register sequence,
then 16-byte aligned slots. Single returns use XMM0 or Q0; multiple
results use instance slots. Unaligned globals must use unaligned-safe moves.

Packed integer arithmetic, comparisons and logic use SSE2 or NEON.
Other operations pass up to three operands in 16-byte slots to a native
helper sharing the scalar lane semantics, including deterministic floating
point and widened memory checks. This is not a transfer to the interpreter.
Neither relaxed SIMD nor the dWasm and Wasm 1.0 profiles are enabled by this.
