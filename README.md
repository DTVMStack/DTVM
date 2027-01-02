DTVM
===============

DTVM (DeTerministic Virtual Machine) is a next-generation blockchain virtual machine that addresses critical performance, determinism, and ecosystem compatibility challenges in blockchain networks. Building upon WebAssembly (Wasm) while maintaining full Ethereum Virtual Machine (EVM) ABI compatibility.

[Read the DTVM Technical Paper](https://arxiv.org/abs/2504.16552)

![DTVM Stack Overview](./resources/dtvm_stack_overview.png)

DTVM introduces:

1. **Deterministic JIT Execution Engine with Enhanced Performance**
   * Implements a blockchain-specific Deterministic Middle Intermediate Representation (dMIR) that ensures deterministic execution guarantees
   * Provides modular adaptation layers translating diverse instruction sets (Wasm, EVM, and RISC-V in the future) into unified dMIR
   * Features a hybrid lazy-JIT compilation engine with dynamic optimization levels (O0~O2), optimizing both compilation efficiency and execution speed

2. **EVM ABI Compatibility and Multi-Language Ecosystem Support**
   * The community Wasm profile supports nullable funcref and externref values, multiple tables and indexed indirect calls. Modules using these extensions run in the interpreter even in JIT modes and cannot be precompiled. Use `--disable-reference-types` to opt out; Wasm 1.0 and strict dWasm keep the single MVP table.
   * Maintains compatibility with the latest Solidity 0.8.x specification while supporting six frontend programming languages (Solidity, C/C++, Rust, Java, Golang, and AssemblyScript)
   * Enables cross-language contract interaction capabilities
   * Offers Ethereum ABI compatibility for seamless integration with existing Ethereum ecosystem
   * Provides Web3 SDK support for contract deployment and interaction

3. **TEE-Native Security and Hardware-Optimized Efficiency**
   * Delivers high portability for application-level TEEs such as Intel SGX through a minimized Trusted Computing Base (TCB)
   * Features small codebase and binary library size compared to competitive Wasm implementations, minimizing potential attack surfaces while maintaining security and efficiency
   * Utilizes modern processor registers and exception handling mechanisms to address specialized requirements such as gas metering and boundary checks in JIT compilation

4. **[SmartCogent](https://smartcogent.zan.top/): AI-Powered Smart Contract Development and Auditing**
   * Integrates code generation, security auditing, and repair workflows
   * Achieves 80%+ vulnerability detection accuracy and 85%+ automated repair success rates
   * Implements retrieval-augmented generation for smart contract lifecycle automation
   * Enhances development productivity and security

![SmartCogent Overflow](./resources/smart_cogent_overflow.png)


> For more information about SmartCogent, including an *introduction video* and *detailed documentation*, please visit [SmartCogent website](https://smartcogent.zan.top/).
> You can also apply for a *trial license* there to experience SmartCogent's *powerful features* firsthand.


The DTVM Engine introduces a Lazy-JIT compilation framework(code name is **ZetaEngine**) with Wasm runtime environment.

**ZetaEngine** is specifically tailored for blockchain smart contract environments, providing a high-performance, secure, and cross-platform deterministic execution runtime. It offers a comprehensive suite of blockchain-specific design features, addressing the unique challenges of distributed computing and smart contract execution. The engine delivers exceptional performance, robust security mechanisms, and guaranteed cross-platform consistency critical for blockchain and decentralized application (dApp) ecosystems.

![DTVM Compile Framework](./resources/dtvm_lazy_jit.png)

# Introduction

ZetaEngine currently supports three execution modes: `lazy-jit` mode (also known as `multipass`, which includes `FLAT` and `FLAS` modes), `singlepass` mode, and `interpreter` mode.

**FLAT Mode** : Function Level fAst Transpile mode

**FLAS Mode**: Function Level Adaptive hot-Switching mode

C++ embedders can register [host globals, memories and funcref tables](docs/modules/runtime/spec.md) with `Runtime::registerHostImport` before loading a Wasm module. Each instance receives its own copy of the host initializers.

ZetaEngine provides comprehensive programming interfaces in C++, C, and Rust, enabling seamless integration as both a library and a command-line tool for Wasm execution.

To bound unmodified Wasm, use `dtvm module.wasm -f run --gas-limit 100000`.
This keeps the requested interpreter or JIT mode. C++ embedders can
also [cancel execution from another thread](docs/modules/runtime/spec.md#wasm-execution-controls).
Additionally, it offers native support for Intel SGX enclaves, ensuring secure execution in trusted environments.

With the community Wasm feature profile, functions can return multiple numeric
values in declaration order in all three modes. C callers can query the arity
with `ZenGetWasmResultCount` and use `ZenCallWasmFuncByNameWithCapacity` or
`ZenCallWasmFuncByIdxWithCapacity`. The original one-slot calls reject larger
results before execution. A multi-result host callback returns `void` and calls
`ZenSetWasmResults` after any nested calls, passing its registered address and
typed values. See the [host callback example](src/tests/c_api_tests.cpp).

<a name="teEUv"></a>
## Build
<a name="fj3o5"></a>

### Lazy JIT

The Lazy-JIT compilation framework (ZetaEngine) incorporates two execution modes: FLAT mode for rapid execution and FLAS mode for optimized performance. These modes can seamlessly switch between each other when Lazy-JIT is enabled.

`Lazy JIT` relies on `LLVM` 15 for code generation. You can install llvm-15 by download pre-built llvm 15 from github.

**Linux ARM64 or Apple Silicon:** follow the [native LLVM 15 build and self-check](docs/start.md#native-arm64-multipass)
for Wasm and EVM. The example below is for x86-64 Wasm.

```cpp
cmake -B build -DCMAKE_BUILD_TYPE=Debug -DZEN_ENABLE_MULTIPASS_JIT=ON -DLLVM_DIR=<llvm-path>/lib/cmake/llvm -DLLVM_SYS_150_PREFIX=<llvm-path>
cmake --build build
```

Consult: [docs/user-guide.md](docs/user-guide.md) for other CMake options.

MultiPass and Wasm Lazy JIT support x86-64 and ARM64. On Linux ARM64 and Apple Silicon, use LLVM 15 with the native AArch64 target and build with `-DZEN_ENABLE_SINGLEPASS_JIT=OFF`. The ARM64 backend uses explicit trap checks and atomic lazy dispatch slots. Private tiering and loop OSR are off by default on ARM64. With both enabled, OSR takes priority for eligible loops. For opt-in ARM64 Wasm loop OSR, build both JITs with EVM off, enable multithreaded Lazy JIT and set `RuntimeConfig::EnableLazyLoopOSR` on the runtime. See [SinglePass](docs/modules/singlepass/spec.md#arm64-loop-osr).

Community Wasm modules using nullable references and multiple tables run natively in eager and lazy MultiPass. Use the original Wasm: reference modules cannot be precompiled or loaded as SinglePass images. Wasm 1.0 and dWasm retain their single fixed table and reject reference instructions.

For EVM MultiPass on either architecture, opt in to register-based gas accounting with `-DZEN_ENABLE_EVM_GAS_REGISTER=ON` (default OFF). ARM64 uses LLVM register allocation, not a fixed register.

For hardened Apple Silicon applications, add `-DZEN_ENABLE_MAP_JIT=ON` to
the MultiPass-only build and sign the executable with the
`com.apple.security.cs.allow-jit` entitlement. DTVM needs the process's
single JIT mapping (1 GiB virtual arena); this option is not for processes
that already allocate one. It does not require unsigned executable memory
or disabling library validation. Enable `ZEN_ENABLE_DUMP_CALL_STACK` for
Wasm guest traces (disables guest inlining on this backend).

With multithreaded Lazy JIT, private Wasm loop helpers can optionally upgrade
from FastRA to Greedy on x86-64 or from fast to optimized LLVM code generation
on ARM64. Both use call heat, bounded loop sampling and a per-module compilation budget:

```sh
dtvm -m multipass --enable-multipass-lazy --enable-lazy-private-tiering program.wasm
```

This experimental policy is disabled by default. Use `--lazy-tier-policy`
(`calls`, `loops`, `budgeted`) for comparisons; see the
[design and measurements](docs/changes/2026-11-06-private-loop-tiering/README.md)
for x86 eligibility, budget controls and limitations. The
[LLVM policy](docs/changes/2026-12-26-arm64-private-tiering/README.md)
uses local count instead of measured spills and changes only future calls.

### Other Modes

Experimental Core memory64 is available with `-m interpreter --wasm-profile community`.
One module-defined memory can use i64 addresses, scalar loads/stores and i64
`memory.size`/`memory.grow`. The existing allocation limits still apply:
declarations cannot exceed 65,536 pages and growth to 4 GiB fails. Memory64
imports, active data segments, bulk memory operations and SIMD instructions
are not supported. Both JITs, Wasm 1.0 and strict dWasm reject memory64.

Fixed-width Core Wasm SIMD is experimental. Configure with
`-DZEN_ENABLE_WASM_SIMD=ON -DZEN_ENABLE_SINGLEPASS_JIT=OFF` for the
community interpreter. Both JITs and dWasm must be off. The Wasm 1.0 and
dWasm strict profiles reject SIMD even in this build. See the
[build options](docs/user-guide.md) for embedding requirements.

DTVM also provides a standalone singlepass JIT and an interpreter by default. User can try this simple version via below instructions

***Singlepass JIT***

Singlepass JIT mode offers a lightweight alternative that doesn't require LLVM installation. It provides cross-platform compatibility, supporting both x86 and ARM64 architectures for flexible deployment options.

Build commands:

```cpp
cmake -B build -DCMAKE_BUILD_TYPE=Debug -DZEN_ENABLE_SINGLEPASS_JIT=ON
cmake --build build
```
For more CMake options, consult:[docs/user-guide.md](docs/user-guide.md)
<a name="keF6Z"></a>

***Interpreter***

Build commands:

```cpp
cmake -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
```

For more CMake options, consult: [docs/user-guide.md](docs/user-guide.md)

<a name="p1COz"></a>

## Use as a C/C++ library

You can include the `src/zetaengine.h` or `src/zetaengine-c.h` in you projects, and link the built `libzetaengine.a` to use ZetaEngine in your C/C++ project.

Refer to the `example/c_api/main.c` file for an example of how to incorporate ZetaEngine into a C project.

The experimental [C++ component loader](docs/modules/action/spec.md#closed-component-loader)
supports scalars, UTF-8 strings, `list<u8>`, and named records and variants
in synchronous exports from one self-contained core module. Records have
1–16 `u32` fields; variants have 1–16 cases with optional `u32` payloads.
Hosts can check a WIT world export subset and call inline interface functions
with scalar, string or `list<u8>` signatures via C++ descriptors.
Flat exports also support [local i32 resources](docs/modules/action/spec.md#local-resources):
direct creation and drop, and synchronous borrows into the defining instance.
An opt-in [WASI 0.2.0 subset](docs/modules/action/spec.md#wasi-020-component-imports)
adds CLI, streams, polling, virtual duration timers, opt-in terminal handles
and deterministic DNS, TCP and HTTP fixtures.
This does not provide general `wasm32-wasip2` support or change the CLI.

### Wasm resource limits (C++)

Set inclusive limits before creating the runtime:

```cpp
zen::runtime::RuntimeConfig config;
config.MaxWasmMemoryPages = 64;         // 4 MiB per linear memory
config.MaxWasmTableElements = 1024;     // per table
config.MaxWasmInstancesPerIsolation = 8;
auto runtime = zen::runtime::Runtime::newRuntime(config);
```

Each field defaults to `UINT32_MAX` (no additional restriction). Zero is
a real limit. Oversized minima or a full isolation fail instantiation;
denied `memory.grow` returns -1 without changing memory. See the
[runtime contract](docs/modules/runtime/spec.md#wasm-resource-limits).

## Use as a Rust library

Refer to [rust_crate/README.md](rust_crate/README.md) for more details.

## DTVM Contract SDKs

DTVM provides official SDKs for developing smart contracts in different programming languages:

### C++ Contract SDK
The [DTVM C++ SDK](https://github.com/DTVMStack/DTVM_CppSDK) provides a comprehensive set of tools and libraries for developing smart contracts in C++. It includes:
- Standard contract templates and examples
- Development tools and utilities
- Testing framework
- Documentation and guides

### Solidity Contract SDK
The [DTVM Solidity SDK](https://github.com/DTVMStack/DTVM_SolSDK) enables developers to write smart contracts in Solidity while maintaining compatibility with the DTVM ecosystem. It features:
- Ethereum ABI compatibility
- Standard contract interfaces
- Development tools and utilities
- Testing framework
- Documentation and guides

<a name="p8TeO"></a>
## Command-Line Execution
Execute a `wasm` file using `dtvm` as follows:
```cpp
dtvm -f add i32.wasm --args "2" "3"

dtvm i32.wasm --repl
webassembly>add 1 1
0x2:i32

dtvm --dir . -f add i32.wasm --args "3" "1"
0x4:i32

dtvm --mode interpreter i32.wasm

dtvm --mode singlepass i32.wasm

dtvm --mode multipass i32.wasm

```
Refer to [docs/user-guide.md](docs/user-guide.md) for command-line arguments.

### Precompiled Wasm

On Linux x86-64, Linux ARM64 and Apple Silicon, compile once with SinglePass
and run the result in a new process on the same target.
**Only load artifacts you trust as native executables.**

```sh
dtvm i32.wasm --precompile i32.dtvm
dtvm i32.dtvm --load-precompiled -f add --args 2 3
```

See [artifact compatibility and the C++ API](docs/user-guide.md#precompiled-wasm).

## Roadmap

DTVM is continuously evolving to support more instruction sets and provide enhanced functionality. Our upcoming development plans include:

1. **EVM Bytecode Support**
   * Implementation of EVM bytecode as an input program format
   * Development of EVM->dMIR translation layer
   * EVMRuntime for executing EVM bytecode directly
   * With this addition, DTVM will function as a complete EVM JIT virtual machine

2. **RISC-V Instruction Set Support**
   * Addition of RISC-V instruction set as an input program format
   * Development of RISC-V->dMIR translation layer
   * RISCVRuntime for executing RISC-V instructions
   * This will enable DTVM to serve as a RISC-V JIT virtual machine

These enhancements will significantly expand DTVM's versatility, allowing it to function not only as a WebAssembly VM but also as a full-featured EVM JIT and RISC-V JIT virtual machine with the same deterministic guarantees and performance optimizations.

We welcome interested developers to join us in implementing these features and expanding DTVM's capabilities. If you're interested in contributing to any of these roadmap items, please reach out to the maintainers or check the issues labeled with "roadmap" in our repository.

## Contributing

We welcome contributions to DTVM! Before contributing, please read our [Contributing Guidelines](CONTRIBUTING.md).

<a name="Ry0Ak"></a>
## Test
<a name="dHXF2"></a>
### Specification Tests （UT）
Enable `ZEN_ENABLE_SPEC_TEST` during compilation.

<a name="kjNq3"></a>
#### Execute All Cases

```cpp
cd build
ctest --verbose

or

./build/specUnitTests 0  // interpreter mode

./build/specUnitTests 1  // singlepass mode

./build/specUnitTests 2  // multipass mode
```
<a name="GDqeE"></a>
#### Execute a Single Case
When testing a single case, specify the case name (without the `.wast` suffix):

```cpp
./build/specUnitTests i32 0  // interpreter mode

./build/specUnitTests i32 1  // singlepass mode

./build/specUnitTests i32 2  // multipass mode
```
<a name="LZOpW"></a>
#### Custom wast Case Testing
For custom `wast` tests, create a new directory under `tests/spec` and place your test there. For example, <br /> if the relative path is `tests/spec/mytest/demo.wast`, run:

```cpp
./build/specUnitTests mytest/demo <0/1/2>
```

***Notice***

This project incorporates various third-party components, each under their respective open source licenses. For a comprehensive list of these components and the associated license information, please refer to the `NOTICE` file.
