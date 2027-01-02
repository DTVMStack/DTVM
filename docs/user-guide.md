<a name="RKIDy"></a>
## Compilation and Build
The current features of `ZetaEngine` are controlled using macros. The main macro switches in the code are as follows:

| Macro | Description | Default Value |
| --- | --- | --- |
| ZEN_ENABLE_ASAN | Enable ASAN to check for memory leaks | OFF |
| ZEN_ENABLE_DUMP_CALL_STACK | Enable call stack dumping on exceptions | OFF |
| ZEN_ENABLE_SINGLEPASS_JIT | Enable Wasm single-pass JIT | ON |
| ZEN_ENABLE_EVM | Enable EVM support; requires `ZEN_ENABLE_SINGLEPASS_JIT=OFF` | OFF |
| ZEN_ENABLE_MULTIPASS_JIT | Enable multi-pass JIT functionality | OFF |
| ZEN_ENABLE_JIT_LOGGING | Enable logging in JIT | OFF |
| ZEN_ENABLE_BUILTIN_WASI | Enable built-in WASI | ON |
| ZEN_ENABLE_BUILTIN_LIBC | Enable built-in libc (partial) | ON |
| ZEN_ENABLE_CHECKED_ARITHMETIC | Enable overflow checks | OFF |
| ZEN_ENABLE_VIRTUAL_STACK | Enable virtual stack | OFF |
| ZEN_ENABLE_SPEC_TEST | Enable spec tests | OFF |
| ZEN_ENABLE_WASM_SIMD | Interpreter-only fixed-width SIMD (requires both JITs and dWasm OFF) | OFF |
| ZEN_ENABLE_DWASM | Enable DWASM functionality | OFF |
| ZEN_ENABLE_ASSEMBLYSCRIPT_TEST | Enable AssemblyScript tests | OFF |
| ZEN_ENABLE_PROFILER | Enable profiler functionality | OFF |
| ZEN_ENABLE_LINUX_PERF | Enable Linux perf functionality | OFF |
| ZEN_ENABLE_DEBUG_GREEDY_RA | Enable debugging for greedy RA | OFF |
| ZEN_ENABLE_CPU_EXCEPTION | Use CPU traps for Wasm; forced off for ARM64 MultiPass | ON |

Explanation:

- SIMD builds enable v128 in the community profile only. Use `--disable-simd` to opt out. Build C/C++ clients with the same definition: SIMD changes value layout. Native function imports still require scalar signatures.

- `CMAKE_BUILD_TYPE` can be set to `release` or `debug`. Other configuration features can be enabled by adding the corresponding macros as needed.
- CMake rejects EVM with SinglePass. Use a fresh build directory and pass
  `-DZEN_ENABLE_EVM=ON -DZEN_ENABLE_SINGLEPASS_JIT=OFF` together.
- For Linux ARM64 and Apple Silicon, follow the [native MultiPass build and self-check](start.md#native-arm64-multipass).
  The check builds a separate executable, not the CLI.

<a name="WxBjy"></a>
## Command Line Instructions
<a name="cwReD"></a>
### Commands for `dtvm`
| Command | Description | Default Value |
| --- | --- | --- |
| -dir | (directory) <br />type: string | "" |
| -env | (environment variables)<br />type: string | "" |
| -f | (function name) <br />type: string | "" |
| -args | (function parameters) <br />type: string | "" |
| -log | (log level: <br />0/trace <br />1/debug <br />2/info<br />3/warn<br />4/error<br />5/fatal) <br />type: string | "2"/"info" |
| -m, --mode | `interpreter`, `singlepass` (Wasm only), or `multipass` | `singlepass` in the default Wasm build |
| --enable-multipass-lazy | Compile Wasm functions on demand with `--mode multipass`; EVM remains eager | false |
| -repl | (REPL mode) type: bool | false |
| --coredump PATH | Write a partial Wasm core dump on a guest trap | disabled |

### Wasm trap core dumps

```sh
dtvm --mode interpreter --coredump crash.wasm app.wasm -f run
wasm-objdump -h crash.wasm
wasm-objdump -s -j corestack crash.wasm
```

Use a fresh path in a private directory. The file can contain secrets.
The CLI creates it exclusively with mode 0600 and never overwrites a file.
Write failures add a diagnostic without replacing the original trap or exit
status. Discard partial files after I/O errors.

Only execution failures of the initial Wasm entry call (including `main` or
`_start`) produce dumps. Successful calls, validation, instantiation, missing
exports, argument errors, extra benchmark runs and EVM are outside this path.
There is no change to Wasm feature gates, gas accounting or dWasm rules.

The experimental [WebAssembly core dump format](https://github.com/WebAssembly/tool-conventions/blob/main/Coredump.md)
uses a Wasm 1.0 container. Keep the original module to resolve function indices.
`core` and `coremodules` identify the input path. `coreinstances` maps the
single instance to its memory, if present. The memory section records the
current page count; the active data segment captures only the first 1 MiB.
Bytes beyond that prefix are unknown, not necessarily zero.
`corestack` lists at most 128 interpreter frames, innermost first. Native
execution and failures before frame allocation report only the entry function.
Instruction offsets are unknown (zero); locals, operand values, tables and
globals are omitted. `dtvm.trap` contains the trap message as a Wasm name
(unsigned LEB128 byte length followed by UTF-8).

### Precompiled Wasm

Version 1 supports native SinglePass on Linux x86-64, Linux ARM64 and
Apple Silicon (macOS ARM64). Compile on the destination platform: artifacts
are not portable across architectures, operating systems or incompatible CPU
features. Cross-compilation, Intel macOS, SGX, hardened macOS MAP_JIT,
interpreter and MultiPass artifacts are unsupported. The input must have at
least one defined function. Register the required host modules in both processes.

```sh
dtvm app.wasm --precompile app.dtvm
dtvm app.dtvm --load-precompiled -f run
# For cache use, additionally check the source before execution:
dtvm app.dtvm --load-precompiled --expected-wasm app.wasm -f run
```

Compilation writes a new file without instantiation or execution. Reload
revalidates the embedded Wasm, resolves imports and loads native code without
JIT compilation. It does not need the source unless you pass `--expected-wasm`.
The execution and compilation repeat-count options are not supported here.
Without these artifact flags, the CLI continues to expect ordinary Wasm.

**Trust boundary:** treat the file like an executable. The checksum detects
accidental damage; neither it nor a source comparison authenticates native
code. Never load artifacts from untrusted writers. Protect your cache directory.

Rebuild on format, compiler/runtime fingerprint, CPU feature, build flag,
memory-check or Wasm feature mismatch. A mismatch or damaged artifact fails
rather than silently recompiling. The full file is limited to 512 MiB.

The C++ API uses a SinglePass `zen::runtime::Runtime`:

```cpp
std::vector<uint8_t> bytes;
auto error = rt->precompileModule("app.wasm", bytes);
if (error.isEmpty())
  error = zen::runtime::Runtime::savePrecompiledModule("app.dtvm", bytes);
```

Check `error.isEmpty()` before using the output. Save atomically replaces the
destination; the CLI requests a fresh path. In the consuming process,
`auto result = rt->loadPrecompiledModule("app.dtvm", "app.wasm");` returns
the same module result type as `loadModule`. Omit the optional second argument
for standalone execution. On success instantiate `*result` normally. Unload
the module before reusing its name. The compile and load APIs are not thread-safe.

<a name="AcMiv"></a>
### Commands for `dtvmTest`
| Command | Description | Default Value |
| --- | --- | --- |
| -compileTimes | (Set the number of compilation runs) <br />type: uint32 | 1 |
| -dir | (directory) <br />type: string | "" |
| -env | (environment variables)<br />type: string | "" |
| -f | (function name) <br />type: string | "" |
| -args | (function parameters) <br />type: string | "" |
| -log | (log level: <br />0/trace <br />1/debug <br />2/info<br />3/warn<br />4/error<br />5/fatal) <br />type: string | "2"/"info" |
| -mode | (execution mode: <br />0/interpreter<br />1/singlepass <br />2/multipass) <br />type: string | "0"/"interpreter" |
| -runTimes | (Set the number of execution runs) <br />type: uint32 | 1 |
| -withWasi | (Use WASI in statistics mode) <br />type: bool | true |
