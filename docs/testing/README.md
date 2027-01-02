# DTVM Testing Guide

This document describes the testing methodology for DTVM, including test frameworks, test categories, and how to run and add tests.

## Test Framework

DTVM uses **CTest** as the primary test framework, integrated with CMake for test discovery and execution.

## What each CI result establishes

A test should identify the input, execution policy and expected observation.
Start with the smallest repeatable assertion. Use other engines to expose
differences, and use the specification to settle which behavior is correct.

| Question | Evidence in this repository | Boundary |
| --- | --- | --- |
| Does a Wasm operation implement its specification? | `microsuite` runs WAST, C API and enabled compiler suites per build. | Standard Wasm allows behaviors that dWasm constrains. |
| Can a contract distinguish execution engines? | dWasm runs the same assertions in the interpreter and each enabled JIT with each applicable memory policy. | Compare return bits, trap identity, remaining gas and observable state. |
| Does an optimization preserve internal invariants? | MIR, lowering, tiering and guard tests exercise particular compiler and runtime paths. | Equal guest results alone cannot establish identical dMIR. Use normalized IR comparisons for changes to ordering or emission. |
| Does an EVM program obey the selected revision? | Local opcode and state fixtures, CLI tests, external evmone unit tests and a separately pinned EEST manifest. | Record the revision, VM mode, fixture identity and selected tests. The in-tree snapshot and EEST cover different revisions. |
| Is an optimization faster? | EVM PR benchmarks use a baseline on the same runner. The paper workflow tests the harness and catalog. | Read the benchmark summary before claiming a regression. Compilation and setup failures provide no timing evidence. |

Keep a focused regression at the layer where the bug was observed. Add an
end-to-end case when the bug changes guest behavior. Preserve the existing
commit, formatting and sanitizer checks. Run expensive timing experiments
separately from correctness checks. A failed job stays failed even if a later
diagnostic replay succeeds.

### Native Wasm backend parity

See the [December 2026 x86/ARM64 audit](backend-parity.md) for which
optimizations are shared, which require separate lowering, and how to
extend the cross-architecture regression tests.

### dWasm conformance

For differential Core workloads, strict CLI controls and WASI Preview 2
commands, see the [Wasmtime comparison](../../tools/wasm_conformance/README.md).

The x86 Linux CI contract has two builds. Each runs the interpreter once.
Singlepass, single-threaded eager multipass and two-thread lazy multipass
each run explicit software bounds checks. The CPU-exception build also runs
each JIT with guarded memory and a Linux host protection failure test.
This gives eleven executions per source file across the two builds.
The interpreter uses explicit bounds even when the allocator maps memory.

Each WAST file is one process. Keep dependent assertions in the same file
so that they observe the same instance. The spec runner resets the error
and the gas balance to 10,000 on each invocation. A `foo$gas` assertion
replays `foo` and reads the new balance. A replay can itself mutate state.
Use a separate exported reader to test state before replay when that matters.
For a trap, check its error code, remaining gas and which earlier writes
survive. Include a successful follow-up invocation to test recovery.

- Add local contract cases to `tests/wast/dwasm/*.wast`. Each file needs at
  least one executable assertion. Unsupported global reads and malformed
  text assertions fail in this matrix. Export a getter to observe a global.
- Add portable cases by basename in `tests/wast/dwasm/core.txt`. The sources
  come from the [WebAssembly spec](https://github.com/WebAssembly/spec/tree/f750d21dcc4903280b4db80ca81795968c5557f4/test/core)
  submodule. Run the entire selected file unchanged. Review the list when
  updating the submodule. For example, core `memory_grow` expects 803 pages
  while the default dWasm limit is 256. The local suite checks that limit.
- Use CTest as the CI entry point. It registers cases at configure time.
  A stale JSON file in an incremental build cannot add a CI test. The
  source inventory, CTest commands and JUnit results must agree. CI saves
  the report as `dwasm-cpu-ON` or `dwasm-cpu-OFF` for seven days.

With LLVM 15, WABT, CMake 3.21 or newer and submodules initialized, run the
full matrix from the repository root. Set `LLVM_DIR` to LLVM's CMake directory.

```bash
set -e
for cpu in ON OFF; do
  b="build-dwasm-$cpu"
  cmake -S . -B "$b" -DCMAKE_BUILD_TYPE=Debug -DLLVM_DIR="$LLVM_DIR" \
    -DZEN_ENABLE_DWASM=ON -DZEN_ENABLE_CHECKED_ARITHMETIC=ON \
    -DZEN_ENABLE_CPU_EXCEPTION="$cpu" -DZEN_ENABLE_SPEC_TEST=ON \
    -DZEN_ENABLE_SINGLEPASS_JIT=ON -DZEN_ENABLE_MULTIPASS_JIT=ON \
    -DZEN_ENABLE_EVMABI_TEST=ON -DZEN_ENABLE_BUILTIN_LIBC=OFF \
    -DZEN_ENABLE_BUILTIN_ENV=OFF
  cmake --build "$b" -j2
  ctest --test-dir "$b" --output-on-failure --no-tests=error -j2 \
    --output-junit "$PWD/$b/dwasm.xml"
  python3 .ci/check_dwasm.py "$b" "$cpu" "$b/dwasm.xml"
done
```

Replay one policy or case with a CTest label or anchored name. Run the
coverage checker only on a full report.

```bash
ctest --test-dir build-dwasm-ON -L '^lazy[.]guarded$' --output-on-failure
ctest --test-dir build-dwasm-ON -R '^dwasm[.]lazy[.]guarded[.]dwasm[.]trap_priority$' -V
ctest --test-dir build-dwasm-OFF -R '[.]core[.]memory_trap$' --repeat until-fail:5
```

## Build Configuration for Testing

Enable testing during CMake configuration:

```bash
# Basic Wasm test support
cmake -B build -DZEN_ENABLE_SPEC_TEST=ON

# With specific execution modes
cmake -B build \
  -DZEN_ENABLE_SPEC_TEST=ON \
  -DZEN_ENABLE_SINGLEPASS_JIT=ON

# With multipass JIT (requires LLVM 15)
cmake -B build \
  -DZEN_ENABLE_SPEC_TEST=ON \
  -DZEN_ENABLE_MULTIPASS_JIT=ON \
  -DLLVM_DIR=<llvm-path>/lib/cmake/llvm

# With address sanitizer for memory checking
cmake -B build \
  -DZEN_ENABLE_SPEC_TEST=ON \
  -DZEN_ENABLE_ASAN=ON

# EVM test support
cmake -B build \
  -DZEN_ENABLE_SPEC_TEST=ON \
  -DZEN_ENABLE_EVM=ON -DZEN_ENABLE_SINGLEPASS_JIT=OFF \
  -DZEN_ENABLE_MULTIPASS_JIT=ON \
  -DLLVM_DIR=<llvm-path>/lib/cmake/llvm

# EVM with evmone unit tests (requires EVMC library)
cmake -B build \
  -DZEN_ENABLE_EVM=ON -DZEN_ENABLE_SINGLEPASS_JIT=OFF \
  -DZEN_ENABLE_LIBEVM=ON \
  -DZEN_ENABLE_MULTIPASS_JIT=ON \
  -DLLVM_DIR=<llvm-path>/lib/cmake/llvm
```

### Key CMake Options

| Option | Description |
|--------|-------------|
| `ZEN_ENABLE_SPEC_TEST` | Enable WebAssembly specification tests |
| `ZEN_ENABLE_EVM` | Enable EVM bytecode support and tests |
| `ZEN_ENABLE_LIBEVM` | Build EVMC-compatible library for evmone tests |
| `ZEN_ENABLE_SINGLEPASS_JIT` | Enable singlepass JIT compiler |
| `ZEN_ENABLE_MULTIPASS_JIT` | Enable multipass JIT compiler (requires LLVM) |
| `ZEN_ENABLE_ASAN` | Enable address sanitizer |
| `ZEN_ENABLE_COVERAGE` | Enable coverage instrumentation |
| `ZEN_ENABLE_CPU_EXCEPTION` | Use CPU exceptions for bounds checking |
| `ZEN_ENABLE_CHECKED_ARITHMETIC` | Enable checked arithmetic operations |
| `ZEN_ENABLE_VIRTUAL_STACK` | Enable virtual stack implementation |

## Test Categories

### 1. WebAssembly Specification Tests

Located in `tests/wast/spec/`. Tests WebAssembly compliance.

```bash
# Run all spec tests with CTest
ctest --test-dir build --verbose

# Choose an engine enabled in this build
./build/specUnitTests --mode interpreter
./build/specUnitTests --mode singlepass
./build/specUnitTests --mode multipass

# Run a single core file
./build/specUnitTests --mode interpreter --category core i32
./build/specUnitTests --mode singlepass --category core memory
```

### 2. EVM Assembly Tests

Located in `tests/evm_asm/`. Tests individual EVM opcodes using EVM assembly.

**Test Format:**
- `.easm` files: EVM assembly input
- `.expected` files: Expected output in YAML format

```yaml
# Example .expected file
status: SUCCESS
stack:
  - "0x0000000000000000000000000000000000000000000000000000000000000005"
return_value: ""
```

**Preparation:** Convert EVM assembly to bytecode before running tests:
```bash
./tools/easm2bytecode.sh ./tests/evm_asm ./tests/evm_asm
```

Run with:
```bash
./build/evmInterpTests
```

### 3. EVM State Tests

Located in `tests/evm_spec_test/state_tests/`. Ethereum state transition tests from the official Ethereum test suite.

```bash
# Run all EVM state tests
./build/evmStateTests

# With specific revision
DTVM_TEST_REVISION=Cancun ./build/evmStateTests
```

The local state fixtures default to Cancun in CI. The pinned EEST job runs both interpreter and multipass with gas metering.

### 4. Solidity Contract Tests

Located in `tests/evm_solidity/`. End-to-end contract tests with real Solidity contracts.

Test directories include:
- `Counter/` - Counter contract operations
- `erc20/` - ERC-20 token tests
- `fibonacci/` - Computation tests
- `caller/`, `callee/` - Cross-contract calls
- `Factory/` - Contract factory patterns

**Preparation:** Compile Solidity contracts before running tests:
```bash
./tools/solc_batch_compile.sh
```

Run with:
```bash
./build/solidityContractTests
```

### 5. Evmone Unit Tests

The evmone unit job builds the same pinned external test runner as the
state job. It selects explicit external VM cases from `tests/evmone_unittests`
for interpreter and multipass. The runner compares GoogleTest XML with the
unique names for each mode. A missing VM, stale filter or skipped case fails
the job. To replay against an existing non-ASan build, use

```bash
python3 .ci/run_evmone_units.py evmone-statetest/build/bin/evmone-unittests build/lib/libdtvmapi.so
```

### 6. EVM CLI Tests (evmrealsuite)

Run EVM tests through the CLI using the Python test runner:

```bash
python3 tools/run_evm_tests.py -r build/dtvm -m multipass --format evm
```

### 7. MIR Tests

Located in `tests/mir/`. Tests for Middle Intermediate Representation.

```bash
cd tests/mir && ./test_mir.sh
```

### 8. Optimization & Direct dMIR Differential Fuzzing (`wasmOptDiffTests`, `mirOptDiffTests` & `wasm_diff_fuzz.py`)

In-tree multi-engine differential fuzzing targets `MIRPeephole`, `MIRValueOpt`,
`MIRLoopIdiom`, `X86CgLoopOpt`, `X86MCLowering`, `Tier0Singlepass`,
`LazyPrivateTiering`, `PreparedInterpreter`, dWasm gas metering, and
CVE-style regressions (`memory.grow` bounds invalidation, `wrap32` `base+(idx<<k)`,
dense/sparse `br_table`, high-local/function SSA pressure, and FPU NaN/trunc):

```bash
# In-tree C++ Wasm differential optimization + CVE regression suite (CTest)
./build/wasmOptDiffTests

# CLIR-style direct dMIR differential fuzzer + post-RA CgVerifier suite (CTest)
./build/mirOptDiffTests

# Cross-runtime differential fuzzer + Wasm-R3-style JSON trace record/replay
python3 tests/fuzz/wasm_diff_fuzz.py --rounds 30 --dtvm build/dtvm
python3 tests/fuzz/wasm_diff_fuzz.py --dtvm build/dtvm --record /tmp/trace.json
python3 tests/fuzz/wasm_diff_fuzz.py --dtvm build/dtvm --replay /tmp/trace.json
python3 -m unittest tests/fuzz/wasm_diff_fuzz.py
```

In Debug builds (or when `ZEN_ENABLE_CG_VERIFY` is defined), `CgVerifier`
(`src/compiler/cgir/pass/cg_verifier.h`) automatically verifies every
`CgFunction` after `PrologEpilogInserter` for zero remaining virtual registers,
resolved `FrameIndex` operands, CFG pred/succ symmetry, reserved register
protection, physical reg-unit def-use / MBB live-in consistency, `EFLAGS`
preservation, and SysV CSR save/restore symmetry.

Wave 7 regression additions cover:
- `wasmOptDiffTests`: `#711` `WasmInliner` edge interactions (`memory.grow`/OOB
  trap inside inlined helper, caller-local non-aliasing under depth-2 inlining,
  `br_if`/`return` inside inlined callee, and `f32`/`f64` NaN payload
  preservation) and `#707` `MIRLoopOpt` invariant FP load hoisting across
  disjoint, adjacent, 1-element overlapping, partial-byte overlapping, and
  `n = 0` OOB cases.
- `mirOptDiffTests`: synthetic counted-loop linear-memory dMIR CFGs exercising
  `WasmCheckMemoryAccess`, invariant loads, and aliasing stores under
  `MVerifier` + `CgVerifier` across `{Unopt, MIRPeephole} x {CgRAGreedy, FastRA}`
  with byte-identical determinism checks.

For multipass-only CI-parity verification, configure with:
```bash
cmake -B build-mp -DZEN_ENABLE_SINGLEPASS_JIT=OFF -DZEN_ENABLE_VIRTUAL_STACK=ON \
  -DZEN_ENABLE_MULTIPASS_JIT=ON -DZEN_ENABLE_SPEC_TEST=ON -DLLVM_DIR=<llvm-path>/lib/cmake/llvm
```

### 9. Formal Bit-Vector Compiler Proof Verification

Zero-dependency bit-vector exhaustive prover (with optional `z3` backend)
verifying `MIRLoopIdiom` overlap/range guards, `DwasmGasBatch` overflow/IV/memory
proofs, `MIRPeephole` algebraic/divrem/bitcount folds, `LEA64_32r` wrap32
equivalence, `MIRValueOpt` `MemCheckKey` subsumption/widening (`2^40` cap) and
edge-Phi DCE liveness, Loop OSR `JITStackCost` balance / SysV alignment,
general affine loop bounds-check hoisting, `#707` `MIRLoopOpt` half-open
interval disjointness (`[LdStart, LdEnd)` vs `[StMin, StMax)`) + bounds checks,
`#710` Loop OSR v2 `InRegLocals` / `F32`/`F64` 64-bit slot marshal parity /
`SaveBytes`/`AllocBytes` 16-byte alignment / `Countdown` monotonicity, and
`#711` `WasmInliner` isolated `CtrlBlockKind::BLOCK` `br`/`return` depth mapping
+ recursion-cycle rejection across all 512 3-node call graphs:

```bash
python3 tests/formal/verify_compiler_proofs.py
python3 -m unittest tests/formal/verify_compiler_proofs.py
```

### 10. Wasm Paper-Bench Harness & ABBA Regression Check

The paper-bench harness supports `lazy-priv` (`--enable-multipass-lazy --enable-lazy-private-tiering`)
and `--stats-breakdown` phase metrics (`load_ms`, `compile_ms`, `instantiation_ms`, `exec_ms`):

```bash
python3 -m unittest discover -s benchmarks/paper/harness -p 'test_*.py'
python3 benchmarks/paper/harness/run.py --selftest
python3 benchmarks/paper/harness/ci_wasm_perf.py --base /path/to/base/dtvm --cand build/dtvm
```

## Test Execution Modes

| Mode | Flag | Description |
|------|------|-------------|
| Interpreter | `--mode interpreter` | Direct bytecode interpretation |
| Singlepass | `--mode singlepass` | Single-pass JIT compilation |
| Multipass | `--mode multipass` | Multi-pass JIT |

## CI Test Suites

The CI system uses `.ci/run_test_suite.sh` with these test suite configurations:

| TestSuite | Description | Input Format |
|-----------|-------------|--------------|
| `microsuite` | Wasm specification tests | wasm |
| `evmtestsuite` | EVM ctest-based tests | evm |
| `evmrealsuite` | EVM CLI-based tests | evm |
| `evmonetestsuite` | Pinned evmone unit tests with both DTVM modes and exact GoogleTest result sets | evm |
| `evmonestatetestsuite` | EEST state tests and revision manifest | evm |
| `evmpgjsuite` | Profile-guided JIT | evm |
| `evmfallbacksuite` | JIT fallback | evm |
| `benchmarksuite` | evmone performance comparison | evm |

`microsuite` and `evmtestsuite` run CTest once per stack configuration by
default. Set `DTVM_CTEST_REPEAT=5` to repeat each test up to five times,
stopping that test at its first failure. The Wasm microsuite allows 300 seconds
per CTest. Individual dWasm files have a 180-second timeout. The x86 Wasm
workflow bounds each job at 30 minutes including setup and compilation.
Unknown suite and engine names fail
before the build directory is replaced. Use `DTVM_CI_DRY_RUN=1` to inspect
build flags without building or running tests.

### Running with CI Script

```bash
# Set environment variables
export LLVM_SYS_150_PREFIX=/opt/llvm15
export LLVM_DIR=$LLVM_SYS_150_PREFIX/lib/cmake/llvm
export PATH=$LLVM_SYS_150_PREFIX/bin:$PATH

# Configure test parameters
export CMAKE_BUILD_TARGET=Debug    # or Release
export ENABLE_ASAN=true
export RUN_MODE=multipass          # interpreter, singlepass, multipass
export INPUT_FORMAT=evm            # wasm, evm
export ENABLE_LAZY=true
export ENABLE_MULTITHREAD=true
export ENABLE_GAS_METER=true       # EVM gas metering
export CPU_EXCEPTION_TYPE='check'  # 'cpu' or 'check'
export TestSuite=evmtestsuite

# Run
bash .ci/run_test_suite.sh
```

## Running Tests

### All Tests

```bash
cd build
ctest --verbose

# With EVM-specific arguments
SPEC_TESTS_ARGS="-m multipass --format evm" ctest --verbose
```

### Specific Test Binaries

```bash
# Wasm specification tests
./build/specUnitTests --mode interpreter --category core i32

# EVM interpreter tests
./build/evmInterpTests

# EVM state tests
./build/evmStateTests

# Solidity contract tests
./build/solidityContractTests

# C API tests
./build/cApiTests

# Memory pool tests
./build/memPoolTests
```

### Filtering Tests

```bash
# Run tests matching pattern
ctest -R "evm*" --verbose

# Exclude tests matching pattern (e.g., skip state tests in multipass)
ctest -E "evmStateTests" --verbose
```

## Adding New Tests

### Adding WebAssembly Tests

1. Add a local Wasm fixture in `tests/wast/spec_extra/` or a contract fixture in `tests/wast/dwasm/`.
2. Follow the WebAssembly test format with assertions

```wast
;; tests/wast/spec_extra/example.wast
(module
  (func (export "add") (param i32 i32) (result i32)
    local.get 0
    local.get 1
    i32.add))

(assert_return (invoke "add" (i32.const 1) (i32.const 2)) (i32.const 3))
```

3. Rebuild `specUnitTests` and run `./build/specUnitTests --mode interpreter --category spec_extra example`.

### Adding EVM Assembly Tests

1. Create `.easm` file with EVM assembly
2. Create matching `.expected` file with expected results

```
# tests/evm_asm/my_opcode.easm
PUSH1 0x02
PUSH1 0x03
ADD
STOP
```

```yaml
# tests/evm_asm/my_opcode.expected
status: SUCCESS
stack:
  - "0x0000000000000000000000000000000000000000000000000000000000000005"
```

### Adding Unit Tests

1. Add test file in `src/tests/`
2. Update `src/tests/CMakeLists.txt`
3. Use the test fixtures from `evm_test_fixtures.h` or `test_utils.h`

```cpp
// src/tests/my_feature_tests.cpp
#include "test_utils.h"

TEST(MyFeature, BasicTest) {
  // Test implementation
  EXPECT_EQ(expected, actual);
}
```

## Coverage Testing

Generate coverage reports:

```bash
# Build with coverage
cmake -B build \
  -DZEN_ENABLE_SPEC_TEST=ON \
  -DZEN_ENABLE_COVERAGE=ON
cmake --build build

# Run tests
cd build && ./specUnitTests --mode singlepass

# Generate report
lcov -c -d . -o coverage.info
lcov --remove coverage.info '/usr/include/' '*/build/_deps/*' -o coverage.info
genhtml coverage.info -o COVERAGE

# View report
python3 -m http.server 12345 --directory COVERAGE
```

## Test Environment Variables

| Variable | Description |
|----------|-------------|
| `DTVM_TEST_REVISION` | EVM revision for state tests (e.g., `Cancun`, `Shanghai`) |
| `ZEN_LOG_LEVEL` | Log level for test output |
| `SPEC_TESTS_ARGS` | Additional arguments passed to spec tests |
| `CMAKE_BUILD_TARGET` | Build type (`Debug` or `Release`) |
| `RUN_MODE` | Execution mode (`interpreter`, `singlepass`, `multipass`) |
| `INPUT_FORMAT` | Input format (`wasm` or `evm`) |
| `ENABLE_LAZY` | Enable lazy JIT compilation |
| `ENABLE_MULTITHREAD` | Enable multithreaded compilation |
| `ENABLE_GAS_METER` | Enable EVM gas metering |
| `CPU_EXCEPTION_TYPE` | Exception handling type (`cpu` or `check`) |

## Best Practices

1. **Test all execution modes**: Ensure tests pass in interpreter, singlepass, and multipass modes
2. **Test both input formats**: For changes affecting both Wasm and EVM, test both formats
3. **Add expected files**: For EVM tests, always include `.expected` output files
4. **Test edge cases**: Include overflow, underflow, and boundary conditions
5. **Document test purpose**: Add comments explaining what each test validates
6. **Keep tests focused**: One test should verify one specific behavior
7. **Use fixtures**: Reuse test helpers from `src/tests/` for consistency
8. **Run CI locally**: Use `.ci/run_test_suite.sh` to replicate CI behavior locally
