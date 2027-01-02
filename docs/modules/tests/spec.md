# tests Module Specification

> Directory: `src/tests/` + `tests/`

## Boundaries and Responsibilities

The tests module provides DTVM **test infrastructure**, responsible for:

- **WAST spec tests**: WebAssembly spec consistency; parse `.wast`/`.json`; run `assert_return`, `assert_trap`, etc.
- **EVM Assembly unit tests**: Single-opcode EVM bytecode tests (`.easm` → `.hex` + `.expected` YAML)
- **Ethereum State tests**: Official Ethereum state transition suite (JSON pre/post, transaction execution)
- **Solidity contract tests**: End-to-end smart contract tests (compiled JSON + `test_cases.json`)
- **dMIR tests**: Intermediate representation verification (`.ir` + lit/FileCheck)
- **C API tests**: `zetaengine-c.h` interface validation
- **Evmone integration**: Evmone unit test framework integration (`ZEN_ENABLE_LIBEVM`)

This module does not include: EVM interpreter (evm), Host implementation (host), compiler implementation (compiler).

## Core Concepts

### 1. WAST Spec Tests (specUnitTests)

- **SpecTest**: Parse `.wast` to JSON; enumerate `(category, unit)`; run `module`/`action`/`assert_*` commands
- **CommandID**: `Module`, `Action`, `Register`, `AssertReturn`, `AssertTrap`, `AssertExhaustion`, `AssertMalformed`, `AssertInvalid`, `AssertUnlinkable`, `AssertUninstantiable`
- **Run mode**: Select interpreter, singlepass, or multipass with `specUnitTests --mode <mode> --category <category> [case]`.
- **Directory**: `tests/wast/` (`spec/test/core`, `proposals`, `gas`, `exception`, `multipass`, `dwasm`, etc.)
- **Dependencies**: `wast2json` converts `.wast` to JSON; `RunSpecTests.cmake` as CTest wrapper
- **SIMD interpreter**: `wat2wasm` checks quoted text assertions at test time. Binary assertions still use DTVM. A script shares an isolation, and `register` exposes v128 globals in command order without renaming action targets.

See the [CI coverage and replay guide](../../testing/README.md#dwasm-conformance).
Each dWasm file and selected core file is registered separately as
`dwasm.<policy>.<category>.<unit>`. The Linux x86 jobs compare the required
source cases and engine arguments with CTest registration and JUnit passes.
The dWasm CI jobs run all registered CTests, including the C API, compiler,
and memory isolation suites. The `dwasm.*` groups cover every enabled execution
mode, including eager and lazy multipass. Builds with CPU exceptions run each
JIT with both guarded and heap-backed linear memory. Builds without CPU
exceptions run the software checks. The fixtures cover trap codes and gas,
zero-page memories, growth limits and contents, recovery after a trap, and
direct and indirect Host API re-entry. The Linux guarded build also injects
a failure while opening new pages and checks that execution terminates.
Gas assertions on traps require an actual error. The nested-call fixture
checks that both caller and callee charges survive a trap and that spending
the exact budget still succeeds. At the page limit, the growth fixture
checks zero, overflow, and rejected growth along with the final valid byte.

### 2. EVM Assembly Sample Tests

- **evmInterpTests**: Iterate `tests/evm_asm/*.hex`; validate `status`, `stack`, `memory`, `storage`, `transient_storage`, `return`, `events` per `.expected` YAML
- **Input format**: `.easm` (text instructions) converted to `.hex` by `tools/easm2bytecode.py`
- **Expected format**: YAML; supports `status` (SUCCESS/REVERT, etc.), `error_code`, `stack`, `memory`, `storage`, `transient_storage`, `return`, `events`
- **Host**: `ZenMockedEVMHost` for mock account, storage, call

### 3. Ethereum State Test Execution

- **evmStateTests**: Load JSON from `tests/evm_spec_test/state_tests/`; execute per `pre`/`env`/`transaction`/`post`
- **Execution**: `DTVM_STATE_TEST_MODE` defaults to `interpreter`; `multipass` requires a MultiPass build and synchronous compilation.
- **Native parity**: `.github/workflows/dtvm_jit_arm64.yml` runs all differential tests and all checked-in state posts through Cancun plus Prague `frontier/opcodes` (not the external evmone EEST suite; the mock host lacks full Prague support). Replay the test step in `.github/actions/native-evm/action.yml` from the repository root after building both test targets. `tools/native_evm_parity.py reports` compares per-case results without runner metadata. Only transactions with all VM calls (including nested calls) compiled count as JIT coverage. The gate reports EIP-3860 large-initcode fallbacks, host-only transactions and pre-execution validation separately.
- **StateTestFixture**: `TestName`, `PreState`, `Environment`, `Transaction`, `Post`
- **Fork support**: `post` indexed by fork (Frontier~Osaka); filtered by `DTVM_TEST_REVISION` env var; unknown fork labels fail closed
- **Verification**: `verifyPostState` compares state root, log hash; `verifyStateRoot`, `verifyLogsHash`
- **Setup**: `parsePreAccounts`, `parseStateTestFile`, `createTransactionFromIndex`

### 4. Test Utilities and Fixtures

- **evm_test_helpers.h**: `TempHexFile`, `addAccountToMockedHost`, `calculateLogsHash`, `verifyStateRoot`, `verifyPostState`, `mapForkToRevision`, `decimalToHex`, `padAddressTo32Bytes`
- **evm_test_fixtures.h**: `ParsedAccount`, `ParsedTransaction`, `StateTestFixture`, `ForkPostResult`, `parsePreAccounts`, `parseStateTestFile`, `findJsonFiles`
- **evm_test_host.hpp**: `ZenMockedEVMHost` (recursive Host, CALL subcalls, Gas metering, storage pre-warm, selfdestruct, etc.)
- **solidity_test_helpers.h**: `SolidityTestCase`, `SolcContractData`, `SolidityContractTestData`, `EVMTestEnvironment`, `DeployedContract`, `deployContract`, `executeContractCall`, `parseTestCaseJson`, `computeFunctionSelector`, `encodeAbiParam`
- **test_utils.h**: `findExecutableDir()` for executable directory

### 5. Solidity Contract Tests

- **solidityContractTests**: Driven by `RunSpecTests.cmake`; iterate `tests/evm_solidity/*/`
- **Structure**: Each dir has `*.sol`, `contract.json` (solc output), `test_cases.json` (function name, calldata, expected)
- **Preparation**: `tools/solc_batch_compile.sh` batch compile
- **Execution**: Deploy contract → call function → check `evmc_status_code` and return value

### 6. MIR Tests

- **Directory**: `tests/mir/*.ir`
- **Tools**: `lit` + `ircompiler`, `test_mir.sh`
- **Format**: dMIR text + FileCheck directives

### 7. C API Tests

- **cAPITests**: Use `ZenRuntimeRef`, `ZenCreateRuntime`, `ZenLoadHostModule`, `ZenCreateInstance`, etc.
- **Cases**: Load embedded WASM, register Host functions, call exported functions

### 8. Evmone Fallback Tests

- **evmFallbackExecutionTests**: Requires `ZEN_ENABLE_LIBEVM`; verify interpreter fallback on JIT exception
- **Dependency**: dtvmapi library

### 9. EVM JIT Frontend Structural Tests

- **evmJitFrontendTests**: Validate analyzer facts, stack-SSA boundaries,
  memory-plan consumers, MIR verification, and control-flow lowering.
- Full-table runtime dynamic dispatch must remain shared across multiple
  unfiltered dynamic sources. The structural regression counts MIR switch
  statements so stack-SSA builds cannot silently return to per-source
  `O(dynamic sources × JUMPDESTs)` expansion.

## External Contracts

| Dependent Module | Contract |
|------------------|----------|
| runtime | `Runtime`, `EVMInstance`, `Isolation`, `EVMModule` for execution |
| evm | `Interpreter`, `ZenMockedEVMHost`, `evmc_revision` |
| host | `evm::crypto::keccak256`, precompiled implementation |
| common | `TypedValue`, `RunMode`, `ErrorCode` |
| utils | `toHex`, `parseUint256`, `parseAddress`, `parseBytes32`, `parseHexData`, `stripHexPrefix`, RLP encoding |
| evmc | `evmc::MockedHost`, `evmc_message`, `evmc_tx_context`, `evmc_revision` |
| rapidjson | JSON parse and generation |
| yaml-cpp | EVM `.expected` parsing |
| googletest | `gtest`, `TestWithParam` |

## Invariants and Permissions

- **Determinism**: Test results independent of execution order; no host-dependent non-determinism
- **Isolation**: State isolated per test case; no shared mutable globals
- **Prerequisites**: EVM tests need `tools/easm2bytecode.sh`/`solc_batch_compile.sh`; State tests need JSON conforming to Ethereum spec
- **Build switches**: `ZEN_ENABLE_SPEC_TEST` enables test targets; `ZEN_ENABLE_EVM` for EVM; `ZEN_ENABLE_LIBEVM` for evmone integration

## Error Codes

| Error Code | Source | Description |
|------------|--------|-------------|
| Test failure | gtest | Assert failure, expectation mismatch |
| JSON parse failure | rapidjson | `HasParseError` |
| File I/O failure | evm_test_* | Temp file creation failure, dir not found |
| EVMC status | evmc | `EVMC_*` execution result |

## Compatibility Strategy

- **Fork compatibility**: State tests select `post` by `evmc_revision`; new forks need `mapForkToRevision` extension
- **Format compatibility**: EVM `.expected` YAML and State JSON follow Ethereum test suite conventions; WAST follows WebAssembly spec
- **Toolchain**: `wast2json`, `solc`, `lit` versions in `docs/start.md`, `tools/requirements.txt`

## Cross-References

- [testing/README.md](../../testing/README.md) — Full testing guide
- [modules/evm/spec.md](../evm/spec.md) — EVM interpreter spec
- [modules/runtime/spec.md](../runtime/spec.md) — Runtime and instances
- [AGENTS.md](../../../AGENTS.md) — Build and test commands
