// Copyright (C) 2021-2025 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "action/component_loader.h"
#include "runtime/codeholder.h"
#include "utils/logging.h"
#include "utils/others.h"
#include "utils/statistics.h"
#include "zetaengine.h"
#include <CLI/CLI.hpp>
#ifdef ZEN_ENABLE_EVM
#include "tests/evm_test_host.hpp"
#include "utils/evm.h"
#endif // ZEN_ENABLE_EVM
#include <cstring>
#include <fstream>
#include <map>
#include <optional>
#include <unistd.h>

#ifdef ZEN_ENABLE_BUILTIN_WASI
#include "host/wasi/wasi.h"
#endif

#ifdef ZEN_ENABLE_BUILTIN_ENV
#include "host/env/env.h"
#endif

#ifdef ZEN_ENABLE_EVMABI_TEST
#include "host/evmabimock/evmabimock.h"
#endif

#ifdef ZEN_ENABLE_PROFILER
#include <gperftools/profiler.h>
#endif

using namespace zen::common;
using namespace zen::runtime;
using namespace zen::utils;

int exitMain(int ExitCode, Runtime *RT = nullptr) {
  if (RT) {
    RT->getStatistics().report();
  }

#ifdef ZEN_ENABLE_PROFILER
  ProfilerStop();
#endif

  return ExitCode;
}

// when evmabi test enabled, we need fuzz test by cli, so we need all output
// fixed
#ifdef ZEN_ENABLE_EVMABI_TEST
#define SIMPLE_LOG_ERROR(...)                                                  \
  printf(__VA_ARGS__);                                                         \
  printf("\n");
#else
#define SIMPLE_LOG_ERROR(...) ZEN_LOG_ERROR(__VA_ARGS__)
#endif // ZEN_ENABLE_EVMABI_TEST

#ifndef ZEN_ENABLE_DWASM
static int runComponent(std::ifstream &Input, RuntimeConfig &Config,
                        const std::string &Name, uint64_t GasLimit) {
  using Component = zen::action::ComponentInstance;
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Config.DisableWASI = true;
#endif
  auto RT = Runtime::newRuntime(Config);
  if (!RT) {
    SIMPLE_LOG_ERROR("failed to create runtime");
    return exitMain(EXIT_FAILURE);
  }
  try {
    const std::streamoff Size = Input.seekg(0, std::ios::end).tellg();
    if (Size < 0 || static_cast<uint64_t>(Size) > PresetMaxModuleSize) {
      SIMPLE_LOG_ERROR("invalid component size");
      return exitMain(EXIT_FAILURE, RT.get());
    }
    std::vector<uint8_t> Bytes(Size);
    if (!Input.seekg(0).read(reinterpret_cast<char *>(Bytes.data()), Size)) {
      SIMPLE_LOG_ERROR("failed to read component");
      return exitMain(EXIT_FAILURE, RT.get());
    }
    Component::WitWorld World;
    World.Functions[Name] = {{}, Component::ValueType::U32};
    auto Instance =
        Component::loadWorld(*RT, Bytes.data(), Bytes.size(), World, GasLimit);
    auto Result = std::get<uint32_t>(Instance->call(Name, {}));
    printTypedValueArray({{static_cast<int32_t>(Result), WASMType::I32}});
    return exitMain(EXIT_SUCCESS, RT.get());
  } catch (const Error &Err) {
    SIMPLE_LOG_ERROR("failed to invoke component export '%s': %s", Name.c_str(),
                     Err.getFormattedMessage(false).c_str());
    return exitMain(EXIT_FAILURE, RT.get());
  }
}
#endif

#ifdef ZEN_ENABLE_EVM
struct EVMMessageConfig {
  evmc_call_kind Kind;
  uint64_t GasLimit;
  std::vector<uint8_t> Calldata;
  std::string SenderAddress;
  std::string ContractAddress;
};

static evmc_message createEvmMessage(evmc::MockedHost &Host,
                                     const EVMMessageConfig &Config,
                                     const std::vector<uint8_t> &Bytecode) {
  evmc_message Msg{
      .kind = Config.Kind,
      .flags = 0u,
      .depth = 0,
      .gas = static_cast<int64_t>(Config.GasLimit),
      .recipient = {},
      .sender = {},
      .input_data = nullptr,
      .input_size = 0,
      .value = {},
      .create2_salt = {},
      .code_address = {},
      .code = {}, // code will load in callEVMMain
      .code_size = 0,
  };

  if (!Config.Calldata.empty()) {
    Msg.input_data = Config.Calldata.data();
    Msg.input_size = Config.Calldata.size();
  }

  if (EVMC_CREATE == Config.Kind) {
    Msg.input_data = Bytecode.data();
    Msg.input_size = Bytecode.size();

    evmc::address DeployerAddr = zen::utils::parseAddress(Config.SenderAddress);
    auto &DeployerAccount = Host.accounts[DeployerAddr];
    DeployerAccount.nonce = 0;
    DeployerAccount.set_balance(100000000UL);
    Msg.recipient = computeCreateAddress(DeployerAddr, DeployerAccount.nonce);
    Msg.sender = DeployerAddr;
  } else {
    evmc::address ContractAddr =
        zen::utils::parseAddress(Config.ContractAddress);
    Msg.recipient = ContractAddr;
    Msg.sender = zen::utils::parseAddress(Config.SenderAddress);
    Msg.code_address = ContractAddr;
  }

  return Msg;
}

static zen::runtime::EVMMemorySpecializationProfile
deriveEVMMemorySpecializationProfileFromCalldata(
    const std::vector<uint8_t> &Calldata) {
  return deriveEVMMemorySpecializationProfileFromCallData(Calldata.data(),
                                                          Calldata.size());
}

static bool runEVMBenchmark(const std::string &Filename,
                            uint32_t NumExtraCompilations,
                            uint32_t NumExtraExecutions, Runtime *RT,
                            EVMModule *Mod, const EVMMessageConfig &MsgConfig,
                            evmc::MockedHost &Host) {
  if (NumExtraCompilations + NumExtraExecutions == 0) {
    return true;
  }

  std::vector<uint8_t> Bytecode;
  if (!zen::utils::readBinaryFile(Filename, Bytecode)) {
    SIMPLE_LOG_ERROR("failed to read EVM bytecode file %s", Filename.c_str());
    return false;
  }

  for (uint32_t I = 0; I < NumExtraCompilations; ++I) {
    std::string NewEvmName = Filename + std::to_string(I);
    const zen::runtime::EVMMemorySpecializationProfile Profile =
        deriveEVMMemorySpecializationProfileFromCalldata(MsgConfig.Calldata);
    MayBe<EVMModule *> TestModRet =
        RT->loadEVMModule(NewEvmName, Bytecode.data(), Bytecode.size(),
                          zen::evm::DEFAULT_REVISION, Profile);
    ZEN_ASSERT(TestModRet);
    RT->unloadEVMModule(*TestModRet);
  }

  for (uint32_t I = 0; I < NumExtraExecutions; ++I) {
    IsolationUniquePtr TestIso = RT->createUnmanagedIsolation();
    ZEN_ASSERT(TestIso);
    MayBe<EVMInstance *> TestInstRet =
        TestIso->createEVMInstance(*Mod, MsgConfig.GasLimit);
    ZEN_ASSERT(TestInstRet);
    EVMInstance *TestInst = *TestInstRet;
    evmc_message TestMsg = createEvmMessage(Host, MsgConfig, Bytecode);
    evmc::Result TestExeResult;
    RT->callEVMMain(*TestInst, TestMsg, TestExeResult);
  }

  return true;
}
#endif // ZEN_ENABLE_EVM

int main(int argc, char *argv[]) {
#ifdef ZEN_ENABLE_PROFILER
  ProfilerStart("dtvm.prof");
#endif

  std::unique_ptr<CLI::App> CLIParser;
  try {
    CLIParser = std::make_unique<CLI::App>(
        "ZetaEngine Command Line Interface\n", "dtvm");
  } catch (const std::exception &E) {
    printf("failed to create CLI parser: %s\n", E.what());
    return exitMain(EXIT_FAILURE);
  }

  std::string Filename;
#ifdef ZEN_HAS_WASM_PRECOMPILATION
  std::string PrecompileOutput;
  std::string ExpectedWasm;
  bool LoadPrecompiled = false;
#endif
  std::string FuncName;
  std::string EntryHint;
  std::string Calldata;
  std::vector<std::string> Args;
  std::vector<std::string> Envs;
  std::vector<std::string> Dirs;
  std::string SaveStateFile;
  std::string LoadStateFile;
  uint64_t GasLimit = UINT64_MAX;
  LoggerLevel LogLevel = LoggerLevel::Info;
  uint32_t NumExtraCompilations = 0;
  uint32_t NumExtraExecutions = 0;
  uint32_t NumExtraRuntimeRuns = 0;
  RuntimeConfig Config;
  std::optional<WasmProfile> SelectedWasmProfile;
  bool EnableBulkMemory = false;
  bool DisableBulkMemory = false;
  bool EnableNonTrappingFpToInt = false;
  bool DisableNonTrappingFpToInt = false;
  bool EnableMutableGlobals = false;
  bool DisableMutableGlobals = false;
  bool EnableExtendedConst = false;
  bool DisableExtendedConst = false;
#ifdef ZEN_ENABLE_WASM_SIMD
  bool DisableSIMD = false;
#endif
  bool EnableTypedSelect = false;
  bool DisableTypedSelect = false;
  bool EnableBenchmark = false;
  bool DeployMode = false;
  std::string ContractAddress;
  std::string SenderAddress = "1000000000000000000000000000000000000000";
#ifdef ZEN_ENABLE_EVM
  evmc_revision EvmRevision = zen::evm::DEFAULT_REVISION;
  std::string ChainId;
  std::string BlobBaseFee;
#endif

  const std::unordered_map<std::string, InputFormat> FormatMap = {
      {"wasm", InputFormat::WASM},
      {"evm", InputFormat::EVM},
  };
  const std::unordered_map<std::string, RunMode> ModeMap = {
      {"interpreter", RunMode::InterpMode},
#ifndef ZEN_ENABLE_EVM
      {"singlepass", RunMode::SinglepassMode},
#endif // ZEN_ENABLE_EVM
      {"multipass", RunMode::MultipassMode},
  };
  const std::unordered_map<std::string, WasmProfile> WasmProfileMap = {
      {"dwasm-strict", WasmProfile::DWasmStrict},
      {"wasm-1.0", WasmProfile::Wasm1_0},
      {"community", WasmProfile::CommunityDefault},
  };
  const std::unordered_map<std::string, LoggerLevel> LogMap = {
      {"trace", LoggerLevel::Trace}, {"debug", LoggerLevel::Debug},
      {"info", LoggerLevel::Info},   {"warn", LoggerLevel::Warn},
      {"error", LoggerLevel::Error}, {"fatal", LoggerLevel::Fatal},
      {"off", LoggerLevel::Off},
  };
#ifdef ZEN_ENABLE_EVM
  const std::unordered_map<std::string, evmc_revision> EvmRevisionMap = {
      {"frontier", EVMC_FRONTIER},
      {"homestead", EVMC_HOMESTEAD},
      {"tangerine_whistle", EVMC_TANGERINE_WHISTLE},
      {"spurious_dragon", EVMC_SPURIOUS_DRAGON},
      {"byzantium", EVMC_BYZANTIUM},
      {"constantinople", EVMC_CONSTANTINOPLE},
      {"petersburg", EVMC_PETERSBURG},
      {"istanbul", EVMC_ISTANBUL},
      {"berlin", EVMC_BERLIN},
      {"london", EVMC_LONDON},
      {"paris", EVMC_PARIS},
      {"shanghai", EVMC_SHANGHAI},
      {"cancun", EVMC_CANCUN},
      {"prague", EVMC_PRAGUE},
      {"osaka", EVMC_OSAKA},
  };
#endif // ZEN_ENABLE_EVM

  try {
    CLIParser->add_option("INPUT_FILE", Filename, "input filename")->required();
#ifdef ZEN_HAS_WASM_PRECOMPILATION
    auto *Compile =
        CLIParser
            ->add_option("--precompile", PrecompileOutput,
                         "Save a SinglePass artifact without running it")
            ->check(CLI::NonexistentPath);
    auto *Load = CLIParser
                     ->add_flag("--load-precompiled", LoadPrecompiled,
                                "Run a trusted native SinglePass artifact")
                     ->excludes(Compile);
    CLIParser
        ->add_option("--expected-wasm", ExpectedWasm,
                     "Reject artifacts built from different Wasm bytes")
        ->needs(Load)
        ->check(CLI::ExistingFile);
#endif
    CLIParser->add_option("--format", Config.Format, "Input format")
        ->transform(CLI::CheckedTransformer(FormatMap, CLI::ignore_case));
    CLIParser->add_option("-m,--mode", Config.Mode, "Running mode")
        ->transform(CLI::CheckedTransformer(ModeMap, CLI::ignore_case));
    CLIParser->add_option("-f,--function", FuncName,
                          "Entry function name or closed component export "
                          "(() -> u32, community profile only)");
    CLIParser->add_option("--args", Args, "Entry function args");
    CLIParser->add_option("--env", Envs, "Environment variables");
    CLIParser->add_option("--dir", Dirs, "Work directories");
    CLIParser->add_option("--gas-limit", GasLimit,
                          "Gas limit (Wasm: also sets execution fuel)");
    CLIParser->add_option("--log-level", LogLevel, "Log level")
        ->transform(CLI::CheckedTransformer(LogMap, CLI::ignore_case));
    CLIParser->add_option("--save-state", SaveStateFile,
                          "Save EVM state to file");
    CLIParser->add_option("--load-state", LoadStateFile,
                          "Load EVM state from file");
    CLIParser->add_flag("--deploy", DeployMode, "Deploy contract mode");
    CLIParser->add_option("--contract-address", ContractAddress,
                          "Contract address for call mode");
    CLIParser->add_option("--sender", SenderAddress,
                          "Sender address for transactions");
    CLIParser->add_option("--num-extra-compilations", NumExtraCompilations,
                          "The number of extra compilations");
    CLIParser->add_option("--num-extra-executions", NumExtraExecutions,
                          "The number of extra executions");
    CLIParser->add_option(
        "--num-extra-runtime-runs", NumExtraRuntimeRuns,
        "The number of extra full Runtime load+compile+exec runs");
    CLIParser->add_flag("--enable-statistics", Config.EnableStatistics,
                        "Enable statistics");
    CLIParser->add_flag("--enable-module-code-cache",
                        Config.EnableModuleCodeCache,
                        "Enable cross-instance Wasm JIT code cache");
    CLIParser->add_flag("--disable-wasm-memory-map",
                        Config.DisableWasmMemoryMap, "Disable wasm memory map");
    CLIParser->add_flag("--benchmark", EnableBenchmark, "Enable benchmark");
    // If you want to trace the cpu instructions of wasm func,
    // you can qemu-x86_64 -cpu qemu64,+ssse3,+sse4.1,+sse4.2,+x2apic
    // -singlestep -d in_asm -strace dtvm $ARGS_OF_DTVM 2>&1 | tee trace.log
    // then grep the lines in trace.log between ""
    CLIParser->add_flag(
        "--enable-gdb-tracing-hook", Config.EnableGdbTracingHook,
        "Enable gdb cpu instruction tracing hook(then can trace cpu "
        "instructions when executing wasm in gdb)");
#ifdef ZEN_ENABLE_MULTIPASS_JIT
    CLIParser->add_flag("--disable-multipass-greedyra",
                        Config.DisableMultipassGreedyRA,
                        "Disable greedy register allocation of multipass JIT");
    CLIParser->add_flag(
        "--enable-greedy-scalar-avx", Config.EnableGreedyScalarAVX,
        "Use scalar AVX in Greedy-allocated Wasm functions when supported");
    CLIParser->add_flag("--disable-auto-greedy-scalar-avx",
                        Config.DisableAutoGreedyScalarAVX,
                        "Disable automatic scalar AVX selection");
    CLIParser->add_flag("--disable-lazy-auto-greedy",
                        Config.DisableLazyAutoGreedy,
                        "Disable automatic initial Greedy selection (lazy MT)");
    CLIParser->add_option("--lazy-auto-greedy-max-module-bytes",
                          Config.LazyAutoGreedyMaxModuleBytes,
                          "Module byte limit for initial Greedy (0 unlimited)");
    CLIParser->add_option(
        "--lazy-auto-greedy-max-function-bytes",
        Config.LazyAutoGreedyMaxFunctionBytes,
        "Function body limit for initial Greedy (0 unlimited)");
    CLIParser->add_option(
        "--lazy-auto-greedy-budget-ms", Config.LazyAutoGreedyBudgetMs,
        "Soft cumulative foreground compile budget (0 unlimited)");
    auto *DMMOption = CLIParser->add_flag(
        "--disable-multipass-multithread", Config.DisableMultipassMultithread,
        "Disable multithread compilation of multipass JIT");
    CLIParser
        ->add_option("--num-multipass-threads", Config.NumMultipassThreads,
                     "Number of threads for multipass JIT(set 0 for automatic "
                     "determination)")
        ->excludes(DMMOption);
    CLIParser->add_flag("--enable-multipass-lazy", Config.EnableMultipassLazy,
                        "Enable multipass lazy mode (on request compile)");
    CLIParser->add_flag(
        "--enable-lazy-private-tiering", Config.EnableLazyPrivateTiering,
        "Profile and upgrade hot private loop helpers (lazy MT only)");
    const std::map<std::string, zen::runtime::LazyPrivateTierPolicy>
        TierPolicies{
            {"calls", zen::runtime::LazyPrivateTierPolicy::Calls},
            {"loops", zen::runtime::LazyPrivateTierPolicy::Loops},
            {"budgeted", zen::runtime::LazyPrivateTierPolicy::Budgeted}};
    CLIParser
        ->add_option("--lazy-tier-policy", Config.LazyTierPolicy,
                     "Private upgrade policy: calls, loops, budgeted")
        ->transform(CLI::CheckedTransformer(TierPolicies, CLI::ignore_case));
    CLIParser->add_option("--lazy-tier-call-threshold",
                          Config.LazyTierCallThreshold,
                          "Calls before admitting loop profiling");
    CLIParser->add_option("--lazy-tier-loop-threshold",
                          Config.LazyTierLoopThreshold,
                          "Estimated loop visits before upgrading");
    CLIParser->add_option("--lazy-tier-max-functions",
                          Config.LazyTierMaxFunctions,
                          "Maximum admitted private functions per module");
    CLIParser->add_option("--lazy-tier-max-bytes", Config.LazyTierMaxBytes,
                          "Maximum admitted private source bytes per module");
    CLIParser->add_option("--lazy-tier-max-function-bytes",
                          Config.LazyTierMaxFunctionBytes,
                          "Maximum eligible private function source bytes");
    CLIParser->add_option(
        "--lazy-tier-budget-ms", Config.LazyTierBudgetMs,
        "Soft elapsed private compilation budget in milliseconds");
    CLIParser->add_option(
        "--lazy-tier-benefit-ratio", Config.LazyTierBenefitRatio,
        "Required projected saving / estimated compilation cost");
    CLIParser->add_option(
        "--lazy-loop-osr-promote-threshold", Config.LazyLoopOSRPromoteThreshold,
        "OSR re-entries before background GreedyRA promotion (doubled above "
        "768 bytes outside dWasm, 0 disables)");
    CLIParser->add_option(
        "--lazy-loop-osr-promote-max-bytes",
        Config.LazyLoopOSRPromoteMaxFunctionBytes,
        "Maximum Wasm function body bytes eligible for OSR-triggered GreedyRA "
        "promotion (0 disables, non-dWasm bodies above 768 bytes require "
        "multiple loops)");

    CLIParser->add_flag("--enable-profile-guided-jit",
                        Config.EnableProfileGuidedJIT,
                        "Enable profile-guided JIT mode");
    CLIParser->add_option("--entry-hint", EntryHint, "Entry function hint");
#ifdef ZEN_ENABLE_EVM
    CLIParser->add_flag("--enable-evm-gas", Config.EnableEvmGasMetering,
                        "Enable EVM gas metering when compiling EVM bytecode");
#endif // ZEN_ENABLE_EVM
#endif // ZEN_ENABLE_MULTIPASS_JIT
#ifdef ZEN_ENABLE_EVM
    CLIParser->add_option("--calldata", Calldata, "Calldata hex pass to EVM");
    CLIParser
        ->add_option("--evm-revision", EvmRevision,
                     "EVM revision (e.g., cancun, osaka)")
        ->transform(CLI::CheckedTransformer(EvmRevisionMap, CLI::ignore_case));
    CLIParser->add_option("--chain-id", ChainId,
                          "Chain ID as hex string (e.g., 0x07)");
    CLIParser->add_option("--blob-base-fee", BlobBaseFee,
                          "Blob base fee as hex string (e.g., 0x01)");
#endif // ZEN_ENABLE_EVM
    CLIParser
        ->add_option(
            "--wasm-profile", SelectedWasmProfile,
            "WebAssembly feature profile (dwasm-strict, wasm-1.0, community)")
        ->transform(CLI::CheckedTransformer(WasmProfileMap, CLI::ignore_case));
    auto *EnableBMOpt =
        CLIParser->add_flag("--enable-bulk-memory", EnableBulkMemory,
                            "Enable WebAssembly bulk-memory proposal");
    CLIParser
        ->add_flag("--disable-bulk-memory", DisableBulkMemory,
                   "Disable WebAssembly bulk-memory proposal")
        ->excludes(EnableBMOpt);
    auto *EnableNTFPOpt = CLIParser->add_flag(
        "--enable-nontrapping-fptoint", EnableNonTrappingFpToInt,
        "Enable WebAssembly non-trapping float-to-int conversions");
    CLIParser
        ->add_flag("--disable-nontrapping-fptoint", DisableNonTrappingFpToInt,
                   "Disable WebAssembly non-trapping float-to-int conversions")
        ->excludes(EnableNTFPOpt);
    auto *EnableMGOpt =
        CLIParser->add_flag("--enable-mutable-globals", EnableMutableGlobals,
                            "Enable WebAssembly mutable-globals proposal");
    CLIParser
        ->add_flag("--disable-mutable-globals", DisableMutableGlobals,
                   "Disable WebAssembly mutable-globals proposal")
        ->excludes(EnableMGOpt);
    auto *EnableECOpt =
        CLIParser->add_flag("--enable-extended-const", EnableExtendedConst,
                            "Enable WebAssembly extended-const proposal");
    CLIParser
        ->add_flag("--disable-extended-const", DisableExtendedConst,
                   "Disable WebAssembly extended-const proposal")
        ->excludes(EnableECOpt);
#ifdef ZEN_ENABLE_WASM_SIMD
    CLIParser->add_flag("--disable-simd", DisableSIMD,
                        "Disable fixed-width WebAssembly SIMD");
#endif
    auto *EnableTSOpt =
        CLIParser->add_flag("--enable-typed-select", EnableTypedSelect,
                            "Enable WebAssembly typed select (0x1c)");
    CLIParser
        ->add_flag("--disable-typed-select", DisableTypedSelect,
                   "Disable WebAssembly typed select (0x1c)")
        ->excludes(EnableTSOpt);
    CLI11_PARSE(*CLIParser, argc, argv);
  } catch (const std::exception &E) {
    printf("failed to parse command line arguments: %s\n", E.what());
    return exitMain(EXIT_FAILURE);
  }

  if (SelectedWasmProfile.has_value()) {
    Config.Features = WasmFeatures::fromProfile(*SelectedWasmProfile);
  }
  if (EnableBulkMemory) {
    Config.Features.BulkMemory = true;
  }
  if (DisableBulkMemory) {
    Config.Features.BulkMemory = false;
  }
  if (EnableNonTrappingFpToInt) {
    Config.Features.NonTrappingFloatToInt = true;
  }
  if (DisableNonTrappingFpToInt) {
    Config.Features.NonTrappingFloatToInt = false;
  }
  if (EnableMutableGlobals) {
    Config.Features.MutableGlobals = true;
  }
  if (DisableMutableGlobals) {
    Config.Features.MutableGlobals = false;
  }
  if (EnableExtendedConst) {
    Config.Features.ExtendedConst = true;
  }
  if (DisableExtendedConst) {
    Config.Features.ExtendedConst = false;
  }
#ifdef ZEN_ENABLE_WASM_SIMD
  if (DisableSIMD)
    Config.Features.SIMD = false;
#endif
  if (EnableTypedSelect) {
    Config.Features.TypedSelect = true;
  }
  if (DisableTypedSelect) {
    Config.Features.TypedSelect = false;
  }

  try {
    zen::setGlobalLogger(createConsoleLogger("dtvm_cli_logger", LogLevel));
  } catch (const std::exception &E) {
    ZEN_LOG_ERROR("failed to create logger: %s", E.what());
    return exitMain(EXIT_FAILURE);
  }

#ifdef ZEN_HAS_WASM_PRECOMPILATION
  if (CLIParser->count("--precompile") && PrecompileOutput.empty()) {
    SIMPLE_LOG_ERROR("missing precompile output path");
    return exitMain(EXIT_FAILURE);
  }
  if ((LoadPrecompiled || !PrecompileOutput.empty()) &&
      (Config.Format != InputFormat::WASM ||
       Config.Mode != RunMode::SinglepassMode || NumExtraCompilations ||
       NumExtraRuntimeRuns || NumExtraExecutions)) {
    SIMPLE_LOG_ERROR(
        "precompiled artifacts require Wasm SinglePass without extra runs");
    return exitMain(EXIT_FAILURE);
  }
#endif

  /// ================ EVM mode ================
#ifdef ZEN_ENABLE_EVM
  if (Config.Format == InputFormat::EVM) {
    auto MockedEVMHost = std::make_unique<zen::evm::ZenMockedEVMHost>();
    // Synchronize the Host and EVMInstance revisions. account_exists and
    // precompile handling in the Host use the selected fork's semantics.
    MockedEVMHost->setRevision(EvmRevision);
    // Set tx_origin from sender address before loading state,
    // so loadState() can override it if tx_origin is present in state.json
    MockedEVMHost->tx_context.tx_origin =
        zen::utils::parseAddress(SenderAddress);
    // Load state if specified
    if (!LoadStateFile.empty() &&
        !zen::utils::loadState(*MockedEVMHost, LoadStateFile)) {
      ZEN_LOG_ERROR("failed to load state from file: %s",
                    LoadStateFile.c_str());
      return exitMain(EXIT_FAILURE);
    }

    // Override chain_id and blob_base_fee from CLI if specified
    // (CLI overrides take precedence over state.json values)
    if (!ChainId.empty()) {
      MockedEVMHost->tx_context.chain_id = zen::utils::parseUint256(ChainId);
    }
    if (!BlobBaseFee.empty()) {
      MockedEVMHost->tx_context.blob_base_fee =
          zen::utils::parseUint256(BlobBaseFee);
    }

    // std::unique_ptr<evmc::Host> Host = std::move(MockedEVMHost);
    auto &MockedHost = *MockedEVMHost;
    std::unique_ptr<evmc::Host> Host = std::move(MockedEVMHost);
    std::unique_ptr<Runtime> RT = Runtime::newEVMRuntime(Config, Host.get());
    if (!RT) {
      ZEN_LOG_ERROR("failed to create runtime");
      return exitMain(EXIT_FAILURE);
    }

    // Set runtime for ZenMockedEVMHost
    MockedHost.setRuntime(RT.get());

    static thread_local std::vector<uint8_t> CalldataBytes;
    CalldataBytes.clear();
    if (!Calldata.empty()) {
      auto Bytes = zen::utils::fromHex(Calldata);
      if (Bytes.has_value()) {
        CalldataBytes = std::move(*Bytes);
      }
    }

    const zen::runtime::EVMMemorySpecializationProfile MemoryProfile =
        deriveEVMMemorySpecializationProfileFromCalldata(CalldataBytes);
    MayBe<EVMModule *> ModRet =
        RT->loadEVMModule(Filename, EvmRevision, MemoryProfile);
    if (!ModRet) {
      const Error &Err = ModRet.getError();
      ZEN_ASSERT(!Err.isEmpty());
      const auto &ErrMsg = Err.getFormattedMessage(false);
      SIMPLE_LOG_ERROR("failed to load module: %s, %s", ErrMsg.c_str(),
                       Filename.c_str());
      return exitMain(EXIT_FAILURE, RT.get());
    }
    EVMModule *Mod = *ModRet;

    Isolation *Iso = RT->createManagedIsolation();
    if (!Iso) {
      ZEN_LOG_ERROR("failed to create EVM isolation");
      return exitMain(EXIT_FAILURE, RT.get());
    }

    evmc_call_kind MsgKind = DeployMode ? EVMC_CREATE : EVMC_CALL;
    evmc::Result ExeResult;
    std::vector<uint8_t> Bytecode;
    if (EVMC_CREATE == MsgKind) {
      std::ifstream File(Filename, std::ios::binary);
      if (!File) {
        ZEN_LOG_ERROR("failed to open contract file: %s", Filename.c_str());
        return exitMain(EXIT_FAILURE, RT.get());
      }

      Bytecode.assign((std::istreambuf_iterator<char>(File)),
                      std::istreambuf_iterator<char>());
    }

    EVMMessageConfig MsgConfig{.Kind = MsgKind,
                               .GasLimit = GasLimit,
                               .Calldata = CalldataBytes,
                               .SenderAddress = SenderAddress,
                               .ContractAddress = ContractAddress};
    evmc_message Msg = createEvmMessage(MockedHost, MsgConfig, Bytecode);

    // EIP-3607 (London+): Reject transactions from senders with deployed code.
    // A sender with non-empty code is a contract, not an EOA, unless the code
    // is an EIP-7702 delegation designator (0xef0100...) on Prague+.
    if (EvmRevision >= EVMC_LONDON) {
      auto SenderIt = MockedHost.accounts.find(Msg.sender);
      if (SenderIt != MockedHost.accounts.end() &&
          !SenderIt->second.code.empty()) {
        // EIP-7702 delegation designator exemption is only valid on Prague+,
        // where delegation is actually supported.
        bool IsDelegated = false;
        if (EvmRevision >= EVMC_PRAGUE) {
          const auto &SenderCode = SenderIt->second.code;
          constexpr uint8_t DELEGATION_MAGIC[] = {0xef, 0x01, 0x00};
          IsDelegated = SenderCode.size() >= sizeof(DELEGATION_MAGIC) &&
                        std::memcmp(SenderCode.data(), DELEGATION_MAGIC,
                                    sizeof(DELEGATION_MAGIC)) == 0;
        }
        if (!IsDelegated) {
          ZEN_LOG_ERROR("sender not an EOA: sender account has deployed code "
                        "(EIP-3607)");
          return exitMain(EXIT_FAILURE, RT.get());
        }
      }
    }

    // Apply upfront gas: deduct intrinsic gas, pre-warm accounts, and deduct
    // upfront balance. Failure exits with the appropriate EVM status code.
    const auto UpfrontResult =
        zen::utils::applyEvmUpfrontGas(MockedHost, Msg, GasLimit, EvmRevision);
    if (UpfrontResult != zen::utils::EvmUpfrontGasResult::Success) {
      if (UpfrontResult ==
          zen::utils::EvmUpfrontGasResult::IntrinsicGasExceedsLimit) {
        const int64_t IntrinsicGas = zen::utils::computeIntrinsicGas(
            EvmRevision, MsgKind, Msg.input_data, Msg.input_size);
        ZEN_LOG_ERROR("intrinsic gas (%ld) exceeds gas limit (%ld)",
                      (long)IntrinsicGas, (long)(GasLimit));
        return exitMain(EVMC_OUT_OF_GAS, RT.get());
      }
      ZEN_LOG_ERROR("sender balance insufficient for upfront gas cost");
      return exitMain(EVMC_INSUFFICIENT_BALANCE, RT.get());
    }

    // Create the instance only after Msg.gas has been reduced by intrinsic
    // gas so that both interpreter and JIT paths start with the same gas.
    MayBe<EVMInstance *> InstRet =
        Iso->createEVMInstance(*Mod, static_cast<uint64_t>(Msg.gas));
    if (!InstRet) {
      const Error &Err = InstRet.getError();
      ZEN_ASSERT(!Err.isEmpty());
      const auto &ErrMsg = Err.getFormattedMessage(false);
      SIMPLE_LOG_ERROR("failed to create EVM instance: %s", ErrMsg.c_str());
      return exitMain(EXIT_FAILURE, RT.get());
    }
    EVMInstance *Inst = *InstRet;
    Inst->setRevision(EvmRevision);

    RT->callEVMMain(*Inst, Msg, ExeResult);

    zen::utils::applyEvmPostExecutionSettlement(MockedHost, Msg, GasLimit,
                                                ExeResult, EvmRevision);
    if (EVMC_CREATE == MsgKind && ExeResult.status_code == EVMC_SUCCESS) {
      evmc::address DeployerAddr = zen::utils::parseAddress(SenderAddress);
      auto &DeployerAccount = MockedHost.accounts[DeployerAddr];
      DeployerAccount.nonce++;
    }

    // Use EVM status code directly as process exit code
    int ExitCode = static_cast<int>(ExeResult.status_code);
    if (ExeResult.output_data && ExeResult.output_size > 0) {
      std::string output =
          zen::utils::toHex(ExeResult.output_data, ExeResult.output_size);
      printf("output: 0x%s\n", output.c_str());
    }

    if (!SaveStateFile.empty()) {
      auto *MockedHostPtr = static_cast<evmc::MockedHost *>(Host.get());
      if (MockedHostPtr) {
        if (!zen::utils::saveState(*MockedHostPtr, SaveStateFile)) {
          ZEN_LOG_ERROR("failed to save state to file: %s",
                        SaveStateFile.c_str());
          return exitMain(EXIT_FAILURE, RT.get());
        }
      }
    }

    /// ======= EVM Extra compilations and executions for benchmarking =======
    if (!runEVMBenchmark(Filename, NumExtraCompilations, NumExtraExecutions,
                         RT.get(), Mod, MsgConfig,
                         *static_cast<evmc::MockedHost *>(Host.get()))) {
      return exitMain(EXIT_FAILURE, RT.get());
    }

#ifdef NDEBUG
    if (EnableBenchmark) {
      _exit(ExitCode);
    }
#endif

    if (!RT->unloadEVMModule(Mod)) {
      ZEN_LOG_ERROR("failed to unload EVM module");
      return exitMain(EXIT_FAILURE, RT.get());
    }

    if (!Iso->deleteEVMInstance(Inst)) {
      ZEN_LOG_ERROR("failed to delete instance");
      return exitMain(EXIT_FAILURE, RT.get());
    }

    return exitMain(ExitCode, RT.get());
  }
#endif // ZEN_ENABLE_EVM

  /// ================ Create ZetaEngine runtime ================

  if (CLIParser->count("--gas-limit")) {
    Config.WasmFuel = GasLimit;
  }
#ifndef ZEN_ENABLE_DWASM
  bool AllowComponent = !SelectedWasmProfile ||
                        *SelectedWasmProfile == WasmProfile::CommunityDefault;
#ifdef ZEN_HAS_WASM_PRECOMPILATION
  AllowComponent &= !LoadPrecompiled && PrecompileOutput.empty();
#endif
  if (AllowComponent && !FuncName.empty()) {
    std::ifstream Input(Filename, std::ios::binary);
    char Header[8];
    if (Input.read(Header, sizeof(Header)) &&
        std::memcmp(Header, "\0asm\x0d\0\x01\0", sizeof(Header)) == 0) {
      if (!Args.empty() || !Envs.empty() || !Dirs.empty() ||
          NumExtraCompilations || NumExtraExecutions || NumExtraRuntimeRuns) {
        SIMPLE_LOG_ERROR("component invocation does not support arguments, "
                         "WASI options or benchmark repetitions");
        return exitMain(EXIT_FAILURE);
      }
      return runComponent(Input, Config, FuncName, GasLimit);
    }
  }
#endif
  std::unique_ptr<Runtime> RT = Runtime::newRuntime(Config);
  if (!RT) {
    ZEN_LOG_ERROR("failed to create runtime");
    return exitMain(EXIT_FAILURE);
  }

  /// ================ Load WASI module ================

#ifdef ZEN_ENABLE_BUILTIN_WASI
  RT->setWASIArgs(Filename, Args);
  RT->setWASIEnvs(Envs);
  RT->setWASIDirs(Dirs);
  HostModule *WASIMod = LOAD_HOST_MODULE(RT, zen::host, wasi_snapshot_preview1);
  if (!WASIMod) {
    ZEN_LOG_ERROR("failed to load WASI module");
    return exitMain(EXIT_FAILURE, RT.get());
  }
#endif

  /// ================ Load env module ================

#ifdef ZEN_ENABLE_BUILTIN_ENV
  HostModule *EnvMod = LOAD_HOST_MODULE(RT, zen::host, env);
  if (!EnvMod) {
    ZEN_LOG_ERROR("failed to load env module");
    return exitMain(EXIT_FAILURE, RT.get());
  }
#endif

  /// =============== Load evmabi mock module ================

#ifdef ZEN_ENABLE_EVMABI_TEST
  HostModule *EvmAbiMockMod = LOAD_HOST_MODULE(RT, zen::host, env);
  if (!EvmAbiMockMod) {
    ZEN_LOG_ERROR("failed to load evmabi mock module");
    return exitMain(EXIT_FAILURE, RT.get());
  }
#endif

  /// ================ Load user's module ================

  const auto &ActualEntryHint = !EntryHint.empty() ? EntryHint : FuncName;
#ifdef ZEN_HAS_WASM_PRECOMPILATION
  if (!PrecompileOutput.empty()) {
    std::vector<uint8_t> Artifact;
    auto Err = RT->precompileModule(Filename, Artifact);
    if (Err.isEmpty()) {
      Err = Runtime::savePrecompiledModule(PrecompileOutput, Artifact);
    }
    if (!Err.isEmpty()) {
      SIMPLE_LOG_ERROR("failed to precompile: %s",
                       Err.getFormattedMessage(false).c_str());
      return exitMain(EXIT_FAILURE, RT.get());
    }
    return exitMain(EXIT_SUCCESS, RT.get());
  }
  MayBe<Module *> ModRet =
      LoadPrecompiled ? RT->loadPrecompiledModule(Filename, ExpectedWasm)
                      : RT->loadModule(Filename, ActualEntryHint);
#else
  MayBe<Module *> ModRet = RT->loadModule(Filename, ActualEntryHint);
#endif
  if (!ModRet) {
    const Error &Err = ModRet.getError();
    ZEN_ASSERT(!Err.isEmpty());
    const auto &ErrMsg = Err.getFormattedMessage(false);
    SIMPLE_LOG_ERROR("failed to load module: %s", ErrMsg.c_str());
    return exitMain(EXIT_FAILURE, RT.get());
  }
  Module *Mod = *ModRet;

  /// ================ Create isolation ================

  Isolation *Iso = RT->createManagedIsolation();
  if (!Iso) {
    ZEN_LOG_ERROR("failed to create managed isolation");
    return exitMain(EXIT_FAILURE, RT.get());
  }

  /// ================ Create instance ================

  MayBe<Instance *> InstRet = Iso->createInstance(*Mod, GasLimit);
  if (!InstRet) {
    const Error &Err = InstRet.getError();
    ZEN_ASSERT(!Err.isEmpty());
    const auto &ErrMsg = Err.getFormattedMessage(false);
    SIMPLE_LOG_ERROR("failed to create instance: %s", ErrMsg.c_str());
    return exitMain(EXIT_FAILURE, RT.get());
  }
  Instance *Inst = *InstRet;

#ifdef ZEN_ENABLE_EVMABI_TEST
  std::vector<uint8_t> WasmFileBytecode;
  if (!zen::utils::readBinaryFile(Filename, WasmFileBytecode)) {
    SIMPLE_LOG_ERROR("failed to read wasm file %s", Filename.c_str());
    return exitMain(EXIT_FAILURE, RT.get());
  }
  auto EVMAbiMockCtx = zen::host::EVMAbiMockContext::create(WasmFileBytecode);
  Inst->setCustomData((void *)EVMAbiMockCtx.get());
#endif // ZEN_ENABLE_EVMABI_TEST

  /// ================ Call function ================

  std::vector<TypedValue> Results;
  if (!FuncName.empty()) {
    /// Call the specified function
    bool CallRet = RT->callWasmFunction(*Inst, FuncName, Args, Results);
    if (!CallRet) {
      const Error &Err = Inst->getError();
      ZEN_ASSERT(!Err.isEmpty());
      const auto &ErrMsg = Err.getFormattedMessage(false);
      SIMPLE_LOG_ERROR("failed to call function '%s': %s", FuncName.c_str(),
                       ErrMsg.c_str());
      return exitMain(EXIT_FAILURE, RT.get());
    }
    printTypedValueArray(Results);
  } else {
    /// Call the main function
    bool CallRet = RT->callWasmMain(*Inst, Results);
    if (!CallRet) {
      const Error &Err = Inst->getError();
      ZEN_ASSERT(!Err.isEmpty());
      const auto &ErrMsg = Err.getFormattedMessage(false);
      SIMPLE_LOG_ERROR("failed to call main function: %s", ErrMsg.c_str());
      return exitMain(EXIT_FAILURE, RT.get());
    }
  }

  /// ========== Extra compilations and executions for benchmarking ==========

  if (NumExtraCompilations + NumExtraExecutions > 0) {
    CodeHolderUniquePtr Code;
    try {
      Code = CodeHolder::newFileCodeHolder(*RT, Filename);
    } catch (const std::exception &E) {
      SIMPLE_LOG_ERROR("failed to load module: %s", E.what());
      return exitMain(EXIT_FAILURE, RT.get());
    }
    for (uint32_t I = 0; I < NumExtraCompilations; ++I) {
      // Use new filename to avoid cache based on filename
      std::string NewWasmName = Filename + std::to_string(I);
      MayBe<Module *> TestModRet =
          RT->loadModule(NewWasmName, Code->getData(), Code->getSize());
      ZEN_ASSERT(TestModRet);
      RT->unloadModule(*TestModRet);
    }
    for (uint32_t I = 0; I < NumExtraExecutions; ++I) {
      Results.clear();
      IsolationUniquePtr TestIso = RT->createUnmanagedIsolation();
      ZEN_ASSERT(TestIso);
      MayBe<Instance *> TestInstRet = TestIso->createInstance(*Mod, GasLimit);
      ZEN_ASSERT(TestInstRet);
      Instance *TestInst = *TestInstRet;
      if (!FuncName.empty()) {
        RT->callWasmFunction(*TestInst, FuncName, Args, Results);
      } else {
        RT->callWasmMain(*TestInst, Results);
      }
    }
  }

  for (uint32_t I = 0; I < NumExtraRuntimeRuns; ++I) {
    std::unique_ptr<Runtime> ExtraRT = Runtime::newRuntime(Config);
    if (!ExtraRT) {
      SIMPLE_LOG_ERROR("failed to create extra runtime");
      return exitMain(EXIT_FAILURE, RT.get());
    }
#ifdef ZEN_ENABLE_BUILTIN_WASI
    ExtraRT->setWASIArgs(Filename, Args);
    ExtraRT->setWASIEnvs(Envs);
    ExtraRT->setWASIDirs(Dirs);
    if (!LOAD_HOST_MODULE(ExtraRT, zen::host, wasi_snapshot_preview1)) {
      SIMPLE_LOG_ERROR("failed to load WASI module in extra runtime");
      return exitMain(EXIT_FAILURE, RT.get());
    }
#endif
#ifdef ZEN_ENABLE_BUILTIN_ENV
    if (!LOAD_HOST_MODULE(ExtraRT, zen::host, env)) {
      SIMPLE_LOG_ERROR("failed to load env module in extra runtime");
      return exitMain(EXIT_FAILURE, RT.get());
    }
#endif
#ifdef ZEN_ENABLE_EVMABI_TEST
    if (!LOAD_HOST_MODULE(ExtraRT, zen::host, env)) {
      SIMPLE_LOG_ERROR("failed to load evmabi mock module in extra runtime");
      return exitMain(EXIT_FAILURE, RT.get());
    }
#endif
    MayBe<Module *> ExtraModRet =
        ExtraRT->loadModule(Filename, ActualEntryHint);
    if (!ExtraModRet) {
      const Error &Err = ExtraModRet.getError();
      const auto &ErrMsg = Err.getFormattedMessage(false);
      SIMPLE_LOG_ERROR("failed to load module in extra runtime: %s",
                       ErrMsg.c_str());
      return exitMain(EXIT_FAILURE, RT.get());
    }
    Isolation *ExtraIso = ExtraRT->createManagedIsolation();
    if (!ExtraIso) {
      SIMPLE_LOG_ERROR("failed to create isolation in extra runtime");
      return exitMain(EXIT_FAILURE, RT.get());
    }
    MayBe<Instance *> ExtraInstRet =
        ExtraIso->createInstance(**ExtraModRet, GasLimit);
    if (!ExtraInstRet) {
      const Error &Err = ExtraInstRet.getError();
      const auto &ErrMsg = Err.getFormattedMessage(false);
      SIMPLE_LOG_ERROR("failed to create instance in extra runtime: %s",
                       ErrMsg.c_str());
      return exitMain(EXIT_FAILURE, RT.get());
    }
    std::vector<TypedValue> ExtraResults;
    bool ExtraCallRet =
        !FuncName.empty() ? ExtraRT->callWasmFunction(**ExtraInstRet, FuncName,
                                                      Args, ExtraResults)
                          : ExtraRT->callWasmMain(**ExtraInstRet, ExtraResults);
    if (!ExtraCallRet) {
      const Error &Err = (*ExtraInstRet)->getError();
      const auto &ErrMsg = Err.getFormattedMessage(false);
      SIMPLE_LOG_ERROR("failed to execute in extra runtime: %s",
                       ErrMsg.c_str());
      return exitMain(EXIT_FAILURE, RT.get());
    }
  }

#ifdef ZEN_ENABLE_BUILTIN_WASI
  int ExitCode = Inst->getExitCode();
#else
  int ExitCode = EXIT_SUCCESS;

#endif

  if (EnableBenchmark) {
    _exit(ExitCode);
  }

  /// ================ Delete instance ================

  if (!Iso->deleteInstance(Inst)) {
    ZEN_LOG_ERROR("failed to delete instance");
    return exitMain(EXIT_FAILURE, RT.get());
  }

  /// ================ Delete isolation ================

  if (!RT->deleteManagedIsolation(Iso)) {
    ZEN_LOG_ERROR("failed to delete isolation");
    return exitMain(EXIT_FAILURE, RT.get());
  }

#ifdef NDEBUG
  Mod->releaseMemoryAllocatorCache();
  if (EnableBenchmark) {
    // zen cli no need to free resources(or async tasks) when run success.
    // OS will do that
    ::exit(exitMain(ExitCode, RT.get()));
  }
#endif // NDEBUG

  /// ================ Unload user's module ================

  if (!RT->unloadModule(Mod)) {
    ZEN_LOG_ERROR("failed to unload module");
    return exitMain(EXIT_FAILURE, RT.get());
  }

  /// ================ Unload env module ================

#ifdef ZEN_ENABLE_BUILTIN_ENV
  if (!RT->unloadHostModule(EnvMod)) {
    ZEN_LOG_ERROR("failed to unload env module");
    return exitMain(EXIT_FAILURE, RT.get());
  }

#endif

  /// ================ Unload WASI module ================

#ifdef ZEN_ENABLE_BUILTIN_WASI
  if (!RT->unloadHostModule(WASIMod)) {
    ZEN_LOG_ERROR("failed to unload WASI module");
    return exitMain(EXIT_FAILURE, RT.get());
  }
#endif

  return exitMain(ExitCode, RT.get());
}
