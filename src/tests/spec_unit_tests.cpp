// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "host/spectest/spectest.h"
#include "host/wasi/wasi.h"
#include "tests/spectest.h"
#include "tests/test_utils.h"
#include "utils/logging.h"
#include "zetaengine.h"

#include <CLI/CLI.hpp>
#include <array>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <functional>
#include <gtest/gtest.h>
#include <initializer_list>
#include <sstream>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include <fstream>

using namespace std::literals;
using namespace zen::common;
using namespace zen::runtime;
using namespace zen::host;
using namespace zen::test;
using namespace zen::utils;

namespace zen::test {
static SpecTest T(filesystem::u8path(findExecutableDir().append("/wast"sv)));
// Parameterized testing class.
class SpecUnitTest
    : public testing::TestWithParam<std::pair<std::string, std::string>> {};

// Mirror the auxiliary "test" module from core/imports.wast using the host
// API. The spec runner does not link scalar exports.
struct ImportFixture {
  WASMType I32[2] = {WASMType::I32, WASMType::I32};
  WASMType I64[2] = {WASMType::I64, WASMType::I64};
  WASMType F32[1] = {WASMType::F32};
  NativeFuncDesc Functions[7]{};
  BuiltinModuleDesc Desc{};

  void install(Runtime &RT) {
    uint32_t Count = 0;
    auto Add = [&](const char *Name, auto Fn, uint32_t Params, uint32_t Returns,
                   WASMType *Types) {
      Functions[Count++] = {RT.newSymbol(Name, std::strlen(Name)),
                            reinterpret_cast<void *>(Fn),
                            Params,
                            Returns,
                            Types,
                            false};
    };
    Add(
        "func", +[](Instance *) {}, 0, 0, nullptr);
    Add(
        "func-i32", +[](Instance *, int32_t) {}, 1, 0, I32);
    Add(
        "func-f32", +[](Instance *, float) {}, 1, 0, F32);
    Add(
        "func->i32", +[](Instance *) { return 22; }, 0, 1, I32);
    Add(
        "func->f32", +[](Instance *) { return 11.0f; }, 0, 1, F32);
    Add(
        "func-i32->i32", +[](Instance *, int32_t X) { return X; }, 1, 1, I32);
    Add(
        "func-i64->i64", +[](Instance *, int64_t X) { return X; }, 1, 1, I64);
    Desc._name = "test";
    Desc.Functions = Functions;
    Desc.NumFunctions = Count;
    Desc._unload_func = [](VNMIEnv *Env, NativeFuncDesc *Funcs) {
      for (unsigned I = 0; I < 7; ++I) {
        Env->freeSymbol(Funcs[I]._name);
      }
    };
    ASSERT_NE(RT.loadHostModule(Desc), nullptr);
    ASSERT_TRUE(RT.registerHostImport("test", "global-i32",
                                      HostGlobal{{55, WASMType::I32}}));
    ASSERT_TRUE(RT.registerHostImport("test", "global-f32",
                                      HostGlobal{{44.0f, WASMType::F32}}));
    ASSERT_TRUE(RT.registerHostImport("test", "table-10-inf",
                                      HostTable{10, std::nullopt, {}}));
    ASSERT_TRUE(RT.registerHostImport("test", "memory-2-inf",
                                      HostMemory{2, std::nullopt, {}}));
  }
};

static void installSpecImports(Runtime &RT) {
  ASSERT_TRUE(
      RT.registerHostImport("spectest", "table", HostTable{10, 20, {}}));
  ASSERT_TRUE(
      RT.registerHostImport("spectest", "memory", HostMemory{1, 2, {}}));
  auto Global = [&](const char *Name, const char *Index, TypedValue Value) {
    ASSERT_TRUE(RT.registerHostImport("spectest", std::string("global_") + Name,
                                      HostGlobal{Value}));
    const HostGlobal Zero{{UntypedValue{}, Value.Type}};
    ASSERT_TRUE(RT.registerHostImport("env", Index, Zero));
    ASSERT_TRUE(RT.registerHostImport("env", std::string("imm_") + Name, Zero));
    ASSERT_TRUE(RT.registerHostImport("env", std::string("mut_") + Name,
                                      HostGlobal{Zero.Value, true}));
  };
  Global("i32", "g0", {666, WASMType::I32});
  Global("i64", "g1", {int64_t{666}, WASMType::I64});
  Global("f32", "g2", {666.6f, WASMType::F32});
  Global("f64", "g3", {666.6, WASMType::F64});
}

void testWithUnitName(const std::pair<std::string, std::string> &UnitPair) {
  const char *CategoryName = UnitPair.first.c_str();
  const char *UnitName = UnitPair.second.c_str();
  printf("Testing unit name: %s/%s\n", CategoryName, UnitName);
  RuntimeConfig Config = T.getConfig();
#ifndef ZEN_ENABLE_DWASM
  // These MVP cases require rejection of multi-value types.
  if (UnitPair.first == "core" &&
      (UnitPair.second == "type" || UnitPair.second == "binary" ||
       UnitPair.second == "func")) {
    Config.Features = WasmFeatures::wasm1_0();
  }
#endif
#ifdef ZEN_ENABLE_WASM_SIMD
  if (UnitPair.first == "spec_extra" && UnitPair.second == "invalid_v128") {
    Config.Features = WasmFeatures::wasm1_0();
  }
#endif
  ImportFixture Fixture;
  std::unique_ptr<Runtime> Runtime = Runtime::newRuntime(Config);
  ASSERT_NE(Runtime, nullptr);
#ifdef ZEN_ENABLE_SINGLEPASS_JIT
  if (Config.Mode == RunMode::SinglepassMode) {
    ASSERT_EQ(Runtime->getConfig().Mode, Config.Mode);
  }
#endif
#ifdef ZEN_ENABLE_MULTIPASS_JIT
  if (Config.Mode == RunMode::MultipassMode) {
    ASSERT_EQ(Runtime->getConfig().Mode, Config.Mode);
    ASSERT_EQ(Runtime->getConfig().EnableMultipassLazy,
              Config.EnableMultipassLazy);
  }
#endif
  LOAD_HOST_MODULE(Runtime, host, wasi_snapshot_preview1);
  LOAD_HOST_MODULE(Runtime, host, spectest);
  installSpecImports(*Runtime);
  if (UnitPair.first == "core" && UnitPair.second == "imports") {
    Fixture.install(*Runtime);
  } else if (UnitPair.second == "host-imports") {
    ASSERT_TRUE(Runtime->registerHostImport("env", "offset",
                                            HostGlobal{{1, WASMType::I32}}));
    ASSERT_TRUE(Runtime->registerHostImport(
        "env", "counter", HostGlobal{{7, WASMType::I32}, true}));
    ASSERT_TRUE(Runtime->registerHostImport("env", "bytes",
                                            HostMemory{2, 3, {42, 55}}));
    ASSERT_TRUE(Runtime->registerHostImport("env", "functions",
                                            HostTable{2, 3, {0, 0}}));
  }
  std::unordered_map<std::string, Instance *> InstanceMap;
#ifdef ZEN_ENABLE_WASM_SIMD
  Isolation *SuiteIsolation = Runtime->createManagedIsolation();
  ASSERT_NE(SuiteIsolation, nullptr);
  T.OnRegister = [&](const std::string &Name, const std::string &Alias) {
    return InstanceMap.at(Name)->registerVectorGlobals(Alias);
  };
#endif
  T.OnInstantiate = [&](const std::string ModuleName,
                        const std::string Filename) -> std::string {
    const auto &ModRet = Runtime->loadModule(Filename);
    Module *Mod = nullptr;
    if (ModRet) {
      Mod = *ModRet;
    } else {
      return ModRet.getError().getFormattedMessage();
    }
#ifdef ZEN_ENABLE_WASM_SIMD
    Isolation *Iso = SuiteIsolation;
#else
    Isolation *Iso = Runtime->createManagedIsolation();
#endif
    ZEN_ASSERT(Iso);
    const auto &InstRet = Iso->createInstance(*Mod);
    Instance *Inst = nullptr;
    if (InstRet) {
      Inst = *InstRet;
    } else {
      return InstRet.getError().getFormattedMessage();
    }
    ZEN_ASSERT(!ModuleName.empty());
    InstanceMap[ModuleName] = Inst;
    return "";
  };

  T.OnTrapInstantiate = [&](const std::string &Filename) -> std::string {
    const auto &ModRet = Runtime->loadModule(Filename);
    Module *Mod = nullptr;
    if (ModRet) {
      Mod = *ModRet;
    } else {
      return ModRet.getError().getFormattedMessage();
    }
#ifdef ZEN_ENABLE_WASM_SIMD
    Isolation *TmpIsolation = SuiteIsolation;
#else
    IsolationUniquePtr TmpIsolation = Runtime->createUnmanagedIsolation();
#endif
    ZEN_ASSERT(TmpIsolation);
    const auto &InstRet = TmpIsolation->createInstance(*Mod);
    if (!InstRet) {
      return InstRet.getError().getFormattedMessage();
    }
    return "";
  };

  T.OnInvoke = [&](const std::string &ModuleName, const std::string &MethodName,
                   const std::vector<TypedValue> &Params)
      -> std::tuple<std::vector<TypedValue>, std::string, uint64_t> {
    ZEN_ASSERT(!ModuleName.empty());
    ZEN_ASSERT(InstanceMap.count(ModuleName));

    Instance &Inst = *InstanceMap[ModuleName];
    // Wast allows to continue execution after a trap, so we need to clear the
    // error left by the previous execution.
    Inst.clearError();

    uint64_t SpecTestInitGasLimit = 10000;
    Inst.setGas(SpecTestInitGasLimit);

    uint32_t FuncIdx;
    std::vector<TypedValue> Results;

    if (!Inst.getModule()->getExportFunc(MethodName, FuncIdx)) {
      return {Results, "cannot find function " + MethodName, Inst.getGas()};
    }

#ifdef ZEN_ENABLE_SINGLEPASS_JIT
    if (Config.Mode == RunMode::SinglepassMode &&
        FuncIdx >= Inst.getModule()->getNumImportFunctions()) {
      auto *Func = Inst.getFunctionInst(FuncIdx);
      EXPECT_TRUE(Func && Func->JITCodePtr) << MethodName;
    }
#endif
#ifdef ZEN_ENABLE_MULTIPASS_JIT
    if (Config.Mode == RunMode::MultipassMode &&
        FuncIdx >= Inst.getModule()->getNumImportFunctions()) {
      auto *Func = Inst.getFunctionInst(FuncIdx);
      EXPECT_TRUE(Func && Func->JITCodePtr) << MethodName;
      if (Config.EnableMultipassLazy) {
        EXPECT_NE(Inst.getModule()->getLazyJITCompiler(), nullptr);
      } else {
        EXPECT_GT(Inst.getModule()->getJITCodeSize(), 0u);
      }
    }
#endif
    Runtime->callWasmFunction(Inst, FuncIdx, Params, Results);
#ifdef ZEN_ENABLE_DWASM
    EXPECT_EQ(Inst.getStackCost(), 0u) << MethodName;
    EXPECT_FALSE(Inst.inHostAPI()) << MethodName;
#endif
    const Error &Err = Inst.getError();
    return {Results, Err.getFormattedMessage(), Inst.getGas()};
  };

  T.run(UnitPair);
}

static RuntimeConfig quotaConfig() {
  auto Config = T.getConfig();
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Config.DisableWASI = true;
#endif
  Config.MaxWasmMemoryPages = 2;
  Config.MaxWasmTableElements = 2;
  Config.MaxWasmInstancesPerIsolation = 1;
  return Config;
}

#ifdef ZEN_ENABLE_WASM_SIMD
TEST(WasmSIMD, RejectMalformedAndPrivateInstructions) {
  auto RT = Runtime::newRuntime(quotaConfig());
  ASSERT_TRUE(RT);
  auto Reject = [&](std::initializer_list<uint8_t> Body) {
    auto Size = static_cast<uint8_t>(Body.size());
    std::vector<uint8_t> Bytes = {0,   97,
                                  115, 109,
                                  1,   0,
                                  0,   0,
                                  1,   4,
                                  1,   96,
                                  0,   0,
                                  3,   2,
                                  1,   0,
                                  10,  uint8_t(Size + 4),
                                  1,   uint8_t(Size + 2),
                                  0};
    Bytes.insert(Bytes.end(), Body);
    Bytes.push_back(11);
    EXPECT_FALSE(RT->loadModule("malformed", Bytes.data(), Bytes.size()));
  };
  Reject({0x16});
  Reject({0x17});
  Reject({0x18});
  Reject({0xfd, 12, 0});                        // truncated v128.const
  Reject({0xfd, 0x80, 2});                      // missing swizzle operands
  Reject({0xfd, 0x8c, 0x80, 0x80, 0x80, 0x10}); // u32 overflow
}

// Use binary fixtures: the minimum supported WABT predates relaxed SIMD.
using SimdBytes = std::array<uint8_t, 16>;

template <typename T> static SimdBytes splat(T Value) {
  SimdBytes Bytes;
  for (size_t I = 0; I < Bytes.size(); I += sizeof(T))
    std::memcpy(Bytes.data() + I, &Value, sizeof(T));
  return Bytes;
}

static std::vector<uint8_t>
relaxedModule(uint32_t Op, std::initializer_list<SimdBytes> Inputs) {
  // (func (export "f") (result v128) ... )
  std::vector<uint8_t> Body = {0};
  for (const auto &Input : Inputs) {
    Body.insert(Body.end(), {0xfd, 12});
    Body.insert(Body.end(), Input.begin(), Input.end());
  }
  Body.insert(Body.end(),
              {0xfd, uint8_t(0x80 | (Op & 127)), uint8_t(Op >> 7), 11});
  std::vector<uint8_t> Bytes = {0,    97,
                                115,  109,
                                1,    0,
                                0,    0,
                                1,    5,
                                1,    96,
                                0,    1,
                                0x7b, 3,
                                2,    1,
                                0,    7,
                                5,    1,
                                1,    'f',
                                0,    0,
                                10,   uint8_t(Body.size() + 2),
                                1,    uint8_t(Body.size())};
  Bytes.insert(Bytes.end(), Body.begin(), Body.end());
  return Bytes;
}

TEST(WasmSIMD, RelaxedRequiresBothFeatures) {
  auto Bytes = relaxedModule(0x100, {{}, {}});
  for (auto Profile : {WasmProfile::CommunityDefault, WasmProfile::Wasm1_0,
                       WasmProfile::DWasmStrict}) {
    auto Config = quotaConfig();
    Config.Features = WasmFeatures::fromProfile(Profile);
    EXPECT_EQ(Config.Features.RelaxedSIMD,
              Profile == WasmProfile::CommunityDefault);
    for (bool Enable : {false, true}) {
      Config.Features.RelaxedSIMD = Enable;
      auto RT = Runtime::newRuntime(Config);
      ASSERT_TRUE(RT);
      auto Mod = RT->loadModule("relaxed", Bytes.data(), Bytes.size());
      EXPECT_EQ(static_cast<bool>(Mod),
                Enable && Profile == WasmProfile::CommunityDefault);
    }
  }
}

TEST(WasmSIMD, RelaxedInstructions) {
  auto Config = quotaConfig();
  ASSERT_TRUE(Config.Features.RelaxedSIMD);
  for (auto Bytes :
       {relaxedModule(0x105, {{}, {}}), relaxedModule(0x114, {{}, {}})}) {
    auto RT = Runtime::newRuntime(Config);
    ASSERT_TRUE(RT);
    EXPECT_FALSE(RT->loadModule("invalid", Bytes.data(), Bytes.size()));
  }
  auto Check = [&](uint32_t Op, std::initializer_list<SimdBytes> Inputs,
                   SimdBytes Expected) {
    SCOPED_TRACE(Op);
    auto Bytes = relaxedModule(Op, Inputs);
    auto RT = Runtime::newRuntime(Config);
    ASSERT_TRUE(RT);
    auto Mod = RT->loadModule("relaxed", Bytes.data(), Bytes.size());
    ASSERT_TRUE(Mod);
    auto Instance = RT->createManagedIsolation()->createInstance(**Mod);
    ASSERT_TRUE(Instance);
    std::vector<TypedValue> Results;
    ASSERT_TRUE(RT->callWasmFunction(**Instance, "f", {}, Results));
    ASSERT_EQ(Results.size(), 1u);
    SimdBytes Actual;
    std::memcpy(Actual.data(), &Results[0].Value.Vec, Actual.size());
    EXPECT_EQ(Actual, Expected);
  };

  Check(0x100, {{1, 2, 3}, {2, 16, 128, 1}},
        {3, 0, 0, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1});
  Check(0x101, {splat(-3.75f)}, splat<int32_t>(-3));
  Check(0x102, {splat(0x1p32f)}, splat<uint32_t>(UINT32_MAX));
  Check(0x103, {splat(-1.5)}, {255, 255, 255, 255, 255, 255, 255, 255});
  Check(0x104, {splat(3.5)}, {3, 0, 0, 0, 3});
  Check(0x105, {splat(0x1.000002p0f), splat(0x1.fffffcp-1f), splat(-1.f)},
        splat(-0x1p-46f));
  Check(0x106, {splat(2.f), splat(3.f), splat(1.f)}, splat(-5.f));
  Check(0x107, {splat(2.), splat(3.), splat(1.)}, splat(7.));
  Check(0x108, {splat(2.), splat(3.), splat(1.)}, splat(-5.));
  for (uint32_t Op = 0x109; Op <= 0x10c; ++Op)
    Check(Op,
          {splat<uint8_t>(0xaa), splat<uint8_t>(0x55), splat<uint8_t>(0xf0)},
          splat<uint8_t>(0xa5));
  Check(0x10d, {splat(0.f), splat(-0.f)}, splat(-0.f));
  Check(0x10e, {splat(2.f), splat(3.f)}, splat(3.f));
  Check(0x10f, {splat(2.), splat(3.)}, splat(2.));
  Check(0x110, {splat(-0.), splat(0.)}, splat(0.));
  Check(0x111, {splat<int16_t>(INT16_MIN), splat<int16_t>(INT16_MIN)},
        splat<int16_t>(INT16_MAX));
  Check(0x112, {{255, 2, 3, 4}, {3, 5, 6, 7}}, {7, 0, 46});
  Check(0x113, {{255, 2, 3, 4}, {3, 5, 6, 7}, {255, 255, 255, 255}}, {52});
  Check(0x113, {splat<int8_t>(-128), splat<int8_t>(-128), {}},
        splat<int32_t>(-65536));
}

TEST(WasmSIMD, RegisteredGlobalsBelongToTheIsolation) {
  auto RT = Runtime::newRuntime(quotaConfig());
  ASSERT_TRUE(RT);
  const auto Prefix =
      findExecutableDir() + "/wast/simd/registration/registration.";
  auto Provider = RT->loadModule(Prefix + "0.wasm");
  ASSERT_TRUE(Provider);
  auto *Iso = RT->createManagedIsolation();
  auto Source = Iso->createInstance(**Provider);
  ASSERT_TRUE(Source);
  ASSERT_TRUE((*Source)->registerVectorGlobals("vectors"));
  auto Consumer = RT->loadModule(Prefix + "2.wasm");
  ASSERT_TRUE(Consumer);
  auto Other = RT->createManagedIsolation()->createInstance(**Consumer);
  ASSERT_FALSE(Other);
  EXPECT_EQ(Other.getError().getCode(), ErrorCode::UnknownImport);
  ASSERT_TRUE(Iso->deleteInstance(*Source));
  auto Target = Iso->createInstance(**Consumer);
  ASSERT_TRUE(Target);
  std::vector<TypedValue> Results;
  ASSERT_TRUE(RT->callWasmFunction(**Target, "read", {}, Results));
  ASSERT_EQ(Results.size(), 1u);
  EXPECT_EQ(Results[0].Value.Vec.I64x2[0], 1);
  EXPECT_EQ(Results[0].Value.Vec.I64x2[1], 2);
}

TEST(WasmSIMD, ScalarProfilesRejectInstructionsWithoutVectorSignatures) {
  // () -> () { i32.const 0; i8x16.splat; drop }
  const uint8_t Bytes[] = {0, 97, 115, 109, 1, 0,    0,  0,  1,  4,
                           1, 96, 0,   0,   3, 2,    1,  0,  10, 9,
                           1, 7,  0,   65,  0, 0xfd, 15, 26, 11};
  for (auto Profile : {WasmProfile::CommunityDefault, WasmProfile::Wasm1_0,
                       WasmProfile::DWasmStrict}) {
    auto Config = quotaConfig();
    Config.Features = WasmFeatures::fromProfile(Profile);
    auto RT = Runtime::newRuntime(Config);
    ASSERT_TRUE(RT);
    auto Mod = RT->loadModule("simd", Bytes, sizeof(Bytes));
    EXPECT_EQ(static_cast<bool>(Mod), Profile == WasmProfile::CommunityDefault);
  }
}
#endif

TEST(WasmQuotas, GuestRetriesCannotExceedMemoryLimit) {
  auto RT = Runtime::newRuntime(quotaConfig());
  ASSERT_TRUE(RT);
  auto Mod =
      RT->loadModule(findExecutableDir() +
                     "/wast/spec_extra/resource_limits/resource_limits.0.wasm");
  ASSERT_TRUE(Mod);
  auto *Iso = RT->createManagedIsolation();
  auto Inst = Iso->createInstance(**Mod, 100000);
  ASSERT_TRUE(Inst);
  EXPECT_EQ((*Inst)->getTableInst(0)->MaxSize, 2u);
  auto &Mem = (*Inst)->getDefaultMemoryInst();
  Mem.MemBase[0] = 42;
  std::vector<TypedValue> Results;
  ASSERT_TRUE(RT->callWasmFunction(**Inst, "retry", {}, Results));
  ASSERT_EQ(Results.size(), 1u);
  EXPECT_EQ(Results[0].Value.I32, 2);
  Results.clear();
  ASSERT_TRUE(RT->callWasmFunction(**Inst, "grow", {}, Results));
  ASSERT_EQ(Results.size(), 1u);
  EXPECT_EQ(Results[0].Value.I32, -1);
  EXPECT_FALSE((*Inst)->growLinearMemory(0, UINT32_MAX));
  EXPECT_TRUE((*Inst)->growLinearMemory(0, 0));
  EXPECT_EQ(Mem.CurPages, 2u);
  EXPECT_EQ(Mem.MemBase[0], 42);
}

TEST(WasmQuotas, FailedAdmissionsReleaseSlotsAndIsolationsAreIndependent) {
  auto RT = Runtime::newRuntime(quotaConfig());
  ASSERT_TRUE(RT);
  auto *Iso = RT->createManagedIsolation();
  auto Load = [&](const char *Name, std::initializer_list<uint8_t> Sections) {
    std::vector<uint8_t> Bytes = {0, 0x61, 0x73, 0x6d, 1, 0, 0, 0};
    Bytes.insert(Bytes.end(), Sections);
    return RT->loadModule(Name, Bytes.data(), Bytes.size());
  };
  auto Table = Load("table", {4, 4, 1, 0x70, 0, 3});
  auto Memory = Load("memory", {5, 3, 1, 0, 3});
  // Declared minima fit, but the linked host resources exceed the quotas.
  ASSERT_TRUE(RT->registerHostImport("m", "t", HostTable{3, 3, {}}));
  ASSERT_TRUE(RT->registerHostImport("m", "p", HostMemory{3, 3, {}}));
  auto ImportedTable = Load("it", {2, 9, 1, 1, 'm', 1, 't', 1, 0x70, 0, 1});
  auto ImportedMemory = Load("im", {2, 8, 1, 1, 'm', 1, 'p', 2, 0, 1});
  auto Empty = Load("empty", {});
  ASSERT_TRUE(Table);
  ASSERT_TRUE(Memory);
  ASSERT_TRUE(ImportedTable);
  ASSERT_TRUE(ImportedMemory);
  ASSERT_TRUE(Empty);
  auto Denied = [&](Module &Mod, ErrorCode Code) {
    auto Result = Iso->createInstance(Mod);
    ASSERT_FALSE(Result);
    EXPECT_EQ(Result.getError().getPhase(), ErrorPhase::Instantiation);
    EXPECT_EQ(Result.getError().getCode(), Code);
  };
  Denied(**ImportedTable, ErrorCode::WasmTableLimitExceeded);
  Denied(**ImportedMemory, ErrorCode::WasmMemoryLimitExceeded);
  for (unsigned I = 0; I < 32; ++I) {
    Denied(**Table, ErrorCode::WasmTableLimitExceeded);
    Denied(**Memory, ErrorCode::WasmMemoryLimitExceeded);
    auto Live = Iso->createInstance(**Empty);
    ASSERT_TRUE(Live);
    Denied(**Empty, ErrorCode::WasmInstanceLimitExceeded);
    ASSERT_TRUE(Iso->deleteInstance(*Live));
  }
  ASSERT_TRUE(Iso->createInstance(**Empty));
  ASSERT_TRUE(RT->createManagedIsolation()->createInstance(**Empty));
}

TEST(WasmQuotas, ZeroIsAnInclusiveLimit) {
  auto Config = quotaConfig();
  Config.MaxWasmMemoryPages = 0;
  Config.MaxWasmTableElements = 0;
  auto RT = Runtime::newRuntime(Config);
  ASSERT_TRUE(RT);
  // (module (table 0 funcref) (memory 0))
  const uint8_t Bytes[] = {0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 4, 4,
                           1, 0x70, 0,    0,    5, 3, 1, 0, 0};
  auto Mod = RT->loadModule("zero", Bytes, sizeof(Bytes));
  ASSERT_TRUE(Mod);
  auto *Iso = RT->createManagedIsolation();
  auto Live = Iso->createInstance(**Mod);
  ASSERT_TRUE(Live);
  EXPECT_EQ((*Live)->getTableInst(0)->MaxSize, 0u);
  EXPECT_FALSE((*Live)->growLinearMemory(0, 1));
  ASSERT_TRUE(Iso->deleteInstance(*Live));
  Config.MaxWasmInstancesPerIsolation = 0;
  RT->setConfig(Config);
  auto Result = Iso->createInstance(**Mod);
  ASSERT_FALSE(Result);
  EXPECT_EQ(Result.getError().getCode(), ErrorCode::WasmInstanceLimitExceeded);
}

TEST_P(SpecUnitTest, TestSpec) {
  const auto &UnitPair = GetParam();
  testWithUnitName(UnitPair);
}

// Initiate test suite.
INSTANTIATE_TEST_SUITE_P(spec, SpecUnitTest, testing::ValuesIn(T.enumerate()));
} // namespace zen::test

GTEST_API_ int main(int argc, char *argv[]) {
  testing::InitGoogleTest();
  CLI::App CLIParser{"SpecTests Command Line Interface\n", "specUnitTests"};
  std::string TestUnit;
  std::string TestCategory;
  LoggerLevel LogLevel = LoggerLevel::Info;
  RuntimeConfig Config;

  const std::unordered_map<std::string, InputFormat> FormatMap = {
      {"wasm", InputFormat::WASM},
      {"evm", InputFormat::EVM},
  };
  const std::unordered_map<std::string, RunMode> ModeMap = {
      {"interpreter", RunMode::InterpMode},
      {"singlepass", RunMode::SinglepassMode},
      {"multipass", RunMode::MultipassMode},
  };

  const std::unordered_map<std::string, LoggerLevel> LogMap = {
      {"trace", LoggerLevel::Trace}, {"debug", LoggerLevel::Debug},
      {"info", LoggerLevel::Info},   {"warn", LoggerLevel::Warn},
      {"error", LoggerLevel::Error}, {"fatal", LoggerLevel::Fatal},
      {"off", LoggerLevel::Off},
  };

  CLIParser.add_option("TEST_UNIT", TestUnit, "Test Unit");
  CLIParser.add_option("--format", Config.Format, "Input format")
      ->transform(CLI::CheckedTransformer(FormatMap, CLI::ignore_case));
  CLIParser.add_option("-m,--mode", Config.Mode, "Running mode")
      ->transform(CLI::CheckedTransformer(ModeMap, CLI::ignore_case));
  CLIParser.add_option("-c, --category", TestCategory, "Test Category");
  CLIParser.add_flag("--disable-wasm-memory-map", Config.DisableWasmMemoryMap,
                     "Disable Wasm memory mapping");
  CLIParser.add_option("--log-level", LogLevel, "Log level")
      ->transform(CLI::CheckedTransformer(LogMap, CLI::ignore_case));
#ifdef ZEN_ENABLE_MULTIPASS_JIT
  CLIParser.add_flag("--disable-multipass-greedyra",
                     Config.DisableMultipassGreedyRA,
                     "Disable greedy register allocation of multipass JIT");
  CLIParser.add_flag("--enable-greedy-scalar-avx", Config.EnableGreedyScalarAVX,
                     "Enable scalar AVX in Greedy-allocated Wasm functions");
  CLIParser.add_flag("--disable-auto-greedy-scalar-avx",
                     Config.DisableAutoGreedyScalarAVX,
                     "Disable automatic scalar AVX selection");
  auto *DMMOption = CLIParser.add_flag(
      "--disable-multipass-multithread", Config.DisableMultipassMultithread,
      "Disable multithread compilation of multipass JIT");
  CLIParser
      .add_option("--num-multipass-threads", Config.NumMultipassThreads,
                  "Number of threads for multipass JIT(set 0 for automatic "
                  "determination)")
      ->excludes(DMMOption);
  CLIParser.add_flag("--enable-multipass-lazy", Config.EnableMultipassLazy,
                     "Enable multipass lazy mode(on request compile)");
  CLIParser.add_flag("--enable-lazy-private-tiering",
                     Config.EnableLazyPrivateTiering,
                     "Enable private loop tiering during lazy MT spec tests");
  CLIParser.add_flag("--enable-profile-guided-jit",
                     Config.EnableProfileGuidedJIT,
                     "Enable profile-guided JIT mode");
  CLIParser.add_option("--jit-trigger-calls", Config.JITTriggerCallCount,
                       "PGJ: call count threshold to trigger JIT");
  CLIParser.add_option("--jit-trigger-gas", Config.JITTriggerTotalGas,
                       "PGJ: gas usage threshold to trigger JIT");
  CLIParser.add_option("--ring-buffer-capacity", Config.RingBufferCapacity,
                       "PGJ: sliding window ring buffer capacity");
#endif // ZEN_ENABLE_MULTIPASS_JIT

  CLI11_PARSE(CLIParser, argc, argv);

  zen::setGlobalLogger(
      createConsoleLogger("zen_spec_unit_tests_logger", LogLevel));

  T.setConfig(Config);

  if (TestUnit.empty()) {
    if (TestCategory.empty()) {
      return RUN_ALL_TESTS();
    }
    bool FoundCategory = false;
    for (const auto &Unit : T.enumerate()) {
      if (Unit.first == TestCategory) {
        FoundCategory = true;
        testWithUnitName(Unit);
      }
    }
    if (!FoundCategory) {
      ZEN_LOG_ERROR("unknown test category %s", TestCategory.c_str());
      return EXIT_FAILURE;
    }
    return testing::Test::HasFailure() ? EXIT_FAILURE : EXIT_SUCCESS;
  }
  if (TestCategory.empty()) {
    TestCategory = "core"; // default category
  }
  testWithUnitName({TestCategory, TestUnit});
  return testing::Test::HasFailure() ? EXIT_FAILURE : EXIT_SUCCESS;
}
