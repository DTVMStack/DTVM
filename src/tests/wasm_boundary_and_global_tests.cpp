// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "common/defines.h"
#include "common/errors.h"
#include "common/wasm_features.h"
#include "runtime/isolation.h"
#include "runtime/memory.h"
#include "runtime/module.h"
#include "runtime/runtime.h"
#include "zetaengine.h"

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using zen::common::DefaultBytesNumPerPage;
using zen::common::ErrorCode;
using zen::common::getError;
using zen::common::RunMode;
using zen::common::TypedValue;
using zen::common::WasmFeatures;
using zen::common::WASMType;
using zen::runtime::HostGlobal;
using zen::runtime::HostMemory;
using zen::runtime::HostTable;
using zen::runtime::Instance;
using zen::runtime::Isolation;
using zen::runtime::Module;
using zen::runtime::Runtime;
using zen::runtime::RuntimeConfig;
using zen::runtime::WasmMemoryAllocator;
using zen::runtime::WasmMemoryAllocatorMmapSize;
using zen::runtime::WasmMemoryData;

namespace {

using Bytes = std::vector<uint8_t>;

constexpr uint8_t kI32 = 0x7f;
constexpr uint8_t kI64 = 0x7e;
constexpr uint8_t kF32 = 0x7d;
constexpr uint8_t kF64 = 0x7c;
constexpr uint8_t kVoid = 0x40;

constexpr uint8_t kSecType = 1;
constexpr uint8_t kSecImport = 2;
constexpr uint8_t kSecFunction = 3;
constexpr uint8_t kSecMemory = 5;
constexpr uint8_t kSecGlobal = 6;
constexpr uint8_t kSecExport = 7;
constexpr uint8_t kSecCode = 10;

constexpr uint8_t kImportGlobal = 0x03;
constexpr uint8_t kExportFunc = 0x00;

constexpr uint8_t kOpBlock = 0x02;
constexpr uint8_t kOpLoop = 0x03;
constexpr uint8_t kOpEnd = 0x0b;
constexpr uint8_t kOpBr = 0x0c;
constexpr uint8_t kOpBrIf = 0x0d;
constexpr uint8_t kOpBrTable = 0x0e;
constexpr uint8_t kOpCall = 0x10;
constexpr uint8_t kOpDrop = 0x1a;
constexpr uint8_t kOpLocalGet = 0x20;
constexpr uint8_t kOpLocalSet = 0x21;
constexpr uint8_t kOpGlobalGet = 0x23;
constexpr uint8_t kOpGlobalSet = 0x24;
constexpr uint8_t kOpI32Load = 0x28;
constexpr uint8_t kOpI32Store = 0x36;
constexpr uint8_t kOpMemorySize = 0x3f;
constexpr uint8_t kOpMemoryGrow = 0x40;
constexpr uint8_t kOpI32Const = 0x41;
constexpr uint8_t kOpI64Const = 0x42;
constexpr uint8_t kOpI32GeU = 0x4f;
constexpr uint8_t kOpI32Add = 0x6a;
constexpr uint8_t kOpI64Add = 0x7c;
constexpr uint8_t kOpF32Add = 0x92;
constexpr uint8_t kOpF64Add = 0xa0;

void writeU32(Bytes &Out, uint32_t V) {
  do {
    uint8_t B = static_cast<uint8_t>(V & 0x7fu);
    V >>= 7;
    if (V != 0) {
      B |= 0x80u;
    }
    Out.push_back(B);
  } while (V != 0);
}

void writeS32(Bytes &Out, int32_t V) {
  bool More = true;
  while (More) {
    uint8_t B = static_cast<uint8_t>(V & 0x7f);
    V >>= 7;
    if ((V == 0 && (B & 0x40) == 0) || (V == -1 && (B & 0x40) != 0)) {
      More = false;
    } else {
      B |= 0x80u;
    }
    Out.push_back(B);
  }
}

void writeStr(Bytes &Out, const std::string &S) {
  writeU32(Out, static_cast<uint32_t>(S.size()));
  Out.insert(Out.end(), S.begin(), S.end());
}

void appendSection(Bytes &Mod, uint8_t SecId, const Bytes &Payload) {
  Mod.push_back(SecId);
  writeU32(Mod, static_cast<uint32_t>(Payload.size()));
  Mod.insert(Mod.end(), Payload.begin(), Payload.end());
}

void appendHeader(Bytes &Mod) {
  Mod.insert(Mod.end(), {0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00});
}

void addFuncType(Bytes &Sec, const Bytes &Params, const Bytes &Results) {
  Sec.push_back(0x60);
  writeU32(Sec, static_cast<uint32_t>(Params.size()));
  Sec.insert(Sec.end(), Params.begin(), Params.end());
  writeU32(Sec, static_cast<uint32_t>(Results.size()));
  Sec.insert(Sec.end(), Results.begin(), Results.end());
}

void addGlobalImport(Bytes &Sec, const std::string &ModName,
                     const std::string &FieldName, uint8_t ValType,
                     bool Mutable) {
  writeStr(Sec, ModName);
  writeStr(Sec, FieldName);
  Sec.push_back(kImportGlobal);
  Sec.push_back(ValType);
  Sec.push_back(Mutable ? 0x01 : 0x00);
}

void addFuncExport(Bytes &Sec, const std::string &Name, uint32_t FuncIdx) {
  writeStr(Sec, Name);
  Sec.push_back(kExportFunc);
  writeU32(Sec, FuncIdx);
}

void addCodeBody(Bytes &Sec,
                 const std::vector<std::pair<uint32_t, uint8_t>> &Locals,
                 const Bytes &Expr) {
  Bytes Body;
  writeU32(Body, static_cast<uint32_t>(Locals.size()));
  for (const auto &[Count, Type] : Locals) {
    writeU32(Body, Count);
    Body.push_back(Type);
  }
  Body.insert(Body.end(), Expr.begin(), Expr.end());
  Body.push_back(kOpEnd);
  writeU32(Sec, static_cast<uint32_t>(Body.size()));
  Sec.insert(Sec.end(), Body.begin(), Body.end());
}

uint32_t f32Bits(float V) {
  uint32_t B = 0;
  std::memcpy(&B, &V, sizeof(B));
  return B;
}

uint64_t f64Bits(double V) {
  uint64_t B = 0;
  std::memcpy(&B, &V, sizeof(B));
  return B;
}

bool callCleared(Runtime &RT, Instance &Inst, uint32_t FuncIdx,
                 const std::vector<TypedValue> &Args,
                 std::vector<TypedValue> &Res) {
  Res.clear();
  return RT.callWasmFunction(Inst, FuncIdx, Args, Res);
}

struct EngineSpec {
  std::string Label;
  RunMode Mode;
  bool DisableMemoryMap = false;
  bool DisableGreedyRA = false;
  bool EnableLazy = false;
  uint32_t NumMultipassThreads = 1;
};

std::vector<EngineSpec> getEngineMatrix() {
  std::vector<EngineSpec> Engines;
  Engines.push_back({"interp", RunMode::InterpMode});
#ifdef ZEN_ENABLE_SINGLEPASS_JIT
#if defined(ZEN_ENABLE_CPU_EXCEPTION) && !defined(ZEN_ENABLE_SGX)
  Engines.push_back({"singlepass-guard", RunMode::SinglepassMode, false});
#endif
  Engines.push_back({"singlepass-soft", RunMode::SinglepassMode, true});
#endif
#ifdef ZEN_ENABLE_MULTIPASS_JIT
#if defined(ZEN_ENABLE_CPU_EXCEPTION) && !defined(ZEN_ENABLE_SGX)
  Engines.push_back({"mp-G", RunMode::MultipassMode, false, false, false, 1});
  Engines.push_back({"mp-F", RunMode::MultipassMode, false, true, false, 1});
  Engines.push_back(
      {"mp-lazy-2t", RunMode::MultipassMode, false, false, true, 2});
#endif
  Engines.push_back(
      {"mp-G-soft", RunMode::MultipassMode, true, false, false, 1});
  Engines.push_back(
      {"mp-lazy-2t-soft", RunMode::MultipassMode, true, false, true, 2});
#endif
  return Engines;
}

RuntimeConfig makeConfig(const EngineSpec &Spec, bool EnableMutableGlobals) {
  RuntimeConfig Cfg;
  Cfg.Mode = Spec.Mode;
  Cfg.DisableWasmMemoryMap = Spec.DisableMemoryMap;
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Cfg.DisableWASI = true;
#endif
#ifdef ZEN_ENABLE_MULTIPASS_JIT
  if (Spec.Mode == RunMode::MultipassMode) {
    Cfg.DisableMultipassGreedyRA = Spec.DisableGreedyRA;
    Cfg.EnableMultipassLazy = Spec.EnableLazy;
    if (Spec.EnableLazy) {
      Cfg.DisableMultipassMultithread = false;
      Cfg.NumMultipassThreads = Spec.NumMultipassThreads;
    } else {
      Cfg.DisableMultipassMultithread = true;
    }
  }
#endif
#ifndef ZEN_ENABLE_DWASM
  Cfg.Features.MutableGlobals = EnableMutableGlobals;
#else
  (void)EnableMutableGlobals;
#endif
  return Cfg;
}

std::unique_ptr<Runtime> makeRuntime(const EngineSpec &Spec,
                                     bool EnableMutableGlobals = false) {
  return Runtime::newRuntime(makeConfig(Spec, EnableMutableGlobals));
}

// Module importing 4 globals (i32, i64, f32, f64), optional mutability, plus
// one internal mutable i32 global (index 4) when IncludeMutOps is true.
Bytes buildImportedGlobalsModule(bool Mutable, bool IncludeMutOps) {
  Bytes Mod;
  appendHeader(Mod);

  Bytes Types;
  writeU32(Types, IncludeMutOps ? 14u : 8u);
  addFuncType(Types, {}, {kI32});     // 0: () -> i32
  addFuncType(Types, {}, {kI64});     // 1: () -> i64
  addFuncType(Types, {}, {kF32});     // 2: () -> f32
  addFuncType(Types, {}, {kF64});     // 3: () -> f64
  addFuncType(Types, {kI32}, {kI32}); // 4: (i32) -> i32
  addFuncType(Types, {kI64}, {kI64}); // 5: (i64) -> i64
  addFuncType(Types, {kF32}, {kF32}); // 6: (f32) -> f32
  addFuncType(Types, {kF64}, {kF64}); // 7: (f64) -> f64
  if (IncludeMutOps) {
    addFuncType(Types, {kI32}, {});     // 8: (i32) -> void
    addFuncType(Types, {kI64}, {});     // 9: (i64) -> void
    addFuncType(Types, {kF32}, {});     // 10: (f32) -> void
    addFuncType(Types, {kF64}, {});     // 11: (f64) -> void
    addFuncType(Types, {kI32}, {kI32}); // 12: helper add_to_g0
    addFuncType(Types, {kI32}, {kI32}); // 13: acc_cross_func
  }
  appendSection(Mod, kSecType, Types);

  Bytes Imports;
  writeU32(Imports, 4u);
  addGlobalImport(Imports, "env", "g_i32", kI32, Mutable);
  addGlobalImport(Imports, "env", "g_i64", kI64, Mutable);
  addGlobalImport(Imports, "env", "g_f32", kF32, Mutable);
  addGlobalImport(Imports, "env", "g_f64", kF64, Mutable);
  appendSection(Mod, kSecImport, Imports);

  Bytes Funcs;
  const uint32_t NumFuncs = IncludeMutOps ? 15u : 8u;
  writeU32(Funcs, NumFuncs);
  for (uint32_t I = 0; I < 8; ++I) {
    writeU32(Funcs, I);
  }
  if (IncludeMutOps) {
    writeU32(Funcs, 8u);  // 8: set_i32
    writeU32(Funcs, 9u);  // 9: set_i64
    writeU32(Funcs, 10u); // 10: set_f32
    writeU32(Funcs, 11u); // 11: set_f64
    writeU32(Funcs, 12u); // 12: helper_add_g0
    writeU32(Funcs, 13u); // 13: acc_cross_func
    writeU32(Funcs, 0u);  // 14: get_internal_g4
  }
  appendSection(Mod, kSecFunction, Funcs);

  if (IncludeMutOps) {
    // Internal mutable i32 global at global index 4 (init 100).
    Bytes Globals;
    writeU32(Globals, 1u);
    Globals.push_back(kI32);
    Globals.push_back(0x01);
    Globals.push_back(kOpI32Const);
    writeS32(Globals, 100);
    Globals.push_back(kOpEnd);
    appendSection(Mod, kSecGlobal, Globals);
  }

  Bytes Exports;
  writeU32(Exports, IncludeMutOps ? 14u : 8u);
  addFuncExport(Exports, "get_i32", 0);
  addFuncExport(Exports, "get_i64", 1);
  addFuncExport(Exports, "get_f32", 2);
  addFuncExport(Exports, "get_f64", 3);
  addFuncExport(Exports, "add_i32", 4);
  addFuncExport(Exports, "add_i64", 5);
  addFuncExport(Exports, "add_f32", 6);
  addFuncExport(Exports, "add_f64", 7);
  if (IncludeMutOps) {
    addFuncExport(Exports, "set_i32", 8);
    addFuncExport(Exports, "set_i64", 9);
    addFuncExport(Exports, "set_f32", 10);
    addFuncExport(Exports, "set_f64", 11);
    addFuncExport(Exports, "acc_cross_func", 13);
    addFuncExport(Exports, "get_internal_g4", 14);
  }
  appendSection(Mod, kSecExport, Exports);

  Bytes Code;
  writeU32(Code, NumFuncs);
  for (uint32_t I = 0; I < 4; ++I) {
    addCodeBody(Code, {}, {kOpGlobalGet, static_cast<uint8_t>(I)});
  }
  addCodeBody(Code, {}, {kOpGlobalGet, 0, kOpLocalGet, 0, kOpI32Add});
  addCodeBody(Code, {}, {kOpGlobalGet, 1, kOpLocalGet, 0, kOpI64Add});
  addCodeBody(Code, {}, {kOpGlobalGet, 2, kOpLocalGet, 0, kOpF32Add});
  addCodeBody(Code, {}, {kOpGlobalGet, 3, kOpLocalGet, 0, kOpF64Add});
  if (IncludeMutOps) {
    for (uint32_t I = 0; I < 4; ++I) {
      addCodeBody(Code, {},
                  {kOpLocalGet, 0, kOpGlobalSet, static_cast<uint8_t>(I)});
    }
    // Func 12: helper adds param to imported g0 and bumps internal g4 by 1.
    addCodeBody(Code, {},
                {kOpGlobalGet, 0, kOpLocalGet, 0, kOpI32Add, kOpGlobalSet, 0,
                 kOpGlobalGet, 4, kOpI32Const, 1, kOpI32Add, kOpGlobalSet, 4,
                 kOpGlobalGet, 0});
    // Func 13: loops n times calling helper func 12; returns final g0.
    addCodeBody(Code, {{1, kI32}},
                {kOpBlock,
                 kVoid,
                 kOpLoop,
                 kVoid,
                 kOpLocalGet,
                 1,
                 kOpLocalGet,
                 0,
                 kOpI32GeU,
                 kOpBrIf,
                 1,
                 kOpLocalGet,
                 1,
                 kOpCall,
                 12,
                 kOpDrop,
                 kOpLocalGet,
                 1,
                 kOpI32Const,
                 1,
                 kOpI32Add,
                 kOpLocalSet,
                 1,
                 kOpBr,
                 0,
                 kOpEnd,
                 kOpEnd,
                 kOpGlobalGet,
                 0});
    // Func 14: returns internal global g4.
    addCodeBody(Code, {}, {kOpGlobalGet, 4});
  }
  appendSection(Mod, kSecCode, Code);
  return Mod;
}

Bytes buildSetImmutableImportedGlobalModule() {
  Bytes Mod;
  appendHeader(Mod);

  Bytes Types;
  writeU32(Types, 1u);
  addFuncType(Types, {kI32}, {});
  appendSection(Mod, kSecType, Types);

  Bytes Imports;
  writeU32(Imports, 1u);
  addGlobalImport(Imports, "env", "imm", kI32, false);
  appendSection(Mod, kSecImport, Imports);

  Bytes Funcs;
  writeU32(Funcs, 1u);
  writeU32(Funcs, 0u);
  appendSection(Mod, kSecFunction, Funcs);

  Bytes Exports;
  writeU32(Exports, 1u);
  addFuncExport(Exports, "bad_set", 0);
  appendSection(Mod, kSecExport, Exports);

  Bytes Code;
  writeU32(Code, 1u);
  addCodeBody(Code, {}, {kOpLocalGet, 0, kOpGlobalSet, 0});
  appendSection(Mod, kSecCode, Code);
  return Mod;
}

Bytes buildMemoryModule(uint32_t InitPages, bool HasMax, uint32_t MaxPages) {
  Bytes Mod;
  appendHeader(Mod);

  Bytes Types;
  writeU32(Types, 4u);
  addFuncType(Types, {}, {kI32});       // 0: size
  addFuncType(Types, {kI32}, {kI32});   // 1: grow
  addFuncType(Types, {kI32, kI32}, {}); // 2: store32
  addFuncType(Types, {kI32}, {kI32});   // 3: load32
  appendSection(Mod, kSecType, Types);

  Bytes Funcs;
  writeU32(Funcs, 4u);
  writeU32(Funcs, 0u);
  writeU32(Funcs, 1u);
  writeU32(Funcs, 2u);
  writeU32(Funcs, 3u);
  appendSection(Mod, kSecFunction, Funcs);

  Bytes Mem;
  writeU32(Mem, 1u);
  Mem.push_back(HasMax ? 0x01 : 0x00);
  writeU32(Mem, InitPages);
  if (HasMax) {
    writeU32(Mem, MaxPages);
  }
  appendSection(Mod, kSecMemory, Mem);

  Bytes Exports;
  writeU32(Exports, 4u);
  addFuncExport(Exports, "size", 0);
  addFuncExport(Exports, "grow", 1);
  addFuncExport(Exports, "store32", 2);
  addFuncExport(Exports, "load32", 3);
  appendSection(Mod, kSecExport, Exports);

  Bytes Code;
  writeU32(Code, 4u);
  addCodeBody(Code, {}, {kOpMemorySize, 0x00});
  addCodeBody(Code, {}, {kOpLocalGet, 0, kOpMemoryGrow, 0x00});
  addCodeBody(Code, {},
              {kOpLocalGet, 0, kOpLocalGet, 1, kOpI32Store, 0x02, 0x00});
  addCodeBody(Code, {}, {kOpLocalGet, 0, kOpI32Load, 0x02, 0x00});
  appendSection(Mod, kSecCode, Code);
  return Mod;
}

class WasmExecutionControlTest : public testing::TestWithParam<EngineSpec> {
protected:
  Bytes Wasm;
  RuntimeConfig Config = makeConfig(GetParam(), false);
  std::unique_ptr<Runtime> RT;
  Isolation *Iso = nullptr;
  Module *Mod = nullptr;
  std::vector<TypedValue> Results;

  void load(const Bytes &Body, bool Start = false) {
    appendHeader(Wasm);
    Bytes Types{1};
    addFuncType(Types, {}, {});
    appendSection(Wasm, kSecType, Types);
    appendSection(Wasm, kSecFunction, {2, 0, 0});
    if (Start) {
      appendSection(Wasm, 8, {0});
    }
    Bytes Code{2};
    addCodeBody(Code, {{1, kI32}}, Body);
    addCodeBody(Code, {}, {});
    appendSection(Wasm, kSecCode, Code);

    instantiateRuntime();
  }

  void instantiateRuntime() {
    Config.EnableModuleCodeCache = true;
    RT = Runtime::newRuntime(Config);
    ASSERT_NE(RT, nullptr);
    ASSERT_EQ(RT->getConfig().Mode, GetParam().Mode);
    auto Loaded = RT->loadModule("controlled", Wasm.data(), Wasm.size());
    ASSERT_TRUE(bool(Loaded));
    Mod = *Loaded;
#ifdef ZEN_ENABLE_JIT
    if (GetParam().Mode != RunMode::InterpMode) {
      ASSERT_NE(Mod->getCodeEntry(0)->JITCodePtr, nullptr);
      EXPECT_FALSE(Mod->getCachedJITArtifact());
    }
#endif
    Iso = RT->createManagedIsolation();
    ASSERT_NE(Iso, nullptr);
  }
};

TEST_P(WasmExecutionControlTest, ExactBudgetAcrossCallsAndInstances) {
  Config.WasmFuel = 3; // call, callee end, caller end
  ASSERT_NO_FATAL_FAILURE(load({kOpCall, 1}));
  auto First = Iso->createInstance(*Mod, 42);
  auto Second = Iso->createInstance(*Mod);
  ASSERT_TRUE(bool(First) && bool(Second));
  EXPECT_TRUE(RT->callWasmFunction(**First, 0, {}, Results));
  EXPECT_EQ((*First)->getRemainingFuel(), 0u);
  EXPECT_EQ((*First)->getGas(), 42u);
  EXPECT_FALSE(RT->callWasmFunction(**First, 1, {}, Results));
  EXPECT_EQ((*First)->getError().getCode(),
            getError(ErrorCode::GasLimitExceeded).getCode());
  EXPECT_EQ((*First)->getRemainingFuel(), 0u);
  EXPECT_EQ((*First)->getGas(), 42u);
  EXPECT_EQ((*Second)->getRemainingFuel(), 3u);
}

TEST_P(WasmExecutionControlTest, CannotEnableControlsAfterLoading) {
  Wasm = buildMemoryModule(1, true, 1);
  RT = Runtime::newRuntime(Config);
  ASSERT_NE(RT, nullptr);
  auto Loaded = RT->loadModule("unchecked", Wasm.data(), Wasm.size());
  ASSERT_TRUE(bool(Loaded));
  Config.WasmFuel = 1;
  RT->setConfig(Config);
  Iso = RT->createManagedIsolation();
  ASSERT_NE(Iso, nullptr);
  auto Created = Iso->createInstance(**Loaded);
  ASSERT_TRUE(bool(Created));
  EXPECT_FALSE(RT->callWasmFunction(**Created, 0, {}, Results));
  EXPECT_EQ((*Created)->getError().getCode(), ErrorCode::InvalidArgument);
}

TEST_P(WasmExecutionControlTest, CannotSwitchControlledEngine) {
  Config.WasmFuel = 1;
  ASSERT_NO_FATAL_FAILURE(load({}));
  auto Created = Iso->createInstance(*Mod);
  ASSERT_TRUE(bool(Created));
  Config.Mode = GetParam().Mode == RunMode::SinglepassMode
                    ? RunMode::MultipassMode
                    : RunMode::SinglepassMode;
  RT->setConfig(Config);
  EXPECT_FALSE(RT->callWasmFunction(**Created, 0, {}, Results));
  EXPECT_EQ((*Created)->getError().getCode(), ErrorCode::InvalidArgument);
  EXPECT_EQ((*Created)->getRemainingFuel(), 1u);
}

TEST_P(WasmExecutionControlTest, FusedCandidatesCostOnePerOperator) {
  // local.get/set can fuse in the interpreter and compare/br_if in the JIT.
  // Exit the block on the first iteration, skipping both nested ends.
  Config.WasmFuel = 9;
  ASSERT_NO_FATAL_FAILURE(load({kOpBlock, kVoid, kOpLoop, kVoid, kOpLocalGet, 0,
                                kOpLocalSet, 0, kOpI32Const, 1, kOpI32Const, 0,
                                kOpI32GeU, kOpBrIf, 1, kOpEnd, kOpEnd}));
  auto Exact = Iso->createInstance(*Mod);
  auto Short = Iso->createInstance(*Mod);
  ASSERT_TRUE(bool(Exact) && bool(Short));
  EXPECT_TRUE(RT->callWasmFunction(**Exact, 0, {}, Results));
  EXPECT_EQ((*Exact)->getRemainingFuel(), 0u);
  ASSERT_TRUE(RT->callWasmFunction(**Short, 1, {}, Results));
  EXPECT_FALSE(RT->callWasmFunction(**Short, 0, {}, Results));
  EXPECT_EQ((*Short)->getError().getCode(),
            getError(ErrorCode::GasLimitExceeded).getCode());
  EXPECT_EQ((*Short)->getRemainingFuel(), 0u);
}

TEST_P(WasmExecutionControlTest, ExhaustionPrecedesStore) {
  Wasm = buildMemoryModule(1, true, 1);
  Config.WasmFuel = 2;
  ASSERT_NO_FATAL_FAILURE(instantiateRuntime());
  auto Before = Iso->createInstance(*Mod);
  Config.WasmFuel = 3;
  RT->setConfig(Config);
  auto After = Iso->createInstance(*Mod);
  ASSERT_TRUE(bool(Before) && bool(After));
  const std::vector<TypedValue> Args{TypedValue(4, WASMType::I32),
                                     TypedValue(42, WASMType::I32)};
  for (auto *Inst : {*Before, *After}) {
    EXPECT_FALSE(RT->callWasmFunction(*Inst, 2, Args, Results));
    EXPECT_EQ(Inst->getError().getCode(),
              getError(ErrorCode::GasLimitExceeded).getCode());
    EXPECT_EQ(Inst->getRemainingFuel(), 0u);
  }
  EXPECT_EQ((*Before)->getDefaultMemoryInst().MemBase[4], 0);
  EXPECT_EQ((*After)->getDefaultMemoryInst().MemBase[4], 42);
}

TEST_P(WasmExecutionControlTest, BranchTableBackedgeExhaustsFuel) {
  Config.WasmFuel = 101;
  ASSERT_NO_FATAL_FAILURE(
      load({kOpLoop, kVoid, kOpI32Const, 0, kOpBrTable, 0, 0, kOpEnd}));
  auto Created = Iso->createInstance(*Mod);
  ASSERT_TRUE(bool(Created));
  EXPECT_FALSE(RT->callWasmFunction(**Created, 0, {}, Results));
  EXPECT_EQ((*Created)->getError().getCode(),
            getError(ErrorCode::GasLimitExceeded).getCode());
  EXPECT_EQ((*Created)->getRemainingFuel(), 0u);
}

TEST_P(WasmExecutionControlTest, StartLoopCannotEscapeBudget) {
  Config.WasmFuel = 100;
  ASSERT_NO_FATAL_FAILURE(load({kOpLoop, kVoid, kOpBr, 0, kOpEnd}, true));
  auto Created = Iso->createInstance(*Mod);
  ASSERT_FALSE(bool(Created));
  EXPECT_EQ(Created.getError().getCode(),
            getError(ErrorCode::GasLimitExceeded).getCode());
}

TEST_P(WasmExecutionControlTest, InterruptPrecedesZeroFuel) {
  Config.WasmFuel = 0;
  Config.WasmInterrupt = std::make_shared<std::atomic<bool>>(true);
  ASSERT_NO_FATAL_FAILURE(load({}));
  auto Created = Iso->createInstance(*Mod);
  ASSERT_TRUE(bool(Created));
  EXPECT_FALSE(RT->callWasmFunction(**Created, 0, {}, Results));
  EXPECT_EQ((*Created)->getError().getCode(), ErrorCode::WasmInterrupted);
  Config.WasmInterrupt->store(false);
  (*Created)->clearError();
  EXPECT_FALSE(RT->callWasmFunction(**Created, 0, {}, Results));
  EXPECT_EQ((*Created)->getError().getCode(),
            getError(ErrorCode::GasLimitExceeded).getCode());
}

TEST_P(WasmExecutionControlTest, InterruptRawConditionalLoopFromAnotherThread) {
  Config.WasmInterrupt = std::make_shared<std::atomic<bool>>(false);
  ASSERT_NO_FATAL_FAILURE(
      load({kOpLoop, kVoid, kOpI32Const, 1, kOpBrIf, 0, kOpEnd}));
  auto Created = Iso->createInstance(*Mod);
  ASSERT_TRUE(bool(Created));
  std::thread Cancel([Flag = Config.WasmInterrupt] {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    Flag->store(true);
  });
  bool Success = RT->callWasmFunction(**Created, 0, {}, Results);
  Cancel.join();
  EXPECT_FALSE(Success);
  EXPECT_EQ((*Created)->getError().getCode(), ErrorCode::WasmInterrupted);
  EXPECT_FALSE((*Created)->getRemainingFuel().has_value());
}

INSTANTIATE_TEST_SUITE_P(Engines, WasmExecutionControlTest,
                         testing::ValuesIn(getEngineMatrix()));

} // namespace

TEST(WasmBoundaryGlobalTests, ImportedStorageIsInstanceLocal) {
  Bytes Wasm;
  appendHeader(Wasm);
  Bytes Imports{2};
  writeStr(Imports, "env");
  writeStr(Imports, "table");
  Imports.insert(Imports.end(), {1, 0x70, 0, 0}); // table 0 funcref
  writeStr(Imports, "env");
  writeStr(Imports, "memory");
  Imports.insert(Imports.end(), {2, 1, 0, 3}); // memory 0 3
  appendSection(Wasm, kSecImport, Imports);

  for (const auto &Spec : getEngineMatrix()) {
    SCOPED_TRACE(Spec.Label);
    auto RT = makeRuntime(Spec);
    ASSERT_NE(RT, nullptr);
    ASSERT_TRUE(RT->registerHostImport("env", "table", HostTable{2, 3, {}}));
    ASSERT_FALSE(RT->registerHostImport("env", "table", HostMemory{1, 2, {}}));
    ASSERT_TRUE(
        RT->registerHostImport("env", "memory", HostMemory{1, 2, {42}}));
    auto Mod = RT->loadModule("storage", Wasm.data(), Wasm.size());
    ASSERT_TRUE(bool(Mod));
    auto *Iso = RT->createManagedIsolation();
    ASSERT_NE(Iso, nullptr);
    auto First = Iso->createInstance(**Mod);
    ASSERT_TRUE(bool(First));
    auto &Memory = (*First)->getDefaultMemoryInst();
    ASSERT_EQ(Memory.CurPages, 1u);
    ASSERT_EQ(Memory.MaxPages, 2u);
    EXPECT_EQ(Memory.MemBase[0], 42);
    Memory.MemBase[0] = 7;
    auto *Table = (*First)->getTableInst(0);
    ASSERT_EQ(Table->CurSize, 2u);
    EXPECT_EQ(Table->Elements[1], UINT32_MAX);
    auto Second = Iso->createInstance(**Mod);
    ASSERT_TRUE(bool(Second));
    EXPECT_EQ((*Second)->getDefaultMemoryInst().MemBase[0], 42);
    EXPECT_NE((*Second)->getTableInst(0)->Elements, Table->Elements);
  }
}

TEST(WasmBoundaryGlobalTests, ImportedImmutableGlobalsAllTypes) {
  const Bytes Wasm = buildImportedGlobalsModule(/*Mutable=*/false, false);
  for (const auto &Spec : getEngineMatrix()) {
    auto RT = makeRuntime(Spec);
    ASSERT_NE(RT, nullptr) << Spec.Label;
    const int32_t HostI32 = std::numeric_limits<int32_t>::min() + 123;
    const int64_t HostI64 = std::numeric_limits<int64_t>::min() + 456789;
    const float HostF32 = -0.0f;
    const double HostF64 = -123.75;
    ASSERT_TRUE(RT->registerHostImport(
        "env", "g_i32", HostGlobal{{HostI32, WASMType::I32}, false}));
    ASSERT_TRUE(RT->registerHostImport(
        "env", "g_i64", HostGlobal{{HostI64, WASMType::I64}, false}));
    ASSERT_TRUE(RT->registerHostImport(
        "env", "g_f32", HostGlobal{{HostF32, WASMType::F32}, false}));
    ASSERT_TRUE(RT->registerHostImport(
        "env", "g_f64", HostGlobal{{HostF64, WASMType::F64}, false}));
    auto ModRet = RT->loadModule("imm_globals", Wasm.data(), Wasm.size());
    ASSERT_TRUE(bool(ModRet)) << Spec.Label;
    Module *Mod = *ModRet;
    Isolation *Iso = RT->createManagedIsolation();
    ASSERT_NE(Iso, nullptr) << Spec.Label;
    auto InstRet = Iso->createInstance(*Mod);
    ASSERT_TRUE(bool(InstRet)) << Spec.Label;
    Instance *Inst = *InstRet;

    std::vector<TypedValue> Res;
    uint32_t FIdx = 0;
    ASSERT_TRUE(Mod->getExportFunc("get_i32", FIdx));
    ASSERT_TRUE(callCleared(*RT, *Inst, FIdx, {}, Res));
    EXPECT_EQ(Res[0].Value.I32, HostI32) << Spec.Label;

    ASSERT_TRUE(Mod->getExportFunc("get_i64", FIdx));
    ASSERT_TRUE(callCleared(*RT, *Inst, FIdx, {}, Res));
    EXPECT_EQ(Res[0].Value.I64, HostI64) << Spec.Label;

    ASSERT_TRUE(Mod->getExportFunc("get_f32", FIdx));
    ASSERT_TRUE(callCleared(*RT, *Inst, FIdx, {}, Res));
    EXPECT_EQ(f32Bits(Res[0].Value.F32), f32Bits(HostF32)) << Spec.Label;

    ASSERT_TRUE(Mod->getExportFunc("get_f64", FIdx));
    ASSERT_TRUE(callCleared(*RT, *Inst, FIdx, {}, Res));
    EXPECT_EQ(f64Bits(Res[0].Value.F64), f64Bits(HostF64)) << Spec.Label;

    ASSERT_TRUE(Mod->getExportFunc("add_i32", FIdx));
    ASSERT_TRUE(
        callCleared(*RT, *Inst, FIdx, {TypedValue(7, WASMType::I32)}, Res));
    EXPECT_EQ(Res[0].Value.I32, HostI32 + 7) << Spec.Label;

    ASSERT_TRUE(Mod->getExportFunc("add_i64", FIdx));
    ASSERT_TRUE(callCleared(*RT, *Inst, FIdx,
                            {TypedValue(int64_t{11}, WASMType::I64)}, Res));
    EXPECT_EQ(Res[0].Value.I64, HostI64 + 11) << Spec.Label;

    ASSERT_TRUE(Mod->getExportFunc("add_f32", FIdx));
    ASSERT_TRUE(
        callCleared(*RT, *Inst, FIdx, {TypedValue(1.5f, WASMType::F32)}, Res));
    EXPECT_EQ(f32Bits(Res[0].Value.F32), f32Bits(1.5f)) << Spec.Label;

    ASSERT_TRUE(Mod->getExportFunc("add_f64", FIdx));
    ASSERT_TRUE(
        callCleared(*RT, *Inst, FIdx, {TypedValue(3.25, WASMType::F64)}, Res));
    EXPECT_EQ(f64Bits(Res[0].Value.F64), f64Bits(HostF64 + 3.25)) << Spec.Label;

    RT->deleteManagedIsolation(Iso);
    RT->unloadModule(Mod);
  }
}

TEST(WasmBoundaryGlobalTests, ImportedImmutableGlobalSetRejected) {
  const Bytes Wasm = buildSetImmutableImportedGlobalModule();
  for (const auto &Spec : getEngineMatrix()) {
    auto RT = makeRuntime(Spec);
    ASSERT_NE(RT, nullptr) << Spec.Label;
    auto ModRet = RT->loadModule("set_imm_global", Wasm.data(), Wasm.size());
    ASSERT_FALSE(bool(ModRet)) << Spec.Label;
    EXPECT_EQ(ModRet.getError().getCode(),
              getError(ErrorCode::GlobalIsImmutable).getCode())
        << Spec.Label;
  }
}

TEST(WasmBoundaryGlobalTests, ImportedMutableGlobalFeatureGatingAndDWasm) {
  const Bytes Wasm = buildImportedGlobalsModule(/*Mutable=*/true, true);
#ifdef ZEN_ENABLE_DWASM
  RuntimeConfig BadCfg;
  BadCfg.Mode = RunMode::InterpMode;
  BadCfg.Features.MutableGlobals = true;
#ifdef ZEN_ENABLE_BUILTIN_WASI
  BadCfg.DisableWASI = true;
#endif
  EXPECT_EQ(Runtime::newRuntime(BadCfg), nullptr);
#endif
  for (const auto &Spec : getEngineMatrix()) {
    auto RT = makeRuntime(Spec, /*EnableMutableGlobals=*/false);
    ASSERT_NE(RT, nullptr) << Spec.Label;
    auto ModRet = RT->loadModule("mut_global_gated", Wasm.data(), Wasm.size());
    ASSERT_FALSE(bool(ModRet)) << Spec.Label;
    EXPECT_EQ(ModRet.getError().getCode(),
              getError(ErrorCode::InvalidMutability).getCode())
        << Spec.Label;
  }
}

#ifndef ZEN_ENABLE_DWASM
TEST(WasmBoundaryGlobalTests, ImportedMutableGlobalsHostAndCrossFuncParity) {
  const Bytes Wasm = buildImportedGlobalsModule(/*Mutable=*/true, true);
  struct ResultSnap {
    int32_t I32 = 0;
    int64_t I64 = 0;
    uint32_t F32 = 0;
    uint64_t F64 = 0;
    int32_t Acc = 0;
    int32_t InternalG4 = 0;
    int32_t HostAfterI32 = 0;
    int64_t HostAfterI64 = 0;
  };
  std::vector<std::pair<std::string, ResultSnap>> Snaps;

  for (const auto &Spec : getEngineMatrix()) {
    auto RT = makeRuntime(Spec, /*EnableMutableGlobals=*/true);
    ASSERT_NE(RT, nullptr) << Spec.Label;
    int32_t InitI32 = 10;
    int64_t InitI64 = -9876543210123LL;
    float InitF32 = 6.25f;
    double InitF64 = -42.5;
    ASSERT_TRUE(RT->registerHostImport(
        "env", "g_i32", HostGlobal{{InitI32, WASMType::I32}, true}));
    ASSERT_TRUE(RT->registerHostImport(
        "env", "g_i64", HostGlobal{{InitI64, WASMType::I64}, true}));
    ASSERT_TRUE(RT->registerHostImport(
        "env", "g_f32", HostGlobal{{InitF32, WASMType::F32}, true}));
    ASSERT_TRUE(RT->registerHostImport(
        "env", "g_f64", HostGlobal{{InitF64, WASMType::F64}, true}));
    auto ModRet = RT->loadModule("mut_globals", Wasm.data(), Wasm.size());
    ASSERT_TRUE(bool(ModRet)) << Spec.Label;
    Module *Mod = *ModRet;
    Isolation *Iso = RT->createManagedIsolation();
    ASSERT_NE(Iso, nullptr) << Spec.Label;
    auto InstRet = Iso->createInstance(*Mod);
    ASSERT_TRUE(bool(InstRet)) << Spec.Label;
    Instance *Inst = *InstRet;

    std::vector<TypedValue> Res;
    uint32_t FIdx = 0;
    ResultSnap S;

    ASSERT_TRUE(Mod->getExportFunc("get_i32", FIdx));
    ASSERT_TRUE(callCleared(*RT, *Inst, FIdx, {}, Res));
    EXPECT_EQ(Res[0].Value.I32, 10) << Spec.Label;

    // Cross-function global.get/global.set loop: adds 0+1+2+3+4 = 10 to g0,
    // and bumps internal global g4 (init 100) by 5 -> 105.
    ASSERT_TRUE(Mod->getExportFunc("acc_cross_func", FIdx));
    ASSERT_TRUE(
        callCleared(*RT, *Inst, FIdx, {TypedValue(5, WASMType::I32)}, Res));
    S.Acc = Res[0].Value.I32;
    EXPECT_EQ(S.Acc, 20) << Spec.Label;

    // Host mutation between calls must be immediately visible to guest.
    int32_t HostMut = -500;
    std::memcpy(Inst->getGlobalAddr(0), &HostMut, sizeof(HostMut));
    ASSERT_TRUE(Mod->getExportFunc("get_i32", FIdx));
    ASSERT_TRUE(callCleared(*RT, *Inst, FIdx, {}, Res));
    S.I32 = Res[0].Value.I32;
    EXPECT_EQ(S.I32, -500) << Spec.Label;

    // Guest global.set mutations must be visible back in host memory.
    ASSERT_TRUE(Mod->getExportFunc("set_i32", FIdx));
    ASSERT_TRUE(callCleared(*RT, *Inst, FIdx,
                            {TypedValue(-123456, WASMType::I32)}, Res));
    std::memcpy(&S.HostAfterI32, Inst->getGlobalAddr(0),
                sizeof(S.HostAfterI32));
    EXPECT_EQ(S.HostAfterI32, -123456) << Spec.Label;

    ASSERT_TRUE(Mod->getExportFunc("set_i64", FIdx));
    ASSERT_TRUE(callCleared(
        *RT, *Inst, FIdx,
        {TypedValue(std::numeric_limits<int64_t>::min(), WASMType::I64)}, Res));
    std::memcpy(&S.HostAfterI64, Inst->getGlobalAddr(1),
                sizeof(S.HostAfterI64));
    EXPECT_EQ(S.HostAfterI64, std::numeric_limits<int64_t>::min())
        << Spec.Label;
    ASSERT_TRUE(Mod->getExportFunc("get_i64", FIdx));
    ASSERT_TRUE(callCleared(*RT, *Inst, FIdx, {}, Res));
    S.I64 = Res[0].Value.I64;

    ASSERT_TRUE(Mod->getExportFunc("set_f32", FIdx));
    ASSERT_TRUE(
        callCleared(*RT, *Inst, FIdx, {TypedValue(-0.0f, WASMType::F32)}, Res));
    ASSERT_TRUE(Mod->getExportFunc("get_f32", FIdx));
    ASSERT_TRUE(callCleared(*RT, *Inst, FIdx, {}, Res));
    S.F32 = f32Bits(Res[0].Value.F32);
    EXPECT_EQ(S.F32, f32Bits(-0.0f)) << Spec.Label;

    ASSERT_TRUE(Mod->getExportFunc("set_f64", FIdx));
    ASSERT_TRUE(callCleared(*RT, *Inst, FIdx,
                            {TypedValue(123.125, WASMType::F64)}, Res));
    ASSERT_TRUE(Mod->getExportFunc("get_f64", FIdx));
    ASSERT_TRUE(callCleared(*RT, *Inst, FIdx, {}, Res));
    S.F64 = f64Bits(Res[0].Value.F64);
    EXPECT_EQ(S.F64, f64Bits(123.125)) << Spec.Label;

    ASSERT_TRUE(Mod->getExportFunc("get_internal_g4", FIdx));
    ASSERT_TRUE(callCleared(*RT, *Inst, FIdx, {}, Res));
    S.InternalG4 = Res[0].Value.I32;
    EXPECT_EQ(S.InternalG4, 105) << Spec.Label;

    Snaps.emplace_back(Spec.Label, S);
    RT->deleteManagedIsolation(Iso);
    RT->unloadModule(Mod);
  }

  ASSERT_FALSE(Snaps.empty());
  const auto &Ref = Snaps[0].second;
  for (size_t I = 1; I < Snaps.size(); ++I) {
    const auto &[Lbl, S] = Snaps[I];
    EXPECT_EQ(S.I32, Ref.I32) << Lbl;
    EXPECT_EQ(S.I64, Ref.I64) << Lbl;
    EXPECT_EQ(S.F32, Ref.F32) << Lbl;
    EXPECT_EQ(S.F64, Ref.F64) << Lbl;
    EXPECT_EQ(S.Acc, Ref.Acc) << Lbl;
    EXPECT_EQ(S.InternalG4, Ref.InternalG4) << Lbl;
    EXPECT_EQ(S.HostAfterI32, Ref.HostAfterI32) << Lbl;
    EXPECT_EQ(S.HostAfterI64, Ref.HostAfterI64) << Lbl;
  }
}
#endif

Bytes buildMemory64(const Bytes &Expr, const Bytes &Limits = {5, 1, 2},
                    uint8_t Result = kI64) {
  Bytes Mod;
  appendHeader(Mod);
  Bytes Types{1};
  addFuncType(Types, {}, {Result});
  appendSection(Mod, kSecType, Types);
  appendSection(Mod, kSecFunction, {1, 0});
  Bytes Memory{1};
  Memory.insert(Memory.end(), Limits.begin(), Limits.end());
  appendSection(Mod, kSecMemory, Memory);
  Bytes Exports{1};
  addFuncExport(Exports, "run", 0);
  appendSection(Mod, kSecExport, Exports);
  Bytes Code{1};
  addCodeBody(Code, {}, Expr);
  appendSection(Mod, kSecCode, Code);
  return Mod;
}

TEST(WasmBoundaryGlobalTests, Memory64ProfilesAndEngines) {
  const Bytes Wasm = buildMemory64({kOpMemorySize, 0}, {4, 1});
  for (auto Features : {WasmFeatures::dwasmStrict(), WasmFeatures::wasm1_0()}) {
    auto Config = makeConfig({"interp", RunMode::InterpMode}, false);
    Config.Features = Features;
    auto RT = Runtime::newRuntime(Config);
    ASSERT_NE(RT, nullptr);
    EXPECT_FALSE(bool(RT->loadModule("strict", Wasm.data(), Wasm.size())));
  }
#ifdef ZEN_ENABLE_DWASM
  RuntimeConfig Config;
  Config.Features.Memory64 = true;
  EXPECT_FALSE(Config.validate());
#else
  for (const auto &Spec : getEngineMatrix()) {
    auto RT = makeRuntime(Spec);
    ASSERT_NE(RT, nullptr);
    auto Mod = RT->loadModule("memory64", Wasm.data(), Wasm.size());
    EXPECT_EQ(bool(Mod), Spec.Mode == RunMode::InterpMode) << Spec.Label;
  }
#endif
}

#ifndef ZEN_ENABLE_DWASM
TEST(WasmBoundaryGlobalTests, Memory64Validation) {
  auto RT = makeRuntime({"interp", RunMode::InterpMode});
  ASSERT_NE(RT, nullptr);
  auto Reject = [&](const Bytes &Mod) {
    EXPECT_FALSE(bool(RT->loadModule("invalid", Mod.data(), Mod.size())));
  };
  const Bytes Size{kOpMemorySize, 0};
  for (const Bytes &Memories :
       {Bytes{2, 4, 1, 0, 1}, Bytes{2, 0, 1, 4, 1}, Bytes{2, 4, 1, 4, 1}}) {
    Bytes Mixed;
    appendHeader(Mixed);
    appendSection(Mixed, kSecMemory, Memories);
    Reject(Mixed);
  }
  // Even an explicit index of zero uses an unsupported memarg encoding.
  Reject(buildMemory64({kOpI64Const, 0, kOpI32Load, 0x42, 0, 0, 0xad}));
  Reject(buildMemory64({kOpI64Const, 0, kOpI32Const, 1, kOpI32Store, 0x42, 0, 0,
                        kOpMemorySize, 0}));
  Reject(buildMemory64(Size, {5, 2, 1}));
  Reject(buildMemory64(Size, {4, 0x80, 0x80, 0x80, 0x80, 0x10}));
  Reject(buildMemory64(Size, {5, 0, 0x81, 0x80, 4}));
  Reject(buildMemory64(
      Size, {4, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 2}));
  Reject(buildMemory64({kOpI64Const, 0, kOpI32Load, 2, 0x80, 0x80, 0x80, 0x80,
                        0x80, 0x80, 0x80, 0x80, 0x80, 2, 0xad}));
  Reject(buildMemory64(Size, {4, 1}, kI32));
  Reject(buildMemory64({kOpI32Const, 0, kOpMemoryGrow, 0}));
  Reject(buildMemory64({kOpI32Const, 0, kOpI32Load, 2, 0}, {4, 1}, kI32));
  Reject(buildMemory64(
      {kOpI32Const, 0, kOpI32Const, 0, kOpI32Store, 2, 0, kOpMemorySize, 0}));
  Reject(buildMemory64({kOpI32Const, 0, kOpI32Const, 0, kOpI32Const, 0, 0xfc,
                        11, 0, kOpMemorySize, 0}));
  Bytes Active = buildMemory64(Size);
  appendSection(Active, 11, {1, 0, kOpI32Const, 0, kOpEnd, 0});
  Reject(Active);
}

TEST(WasmBoundaryGlobalTests, Memory64Interpreter) {
  auto Run = [](const Bytes &Expr, int64_t Expected, bool Trap = false) {
    const Bytes Wasm = buildMemory64(Expr);
    auto RT = makeRuntime({"interp", RunMode::InterpMode});
    ASSERT_NE(RT, nullptr);
    auto Mod = RT->loadModule("memory64", Wasm.data(), Wasm.size());
    ASSERT_TRUE(bool(Mod));
    auto *Iso = RT->createManagedIsolation();
    ASSERT_NE(Iso, nullptr);
    auto Inst = Iso->createInstance(**Mod);
    ASSERT_TRUE(bool(Inst));
    std::vector<TypedValue> Results;
    ASSERT_EQ(callCleared(*RT, **Inst, 0, {}, Results), !Trap);
    if (Trap) {
      EXPECT_EQ((*Inst)->getError().getCode(), ErrorCode::OutOfBoundsMemory);
    } else {
      ASSERT_EQ(Results.size(), 1u);
      EXPECT_EQ(Results[0].Type, WASMType::I64);
      EXPECT_EQ(Results[0].Value.I64, Expected);
    }
  };
  Run({kOpMemorySize, 0}, 1);
  Run({kOpI64Const, 1, kOpMemoryGrow, 0, kOpMemorySize, 0, kOpI64Add}, 3);
  Run({kOpI64Const, 2, kOpMemoryGrow, 0}, -1);
  // A delta of 2^32 must not narrow to zero.
  Run({kOpI64Const, 0x80, 0x80, 0x80, 0x80, 0x10, kOpMemoryGrow, 0}, -1);
  Run({kOpI64Const, 1, kOpI32Const, 42, kOpI32Store, 2, 3, kOpI64Const, 4,
       kOpI32Load, 2, 0, 0xad},
      42);
  Run({kOpI64Const, 0x80, 0x80, 0x80, 0x80, 0x10, kOpI32Const, 1, kOpI32Store,
       2, 0, kOpMemorySize, 0},
      0, true);
  // UINT64_MAX + 1 must trap, not wrap onto byte zero.
  Run({kOpI64Const, 1, kOpI32Load, 2, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
       0xff, 0xff, 1, 0xad},
      0, true);
  // Skipping a block still has to consume all ten offset bytes.
  Run({kOpBlock, kVoid, kOpBr,   0,      kOpI64Const,   0,    kOpI32Load, 2,
       0xff,     0xff,  0xff,    0xff,   0xff,          0xff, 0xff,       0xff,
       0xff,     1,     kOpDrop, kOpEnd, kOpMemorySize, 0},
      1);
}
#endif

TEST(WasmBoundaryGlobalTests, Memory4GiBInstantiationAndAboveLimitRejected) {
  const Bytes Mem65536 = buildMemoryModule(65536, false, 0);
  const Bytes Mem65536Max = buildMemoryModule(65536, true, 65536);
  const Bytes Mem65537 = buildMemoryModule(65537, false, 0);
  const Bytes Mem0Max65537 = buildMemoryModule(0, true, 65537);

  for (const auto &Spec : getEngineMatrix()) {
    auto RT = makeRuntime(Spec);
    ASSERT_NE(RT, nullptr) << Spec.Label;

    // >65536 pages rejected at load time across all builds.
    auto R1 = RT->loadModule("mem_65537", Mem65537.data(), Mem65537.size());
    ASSERT_FALSE(bool(R1)) << Spec.Label;
    EXPECT_EQ(R1.getError().getCode(),
              getError(ErrorCode::MemorySizeTooLarge).getCode())
        << Spec.Label;

    auto R2 =
        RT->loadModule("mem_0_65537", Mem0Max65537.data(), Mem0Max65537.size());
    ASSERT_FALSE(bool(R2)) << Spec.Label;
    EXPECT_EQ(R2.getError().getCode(),
              getError(ErrorCode::MemorySizeTooLarge).getCode())
        << Spec.Label;

    // 65536 pages (4 GiB) load cleanly per Wasm spec, then fail instantiation.
    for (const auto &[Name, Wasm] :
         std::vector<std::pair<const char *, const Bytes &>>{
             {"mem_65536", Mem65536}, {"mem_65536_max", Mem65536Max}}) {
      auto ModRet = RT->loadModule(Name, Wasm.data(), Wasm.size());
      ASSERT_TRUE(bool(ModRet)) << Spec.Label << " " << Name;
      Isolation *Iso = RT->createManagedIsolation();
      ASSERT_NE(Iso, nullptr) << Spec.Label;
      auto InstRet = Iso->createInstance(**ModRet);
      ASSERT_FALSE(bool(InstRet)) << Spec.Label << " " << Name;
#ifdef ZEN_ENABLE_DWASM
      EXPECT_EQ(InstRet.getError().getCode(),
                getError(ErrorCode::MemorySizeTooLarge).getCode())
          << Spec.Label << " " << Name;
#else
      EXPECT_EQ(InstRet.getError().getCode(),
                getError(ErrorCode::MmapFailed).getCode())
          << Spec.Label << " " << Name;
#endif
      RT->deleteManagedIsolation(Iso);
      RT->unloadModule(*ModRet);
    }
  }
}

TEST(WasmBoundaryGlobalTests, MemoryGrowMaxOverflowAndSentinelPreservation) {
  const Bytes Mem0Max65536 = buildMemoryModule(0, true, 65536);
  const Bytes Mem1Max3 = buildMemoryModule(1, true, 3);

  for (const auto &Spec : getEngineMatrix()) {
    auto RT = makeRuntime(Spec);
    ASSERT_NE(RT, nullptr) << Spec.Label;

    // (memory 0 65536): 4 GiB grow fails with -1 without mutating size.
    auto Mod0 =
        RT->loadModule("m0_65536", Mem0Max65536.data(), Mem0Max65536.size());
    ASSERT_TRUE(bool(Mod0)) << Spec.Label;
    Isolation *Iso0 = RT->createManagedIsolation();
    ASSERT_NE(Iso0, nullptr);
    auto Inst0 = Iso0->createInstance(**Mod0);
    ASSERT_TRUE(bool(Inst0)) << Spec.Label;
    uint32_t SizeFn = 0, GrowFn = 0, StoreFn = 0, LoadFn = 0;
    ASSERT_TRUE((*Mod0)->getExportFunc("size", SizeFn));
    ASSERT_TRUE((*Mod0)->getExportFunc("grow", GrowFn));
    ASSERT_TRUE((*Mod0)->getExportFunc("store32", StoreFn));
    ASSERT_TRUE((*Mod0)->getExportFunc("load32", LoadFn));
    std::vector<TypedValue> Res;

    ASSERT_TRUE(callCleared(*RT, **Inst0, SizeFn, {}, Res));
    EXPECT_EQ(Res[0].Value.I32, 0) << Spec.Label;
    ASSERT_TRUE(callCleared(*RT, **Inst0, GrowFn,
                            {TypedValue(65536, WASMType::I32)}, Res));
    EXPECT_EQ(Res[0].Value.I32, -1) << Spec.Label;
    ASSERT_TRUE(
        callCleared(*RT, **Inst0, GrowFn, {TypedValue(0, WASMType::I32)}, Res));
    EXPECT_EQ(Res[0].Value.I32, 0) << Spec.Label;
    ASSERT_TRUE(
        callCleared(*RT, **Inst0, GrowFn, {TypedValue(1, WASMType::I32)}, Res));
    EXPECT_EQ(Res[0].Value.I32, 0) << Spec.Label;
    ASSERT_TRUE(callCleared(
        *RT, **Inst0, StoreFn,
        {TypedValue(0, WASMType::I32),
         TypedValue(static_cast<int32_t>(0x5a3c1234u), WASMType::I32)},
        Res));
    ASSERT_TRUE(callCleared(*RT, **Inst0, GrowFn,
                            {TypedValue(65535, WASMType::I32)}, Res));
    EXPECT_EQ(Res[0].Value.I32, -1) << Spec.Label;
    ASSERT_TRUE(callCleared(*RT, **Inst0, GrowFn,
                            {TypedValue(-1, WASMType::I32)}, Res));
    EXPECT_EQ(Res[0].Value.I32, -1) << Spec.Label;
    ASSERT_TRUE(callCleared(*RT, **Inst0, SizeFn, {}, Res));
    EXPECT_EQ(Res[0].Value.I32, 1) << Spec.Label;
    ASSERT_TRUE(
        callCleared(*RT, **Inst0, LoadFn, {TypedValue(0, WASMType::I32)}, Res));
    EXPECT_EQ(static_cast<uint32_t>(Res[0].Value.I32), 0x5a3c1234u)
        << Spec.Label;
    RT->deleteManagedIsolation(Iso0);
    RT->unloadModule(*Mod0);

    // (memory 1 3): max-page, overflow, and zero-delta semantics.
    auto Mod1 = RT->loadModule("m1_3", Mem1Max3.data(), Mem1Max3.size());
    ASSERT_TRUE(bool(Mod1)) << Spec.Label;
    Isolation *Iso1 = RT->createManagedIsolation();
    ASSERT_NE(Iso1, nullptr);
    auto Inst1 = Iso1->createInstance(**Mod1);
    ASSERT_TRUE(bool(Inst1)) << Spec.Label;
    ASSERT_TRUE((*Mod1)->getExportFunc("size", SizeFn));
    ASSERT_TRUE((*Mod1)->getExportFunc("grow", GrowFn));
    ASSERT_TRUE((*Mod1)->getExportFunc("store32", StoreFn));
    ASSERT_TRUE((*Mod1)->getExportFunc("load32", LoadFn));
    ASSERT_TRUE(callCleared(
        *RT, **Inst1, StoreFn,
        {TypedValue(65532, WASMType::I32),
         TypedValue(static_cast<int32_t>(0xdeadbeefu), WASMType::I32)},
        Res));
    ASSERT_TRUE(
        callCleared(*RT, **Inst1, GrowFn, {TypedValue(3, WASMType::I32)}, Res));
    EXPECT_EQ(Res[0].Value.I32, -1) << Spec.Label;
    ASSERT_TRUE(
        callCleared(*RT, **Inst1, GrowFn, {TypedValue(2, WASMType::I32)}, Res));
    EXPECT_EQ(Res[0].Value.I32, 1) << Spec.Label;
    ASSERT_TRUE(
        callCleared(*RT, **Inst1, GrowFn, {TypedValue(1, WASMType::I32)}, Res));
    EXPECT_EQ(Res[0].Value.I32, -1) << Spec.Label;
    ASSERT_TRUE(
        callCleared(*RT, **Inst1, GrowFn, {TypedValue(0, WASMType::I32)}, Res));
    EXPECT_EQ(Res[0].Value.I32, 3) << Spec.Label;
    ASSERT_TRUE(callCleared(*RT, **Inst1, LoadFn,
                            {TypedValue(65532, WASMType::I32)}, Res));
    EXPECT_EQ(static_cast<uint32_t>(Res[0].Value.I32), 0xdeadbeefu)
        << Spec.Label;
    RT->deleteManagedIsolation(Iso1);
    RT->unloadModule(*Mod1);
  }

  // Direct allocator OOM boundary check (deterministic, ASan-safe):
  // enlarging a SINGLE_MMAP region beyond WasmMemoryAllocatorMmapSize returns
  // an empty WasmMemoryData without touching OldMemoryData.
  EngineSpec InterpSpec{"interp", RunMode::InterpMode};
  auto RT = makeRuntime(InterpSpec);
  ASSERT_NE(RT, nullptr);
  auto ModAlloc = RT->loadModule("alloc_oob", Mem1Max3.data(), Mem1Max3.size());
  ASSERT_TRUE(bool(ModAlloc));
  WasmMemoryData FakeOld{zen::runtime::WM_MEMORY_DATA_TYPE_SINGLE_MMAP, nullptr,
                         DefaultBytesNumPerPage};
  WasmMemoryData Failed = (*ModAlloc)->getMemoryAllocator()->enlargeWasmMemory(
      FakeOld, WasmMemoryAllocatorMmapSize + DefaultBytesNumPerPage);
  EXPECT_EQ(Failed.MemoryData, nullptr);
  EXPECT_EQ(Failed.MemorySize, 0u);
  RT->unloadModule(*ModAlloc);
}

#ifdef ZEN_ENABLE_DWASM
TEST(WasmBoundaryGlobalTests, DWasm256PageCapEnforced) {
  const Bytes Mem257 = buildMemoryModule(257, false, 0);
  const Bytes Mem256 = buildMemoryModule(256, true, 256);
  const Bytes Mem1Max512 = buildMemoryModule(1, true, 512);

  for (const auto &Spec : getEngineMatrix()) {
    auto RT = makeRuntime(Spec);
    ASSERT_NE(RT, nullptr) << Spec.Label;

    auto Mod257 = RT->loadModule("dw_257", Mem257.data(), Mem257.size());
    ASSERT_TRUE(bool(Mod257)) << Spec.Label;
    Isolation *Iso257 = RT->createManagedIsolation();
    auto Inst257 = Iso257->createInstance(**Mod257);
    ASSERT_FALSE(bool(Inst257)) << Spec.Label;
    EXPECT_EQ(Inst257.getError().getCode(),
              getError(ErrorCode::MemorySizeTooLarge).getCode())
        << Spec.Label;
    RT->deleteManagedIsolation(Iso257);
    RT->unloadModule(*Mod257);

    auto Mod256 = RT->loadModule("dw_256", Mem256.data(), Mem256.size());
    ASSERT_TRUE(bool(Mod256)) << Spec.Label;
    Isolation *Iso256 = RT->createManagedIsolation();
    auto Inst256 = Iso256->createInstance(**Mod256);
    ASSERT_TRUE(bool(Inst256)) << Spec.Label;
    uint32_t SizeFn = 0, GrowFn = 0;
    std::vector<TypedValue> Res;
    ASSERT_TRUE((*Mod256)->getExportFunc("size", SizeFn));
    ASSERT_TRUE((*Mod256)->getExportFunc("grow", GrowFn));
    ASSERT_TRUE(callCleared(*RT, **Inst256, SizeFn, {}, Res));
    EXPECT_EQ(Res[0].Value.I32, 256) << Spec.Label;
    ASSERT_TRUE(callCleared(*RT, **Inst256, GrowFn,
                            {TypedValue(1, WASMType::I32)}, Res));
    EXPECT_EQ(Res[0].Value.I32, -1) << Spec.Label;
    RT->deleteManagedIsolation(Iso256);
    RT->unloadModule(*Mod256);

    auto ModCap =
        RT->loadModule("dw_1_512", Mem1Max512.data(), Mem1Max512.size());
    ASSERT_TRUE(bool(ModCap)) << Spec.Label;
    Isolation *IsoCap = RT->createManagedIsolation();
    auto InstCap = IsoCap->createInstance(**ModCap);
    ASSERT_TRUE(bool(InstCap)) << Spec.Label;
    ASSERT_TRUE((*ModCap)->getExportFunc("size", SizeFn));
    ASSERT_TRUE((*ModCap)->getExportFunc("grow", GrowFn));
    ASSERT_TRUE(callCleared(*RT, **InstCap, GrowFn,
                            {TypedValue(255, WASMType::I32)}, Res));
    EXPECT_EQ(Res[0].Value.I32, 1) << Spec.Label;
    ASSERT_TRUE(callCleared(*RT, **InstCap, SizeFn, {}, Res));
    EXPECT_EQ(Res[0].Value.I32, 256) << Spec.Label;
    ASSERT_TRUE(callCleared(*RT, **InstCap, GrowFn,
                            {TypedValue(1, WASMType::I32)}, Res));
    EXPECT_EQ(Res[0].Value.I32, -1) << Spec.Label;
    RT->deleteManagedIsolation(IsoCap);
    RT->unloadModule(*ModCap);
  }
}
#endif
namespace {

Bytes referenceModule(const Bytes &Tables, const std::vector<Bytes> &Bodies,
                      const Bytes &Elements = {}, const Bytes &Globals = {}) {
  Bytes Wasm;
  appendHeader(Wasm);
  appendSection(Wasm, kSecType, {1, 0x60, 0, 1, kI32});
  Bytes Functions(Bodies.size(), 0);
  Functions.insert(Functions.begin(), static_cast<uint8_t>(Bodies.size()));
  appendSection(Wasm, kSecFunction, Functions);
  if (!Tables.empty())
    appendSection(Wasm, 4, Tables);
  if (!Globals.empty())
    appendSection(Wasm, kSecGlobal, Globals);
  if (!Elements.empty())
    appendSection(Wasm, 9, Elements);
  Bytes Code;
  writeU32(Code, Bodies.size());
  for (const auto &Body : Bodies)
    addCodeBody(Code, {}, Body);
  appendSection(Wasm, kSecCode, Code);
  return Wasm;
}

TEST(WasmReferenceTypes, StrictProfilesKeepMvpTableOnly) {
  const auto Legacy =
      referenceModule({1, 0x70, 0, 1}, {{0x41, 42}, {0x41, 0, 0x11, 0, 0}},
                      {1, 0, 0x41, 0, 0x0b, 1, 0});
  const std::vector<Bytes> Extensions = {
      referenceModule({}, {{0x12, 0}}),
      referenceModule({1, 0x70, 0, 1}, {{0x41, 0, 0x13, 0, 0}}),
      referenceModule({2, 0x70, 0, 0, 0x70, 0, 0}, {{0x41, 0}}),
      referenceModule({1, 0x6f, 0, 0}, {{0x41, 0}}),
      referenceModule({}, {{0xd0, 0x70, 0xd1}}),
      referenceModule({1, 0x70, 0, 0}, {{0xfc, 16, 0}}),
      referenceModule({1, 0x70, 0, 1}, {{0x41, 0, 0x11, 0, 0x80, 0}})};
  for (auto Features : {WasmFeatures::wasm1_0(), WasmFeatures::dwasmStrict()}) {
    for (const auto &Spec : getEngineMatrix()) {
      SCOPED_TRACE(Spec.Label);
      auto Config = makeConfig(Spec, false);
      Config.Features = Features;
      auto RT = Runtime::newRuntime(Config);
      ASSERT_NE(RT, nullptr);
      auto Mod = RT->loadModule("mvp", Legacy.data(), Legacy.size());
      ASSERT_TRUE(bool(Mod));
      auto Inst = RT->createManagedIsolation()->createInstance(**Mod);
      ASSERT_TRUE(bool(Inst));
      std::vector<TypedValue> Results;
      ASSERT_TRUE(callCleared(*RT, **Inst, 1, {}, Results));
      ASSERT_EQ(Results.size(), 1u);
      EXPECT_EQ(Results[0].Value.I32, 42);
      for (const auto &Wasm : Extensions)
        EXPECT_FALSE(bool(RT->loadModule("reject", Wasm.data(), Wasm.size())));
    }
  }
#ifdef ZEN_ENABLE_DWASM
  auto Config = makeConfig({"interp", RunMode::InterpMode}, false);
  Config.Features.ReferenceTypes = true;
  EXPECT_EQ(Runtime::newRuntime(Config), nullptr);
#endif
}

#ifndef ZEN_ENABLE_DWASM
TEST(WasmReferenceTypes, GrowFillCopyAndIndirectCall) {
  const auto Wasm = referenceModule(
      {2, 0x70, 0, 1, 0x70, 1, 1, 4},
      {
          {0x41, 42},
          {0xd2, 0, 0x41, 1, 0xfc, 15, 1}, // grow table 1 with ref.func 0
          {0x41, 1, 0x11, 0, 0x81, 0},     // call_indirect table 1 (padded)
          {0x41, 0, 0x41, 1, 0x41, 1, 0xfc, 14, 0, 1, // copy 1 -> 0
           0x41, 0, 0x11, 0, 0},
          {0x41, 0, 0xd0, 0x70, 0x41, 2, 0xfc, 17, 1, 0x41, 1, 0x25, 1,
           0xd1}, // fill null and read back
          {0x41, 0, 0xd2, 0, 0x26, 1, 0x41, 0, 0x11, 0, 1},
          {0xfc, 16, 1},
          {0x41, 1, 0xd0, 0x70, 0x41, 2, 0xfc, 17, 1, 0x41, 0},
          {0x41, 0, 0x41, 0, 0x41, 1, 0xfc, 12, 0, 1, 0x41, 0, 0x11, 0, 1},
          {0x41, 2, 0x25, 1, 0xd1},                   // out-of-bounds get
          {0x41, 0x7f, 0xd0, 0x70, 0x26, 1, 0x41, 0}, // set at UINT32_MAX
      },
      {1, 5, 0x70, 1, 0xd2, 0, 0x0b}); // passive expression segment
  for (const auto &Spec : getEngineMatrix()) {
    SCOPED_TRACE(Spec.Label);
    auto Config = makeConfig(Spec, false);
    Config.MaxWasmTableElements = 2;
    auto RT = Runtime::newRuntime(Config);
    ASSERT_NE(RT, nullptr);
    auto Mod = RT->loadModule("tables", Wasm.data(), Wasm.size());
    ASSERT_TRUE(bool(Mod));
    ASSERT_TRUE((*Mod)->usesReferenceTypes());
    auto *Iso = RT->createManagedIsolation();
    auto Inst = Iso->createInstance(**Mod);
    ASSERT_TRUE(bool(Inst));
    std::vector<TypedValue> Results;
    for (auto [Index, Expected] :
         std::vector<std::pair<uint32_t, int>>{{1, 1},
                                               {2, 42},
                                               {1, -1},
                                               {6, 2},
                                               {3, 42},
                                               {4, 1},
                                               {5, 42},
                                               {8, 42}}) {
      SCOPED_TRACE(Index);
      ASSERT_TRUE(callCleared(*RT, **Inst, Index, {}, Results));
      ASSERT_EQ(Results.size(), 1u);
      EXPECT_EQ(Results[0].Value.I32, Expected);
    }
    ASSERT_TRUE(callCleared(*RT, **Inst, 4, {}, Results));
    ASSERT_TRUE(callCleared(*RT, **Inst, 5, {}, Results));
    for (unsigned Index : {7u, 9u, 10u}) {
      (*Inst)->clearError();
      EXPECT_FALSE(callCleared(*RT, **Inst, Index, {}, Results));
      EXPECT_EQ((*Inst)->getError().getCode(), ErrorCode::UndefinedElement);
    }
    auto Other = Iso->createInstance(**Mod);
    ASSERT_TRUE(bool(Other));
    EXPECT_EQ((*Other)->getTableInst(1)->CurSize, 1u);
    EXPECT_EQ((*Other)->getTableInst(0)->Elements[0], UINT32_MAX);
  }
}

TEST(WasmReferenceTypes, DynamicIndexAndReferenceSignatures) {
  Bytes Wasm;
  appendHeader(Wasm);
  // Signatures 0 and 1 have identical machine layouts but distinct Wasm types.
  appendSection(Wasm, kSecType,
                {3, 0x60, 1, 0x6f, 1, 0x6f, 0x60, 1, kI32, 1, kI32, 0x60, 2,
                 0x6f, kI32, 1, 0x6f});
  appendSection(Wasm, kSecFunction, {4, 0, 1, 2, 2});
  appendSection(Wasm, 4, {2, 0x70, 1, 0, 1, 0x70, 0, 3});
  // Table 1: externref identity, i32 identity, null.
  appendSection(Wasm, 9, {1, 2, 1, 0x41, 0, 0x0b, 0, 2, 0, 1});
  Bytes Code{4};
  addCodeBody(Code, {}, {0x20, 0});
  addCodeBody(Code, {}, {0x20, 0});
  addCodeBody(Code, {}, {0x20, 0, 0x10, 0, 0x20, 1, 0x11, 0, 1});
  addCodeBody(
      Code, {},
      {0xd2, 0, 0x41, 1, 0xfc, 15, 0, 0x1a, 0x20, 0, 0x20, 1, 0x11, 0, 0});
  appendSection(Wasm, kSecCode, Code);
  for (const auto &Spec : getEngineMatrix()) {
    SCOPED_TRACE(Spec.Label);
    auto RT = makeRuntime(Spec);
    auto Mod = RT->loadModule("dynamic", Wasm.data(), Wasm.size());
    ASSERT_TRUE(bool(Mod));
    auto Inst = RT->createManagedIsolation()->createInstance(**Mod);
    ASSERT_TRUE(bool(Inst));
#ifdef ZEN_ENABLE_SINGLEPASS_JIT
    if (Spec.Mode == RunMode::SinglepassMode) {
      for (unsigned I = 0; I < 4; ++I)
        ASSERT_NE((*Inst)->getFunctionInst(I)->JITCodePtr, nullptr);
      // A fallback would return null instead of the original handle.
      static const uint8_t NullBody[] = {0xd0, 0x6f, 0x0b};
      auto *Identity = (*Inst)->getFunctionInst(0);
      Identity->CodePtr = NullBody;
      Identity->CodeSize = sizeof(NullBody);
    }
#endif
    std::vector<TypedValue> Results;
    auto Call = [&](uint32_t Func, int32_t Index) {
      (*Inst)->clearError();
      return callCleared(*RT, **Inst, Func,
                         {{-1, WASMType::EXTERNREF}, {Index, WASMType::I32}},
                         Results);
    };
    for (uint32_t Func : {2u, 3u}) {
      ASSERT_TRUE(Call(Func, 0));
      ASSERT_EQ(Results.size(), 1u);
      EXPECT_EQ(Results[0].Type, WASMType::EXTERNREF);
      EXPECT_EQ(Results[0].Value.I32, -1);
    }
    EXPECT_FALSE(Call(2, 1));
    EXPECT_EQ((*Inst)->getError().getCode(),
              ErrorCode::IndirectCallTypeMismatch);
    EXPECT_FALSE(Call(2, 2));
    EXPECT_EQ((*Inst)->getError().getCode(), ErrorCode::UninitializedElement);
    EXPECT_FALSE(Call(2, -1));
    EXPECT_EQ((*Inst)->getError().getCode(), ErrorCode::UndefinedElement);
  }
}

TEST(WasmReferenceTypes, ExternrefRoundTrip) {
  Bytes Wasm;
  appendHeader(Wasm);
  appendSection(Wasm, kSecType, {1, 0x60, 1, 0x6f, 1, 0x6f});
  appendSection(Wasm, kSecFunction, {1, 0});
  appendSection(Wasm, 4, {1, 0x6f, 0, 1});
  appendSection(Wasm, kSecGlobal, {1, 0x6f, 1, 0xd0, 0x6f, 0x0b});
  Bytes Code{1};
  addCodeBody(Code, {{1, 0x6f}},
              {0x02, 0x6f, 0x20, 0, 0x24, 0, // block (result externref)
               0x41, 0,    0x23, 0, 0x26, 0,    0x41, 0,    0x25, 0,
               0x20, 1,    0x20, 1, 0xd1, 0x1c, 1,    0x6f, 0x0b});
  appendSection(Wasm, kSecCode, Code);
  for (const auto &Spec : getEngineMatrix()) {
    auto RT = makeRuntime(Spec);
    auto Mod = RT->loadModule("externref", Wasm.data(), Wasm.size());
    ASSERT_TRUE(bool(Mod));
    auto Inst = RT->createManagedIsolation()->createInstance(**Mod);
    ASSERT_TRUE(bool(Inst));
    for (int32_t Handle : {42, 0, -1}) {
      std::vector<TypedValue> Results;
      ASSERT_TRUE(callCleared(*RT, **Inst, 0, {{Handle, WASMType::EXTERNREF}},
                              Results));
      ASSERT_EQ(Results.size(), 1u);
      EXPECT_EQ(Results[0].Type, WASMType::EXTERNREF);
      EXPECT_EQ(Results[0].Value.I32, Handle);
    }
  }
}

TEST(WasmReferenceTypes, RejectInvalidOperands) {
  const Bytes Tables{2, 0x70, 0, 1, 0x6f, 0, 1};
  auto RT = makeRuntime({"interp", RunMode::InterpMode});
  for (const Bytes &Body : std::vector<Bytes>{
           {0xd2, 0, 0xd1},       // undeclared ref.func
           {0x41, 0, 0xd1},       // numeric ref.is_null
           {0x41, 0, 0x11, 0, 1}, // indirect call through externref
           {0x41, 0, 0xd0, 0x70, 0x26, 1, 0x41, 0},
           {0x41, 0, 0x41, 0, 0x41, 1, 0xfc, 14, 0, 1, 0x41, 0},
           {0xd0, 0x70, 0xd0, 0x70, 0x41, 0, 0x1b, 0xd1},
           {0xfc, 16, 2}}) {
    auto Wasm = referenceModule(Tables, {Body});
    EXPECT_FALSE(bool(RT->loadModule("invalid", Wasm.data(), Wasm.size())));
  }
}
#endif
} // namespace
