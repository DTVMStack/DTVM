// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "host/spectest/spectest.h"
#include "runtime/code_cache.h"
#include "runtime/instance.h"
#include "runtime/isolation.h"
#include "runtime/module.h"
#include "runtime/runtime.h"
#include "utils/logging.h"
#include "utils/statistics.h"
#include "zetaengine.h"

#include <gtest/gtest.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using zen::common::RunMode;
using zen::common::TypedValue;
using zen::runtime::Instance;
using zen::runtime::Isolation;
using zen::runtime::Module;
using zen::runtime::Runtime;
using zen::runtime::RuntimeConfig;
using zen::utils::StatisticPhase;
using zen::utils::Statistics;

namespace {

// (module (func (export "a") (result i32) (i32.const 1))
//         (func (export "b") (result i32) (i32.const 2)))
constexpr uint8_t kTwoFuncs[] = {
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x05, 0x01,
    0x60, 0x00, 0x01, 0x7f, 0x03, 0x03, 0x02, 0x00, 0x00, 0x07, 0x09,
    0x02, 0x01, 0x61, 0x00, 0x00, 0x01, 0x62, 0x00, 0x01, 0x0a, 0x0b,
    0x02, 0x04, 0x00, 0x41, 0x01, 0x0b, 0x04, 0x00, 0x41, 0x02, 0x0b};

// (module (import "spectest" "print_i32" (func (param i32)))
//         (func (export "used") (result i32) (i32.const 1))
//         (func (export "unused") (result i32) (i32.const 2)))
constexpr uint8_t kImportTwoInternals[] = {
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x09, 0x02, 0x60,
    0x01, 0x7f, 0x00, 0x60, 0x00, 0x01, 0x7f, 0x02, 0x16, 0x01, 0x08, 0x73,
    0x70, 0x65, 0x63, 0x74, 0x65, 0x73, 0x74, 0x09, 0x70, 0x72, 0x69, 0x6e,
    0x74, 0x5f, 0x69, 0x33, 0x32, 0x00, 0x00, 0x03, 0x03, 0x02, 0x01, 0x01,
    0x07, 0x11, 0x02, 0x04, 0x75, 0x73, 0x65, 0x64, 0x00, 0x01, 0x06, 0x75,
    0x6e, 0x75, 0x73, 0x65, 0x64, 0x00, 0x02, 0x0a, 0x0b, 0x02, 0x04, 0x00,
    0x41, 0x01, 0x0b, 0x04, 0x00, 0x41, 0x02, 0x0b};

class CapturingLogger final : public zen::utils::ILogger {
public:
  std::vector<std::string> Infos;
  void trace(const std::string &, const char *, int, const char *) override {}
  void debug(const std::string &, const char *, int, const char *) override {}
  void info(const std::string &Msg, const char *, int, const char *) override {
    Infos.push_back(Msg);
  }
  void warn(const std::string &, const char *, int, const char *) override {}
  void error(const std::string &, const char *, int, const char *) override {}
  void fatal(const std::string &, const char *, int, const char *) override {}
  std::string joined() const {
    std::string S;
    for (const auto &M : Infos) {
      S += M;
      S += '\n';
    }
    return S;
  }
};

constexpr uint8_t kThreeFuncs[] = {
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x05, 0x01,
    0x60, 0x00, 0x01, 0x7f, 0x03, 0x04, 0x03, 0x00, 0x00, 0x00, 0x07,
    0x0d, 0x03, 0x01, 0x61, 0x00, 0x00, 0x01, 0x62, 0x00, 0x01, 0x01,
    0x63, 0x00, 0x02, 0x0a, 0x10, 0x03, 0x04, 0x00, 0x41, 0x01, 0x0b,
    0x04, 0x00, 0x41, 0x02, 0x0b, 0x04, 0x00, 0x41, 0x03, 0x0b};

std::unique_ptr<Runtime> makeRuntime(bool Stats, bool Lazy) {
  RuntimeConfig Cfg;
  Cfg.Mode = RunMode::MultipassMode;
  Cfg.EnableStatistics = Stats;
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Cfg.DisableWASI = true;
#endif
#ifdef ZEN_ENABLE_MULTIPASS_JIT
  Cfg.EnableMultipassLazy = Lazy;
  Cfg.DisableMultipassMultithread = true;
#endif
  return Runtime::newRuntime(Cfg);
}

class LoggerScope {
public:
  explicit LoggerScope(std::shared_ptr<zen::utils::ILogger> New)
      : Logging(zen::utils::Logging::getInstance()),
        Previous(Logging.getLogger()) {
    Logging.setLogger(std::move(New));
  }
  ~LoggerScope() { Logging.setLogger(std::move(Previous)); }
  LoggerScope(const LoggerScope &) = delete;
  LoggerScope &operator=(const LoggerScope &) = delete;

private:
  zen::utils::Logging &Logging;
  std::shared_ptr<zen::utils::ILogger> Previous;
};

bool callNoArgI32(Runtime &RT, Instance &Inst, const char *Name, int32_t &Out) {
  std::vector<TypedValue> Results;
  if (!RT.callWasmFunction(Inst, Name, {}, Results)) {
    return false;
  }
  if (Inst.hasError() || Results.size() != 1) {
    return false;
  }
  Out = Results[0].Value.I32;
  return true;
}

} // namespace

TEST(StatisticsLifetime, NotesAccumulate) {
  Statistics S(true);
  S.noteEagerFunctionsCompiled(25);
  S.noteEagerFunctionsCompiled(25);
  EXPECT_EQ(S.getEagerFunctionsCompiled(), 50u);
  S.noteLazyStubsPrecompiled(2);
  S.noteLazyStubsPrecompiled(3);
  EXPECT_EQ(S.getLazyStubsPrecompiled(), 5u);
}

TEST(StatisticsLifetime, DisabledIgnoresNotes) {
  Statistics S(false);
  S.noteEagerFunctionsCompiled(25);
  S.noteLazyStubsPrecompiled(3);
  EXPECT_EQ(S.getEagerFunctionsCompiled(), 0u);
  EXPECT_EQ(S.getLazyStubsPrecompiled(), 0u);
}

TEST(StatisticsLifetime, TwoEagerCompilationsAccumulate) {
  auto RT = makeRuntime(/*Stats=*/true, /*Lazy=*/false);
  ASSERT_NE(RT, nullptr);
  auto M0 = RT->loadModule("m0", kTwoFuncs, sizeof(kTwoFuncs));
  ASSERT_TRUE(M0) << M0.getError().getFormattedMessage();
  EXPECT_EQ(RT->getStatistics().getEagerFunctionsCompiled(), 2u);
  EXPECT_EQ(RT->getStatistics().getRecordCount(StatisticPhase::JITCompilation),
            1u);
  ASSERT_TRUE(RT->unloadModule(*M0));
  auto M1 = RT->loadModule("m1", kThreeFuncs, sizeof(kThreeFuncs));
  ASSERT_TRUE(M1) << M1.getError().getFormattedMessage();
  EXPECT_EQ(RT->getStatistics().getEagerFunctionsCompiled(), 5u);
  EXPECT_EQ(RT->getStatistics().getLazyStubsPrecompiled(), 0u);
  EXPECT_EQ(RT->getStatistics().getRecordCount(StatisticPhase::JITCompilation),
            2u);
  const uint32_t Eager = RT->getStatistics().getEagerFunctionsCompiled();
  const uint32_t JitTimes =
      RT->getStatistics().getRecordCount(StatisticPhase::JITCompilation);
  RT->getStatistics().report();
  RT->getStatistics().report();
  EXPECT_EQ(RT->getStatistics().getEagerFunctionsCompiled(), Eager);
  EXPECT_EQ(RT->getStatistics().getRecordCount(StatisticPhase::JITCompilation),
            JitTimes);
}

TEST(StatisticsLifetime, TwoLazyPrecompilesAccumulateAndFgIsUsedBodies) {
  auto RT = makeRuntime(/*Stats=*/true, /*Lazy=*/true);
  ASSERT_NE(RT, nullptr);
  auto M0 = RT->loadModule("lz0", kTwoFuncs, sizeof(kTwoFuncs));
  ASSERT_TRUE(M0) << M0.getError().getFormattedMessage();
  EXPECT_EQ(RT->getStatistics().getLazyStubsPrecompiled(), 2u);
  auto M1 = RT->loadModule("lz1", kThreeFuncs, sizeof(kThreeFuncs));
  ASSERT_TRUE(M1) << M1.getError().getFormattedMessage();
  EXPECT_EQ(RT->getStatistics().getLazyStubsPrecompiled(), 5u);
  EXPECT_EQ(RT->getStatistics().getEagerFunctionsCompiled(), 0u);
  EXPECT_EQ(
      RT->getStatistics().getRecordCount(StatisticPhase::JITLazyPrecompilation),
      2u);

  Isolation *Iso = RT->createManagedIsolation();
  ASSERT_NE(Iso, nullptr);
  auto InstRet = Iso->createInstance(**M0);
  ASSERT_TRUE(InstRet) << InstRet.getError().getFormattedMessage();
  int32_t Out = 0;
  ASSERT_TRUE(callNoArgI32(*RT, **InstRet, "a", Out));
  EXPECT_EQ(Out, 1);
  EXPECT_EQ(
      RT->getStatistics().getRecordCount(StatisticPhase::JITLazyFgCompilation),
      1u);
  EXPECT_EQ(RT->getStatistics().getLazyStubsPrecompiled(), 5u);
}

TEST(StatisticsLifetime, DisabledRuntimeKeepsZeroCounts) {
  auto RT = makeRuntime(/*Stats=*/false, /*Lazy=*/false);
  ASSERT_NE(RT, nullptr);
  auto M0 = RT->loadModule("off0", kTwoFuncs, sizeof(kTwoFuncs));
  ASSERT_TRUE(M0) << M0.getError().getFormattedMessage();
  auto M1 = RT->loadModule("off1", kThreeFuncs, sizeof(kThreeFuncs));
  ASSERT_TRUE(M1) << M1.getError().getFormattedMessage();
  EXPECT_EQ(RT->getStatistics().getEagerFunctionsCompiled(), 0u);
  EXPECT_EQ(RT->getStatistics().getLazyStubsPrecompiled(), 0u);
  Isolation *Iso = RT->createManagedIsolation();
  auto InstRet = Iso->createInstance(**M0);
  ASSERT_TRUE(InstRet);
  int32_t Out = 0;
  ASSERT_TRUE(callNoArgI32(*RT, **InstRet, "a", Out));
  EXPECT_EQ(Out, 1);
}

TEST(StatisticsLifetime, DisabledRuntimeLazyKeepsZeroCounts) {
  auto RT = makeRuntime(/*Stats=*/false, /*Lazy=*/true);
  ASSERT_NE(RT, nullptr);
  auto M0 = RT->loadModule("offlz0", kTwoFuncs, sizeof(kTwoFuncs));
  ASSERT_TRUE(M0) << M0.getError().getFormattedMessage();
  EXPECT_EQ(RT->getStatistics().getEagerFunctionsCompiled(), 0u);
  EXPECT_EQ(RT->getStatistics().getLazyStubsPrecompiled(), 0u);
  Isolation *Iso = RT->createManagedIsolation();
  ASSERT_NE(Iso, nullptr);
  auto InstRet = Iso->createInstance(**M0);
  ASSERT_TRUE(InstRet) << InstRet.getError().getFormattedMessage();
  int32_t Out = 0;
  ASSERT_TRUE(callNoArgI32(*RT, **InstRet, "a", Out));
  EXPECT_EQ(Out, 1);
  EXPECT_EQ(
      RT->getStatistics().getRecordCount(StatisticPhase::JITLazyFgCompilation),
      0u);
}

TEST(StatisticsLifetime, ImportEagerCountsOnlyInternals) {
  auto RT = makeRuntime(/*Stats=*/true, /*Lazy=*/false);
  ASSERT_NE(RT, nullptr);
  ASSERT_NE(LOAD_HOST_MODULE(RT, zen::host, spectest), nullptr);
  auto M0 =
      RT->loadModule("imp0", kImportTwoInternals, sizeof(kImportTwoInternals));
  ASSERT_TRUE(M0) << M0.getError().getFormattedMessage();
  EXPECT_EQ(RT->getStatistics().getEagerFunctionsCompiled(), 2u);
  EXPECT_EQ(RT->getStatistics().getLazyStubsPrecompiled(), 0u);
  EXPECT_EQ(RT->getStatistics().getRecordCount(StatisticPhase::JITCompilation),
            1u);
}

TEST(StatisticsLifetime, ReportLinesAndLazyRepeat) {
  auto EagerRT = makeRuntime(/*Stats=*/true, /*Lazy=*/false);
  ASSERT_NE(EagerRT, nullptr);
  auto M0 = EagerRT->loadModule("rpt0", kTwoFuncs, sizeof(kTwoFuncs));
  ASSERT_TRUE(M0) << M0.getError().getFormattedMessage();

  auto Logger = std::make_shared<CapturingLogger>();
  {
    LoggerScope Scope(Logger);
    EagerRT->getStatistics().report();
  }
  const std::string EagerOut = Logger->joined();
  EXPECT_NE(EagerOut.find("JIT functions compiled (eager):\t2"),
            std::string::npos)
      << EagerOut;
  EXPECT_EQ(EagerOut.find("JIT lazy stubs precompiled"), std::string::npos)
      << EagerOut;

  Logger->Infos.clear();
  {
    LoggerScope Scope(Logger);
    Statistics Off(false);
    Off.report();
  }
  EXPECT_TRUE(Logger->Infos.empty());

  auto LazyRT = makeRuntime(/*Stats=*/true, /*Lazy=*/true);
  ASSERT_NE(LazyRT, nullptr);
  auto ML = LazyRT->loadModule("rptlz", kThreeFuncs, sizeof(kThreeFuncs));
  ASSERT_TRUE(ML) << ML.getError().getFormattedMessage();
  Isolation *Iso = LazyRT->createManagedIsolation();
  ASSERT_NE(Iso, nullptr);
  auto InstRet = Iso->createInstance(**ML);
  ASSERT_TRUE(InstRet) << InstRet.getError().getFormattedMessage();
  int32_t Val = 0;
  ASSERT_TRUE(callNoArgI32(*LazyRT, **InstRet, "a", Val));
  EXPECT_EQ(Val, 1);

  Logger->Infos.clear();
  std::string First;
  std::string Second;
  {
    LoggerScope Scope(Logger);
    LazyRT->getStatistics().report();
    First = Logger->joined();
    Logger->Infos.clear();
    LazyRT->getStatistics().report();
    Second = Logger->joined();
  }
  EXPECT_NE(First.find("JIT lazy stubs precompiled:\t3"), std::string::npos)
      << First;
  EXPECT_EQ(First.find("JIT functions compiled (eager)"), std::string::npos)
      << First;
  EXPECT_NE(First.find("JIT Lazy Compilation(Fg)"), std::string::npos) << First;
  EXPECT_EQ(First, Second);
}

TEST(StatisticsConcurrency, IndependentTimers) {
  Statistics Stats(true);
  std::vector<std::thread> Workers;
  for (unsigned I = 0; I < 4; ++I) {
    Workers.emplace_back([&Stats] {
      for (unsigned J = 0; J < 512; ++J) {
        auto Timer = Stats.startRecord(StatisticPhase::JITLazyFgCompilation);
        if (J % 2) {
          Stats.stopRecord(Timer);
        } else {
          Stats.revertRecord(Timer);
        }
      }
    });
  }
  for (auto &Worker : Workers) {
    Worker.join();
  }
  EXPECT_EQ(Stats.getRecordCount(StatisticPhase::JITLazyFgCompilation), 1024u);
}

namespace {

class GlobalCodeCacheGuard {
public:
  GlobalCodeCacheGuard() {
    auto &Cache = zen::runtime::ModuleCodeCache::global();
    Cache.clear();
    Cache.setLimits(zen::runtime::ModuleCodeCache::DefaultMaxEntries,
                    zen::runtime::ModuleCodeCache::DefaultMaxCodeBytes);
  }
  ~GlobalCodeCacheGuard() {
    auto &Cache = zen::runtime::ModuleCodeCache::global();
    Cache.clear();
    Cache.setLimits(zen::runtime::ModuleCodeCache::DefaultMaxEntries,
                    zen::runtime::ModuleCodeCache::DefaultMaxCodeBytes);
  }
};

void appendLEB(std::vector<uint8_t> &Out, uint32_t Val) {
  do {
    uint8_t Byte = static_cast<uint8_t>(Val & 0x7fu);
    Val >>= 7;
    if (Val != 0) {
      Byte |= 0x80u;
    }
    Out.push_back(Byte);
  } while (Val != 0);
}

void appendSection(std::vector<uint8_t> &Out, uint8_t SecId,
                   const std::vector<uint8_t> &Payload) {
  Out.push_back(SecId);
  appendLEB(Out, static_cast<uint32_t>(Payload.size()));
  Out.insert(Out.end(), Payload.begin(), Payload.end());
}

// Build a valid Wasm module with `NumFuncs` internal functions where function 0
// chains calls or returns a deterministic value, exercising direct calls and
// exceeding LazySinglepass threshold when NumFuncs >= 64.
std::vector<uint8_t> makeManyFuncWasm(uint32_t NumFuncs) {
  std::vector<uint8_t> Wasm = {0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};
  // Type section: 1 type: () -> i32
  appendSection(Wasm, 1, {0x01, 0x60, 0x00, 0x01, 0x7f});

  // Function section: NumFuncs entries of type 0
  {
    std::vector<uint8_t> Sec;
    appendLEB(Sec, NumFuncs);
    Sec.resize(Sec.size() + NumFuncs, 0x00);
    appendSection(Wasm, 3, Sec);
  }

  // Export section: export "run" -> func 0
  {
    std::vector<uint8_t> Sec = {0x01, 0x03, 'r', 'u', 'n', 0x00, 0x00};
    appendSection(Wasm, 7, Sec);
  }

  // Code section
  {
    std::vector<uint8_t> Sec;
    appendLEB(Sec, NumFuncs);
    for (uint32_t I = 0; I < NumFuncs; ++I) {
      std::vector<uint8_t> Body = {0x00}; // 0 locals
      if (I + 1 < NumFuncs) {
        Body.push_back(0x10); // call I + 1
        appendLEB(Body, I + 1);
        Body.push_back(0x41); // i32.const 1
        Body.push_back(0x01);
        Body.push_back(0x6a); // i32.add
      } else {
        Body.push_back(0x41); // i32.const 7
        Body.push_back(0x07);
      }
      Body.push_back(0x0b); // end
      appendLEB(Sec, static_cast<uint32_t>(Body.size()));
      Sec.insert(Sec.end(), Body.begin(), Body.end());
    }
    appendSection(Wasm, 10, Sec);
  }
  return Wasm;
}

// Module exercising memory, memory.grow, br_table, call_indirect, traps
// (div_s, OOB load, unreachable), and loop (gas-safe).
// Exports:
// - "exec"(i32) -> i32: computes via br_table + call_indirect + memory.grow
// - "div"(i32, i32) -> i32
// - "load_oob"(i32) -> i32
// - "trap_unreach"() -> i32
std::vector<uint8_t> makeParityTestWasm() {
  std::vector<uint8_t> Wasm = {0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};
  // Type section:
  // type 0: (i32) -> i32
  // type 1: (i32, i32) -> i32
  // type 2: () -> i32
  appendSection(Wasm, 1,
                {0x03, 0x60, 0x01, 0x7f, 0x01, 0x7f, 0x60, 0x02, 0x7f, 0x7f,
                 0x01, 0x7f, 0x60, 0x00, 0x01, 0x7f});

  // Function section: 6 funcs
  // 0: add10 (type 0), 1: mul3 (type 0), 2: exec (type 0),
  // 3: div (type 1), 4: load_oob (type 0), 5: trap_unreach (type 2)
  appendSection(Wasm, 3, {0x06, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02});

  // Table section: 1 funcref table min=2 max=2
  appendSection(Wasm, 4, {0x01, 0x70, 0x01, 0x02, 0x02});

  // Memory section: 1 memory min=1 max=4
  appendSection(Wasm, 5, {0x01, 0x01, 0x01, 0x04});

  // Export section
  {
    std::vector<uint8_t> Sec = {0x04};
    auto AddExp = [&](const char *Name, uint32_t Idx) {
      uint32_t Len = static_cast<uint32_t>(std::strlen(Name));
      appendLEB(Sec, Len);
      Sec.insert(Sec.end(), Name, Name + Len);
      Sec.push_back(0x00);
      appendLEB(Sec, Idx);
    };
    AddExp("exec", 2);
    AddExp("div", 3);
    AddExp("load_oob", 4);
    AddExp("trap_unreach", 5);
    appendSection(Wasm, 7, Sec);
  }

  // Element section: table 0 offset 0 -> [func 0, func 1]
  appendSection(Wasm, 9, {0x01, 0x00, 0x41, 0x00, 0x0b, 0x02, 0x00, 0x01});

  // Code section
  {
    std::vector<uint8_t> Sec = {0x06};
    auto AddBody = [&](const std::vector<uint8_t> &Body) {
      appendLEB(Sec, static_cast<uint32_t>(Body.size()));
      Sec.insert(Sec.end(), Body.begin(), Body.end());
    };
    // f0: (local.get 0) + 10
    AddBody({0x00, 0x20, 0x00, 0x41, 0x0a, 0x6a, 0x0b});
    // f1: (local.get 0) * 3
    AddBody({0x00, 0x20, 0x00, 0x41, 0x03, 0x6c, 0x0b});
    // f2 (exec): store 42 at mem[0], memory.grow 1, br_table on param 0,
    // call_indirect to f0 or f1, add loaded mem[0]
    AddBody({0x01, 0x01, 0x7f,                         // 1 i32 local (idx 1)
             0x41, 0x00, 0x41, 0x2a, 0x36, 0x02, 0x00, // i32.store 0 42
             0x41, 0x01, 0x40, 0x00, 0x1a,             // memory.grow 1; drop
             0x02, 0x40,                               // block
             0x02, 0x40,                               //   block
             0x02, 0x40,                               //     block
             0x20, 0x00, 0x0e, 0x02, 0x00, 0x01, 0x02, // br_table [0,1] def 2
             0x0b,                                     //   end
             0x41, 0x00, 0x21, 0x01, 0x0c, 0x01,       // local.set 1 = 0; br 1
             0x0b,                                     // end
             0x41, 0x01, 0x21, 0x01, 0x0c, 0x00,       // local.set 1 = 1; br 0
             0x0b,                                     // end
             0x20, 0x00, 0x20, 0x01, 0x11, 0x00, 0x00, // call_indirect type 0
             0x41, 0x00, 0x28, 0x02, 0x00,             // i32.load 0
             0x6a,                                     // i32.add
             0x0b});
    // f3 (div): param0 / param1
    AddBody({0x00, 0x20, 0x00, 0x20, 0x01, 0x6d, 0x0b});
    // f4 (load_oob): i32.load(param0)
    AddBody({0x00, 0x20, 0x00, 0x28, 0x02, 0x00, 0x0b});
    // f5 (trap_unreach): unreachable; i32.const 0
    AddBody({0x00, 0x00, 0x41, 0x00, 0x0b});
    appendSection(Wasm, 10, Sec);
  }
  return Wasm;
}

std::atomic<int32_t> g_import_hook_target{0};

void hookPrintI32A(zen::runtime::Instance *, int32_t V) {
  g_import_hook_target.store(V + 1000);
}

void hookPrintI32B(zen::runtime::Instance *, int32_t V) {
  g_import_hook_target.store(V + 2000);
}

// (module (import "spectest" "print_i32" (func (param i32)))
//         (func (export "call_imp") (param i32) (result i32)
//           (call 0 (local.get 0))
//           (local.get 0)))
constexpr uint8_t kCallImportWasm[] = {
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x0a, 0x02,
    0x60, 0x01, 0x7f, 0x00, 0x60, 0x01, 0x7f, 0x01, 0x7f, 0x02, 0x16,
    0x01, 0x08, 0x73, 0x70, 0x65, 0x63, 0x74, 0x65, 0x73, 0x74, 0x09,
    0x70, 0x72, 0x69, 0x6e, 0x74, 0x5f, 0x69, 0x33, 0x32, 0x00, 0x00,
    0x03, 0x02, 0x01, 0x01, 0x07, 0x0c, 0x01, 0x08, 0x63, 0x61, 0x6c,
    0x6c, 0x5f, 0x69, 0x6d, 0x70, 0x00, 0x01, 0x0a, 0x0a, 0x01, 0x08,
    0x00, 0x20, 0x00, 0x10, 0x00, 0x20, 0x00, 0x0b};

std::unique_ptr<Runtime> makeCacheTestRuntime(RunMode Mode, bool EnableCache,
                                              bool Stats = true) {
  RuntimeConfig Cfg;
  Cfg.Mode = Mode;
  Cfg.EnableStatistics = Stats;
  Cfg.EnableModuleCodeCache = EnableCache;
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Cfg.DisableWASI = true;
#endif
  return Runtime::newRuntime(Cfg);
}

} // namespace

TEST(ModuleCodeCacheTest, Blake2b256MatchesStandardVectors) {
  const auto EmptyDigest =
      zen::runtime::ModuleCodeCache::computeDigest256(nullptr, 0);
  const uint8_t ExpectedEmpty[32] = {
      0x0e, 0x57, 0x51, 0xc0, 0x26, 0xe5, 0x43, 0xb2, 0xe8, 0xab, 0x2e,
      0xb0, 0x60, 0x99, 0xda, 0xa1, 0xd1, 0xe5, 0xdf, 0x47, 0x77, 0x8f,
      0x77, 0x87, 0xfa, 0xab, 0x45, 0xcd, 0xf1, 0x2f, 0xe3, 0xa8};
  EXPECT_EQ(std::memcmp(EmptyDigest.data(), ExpectedEmpty, 32), 0);

  const char Abc[] = "abc";
  const auto AbcDigest =
      zen::runtime::ModuleCodeCache::computeDigest256(Abc, 3);
  const uint8_t ExpectedAbc[32] = {
      0xbd, 0xdd, 0x81, 0x3c, 0x63, 0x42, 0x39, 0x72, 0x31, 0x71, 0xef,
      0x3f, 0xee, 0x98, 0x57, 0x9b, 0x94, 0x96, 0x4e, 0x3b, 0xb1, 0xcb,
      0x3e, 0x42, 0x72, 0x62, 0xc8, 0xc0, 0x68, 0xd5, 0x23, 0x19};
  EXPECT_EQ(std::memcmp(AbcDigest.data(), ExpectedAbc, 32), 0);
}

TEST(ModuleCodeCacheTest, DefaultDisabledLeavesZeroCacheActivity) {
  GlobalCodeCacheGuard Guard;
  const auto Before = zen::runtime::ModuleCodeCache::global().getStats();
  auto RT1 =
      makeCacheTestRuntime(RunMode::MultipassMode, /*EnableCache=*/false);
  auto RT2 =
      makeCacheTestRuntime(RunMode::MultipassMode, /*EnableCache=*/false);
  ASSERT_NE(RT1, nullptr);
  ASSERT_NE(RT2, nullptr);

  auto M1 = RT1->loadModule("m1", kTwoFuncs, sizeof(kTwoFuncs));
  auto M2 = RT2->loadModule("m2", kTwoFuncs, sizeof(kTwoFuncs));
  ASSERT_TRUE(M1);
  ASSERT_TRUE(M2);
  EXPECT_FALSE((*M1)->isCodeCacheHit());
  EXPECT_FALSE((*M2)->isCodeCacheHit());
  EXPECT_EQ((*M1)->getType(), zen::runtime::ModuleType::WASM);
  EXPECT_EQ((*M2)->getType(), zen::runtime::ModuleType::WASM);

  const auto Stats = zen::runtime::ModuleCodeCache::global().getStats();
  EXPECT_EQ(Stats.Hits, Before.Hits);
  EXPECT_EQ(Stats.Misses, Before.Misses);
  EXPECT_EQ(Stats.CurrentEntries, 0u);
}

TEST(ModuleCodeCacheTest, MultiRuntimeHitAndLifetimeAfterCreatorDestroyed) {
  GlobalCodeCacheGuard Guard;
  std::vector<RunMode> Modes;
#ifdef ZEN_ENABLE_SINGLEPASS_JIT
  Modes.push_back(RunMode::SinglepassMode);
#endif
#ifdef ZEN_ENABLE_MULTIPASS_JIT
  Modes.push_back(RunMode::MultipassMode);
#endif

  for (RunMode Mode : Modes) {
    zen::runtime::ModuleCodeCache::global().clear();
    auto RT1 = makeCacheTestRuntime(Mode, /*EnableCache=*/true);
    auto RT2 = makeCacheTestRuntime(Mode, /*EnableCache=*/true);
    ASSERT_NE(RT1, nullptr);
    ASSERT_NE(RT2, nullptr);

    auto M1 = RT1->loadModule("mod_a", kThreeFuncs, sizeof(kThreeFuncs));
    ASSERT_TRUE(M1) << M1.getError().getFormattedMessage();
    EXPECT_FALSE((*M1)->isCodeCacheHit());
    const void *OrigCodePtr = (*M1)->getJITCode();
    ASSERT_NE(OrigCodePtr, nullptr);

    auto M2 = RT2->loadModule("mod_b", kThreeFuncs, sizeof(kThreeFuncs));
    ASSERT_TRUE(M2) << M2.getError().getFormattedMessage();
    EXPECT_TRUE((*M2)->isCodeCacheHit());
    EXPECT_EQ((*M2)->getType(), zen::runtime::ModuleType::AOT);
    EXPECT_EQ((*M2)->getJITCode(), OrigCodePtr);
    if (Mode == RunMode::MultipassMode) {
      EXPECT_EQ(RT1->getStatistics().getEagerFunctionsCompiled(), 3u);
      EXPECT_EQ(RT2->getStatistics().getEagerFunctionsCompiled(), 0u);
    }
    EXPECT_EQ(
        RT2->getStatistics().getRecordCount(StatisticPhase::JITCompilation),
        0u);

    // Destroy creator Runtime + Module, then clear global cache as well.
    // Mod2's shared_ptr<const CachedJITArtifact> must keep RX memory alive.
    RT1.reset();
    zen::runtime::ModuleCodeCache::global().clear();

    Isolation *Iso2 = RT2->createManagedIsolation();
    ASSERT_NE(Iso2, nullptr);
    auto Inst2 = Iso2->createInstance(**M2);
    ASSERT_TRUE(Inst2) << Inst2.getError().getFormattedMessage();
    int32_t OutA = 0, OutB = 0, OutC = 0;
    ASSERT_TRUE(callNoArgI32(*RT2, **Inst2, "a", OutA));
    ASSERT_TRUE(callNoArgI32(*RT2, **Inst2, "b", OutB));
    ASSERT_TRUE(callNoArgI32(*RT2, **Inst2, "c", OutC));
    EXPECT_EQ(OutA, 1);
    EXPECT_EQ(OutB, 2);
    EXPECT_EQ(OutC, 3);
  }
}

#ifdef ZEN_ENABLE_SINGLEPASS_JIT
TEST(ModuleCodeCacheTest, SinglepassLargeModuleCachesEagerly) {
  GlobalCodeCacheGuard Guard;
  const auto Wasm = makeManyFuncWasm(72); // >= MinLazySinglepassFunctions (64)
  auto RT1 =
      makeCacheTestRuntime(RunMode::SinglepassMode, /*EnableCache=*/true);
  auto RT2 =
      makeCacheTestRuntime(RunMode::SinglepassMode, /*EnableCache=*/true);
  ASSERT_NE(RT1, nullptr);
  ASSERT_NE(RT2, nullptr);

  auto M1 = RT1->loadModule("many1", Wasm.data(), Wasm.size());
  ASSERT_TRUE(M1) << M1.getError().getFormattedMessage();
  EXPECT_FALSE((*M1)->isCodeCacheHit());

  auto M2 = RT2->loadModule("many2", Wasm.data(), Wasm.size());
  ASSERT_TRUE(M2) << M2.getError().getFormattedMessage();
  EXPECT_TRUE((*M2)->isCodeCacheHit());

  RT1.reset();
  Isolation *Iso2 = RT2->createManagedIsolation();
  auto Inst2 = Iso2->createInstance(**M2);
  ASSERT_TRUE(Inst2);
  int32_t Out = 0;
  ASSERT_TRUE(callNoArgI32(*RT2, **Inst2, "run", Out));
  EXPECT_EQ(Out, 7 + 71);
}
#endif

TEST(ModuleCodeCacheTest, ConfigAndImportIsolationPreventsFalseHits) {
  GlobalCodeCacheGuard Guard;
  auto &Cache = zen::runtime::ModuleCodeCache::global();

#if defined(ZEN_ENABLE_SINGLEPASS_JIT) && defined(ZEN_ENABLE_MULTIPASS_JIT)
  {
    auto RTSP = makeCacheTestRuntime(RunMode::SinglepassMode, true);
    auto RTMP = makeCacheTestRuntime(RunMode::MultipassMode, true);
    auto MSP = RTSP->loadModule("sp", kTwoFuncs, sizeof(kTwoFuncs));
    auto MMP = RTMP->loadModule("mp", kTwoFuncs, sizeof(kTwoFuncs));
    ASSERT_TRUE(MSP);
    ASSERT_TRUE(MMP);
    EXPECT_FALSE((*MSP)->isCodeCacheHit());
    EXPECT_FALSE((*MMP)->isCodeCacheHit());
    EXPECT_NE((*MSP)->getJITCode(), (*MMP)->getJITCode());
  }
  Cache.clear();
#endif

#ifdef ZEN_ENABLE_MULTIPASS_JIT
  // SoftMemCheck isolation
  {
    RuntimeConfig C1;
    C1.Mode = RunMode::MultipassMode;
    C1.EnableModuleCodeCache = true;
    C1.DisableWasmMemoryMap = false;
#ifdef ZEN_ENABLE_BUILTIN_WASI
    C1.DisableWASI = true;
#endif
    RuntimeConfig C2 = C1;
    C2.DisableWasmMemoryMap = true;

    auto RT1 = Runtime::newRuntime(C1);
    auto RT2 = Runtime::newRuntime(C2);
    auto M1 = RT1->loadModule("sm1", kTwoFuncs, sizeof(kTwoFuncs));
    auto M2 = RT2->loadModule("sm2", kTwoFuncs, sizeof(kTwoFuncs));
    ASSERT_TRUE(M1);
    ASSERT_TRUE(M2);
    EXPECT_FALSE((*M1)->isCodeCacheHit());
#if defined(ZEN_ENABLE_CPU_EXCEPTION) && !defined(ZEN_ENABLE_SGX)
    EXPECT_FALSE((*M2)->isCodeCacheHit());
#else
    // Without CPU exception support, software bounds checking is always active.
    EXPECT_TRUE((*M2)->isCodeCacheHit());
#endif
  }
  Cache.clear();

  // GreedyRA, Multithread, ScalarAVX, and Lazy exclusion
  {
    RuntimeConfig Base;
    Base.Mode = RunMode::MultipassMode;
    Base.EnableModuleCodeCache = true;
#ifdef ZEN_ENABLE_BUILTIN_WASI
    Base.DisableWASI = true;
#endif
    auto RTBase = Runtime::newRuntime(Base);
    auto MBase = RTBase->loadModule("base", kTwoFuncs, sizeof(kTwoFuncs));
    ASSERT_TRUE(MBase);
    EXPECT_FALSE((*MBase)->isCodeCacheHit());

    RuntimeConfig FastRA = Base;
    FastRA.DisableMultipassGreedyRA = true;
    auto RTFast = Runtime::newRuntime(FastRA);
    auto MFast = RTFast->loadModule("fast", kTwoFuncs, sizeof(kTwoFuncs));
    ASSERT_TRUE(MFast);
    EXPECT_FALSE((*MFast)->isCodeCacheHit());

    RuntimeConfig ST = Base;
    ST.DisableMultipassMultithread = true;
    auto RTST = Runtime::newRuntime(ST);
    auto MST = RTST->loadModule("st", kTwoFuncs, sizeof(kTwoFuncs));
    ASSERT_TRUE(MST);
    EXPECT_FALSE((*MST)->isCodeCacheHit());

    RuntimeConfig AVX = Base;
    AVX.EnableGreedyScalarAVX = true;
    auto RTAVX = Runtime::newRuntime(AVX);
    auto MAVX = RTAVX->loadModule("avx", kTwoFuncs, sizeof(kTwoFuncs));
    ASSERT_TRUE(MAVX);
    EXPECT_FALSE((*MAVX)->isCodeCacheHit());

    RuntimeConfig NoAutoAVX = Base;
    NoAutoAVX.DisableAutoGreedyScalarAVX = true;
    auto RTNoAuto = Runtime::newRuntime(NoAutoAVX);
    auto MNoAuto = RTNoAuto->loadModule("noauto", kTwoFuncs, sizeof(kTwoFuncs));
    ASSERT_TRUE(MNoAuto);
    EXPECT_FALSE((*MNoAuto)->isCodeCacheHit());

    const auto BeforeLazy = Cache.getStats();
    RuntimeConfig Lazy = Base;
    Lazy.EnableMultipassLazy = true;
    auto RTLazy = Runtime::newRuntime(Lazy);
    auto MLazy = RTLazy->loadModule("lazy", kTwoFuncs, sizeof(kTwoFuncs));
    ASSERT_TRUE(MLazy);
    EXPECT_FALSE((*MLazy)->isCodeCacheHit());
    const auto AfterLazy = Cache.getStats();
    EXPECT_EQ(AfterLazy.Hits, BeforeLazy.Hits);
    EXPECT_EQ(AfterLazy.Misses, BeforeLazy.Misses);
    EXPECT_EQ(AfterLazy.CurrentEntries, BeforeLazy.CurrentEntries);
  }
  Cache.clear();
#endif

  // Import function pointer isolation across runtimes
  {
    static zen::common::WASMType PrintSig[] = {zen::common::WASMType::I32};
    static NativeFuncDesc FuncDescA[] = {
        {zen::common::WASM_SYMBOL_NULL, reinterpret_cast<void *>(hookPrintI32A),
         1, 0, PrintSig, false},
    };
    static NativeFuncDesc FuncDescB[] = {
        {zen::common::WASM_SYMBOL_NULL, reinterpret_cast<void *>(hookPrintI32B),
         1, 0, PrintSig, false},
    };
    static NativeFuncDesc FuncDescA3[] = {
        {zen::common::WASM_SYMBOL_NULL, reinterpret_cast<void *>(hookPrintI32A),
         1, 0, PrintSig, false},
    };
    auto MakeDesc = [](NativeFuncDesc *Descs) {
      BuiltinModuleDesc Desc{};
      Desc._name = "spectest";
      Desc._load_func = [](VNMIEnv *Env, uint32_t &Count) -> NativeFuncDesc * {
        // Not used when Functions != nullptr, kept null-safe.
        (void)Env;
        Count = 0;
        return nullptr;
      };
      Desc._unload_func = [](VNMIEnv *Env, NativeFuncDesc *Descs) {
        if (Env && Descs && Descs[0]._name != VNMI_WASM_SYMBOL_NULL) {
          Env->freeSymbol(Descs[0]._name);
          Descs[0]._name = VNMI_WASM_SYMBOL_NULL;
        }
      };
      Desc._init_ctx_func = [](VNMIEnv *, const char **, uint32_t,
                               const char **, uint32_t, char *, uint32_t,
                               char **, uint32_t, char *,
                               uint32_t) -> void * { return nullptr; };
      Desc._destroy_ctx_func = [](VNMIEnv *, void *) {};
      Desc.Functions = Descs;
      Desc.NumFunctions = 1;
      return Desc;
    };

    auto DescA = MakeDesc(FuncDescA);
    auto DescB = MakeDesc(FuncDescB);
    auto DescA3 = MakeDesc(FuncDescA3);
    auto RT1 = makeCacheTestRuntime(RunMode::MultipassMode, true);
    auto RT2 = makeCacheTestRuntime(RunMode::MultipassMode, true);
    auto RT3 = makeCacheTestRuntime(RunMode::MultipassMode, true);
    FuncDescA[0]._name = RT1->newSymbol("print_i32", 9);
    FuncDescB[0]._name = RT2->newSymbol("print_i32", 9);
    FuncDescA3[0]._name = RT3->newSymbol("print_i32", 9);
    ASSERT_NE(RT1->loadHostModule(DescA), nullptr);
    ASSERT_NE(RT2->loadHostModule(DescB), nullptr);
    ASSERT_NE(RT3->loadHostModule(DescA3), nullptr);

    auto M1 = RT1->loadModule("imp1", kCallImportWasm, sizeof(kCallImportWasm));
    auto M2 = RT2->loadModule("imp2", kCallImportWasm, sizeof(kCallImportWasm));
    auto M3 = RT3->loadModule("imp3", kCallImportWasm, sizeof(kCallImportWasm));
    ASSERT_TRUE(M1) << M1.getError().getFormattedMessage();
    ASSERT_TRUE(M2) << M2.getError().getFormattedMessage();
    ASSERT_TRUE(M3) << M3.getError().getFormattedMessage();
    EXPECT_FALSE((*M1)->isCodeCacheHit());
    EXPECT_FALSE((*M2)->isCodeCacheHit());
    EXPECT_TRUE((*M3)->isCodeCacheHit());

    g_import_hook_target.store(0);
    auto Iso1 = RT1->createManagedIsolation();
    auto Inst1 = Iso1->createInstance(**M1);
    ASSERT_TRUE(Inst1);
    std::vector<TypedValue> Res;
    ASSERT_TRUE(RT1->callWasmFunction(**Inst1, "call_imp", {"7"}, Res));
    EXPECT_EQ(g_import_hook_target.load(), 1007);

    g_import_hook_target.store(0);
    auto Iso2 = RT2->createManagedIsolation();
    auto Inst2 = Iso2->createInstance(**M2);
    ASSERT_TRUE(Inst2);
    Res.clear();
    ASSERT_TRUE(RT2->callWasmFunction(**Inst2, "call_imp", {"9"}, Res));
    EXPECT_EQ(g_import_hook_target.load(), 2009);

    g_import_hook_target.store(0);
    auto Iso3 = RT3->createManagedIsolation();
    auto Inst3 = Iso3->createInstance(**M3);
    ASSERT_TRUE(Inst3);
    Res.clear();
    ASSERT_TRUE(RT3->callWasmFunction(**Inst3, "call_imp", {"11"}, Res));
    EXPECT_EQ(g_import_hook_target.load(), 1011);
  }
}

TEST(ModuleCodeCacheTest, ExactVerificationRejectsHashCollision) {
  zen::runtime::ModuleCodeCache LocalCache(8, 64 * 1024 * 1024);
  const uint8_t BytesA[] = {0x01, 0x02, 0x03, 0x04};
  const uint8_t BytesB[] = {0x01, 0x02, 0x03, 0x05};
  zen::runtime::CodeCacheDigest FakeDigest{};
  FakeDigest[0] = 0x42;

  zen::runtime::CodeCacheLookupKey KeyA;
  KeyA.Digest = FakeDigest;
  KeyA.Bytecode = BytesA;
  KeyA.BytecodeSize = sizeof(BytesA);
  KeyA.ConfigKey.Mode = static_cast<uint8_t>(RunMode::MultipassMode);
  KeyA.ConfigKey.GasFuncIdx = 5u;

  auto Artifact = std::make_shared<zen::runtime::CachedJITArtifact>();
  Artifact->CodePool = std::make_shared<zen::common::CodeMemPool>();
  Artifact->RetainedCodeBytes = 4096;
  ASSERT_NE(LocalCache.insert(KeyA, Artifact), nullptr);

  // Same digest, different bytecode -> must miss.
  auto KeyB = KeyA;
  KeyB.Bytecode = BytesB;
  EXPECT_EQ(LocalCache.lookup(KeyB), nullptr);

  // Same digest and bytecode, different GasFuncIdx -> must miss.
  auto KeyGas = KeyA;
  KeyGas.ConfigKey.GasFuncIdx = 9u;
  EXPECT_EQ(LocalCache.lookup(KeyGas), nullptr);

  // Exact match -> must hit.
  EXPECT_EQ(LocalCache.lookup(KeyA), Artifact);
}

TEST(ModuleCodeCacheTest, InvalidModuleIsNeverCached) {
  GlobalCodeCacheGuard Guard;
  const auto Before = zen::runtime::ModuleCodeCache::global().getStats();
  auto RT = makeCacheTestRuntime(RunMode::MultipassMode, /*EnableCache=*/true);
  ASSERT_NE(RT, nullptr);
  const uint8_t BadWasm[] = {0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0xff};
  auto ModRet = RT->loadModule("bad", BadWasm, sizeof(BadWasm));
  EXPECT_FALSE(ModRet);
  const auto Stats = zen::runtime::ModuleCodeCache::global().getStats();
  EXPECT_EQ(Stats.CurrentEntries, 0u);
  EXPECT_EQ(Stats.Hits, Before.Hits);
  EXPECT_EQ(Stats.Misses, Before.Misses);
}

TEST(ModuleCodeCacheTest, BoundedLRUEvictionAndConcurrentMultiRuntime) {
  GlobalCodeCacheGuard Guard;
  auto &Cache = zen::runtime::ModuleCodeCache::global();
  // Allow only 1 entry in the global cache to force LRU eviction.
  Cache.setLimits(/*MaxEntries=*/1, /*MaxCodeBytes=*/64 * 1024 * 1024);

  auto RT1 = makeCacheTestRuntime(RunMode::MultipassMode, true);
  auto M1 = RT1->loadModule("m1", kTwoFuncs, sizeof(kTwoFuncs));
  ASSERT_TRUE(M1);
  EXPECT_EQ(Cache.getStats().CurrentEntries, 1u);

  // Loading a different module must evict kTwoFuncs, while M1 keeps its code
  // alive via its own shared_ptr.
  auto RT2 = makeCacheTestRuntime(RunMode::MultipassMode, true);
  auto M2 = RT2->loadModule("m2", kThreeFuncs, sizeof(kThreeFuncs));
  ASSERT_TRUE(M2);
  EXPECT_EQ(Cache.getStats().CurrentEntries, 1u);
  EXPECT_EQ(Cache.getStats().Evictions, 1u);

  Isolation *Iso1 = RT1->createManagedIsolation();
  auto Inst1 = Iso1->createInstance(**M1);
  ASSERT_TRUE(Inst1);
  int32_t Out = 0;
  ASSERT_TRUE(callNoArgI32(*RT1, **Inst1, "b", Out));
  EXPECT_EQ(Out, 2);

  // Restore higher limit and stress concurrent multi-Runtime cache access.
  Cache.clear();
  Cache.setLimits(64, 64 * 1024 * 1024);
  const auto BeforeStress = Cache.getStats();
  const auto ManyWasm = makeManyFuncWasm(12);
  std::vector<std::thread> Workers;
  for (unsigned T = 0; T < 4; ++T) {
    Workers.emplace_back([&, T] {
      for (unsigned Iter = 0; Iter < 4; ++Iter) {
        auto RT = makeCacheTestRuntime(RunMode::MultipassMode, true, false);
        ASSERT_NE(RT, nullptr);
        auto MA = RT->loadModule("a" + std::to_string(T), kTwoFuncs,
                                 sizeof(kTwoFuncs));
        auto MB = RT->loadModule("b" + std::to_string(T), ManyWasm.data(),
                                 ManyWasm.size());
        ASSERT_TRUE(MA);
        ASSERT_TRUE(MB);
        auto Iso = RT->createManagedIsolation();
        auto IA = Iso->createInstance(**MA);
        auto IB = Iso->createInstance(**MB);
        ASSERT_TRUE(IA);
        ASSERT_TRUE(IB);
        int32_t ValA = 0, ValB = 0;
        ASSERT_TRUE(callNoArgI32(*RT, **IA, "b", ValA));
        ASSERT_TRUE(callNoArgI32(*RT, **IB, "run", ValB));
        EXPECT_EQ(ValA, 2);
        EXPECT_EQ(ValB, 7 + 11);
      }
    });
  }
  for (auto &W : Workers) {
    W.join();
  }
  const auto AfterStress = Cache.getStats();
  const uint64_t StressHits = AfterStress.Hits - BeforeStress.Hits;
  const uint64_t StressMisses = AfterStress.Misses - BeforeStress.Misses;
  EXPECT_EQ(StressHits + StressMisses, 32u);
  EXPECT_GE(StressMisses, 2u);
  EXPECT_LE(StressMisses, 8u);
  EXPECT_GE(StressHits, 24u);
  EXPECT_EQ(AfterStress.CurrentEntries, 2u);
}

TEST(ModuleCodeCacheTest, OutputAndTrapParityAcrossModesAndSoftMemCheck) {
  GlobalCodeCacheGuard Guard;
  const auto ParityWasm = makeParityTestWasm();

  struct CaseCfg {
    RunMode Mode;
    bool SoftMem;
  };
  std::vector<CaseCfg> Configs;
#ifdef ZEN_ENABLE_SINGLEPASS_JIT
  Configs.push_back({RunMode::SinglepassMode, false});
  Configs.push_back({RunMode::SinglepassMode, true});
#endif
#ifdef ZEN_ENABLE_MULTIPASS_JIT
  Configs.push_back({RunMode::MultipassMode, false});
  Configs.push_back({RunMode::MultipassMode, true});
#endif

  for (const auto &Case : Configs) {
    zen::runtime::ModuleCodeCache::global().clear();
    auto MakeRT = [&]() {
      RuntimeConfig Cfg;
      Cfg.Mode = Case.Mode;
      Cfg.DisableWasmMemoryMap = Case.SoftMem;
      Cfg.EnableModuleCodeCache = true;
#ifdef ZEN_ENABLE_BUILTIN_WASI
      Cfg.DisableWASI = true;
#endif
      return Runtime::newRuntime(Cfg);
    };

    auto RT1 = MakeRT();
    auto RT2 = MakeRT();
    ASSERT_NE(RT1, nullptr);
    ASSERT_NE(RT2, nullptr);

    auto M1 = RT1->loadModule("p1", ParityWasm.data(), ParityWasm.size());
    ASSERT_TRUE(M1) << M1.getError().getFormattedMessage();
    EXPECT_FALSE((*M1)->isCodeCacheHit());

    auto M2 = RT2->loadModule("p2", ParityWasm.data(), ParityWasm.size());
    ASSERT_TRUE(M2) << M2.getError().getFormattedMessage();
    EXPECT_TRUE((*M2)->isCodeCacheHit());

    auto VerifyModule = [](Runtime &RT, Module &Mod) {
      Isolation *Iso = RT.createManagedIsolation();
      ASSERT_NE(Iso, nullptr);
      auto RunCheck = [&](const char *Fn, const std::vector<std::string> &Args,
                          bool ExpectOk, int32_t ExpectedVal,
                          zen::common::ErrorCode ExpectedErr) {
        auto InstRet = Iso->createInstance(Mod);
        ASSERT_TRUE(InstRet);
        Instance *Inst = *InstRet;
        std::vector<TypedValue> Res;
        bool Ok = RT.callWasmFunction(*Inst, Fn, Args, Res);
        EXPECT_EQ(Ok, ExpectOk) << Fn;
        if (ExpectOk) {
          ASSERT_EQ(Res.size(), 1u);
          EXPECT_EQ(Res[0].Value.I32, ExpectedVal);
        } else {
          EXPECT_EQ(Inst->getError().getCode(), ExpectedErr);
        }
        EXPECT_TRUE(Iso->deleteInstance(Inst));
      };

      // exec(0) => f0(0) + 42 = 10 + 42 = 52
      RunCheck("exec", {"0"}, true, 52, zen::common::ErrorCode::NoError);
      // exec(1) => f1(1) + 42 = 3 + 42 = 45
      RunCheck("exec", {"1"}, true, 45, zen::common::ErrorCode::NoError);
      // div(20, 4) => 5
      RunCheck("div", {"20", "4"}, true, 5, zen::common::ErrorCode::NoError);
      // div(20, 0) => IntegerDivByZero (DWasmIntegerDivideByZero under dWasm)
#ifdef ZEN_ENABLE_DWASM
      constexpr auto DivZeroErr =
          zen::common::ErrorCode::DWasmIntegerDivideByZero;
      constexpr auto OOBErr = zen::common::ErrorCode::DWasmOutOfBoundsMemory;
      constexpr auto UnreachErr = zen::common::ErrorCode::DWasmUnreachable;
#else
      constexpr auto DivZeroErr = zen::common::ErrorCode::IntegerDivByZero;
      constexpr auto OOBErr = zen::common::ErrorCode::OutOfBoundsMemory;
      constexpr auto UnreachErr = zen::common::ErrorCode::Unreachable;
#endif
      RunCheck("div", {"20", "0"}, false, 0, DivZeroErr);
      // load_oob(100000) => OutOfBoundsMemory
      RunCheck("load_oob", {"100000"}, false, 0, OOBErr);
      // trap_unreach() => Unreachable
      RunCheck("trap_unreach", {}, false, 0, UnreachErr);
    };

    VerifyModule(*RT1, **M1);
    RT1.reset();
    VerifyModule(*RT2, **M2);
  }
}
