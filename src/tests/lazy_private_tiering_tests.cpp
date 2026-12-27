// Copyright (C) 2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
#include "compiler/compiler.h"
#include "compiler/lazy_promotion_budget.h"
#ifndef ZEN_USE_LLVM_IR
#include "compiler/stub/stub_builder.h"
#endif
#include "runtime/isolation.h"
#include "runtime/module.h"
#include "runtime/runtime.h"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <fstream>
#include <gtest/gtest.h>
#include <iostream>
#include <stdexcept>
#include <thread>
#include <vector>

using namespace COMPILER;
using namespace zen::runtime;
using namespace zen::common;
namespace {
RuntimeConfig tierConfig() {
  RuntimeConfig C;
  C.Mode = RunMode::MultipassMode;
#ifdef ZEN_ENABLE_BUILTIN_WASI
  C.DisableWASI = true;
#endif
  C.EnableMultipassLazy = true;
  C.EnableLazyPrivateTiering = true;
  C.LazyTierPolicy = LazyPrivateTierPolicy::Loops;
  C.LazyTierCallThreshold = 4;
  C.LazyTierLoopThreshold = 64;
  C.LazyTierBudgetMs = 1000;
  C.NumMultipassThreads = 2;
  return C;
}
struct Fixture {
  std::unique_ptr<Runtime> RT;
  Module *Mod = nullptr;
  Instance *Inst = nullptr;
  explicit Fixture(RuntimeConfig C) : RT(Runtime::newRuntime(C)) {
    EXPECT_NE(RT, nullptr);
    if (!RT)
      return;
    std::ifstream In(PRIVATE_TIER_WASM_PATH, std::ios::binary);
    std::vector<uint8_t> Bytes((std::istreambuf_iterator<char>(In)), {});
    auto M = RT->loadModule("private-tier", Bytes.data(), Bytes.size());
    EXPECT_TRUE(M);
    if (!M)
      return;
    Mod = *M;
    auto *Iso = RT->createManagedIsolation();
    auto I = Iso->createInstance(*Mod);
    EXPECT_TRUE(I);
    if (I)
      Inst = *I;
  }
  LazyJITCompiler *compiler() { return Mod->getLazyJITCompiler(); }
  double repeat(uint32_t Count, uint32_t Trips, Instance *Peer = nullptr) {
    std::vector<TypedValue> R;
    EXPECT_TRUE(RT->callWasmFunction(
        Peer ? *Peer : *Inst, "repeat",
        {std::to_string(Count), std::to_string(Trips)}, R));
    EXPECT_FALSE((Peer ? Peer : Inst)->hasError());
    return R.empty() ? -1 : R[0].Value.F64;
  }
};
double expected(uint32_t Count, uint32_t Trips) {
  uint64_t X = 1, Sum = 0;
  for (uint32_t I = 0; I < Trips; ++I) {
    X = (X * 1664525 + 1013904223) & 1023;
    Sum += X;
  }
  return Count * (double(Sum + 36) + 11.25);
}
} // namespace

TEST(LazyPrivateTiering, PreservesRegisterAndStackArgumentsAcrossBothTiers) {
  for (auto Policy :
       {LazyPrivateTierPolicy::Calls, LazyPrivateTierPolicy::Loops,
        LazyPrivateTierPolicy::Budgeted}) {
    auto C = tierConfig();
    C.LazyTierPolicy = Policy;
    const uint32_t Count =
        Policy == LazyPrivateTierPolicy::Budgeted ? 4096 : 128;
    Fixture F(C);
    ASSERT_NE(F.Inst, nullptr);
    const auto Deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(15);
    while (std::chrono::steady_clock::now() < Deadline) {
      EXPECT_DOUBLE_EQ(F.repeat(Count, 64), expected(Count, 64));
      if (F.compiler()->getPrivateTieringStats().GreedyPublishes)
        break;
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    auto S = F.compiler()->getPrivateTieringStats();
    EXPECT_EQ(S.AdmittedFunctions, 1u);
    EXPECT_EQ(S.GreedyPublishes, 1u);
    EXPECT_EQ(S.ProfilingPublishes,
              Policy == LazyPrivateTierPolicy::Calls ? 0u : 1u);
    EXPECT_DOUBLE_EQ(F.repeat(Count, 64), expected(Count, 64));
  }
}
TEST(LazyPrivateTiering, OneShotLoopNeverGetsBackedgeInstrumentation) {
  auto C = tierConfig();
  C.LazyTierCallThreshold = 100;
  Fixture F(C);
  ASSERT_NE(F.Inst, nullptr);
  EXPECT_DOUBLE_EQ(F.repeat(1, 100000), expected(1, 100000));
  auto S = F.compiler()->getPrivateTieringStats();
  EXPECT_EQ(S.AdmittedFunctions, 0u);
  EXPECT_EQ(S.ProfilingPublishes, 0u);
  EXPECT_EQ(S.GreedyPublishes, 0u);
}
TEST(LazyPrivateTiering,
     DisabledSerialExplicitFastAndZeroBudgetsKeepPolicyInactive) {
  for (unsigned Mode = 0; Mode < 7; ++Mode) {
    auto C = tierConfig();
    if (Mode == 0)
      C.EnableLazyPrivateTiering = false;
    if (Mode == 1)
      C.DisableMultipassMultithread = true;
    if (Mode == 2)
      C.DisableMultipassGreedyRA = true;
    if (Mode == 3)
      C.LazyTierMaxFunctions = 0;
    if (Mode == 4)
      C.LazyTierBudgetMs = 0;
    if (Mode == 5)
      C.LazyTierMaxBytes = 1;
    if (Mode == 6)
      C.LazyTierMaxFunctionBytes = 1;
    Fixture F(C);
    ASSERT_NE(F.Inst, nullptr);
    EXPECT_DOUBLE_EQ(F.repeat(64, 16), expected(64, 16));
    EXPECT_EQ(F.compiler()->getPrivateTieringStats().AdmittedFunctions, 0u);
  }
}
TEST(LazyPrivateTiering, ProfitabilityGateCanRejectObservedLoopHeat) {
  auto C = tierConfig();
  C.LazyTierPolicy = LazyPrivateTierPolicy::Budgeted;
  C.LazyTierBenefitRatio = 0xffffffffu;
  Fixture F(C);
  ASSERT_NE(F.Inst, nullptr);
  const auto Deadline =
      std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (!F.compiler()->getObservedLoopHeat(0) &&
         std::chrono::steady_clock::now() < Deadline) {
    EXPECT_DOUBLE_EQ(F.repeat(64, 16), expected(64, 16));
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  EXPECT_EQ(F.compiler()->getPrivateTieringStats().ProfilingPublishes, 1u);
  EXPECT_GT(F.compiler()->getObservedLoopHeat(0), 0u);
  EXPECT_EQ(F.compiler()->getPrivateTieringStats().GreedyPublishes, 0u);
}
TEST(LazyPrivateBudget, HardLimitsRemainBoundedUnderContention) {
  for (uint32_t MaxFunctions : {2u, 4u}) {
    LazyPromotionBudget B(MaxFunctions, 1000, 1000000000);
    std::atomic<unsigned> Admitted{0};
    std::vector<std::thread> Threads;
    for (unsigned I = 0; I < 8; ++I)
      Threads.emplace_back([&] {
        for (unsigned J = 0; J < 100; ++J)
          if (B.tryReserve(300))
            ++Admitted;
      });
    for (auto &T : Threads)
      T.join();
    EXPECT_EQ(Admitted.load(), std::min(MaxFunctions, 3u));
    EXPECT_EQ(B.getBytes(), std::min(MaxFunctions, 3u) * 300u);
  }
}
TEST(LazyPrivateBudget,
     FailedCompilationIsStillChargedAndSoftCapStopsNextTask) {
  LazyPromotionBudget B(4, 1000, 1);
  EXPECT_THROW(B.runIfTimeAvailable([] {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
    throw std::runtime_error("test compilation failure");
  }),
               std::runtime_error);
  EXPECT_GT(B.getTimeNs(), 0u);
  bool Ran = false;
  EXPECT_FALSE(B.runIfTimeAvailable([&] { Ran = true; }));
  EXPECT_FALSE(Ran);
}
#ifdef ZEN_USE_LLVM_IR
TEST(LazyPrivateTiering, ConcurrentPromotionAndWarmComparison) {
  using Clock = std::chrono::steady_clock;
  auto C = tierConfig();
  C.LazyTierLoopThreshold = 8192;
  Fixture Hot(C);
  C.EnableLazyPrivateTiering = false;
  Fixture Cold(C);
  ASSERT_NE(Hot.Inst, nullptr);
  ASSERT_NE(Cold.Inst, nullptr);
  auto *Iso = Hot.RT->createManagedIsolation();
  ASSERT_NE(Iso, nullptr);
  auto Peer = Iso->createInstance(*Hot.Mod);
  ASSERT_TRUE(Peer);

  // Wait for both exports before comparing the private callees.
  const auto Deadline = Clock::now() + std::chrono::seconds(30);
  for (Fixture *F : {&Cold, &Hot}) {
    while (F->compiler()->getBackgroundPublishCount() < 2) {
      ASSERT_LT(Clock::now(), Deadline);
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    EXPECT_DOUBLE_EQ(F->repeat(1, 256), expected(1, 256));
    EXPECT_EQ(F->compiler()->getPrivateTieringStats().AdmittedFunctions, 0u);
  }
  std::atomic<unsigned> Ready{0};
  auto Run = [&](Instance *Inst, unsigned Trips) {
    ++Ready;
    while (Ready.load() < 2)
      std::this_thread::yield();
    do {
      EXPECT_DOUBLE_EQ(Hot.repeat(256, Trips, Inst), expected(256, Trips));
    } while (!Hot.compiler()->getPrivateTieringStats().GreedyPublishes &&
             Clock::now() < Deadline);
  };
  std::thread Worker(Run, *Peer, 257);
  Run(Hot.Inst, 256);
  Worker.join();
  auto Stats = Hot.compiler()->getPrivateTieringStats();
  ASSERT_EQ(Stats.AdmittedFunctions, 1u);
  ASSERT_EQ(Stats.ProfilingPublishes, 1u);
  ASSERT_EQ(Stats.GreedyPublishes, 1u);
  ASSERT_EQ(Hot.compiler()->getObservedLoopHeat(0), 4096u);
  ASSERT_NE(Hot.compiler()->getGreedyRACodePtr(0), nullptr);
  ASSERT_EQ(Hot.compiler()->compileFunctionOnRequest(0),
            Hot.compiler()->getGreedyRACodePtr(0));
  ASSERT_EQ(Hot.compiler()->getForegroundCompileCount(), 1u);

  // Alternate order; don't turn shared runner noise into a pass/fail check.
  constexpr unsigned Count = 16384, Trips = 256;
  auto Measure = [&](Fixture &F) {
    const auto Start = Clock::now();
    const double Result = F.repeat(Count, Trips);
    const auto Elapsed =
        std::chrono::duration<double, std::milli>(Clock::now() - Start);
    EXPECT_DOUBLE_EQ(Result, expected(Count, Trips));
    return Elapsed.count();
  };
  std::vector<double> Fast, Optimized;
  for (unsigned I = 0; I < 9; ++I) {
    if (I % 2)
      Fast.push_back(Measure(Cold));
    Optimized.push_back(Measure(Hot));
    if (!(I % 2))
      Fast.push_back(Measure(Cold));
  }
  ASSERT_EQ(Cold.compiler()->getPrivateTieringStats().AdmittedFunctions, 0u);
  ASSERT_EQ(Cold.compiler()->getForegroundCompileCount(), 1u);
  std::sort(Fast.begin(), Fast.end());
  std::sort(Optimized.begin(), Optimized.end());
  std::cout << "Private loop median ms: disabled=" << Fast[4]
            << " promoted=" << Optimized[4]
            << " speedup=" << Fast[4] / Optimized[4]
            << " background_ms=" << Stats.CompileTimeNs / 1e6 << '\n';
}
#else
TEST(LazyPrivateGate, ConcurrentColdCrossingRunsCallbackOnce) {
  struct Cookie {
    uint8_t *Gate = nullptr;
    std::atomic<unsigned> Hits{0};
  } C;
  CodeMemPool Pool;
  JITStubBuilder Builder(Pool);
  alignas(8) std::atomic<uint64_t> Remaining{32};
  auto Callback = +[](void *P) noexcept {
    auto *C = static_cast<Cookie *>(P);
    ++C->Hits;
    JITStubBuilder::stopLoopCounterGate(C->Gate);
  };
  C.Gate = Builder.compileLoopCounterGate(
      reinterpret_cast<uint64_t *>(&Remaining), &C, Callback);
  auto Fn = reinterpret_cast<void (*)()>(C.Gate);
  std::vector<std::thread> Threads;
  for (unsigned I = 0; I < 4; ++I)
    Threads.emplace_back([&] {
      for (unsigned J = 0; J < 1000; ++J)
        Fn();
    });
  for (auto &T : Threads)
    T.join();
  EXPECT_EQ(C.Hits.load(), 1u);
}

#endif

TEST(LazyInitialRAPolicy, LimitsAndDecisionPriority) {
  using P = LazyInitialRAPolicy;
  P Default({}, 10000000);
  EXPECT_EQ(Default.select(true, 2048, {true, false}), P::Decision::GreedyFP);
  EXPECT_EQ(Default.select(true, 2049, {true, false}),
            P::Decision::FunctionSize);
  EXPECT_EQ(Default.select(false, 1, {true, true}), P::Decision::Disabled);
  EXPECT_EQ(Default.select(true, 1, {false, true}), P::Decision::GreedyWord);
  EXPECT_EQ(Default.select(true, 1, {}), P::Decision::NoLoop);
  EXPECT_EQ(Default.select(true, 1, {false, false, true}),
            P::Decision::GreedyLoopCarried);
  EXPECT_EQ(Default.select(true, 1, {true, true, true}), P::Decision::GreedyFP);
  P Bounded({true, 100, 10, 50}, 100);
  EXPECT_EQ(Bounded.select(true, 10, {false, true}), P::Decision::GreedyWord);
  EXPECT_EQ(Bounded.select(true, 11, {true, true}), P::Decision::FunctionSize);
  Bounded.recordTime(30);
  EXPECT_EQ(Bounded.select(true, 1, {true, false}, 19), P::Decision::GreedyFP);
  EXPECT_EQ(Bounded.select(true, 1, {false, false, true}, 20),
            P::Decision::Budget);
  Bounded.recordTime(30); // one admitted compile may overrun
  EXPECT_EQ(Bounded.select(true, 1, {true, false}), P::Decision::Budget);
  P Oversize({true, 99, 0, 0}, 100);
  EXPECT_EQ(Oversize.select(true, 1, {true, true}), P::Decision::ModuleSize);
  P Disabled({false, 0, 0, 0}, 100);
  EXPECT_EQ(Disabled.select(true, 1, {true, true}), P::Decision::Disabled);
  Default.recordTime(UINT64_MAX);
  Default.recordTime(1);
  EXPECT_EQ(Default.usedTime(), UINT64_MAX);
  EXPECT_EQ(Default.select(true, 1, {true, false}), P::Decision::GreedyFP);
}

TEST(LazyInitialRAPolicy, StructuralRules) {
  using P = LazyInitialRAPolicy;
  EXPECT_EQ(P::addWordLoads(1, 1), 2u);
  EXPECT_EQ(P::addWordLoads(2, 2), 2u);
  EXPECT_FALSE(P::trackWord(2));
  EXPECT_TRUE(P::trackWord(3));
  P::Region R{3, false, false, 2, true, false};
  EXPECT_TRUE(P::matchesWord(R));
  R.Depth = 4;
  EXPECT_FALSE(P::matchesWord(R));
  R.Depth = 3;
  R.OtherMemory = true;
  EXPECT_FALSE(P::matchesWord(R));
  R.OtherMemory = false;
  R.WordLoads = 1;
  EXPECT_FALSE(P::matchesWord(R));
  R.WordLoads = 2;
  R.Call = true;
  R.FP = true;
  EXPECT_FALSE(P::matchesWord(R));
  EXPECT_FALSE(P::matchesFP(R));
  R.Call = false;
  R.Depth = 2;
  EXPECT_TRUE(P::matchesFP(R));
  R.Depth = 1;
  EXPECT_FALSE(P::matchesFP(R));
}
