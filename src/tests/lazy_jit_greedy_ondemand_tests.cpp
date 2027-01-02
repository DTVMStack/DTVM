// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "common/thread_pool.h"
#include "compiler/compiler.h"
#include "compiler/loop_proof_policy.h"
#include "compiler/stub/stub_jmp_target.h"
#include "runtime/isolation.h"
#include "runtime/memory.h"
#include "runtime/module.h"
#include "runtime/runtime.h"
#include "zetaengine.h"

#include <gtest/gtest.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#if defined(__linux__) && defined(ZEN_ENABLE_CPU_EXCEPTION) &&                 \
    !defined(ZEN_ENABLE_VIRTUAL_STACK)
#include <pthread.h>
#endif

#if !defined(ZEN_ENABLE_DWASM) && defined(LAZY_WALK_SPEC_DIR) &&               \
    defined(ZEN_BUILD_TARGET_X86_64) && defined(ZEN_BUILD_PLATFORM_LINUX) &&   \
    !defined(ZEN_ENABLE_SGX) && !defined(ZEN_ENABLE_OCCLUM) &&                 \
    !defined(ZEN_ENABLE_LINUX_PERF) &&                                         \
    !defined(ZEN_ENABLE_MULTIPASS_JIT_LOGGING) &&                              \
    !defined(ZEN_ENABLE_DUMP_CALL_STACK) && !defined(ZEN_USE_LLVM_IR) &&       \
    defined(ZEN_ENABLE_CPU_EXCEPTION)
namespace COMPILER {
struct WalkFeedbackTestPeer {
  // Quiescent calls only. Published code may update the byte.
  static unsigned hint(const LazyJITCompiler &JIT) {
    return JIT.NextFeedback ? JIT.WalkFeedback[0] : 255;
  }
};
} // namespace COMPILER
#endif

using COMPILER::LazyJITCompiler;
using zen::common::RunMode;
using zen::common::TypedValue;
using zen::runtime::CodeEntry;
using zen::runtime::Instance;
using zen::runtime::Isolation;
using zen::runtime::Module;
using zen::runtime::Runtime;
using zen::runtime::RuntimeConfig;

namespace {

std::vector<uint8_t> loadWasmFile(const char *Path) {
  std::ifstream In(Path, std::ios::binary);
  EXPECT_TRUE(In) << "failed to open " << Path;
  return std::vector<uint8_t>((std::istreambuf_iterator<char>(In)),
                              std::istreambuf_iterator<char>());
}

std::unique_ptr<Runtime>
makeRuntime(bool Lazy, bool DisableGreedyRA, bool DisableMT,
            bool PrivateTiering = false,
            const RuntimeConfig *PolicyConfig = nullptr) {
  RuntimeConfig Cfg;
  Cfg.Mode = RunMode::MultipassMode;
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Cfg.DisableWASI = true;
#endif
#ifdef ZEN_ENABLE_MULTIPASS_JIT
  Cfg.EnableMultipassLazy = Lazy;
  Cfg.EnableLazyPrivateTiering = PrivateTiering;
  if (PrivateTiering) {
    Cfg.LazyTierPolicy = zen::runtime::LazyPrivateTierPolicy::Loops;
    Cfg.LazyTierCallThreshold = 1;
    Cfg.LazyTierLoopThreshold = 1;
    Cfg.LazyTierBudgetMs = 1000;
  }
  Cfg.DisableMultipassGreedyRA = DisableGreedyRA;
  Cfg.DisableMultipassMultithread = DisableMT;
  Cfg.NumMultipassThreads = 4;
  if (PolicyConfig) {
    Cfg.DisableLazyAutoGreedy = PolicyConfig->DisableLazyAutoGreedy;
    Cfg.LazyAutoGreedyMaxModuleBytes =
        PolicyConfig->LazyAutoGreedyMaxModuleBytes;
    Cfg.LazyAutoGreedyMaxFunctionBytes =
        PolicyConfig->LazyAutoGreedyMaxFunctionBytes;
    Cfg.LazyAutoGreedyBudgetMs = PolicyConfig->LazyAutoGreedyBudgetMs;
  }
#endif
  return Runtime::newRuntime(Cfg);
}

int32_t callI32(Runtime &RT, Instance &Inst, const char *Name, int32_t Arg) {
  std::vector<TypedValue> Results;
  EXPECT_TRUE(RT.callWasmFunction(Inst, Name, {std::to_string(Arg)}, Results))
      << (Inst.hasError() ? Inst.getError().getFormattedMessage() : Name);
  EXPECT_EQ(Results.size(), 1u);
  return Results[0].Value.I32;
}

/// If Ptr is a lazy stub `jmp rel32`, return the compiled body (or nullptr
/// while still on the trampoline). Otherwise treat Ptr as the body.
const uint8_t *resolvedJitBody(const uint8_t *Ptr) {
  if (!Ptr || Ptr[0] != 0xe9) {
    return Ptr;
  }
  if (COMPILER::stub_jmp::loadRel32(Ptr) ==
      COMPILER::stub_jmp::kTrampolineRel32) {
    return nullptr;
  }
  return Ptr + 5 + COMPILER::stub_jmp::loadRel32(Ptr);
}

struct CodeShape {
  uint32_t StackSub = 0;
  uint32_t RbpStores = 0;
};

/// Prefix heuristic, not a complete-function spill count. Scans a bounded
/// byte window for `sub $imm, %rsp` and `mov %rN, disp(%rbp)` encodings.
/// Does not stop at `ret` (this kernel's early return precedes the loop).
/// Immediates/displacements can false-positive; use only for relative
/// FastRA vs Greedy comparison on these fixtures.
CodeShape scanCodeShapePrefix(const uint8_t *P, size_t N) {
  CodeShape S;
  if (!P || N < 4) {
    return S;
  }
  size_t I = 0;
  if (N >= 4 && P[0] == 0xf3 && P[1] == 0x0f && P[2] == 0x1e && P[3] == 0xfa) {
    I = 4;
  }
  while (I + 2 < N) {
    size_t J = I;
    uint8_t B = P[J];
    bool RexW = false;
    if ((B & 0xf0) == 0x40) {
      RexW = (B & 0x08) != 0;
      ++J;
      if (J >= N) {
        break;
      }
      B = P[J];
    }
    if (RexW && B == 0x83 && J + 2 < N && P[J + 1] == 0xec) {
      S.StackSub = P[J + 2];
      I = J + 3;
      continue;
    }
    if (RexW && B == 0x81 && J + 5 < N && P[J + 1] == 0xec) {
      uint32_t Imm = 0;
      std::memcpy(&Imm, P + J + 2, 4);
      S.StackSub = Imm;
      I = J + 6;
      continue;
    }
    if (B == 0x89 && J + 1 < N) {
      uint8_t ModRM = P[J + 1];
      if ((ModRM & 0xc7) == 0x45 && J + 2 < N) {
        ++S.RbpStores;
        I = J + 3;
        continue;
      }
      if ((ModRM & 0xc7) == 0x85 && J + 5 < N) {
        ++S.RbpStores;
        I = J + 6;
        continue;
      }
    }
    ++I;
  }
  return S;
}

constexpr size_t kShapePrefixBytes = 512;

struct LoadedMod {
  std::unique_ptr<Runtime> RT;
  Module *Mod = nullptr;
  Instance *Inst = nullptr;
  LazyJITCompiler *Lazy = nullptr;
};

LoadedMod loadModule(const std::vector<uint8_t> &Bytes, const char *Name,
                     bool Lazy, bool DisableGreedyRA, bool DisableMT,
                     bool Instantiate = true, bool PrivateTiering = false,
                     const RuntimeConfig *PolicyConfig = nullptr) {
  LoadedMod Out;
  Out.RT = makeRuntime(Lazy, DisableGreedyRA, DisableMT, PrivateTiering,
                       PolicyConfig);
  EXPECT_NE(Out.RT, nullptr);
  auto ModRet = Out.RT->loadModule(Name, Bytes.data(), Bytes.size());
  EXPECT_TRUE(ModRet) << ModRet.getError().getFormattedMessage();
  Out.Mod = *ModRet;
  if (Instantiate) {
    Isolation *Iso = Out.RT->createManagedIsolation();
    EXPECT_NE(Iso, nullptr);
    auto InstRet = Iso->createInstance(*Out.Mod);
    EXPECT_TRUE(InstRet) << InstRet.getError().getFormattedMessage();
    Out.Inst = *InstRet;
  }
  if (Lazy) {
    Out.Lazy = Out.Mod->getLazyJITCompiler();
    EXPECT_NE(Out.Lazy, nullptr);
  }
  return Out;
}

CodeShape bodyShape(Module &Mod, uint32_t FuncIdx) {
  CodeEntry *CE = Mod.getCodeEntry(FuncIdx);
  EXPECT_NE(CE, nullptr);
  EXPECT_NE(CE->JITCodePtr, nullptr);
  const uint8_t *Body = resolvedJitBody(CE->JITCodePtr);
  EXPECT_NE(Body, nullptr) << "lazy stub still on trampoline";
  return scanCodeShapePrefix(Body, kShapePrefixBytes);
}

bool stubIsTrampoline(Module &Mod, uint32_t FuncIdx) {
  CodeEntry *CE = Mod.getCodeEntry(FuncIdx);
  EXPECT_NE(CE, nullptr);
  return resolvedJitBody(CE->JITCodePtr) == nullptr;
}

/// Wait for completed background Greedy publications (not merely started
/// attempts). `getBackgroundPublishCount` is incremented with release after
/// canonical pointer, Done, and stub xchg, so an acquire load that observes
/// Min is a completion barrier for those publishes.
bool waitForBackgroundPublishes(LazyJITCompiler &Lazy, uint32_t Min,
                                int TimeoutMs) {
  const auto Deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(TimeoutMs);
  while (Lazy.getBackgroundPublishCount() < Min) {
    if (std::chrono::steady_clock::now() >= Deadline) {
      return false;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  return true;
}

struct CompiledFib {
  LoadedMod LM;
  CodeShape Shape;
  int32_t Fib10 = 0;
};

CompiledFib compileAndRunOneFn(bool Lazy, bool DisableGreedyRA,
                               bool DisableMT) {
  CompiledFib Out;
  auto Bytes = loadWasmFile(FIB_ITER_ONEFN_WASM_PATH);
  EXPECT_FALSE(Bytes.empty());
  Out.LM = loadModule(Bytes, "fib", Lazy, DisableGreedyRA, DisableMT);
  Out.Fib10 = callI32(*Out.LM.RT, *Out.LM.Inst, "fib", 10);
  Out.Shape = bodyShape(*Out.LM.Mod, 0);
  return Out;
}

} // namespace

TEST(JitWorkerPool, DrainsBeforeReturningAndRunsEachTailOnce) {
  for (unsigned N : {0u, 1u, 64u}) {
    unsigned Counts[3] = {};
    unsigned Tails[3] = {};
    zen::common::ThreadPool<unsigned> Pool(3);
    for (unsigned I = 0; I < 3; ++I)
      Pool.setThreadContext(I, &Counts[I], [&, I](unsigned *) { ++Tails[I]; });
    for (unsigned I = 0; I < N; ++I)
      Pool.pushTask([](unsigned *Count) { ++*Count; });
    Pool.setNoNewTask();
    Pool.waitForTasks();
    EXPECT_EQ(Pool.getTasksTotal(), 0u);
    EXPECT_EQ(Counts[0] + Counts[1] + Counts[2], N);
    for (auto Count : Tails)
      EXPECT_EQ(Count, 1u);
  }
}

TEST(JitWorkerPool, InterruptDuringIdleTransition) {
  for (unsigned I = 0; I < 64; ++I) {
    zen::common::ThreadPool<void> Pool(2);
    if (I % 2) {
      Pool.pushTask([](void *) {});
      Pool.waitForTasks();
    }
    Pool.interrupt();
  }
}

TEST(LazyJitGreedyOndemand, SmallWasiEntryCompilesOnDemand) {
  for (const char *Path : {
           LAZY_WASI_ENTRY_SPEC_DIR "/lazy_wasi_entry.0.wasm",
           LAZY_WASI_ENTRY_SPEC_DIR "/lazy_wasi_entry.1.wasm",
       }) {
    auto LM = loadModule(loadWasmFile(Path), "wasi-entry", true, false, false);
    ASSERT_TRUE(LM.Lazy->hasBackgroundCompilePool());
    ASSERT_TRUE(stubIsTrampoline(*LM.Mod, 1));
    std::vector<TypedValue> Results;
    ASSERT_TRUE(LM.RT->callWasmFunction(*LM.Inst, "_start", {}, Results));
    EXPECT_TRUE(Results.empty());
    const uint32_t Compiles = LM.Lazy->getForegroundCompileCount();
    EXPECT_GT(Compiles, 0u);
    EXPECT_EQ(LM.Lazy->getBackgroundCompileCount(), 0u);
    ASSERT_TRUE(LM.RT->callWasmFunction(*LM.Inst, "_start", {}, Results));
    EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), Compiles);
  }
}

TEST(LazyJitGreedyOndemand, KeepsPrewarmForOtherStartFunctions) {
  for (const char *Path : {
           LAZY_WASI_ENTRY_SPEC_DIR "/lazy_wasi_entry.2.wasm",
           LAZY_WASI_ENTRY_SPEC_DIR "/lazy_wasi_entry.3.wasm",
       }) {
    auto LM = loadModule(loadWasmFile(Path), "prewarmed-entry", true, false,
                         false, /*Instantiate=*/false);
    ASSERT_TRUE(waitForBackgroundPublishes(*LM.Lazy, 1, 5000)) << Path;
  }
}

TEST(LazyJitGreedyOndemand, FastRASpillsMoreThanGreedyOnFibLoop) {
  CompiledFib Fast =
      compileAndRunOneFn(/*Lazy=*/false, /*DisableGreedyRA=*/true,
                         /*DisableMT=*/true);
  CompiledFib Greedy = compileAndRunOneFn(
      /*Lazy=*/false, /*DisableGreedyRA=*/false, /*DisableMT=*/true);
  EXPECT_EQ(Fast.Fib10, 55);
  EXPECT_EQ(Greedy.Fib10, 55);
  EXPECT_GT(Fast.Shape.RbpStores, Greedy.Shape.RbpStores)
      << "prefix heuristic FastRA rbp-stores=" << Fast.Shape.RbpStores
      << " Greedy rbp-stores=" << Greedy.Shape.RbpStores
      << " FastRA sub=" << Fast.Shape.StackSub
      << " Greedy sub=" << Greedy.Shape.StackSub;
  EXPECT_GE(Fast.Shape.StackSub, Greedy.Shape.StackSub);
}

TEST(LazyJitGreedyOndemand, LazyMtOneFnHasNoBackgroundPool) {
  auto Bytes = loadWasmFile(FIB_ITER_ONEFN_WASM_PATH);
  ASSERT_FALSE(Bytes.empty());
  LoadedMod LM = loadModule(Bytes, "fib1", /*Lazy=*/true,
                            /*DisableGreedyRA=*/false, /*DisableMT=*/false);
  ASSERT_NE(LM.Mod, nullptr);
  ASSERT_NE(LM.Lazy, nullptr);
  EXPECT_EQ(LM.Mod->getNumInternalFunctions(), 1u);
  EXPECT_FALSE(LM.Lazy->hasBackgroundCompilePool());
  EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), 0u);
  EXPECT_EQ(LM.Lazy->getBackgroundCompileCount(), 0u);
  EXPECT_EQ(LM.Lazy->getBackgroundPublishCount(), 0u);
  EXPECT_TRUE(stubIsTrampoline(*LM.Mod, 0));

  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "fib", 10), 55);
  EXPECT_FALSE(LM.Lazy->hasBackgroundCompilePool());
  EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), 1u);
  EXPECT_EQ(LM.Lazy->getBackgroundCompileCount(), 0u);
  EXPECT_EQ(LM.Lazy->getBackgroundPublishCount(), 0u);
  EXPECT_FALSE(stubIsTrampoline(*LM.Mod, 0));

  CompiledFib Greedy = compileAndRunOneFn(
      /*Lazy=*/false, /*DisableGreedyRA=*/false, /*DisableMT=*/true);
  CompiledFib Fast =
      compileAndRunOneFn(/*Lazy=*/false, /*DisableGreedyRA=*/true,
                         /*DisableMT=*/true);
  CodeShape LazyShape = bodyShape(*LM.Mod, 0);
  EXPECT_EQ(LazyShape.RbpStores, Greedy.Shape.RbpStores);
  EXPECT_EQ(LazyShape.StackSub, Greedy.Shape.StackSub);
  EXPECT_NE(LazyShape.RbpStores, Fast.Shape.RbpStores)
      << "litmus is weak if FastRA and Greedy prefix counts match";

  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "fib", 10), 55);
  EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), 1u)
      << "second call must not recompile";
  EXPECT_EQ(LM.Lazy->getBackgroundCompileCount(), 0u);
  EXPECT_EQ(LM.Lazy->getBackgroundPublishCount(), 0u);

  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  EXPECT_EQ(LM.Lazy->getBackgroundCompileCount(), 0u)
      << "no late background compile after the first call";
  EXPECT_EQ(LM.Lazy->getBackgroundPublishCount(), 0u);
  EXPECT_FALSE(LM.Lazy->hasBackgroundCompilePool());
}

TEST(LazyJitGreedyOndemand, LazyMtOneFnDisableGreedyIsFastRASync) {
  auto Bytes = loadWasmFile(FIB_ITER_ONEFN_WASM_PATH);
  ASSERT_FALSE(Bytes.empty());
  LoadedMod LM = loadModule(Bytes, "fibf", /*Lazy=*/true,
                            /*DisableGreedyRA=*/true, /*DisableMT=*/false);
  ASSERT_NE(LM.Lazy, nullptr);
  EXPECT_EQ(LM.Mod->getNumInternalFunctions(), 1u);
  EXPECT_FALSE(LM.Lazy->hasBackgroundCompilePool());
  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "fib", 10), 55);
  EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), 1u);
  EXPECT_EQ(LM.Lazy->getBackgroundCompileCount(), 0u);
  EXPECT_EQ(LM.Lazy->getBackgroundPublishCount(), 0u);

  CompiledFib Fast =
      compileAndRunOneFn(/*Lazy=*/false, /*DisableGreedyRA=*/true,
                         /*DisableMT=*/true);
  CompiledFib Greedy = compileAndRunOneFn(
      /*Lazy=*/false, /*DisableGreedyRA=*/false, /*DisableMT=*/true);
  CodeShape LazyShape = bodyShape(*LM.Mod, 0);
  EXPECT_EQ(LazyShape.RbpStores, Fast.Shape.RbpStores);
  EXPECT_EQ(LazyShape.StackSub, Fast.Shape.StackSub);
  EXPECT_GT(LazyShape.RbpStores, Greedy.Shape.RbpStores);
}

TEST(LazyJitGreedyOndemand, LazyMtTwoFnStillTiers) {
  auto Bytes = loadWasmFile(FIB_ITER_TWOFN_WASM_PATH);
  ASSERT_FALSE(Bytes.empty());
  LoadedMod LM = loadModule(Bytes, "fib2", /*Lazy=*/true,
                            /*DisableGreedyRA=*/false, /*DisableMT=*/false);
  ASSERT_NE(LM.Lazy, nullptr);
  EXPECT_EQ(LM.Mod->getNumInternalFunctions(), 2u);
  EXPECT_TRUE(LM.Lazy->hasBackgroundCompilePool())
      << "two-internal-function lazy-MT must keep the Greedy background pool";
  ASSERT_TRUE(waitForBackgroundPublishes(*LM.Lazy, 2, 5000))
      << "timed out waiting for background Greedy publication; started="
      << LM.Lazy->getBackgroundCompileCount()
      << " published=" << LM.Lazy->getBackgroundPublishCount();
  EXPECT_EQ(LM.Lazy->getBackgroundCompileCount(), 2u);
  EXPECT_EQ(LM.Lazy->getBackgroundPublishCount(), 2u);
  EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), 0u);

  for (uint32_t I = 0; I < 2; ++I) {
    EXPECT_FALSE(stubIsTrampoline(*LM.Mod, I))
        << "func " << I << " still on trampoline";
    CodeEntry *CE = LM.Mod->getCodeEntry(I);
    ASSERT_NE(CE, nullptr);
    const uint8_t *Body = resolvedJitBody(CE->JITCodePtr);
    EXPECT_EQ(Body, LM.Lazy->getGreedyRACodePtr(I))
        << "canonical stub must match published GreedyRA body for func " << I;
  }

  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "fib", 10), 55);
  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "id", 7), 7);
  EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), 0u)
      << "calls after Greedy publication must not start FastRA";
  EXPECT_EQ(LM.Lazy->getBackgroundPublishCount(), 2u);
  EXPECT_TRUE(LM.Lazy->hasBackgroundCompilePool());
}

TEST(LazyJitGreedyOndemand, LazyStOneFnStillGreedy) {
  CompiledFib LazyST = compileAndRunOneFn(
      /*Lazy=*/true, /*DisableGreedyRA=*/false, /*DisableMT=*/true);
  CompiledFib Greedy = compileAndRunOneFn(
      /*Lazy=*/false, /*DisableGreedyRA=*/false, /*DisableMT=*/true);
  ASSERT_NE(LazyST.LM.Lazy, nullptr);
  EXPECT_FALSE(LazyST.LM.Lazy->hasBackgroundCompilePool());
  EXPECT_EQ(LazyST.LM.Lazy->getBackgroundCompileCount(), 0u);
  EXPECT_EQ(LazyST.LM.Lazy->getBackgroundPublishCount(), 0u);
  EXPECT_EQ(LazyST.LM.Lazy->getForegroundCompileCount(), 1u);
  EXPECT_EQ(LazyST.Fib10, 55);
  EXPECT_EQ(LazyST.Shape.RbpStores, Greedy.Shape.RbpStores);
  EXPECT_EQ(LazyST.Shape.StackSub, Greedy.Shape.StackSub);
}

TEST(LazyJitGreedyOndemand, BackgroundSeedsExcludeDirectAndIndirectCallees) {
  auto Bytes = loadWasmFile(LAZY_ENTRY_SEEDS_WASM_PATH);
  ASSERT_FALSE(Bytes.empty());
  LoadedMod LM = loadModule(Bytes, "seeds", /*Lazy=*/true,
                            /*DisableGreedyRA=*/false, /*DisableMT=*/false,
                            /*Instantiate=*/false);
  ASSERT_NE(LM.Lazy, nullptr);
  ASSERT_EQ(LM.Mod->getNumInternalFunctions(), 8u);
  ASSERT_TRUE(LM.Lazy->hasBackgroundCompilePool());
  ASSERT_TRUE(waitForBackgroundPublishes(*LM.Lazy, 2, 5000));
  EXPECT_EQ(LM.Lazy->getBackgroundCompileCount(), 2u)
      << "start + one unique exported function, despite two export names";
  EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), 0u);
  for (uint32_t I : {0u, 7u}) {
    EXPECT_FALSE(stubIsTrampoline(*LM.Mod, I));
    EXPECT_EQ(resolvedJitBody(LM.Mod->getCodeEntry(I)->JITCodePtr),
              LM.Lazy->getGreedyRACodePtr(I));
  }
  for (uint32_t I = 1; I < 7; ++I) {
    EXPECT_TRUE(stubIsTrampoline(*LM.Mod, I)) << "func " << I;
    EXPECT_EQ(LM.Lazy->getGreedyRACodePtr(I), nullptr) << "func " << I;
  }

  Isolation *Iso = LM.RT->createManagedIsolation();
  ASSERT_NE(Iso, nullptr);
  auto InstRet = Iso->createInstance(*LM.Mod);
  ASSERT_TRUE(InstRet) << InstRet.getError().getFormattedMessage();
  LM.Inst = *InstRet;
  EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), 1u)
      << "only the unexported init helper is demanded at instantiation";
  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "entry", 7), 32);
  EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), 4u)
      << "init helper plus direct, leaf and selected indirect target";
  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "entry_alias", 9), 38);
  EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), 4u)
      << "repeated calls must reuse compiled bodies";
  EXPECT_EQ(LM.Lazy->getBackgroundPublishCount(), 2u);
  for (uint32_t I : {5u, 6u}) {
    EXPECT_TRUE(stubIsTrampoline(*LM.Mod, I)) << "cold func " << I;
    EXPECT_EQ(LM.Lazy->getGreedyRACodePtr(I), nullptr);
  }
}

TEST(LazyJitGreedyOndemand, EntrySeedFixtureKeepsEagerAndSerialBehavior) {
  auto Bytes = loadWasmFile(LAZY_ENTRY_SEEDS_WASM_PATH);
  ASSERT_FALSE(Bytes.empty());
  LoadedMod Eager = loadModule(Bytes, "seeds_eager", /*Lazy=*/false,
                               /*DisableGreedyRA=*/false, /*DisableMT=*/true);
  LoadedMod Serial = loadModule(Bytes, "seeds_serial", /*Lazy=*/true,
                                /*DisableGreedyRA=*/false, /*DisableMT=*/true);
  ASSERT_NE(Serial.Lazy, nullptr);
  EXPECT_FALSE(Serial.Lazy->hasBackgroundCompilePool());
  for (int32_t X : {0, 7, -1}) {
    EXPECT_EQ(callI32(*Eager.RT, *Eager.Inst, "entry", X), 3 * X + 11);
    EXPECT_EQ(callI32(*Serial.RT, *Serial.Inst, "entry_alias", X), 3 * X + 11);
  }
  EXPECT_EQ(Serial.Lazy->getBackgroundCompileCount(), 0u);
  for (uint32_t I : {5u, 6u}) {
    EXPECT_TRUE(stubIsTrampoline(*Serial.Mod, I));
    EXPECT_FALSE(stubIsTrampoline(*Eager.Mod, I));
  }
}

TEST(LazyJitGreedyOndemand, NumericNestsChooseGreedyOnFirstDemandOnly) {
  for (bool PrivateTiering : {false, true}) {
    auto Bytes = loadWasmFile(NUMERIC_LOOP_WASM_PATH);
    ASSERT_FALSE(Bytes.empty());
    LoadedMod LM =
        loadModule(Bytes, "numeric", true, false, false, true, PrivateTiering);
    ASSERT_TRUE(waitForBackgroundPublishes(*LM.Lazy, 1, 5000));
    ASSERT_EQ(LM.Lazy->getBackgroundPublishCount(), 1u);
    ASSERT_EQ(LM.Lazy->getForegroundLoopGreedyCount(), 0u);
    for (uint32_t I = 0; I < 7; ++I)
      EXPECT_TRUE(stubIsTrampoline(*LM.Mod, I));
    ASSERT_GT(LM.Mod->getCodeEntry(5)->CodeSize, 2048u);
    ASSERT_LE(LM.Mod->getCodeEntry(5)->CodeSize, 4096u);
    const double Expected[] = {9, 6, 3, 9.5, 9, 9, 9, 9};
    const uint32_t Selected[] = {1, 1, 1, 1, 2, 2, 2, 2};
    for (uint32_t I = 0; I < 8; ++I) {
      std::vector<TypedValue> Results;
      ASSERT_TRUE(LM.RT->callWasmFunction(*LM.Inst, "entry",
                                          {std::to_string(I), "3"}, Results));
      ASSERT_EQ(Results.size(), 1u);
      EXPECT_DOUBLE_EQ(Results[0].Value.F64, Expected[I]);
      EXPECT_EQ(LM.Lazy->getForegroundLoopGreedyCount(), Selected[I]);
      EXPECT_TRUE(stubIsTrampoline(*LM.Mod, 6));
    }
    EXPECT_EQ(LM.Lazy->getBackgroundPublishCount(), 1u);
    const auto Compiles = LM.Lazy->getForegroundCompileCount();
    std::vector<TypedValue> Results;
    ASSERT_TRUE(
        LM.RT->callWasmFunction(*LM.Inst, "alias", {"0", "3"}, Results));
    EXPECT_DOUBLE_EQ(Results[0].Value.F64, 9);
    EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), Compiles);
    EXPECT_EQ(LM.Lazy->getForegroundLoopGreedyCount(), 2u);
  }
}

TEST(LazyJitGreedyOndemand, NumericNestKeepsExplicitFastEagerAndSerialChoices) {
  auto Bytes = loadWasmFile(NUMERIC_LOOP_WASM_PATH);
  for (unsigned Mode = 0; Mode < 3; ++Mode) {
    LoadedMod LM =
        loadModule(Bytes, "numeric_modes", Mode != 1, Mode == 0, Mode != 0);
    std::vector<TypedValue> Results;
    ASSERT_TRUE(
        LM.RT->callWasmFunction(*LM.Inst, "entry", {"0", "3"}, Results));
    ASSERT_EQ(Results.size(), 1u);
    EXPECT_DOUBLE_EQ(Results[0].Value.F64, 9);
    if (LM.Lazy)
      EXPECT_EQ(LM.Lazy->getForegroundLoopGreedyCount(), 0u);
  }
}

TEST(LazyJitGreedyOndemand, DeepWordNestsChooseGreedyOnFirstDemandOnly) {
  auto Bytes = loadWasmFile(WORD_LOOP_WASM_PATH);
  ASSERT_FALSE(Bytes.empty());
  LoadedMod LM = loadModule(Bytes, "words", true, false, false);
  ASSERT_TRUE(waitForBackgroundPublishes(*LM.Lazy, 1, 5000));
  ASSERT_EQ(LM.Lazy->getForegroundLoopGreedyCount(), 0u);
  for (uint32_t I = 0; I < 14; ++I)
    EXPECT_TRUE(stubIsTrampoline(*LM.Mod, I));
  ASSERT_GT(LM.Mod->getCodeEntry(9)->CodeSize, 2048u);
  const uint32_t Expected[] = {27, 27, 9, 27, 27, 27, 3, 27, 27, 27, 27, 81};
  const uint32_t Selected[] = {1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2};
  for (uint32_t I = 0; I < 12; ++I) {
    std::vector<TypedValue> Results;
    ASSERT_TRUE(LM.RT->callWasmFunction(*LM.Inst, "entry",
                                        {std::to_string(I), "3"}, Results));
    ASSERT_EQ(Results.size(), 1u);
    EXPECT_EQ(Results[0].Value.I32, Expected[I]);
    EXPECT_EQ(LM.Lazy->getForegroundLoopGreedyCount(), Selected[I]);
    EXPECT_TRUE(stubIsTrampoline(*LM.Mod, 8));
  }
  EXPECT_EQ(LM.Lazy->getBackgroundPublishCount(), 1u);
  const auto Compiles = LM.Lazy->getForegroundCompileCount();
  std::vector<TypedValue> Results;
  ASSERT_TRUE(LM.RT->callWasmFunction(*LM.Inst, "alias", {"0", "3"}, Results));
  ASSERT_EQ(Results.size(), 1u);
  EXPECT_EQ(Results[0].Value.I32, 27u);
  EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), Compiles);
}

TEST(LazyJitGreedyOndemand, DeepWordKeepsExplicitFastEagerAndSerialChoices) {
  auto Bytes = loadWasmFile(WORD_LOOP_WASM_PATH);
  for (unsigned Mode = 0; Mode < 3; ++Mode) {
    LoadedMod LM =
        loadModule(Bytes, "word_modes", Mode != 1, Mode == 0, Mode != 0);
    std::vector<TypedValue> Results;
    ASSERT_TRUE(
        LM.RT->callWasmFunction(*LM.Inst, "entry", {"0", "3"}, Results));
    ASSERT_EQ(Results.size(), 1u);
    EXPECT_EQ(Results[0].Value.I32, 27u);
    if (LM.Lazy)
      EXPECT_EQ(LM.Lazy->getForegroundLoopGreedyCount(), 0u);
  }
}

TEST(LazyJitGreedyOndemand, InitialGreedyPressureSkipsPrivateFastProfiling) {
  auto Bytes = loadWasmFile(NUMERIC_LOOP_WASM_PATH);
  LoadedMod LM = loadModule(Bytes, "pressure", true, false, false, true, true);
  ASSERT_TRUE(waitForBackgroundPublishes(*LM.Lazy, 1, 5000));
  for (uint32_t I = 0; I < 10; ++I) {
    std::vector<TypedValue> Results;
    ASSERT_TRUE(
        LM.RT->callWasmFunction(*LM.Inst, "entry", {"8", "3"}, Results));
    ASSERT_EQ(Results.size(), 1u);
    EXPECT_DOUBLE_EQ(Results[0].Value.F64, 390);
  }
  EXPECT_EQ(LM.Lazy->getForegroundLoopGreedyCount(), 1u);
  EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), 1u);
  const auto Stats = LM.Lazy->getPrivateTieringStats();
  EXPECT_EQ(Stats.AdmittedFunctions, 0u);
  EXPECT_EQ(Stats.ProfilingPublishes, 0u);
  EXPECT_EQ(Stats.GreedyPublishes, 0u);
}

TEST(LazyJitGreedyOndemand, InitialPolicySizeAndDisableGuards) {
  auto Bytes = loadWasmFile(WORD_LOOP_WASM_PATH);
  for (unsigned Guard = 0; Guard < 4; ++Guard) {
    RuntimeConfig Policy;
    Policy.DisableLazyAutoGreedy = Guard == 0;
    Policy.LazyAutoGreedyMaxModuleBytes =
        Guard == 1 ? Bytes.size() - 1 : Bytes.size();
    Policy.LazyAutoGreedyMaxFunctionBytes = Guard == 2 ? 1 : 2048;
    LoadedMod LM = loadModule(Bytes, "guarded_words", true, false, false, true,
                              false, &Policy);
    ASSERT_EQ(LM.Mod->getBinarySize(), Bytes.size());
    ASSERT_TRUE(waitForBackgroundPublishes(*LM.Lazy, 1, 5000));
    std::vector<TypedValue> Results;
    ASSERT_TRUE(
        LM.RT->callWasmFunction(*LM.Inst, "entry", {"0", "3"}, Results));
    ASSERT_EQ(Results.size(), 1u);
    EXPECT_EQ(Results[0].Value.I32, 27u);
    EXPECT_EQ(LM.Lazy->getForegroundLoopGreedyCount(), Guard == 3 ? 1u : 0u);
    EXPECT_EQ(LM.Lazy->getBackgroundPublishCount(), 1u);
  }
}

TEST(LazyJitGreedyOndemand, SelectsIntegerLocalsCarriedAcrossABackedge) {
  auto Bytes = loadWasmFile(CARRIED_LOOP_WASM_PATH);
  LoadedMod LM = loadModule(Bytes, "carried", true, false, false);
  ASSERT_TRUE(waitForBackgroundPublishes(*LM.Lazy, 1, 5000));
  ASSERT_TRUE(stubIsTrampoline(*LM.Mod, 0));

  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "entry", 13), 9);
  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "entry", 23), 77);
  EXPECT_EQ(LM.Lazy->getForegroundLoopGreedyCount(), 0u);

  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "entry", 3), 77);
  EXPECT_EQ(LM.Lazy->getForegroundLoopGreedyCount(), 1u);
  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "entry", 0), 6);
  EXPECT_EQ(LM.Lazy->getForegroundLoopGreedyCount(), 1u);
}

TEST(LazyJitGreedyOndemand, CarriedLocalsHonorAutoGreedyDisable) {
  auto Bytes = loadWasmFile(CARRIED_LOOP_WASM_PATH);
  RuntimeConfig Policy;
  Policy.DisableLazyAutoGreedy = true;
  LoadedMod LM = loadModule(Bytes, "carried_disabled", true, false, false, true,
                            false, &Policy);
  ASSERT_TRUE(waitForBackgroundPublishes(*LM.Lazy, 1, 5000));
  ASSERT_TRUE(stubIsTrampoline(*LM.Mod, 0));
  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "entry", 3), 77);
  EXPECT_EQ(LM.Lazy->getForegroundLoopGreedyCount(), 0u);
}

#if defined(__linux__) && !defined(ZEN_ENABLE_SGX)
static std::pair<uintptr_t, bool> findMemoryMapping(uintptr_t Address) {
  std::ifstream Maps("/proc/self/maps");
  std::string Line;
  while (std::getline(Maps, Line)) {
    uintptr_t Begin, End;
    char Access;
    if (std::sscanf(Line.c_str(), "%" SCNxPTR "-%" SCNxPTR " %c", &Begin, &End,
                    &Access) == 3 &&
        Begin <= Address && Address < End) {
      return {End, Access == 'r'};
    }
  }
  return {0, false};
}
#endif

TEST(WasmGuardedMemory, GrowthPreservesPrefixZeroesAndInstanceIsolation) {
  auto Bytes = loadWasmFile(BUCKET_GROW_WASM_PATH);
  auto RT = makeRuntime(false, false, true);
  ASSERT_NE(RT, nullptr);
  RT->setVmMaxMemoryPages(514);
  auto ModRet = RT->loadModule("bucket_growth", Bytes.data(), Bytes.size());
  ASSERT_TRUE(ModRet);
  auto *Mod = *ModRet;
  auto *Iso = RT->createManagedIsolation();
  ASSERT_NE(Iso, nullptr);
  auto ARet = Iso->createInstance(*Mod);
  auto BRet = Iso->createInstance(*Mod);
  ASSERT_TRUE(ARet);
  ASSERT_TRUE(BRet);
  auto *A = *ARet;
  auto *B = *BRet;
  if (A->getDefaultMemoryInst().Kind !=
      zen::runtime::WM_MEMORY_DATA_TYPE_SINGLE_MMAP)
    GTEST_SKIP() << "guarded mmap is unavailable on this platform";
#if defined(__linux__) && !defined(ZEN_ENABLE_SGX)
  const auto AAddress =
      reinterpret_cast<uintptr_t>(A->getDefaultMemoryInst().MemBase);
  const auto BAddress =
      reinterpret_cast<uintptr_t>(B->getDefaultMemoryInst().MemBase);
  const auto Distance =
      std::max(AAddress, BAddress) - std::min(AAddress, BAddress);
  EXPECT_GE(Distance, zen::runtime::WasmMemoryAllocatorMmapSize);
  for (auto Address : {AAddress, BAddress}) {
    EXPECT_TRUE(findMemoryMapping(Address).second);
    const auto Guard =
        findMemoryMapping(Address + zen::common::DefaultBytesNumPerPage);
    EXPECT_GE(Guard.first, Address + zen::runtime::WasmMemoryAllocatorMmapSize);
    EXPECT_FALSE(Guard.second);
  }
#endif
  auto Call = [&](Instance *Inst, const char *Name,
                  std::vector<std::string> Args) -> uint32_t {
    std::vector<TypedValue> Results;
    const bool OK = RT->callWasmFunction(*Inst, Name, Args, Results);
    EXPECT_TRUE(OK);
    if (!OK || Results.empty())
      return 0;
    return Results[0].Value.I32;
  };
  auto Write = [&](Instance *Inst, const char *Addr, const char *Value) {
    std::vector<TypedValue> Results;
    EXPECT_TRUE(RT->callWasmFunction(*Inst, "write", {Addr, Value}, Results));
  };
  auto *Base = A->getDefaultMemoryInst().MemBase;
  Write(A, "0", "123");
  EXPECT_EQ(Call(A, "grow", {"2"}), 1u);
  EXPECT_EQ(A->getDefaultMemoryInst().MemBase, Base);
  EXPECT_EQ(Call(A, "read", {"0"}), 123u);
  EXPECT_EQ(Call(B, "read", {"0"}), 42u);
  EXPECT_EQ(Call(A, "read", {"65535"}), 222u);
  EXPECT_EQ(Call(A, "scan", {"65536", "196608"}), 0u);
  Write(A, "65536", "91");
  Write(A, "196607", "92");
  EXPECT_EQ(Call(B, "grow", {"2"}), 1u);
  EXPECT_EQ(Call(B, "scan", {"65536", "196608"}), 0u);
  Write(B, "65536", "177");
  EXPECT_EQ(Call(A, "read", {"65536"}), 91u);
  EXPECT_EQ(Call(B, "read", {"65536"}), 177u);
  EXPECT_EQ(Call(A, "grow", {"0"}), 3u);
  EXPECT_EQ(Call(A, "grow", {"1"}), 3u);
  EXPECT_EQ(A->getDefaultMemoryInst().MemBase, Base);
  EXPECT_EQ(Call(A, "read", {"196607"}), 92u);
  EXPECT_EQ(Call(A, "scan", {"196608", "262144"}), 0u);
  EXPECT_EQ(Call(A, "grow", {"2000"}), UINT32_MAX);
  EXPECT_EQ(A->getDefaultMemoryInst().CurPages, 4u);
  EXPECT_EQ(Call(A, "read", {"65536"}), 91u);
  std::vector<TypedValue> Results;
  EXPECT_FALSE(RT->callWasmFunction(*A, "read", {"262144"}, Results));
  A->clearError();
  EXPECT_EQ(Call(A, "read", {"65535"}), 222u);

  // Growth crosses the previous image bucket limit without moving.
  ASSERT_EQ(Call(A, "grow", {"508"}), 4u);
  EXPECT_EQ(A->getDefaultMemoryInst().MemBase, Base);
  Write(A, "33554431", "19");
  ASSERT_EQ(Call(A, "grow", {"1"}), 512u);
  ASSERT_EQ(A->getDefaultMemoryInst().Kind,
            zen::runtime::WM_MEMORY_DATA_TYPE_SINGLE_MMAP);
  EXPECT_EQ(A->getDefaultMemoryInst().MemBase, Base);
  EXPECT_EQ(Call(A, "read", {"33554431"}), 19u);
  EXPECT_EQ(Call(A, "scan", {"33554432", "33619968"}), 0u);
  Write(A, "33619967", "23");
  EXPECT_EQ(Call(B, "read", {"65536"}), 177u);
  ASSERT_EQ(Call(A, "grow", {"1"}), 513u);
  EXPECT_EQ(A->getDefaultMemoryInst().MemBase, Base);
  EXPECT_EQ(Call(A, "read", {"33619967"}), 23u);
  EXPECT_EQ(Call(A, "scan", {"33619968", "33685504"}), 0u);
  EXPECT_EQ(Call(A, "grow", {"0"}), 514u);
  EXPECT_EQ(Call(A, "grow", {"1"}), UINT32_MAX);
  EXPECT_EQ(Call(A, "grow", {"4294967295"}), UINT32_MAX);
  EXPECT_EQ(A->getDefaultMemoryInst().CurPages, 514u);
  Results.clear();
  EXPECT_FALSE(RT->callWasmFunction(*A, "read", {"33685504"}, Results));
  A->clearError();
  EXPECT_EQ(Call(B, "read", {"0"}), 42u);
  EXPECT_EQ(Call(A, "read", {"65536"}), 91u);
}

#if defined(__linux__) && defined(ZEN_ENABLE_CPU_EXCEPTION) &&                 \
    !defined(ZEN_ENABLE_VIRTUAL_STACK)
TEST(WasmJITSignalMask, RestoresEntryMaskAfterLazyCompilerCallback) {
  auto Bytes = loadWasmFile(BUCKET_GROW_WASM_PATH);
  auto RT = makeRuntime(true, true, true);
  ASSERT_NE(RT, nullptr);
  auto Mod = RT->loadModule("signal_mask", Bytes.data(), Bytes.size());
  ASSERT_TRUE(Mod);
  ASSERT_EQ((*Mod)->getNumImportFunctions(), 0u);
  auto *Iso = RT->createManagedIsolation();
  ASSERT_NE(Iso, nullptr);
  auto Created = Iso->createInstance(**Mod);
  ASSERT_TRUE(Created);
  auto &Inst = **Created;

  sigset_t Signal;
  ASSERT_EQ(sigemptyset(&Signal), 0);
  ASSERT_EQ(sigaddset(&Signal, SIGUSR1), 0);
  sigset_t Original;
  ASSERT_EQ(pthread_sigmask(SIG_UNBLOCK, &Signal, &Original), 0);
  struct RestoreHostState {
    sigset_t Mask;
    std::shared_ptr<zen::utils::ILogger> Logger;
    ~RestoreHostState() {
      zen::setGlobalLogger(Logger);
      pthread_sigmask(SIG_SETMASK, &Mask, nullptr);
    }
  } Restore{Original, zen::utils::Logging::getInstance().getLogger()};

  class MaskChangingLogger final : public zen::utils::ILogger {
  public:
    explicit MaskChangingLogger(const sigset_t &Signal) : Signal(Signal) {}

    void debug(const std::string &, const char *, int, const char *) override {
      if (!Changed) {
        Changed = pthread_sigmask(SIG_BLOCK, &Signal, nullptr) == 0;
      }
    }
    void trace(const std::string &, const char *, int, const char *) override {}
    void info(const std::string &, const char *, int, const char *) override {}
    void warn(const std::string &, const char *, int, const char *) override {}
    void error(const std::string &, const char *, int, const char *) override {}
    void fatal(const std::string &, const char *, int, const char *) override {}

    bool Changed = false;

  private:
    sigset_t Signal;
  };

  auto Logger = std::make_shared<MaskChangingLogger>(Signal);
  zen::setGlobalLogger(Logger);
  std::vector<TypedValue> Results;
  ASSERT_FALSE(RT->callWasmFunction(Inst, "read", {"65536"}, Results));
  EXPECT_EQ(Inst.getError().getCode(),
            zen::common::getError(zen::common::ErrorCode::OutOfBoundsMemory)
                .getCode());
  ASSERT_TRUE(Logger->Changed);

  sigset_t Actual;
  ASSERT_EQ(pthread_sigmask(SIG_SETMASK, nullptr, &Actual), 0);
  EXPECT_EQ(sigismember(&Actual, SIGUSR1), 0);
}
#endif

TEST(WasmGuardedMemory, DisabledMappingSelectsSoftwareBoundsChecks) {
  auto Bytes = loadWasmFile(BUCKET_GROW_WASM_PATH);
  RuntimeConfig Config;
  Config.Mode = RunMode::MultipassMode;
  Config.DisableMultipassMultithread = true;
  Config.DisableWasmMemoryMap = true;
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Config.DisableWASI = true;
#endif
  auto RT = Runtime::newRuntime(Config);
  ASSERT_NE(RT, nullptr);
  auto Mod = RT->loadModule("heap_memory", Bytes.data(), Bytes.size());
  ASSERT_TRUE(Mod);
  EXPECT_TRUE((*Mod)->checkUseSoftLinearMemoryCheck());
  auto *Iso = RT->createManagedIsolation();
  ASSERT_NE(Iso, nullptr);
  auto Inst = Iso->createInstance(**Mod);
  ASSERT_TRUE(Inst);
  EXPECT_EQ((**Inst).getDefaultMemoryInst().Kind,
            zen::runtime::WM_MEMORY_DATA_TYPE_MALLOC);
  EXPECT_EQ(callI32(*RT, **Inst, "read", 0), 42);
  EXPECT_EQ(callI32(*RT, **Inst, "grow", 1), 1);
  EXPECT_EQ(callI32(*RT, **Inst, "read", 65536), 0);
}

TEST(WasmGuardedMemory, WorkersShareImageButNotWritablePages) {
  auto Bytes = loadWasmFile(BUCKET_GROW_WASM_PATH);
  auto RT = makeRuntime(false, false, true);
  ASSERT_NE(RT, nullptr);
  auto Loaded = RT->loadModule("shared_image", Bytes.data(), Bytes.size());
  ASSERT_TRUE(Loaded);
  auto *Mod = *Loaded;
  if (Mod->checkUseSoftLinearMemoryCheck())
    GTEST_SKIP() << "guarded mmap is unavailable on this platform";

  // Exercise concurrent first use after an explicit, quiescent cache release.
  Mod->releaseMemoryAllocatorCache();
  constexpr size_t Count = 4;
  zen::runtime::WasmMemoryAllocator *Allocators[Count] = {};
  zen::runtime::WasmMemoryData Pages[Count] = {};
  bool Filled[Count] = {};
  std::vector<std::thread> Workers;
  for (size_t I = 0; I < Count; ++I) {
    Workers.emplace_back([&, I] {
      Allocators[I] = Mod->getMemoryAllocator();
      Pages[I] = Allocators[I]->allocInitWasmMemory(
          zen::common::DefaultBytesNumPerPage, Filled[I]);
    });
  }
  for (auto &Worker : Workers) {
    Worker.join();
  }
  for (size_t I = 0; I < Count; ++I) {
    EXPECT_EQ(Allocators[I], Mod->getMemoryAllocator());
    ASSERT_NE(Pages[I].MemoryData, nullptr);
    // A host without an image backing store falls back to anonymous pages.
    EXPECT_EQ(Pages[I].MemoryData[0], Filled[I] ? 42 : 0);
    Pages[I].MemoryData[0] = static_cast<uint8_t>(I + 1);
  }
  for (size_t I = 0; I < Count; ++I) {
    EXPECT_EQ(Pages[I].MemoryData[0], I + 1);
    Allocators[I]->freeWasmMemory(Pages[I]);
  }
}

TEST(WasmGuardedMemory, ReleasedReservationsAndFreshImagesStayIndependent) {
  auto Bytes = loadWasmFile(BUCKET_GROW_WASM_PATH);
  auto RT = makeRuntime(false, false, true);
  ASSERT_NE(RT, nullptr);
  // This fixture grows a one-page image across the old 512-page boundary.
  RT->setVmMaxMemoryPages(513);
  auto ModRet = RT->loadModule("bucket_retirement", Bytes.data(), Bytes.size());
  ASSERT_TRUE(ModRet);
  auto *Mod = *ModRet;
  auto *Iso = RT->createManagedIsolation();
  ASSERT_NE(Iso, nullptr);
  auto Call = [&](Instance *Inst, const char *Name,
                  std::vector<std::string> Args) -> uint32_t {
    std::vector<TypedValue> Results;
    const bool OK = RT->callWasmFunction(*Inst, Name, Args, Results);
    EXPECT_TRUE(OK);
    if (!OK || Results.empty())
      return 0;
    return Results[0].Value.I32;
  };
  for (unsigned I = 0; I < 12; ++I) {
    auto Ret = Iso->createInstance(*Mod);
    ASSERT_TRUE(Ret);
    auto *Inst = *Ret;
    if (Inst->getDefaultMemoryInst().Kind !=
        zen::runtime::WM_MEMORY_DATA_TYPE_SINGLE_MMAP)
      GTEST_SKIP() << "guarded mmap is unavailable on this platform";
    EXPECT_EQ(Call(Inst, "read", {"0"}), 42u);
    EXPECT_EQ(Call(Inst, "read", {"65535"}), 222u);
    EXPECT_EQ(Call(Inst, "grow", {"1"}), 1u);
    EXPECT_EQ(Call(Inst, "scan", {"65536", "131072"}), 0u);
    std::vector<TypedValue> Results;
    ASSERT_TRUE(RT->callWasmFunction(*Inst, "write", {"0", "99"}, Results));
    EXPECT_EQ(Call(Inst, "read", {"0"}), 99u);
    ASSERT_TRUE(RT->callWasmFunction(*Inst, "write", {"65536", "99"}, Results));
#if defined(__linux__) && !defined(ZEN_ENABLE_SGX)
    const auto Address =
        reinterpret_cast<uintptr_t>(Inst->getDefaultMemoryInst().MemBase);
    constexpr size_t GuardOffset = 2 * zen::common::DefaultBytesNumPerPage;
    const auto Guard = findMemoryMapping(Address + GuardOffset);
    EXPECT_GE(Guard.first, Address + zen::runtime::WasmMemoryAllocatorMmapSize);
    EXPECT_FALSE(Guard.second);
#endif
    EXPECT_TRUE(Iso->deleteInstance(Inst));
#if defined(__linux__) && !defined(ZEN_ENABLE_SGX)
    EXPECT_EQ(findMemoryMapping(Address).first, 0u);
#endif
  }
  auto Ret = Iso->createInstance(*Mod);
  ASSERT_TRUE(Ret);
  auto *Inst = *Ret;
  auto *Base = Inst->getDefaultMemoryInst().MemBase;
  ASSERT_EQ(Call(Inst, "grow", {"512"}), 1u);
  EXPECT_EQ(Inst->getDefaultMemoryInst().Kind,
            zen::runtime::WM_MEMORY_DATA_TYPE_SINGLE_MMAP);
  EXPECT_EQ(Inst->getDefaultMemoryInst().MemBase, Base);
  EXPECT_EQ(Call(Inst, "read", {"0"}), 42u);
  EXPECT_EQ(Call(Inst, "read", {"65535"}), 222u);
  EXPECT_EQ(Call(Inst, "read", {"65536"}), 0u);
  EXPECT_EQ(Call(Inst, "read", {"33619967"}), 0u);
}

#if !defined(ZEN_ENABLE_DWASM) && defined(LAZY_WALK_SPEC_DIR) &&               \
    defined(ZEN_BUILD_TARGET_X86_64) && defined(ZEN_BUILD_PLATFORM_LINUX) &&   \
    !defined(ZEN_ENABLE_SGX) && !defined(ZEN_ENABLE_OCCLUM) &&                 \
    !defined(ZEN_ENABLE_LINUX_PERF) &&                                         \
    !defined(ZEN_ENABLE_MULTIPASS_JIT_LOGGING) &&                              \
    !defined(ZEN_ENABLE_DUMP_CALL_STACK) && !defined(ZEN_USE_LLVM_IR) &&       \
    defined(ZEN_ENABLE_CPU_EXCEPTION)
TEST(LazyJitGreedyOndemand, SerialWalkSpendsOnlyEarnedCredits) {
  struct Entry {
    bool Reused;
  };
  std::array<Entry, 8> Slots{};
  Slots.back().Reused = true;
  EXPECT_EQ(COMPILER::LoopProofPolicy::replacement(Slots), 6u);
  EXPECT_EQ(COMPILER::LoopProofPolicy::replacement(Slots), 7u);
  Slots.fill({true});
  EXPECT_EQ(COMPILER::LoopProofPolicy::replacement(Slots), 7u);
  for (const auto &Slot : Slots)
    EXPECT_FALSE(Slot.Reused);
}

TEST(LazyJitGreedyOndemand, SerialWalkFiltersOneOffExits) {
  COMPILER::WalkTemplateCache Cache;
  // Deliberately collide every discriminator. Only the exact match
  // callback may authorize a transfer into another helper's frame.
  auto Find = [&](unsigned Id) {
    return Cache.find(1, [=](unsigned Gate) { return Gate == Id; });
  };
  // Verify the old capacity boundary as well as every resize.
  for (unsigned I = 1; I <= 200; ++I) {
    EXPECT_EQ(Find(I), 0u);
    Cache.insert({1, I, I + 64, 0});
    if (I == 33 || I == 97 || I == 128 || I == 129)
      for (unsigned J = 1; J <= I; ++J)
        EXPECT_EQ(Find(J), J + 64);
  }
  for (unsigned Round = 0; Round < 3; ++Round)
    for (unsigned I = 1; I <= 200; ++I)
      EXPECT_EQ(Find(I), I + 64);
  // A scan larger than the history can lose trials, never the last
  // eight confirmed residents.
  for (unsigned I = 201; I <= 400; ++I)
    Cache.insert({1, I, I + 64, 0});
  EXPECT_EQ(Find(201), 0u);
  EXPECT_EQ(Find(200), 264u);
  EXPECT_EQ(Find(400), 464u);
}

TEST(LazyJitGreedyOndemand, SerialWalkPreservesWideTemplatePages) {
  COMPILER::WalkTemplateCache Cache;
  for (unsigned I = 1; I <= 8; ++I)
    Cache.insert({1, I, I, 0});
  // Same low page bits, different extensions. Include a folded tag
  // collision (0 and 129) and page numbers with zero low bits.
  Cache.insert({0, 0xffff, 0xffff, 0});
  Cache.insert({129, 0xfffe, 0xfffe, 0});
  Cache.insert({0, 0xfffff, 0x7ffff, 0});
  Cache.insert({0, 0x10000, 0x70000, 0});
  auto Find = [&](unsigned Prefix, unsigned Id) {
    return Cache.find(Prefix, [=](unsigned Gate) { return Gate == Id; });
  };
  EXPECT_EQ(Find(129, 0xfffe), 0xfffeu);
  EXPECT_EQ(Find(0, 0xfffff), 0x7ffffu);
  EXPECT_EQ(Find(0, 0x10000), 0x70000u);
  EXPECT_EQ(Find(0, 0xffff), 0xffffu);
}

TEST(LazyJitGreedyOndemand, SerialWalkPricesObservedWork) {
  if (!__builtin_cpu_supports("avx2"))
    GTEST_SKIP() << "mutable lookup requires AVX2";
  const auto Bytes =
      loadWasmFile(LAZY_WALK_SPEC_DIR "/lookup_region_repair.0.wasm");
  // All 256 requests start at node 100. Only queries 256 and
  // 256-Distance search for the deeper key. Keep the toggle masks zero.
  auto Check = [&](unsigned Depth, unsigned Distance, bool Promote) {
    auto LM = loadModule(Bytes, "walk_work", true, false, true);
    EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "lookup", 1), 0);
    auto *Base =
        reinterpret_cast<uint8_t *>(LM.Inst->getDefaultMemoryInst().MemBase);
    for (unsigned I = 1; I < Depth; ++I)
      Base[16 * (99 + I)] = 100 + I;
    Base[16 * (99 + Depth) + 4] = 1;
    for (unsigned I = 0; I < 256; ++I)
      Base[4096 + 8 * I] = 100;
    Base[4100] = 1;
    Base[4100 + 8 * (256 - Distance)] = 1;
    EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "lookup", 256),
              25600u + 2 * (Depth - 1));
    EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), 1u + Promote);
  };
  Check(3, 1, false);
  Check(8, 1, false);
  Check(9, 1, true);
  Check(64, 16, true);
  Check(64, 17, false);
}

TEST(LazyJitGreedyOndemand, SerialWalkCountsOnlyRemainingTrips) {
  if (!__builtin_cpu_supports("avx2"))
    GTEST_SKIP() << "mutable lookup requires AVX2";
  const auto Bytes =
      loadWasmFile(LAZY_WALK_SPEC_DIR "/lookup_region_repair.0.wasm");
  for (int Count : {127, 128, 129, 131, 132, 256}) {
    auto LM = loadModule(Bytes, "walk_resume", true, false, true);
    EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "lookup", 1), 0);
    std::vector<TypedValue> Results;
    ASSERT_TRUE(LM.RT->callWasmFunction(*LM.Inst, "init", {"200"}, Results));
    // Make the triggering edit toggle the link to node 200. Replaying
    // or skipping it changes the sum for queries 130..67 and 2..1.
    if (Count == 131 || Count == 132)
      reinterpret_cast<uint8_t *>(
          LM.Inst->getDefaultMemoryInst().MemBase)[6668] = 120;
    if (Count == 256)
      ASSERT_TRUE(
          LM.RT->callWasmFunction(*LM.Inst, "shallow_prefix", {}, Results));
    const auto Before = LM.Lazy->getForegroundCompileCount();
    // 132 triggers the transition on the edit at countdown 131. 256
    // includes two shallow hits whose contributions must survive it.
    EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "lookup", Count),
              Count == 256 ? 13002
                           : (Count == 131 || Count == 132 ? 13200 : 12800));
    EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), Before + (Count > 128));
  }
}

TEST(LazyJitGreedyOndemand, SerialWalkWaitsForDepth) {
  if (!__builtin_cpu_supports("avx2"))
    GTEST_SKIP() << "mutable lookup requires AVX2";
  const auto Bytes =
      loadWasmFile(LAZY_WALK_SPEC_DIR "/lookup_region_repair.0.wasm");
  ASSERT_FALSE(Bytes.empty());
  for (bool StartShort : {true, false}) {
    auto LM = loadModule(Bytes, StartShort ? "walk_short" : "walk_long", true,
                         false, true);
    // Leave the table zeroed. Every query matches the first node.
    auto Call = [&](int32_t Count) {
      EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "lookup", Count), 0);
    };
    if (StartShort) {
      Call(1);
      Call(126);
      ASSERT_EQ(LM.Lazy->getForegroundCompileCount(), 1u);
    }
    const auto *End = LM.Mod->getJITCodeMemPool().getMemEnd();
    Call(127);
    ASSERT_EQ(LM.Lazy->getForegroundCompileCount(), 1u);
    if (StartShort)
      EXPECT_EQ(LM.Mod->getJITCodeMemPool().getMemEnd(), End);
    Call(1);
    Call(127);
    Call(1023);
    ASSERT_EQ(LM.Lazy->getForegroundCompileCount(), 1u);
    if (StartShort)
      EXPECT_EQ(LM.Mod->getJITCodeMemPool().getMemEnd(), End);
    if (StartShort) {
      auto *Stub = const_cast<uint8_t *>(LM.Mod->getCodeEntry(2)->JITCodePtr);
      EXPECT_NE(LM.Lazy->compileFunctionOnRequest(Stub, 8192), nullptr);
    }
    Call(1024);
    Call(8192);
    EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), 1u);
    if (StartShort)
      EXPECT_EQ(LM.Mod->getJITCodeMemPool().getMemEnd(), End);
  }
}

TEST(LazyJitGreedyOndemand, SerialWalkPromotedRegionObservesLinkEdits) {
  const auto Bytes =
      loadWasmFile(LAZY_WALK_SPEC_DIR "/lookup_region_repair.0.wasm");
  auto LM = loadModule(Bytes, "walk_edits", true, false, true);
  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "lookup", 1), 0);
  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "lookup", 127), 0);

  // The second medium request must see node 200 for exactly 64 queries.
  // Reinitializing the same instance must also expose a newly invalid link.
  std::vector<TypedValue> Results;
  ASSERT_TRUE(LM.RT->callWasmFunction(*LM.Inst, "init", {"200"}, Results));
  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "lookup", 256), 12800);
  // Queries 256 and 255 now stop at node 101. Query 254 must
  // continue from node 102, without skipping the later guest writes.
  ASSERT_TRUE(LM.RT->callWasmFunction(*LM.Inst, "init", {"200"}, Results));
  ASSERT_TRUE(LM.RT->callWasmFunction(*LM.Inst, "shallow_prefix", {}, Results));
  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "lookup", 256), 12800 + 2 * 101);
  ASSERT_TRUE(LM.RT->callWasmFunction(*LM.Inst, "init", {"4096"}, Results));
  EXPECT_FALSE(LM.RT->callWasmFunction(*LM.Inst, "lookup", {"256"}, Results));
  EXPECT_TRUE(LM.Inst->hasError());
}

TEST(LazyJitGreedyOndemand, SerialWalkRetriesUnpaidLinearSearches) {
  const auto Bytes =
      loadWasmFile(LAZY_WALK_SPEC_DIR "/../linear_probes/linear_probes.2.wasm");
  ASSERT_FALSE(Bytes.empty());
  for (auto *Name : {"array", "probe"}) {
    auto LM = loadModule(Bytes, Name, true, false, true);
    auto Call = [&](int Count, int Expected) {
      EXPECT_EQ(callI32(*LM.RT, *LM.Inst, Name, Count), Expected);
      // Check the high three control bits for arrays.
      return COMPILER::WalkFeedbackTestPeer::hint(*LM.Lazy) & 0xe0u;
    };
    if (std::strcmp(Name, "probe") == 0) {
      Call(128, 0);
      const auto State = COMPILER::WalkFeedbackTestPeer::hint(*LM.Lazy);
      Call(1, 0);
      EXPECT_EQ(COMPILER::WalkFeedbackTestPeer::hint(*LM.Lazy), State);
      std::vector<TypedValue> Results;
      ASSERT_TRUE(
          LM.RT->callWasmFunction(*LM.Inst, "init", {"832", "9"}, Results));
      for (unsigned I = 0; I < 8; ++I)
        Call(128, 9344);
      continue;
    }
    // All requests initially match the first word. Short calls do not
    // consume feedback. A deferred batch cannot extend its own debt.
    EXPECT_EQ(Call(128, 0), 0x80u);
    EXPECT_EQ(Call(1, 0), 0x80u);
    EXPECT_EQ(Call(128, 0), 0x40u);
    EXPECT_EQ(Call(128, 0), 0x20u);
    EXPECT_EQ(Call(128, 0), 0u);
    // A fresh full trial is now mandatory. A deep control can end
    // the next window early, with two samples still outstanding.
    EXPECT_EQ(Call(128, 0), 0x80u);
    std::vector<TypedValue> Results;
    ASSERT_TRUE(
        LM.RT->callWasmFunction(*LM.Inst, "init", {"832", "9"}, Results));
    // The first deferred search must observe the new table. Subsequent
    // requests can requalify using a newly measured interval.
    const int Expected = 131456;
    EXPECT_EQ(Call(128, Expected), 0u);
    EXPECT_EQ(Call(128, Expected), 0u);
  }
}

TEST(LazyJitGreedyOndemand, SerialWalkSchedulesProbeTrialsIndependently) {
  const auto Bytes =
      loadWasmFile(LAZY_WALK_SPEC_DIR "/../linear_probes/linear_probes.2.wasm");
  ASSERT_FALSE(Bytes.empty());
  const char *Name = "probe";
  auto LM = loadModule(Bytes, Name, true, false, true);
  auto *Mem = LM.Inst->getDefaultMemoryInst().MemBase;
  auto Store = [&](unsigned Offset, uint32_t Value) {
    std::memcpy(Mem + Offset, &Value, sizeof(Value));
  };
  for (unsigned I = 0; I < 60; ++I)
    Store(4 * I, 3);
  Store(240, 9);
  // The export selects the request by the low byte of the countdown.
  for (unsigned I = 0; I < 256; ++I)
    Store(2052 + 8 * I, 3);
  auto Hint = [&] { return COMPILER::WalkFeedbackTestPeer::hint(*LM.Lazy); };
  auto Call = [&](int Count, unsigned Deep = 0) {
    // Only the selected request finds 9 at byte offset 240.
    if (Deep)
      Store(2052 + 8 * ((Count + 1 - Deep) & 255), 9);
    EXPECT_EQ(callI32(*LM.RT, *LM.Inst, Name, Count),
              Count * 3 + (Deep ? 240 + 9 - 3 : 0));
    if (Deep)
      Store(2052 + 8 * ((Count + 1 - Deep) & 255), 3);
    return Hint();
  };

  // Low bits encode active (0), provisional (2) and unpaid (3).
  // The first full trial finds no reuse worth maintaining. Varying
  // lengths and first-query depth cannot change the control schedule.
  EXPECT_EQ(Call(128), 67u);
  EXPECT_EQ(Call(127, 1), 131u);
  EXPECT_EQ(Call(129, 2), 195u);
  // At wrap the first quadrant's odd phases are still controls.
  // Neither deep nor shallow controls can extend the retry interval.
  EXPECT_EQ(Call(256, 2), 7u);
  EXPECT_EQ(Call(64), 71u);
  EXPECT_EQ(Call(256), 135u);

  // Isolated costly lookups around the last sample earn no credit.
  EXPECT_EQ(Call(128, 126), 199u);
  EXPECT_EQ(Call(128, 125), 11u);

  // Over two periods vary the start of a productive run. Both a deep
  // control and a late change in depth can expose genuine reuse. Neither
  // can move the independent phase or keep credit after an unpaid batch.
  for (unsigned I = 0; I < 126; ++I) {
    const unsigned Counts[] = {64, 127, 128, 129, 255, 256};
    unsigned Count = Counts[I % 6];
    unsigned Phase = 1 + ((Hint() >> 2) + 15) % 63;
    // With only 64 requests, a control has no full sampling window.
    bool Scheduled = Phase < 16 && Phase % 2 == 0;
    bool Control = !Scheduled && (Hint() & 1);
    bool CanRenew = Count > 64 || !Control;
    bool Productive = I % 5 != 0;
    unsigned Prefix = I % 3;
    if (Productive)
      for (unsigned J = Prefix; J < Count; ++J)
        Store(2052 + 8 * ((Count - J) & 255), 9);
    int Expected = Productive ? Prefix * 3 + (Count - Prefix) * 249 : Count * 3;
    EXPECT_EQ(callI32(*LM.RT, *LM.Inst, Name, Count), Expected);
    unsigned State = !CanRenew || !Productive ? 3u : Control ? 2u : 0u;
    EXPECT_EQ(Hint(), (Phase << 2) | State) << I;
    if (Productive)
      for (unsigned J = Prefix; J < Count; ++J)
        Store(2052 + 8 * ((Count - J) & 255), 3);
  }
  // Fill the bank with a deep control and three distinct misses.
  // The last sampled key repeats a deep miss, then keeps paying to
  // the end. A full history must still leave the debt unchanged.
  EXPECT_EQ(Call(128), 75u);
  Store(2052 + 8 * 128, 100);
  for (unsigned I = 65; I <= 67; ++I)
    Store(2052 + 8 * I, 10 + I);
  for (unsigned I = 1; I <= 64; ++I)
    Store(2052 + 8 * I, 75);
  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, Name, 128), 60 * 3 + 68 * 244);
  EXPECT_EQ(Hint(), 139u);
  for (unsigned I = 1; I <= 128; ++I)
    Store(2052 + 8 * I, 3);
  // A compact recovery earns a provisional window. Reuse after
  // that window must not save the trial on a short batch with no
  // additional cold samples. A fourth-request renewal still qualifies.
  auto Hot = [&](unsigned Count, unsigned Prefix) {
    for (unsigned J = Prefix; J < Count; ++J)
      Store(2052 + 8 * (Count - J), 9);
    EXPECT_EQ(callI32(*LM.RT, *LM.Inst, Name, Count),
              int(Prefix * 3 + (Count - Prefix) * 249));
    for (unsigned J = Prefix; J < Count; ++J)
      Store(2052 + 8 * (Count - J), 3);
    return Hint() & 3u;
  };
  EXPECT_EQ(Hot(128, 1), 2u);
  EXPECT_EQ(Hot(64, 3), 3u);
  EXPECT_EQ(Hot(128, 1), 2u);
  EXPECT_EQ(Hot(64, 2), 0u);
  unsigned State = Hint();
  // A trap consumes an entry phase but cannot finish the trial.
  Store(2048 + 8 * 126, 65536);
  std::vector<TypedValue> Results;
  EXPECT_FALSE(LM.RT->callWasmFunction(*LM.Inst, Name, {"128"}, Results));
  EXPECT_TRUE(LM.Inst->hasError());
  EXPECT_EQ(Hint() >> 2, 1 + ((State >> 2) + 15) % 63);
}

TEST(LazyJitGreedyOndemand, SerialWalkPreservesMixedProbeExits) {
  const auto Bytes =
      loadWasmFile(LAZY_WALK_SPEC_DIR "/../linear_probes/linear_probes.2.wasm");
  ASSERT_FALSE(Bytes.empty());
  auto LM = loadModule(Bytes, "probe", true, false, true);
  auto *Mem = LM.Inst->getDefaultMemoryInst().MemBase;
  auto Store = [&](unsigned Offset, uint32_t Value) {
    std::memcpy(Mem + Offset, &Value, sizeof(Value));
  };

  // Finish a direct run, see an empty word and a real match, then
  // exercise both exits in the mixed path. The post-step stop at 256
  // returns the last loaded word, even though 256 itself is empty.
  for (unsigned I = 0; I < 64; ++I)
    Store(4 * I, 3);
  Store(32, 9);
  Store(40, 0);
  Store(1020, 7);
  for (unsigned Depth : {1u, 3u, 4u, 5u, 7u, 8u}) {
    int Expected = 0;
    unsigned Count = 128;
    auto Request = [&](unsigned Start, unsigned Key, int Result) {
      Store(2048 + 8 * Count, Start);
      Store(2052 + 8 * Count, Key);
      Expected += Result;
      --Count;
    };
    while (Count > 12)
      Request(0, 3, 3);
    Request(40, 9, 40);
    Request(32 - 4 * Depth, 9, 41);
    Request(32, 9, 41);
    Request(40, 0, 40);
    Request(40, 3, 40);
    Request(1020, 3, 3);
    Request(252, 9, 259);
    while (Count)
      Request(36, 9, 40);
    EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "probe", 128), Expected) << Depth;
  }
}

TEST(LazyJitGreedyOndemand, SerialWalkResamplesAfterShallowBatches) {
  const auto Bytes =
      loadWasmFile(LAZY_WALK_SPEC_DIR "/../linear_probes/linear_probes.2.wasm");
  ASSERT_FALSE(Bytes.empty());
  for (auto *Name : {"array", "probe"}) {
    auto LM = loadModule(Bytes, Name, true, false, true);
    auto *Mem = LM.Inst->getDefaultMemoryInst().MemBase;
    auto Store = [&](unsigned Offset, uint32_t Value) {
      std::memcpy(Mem + Offset, &Value, sizeof(Value));
    };
    for (unsigned I = 0; I < 64; ++I)
      Store(4 * I, 3);
    for (unsigned I = 1; I <= 128; ++I)
      Store(2052 + 8 * I, I == 128 ? 3 : 9);

    // The first query always finds 3 at zero. Move the first 9 between
    // batches, leaving the same starts and keys across every transition.
    unsigned Previous = 4;
    for (unsigned Batch = 0; Batch < 64; ++Batch) {
      const unsigned Offset = Batch % 16 < 12 ? 4 : 240;
      Store(Previous, 3);
      Store(Offset, 9);
      EXPECT_EQ(callI32(*LM.RT, *LM.Inst, Name, 128), 3 + 127 * (Offset + 9))
          << Name << " batch " << Batch;
      Previous = Offset;
    }

    // After another shallow phase the second query must still trap,
    // even if the first completed scan leads to a plain continuation.
    Store(4, 9);
    for (unsigned I = 0; I < 9; ++I)
      EXPECT_EQ(callI32(*LM.RT, *LM.Inst, Name, 128), 3 + 127 * 13);
    Store(2048 + 8 * 127, 65536);
    std::vector<TypedValue> Results;
    EXPECT_FALSE(LM.RT->callWasmFunction(*LM.Inst, Name, {"128"}, Results));
    EXPECT_TRUE(LM.Inst->hasError());
  }
}

TEST(LazyJitGreedyOndemand, SerialWalkPreservesArrayTailValues) {
  auto LM = loadModule(
      loadWasmFile(LAZY_WALK_SPEC_DIR "/../linear_probes/linear_probes.2.wasm"),
      "array_tail", true, false, true);
  auto *Mem = LM.Inst->getDefaultMemoryInst().MemBase;
  auto Store = [&](unsigned Offset, uint32_t Value) {
    std::memcpy(Mem + Offset, &Value, sizeof(Value));
  };
  for (unsigned I = 0; I < 256; ++I)
    Store(I * 4, I + 1);
  for (unsigned Words : {4u, 5u, 7u, 8u, 9u, 16u, 17u}) {
    // Distinct absent keys exhaust history. Cold scans must return the
    // final demanded word on exhaustion and the first match otherwise.
    int32_t Expected = 0;
    for (unsigned I = 1; I <= 128; ++I) {
      const unsigned Start = 1024 - Words * 4;
      const unsigned Key = I % 5 ? 1000 + I : 256 - (I % Words);
      Store(2048 + 8 * I, Start);
      Store(2052 + 8 * I, Key);
      Expected += Key > 256 ? 1024 + 256 : (Key - 1) * 4 + Key;
    }
    for (unsigned Repeat = 0; Repeat < 2; ++Repeat)
      EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "array", 128), Expected) << Words;
  }
}

TEST(LazyJitGreedyOndemand, SerialWalkRetriesExpiredTrials) {
  if (!__builtin_cpu_supports("avx2"))
    GTEST_SKIP() << "mutable lookup requires AVX2";
  const auto Bytes =
      loadWasmFile(LAZY_WALK_SPEC_DIR "/lookup_region_repair.1.wasm");
  auto LM = loadModule(Bytes, "walk_retry", true, false, true);
  auto Call = [&](int32_t Count) {
    EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "first", Count), 11);
    return COMPILER::WalkFeedbackTestPeer::hint(*LM.Lazy);
  };
  Call(1);
  // Index one walks three nodes. The following immediate hits cannot
  // repay the trial. The remaining 1009 requests are in class nine.
  ASSERT_EQ(Call(1025), 9u);
  auto *End = LM.Mod->getJITCodeMemPool().getMemEnd();
  EXPECT_EQ(Call(1), 9u);
  EXPECT_EQ(Call(1025), 8u);
  EXPECT_EQ(Call(1025), 7u);
  EXPECT_EQ(Call(1025), 9u);
  // A much larger batch need not wait for the old penalty to decay.
  EXPECT_EQ(Call(8193), 12u);

  // Replace the short path with deep misses. The same-size batch
  // eventually retries, renews on shortcuts and stays active. No proof
  // from these calls may hide the subsequent newly reachable key.
  auto *Mem = LM.Inst->getDefaultMemoryInst().MemBase;
  auto Store = [&](unsigned Offset, uint32_t Value) {
    std::memcpy(Mem + Offset, &Value, sizeof(Value));
  };
  for (unsigned I = 0; I < 16; ++I)
    Store(16 * I, I + 1);
  for (unsigned I = 0; I < 256; ++I)
    Store(4100 + 8 * I, 1);
  EXPECT_EQ(Call(8193), 11u);
  EXPECT_EQ(Call(8193), 10u);
  EXPECT_EQ(Call(8193), 0x80u);
  EXPECT_EQ(Call(8193), 0x80u);
  Store(16 * 16 + 4, 1);
  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "first", 1025), 11 + 16 * 1025);
  // The first loss consumed the credit. A second loss must back off.
  EXPECT_EQ(COMPILER::WalkFeedbackTestPeer::hint(*LM.Lazy), 0u);
  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "first", 1025), 11 + 16 * 1025);
  EXPECT_EQ(COMPILER::WalkFeedbackTestPeer::hint(*LM.Lazy), 9u);
  EXPECT_EQ(LM.Mod->getJITCodeMemPool().getMemEnd(), End);
}

TEST(LazyJitGreedyOndemand, SerialWalkForgetsPressureAfterMigration) {
  if (!__builtin_cpu_supports("avx2"))
    GTEST_SKIP() << "mutable lookup requires AVX2";
  auto LM = loadModule(
      loadWasmFile(LAZY_WALK_SPEC_DIR "/lookup_region_repair.1.wasm"),
      "walk_pressure", true, false, true);
  auto *Mem = LM.Inst->getDefaultMemoryInst().MemBase;
  auto Store = [&](unsigned Offset, uint32_t Value) {
    std::memcpy(Mem + Offset, &Value, sizeof(Value));
  };
  auto Call = [&](int32_t Count) {
    EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "first", Count), 11);
    return COMPILER::WalkFeedbackTestPeer::hint(*LM.Lazy);
  };
  Call(1);
  // Twelve disjoint paths with sixteen nodes each. All edits target
  // node zero, outside these paths. A miss must return zero throughout.
  for (unsigned I = 1; I <= 192; ++I)
    Store(16 * I, I % 16 == 0 ? 0 : I + 1);
  for (unsigned I = 0; I < 256; ++I) {
    Store(4096 + 8 * I, 1 + 16 * (I % 12));
    Store(4100 + 8 * I, 1);
  }
  EXPECT_EQ(Call(2048), 0x83u);
  for (unsigned I = 0; I < 256; ++I)
    Store(4096 + 8 * I, 1);
  for (auto Hint : {0x82u, 0x81u, 0x80u, 0x80u})
    EXPECT_EQ(Call(2048), Hint);

  // A profitable contraction to two tags is evidence for sharing.
  // A bounded extension must eventually try direct tags again.
  for (unsigned I = 0; I < 256; ++I)
    Store(4096 + 8 * I, 1 + 16 * (I % 12));
  ASSERT_EQ(Call(2048), 0x83u);
  for (unsigned I = 0; I < 256; ++I)
    Store(4096 + 8 * I, 1 + 16 * (I % 2));
  for (unsigned Hint = 0x8f; Hint >= 0x84; --Hint)
    EXPECT_EQ(Call(2048), Hint);
  EXPECT_EQ(Call(2048), 0x80u);
}

TEST(LazyJitGreedyOndemand, SerialWalkSharesOnlyEquivalentEntries) {
  if (!__builtin_cpu_supports("avx2"))
    GTEST_SKIP() << "mutable lookup requires AVX2";
  const auto Bytes =
      loadWasmFile(LAZY_WALK_SPEC_DIR "/lookup_region_repair.1.wasm");
  ASSERT_FALSE(Bytes.empty());
  auto LM = loadModule(Bytes, "walk_templates", true, false, true);
  auto Call = [&](const char *Name, int32_t Count) {
    return callI32(*LM.RT, *LM.Inst, Name, Count);
  };
  EXPECT_EQ(Call("first", 1), 11);
  EXPECT_EQ(Call("same", 1), 11);
  EXPECT_EQ(Call("other", 1), 17);
  EXPECT_EQ(Call("first", 1024), 11);
  auto &Pool = LM.Mod->getJITCodeMemPool();
  const auto *End = Pool.getMemEnd();
  // The intervening exit needs its own page. It must neither alias
  // the first template nor evict it before the next matching helper.
  EXPECT_EQ(Call("other", 1024), 17);
  EXPECT_EQ(Pool.getMemEnd() - End, zen::common::CodeMemPool::PageSize);
  End = Pool.getMemEnd();
  EXPECT_EQ(Call("same", 1024), 11);
  EXPECT_EQ(Pool.getMemEnd(), End);
  EXPECT_EQ(resolvedJitBody(LM.Mod->getCodeEntry(0)->JITCodePtr),
            resolvedJitBody(LM.Mod->getCodeEntry(1)->JITCodePtr));
  EXPECT_EQ(Call("same", 1), 11);
}

TEST(LazyJitGreedyOndemand, SerialWalkSharesDemandButNotGuestState) {
  if (!__builtin_cpu_supports("avx2"))
    GTEST_SKIP() << "mutable lookup requires AVX2";
  const auto Bytes =
      loadWasmFile(LAZY_WALK_SPEC_DIR "/lookup_region_repair.0.wasm");
  auto LM = loadModule(Bytes, "walk_instances", true, false, true);
  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "lookup", 1), 0);
  auto *Iso = LM.RT->createManagedIsolation();
  ASSERT_NE(Iso, nullptr);
  std::vector<Instance *> Instances;
  for (unsigned I = 0; I < 8; ++I) {
    auto Inst = Iso->createInstance(*LM.Mod);
    ASSERT_TRUE(Inst);
    std::vector<TypedValue> Results;
    ASSERT_TRUE(LM.RT->callWasmFunction(**Inst, "init", {"200"}, Results));
    Instances.push_back(*Inst);
  }
  const auto Before = LM.Lazy->getForegroundCompileCount();
  std::atomic<bool> Start{false};
  std::vector<std::thread> Workers;
  for (auto *Inst : Instances) {
    Workers.emplace_back([&, Inst] {
      while (!Start.load(std::memory_order_acquire))
        std::this_thread::yield();
      for (unsigned I = 0; I < 3; ++I)
        EXPECT_EQ(callI32(*LM.RT, *Inst, "lookup", 256), 12800);
    });
  }
  Start.store(true, std::memory_order_release);
  for (auto &Worker : Workers)
    Worker.join();
  EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), Before + 1);
  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "lookup", 256), 0);
}

TEST(LazyJitGreedyOndemand, SerialWalkCoalescesRacingResolverEntries) {
  const auto Bytes =
      loadWasmFile(LAZY_WALK_SPEC_DIR "/lookup_region_repair.0.wasm");
  auto LM = loadModule(Bytes, "walk_race", true, false, true);
  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "lookup", 1), 0);
  std::vector<TypedValue> Results;
  ASSERT_TRUE(LM.RT->callWasmFunction(*LM.Inst, "init", {"200"}, Results));
  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "lookup", 1), 0);
  auto *Stub = const_cast<uint8_t *>(LM.Mod->getCodeEntry(2)->JITCodePtr);
  auto Before = LM.Lazy->getForegroundCompileCount();
  std::vector<uint8_t *> Resolved(8);
  std::vector<std::thread> Workers;
  for (size_t I = 0; I < Resolved.size(); ++I)
    Workers.emplace_back([&, I] {
      Resolved[I] = LM.Lazy->compileFunctionOnRequest(Stub, 2048);
    });
  for (auto &Worker : Workers)
    Worker.join();
  for (auto *Ptr : Resolved)
    EXPECT_EQ(Ptr, resolvedJitBody(Stub));
  if (__builtin_cpu_supports("avx2"))
    EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), Before + 1);
  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "lookup", 256), 12800);
}
#endif

#if defined(ZEN_ENABLE_SINGLEPASS_JIT) && defined(ZEN_BUILD_TARGET_X86_64) &&  \
    defined(ZEN_BUILD_PLATFORM_LINUX) && !defined(ZEN_ENABLE_SGX) &&           \
    !defined(ZEN_ENABLE_LINUX_PERF) &&                                         \
    !defined(ZEN_ENABLE_MULTIPASS_JIT_LOGGING) &&                              \
    !defined(ZEN_ENABLE_SINGLEPASS_JIT_LOGGING) &&                             \
    !defined(ZEN_ENABLE_DUMP_CALL_STACK)
#ifndef ZEN_ENABLE_DWASM
TEST(LazyJitGreedyOndemand, CompactNestedLoopReactorCompilesOnceOnDemand) {
  const auto Bytes =
      loadWasmFile(LAZY_LOOP_SPEC_DIR "/lazy_loop_reactor.0.wasm");
  auto LM = loadModule(Bytes, "compact", true, false, false);
  ASSERT_TRUE(LM.Lazy->hasBackgroundCompilePool());
  EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), 0u);
  EXPECT_TRUE(stubIsTrampoline(*LM.Mod, 2));
  for (uint32_t X = 0; X < 256; ++X) {
    uint32_t Expected = X;
    for (unsigned I = 0; I < 3; ++I)
      Expected = (Expected << 1) ^ ((Expected & 4) ? 7 : 0);
    EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "mix", X), Expected);
  }
  EXPECT_TRUE(stubIsTrampoline(*LM.Mod, 0));
  EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), 2u);
  EXPECT_EQ(LM.Lazy->getBackgroundCompileCount(), 0u);
  // A callback that raced publication must reuse the resolved body.
  auto *Stub = const_cast<uint8_t *>(LM.Mod->getCodeEntry(2)->JITCodePtr);
  EXPECT_NE(LM.Lazy->compileFunctionOnRequest(Stub), nullptr);
  EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), 2u);
}

TEST(LazyJitGreedyOndemand, CompactReactorHonorsPolicyOverrides) {
  const auto Bytes =
      loadWasmFile(LAZY_LOOP_SPEC_DIR "/lazy_loop_reactor.0.wasm");
  auto Prewarms = [&](const RuntimeConfig &Cfg, bool Fast, bool Private) {
    auto LM =
        loadModule(Bytes, "guard", true, Fast, false, false, Private, &Cfg);
    return waitForBackgroundPublishes(*LM.Lazy, 1, 5000);
  };
  RuntimeConfig Config;
  EXPECT_TRUE(Prewarms(Config, true, false));
  EXPECT_TRUE(Prewarms(Config, false, true));
  Config.DisableLazyAutoGreedy = true;
  EXPECT_TRUE(Prewarms(Config, false, false));
  Config.DisableLazyAutoGreedy = false;
  Config.LazyAutoGreedyBudgetMs = 1;
  EXPECT_TRUE(Prewarms(Config, false, false));
  Config.LazyAutoGreedyBudgetMs = 0;
  Config.LazyAutoGreedyMaxFunctionBytes = 1;
  EXPECT_TRUE(Prewarms(Config, false, false));
  Config.LazyAutoGreedyMaxFunctionBytes = 0;
  Config.LazyAutoGreedyMaxModuleBytes = 1;
  EXPECT_TRUE(Prewarms(Config, false, false));

  auto Flat =
      loadModule(loadWasmFile(LAZY_LOOP_SPEC_DIR "/lazy_loop_reactor.1.wasm"),
                 "flat", true, false, false);
  EXPECT_TRUE(waitForBackgroundPublishes(*Flat.Lazy, 1, 5000));
}

TEST(LazyJitGreedyOndemand, MultiLoopHelperUsesTier0OnlyOnFirstDemand) {
  auto LM =
      loadModule(loadWasmFile(LAZY_LOOP_SPEC_DIR "/lazy_loop_reactor.3.wasm"),
                 "probe", true, false, false);
  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "mix", 1), 20);
  EXPECT_TRUE(stubIsTrampoline(*LM.Mod, 0));
  EXPECT_EQ(LM.Lazy->getForegroundTier0CompileCount(), 1u);
  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "mix", 2), 25);
  EXPECT_FALSE(stubIsTrampoline(*LM.Mod, 0));
  EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "mix", 3), 30);
  EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), 3u);
  EXPECT_EQ(LM.Lazy->getForegroundTier0CompileCount(), 1u);
  EXPECT_EQ(LM.Lazy->getBackgroundCompileCount(), 0u);
}
#endif

TEST(LazyJitGreedyOndemand,
     Tier0SinglepassCompilesColdPrivateHelpersAndPreservesInitialGreedy) {
  {
    auto Bytes = loadWasmFile(LAZY_ENTRY_SEEDS_WASM_PATH);
    ASSERT_FALSE(Bytes.empty());
    LoadedMod LM = loadModule(Bytes, "tier0_seeds", /*Lazy=*/true,
                              /*DisableGreedyRA=*/false, /*DisableMT=*/false,
                              /*Instantiate=*/false);
    ASSERT_TRUE(waitForBackgroundPublishes(*LM.Lazy, 2, 5000));
    Isolation *Iso = LM.RT->createManagedIsolation();
    ASSERT_NE(Iso, nullptr);
    auto InstRet = Iso->createInstance(*LM.Mod);
    ASSERT_TRUE(InstRet) << InstRet.getError().getFormattedMessage();
    LM.Inst = *InstRet;
    EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "entry", 7), 32);
    EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), 4u);
    EXPECT_EQ(LM.Lazy->getForegroundTier0CompileCount(), 4u);
    EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "entry_alias", 9), 38);
    EXPECT_EQ(LM.Lazy->getForegroundTier0CompileCount(), 4u);
  }
  {
    auto Bytes = loadWasmFile(NUMERIC_LOOP_WASM_PATH);
    ASSERT_FALSE(Bytes.empty());
    LoadedMod LM = loadModule(Bytes, "tier0_numeric", /*Lazy=*/true,
                              /*DisableGreedyRA=*/false, /*DisableMT=*/false);
    ASSERT_TRUE(waitForBackgroundPublishes(*LM.Lazy, 1, 5000));
    for (uint32_t I = 0; I < 8; ++I) {
      std::vector<TypedValue> Results;
      ASSERT_TRUE(LM.RT->callWasmFunction(*LM.Inst, "entry",
                                          {std::to_string(I), "3"}, Results));
      ASSERT_EQ(Results.size(), 1u);
    }
    EXPECT_EQ(LM.Lazy->getForegroundLoopGreedyCount(), 2u);
    EXPECT_GT(LM.Lazy->getForegroundTier0CompileCount(), 0u);
    EXPECT_EQ(LM.Lazy->getForegroundLoopGreedyCount() +
                  LM.Lazy->getForegroundTier0CompileCount(),
              LM.Lazy->getForegroundCompileCount());
  }
}

TEST(LazyJitGreedyOndemand, Tier0SinglepassWorksWithSoftwareBoundsChecks) {
  auto Bytes = loadWasmFile(BUCKET_GROW_WASM_PATH);
  ASSERT_FALSE(Bytes.empty());
  RuntimeConfig Cfg;
  Cfg.Mode = RunMode::MultipassMode;
  Cfg.EnableMultipassLazy = true;
  Cfg.DisableMultipassMultithread = false;
  Cfg.DisableWasmMemoryMap = true;
  Cfg.NumMultipassThreads = 2;
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Cfg.DisableWASI = true;
#endif
  auto RT = Runtime::newRuntime(Cfg);
  ASSERT_NE(RT, nullptr);
  auto ModRet = RT->loadModule("tier0_softmem", Bytes.data(), Bytes.size());
  ASSERT_TRUE(ModRet);
  auto *Mod = *ModRet;
  EXPECT_TRUE(Mod->checkUseSoftLinearMemoryCheck());
  auto *Iso = RT->createManagedIsolation();
  ASSERT_NE(Iso, nullptr);
  auto InstRet = Iso->createInstance(*Mod);
  ASSERT_TRUE(InstRet);
  auto *Inst = *InstRet;
  EXPECT_EQ(callI32(*RT, *Inst, "read", 0), 42);
  EXPECT_EQ(callI32(*RT, *Inst, "grow", 1), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "read", 65536), 0);
  std::vector<TypedValue> Results;
  EXPECT_FALSE(RT->callWasmFunction(*Inst, "read", {"131072"}, Results));
  Inst->clearError();
  EXPECT_EQ(callI32(*RT, *Inst, "read", 0), 42);
}

TEST(LazyJitGreedyOndemand,
     PrivateTieringUsesTier0ForColdHelpersAndPromotesHotLoops) {
  {
    auto Bytes = loadWasmFile(LAZY_ENTRY_SEEDS_WASM_PATH);
    ASSERT_FALSE(Bytes.empty());
    LoadedMod LM = loadModule(Bytes, "tier0_priv_seeds", /*Lazy=*/true,
                              /*DisableGreedyRA=*/false, /*DisableMT=*/false,
                              /*Instantiate=*/false, /*PrivateTiering=*/true);
    ASSERT_TRUE(waitForBackgroundPublishes(*LM.Lazy, 2, 5000));
    Isolation *Iso = LM.RT->createManagedIsolation();
    ASSERT_NE(Iso, nullptr);
    auto InstRet = Iso->createInstance(*LM.Mod);
    ASSERT_TRUE(InstRet) << InstRet.getError().getFormattedMessage();
    LM.Inst = *InstRet;
    EXPECT_EQ(callI32(*LM.RT, *LM.Inst, "entry", 7), 32);
    EXPECT_EQ(LM.Lazy->getForegroundCompileCount(), 4u);
    EXPECT_EQ(LM.Lazy->getForegroundTier0CompileCount(), 4u);
    EXPECT_EQ(LM.Lazy->getPrivateTieringStats().AdmittedFunctions, 0u);
  }
  {
    auto Bytes = loadWasmFile(PRIVATE_TIER_WASM_PATH);
    ASSERT_FALSE(Bytes.empty());
    auto ExpectedVal = [](uint32_t Count, uint32_t Trips) -> double {
      uint64_t X = 1, Sum = 0;
      for (uint32_t I = 0; I < Trips; ++I) {
        X = (X * 1664525 + 1013904223) & 1023;
        Sum += X;
      }
      return Count * (double(Sum + 36) + 11.25);
    };
    for (auto Policy : {zen::runtime::LazyPrivateTierPolicy::Calls,
                        zen::runtime::LazyPrivateTierPolicy::Loops,
                        zen::runtime::LazyPrivateTierPolicy::Budgeted}) {
      RuntimeConfig Cfg;
      Cfg.Mode = RunMode::MultipassMode;
#ifdef ZEN_ENABLE_BUILTIN_WASI
      Cfg.DisableWASI = true;
#endif
      Cfg.EnableMultipassLazy = true;
      Cfg.EnableLazyPrivateTiering = true;
      Cfg.LazyTierPolicy = Policy;
      Cfg.LazyTierCallThreshold = 4;
      Cfg.LazyTierLoopThreshold = 64;
      Cfg.LazyTierBudgetMs = 1000;
      Cfg.NumMultipassThreads = 2;
      auto RT = Runtime::newRuntime(Cfg);
      ASSERT_NE(RT, nullptr);
      auto ModRet =
          RT->loadModule("tier0_priv_hot", Bytes.data(), Bytes.size());
      ASSERT_TRUE(ModRet);
      auto *Mod = *ModRet;
      auto *Lazy = Mod->getLazyJITCompiler();
      ASSERT_NE(Lazy, nullptr);
      ASSERT_TRUE(waitForBackgroundPublishes(*Lazy, 2, 5000));
      auto *Iso = RT->createManagedIsolation();
      ASSERT_NE(Iso, nullptr);
      auto InstRet = Iso->createInstance(*Mod);
      ASSERT_TRUE(InstRet);
      auto *Inst = *InstRet;

      // Cold single invocation must compile $kernel with Tier-0 Singlepass and
      // must not admit background promotion yet.
      std::vector<TypedValue> Results;
      ASSERT_TRUE(RT->callWasmFunction(*Inst, "repeat", {"1", "8"}, Results));
      ASSERT_EQ(Results.size(), 1u);
      EXPECT_DOUBLE_EQ(Results[0].Value.F64, ExpectedVal(1, 8));
      EXPECT_EQ(Lazy->getForegroundTier0CompileCount(), 1u);
      EXPECT_EQ(Lazy->getForegroundCompileCount(), 1u);
      EXPECT_EQ(Lazy->getPrivateTieringStats().AdmittedFunctions, 0u);
      EXPECT_EQ(Lazy->getGreedyRACodePtr(0), nullptr);

      // Hot calls must trigger background GreedyRA promotion of $kernel.
      const uint32_t Count =
          Policy == zen::runtime::LazyPrivateTierPolicy::Budgeted ? 4096 : 128;
      for (unsigned I = 0; I < 1000; ++I) {
        Results.clear();
        ASSERT_TRUE(RT->callWasmFunction(
            *Inst, "repeat", {std::to_string(Count), "64"}, Results));
        ASSERT_EQ(Results.size(), 1u);
        EXPECT_DOUBLE_EQ(Results[0].Value.F64, ExpectedVal(Count, 64));
        if (Lazy->getPrivateTieringStats().GreedyPublishes) {
          break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
      }
      const auto S = Lazy->getPrivateTieringStats();
      EXPECT_EQ(S.AdmittedFunctions, 1u);
      EXPECT_EQ(S.GreedyPublishes, 1u);
      EXPECT_EQ(S.ProfilingPublishes,
                Policy == zen::runtime::LazyPrivateTierPolicy::Calls ? 0u : 1u);
      const uint8_t *GreedyPtr = Lazy->getGreedyRACodePtr(0);
      ASSERT_NE(GreedyPtr, nullptr);
      EXPECT_EQ(resolvedJitBody(Mod->getCodeEntry(0)->JITCodePtr), GreedyPtr);
      Results.clear();
      ASSERT_TRUE(RT->callWasmFunction(*Inst, "repeat", {"4", "64"}, Results));
      EXPECT_DOUBLE_EQ(Results[0].Value.F64, ExpectedVal(4, 64));
    }
  }
}

TEST(LazyJitGreedyOndemand, LoopOSRPromotesHotSingleCallLoopAndRespectsFlags) {
  auto Bytes = loadWasmFile(PRIVATE_TIER_WASM_PATH);
  ASSERT_FALSE(Bytes.empty());
  auto ExpectedVal = [](uint32_t Count, uint32_t Trips) -> double {
    uint64_t X = 1, Sum = 0;
    for (uint32_t I = 0; I < Trips; ++I) {
      X = (X * 1664525 + 1013904223) & 1023;
      Sum += X;
    }
    return Count * (double(Sum + 36) + 11.25);
  };

  // Disabled / zero-max / explicit FastRA must never queue OSR sites.
  for (unsigned Mode = 0; Mode < 3; ++Mode) {
    RuntimeConfig Cfg;
    Cfg.Mode = RunMode::MultipassMode;
#ifdef ZEN_ENABLE_BUILTIN_WASI
    Cfg.DisableWASI = true;
#endif
    Cfg.EnableMultipassLazy = true;
    Cfg.NumMultipassThreads = 2;
    Cfg.LazyLoopOSRThreshold = 32;
    Cfg.LazyLoopOSRCooldown = 16;
    if (Mode == 0) {
      Cfg.EnableLazyLoopOSR = false;
    } else if (Mode == 1) {
      Cfg.LazyLoopOSRMaxSites = 0;
    } else {
      Cfg.DisableMultipassGreedyRA = true;
    }
    auto RT = Runtime::newRuntime(Cfg);
    ASSERT_NE(RT, nullptr);
    auto ModRet = RT->loadModule("osr_disabled", Bytes.data(), Bytes.size());
    ASSERT_TRUE(ModRet);
    auto *Mod = *ModRet;
    auto *Lazy = Mod->getLazyJITCompiler();
    ASSERT_NE(Lazy, nullptr);
    ASSERT_TRUE(waitForBackgroundPublishes(*Lazy, 2, 5000));
    auto *Iso = RT->createManagedIsolation();
    ASSERT_NE(Iso, nullptr);
    auto InstRet = Iso->createInstance(*Mod);
    ASSERT_TRUE(InstRet);
    std::vector<TypedValue> Results;
    ASSERT_TRUE(
        RT->callWasmFunction(**InstRet, "repeat", {"1", "256"}, Results));
    ASSERT_EQ(Results.size(), 1u);
    EXPECT_DOUBLE_EQ(Results[0].Value.F64, ExpectedVal(1, 256));
    EXPECT_EQ(Lazy->getOSRStats().QueuedSites, 0u);
    EXPECT_EQ(Lazy->getOSRStats().CompiledSites, 0u);
  }

  // Active Loop OSR compiles hot private loop on background pool and enters it
  // seamlessly without private tiering enabled.
  {
    RuntimeConfig Cfg;
    Cfg.Mode = RunMode::MultipassMode;
#ifdef ZEN_ENABLE_BUILTIN_WASI
    Cfg.DisableWASI = true;
#endif
    Cfg.EnableMultipassLazy = true;
    Cfg.EnableLazyLoopOSR = true;
    Cfg.LazyLoopOSRThreshold = 64;
    Cfg.LazyLoopOSRCooldown = 32;
    Cfg.NumMultipassThreads = 2;
    auto RT = Runtime::newRuntime(Cfg);
    ASSERT_NE(RT, nullptr);
    auto ModRet = RT->loadModule("osr_active", Bytes.data(), Bytes.size());
    ASSERT_TRUE(ModRet);
    auto *Mod = *ModRet;
    auto *Lazy = Mod->getLazyJITCompiler();
    ASSERT_NE(Lazy, nullptr);
    ASSERT_TRUE(waitForBackgroundPublishes(*Lazy, 2, 5000));
    auto *Iso = RT->createManagedIsolation();
    ASSERT_NE(Iso, nullptr);
    auto InstRet = Iso->createInstance(*Mod);
    ASSERT_TRUE(InstRet);
    auto *Inst = *InstRet;

    for (unsigned I = 0; I < 1000; ++I) {
      std::vector<TypedValue> Results;
      ASSERT_TRUE(RT->callWasmFunction(*Inst, "repeat", {"1", "256"}, Results));
      ASSERT_EQ(Results.size(), 1u);
      EXPECT_DOUBLE_EQ(Results[0].Value.F64, ExpectedVal(1, 256));
      if (Lazy->getOSRCompiledCount() >= 1u) {
        break;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    const auto S = Lazy->getOSRStats();
    EXPECT_GE(S.QueuedSites, 1u);
    EXPECT_GE(S.CompiledSites, 1u);
    EXPECT_EQ(S.FailedSites, 0u);
    EXPECT_EQ(Lazy->getForegroundTier0CompileCount(), 1u);

    // Execute directly into OSR-ready loop and verify exact result.
    std::vector<TypedValue> Results;
    ASSERT_TRUE(RT->callWasmFunction(*Inst, "repeat", {"2", "1024"}, Results));
    ASSERT_EQ(Results.size(), 1u);
    EXPECT_DOUBLE_EQ(Results[0].Value.F64, ExpectedVal(2, 1024));
  }
}

TEST(LazyJitGreedyOndemand,
     LoopOSRCompilesCompactBrTableFSMWithoutDuplicateBGCompile) {
  auto AppendU32 = [](std::vector<uint8_t> &Out, uint32_t V) {
    do {
      uint8_t B = static_cast<uint8_t>(V & 0x7fu);
      V >>= 7;
      if (V != 0) {
        B |= 0x80u;
      }
      Out.push_back(B);
    } while (V != 0);
  };
  auto AppendSection = [&](std::vector<uint8_t> &Out, uint8_t Id,
                           const std::vector<uint8_t> &Payload) {
    Out.push_back(Id);
    AppendU32(Out, static_cast<uint32_t>(Payload.size()));
    Out.insert(Out.end(), Payload.begin(), Payload.end());
  };
  auto AppendStr = [&](std::vector<uint8_t> &Out, const char *S) {
    const uint32_t Len = static_cast<uint32_t>(std::strlen(S));
    AppendU32(Out, Len);
    Out.insert(Out.end(), S, S + Len);
  };

  // Functions:
  //   0: leaf_step(x: i32) -> i32  (x * 3 + 7)
  //   1: priv_callful(n: i32) -> i32 (compact 2-call loop -> OSR only)
  //   2: priv_callfree(n: i32) -> i32 (compact call-free loop -> OSR only)
  //   3: priv_fsm_bbs(n: i32) -> i32 (br_table FSM, >48 && <=96 BBs, <800
  //   stmts) 4: run_callful(n: i32) -> i32 5: run_callfree(n: i32) -> i32 6:
  //   run_fsm(n: i32) -> i32
  std::vector<uint8_t> Wasm = {0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};
  {
    std::vector<uint8_t> Sec = {1, 0x60, 1, 0x7f, 1, 0x7f};
    AppendSection(Wasm, 1, Sec);
  }
  {
    std::vector<uint8_t> Sec = {7, 0, 0, 0, 0, 0, 0, 0};
    AppendSection(Wasm, 3, Sec);
  }
  {
    std::vector<uint8_t> Sec;
    AppendU32(Sec, 3);
    AppendStr(Sec, "run_callful");
    Sec.insert(Sec.end(), {0x00, 0x04});
    AppendStr(Sec, "run_callfree");
    Sec.insert(Sec.end(), {0x00, 0x05});
    AppendStr(Sec, "run_fsm");
    Sec.insert(Sec.end(), {0x00, 0x06});
    AppendSection(Wasm, 7, Sec);
  }
  {
    std::vector<std::vector<uint8_t>> Bodies;
    // 0: leaf_step(x) -> x * 3 + 7
    Bodies.push_back(
        {0x00, 0x20, 0x00, 0x41, 0x03, 0x6c, 0x41, 0x07, 0x6a, 0x0b});
    // 1: priv_callful(n): i=0, acc=0; loop { acc = leaf_step(leaf_step(acc +
    // i)); i++; }
    Bodies.push_back({0x01, 0x02, 0x7f, 0x03, 0x40, 0x20, 0x02, 0x20,
                      0x01, 0x6a, 0x10, 0x00, 0x10, 0x00, 0x21, 0x02,
                      0x20, 0x01, 0x41, 0x01, 0x6a, 0x22, 0x01, 0x20,
                      0x00, 0x49, 0x0d, 0x00, 0x0b, 0x20, 0x02, 0x0b});
    // 2: priv_callfree(n): i=0, acc=0; loop { acc = acc * 3 + i; i++; }
    Bodies.push_back({0x01, 0x02, 0x7f, 0x03, 0x40, 0x20, 0x02, 0x41,
                      0x03, 0x6c, 0x20, 0x01, 0x6a, 0x21, 0x02, 0x20,
                      0x01, 0x41, 0x01, 0x6a, 0x22, 0x01, 0x20, 0x00,
                      0x49, 0x0d, 0x00, 0x0b, 0x20, 0x02, 0x0b});
    // 3: priv_fsm_bbs(n): 28 nested blocks + br_table -> >48 live BBs, <800
    // stmts (tests MaxOSRLiveBBs=96 unlocking br_table FSM loops).
    {
      constexpr uint32_t Cases = 28;
      std::vector<uint8_t> B = {0x01, 0x02, 0x7f}; // i=1, acc=2
      B.insert(B.end(), {0x03, 0x40});             // loop
      // Open Cases + 1 nested blocks (innermost holds br_table).
      for (uint32_t K = 0; K <= Cases; ++K) {
        B.insert(B.end(), {0x02, 0x40});
      }
      // Dispatch on (i & 31) across Cases targets + default.
      B.insert(B.end(), {0x20, 0x01, 0x41, 0x1f, 0x71, 0x0e});
      AppendU32(B, Cases);
      for (uint32_t K = 0; K <= Cases; ++K) {
        AppendU32(B, K);
      }
      B.push_back(0x0b); // end innermost block
      for (uint32_t K = 0; K < Cases; ++K) {
        B.insert(B.end(), {0x20, 0x02, 0x41});
        AppendU32(B, (K + 1) & 0x3fu);
        B.insert(B.end(), {0x6a, 0x21, 0x02}); // acc += (K + 1)
        B.insert(B.end(), {0x0c});
        AppendU32(B, Cases - 1 - K); // br out of remaining case blocks
        B.push_back(0x0b);
      }
      B.insert(B.end(), {0x20, 0x01, 0x41, 0x01, 0x6a, 0x22, 0x01, 0x20, 0x00,
                         0x49, 0x0d, 0x00, 0x0b, 0x20, 0x02, 0x0b});
      Bodies.push_back(std::move(B));
    }
    for (uint8_t Target : {1u, 2u, 3u}) {
      Bodies.push_back({0x00, 0x20, 0x00, 0x10, Target, 0x0b});
    }
    std::vector<uint8_t> Sec;
    AppendU32(Sec, static_cast<uint32_t>(Bodies.size()));
    for (const auto &B : Bodies) {
      AppendU32(Sec, static_cast<uint32_t>(B.size()));
      Sec.insert(Sec.end(), B.begin(), B.end());
    }
    AppendSection(Wasm, 10, Sec);
  }

  auto ExpectedCallful = [](int32_t N) {
    uint32_t Acc = 0;
    for (int32_t I = 0; I < N; ++I) {
      Acc = (Acc + static_cast<uint32_t>(I)) * 3u + 7u;
      Acc = Acc * 3u + 7u;
    }
    return static_cast<int32_t>(Acc);
  };
  auto ExpectedCallfree = [](int32_t N) {
    uint32_t Acc = 0;
    for (int32_t I = 0; I < N; ++I) {
      Acc = Acc * 3u + static_cast<uint32_t>(I);
    }
    return static_cast<int32_t>(Acc);
  };
  auto ExpectedFsm = [](int32_t N) {
    uint32_t Acc = 0;
    for (int32_t I = 0; I < N; ++I) {
      const uint32_t C = static_cast<uint32_t>(I) & 31u;
      if (C < 28u) {
        Acc += (C + 1u);
      }
    }
    return static_cast<int32_t>(Acc);
  };

  for (auto RefMode : {RunMode::InterpMode, RunMode::MultipassMode}) {
    RuntimeConfig RefCfg;
    RefCfg.Mode = RefMode;
#ifdef ZEN_ENABLE_BUILTIN_WASI
    RefCfg.DisableWASI = true;
#endif
    auto RefRT = Runtime::newRuntime(RefCfg);
    ASSERT_NE(RefRT, nullptr);
    auto RefMod = RefRT->loadModule("osr_fsm_ref", Wasm.data(), Wasm.size());
    ASSERT_TRUE(RefMod);
    auto *RefIso = RefRT->createManagedIsolation();
    ASSERT_NE(RefIso, nullptr);
    auto RefInst = RefIso->createInstance(**RefMod);
    ASSERT_TRUE(RefInst);
    EXPECT_EQ(callI32(*RefRT, **RefInst, "run_callful", 1024),
              ExpectedCallful(1024));
    EXPECT_EQ(callI32(*RefRT, **RefInst, "run_callfree", 1024),
              ExpectedCallfree(1024));
    EXPECT_EQ(callI32(*RefRT, **RefInst, "run_fsm", 1024), ExpectedFsm(1024));
  }

  RuntimeConfig Cfg;
  Cfg.Mode = RunMode::MultipassMode;
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Cfg.DisableWASI = true;
#endif
  Cfg.EnableMultipassLazy = true;
  Cfg.EnableLazyLoopOSR = true;
  Cfg.LazyLoopOSRThreshold = 64;
  Cfg.LazyLoopOSRCooldown = 32;
  Cfg.NumMultipassThreads = 2;
  auto RT = Runtime::newRuntime(Cfg);
  ASSERT_NE(RT, nullptr);
  auto ModRet = RT->loadModule("osr_fsm_lazy", Wasm.data(), Wasm.size());
  ASSERT_TRUE(ModRet);
  auto *Mod = *ModRet;
  auto *Lazy = Mod->getLazyJITCompiler();
  ASSERT_NE(Lazy, nullptr);
  ASSERT_TRUE(waitForBackgroundPublishes(*Lazy, 3, 5000));
  EXPECT_EQ(Lazy->getGreedyRACodePtr(1), nullptr);
  EXPECT_EQ(Lazy->getGreedyRACodePtr(2), nullptr);
  EXPECT_EQ(Lazy->getGreedyRACodePtr(3), nullptr);
  auto *Iso = RT->createManagedIsolation();
  ASSERT_NE(Iso, nullptr);
  auto InstRet = Iso->createInstance(*Mod);
  ASSERT_TRUE(InstRet);
  auto *Inst = *InstRet;

  for (unsigned I = 0; I < 1000; ++I) {
    EXPECT_EQ(callI32(*RT, *Inst, "run_callful", 256), ExpectedCallful(256));
    EXPECT_EQ(callI32(*RT, *Inst, "run_callfree", 256), ExpectedCallfree(256));
    EXPECT_EQ(callI32(*RT, *Inst, "run_fsm", 256), ExpectedFsm(256));
    if (Lazy->getOSRCompiledCount() >= 3u) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  const auto Stats = Lazy->getOSRStats();
  ASSERT_GE(Stats.CompiledSites, 3u);
  EXPECT_EQ(Stats.FailedSites, 0u);
  // Tier-0 can inline leaf_step, but the OSR continuation calls its stub.
  // Publication may finish just after the last run_callful above. Execute
  // that continuation once before measuring steady-state compilations.
  EXPECT_EQ(callI32(*RT, *Inst, "run_callful", 1024), ExpectedCallful(1024));
  const auto Tier0Before = Lazy->getForegroundTier0CompileCount();
  EXPECT_LE(Tier0Before, 4u); // Three private loops and at most one leaf.
  EXPECT_EQ(callI32(*RT, *Inst, "run_callful", 1024), ExpectedCallful(1024));
  EXPECT_EQ(callI32(*RT, *Inst, "run_callfree", 1024), ExpectedCallfree(1024));
  EXPECT_EQ(callI32(*RT, *Inst, "run_fsm", 1024), ExpectedFsm(1024));
  EXPECT_EQ(Lazy->getForegroundTier0CompileCount(), Tier0Before);
  EXPECT_EQ(Lazy->getOSRStats().QueuedSites, Stats.QueuedSites);

  // Only the three exports should have full-function background compiles.
  EXPECT_EQ(Lazy->getOSRStats().PromotedFunctions, 0u);
  EXPECT_EQ(Lazy->getBackgroundCompileCount(), 3u);
  EXPECT_EQ(Lazy->getBackgroundPublishCount(), 3u);
  EXPECT_EQ(Lazy->getGreedyRACodePtr(1), nullptr);
  EXPECT_EQ(Lazy->getGreedyRACodePtr(2), nullptr);
  EXPECT_EQ(Lazy->getGreedyRACodePtr(3), nullptr);
}

TEST(LazyJitGreedyOndemand,
     LoopOSRHandlesSoftwareBoundsChecksNestedLoopsAndTraps) {
  auto AppendU32 = [](std::vector<uint8_t> &Out, uint32_t V) {
    do {
      uint8_t B = static_cast<uint8_t>(V & 0x7fu);
      V >>= 7;
      if (V) {
        B |= 0x80u;
      }
      Out.push_back(B);
    } while (V);
  };
  auto AppendSection = [&](std::vector<uint8_t> &Out, uint8_t Id,
                           const std::vector<uint8_t> &Payload) {
    Out.push_back(Id);
    AppendU32(Out, static_cast<uint32_t>(Payload.size()));
    Out.insert(Out.end(), Payload.begin(), Payload.end());
  };
  auto AppendStr = [&](std::vector<uint8_t> &Out, const char *S) {
    const uint32_t Len = static_cast<uint32_t>(std::strlen(S));
    AppendU32(Out, Len);
    Out.insert(Out.end(), S, S + Len);
  };

  // Module with:
  //   type 0: (i32, i32) -> (i32)
  //   type 1: (i32) -> (i32)
  // Internal funcs:
  //   0: priv_nested(outer, inner) -> outer*inner (inner loop OSR)
  //   1: priv_mem_fill_sum(dst, n) -> stores bytes 1..n, sums them, traps OOB
  //   2: run_nested(outer, inner) -> call 0
  //   3: run_mem(dst, n) -> call 1
  std::vector<uint8_t> Wasm = {0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};
  {
    std::vector<uint8_t> Sec;
    AppendU32(Sec, 1);
    Sec.insert(Sec.end(), {0x60, 2, 0x7f, 0x7f, 1, 0x7f});
    AppendSection(Wasm, 1, Sec);
  }
  {
    std::vector<uint8_t> Sec = {4, 0, 0, 0, 0};
    AppendSection(Wasm, 3, Sec);
  }
  {
    std::vector<uint8_t> Sec = {1, 0x01, 1, 2};
    AppendSection(Wasm, 5, Sec);
  }
  {
    std::vector<uint8_t> Sec;
    AppendU32(Sec, 2);
    AppendStr(Sec, "run_nested");
    Sec.push_back(0x00);
    AppendU32(Sec, 2);
    AppendStr(Sec, "run_mem");
    Sec.push_back(0x00);
    AppendU32(Sec, 3);
    AppendSection(Wasm, 7, Sec);
  }
  {
    auto WrapBody = [&](const std::vector<uint8_t> &Body) {
      std::vector<uint8_t> Out;
      AppendU32(Out, static_cast<uint32_t>(Body.size()));
      Out.insert(Out.end(), Body.begin(), Body.end());
      return Out;
    };
    std::vector<uint8_t> Sec;
    AppendU32(Sec, 4);
    // func 0: priv_nested(outer=0, inner=1) -> acc
    // locals: 2=i, 3=j, 4=acc
    {
      std::vector<uint8_t> Body = {
          1,    3,    0x7f,                         // 3 x i32
          0x02, 0x40,                               // block $outer_done
          0x03, 0x40,                               // loop $outer
          0x20, 0x02, 0x20, 0x00, 0x4f, 0x0d, 0x01, // br_if 1 (i >=u outer)
          0x41, 0x00, 0x21, 0x03,                   // j = 0
          0x02, 0x40,                               // block $inner_done
          0x03, 0x40,                               // loop $inner
          0x20, 0x03, 0x20, 0x01, 0x4f, 0x0d, 0x01, // br_if 1 (j >=u inner)
          0x20, 0x04, 0x41, 0x01, 0x6a, 0x21, 0x04, // acc += 1
          0x20, 0x03, 0x41, 0x01, 0x6a, 0x21, 0x03, // j += 1
          0x0c, 0x00,                               // br $inner
          0x0b,                                     // end loop $inner
          0x0b,                                     // end block $inner_done
          0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02, // i += 1
          0x0c, 0x00,                               // br $outer
          0x0b,                                     // end loop $outer
          0x0b,                                     // end block $outer_done
          0x20, 0x04,                               // get acc
          0x0b                                      // end
      };
      auto B = WrapBody(Body);
      Sec.insert(Sec.end(), B.begin(), B.end());
    }
    // func 1: priv_mem_fill_sum(dst=0, n=1) -> sum
    // locals: 2=i, 3=sum
    {
      std::vector<uint8_t> Body = {
          1,    2,    0x7f,                         // 2 x i32
          0x02, 0x40,                               // block $done
          0x03, 0x40,                               // loop $L
          0x20, 0x02, 0x20, 0x01, 0x4f, 0x0d, 0x01, // br_if 1 (i >=u n)
          0x20, 0x00, 0x20, 0x02, 0x6a,             // dst + i
          0x41, 0x03,                               // val = 3
          0x3a, 0x00, 0x00,                         // i32.store8
          0x20, 0x03,                               // sum
          0x20, 0x00, 0x20, 0x02, 0x6a,             // dst + i
          0x2d, 0x00, 0x00,                         // i32.load8_u
          0x6a, 0x21, 0x03,                         // sum += loaded
          0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02, // i += 1
          0x0c, 0x00,                               // br $L
          0x0b,                                     // end loop
          0x0b,                                     // end block
          0x20, 0x03,                               // get sum
          0x0b                                      // end
      };
      auto B = WrapBody(Body);
      Sec.insert(Sec.end(), B.begin(), B.end());
    }
    // func 2: run_nested
    {
      std::vector<uint8_t> Body = {0, 0x20, 0x00, 0x20, 0x01, 0x10, 0x00, 0x0b};
      auto B = WrapBody(Body);
      Sec.insert(Sec.end(), B.begin(), B.end());
    }
    // func 3: run_mem
    {
      std::vector<uint8_t> Body = {0, 0x20, 0x00, 0x20, 0x01, 0x10, 0x01, 0x0b};
      auto B = WrapBody(Body);
      Sec.insert(Sec.end(), B.begin(), B.end());
    }
    AppendSection(Wasm, 10, Sec);
  }

  RuntimeConfig Cfg;
  Cfg.Mode = RunMode::MultipassMode;
  Cfg.EnableMultipassLazy = true;
  Cfg.DisableMultipassMultithread = false;
  Cfg.DisableWasmMemoryMap = true;
  Cfg.EnableLazyLoopOSR = true;
  Cfg.LazyLoopOSRThreshold = 32;
  Cfg.LazyLoopOSRCooldown = 16;
  Cfg.NumMultipassThreads = 2;
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Cfg.DisableWASI = true;
#endif
  auto RT = Runtime::newRuntime(Cfg);
  ASSERT_NE(RT, nullptr);
  auto ModRet = RT->loadModule("osr_softmem_nested", Wasm.data(), Wasm.size());
  ASSERT_TRUE(ModRet);
  auto *Mod = *ModRet;
  auto *Lazy = Mod->getLazyJITCompiler();
  ASSERT_NE(Lazy, nullptr);
  ASSERT_TRUE(waitForBackgroundPublishes(*Lazy, 2, 5000));
  auto *Iso = RT->createManagedIsolation();
  ASSERT_NE(Iso, nullptr);
  auto InstRet = Iso->createInstance(*Mod);
  ASSERT_TRUE(InstRet);
  auto *Inst = *InstRet;

  auto Call2 = [&](const char *Name, int32_t A, int32_t B) -> int32_t {
    Inst->setGas(1000000000ULL);
    std::vector<TypedValue> Res;
    EXPECT_TRUE(RT->callWasmFunction(
        *Inst, Name, {std::to_string(A), std::to_string(B)}, Res));
    EXPECT_EQ(Res.size(), 1u);
    return Res.empty() ? -1 : Res[0].Value.I32;
  };

  for (unsigned I = 0; I < 1000; ++I) {
    EXPECT_EQ(Call2("run_nested", 4, 100), 400);
    EXPECT_EQ(Call2("run_mem", 0, 100), 300);
    if (Lazy->getOSRCompiledCount() >= 2u) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  EXPECT_GE(Lazy->getOSRCompiledCount(), 2u);
  EXPECT_EQ(Call2("run_nested", 5, 200), 1000);
  EXPECT_EQ(Call2("run_mem", 128, 256), 768);

  // Trigger OOB inside OSR-compiled run_mem and verify clean recovery.
  Inst->setGas(1000000000ULL);
  std::vector<TypedValue> Results;
  EXPECT_FALSE(
      RT->callWasmFunction(*Inst, "run_mem", {"65500", "100"}, Results));
#ifdef ZEN_ENABLE_DWASM
  EXPECT_EQ(Inst->getError().getCode(),
            zen::common::ErrorCode::DWasmOutOfBoundsMemory);
#else
  EXPECT_EQ(Inst->getError().getCode(),
            zen::common::ErrorCode::OutOfBoundsMemory);
#endif
  Inst->clearError();
  EXPECT_EQ(Call2("run_mem", 0, 64), 192);
}

TEST(LazyJitGreedyOndemand, LoopOSRV2LargeMultiLoopAndFloatLoopLocals) {
  auto AppendU32 = [](std::vector<uint8_t> &Out, uint32_t V) {
    do {
      uint8_t B = static_cast<uint8_t>(V & 0x7fu);
      V >>= 7;
      if (V != 0) {
        B |= 0x80u;
      }
      Out.push_back(B);
    } while (V != 0);
  };
  auto AppendSection = [&](std::vector<uint8_t> &Out, uint8_t Id,
                           const std::vector<uint8_t> &Payload) {
    Out.push_back(Id);
    AppendU32(Out, static_cast<uint32_t>(Payload.size()));
    Out.insert(Out.end(), Payload.begin(), Payload.end());
  };
  auto AppendStr = [&](std::vector<uint8_t> &Out, const char *S) {
    const uint32_t Len = static_cast<uint32_t>(std::strlen(S));
    AppendU32(Out, Len);
    Out.insert(Out.end(), S, S + Len);
  };
  auto AppendF32 = [](std::vector<uint8_t> &Out, float V) {
    uint32_t Bits = 0;
    std::memcpy(&Bits, &V, sizeof(Bits));
    Out.push_back(0x43); // f32.const
    for (int I = 0; I < 4; ++I) {
      Out.push_back(static_cast<uint8_t>((Bits >> (I * 8)) & 0xffu));
    }
  };
  auto AppendF64 = [](std::vector<uint8_t> &Out, double V) {
    uint64_t Bits = 0;
    std::memcpy(&Bits, &V, sizeof(Bits));
    Out.push_back(0x44); // f64.const
    for (int I = 0; I < 8; ++I) {
      Out.push_back(static_cast<uint8_t>((Bits >> (I * 8)) & 0xffu));
    }
  };

  // Functions:
  //   0: priv_large(n: i32) -> i32  (> 4096B body via nop padding, hot loop)
  //   1: priv_multiloop(n: i32) -> i32 (10 loops, loop ordinal 9 is hot)
  //   2: priv_float_f64(n: i32) -> f64 (F64 loop locals pinned in XMM regs)
  //   3: priv_float_f32(n: i32) -> f32 (F32 loop locals pinned in XMM regs)
  //   4: run_large(n: i32) -> i32
  //   5: run_multiloop(n: i32) -> i32
  //   6: run_float_f64(n: i32) -> f64
  //   7: run_float_f32(n: i32) -> f32
  std::vector<uint8_t> Wasm = {0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};

  // Type section: (i32)->i32, (i32)->f64, (i32)->f32
  {
    std::vector<uint8_t> Sec;
    AppendU32(Sec, 3);
    Sec.insert(Sec.end(), {0x60, 0x01, 0x7f, 0x01, 0x7f}); // 0: (i32)->i32
    Sec.insert(Sec.end(), {0x60, 0x01, 0x7f, 0x01, 0x7c}); // 1: (i32)->f64
    Sec.insert(Sec.end(), {0x60, 0x01, 0x7f, 0x01, 0x7d}); // 2: (i32)->f32
    AppendSection(Wasm, 1, Sec);
  }
  // Function section
  {
    std::vector<uint8_t> Sec;
    AppendU32(Sec, 8);
    Sec.insert(Sec.end(), {0, 0, 1, 2, 0, 0, 1, 2});
    AppendSection(Wasm, 3, Sec);
  }
  // Export section
  {
    std::vector<uint8_t> Sec;
    AppendU32(Sec, 4);
    AppendStr(Sec, "run_large");
    Sec.insert(Sec.end(), {0x00, 0x04});
    AppendStr(Sec, "run_multiloop");
    Sec.insert(Sec.end(), {0x00, 0x05});
    AppendStr(Sec, "run_float_f64");
    Sec.insert(Sec.end(), {0x00, 0x06});
    AppendStr(Sec, "run_float_f32");
    Sec.insert(Sec.end(), {0x00, 0x07});
    AppendSection(Wasm, 7, Sec);
  }
  // Code section
  {
    std::vector<std::vector<uint8_t>> Bodies;

    // 0: priv_large(n) -> sum(0..n-1) with > 4600B nop padding
    {
      std::vector<uint8_t> B = {0x01, 0x02, 0x7f}; // 2 i32 locals: i=1, acc=2
      // nop padding before loop (> 4600 bytes)
      B.insert(B.end(), 4600, 0x01);
      // loop: acc += i; i += 1; br_if 0 (i < n)
      B.insert(B.end(), {0x03, 0x40, 0x20, 0x02, 0x20, 0x01, 0x6a, 0x21,
                         0x02, 0x20, 0x01, 0x41, 0x01, 0x6a, 0x22, 0x01,
                         0x20, 0x00, 0x49, 0x0d, 0x00, 0x0b});
      B.insert(B.end(), {0x20, 0x02, 0x0b});
      Bodies.push_back(std::move(B));
    }

    // 1: priv_multiloop(n) -> 9 cold loops + 1 hot loop (ordinal 9)
    {
      std::vector<uint8_t> B = {0x01, 0x02, 0x7f}; // i=1, acc=2
      for (int L = 0; L < 9; ++L) {
        // Single-iteration cold loop: acc += 1; br_if 0 (0)
        B.insert(B.end(), {0x03, 0x40, 0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02,
                           0x41, 0x00, 0x0d, 0x00, 0x0b});
      }
      // Hot loop (ordinal 9): i = 0; while (i < n) { acc += 2; i += 1; }
      B.insert(B.end(), {0x41, 0x00, 0x21, 0x01});
      B.insert(B.end(), {0x03, 0x40, 0x20, 0x02, 0x41, 0x02, 0x6a, 0x21,
                         0x02, 0x20, 0x01, 0x41, 0x01, 0x6a, 0x22, 0x01,
                         0x20, 0x00, 0x49, 0x0d, 0x00, 0x0b});
      B.insert(B.end(), {0x20, 0x02, 0x0b});
      Bodies.push_back(std::move(B));
    }

    // 2: priv_float_f64(n) -> f64 (locals: i=1 i32, acc=2 f64, step=3 f64)
    {
      std::vector<uint8_t> B = {0x02, 0x01, 0x7f, 0x02, 0x7c};
      AppendF64(B, 1.25);
      B.insert(B.end(), {0x21, 0x02}); // acc = 1.25
      AppendF64(B, 0.375);
      B.insert(B.end(), {0x21, 0x03}); // step = 0.375
      // loop: acc = acc + step; step = step * 1.0001; i += 1; br_if (i < n)
      B.insert(B.end(), {0x03, 0x40});
      B.insert(B.end(), {0x20, 0x02, 0x20, 0x03, 0xa0, 0x21, 0x02});
      B.insert(B.end(), {0x20, 0x03});
      AppendF64(B, 1.0001);
      B.insert(B.end(), {0xa2, 0x21, 0x03});
      B.insert(B.end(), {0x20, 0x01, 0x41, 0x01, 0x6a, 0x22, 0x01, 0x20, 0x00,
                         0x49, 0x0d, 0x00, 0x0b});
      B.insert(B.end(), {0x20, 0x02, 0x0b});
      Bodies.push_back(std::move(B));
    }

    // 3: priv_float_f32(n) -> f32 (locals: i=1 i32, acc=2 f32, step=3 f32)
    {
      std::vector<uint8_t> B = {0x02, 0x01, 0x7f, 0x02, 0x7d};
      AppendF32(B, 0.5f);
      B.insert(B.end(), {0x21, 0x02}); // acc = 0.5f
      AppendF32(B, 0.125f);
      B.insert(B.end(), {0x21, 0x03}); // step = 0.125f
      B.insert(B.end(), {0x03, 0x40});
      B.insert(B.end(), {0x20, 0x02, 0x20, 0x03, 0x92, 0x21, 0x02});
      B.insert(B.end(), {0x20, 0x03});
      AppendF32(B, 1.001f);
      B.insert(B.end(), {0x94, 0x21, 0x03});
      B.insert(B.end(), {0x20, 0x01, 0x41, 0x01, 0x6a, 0x22, 0x01, 0x20, 0x00,
                         0x49, 0x0d, 0x00, 0x0b});
      B.insert(B.end(), {0x20, 0x02, 0x0b});
      Bodies.push_back(std::move(B));
    }

    // 4..7: thin export wrappers
    for (uint8_t Target = 0; Target < 4; ++Target) {
      Bodies.push_back({0x00, 0x20, 0x00, 0x10, Target, 0x0b});
    }

    std::vector<uint8_t> Sec;
    AppendU32(Sec, static_cast<uint32_t>(Bodies.size()));
    for (const auto &B : Bodies) {
      AppendU32(Sec, static_cast<uint32_t>(B.size()));
      Sec.insert(Sec.end(), B.begin(), B.end());
    }
    AppendSection(Wasm, 10, Sec);
  }

  // Reference results from interpreter mode
  int32_t RefLarge = 0;
  int32_t RefMulti = 0;
  uint64_t RefF64Bits = 0;
  uint32_t RefF32Bits = 0;
  {
    RuntimeConfig InterpCfg;
    InterpCfg.Mode = RunMode::InterpMode;
#ifdef ZEN_ENABLE_BUILTIN_WASI
    InterpCfg.DisableWASI = true;
#endif
    auto RT = Runtime::newRuntime(InterpCfg);
    ASSERT_NE(RT, nullptr);
    auto ModRet = RT->loadModule("osr_v2_interp", Wasm.data(), Wasm.size());
    ASSERT_TRUE(ModRet);
    auto *Iso = RT->createManagedIsolation();
    ASSERT_NE(Iso, nullptr);
    auto InstRet = Iso->createInstance(**ModRet);
    ASSERT_TRUE(InstRet);
    auto *Inst = *InstRet;
    std::vector<TypedValue> Res;
    Inst->setGas(1000000000ULL);
    ASSERT_TRUE(RT->callWasmFunction(*Inst, "run_large", {"300"}, Res));
    RefLarge = Res[0].Value.I32;
    Res.clear();
    Inst->setGas(1000000000ULL);
    ASSERT_TRUE(RT->callWasmFunction(*Inst, "run_multiloop", {"300"}, Res));
    RefMulti = Res[0].Value.I32;
    Res.clear();
    Inst->setGas(1000000000ULL);
    ASSERT_TRUE(RT->callWasmFunction(*Inst, "run_float_f64", {"300"}, Res));
    std::memcpy(&RefF64Bits, &Res[0].Value.F64, sizeof(RefF64Bits));
    Res.clear();
    Inst->setGas(1000000000ULL);
    ASSERT_TRUE(RT->callWasmFunction(*Inst, "run_float_f32", {"300"}, Res));
    std::memcpy(&RefF32Bits, &Res[0].Value.F32, sizeof(RefF32Bits));
  }

  RuntimeConfig Cfg;
  Cfg.Mode = RunMode::MultipassMode;
  Cfg.EnableMultipassLazy = true;
  Cfg.DisableMultipassMultithread = false;
  Cfg.EnableLazyLoopOSR = true;
  Cfg.LazyLoopOSRThreshold = 32;
  Cfg.LazyLoopOSRCooldown = 16;
  Cfg.NumMultipassThreads = 2;
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Cfg.DisableWASI = true;
#endif
  auto RT = Runtime::newRuntime(Cfg);
  ASSERT_NE(RT, nullptr);
  auto ModRet = RT->loadModule("osr_v2_test", Wasm.data(), Wasm.size());
  ASSERT_TRUE(ModRet);
  auto *Mod = *ModRet;
  auto *Lazy = Mod->getLazyJITCompiler();
  ASSERT_NE(Lazy, nullptr);
  ASSERT_TRUE(waitForBackgroundPublishes(*Lazy, 4, 5000));
  auto *Iso = RT->createManagedIsolation();
  ASSERT_NE(Iso, nullptr);
  auto InstRet = Iso->createInstance(*Mod);
  ASSERT_TRUE(InstRet);
  auto *Inst = *InstRet;

  auto Call = [&](const char *Name, int32_t N) -> TypedValue {
    Inst->setGas(1000000000ULL);
    std::vector<TypedValue> Res;
    EXPECT_TRUE(RT->callWasmFunction(*Inst, Name, {std::to_string(N)}, Res));
    EXPECT_EQ(Res.size(), 1u);
    return Res.empty() ? TypedValue{} : Res[0];
  };

  for (unsigned Iter = 0; Iter < 1000; ++Iter) {
    EXPECT_EQ(Call("run_large", 300).Value.I32, RefLarge);
    EXPECT_EQ(Call("run_multiloop", 300).Value.I32, RefMulti);
    uint64_t F64Bits = 0;
    double F64Val = Call("run_float_f64", 300).Value.F64;
    std::memcpy(&F64Bits, &F64Val, sizeof(F64Bits));
    EXPECT_EQ(F64Bits, RefF64Bits);
    uint32_t F32Bits = 0;
    float F32Val = Call("run_float_f32", 300).Value.F32;
    std::memcpy(&F32Bits, &F32Val, sizeof(F32Bits));
    EXPECT_EQ(F32Bits, RefF32Bits);
    if (Lazy->getOSRCompiledCount() >= 4u) {
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  const auto Stats = Lazy->getOSRStats();
  EXPECT_GE(Stats.CompiledSites, 4u);
  EXPECT_EQ(Stats.FailedSites, 0u);
  EXPECT_EQ(Call("run_large", 300).Value.I32, RefLarge);
  EXPECT_EQ(Call("run_multiloop", 300).Value.I32, RefMulti);
  uint64_t F64Bits = 0;
  double F64Val = Call("run_float_f64", 300).Value.F64;
  std::memcpy(&F64Bits, &F64Val, sizeof(F64Bits));
  EXPECT_EQ(F64Bits, RefF64Bits);
  uint32_t F32Bits = 0;
  float F32Val = Call("run_float_f32", 300).Value.F32;
  std::memcpy(&F32Bits, &F32Val, sizeof(F32Bits));
  EXPECT_EQ(F32Bits, RefF32Bits);
}

namespace {
std::atomic<uint32_t> gDirectGateHits{0};
std::atomic<uint64_t> gDirectGateAlignRem{0};
uint64_t gDirectGateCookieVal = 0;

uint64_t directGateTarget(uint64_t A, uint64_t B, uint64_t C, uint64_t D,
                          uint64_t E, uint64_t F) {
  return A * 31u + B * 17u + C * 13u + D * 11u + E * 7u + F + 5u;
}

void directGateCallback(void *Cookie) noexcept {
  struct alignas(16) AlignedSlot {
    uint64_t V[2];
  };
  volatile AlignedSlot Slot{};
  gDirectGateAlignRem.store(reinterpret_cast<uintptr_t>(&Slot) & 15u,
                            std::memory_order_relaxed);
  gDirectGateCookieVal = *static_cast<uint64_t *>(Cookie);
  gDirectGateHits.fetch_add(1, std::memory_order_acq_rel);
}
} // namespace

TEST(LazyJitGreedyOndemand,
     OSREntryPromoteGatePreservesArgsAlignmentAndSingleShot) {
  zen::common::CodeMemPool Pool;
  COMPILER::JITStubBuilder Builder(Pool);
  std::atomic<uint64_t> Remaining{3};
  uint64_t Cookie = 0x5a5a1234deadbeefULL;
  gDirectGateHits.store(0, std::memory_order_relaxed);
  gDirectGateAlignRem.store(99, std::memory_order_relaxed);
  gDirectGateCookieVal = 0;

  uint8_t *Gate = Builder.compileOSREntryPromoteGate(
      reinterpret_cast<uint64_t *>(&Remaining),
      reinterpret_cast<uint8_t *>(&directGateTarget), &Cookie,
      &directGateCallback);
  ASSERT_NE(Gate, nullptr);
  using FnT =
      uint64_t (*)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
  auto Fn = reinterpret_cast<FnT>(Gate);

  EXPECT_EQ(Fn(10, 20, 30, 40, 50, 60),
            directGateTarget(10, 20, 30, 40, 50, 60));
  EXPECT_EQ(gDirectGateHits.load(std::memory_order_acquire), 0u);
  EXPECT_EQ(Fn(3, 4, 5, 6, 7, 8), directGateTarget(3, 4, 5, 6, 7, 8));
  EXPECT_EQ(gDirectGateHits.load(std::memory_order_acquire), 0u);
  // Exact 3rd call triggers callback once, preserves rdi/rsi/rdx/rcx/r8/r9,
  // and keeps the stack 16-byte aligned.
  EXPECT_EQ(Fn(100, 200, 300, 400, 500, 600),
            directGateTarget(100, 200, 300, 400, 500, 600));
  EXPECT_EQ(gDirectGateHits.load(std::memory_order_acquire), 1u);
  EXPECT_EQ(gDirectGateAlignRem.load(std::memory_order_acquire), 0u);
  EXPECT_EQ(gDirectGateCookieVal, Cookie);
  // Subsequent call after counter wraps must not re-fire callback.
  EXPECT_EQ(Fn(7, 8, 9, 10, 11, 12), directGateTarget(7, 8, 9, 10, 11, 12));
  EXPECT_EQ(gDirectGateHits.load(std::memory_order_acquire), 1u);

  // Concurrent stress: 8 threads x 64 calls against a single counter of 5.
  Remaining.store(5, std::memory_order_relaxed);
  gDirectGateHits.store(0, std::memory_order_relaxed);
  std::vector<std::thread> Threads;
  for (unsigned T = 0; T < 8; ++T) {
    Threads.emplace_back([Fn, T] {
      for (unsigned I = 0; I < 64; ++I) {
        EXPECT_EQ(Fn(T + 1, I + 3, T + 5, I + 7, T + 11, I + 13),
                  directGateTarget(T + 1, I + 3, T + 5, I + 7, T + 11, I + 13));
      }
    });
  }
  for (auto &Th : Threads) {
    Th.join();
  }
  EXPECT_EQ(gDirectGateHits.load(std::memory_order_acquire), 1u);
}

#ifndef ZEN_ENABLE_DWASM
TEST(LazyJitGreedyOndemand, NonemptyLoopCountsEntriesAndPreservesStack) {
  // private walk(n) leaves n ^ 17 below a countdown loop and adds its
  // final zero. Use a table to prevent inlining into the export.
  const uint8_t Input[] = {
      0x0,  0x61, 0x73, 0x6d, 0x1,  0x0,  0x0,  0x0,  0x1,  0x6,  0x1,  0x60,
      0x1,  0x7f, 0x1,  0x7f, 0x3,  0x3,  0x2,  0x0,  0x0,  0x4,  0x4,  0x1,
      0x70, 0x0,  0x1,  0x7,  0x7,  0x1,  0x3,  0x72, 0x75, 0x6e, 0x0,  0x1,
      0x9,  0x7,  0x1,  0x0,  0x41, 0x0,  0xb,  0x1,  0x0,  0xa,  0x22, 0x2,
      0x16, 0x0,  0x20, 0x0,  0x41, 0x11, 0x73, 0x3,  0x40, 0x20, 0x0,  0x41,
      0x1,  0x6b, 0x22, 0x0,  0xd,  0x0,  0xb,  0x20, 0x0,  0x6a, 0xb,  0x9,
      0x0,  0x20, 0x0,  0x41, 0x0,  0x11, 0x0,  0x0,  0xb};
  for (uint32_t Threshold : {0u, 8u}) {
    RuntimeConfig Cfg;
    Cfg.Mode = RunMode::MultipassMode;
#ifdef ZEN_ENABLE_BUILTIN_WASI
    Cfg.DisableWASI = true;
#endif
    Cfg.EnableMultipassLazy = true;
    Cfg.EnableLazyLoopOSR = true;
    Cfg.LazyLoopOSRThreshold = 32;
    Cfg.LazyLoopOSRPromoteThreshold = Threshold;
    Cfg.NumMultipassThreads = 2;
    auto RT = Runtime::newRuntime(Cfg);
    ASSERT_NE(RT, nullptr);
    auto ModRet = RT->loadModule("loop_entry", Input, sizeof(Input));
    ASSERT_TRUE(ModRet);
    auto *Mod = *ModRet;
    auto *Lazy = Mod->getLazyJITCompiler();
    ASSERT_NE(Lazy, nullptr);
    ASSERT_TRUE(waitForBackgroundPublishes(*Lazy, 1, 5000));
    auto *Iso = RT->createManagedIsolation();
    ASSERT_NE(Iso, nullptr);
    std::vector<Instance *> Instances;
    for (unsigned I = 0; I < 4; ++I) {
      auto Inst = Iso->createInstance(*Mod);
      ASSERT_TRUE(Inst);
      Instances.push_back(*Inst);
    }
    // Thousands of backedges must not count as new invocations.
    for (int N = 1000; N < 1007; ++N) {
      EXPECT_EQ(callI32(*RT, *Instances.front(), "run", N), N ^ 17);
    }
    ASSERT_EQ(Lazy->getOSRPromotedCount(), 0u);
    std::vector<std::thread> Threads;
    for (auto *Inst : Instances) {
      Threads.emplace_back([&, Inst] {
        for (int N = 32; N < 96; ++N)
          EXPECT_EQ(callI32(*RT, *Inst, "run", N), N ^ 17);
      });
    }
    for (auto &T : Threads)
      T.join();
    EXPECT_EQ(Lazy->getOSRStats().QueuedSites, 0u);
    EXPECT_EQ(Lazy->getOSRPromotedCount(), Threshold ? 1u : 0u);
    if (Threshold) {
      ASSERT_TRUE(waitForBackgroundPublishes(*Lazy, 2, 5000));
    }
    EXPECT_EQ(callI32(*RT, *Instances.front(), "run", 123), 123 ^ 17);
  }
}
#endif

TEST(LazyJitGreedyOndemand, LoopOSRPromotionSizeAndLoopCount) {
  RuntimeConfig Cfg;
  EXPECT_EQ(Cfg.osrPromotionReentries(768, 1), 4096u);
  EXPECT_FALSE(Cfg.osrPromotionReentries(769, 1));
#ifdef ZEN_ENABLE_DWASM
  EXPECT_FALSE(Cfg.osrPromotionReentries(769, 2));
  Cfg.LazyLoopOSRPromoteMaxFunctionBytes = 2048;
  EXPECT_EQ(Cfg.osrPromotionReentries(769, 1), 4096u);
#else
  EXPECT_EQ(Cfg.osrPromotionReentries(769, 2), 8192u);
  EXPECT_FALSE(Cfg.osrPromotionReentries(2048, 1));
#endif
  EXPECT_TRUE(Cfg.osrPromotionReentries(2048, 2));
  EXPECT_FALSE(Cfg.osrPromotionReentries(2049, 2));
  Cfg.LazyLoopOSRPromoteMaxFunctionBytes = 1024;
  EXPECT_FALSE(Cfg.osrPromotionReentries(1025, 2));
  Cfg.LazyLoopOSRPromoteMaxFunctionBytes = 0;
  EXPECT_FALSE(Cfg.osrPromotionReentries(1, 2));
  Cfg.LazyLoopOSRPromoteMaxFunctionBytes = 2048;
  Cfg.LazyLoopOSRPromoteThreshold = 0;
  EXPECT_FALSE(Cfg.osrPromotionReentries(1, 2));
  EXPECT_FALSE(Cfg.osrPromotionReentries(2048, 2));
  Cfg.LazyLoopOSRPromoteThreshold = UINT64_MAX;
  EXPECT_EQ(Cfg.osrPromotionReentries(2048, 2), UINT64_MAX);
}

TEST(LazyJitGreedyOndemand,
     LoopOSRReentryGateThresholdsDeduplicatesAndPropagatesTraps) {
  auto AppendU32 = [](std::vector<uint8_t> &Out, uint32_t V) {
    do {
      uint8_t B = static_cast<uint8_t>(V & 0x7fu);
      V >>= 7;
      if (V != 0) {
        B |= 0x80u;
      }
      Out.push_back(B);
    } while (V != 0);
  };
  auto AppendSection = [&](std::vector<uint8_t> &Out, uint8_t Id,
                           const std::vector<uint8_t> &Payload) {
    Out.push_back(Id);
    AppendU32(Out, static_cast<uint32_t>(Payload.size()));
    Out.insert(Out.end(), Payload.begin(), Payload.end());
  };
  auto AppendStr = [&](std::vector<uint8_t> &Out, const char *S) {
    const uint32_t Len = static_cast<uint32_t>(std::strlen(S));
    AppendU32(Out, Len);
    Out.insert(Out.end(), S, S + Len);
  };
  auto WrapBody = [&](const std::vector<uint8_t> &Body) {
    std::vector<uint8_t> Out;
    AppendU32(Out, static_cast<uint32_t>(Body.size()));
    Out.insert(Out.end(), Body.begin(), Body.end());
    return Out;
  };

  // Module 1:
  //   0: priv_twoloop(n) -> runs two sequential loops of length n
  //   1: run_twoloop(n) -> call 0
  std::vector<uint8_t> TwoLoopWasm = {0x00, 0x61, 0x73, 0x6d,
                                      0x01, 0x00, 0x00, 0x00};
  AppendSection(TwoLoopWasm, 1, {1, 0x60, 1, 0x7f, 1, 0x7f});
  AppendSection(TwoLoopWasm, 3, {2, 0, 0});
  {
    std::vector<uint8_t> Sec;
    AppendU32(Sec, 1);
    AppendStr(Sec, "run_twoloop");
    Sec.insert(Sec.end(), {0x00, 0x01});
    AppendSection(TwoLoopWasm, 7, Sec);
  }
  auto MakeLoops = [&, Header = TwoLoopWasm](size_t Padding) {
    auto Module = Header;
    std::vector<uint8_t> Sec;
    AppendU32(Sec, 2);
    std::vector<uint8_t> Body = {
        0x01, 0x02, 0x7f, 0x03, 0x40, 0x20, 0x02, 0x20, 0x01, 0x6a, 0x21, 0x02,
        0x20, 0x01, 0x41, 0x01, 0x6a, 0x22, 0x01, 0x20, 0x00, 0x49, 0x0d, 0x00,
        0x0b, 0x41, 0x00, 0x21, 0x01, 0x03, 0x40, 0x20, 0x02, 0x20, 0x01, 0x41,
        0x01, 0x74, 0x6a, 0x21, 0x02, 0x20, 0x01, 0x41, 0x01, 0x6a, 0x22, 0x01,
        0x20, 0x00, 0x49, 0x0d, 0x00, 0x0b, 0x20, 0x02, 0x0b};
    Body.insert(Body.begin() + 3, Padding,
                0x01); // nop after local declarations
    auto B0 = WrapBody(Body);
    auto B1 = WrapBody({0x00, 0x20, 0x00, 0x10, 0x00, 0x0b});
    Sec.insert(Sec.end(), B0.begin(), B0.end());
    Sec.insert(Sec.end(), B1.begin(), B1.end());
    AppendSection(Module, 10, Sec);
    return Module;
  };
  const auto MediumLoops = MakeLoops(1024);
  TwoLoopWasm = MakeLoops(0);
  auto ExpectedTwoLoop = [](int32_t N) -> int32_t {
    uint32_t Acc = 0;
    for (int32_t I = 0; I < N; ++I) {
      Acc += static_cast<uint32_t>(I);
    }
    for (int32_t I = 0; I < N; ++I) {
      Acc += static_cast<uint32_t>(I) << 1;
    }
    return static_cast<int32_t>(Acc);
  };

  // 1) Exact threshold gating + gate bypass + single BG promotion.
  {
    RuntimeConfig Cfg;
    Cfg.Mode = RunMode::MultipassMode;
#ifdef ZEN_ENABLE_BUILTIN_WASI
    Cfg.DisableWASI = true;
#endif
    Cfg.EnableMultipassLazy = true;
    Cfg.EnableLazyLoopOSR = true;
    Cfg.LazyLoopOSRThreshold = 32;
    Cfg.LazyLoopOSRCooldown = 1000000;
#ifdef ZEN_ENABLE_DWASM
    Cfg.LazyLoopOSRPromoteThreshold = 4;
    EXPECT_EQ(Cfg.LazyLoopOSRPromoteMaxFunctionBytes, 768u);
    const auto &Input = TwoLoopWasm;
#else
    Cfg.LazyLoopOSRPromoteThreshold = 2; // doubled for the larger helper
    EXPECT_EQ(Cfg.LazyLoopOSRPromoteMaxFunctionBytes, 2048u);
    const auto &Input = MediumLoops;
#endif
    Cfg.NumMultipassThreads = 2;
    auto RT = Runtime::newRuntime(Cfg);
    ASSERT_NE(RT, nullptr);
    auto ModRet =
        RT->loadModule("osr_promote_thresh", Input.data(), Input.size());
    ASSERT_TRUE(ModRet);
    auto *Mod = *ModRet;
    auto *Lazy = Mod->getLazyJITCompiler();
    ASSERT_NE(Lazy, nullptr);
    ASSERT_TRUE(waitForBackgroundPublishes(*Lazy, 1, 5000));
    auto *Iso = RT->createManagedIsolation();
    ASSERT_NE(Iso, nullptr);
    auto InstRet = Iso->createInstance(*Mod);
    ASSERT_TRUE(InstRet);
    auto *Inst = *InstRet;

    // Queue on each loop's last visit. Publication resets the cooldown,
    // so an extra iteration could enter OSR and skip the second probe.
    EXPECT_EQ(callI32(*RT, *Inst, "run_twoloop", 32), ExpectedTwoLoop(32));
    for (unsigned I = 0; I < 5000 && Lazy->getOSRCompiledCount() < 2u; ++I) {
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    ASSERT_EQ(Lazy->getOSRCompiledCount(), 2u);
    EXPECT_EQ(Lazy->getOSRPromotedCount(), 0u);
    EXPECT_EQ(Lazy->getGreedyRACodePtr(0), nullptr);

    // Three calls re-enter loop1 gate 3 times (4->3->2->1): must NOT promote.
    for (unsigned Hit = 1; Hit <= 3; ++Hit) {
      EXPECT_EQ(callI32(*RT, *Inst, "run_twoloop", 40), ExpectedTwoLoop(40));
      EXPECT_EQ(Lazy->getOSRPromotedCount(), 0u) << "hit=" << Hit;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    EXPECT_EQ(Lazy->getOSRPromotedCount(), 0u);
    EXPECT_EQ(Lazy->getGreedyRACodePtr(0), nullptr);

    // 4th re-entry triggers callback synchronously -> bypass + single BG task.
    EXPECT_EQ(callI32(*RT, *Inst, "run_twoloop", 40), ExpectedTwoLoop(40));
    EXPECT_EQ(Lazy->getOSRPromotedCount(), 1u);
    EXPECT_EQ(Lazy->getOSRStats().PromotedFunctions, 1u);
    ASSERT_TRUE(waitForBackgroundPublishes(*Lazy, 2, 5000));
    const uint8_t *GreedyPtr = Lazy->getGreedyRACodePtr(0);
    ASSERT_NE(GreedyPtr, nullptr);
    EXPECT_EQ(resolvedJitBody(Mod->getCodeEntry(0)->JITCodePtr), GreedyPtr);
    EXPECT_EQ(callI32(*RT, *Inst, "run_twoloop", 200), ExpectedTwoLoop(200));
    EXPECT_EQ(Lazy->getOSRPromotedCount(), 1u);
    EXPECT_EQ(Lazy->getBackgroundPublishCount(), 2u);
  }

  // 2) Disabled by threshold == 0 or body size > MaxFunctionBytes.
  for (unsigned Mode = 0; Mode < 2; ++Mode) {
    RuntimeConfig Cfg;
    Cfg.Mode = RunMode::MultipassMode;
#ifdef ZEN_ENABLE_BUILTIN_WASI
    Cfg.DisableWASI = true;
#endif
    Cfg.EnableMultipassLazy = true;
    Cfg.EnableLazyLoopOSR = true;
    Cfg.LazyLoopOSRThreshold = 32;
    Cfg.LazyLoopOSRCooldown = 16;
    if (Mode == 0) {
      Cfg.LazyLoopOSRPromoteThreshold = 0;
    } else {
      Cfg.LazyLoopOSRPromoteThreshold = 1;
      Cfg.LazyLoopOSRPromoteMaxFunctionBytes = 768;
    }
    Cfg.NumMultipassThreads = 2;
    auto RT = Runtime::newRuntime(Cfg);
    ASSERT_NE(RT, nullptr);
    auto ModRet = RT->loadModule("osr_promote_skip", MediumLoops.data(),
                                 MediumLoops.size());
    ASSERT_TRUE(ModRet);
    auto *Mod = *ModRet;
    auto *Lazy = Mod->getLazyJITCompiler();
    ASSERT_NE(Lazy, nullptr);
    ASSERT_TRUE(waitForBackgroundPublishes(*Lazy, 1, 5000));
    auto *Iso = RT->createManagedIsolation();
    ASSERT_NE(Iso, nullptr);
    auto InstRet = Iso->createInstance(*Mod);
    ASSERT_TRUE(InstRet);
    auto *Inst = *InstRet;

    for (unsigned I = 0; I < 1000 && Lazy->getOSRCompiledCount() < 1u; ++I) {
      EXPECT_EQ(callI32(*RT, *Inst, "run_twoloop", 64), ExpectedTwoLoop(64));
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    ASSERT_GE(Lazy->getOSRCompiledCount(), 1u);
    for (unsigned I = 0; I < 16; ++I) {
      EXPECT_EQ(callI32(*RT, *Inst, "run_twoloop", 64), ExpectedTwoLoop(64));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    EXPECT_EQ(Lazy->getOSRPromotedCount(), 0u);
    EXPECT_EQ(Lazy->getBackgroundPublishCount(), 1u);
    EXPECT_EQ(Lazy->getGreedyRACodePtr(0), nullptr);
  }

  // 3) Multi-instance concurrency across 4 threads sharing one Module.
  {
    RuntimeConfig Cfg;
    Cfg.Mode = RunMode::MultipassMode;
#ifdef ZEN_ENABLE_BUILTIN_WASI
    Cfg.DisableWASI = true;
#endif
    Cfg.EnableMultipassLazy = true;
    Cfg.EnableLazyLoopOSR = true;
    Cfg.LazyLoopOSRThreshold = 32;
    Cfg.LazyLoopOSRCooldown = 1000000;
    Cfg.LazyLoopOSRPromoteThreshold = 8;
    Cfg.LazyLoopOSRPromoteMaxFunctionBytes = 768;
    Cfg.NumMultipassThreads = 2;
    auto RT = Runtime::newRuntime(Cfg);
    ASSERT_NE(RT, nullptr);
    auto ModRet = RT->loadModule("osr_promote_mt", TwoLoopWasm.data(),
                                 TwoLoopWasm.size());
    ASSERT_TRUE(ModRet);
    auto *Mod = *ModRet;
    auto *Lazy = Mod->getLazyJITCompiler();
    ASSERT_NE(Lazy, nullptr);
    ASSERT_TRUE(waitForBackgroundPublishes(*Lazy, 1, 5000));
    auto *Iso = RT->createManagedIsolation();
    ASSERT_NE(Iso, nullptr);
    std::vector<Instance *> Instances;
    for (unsigned T = 0; T < 4; ++T) {
      auto InstRet = Iso->createInstance(*Mod);
      ASSERT_TRUE(InstRet);
      Instances.push_back(*InstRet);
    }
    // Wait until both OSR gates are live before releasing the 4-thread race.
    EXPECT_EQ(callI32(*RT, *Instances[0], "run_twoloop", 32),
              ExpectedTwoLoop(32));
    for (unsigned I = 0; I < 5000 && Lazy->getOSRCompiledCount() < 2u; ++I) {
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    ASSERT_EQ(Lazy->getOSRCompiledCount(), 2u);
    std::atomic<uint32_t> Ready{0};
    std::atomic<bool> Go{false};
    std::vector<std::thread> Threads;
    for (unsigned T = 0; T < 4; ++T) {
      Threads.emplace_back([&, T] {
        Instance *Inst = Instances[T];
        Ready.fetch_add(1, std::memory_order_release);
        while (!Go.load(std::memory_order_acquire)) {
          std::this_thread::yield();
        }
        for (unsigned I = 0; I < 64; ++I) {
          const int32_t N = 64 + static_cast<int32_t>((T * 7 + I) & 31);
          EXPECT_EQ(callI32(*RT, *Inst, "run_twoloop", N), ExpectedTwoLoop(N));
        }
      });
    }
    while (Ready.load(std::memory_order_acquire) < 4u) {
      std::this_thread::yield();
    }
    Go.store(true, std::memory_order_release);
    for (auto &Th : Threads) {
      Th.join();
    }
    ASSERT_TRUE(waitForBackgroundPublishes(*Lazy, 2, 5000));
    EXPECT_EQ(Lazy->getOSRPromotedCount(), 1u);
    EXPECT_EQ(Lazy->getBackgroundPublishCount(), 2u);
    EXPECT_NE(Lazy->getGreedyRACodePtr(0), nullptr);
  }

  // 4) Exception propagation on the exact threshold-hitting OSR entry and
  //    again after GreedyRA promotion (both Guarded and SoftMemCheck/dWasm).
  {
    std::vector<uint8_t> MemWasm = {0x00, 0x61, 0x73, 0x6d,
                                    0x01, 0x00, 0x00, 0x00};
    AppendSection(MemWasm, 1, {1, 0x60, 2, 0x7f, 0x7f, 1, 0x7f});
    AppendSection(MemWasm, 3, {2, 0, 0});
    AppendSection(MemWasm, 5, {1, 0x01, 1, 2});
    {
      std::vector<uint8_t> Sec;
      AppendU32(Sec, 1);
      AppendStr(Sec, "run_mem");
      Sec.insert(Sec.end(), {0x00, 0x01});
      AppendSection(MemWasm, 7, Sec);
    }
    {
      std::vector<uint8_t> Sec;
      AppendU32(Sec, 2);
      auto B0 = WrapBody({1,    2,    0x7f, 0x02, 0x40, 0x03, 0x40, 0x20, 0x02,
                          0x20, 0x01, 0x4f, 0x0d, 0x01, 0x20, 0x00, 0x20, 0x02,
                          0x6a, 0x41, 0x05, 0x3a, 0x00, 0x00, 0x20, 0x03, 0x20,
                          0x00, 0x20, 0x02, 0x6a, 0x2d, 0x00, 0x00, 0x6a, 0x21,
                          0x03, 0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02, 0x0c,
                          0x00, 0x0b, 0x0b, 0x20, 0x03, 0x0b});
      auto B1 = WrapBody({0, 0x20, 0x00, 0x20, 0x01, 0x10, 0x00, 0x0b});
      Sec.insert(Sec.end(), B0.begin(), B0.end());
      Sec.insert(Sec.end(), B1.begin(), B1.end());
      AppendSection(MemWasm, 10, Sec);
    }
    RuntimeConfig Cfg;
    Cfg.Mode = RunMode::MultipassMode;
#ifdef ZEN_ENABLE_BUILTIN_WASI
    Cfg.DisableWASI = true;
#endif
    Cfg.EnableMultipassLazy = true;
    Cfg.EnableLazyLoopOSR = true;
    // This loop tests i >= n at its head. The warm-up performs 32
    // stores and visits the header once more to exit. Queue compilation
    // on that last visit so a fast publisher cannot promote on warm-up.
    Cfg.LazyLoopOSRThreshold = 33;
    Cfg.LazyLoopOSRCooldown = 1000000;
    Cfg.LazyLoopOSRPromoteThreshold = 1;
    Cfg.LazyLoopOSRPromoteMaxFunctionBytes = 768;
    Cfg.NumMultipassThreads = 2;
    auto RT = Runtime::newRuntime(Cfg);
    ASSERT_NE(RT, nullptr);
    auto ModRet =
        RT->loadModule("osr_promote_trap", MemWasm.data(), MemWasm.size());
    ASSERT_TRUE(ModRet);
    auto *Mod = *ModRet;
    auto *Lazy = Mod->getLazyJITCompiler();
    ASSERT_NE(Lazy, nullptr);
    ASSERT_TRUE(waitForBackgroundPublishes(*Lazy, 1, 5000));
    auto *Iso = RT->createManagedIsolation();
    ASSERT_NE(Iso, nullptr);
    auto InstRet = Iso->createInstance(*Mod);
    ASSERT_TRUE(InstRet);
    auto *Inst = *InstRet;

    // Compile OSR site without hitting the promotion gate yet.
    std::vector<TypedValue> Res;
    Inst->setGas(1000000000ULL);
    ASSERT_TRUE(RT->callWasmFunction(*Inst, "run_mem", {"0", "32"}, Res));
    EXPECT_EQ(Res[0].Value.I32, 160);
    for (unsigned I = 0; I < 5000 && Lazy->getOSRCompiledCount() < 1u; ++I) {
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    ASSERT_EQ(Lazy->getOSRCompiledCount(), 1u);
    EXPECT_EQ(Lazy->getOSRPromotedCount(), 0u);

    // Exact threshold-hitting entry triggers callback AND traps OOB cleanly.
    Res.clear();
    Inst->setGas(1000000000ULL);
    EXPECT_FALSE(RT->callWasmFunction(*Inst, "run_mem", {"65500", "100"}, Res));
#ifdef ZEN_ENABLE_DWASM
    EXPECT_EQ(Inst->getError().getCode(),
              zen::common::ErrorCode::DWasmOutOfBoundsMemory);
#else
    EXPECT_EQ(Inst->getError().getCode(),
              zen::common::ErrorCode::OutOfBoundsMemory);
#endif
    Inst->clearError();
    EXPECT_EQ(Lazy->getOSRPromotedCount(), 1u);

    // Recovery + trap on promoted GreedyRA whole-function body.
    ASSERT_TRUE(waitForBackgroundPublishes(*Lazy, 2, 5000));
    Res.clear();
    Inst->setGas(1000000000ULL);
    ASSERT_TRUE(RT->callWasmFunction(*Inst, "run_mem", {"0", "64"}, Res));
    EXPECT_EQ(Res[0].Value.I32, 320);
    Res.clear();
    Inst->setGas(1000000000ULL);
    EXPECT_FALSE(RT->callWasmFunction(*Inst, "run_mem", {"65500", "100"}, Res));
#ifdef ZEN_ENABLE_DWASM
    EXPECT_EQ(Inst->getError().getCode(),
              zen::common::ErrorCode::DWasmOutOfBoundsMemory);
#else
    EXPECT_EQ(Inst->getError().getCode(),
              zen::common::ErrorCode::OutOfBoundsMemory);
#endif
    Inst->clearError();
  }
}
#endif

TEST(ValidationFunctionSummary,
     ClassifiesLoopsMemoryCallsGasAndEliminatesImmediate0x03FalsePositives) {
  auto AppendU32 = [](std::vector<uint8_t> &Out, uint32_t V) {
    do {
      uint8_t B = static_cast<uint8_t>(V & 0x7fu);
      V >>= 7;
      if (V) {
        B |= 0x80u;
      }
      Out.push_back(B);
    } while (V);
  };
  auto AppendSection = [&](std::vector<uint8_t> &Out, uint8_t Id,
                           const std::vector<uint8_t> &Payload) {
    Out.push_back(Id);
    AppendU32(Out, static_cast<uint32_t>(Payload.size()));
    Out.insert(Out.end(), Payload.begin(), Payload.end());
  };
  auto AppendStr = [&](std::vector<uint8_t> &Out, const char *S) {
    const uint32_t Len = static_cast<uint32_t>(std::strlen(S));
    AppendU32(Out, Len);
    Out.insert(Out.end(), S, S + Len);
  };

  // Build a minimal valid Wasm module exercising every FunctionSummary fact:
  // Types:
  //   0: (i64) -> ()                (gas)
  //   1: (i32, i32) -> (i32)        (checked_i32_add / indirect)
  //   2: (i32) -> (i32)             (helpers)
  //   3: () -> (f64)                (nested FP)
  // Imports (when ZEN_ENABLE_CHECKED_ARITHMETIC):
  //   func 0: env.checked_i32_add : type 1
  // Internal functions (relative to NumImports):
  //   +0: gas(i64) -> ()
  //   +1: imm_0x03_no_loop(i32) -> i32  (locals: 4x i32; uses 0x03 in imms!)
  //   +2: dead_code_loop_only(i32) -> i32 (unreachable loop after br 0)
  //   +3: nested_fp_gas_checked() -> f64 (depth-2 FP loop + gas + checked add)
  //   +4: mem_grow_and_calls(i32) -> i32 (memory.grow, load8_u, call,
  //   call_indirect)
  std::vector<uint8_t> Wasm = {0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};

  {
    std::vector<uint8_t> Sec;
    AppendU32(Sec, 4);
    // type 0: (i64) -> ()
    Sec.insert(Sec.end(), {0x60, 1, 0x7e, 0});
    // type 1: (i32, i32) -> (i32)
    Sec.insert(Sec.end(), {0x60, 2, 0x7f, 0x7f, 1, 0x7f});
    // type 2: (i32) -> (i32)
    Sec.insert(Sec.end(), {0x60, 1, 0x7f, 1, 0x7f});
    // type 3: () -> (f64)
    Sec.insert(Sec.end(), {0x60, 0, 1, 0x7c});
    AppendSection(Wasm, 1, Sec);
  }

  uint32_t NumImports = 0;
#ifdef ZEN_ENABLE_CHECKED_ARITHMETIC
  {
    NumImports = 1;
    std::vector<uint8_t> Sec;
    AppendU32(Sec, 1);
    AppendStr(Sec, "env");
    AppendStr(Sec, "checked_i32_add");
    Sec.push_back(0x00); // func import
    AppendU32(Sec, 1);   // type 1
    AppendSection(Wasm, 2, Sec);
  }
#endif

  const uint32_t GasIdx = NumImports + 0;
  const uint32_t Imm03Idx = NumImports + 1;
  const uint32_t DeadLoopIdx = NumImports + 2;
  const uint32_t NestedFPIdx = NumImports + 3;
  const uint32_t MemCallsIdx = NumImports + 4;

  // Additional type-2 wrappers exercise the one-pass proof. Each body
  // forwards its i32 parameter to one direct callee and returns the result.
  const uint32_t WrapperIdx = MemCallsIdx + 1;
  const std::vector<uint32_t> Targets = {
      Imm03Idx,       // proven leaf
      WrapperIdx,     // transitive proof
      MemCallsIdx,    // may grow
      WrapperIdx + 3, // recursive
      WrapperIdx + 5, // forward reference
      Imm03Idx,
  };
  const uint32_t FunctionCount = 5 + static_cast<uint32_t>(Targets.size());
  // Function section
  {
    std::vector<uint8_t> Sec;
    AppendU32(Sec, FunctionCount);
    Sec.insert(Sec.end(), {0, 2, 2, 3, 2});
    Sec.insert(Sec.end(), Targets.size(), 2);
    AppendSection(Wasm, 3, Sec);
  }
  // Table section: 1 funcref table of size 1
  {
    std::vector<uint8_t> Sec = {1, 0x70, 0x00, 1};
    AppendSection(Wasm, 4, Sec);
  }
  // Memory section: 1 memory min 1 max 2
  {
    std::vector<uint8_t> Sec = {1, 0x01, 1, 2};
    AppendSection(Wasm, 5, Sec);
  }
  // Export section: export "__instrumented_use_gas" -> GasIdx, "run" ->
  // MemCallsIdx
  {
    std::vector<uint8_t> Sec;
    AppendU32(Sec, 2);
    AppendStr(Sec, "__instrumented_use_gas");
    Sec.push_back(0x00);
    AppendU32(Sec, GasIdx);
    AppendStr(Sec, "run");
    Sec.push_back(0x00);
    AppendU32(Sec, MemCallsIdx);
    AppendSection(Wasm, 7, Sec);
  }
  // Element section: table[0] = Imm03Idx
  {
    std::vector<uint8_t> Sec;
    AppendU32(Sec, 1);
    AppendU32(Sec, 0);
    Sec.insert(Sec.end(), {0x41, 0x00, 0x0b});
    AppendU32(Sec, 1);
    AppendU32(Sec, Imm03Idx);
    AppendSection(Wasm, 9, Sec);
  }
  // Code section
  {
    auto WrapBody = [&](const std::vector<uint8_t> &Body) {
      std::vector<uint8_t> Out;
      AppendU32(Out, static_cast<uint32_t>(Body.size()));
      Out.insert(Out.end(), Body.begin(), Body.end());
      return Out;
    };
    std::vector<uint8_t> Sec;
    AppendU32(Sec, FunctionCount);

    // +0: gas(i64) -> () { end }
    {
      auto B = WrapBody({0x00, 0x0b});
      Sec.insert(Sec.end(), B.begin(), B.end());
    }
    // +1: imm_0x03_no_loop: 3 extra i32 locals (local 3 exists!),
    // i32.const 3, local.set 3, local.get 3, i32.load align=2 offset=3,
    // local.get 0, i32.add, local.tee 3, i32.const 0, local.get 3,
    // i32.store align=2 offset=3, local.get 3, end
    {
      std::vector<uint8_t> Body = {
          1,    3,    0x7f, // 3 x i32 locals
          0x41, 0x03,       // i32.const 3
          0x21, 0x03,       // local.set 3
          0x20, 0x03,       // local.get 3
          0x28, 0x02, 0x03, // i32.load align=2 offset=3
          0x20, 0x00,       // local.get 0
          0x6a,             // i32.add
          0x22, 0x03,       // local.tee 3 (leaves return value on stack)
          0x41, 0x00,       // i32.const 0
          0x20, 0x03,       // local.get 3
          0x36, 0x02, 0x03, // i32.store align=2 offset=3
          0x0b              // end
      };
      auto B = WrapBody(Body);
      Sec.insert(Sec.end(), B.begin(), B.end());
    }
    // +2: dead_code_loop_only: block (br 0) (loop (f64.const 1) (f64.const 2)
    //     (f64.add) (drop)) end, local.get 0, end
    {
      std::vector<uint8_t> Body = {
          0,                                     // 0 locals
          0x02, 0x40,                            // block void
          0x0c, 0x00,                            // br 0
          0x03, 0x40,                            // unreachable loop void
          0x44, 0,    0, 0, 0, 0, 0, 0xf0, 0x3f, // f64.const 1.0
          0x44, 0,    0, 0, 0, 0, 0, 0x00, 0x40, // f64.const 2.0
          0xa0,                                  // f64.add
          0x1a,                                  // drop
          0x0b,                                  // end loop
          0x0b,                                  // end block
          0x20, 0x00,                            // local.get 0
          0x0b                                   // end func
      };
      auto B = WrapBody(Body);
      Sec.insert(Sec.end(), B.begin(), B.end());
    }
    // +3: nested_fp_gas_checked: depth-2 loop with f64.add, gas call, and
    // optional checked_i32_add call (no guest calls!)
    {
      std::vector<uint8_t> Body = {
          0,          // 0 locals
          0x03, 0x40, // loop 1
          0x03, 0x40, // loop 2
          0x42, 0x01, // i64.const 1
          0x10,       // call GasIdx
      };
      AppendU32(Body, GasIdx);
#ifdef ZEN_ENABLE_CHECKED_ARITHMETIC
      Body.insert(Body.end(), {0x41, 0x01, 0x41, 0x02, 0x10});
      AppendU32(Body, 0);   // checked_i32_add
      Body.push_back(0x1a); // drop
#endif
      Body.insert(Body.end(),
                  {
                      0x44, 0, 0, 0, 0, 0, 0, 0xf0, 0x3f, // f64.const 1.0
                      0x44, 0, 0, 0, 0, 0, 0, 0x00, 0x40, // f64.const 2.0
                      0xa0,                               // f64.add
                      0x1a,                               // drop
                      0x0b,                               // end loop 2
                      0x0b,                               // end loop 1
                      0x44, 0, 0, 0, 0, 0, 0, 0xf0, 0x3f, // f64.const 1.0
                      0x0b                                // end func
                  });
      auto B = WrapBody(Body);
      Sec.insert(Sec.end(), B.begin(), B.end());
    }
    // +4: mem_grow_and_calls: memory.grow, i32.load8_u, call Imm03Idx,
    // call_indirect type 2
    {
      std::vector<uint8_t> Body = {
          0,                // 0 locals
          0x41, 0x00,       // i32.const 0
          0x40, 0x00,       // memory.grow 0
          0x1a,             // drop
          0x41, 0x00,       // i32.const 0
          0x2d, 0x00, 0x00, // i32.load8_u align=0 offset=0
          0x10,             // call Imm03Idx
      };
      AppendU32(Body, Imm03Idx);
      Body.insert(Body.end(),
                  {
                      0x41, 0x00,       // table idx 0
                      0x11, 0x02, 0x00, // call_indirect type=2 table=0
                      0x0b              // end
                  });
      auto B = WrapBody(Body);
      Sec.insert(Sec.end(), B.begin(), B.end());
    }
    for (auto Target : Targets) {
      std::vector<uint8_t> Body = {0, 0x20, 0, 0x10};
      AppendU32(Body, Target);
      Body.push_back(0x0b);
      auto B = WrapBody(Body);
      Sec.insert(Sec.end(), B.begin(), B.end());
    }
    AppendSection(Wasm, 10, Sec);
  }

  LoadedMod LM = loadModule(Wasm, "summary_unit", /*Lazy=*/true,
                            /*DisableGreedyRA=*/false, /*DisableMT=*/false,
                            /*Instantiate=*/false);
  ASSERT_NE(LM.Mod, nullptr);

  // +1: imm_0x03_no_loop has 0x03 bytes in immediates, zero real loops!
  {
    const CodeEntry *CE = LM.Mod->getCodeEntry(Imm03Idx);
    ASSERT_NE(CE, nullptr);
    EXPECT_NE(std::memchr(CE->CodePtr, 0x03, CE->CodeSize), nullptr);
    EXPECT_FALSE(CE->Summary.hasLoop());
    EXPECT_EQ(CE->Summary.LoopCount, 0u);
    EXPECT_EQ(CE->Summary.MaxLoopDepth, 0u);
    EXPECT_TRUE(CE->Summary.hasMemoryAccess());
    EXPECT_FALSE(CE->Summary.hasMemoryGrow());
    EXPECT_FALSE(CE->Summary.hasCall());
    EXPECT_FALSE(CE->Summary.hasIndirectCall());
    EXPECT_FALSE(CE->Summary.hasGuestCall());
    EXPECT_FALSE(CE->Summary.hasGasCharge());
    EXPECT_FALSE(CE->Summary.hasCheckedArithmetic());
    EXPECT_EQ(CE->Summary.WordLoadCount, 1u);
    EXPECT_EQ(CE->Summary.WordStoreCount, 1u);
    EXPECT_EQ(CE->Summary.OtherMemoryCount, 0u);
    EXPECT_EQ(CE->Summary.IntArithCount, 1u);
    EXPECT_EQ(CE->Summary.FloatOpCount, 0u);
    EXPECT_FALSE(CE->Summary.initialGreedyQualifies());
  }
  // +2: dead_code_loop_only has 0x03 inside unreachable code, zero reachable
  // loops!
  {
    const CodeEntry *CE = LM.Mod->getCodeEntry(DeadLoopIdx);
    ASSERT_NE(CE, nullptr);
    EXPECT_NE(std::memchr(CE->CodePtr, 0x03, CE->CodeSize), nullptr);
    EXPECT_FALSE(CE->Summary.hasLoop());
    EXPECT_EQ(CE->Summary.LoopCount, 0u);
    EXPECT_EQ(CE->Summary.MaxLoopDepth, 0u);
    EXPECT_EQ(CE->Summary.FloatOpCount, 0u);
    EXPECT_FALSE(CE->Summary.initialGreedyQualifies());
  }
  // +3: nested_fp_gas_checked has depth-2 call-free FP loop + gas + checked
  // arith
  {
    const CodeEntry *CE = LM.Mod->getCodeEntry(NestedFPIdx);
    ASSERT_NE(CE, nullptr);
    EXPECT_TRUE(CE->Summary.hasLoop());
    EXPECT_EQ(CE->Summary.LoopCount, 2u);
    EXPECT_EQ(CE->Summary.MaxLoopDepth, 2u);
    EXPECT_TRUE(CE->Summary.hasGasCharge());
#ifdef ZEN_ENABLE_CHECKED_ARITHMETIC
    EXPECT_TRUE(CE->Summary.hasCheckedArithmetic());
#else
    EXPECT_FALSE(CE->Summary.hasCheckedArithmetic());
#endif
    EXPECT_FALSE(CE->Summary.hasCall());
    EXPECT_FALSE(CE->Summary.hasIndirectCall());
    EXPECT_FALSE(CE->Summary.hasGuestCall());
    EXPECT_EQ(CE->Summary.FloatOpCount, 1u);
    EXPECT_TRUE(CE->Summary.initialGreedyNestedFP());
    EXPECT_FALSE(CE->Summary.initialGreedyDeepWord());
    EXPECT_TRUE(CE->Summary.initialGreedyQualifies());
  }
  // +4: mem_grow_and_calls has memory.grow, load8_u, call, call_indirect
  {
    const CodeEntry *CE = LM.Mod->getCodeEntry(MemCallsIdx);
    ASSERT_NE(CE, nullptr);
    EXPECT_FALSE(CE->Summary.hasLoop());
    EXPECT_TRUE(CE->Summary.hasMemoryAccess());
    EXPECT_TRUE(CE->Summary.hasMemoryGrow());
    EXPECT_TRUE(CE->Summary.hasCall());
    EXPECT_TRUE(CE->Summary.hasIndirectCall());
    EXPECT_TRUE(CE->Summary.hasGuestCall());
    EXPECT_EQ(CE->Summary.WordLoadCount, 0u);
    EXPECT_EQ(CE->Summary.WordStoreCount, 0u);
    EXPECT_EQ(CE->Summary.OtherMemoryCount, 1u);
  }
  EXPECT_FALSE(zen::runtime::FunctionSummary{}.preservesMemoryLayout());
  EXPECT_TRUE(LM.Mod->getCodeEntry(Imm03Idx)->Summary.preservesMemoryLayout());
  EXPECT_FALSE(
      LM.Mod->getCodeEntry(MemCallsIdx)->Summary.preservesMemoryLayout());
#ifdef ZEN_ENABLE_CHECKED_ARITHMETIC
  EXPECT_FALSE(
      LM.Mod->getCodeEntry(NestedFPIdx)->Summary.preservesMemoryLayout());
#endif
  const bool Preserved[] = {true, true, false, false, false, true};
  for (uint32_t I = 0; I < Targets.size(); ++I) {
    const auto &S = LM.Mod->getCodeEntry(WrapperIdx + I)->Summary;
    EXPECT_EQ(S.preservesMemoryLayout(), Preserved[I]) << I;
  }
  // Verify exact InitialGreedy classification on fixture modules as well.
  {
    auto Carried = loadModule(loadWasmFile(CARRIED_LOOP_WASM_PATH),
                              "summary_carried", true, false, false, false);
    EXPECT_TRUE(
        Carried.Mod->getCodeEntry(0)->Summary.initialGreedyLoopCarried());
    EXPECT_FALSE(
        Carried.Mod->getCodeEntry(1)->Summary.initialGreedyLoopCarried());
    EXPECT_FALSE(
        Carried.Mod->getCodeEntry(2)->Summary.initialGreedyLoopCarried());
    EXPECT_TRUE(Carried.Mod->getCodeEntry(2)->Summary.hasMemoryAccess());
    EXPECT_EQ(Carried.Mod->getCodeEntry(2)->Summary.WordStoreCount, 1u);
  }
  {
    auto Priv = loadModule(loadWasmFile(PRIVATE_TIER_WASM_PATH), "summary_priv",
                           true, false, false, false);
    const auto &Kernel = Priv.Mod->getCodeEntry(0)->Summary;
    EXPECT_TRUE(Kernel.hasLoop());
    EXPECT_EQ(Kernel.LoopCount, 1u);
    EXPECT_EQ(Kernel.MaxLoopDepth, 1u);
    EXPECT_FALSE(Kernel.hasGuestCall());
    EXPECT_FALSE(Kernel.hasMemoryAccess());
    EXPECT_FALSE(Kernel.initialGreedyQualifies());
  }
}
