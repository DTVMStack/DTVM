// Copyright (C) 2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "compiler/compiler.h"
#include "zetaengine.h"
#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <thread>

namespace COMPILER {
struct LazyJITTestPeer {
  static const uint8_t *target(LazyJITCompiler &C, unsigned I) {
    return C.Slots[I].load(std::memory_order_acquire);
  }
  static unsigned gates(LazyJITCompiler &C) {
    return C.PrivateEntryGates.load(std::memory_order_acquire);
  }
};
} // namespace COMPILER

using namespace zen::runtime;
using namespace zen::common;

namespace {
void require(bool OK, const char *Message) {
  if (!OK) {
    std::cerr << Message << '\n';
    std::exit(EXIT_FAILURE);
  }
}

constexpr uint32_t N = 20000000;

double run(std::vector<uint8_t> &Bytes, bool Enable, const char *Name,
           uint32_t Expected, bool Eligible = true, bool Private = false,
           unsigned Helper = 0) {
  RuntimeConfig Config;
#ifdef ZEN_BUILD_TARGET_AARCH64
  require(!Config.EnableLazyLoopOSR && !Config.EnableLazyPrivateTiering,
          "default policy");
#endif
  Config.EnableLazyPrivateTiering = Private;
  Config.LazyTierPolicy = LazyPrivateTierPolicy::Calls;
  Config.LazyTierCallThreshold = 1;
  Config.LazyTierBudgetMs = 10000;
  if (Helper)
    Config.LazyLoopOSRPromoteThreshold = 1;
  Config.Mode = RunMode::MultipassMode;
  Config.EnableMultipassLazy = true;
  Config.EnableLazyLoopOSR = Enable;
  Config.DisableWasmMemoryMap = true;
  Config.NumMultipassThreads = 2;
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Config.DisableWASI = true;
#endif
  auto RT = Runtime::newRuntime(Config);
  auto Mod = RT->loadModule("osr", Bytes.data(), Bytes.size());
  require(bool(Mod), "load failed");
  auto *Compiler = (*Mod)->getLazyJITCompiler();
  require(Compiler, "not lazy");
  auto Inst = RT->createManagedIsolation()->createInstance(**Mod);
  require(bool(Inst), "instantiate failed");
  std::vector<TypedValue> Results;
  auto waitFor = [](auto Check) {
    auto Deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (!Check()) {
      require(std::chrono::steady_clock::now() < Deadline,
              "promotion timed out");
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
  };
  const auto Seeds = (*Mod)->getExportedFuncIdxs().size();
  if (Helper)
    waitFor([&] { return Compiler->getBackgroundPublishCount() == Seeds; });
  auto Start = std::chrono::steady_clock::now();
  require(RT->callWasmFunction(**Inst, Name, {std::to_string(N)}, Results),
          Name);
  double Ms = std::chrono::duration<double, std::milli>(
                  std::chrono::steady_clock::now() - Start)
                  .count();
  auto S = Compiler->getOSRStats();
  std::cout << Name << " enabled=" << Enable
            << " tier0=" << Compiler->getForegroundTier0CompileCount()
            << " queued=" << S.QueuedSites << " compiled=" << S.CompiledSites
            << " failed=" << S.FailedSites << " entered=" << S.LLVMEntries
            << " ms=" << Ms << std::endl;
  require(Results.size() == 1 && uint32_t(Results[0].Value.I32) == Expected,
          "incorrect result");
  unsigned Count = Enable && Eligible;
  require(Compiler->getForegroundTier0CompileCount() == Count &&
              S.QueuedSites == Count && S.CompiledSites == Count &&
              !S.FailedSites && S.LLVMEntries == Count,
          "unexpected OSR path");
  if (Helper) {
    using Peer = COMPILER::LazyJITTestPeer;
    const unsigned Gate = Private && !Count;
    const unsigned Promotions = Count + Gate;
    require(Peer::gates(*Compiler) == Gate, "competing private entry gate");
    auto repeat = [&] {
      Results.clear();
      require(
          RT->callWasmFunction(**Inst, Name, {std::to_string(N)}, Results) &&
              Results.size() == 1 &&
              uint32_t(Results.front().Value.I32) == Expected,
          "wrong warm result");
    };
    repeat();
    waitFor([&] {
      return Compiler->getBackgroundPublishCount() >= Seeds + Promotions &&
             Compiler->getPrivateTieringStats().GreedyPublishes >= Gate;
    });
    auto *Target = Peer::target(*Compiler, Helper);
    require(Target &&
                (!Promotions || Target == Compiler->getGreedyRACodePtr(Helper)),
            "optimized target not published");
    auto Entries = Compiler->getOSRStats().LLVMEntries;
    for (unsigned I = 0; I < 3; ++I)
      repeat();
    auto P = Compiler->getPrivateTieringStats();
    S = Compiler->getOSRStats();
    require(Peer::target(*Compiler, Helper) == Target &&
                Compiler->getForegroundCompileCount() == 1 &&
                Compiler->getBackgroundCompileCount() == Seeds + Promotions &&
                Compiler->getBackgroundPublishCount() == Seeds + Promotions &&
                P.GreedyPublishes == Gate && P.AdmittedFunctions == Gate &&
                !P.ProfilingPublishes && S.PromotedFunctions == Count &&
                S.CompiledSites == Count && S.LLVMEntries == Entries,
            "duplicate compile or target regression");
    std::cout << Name << " osr=" << Enable << " private=" << Private
              << " osr_promotions=" << S.PromotedFunctions
              << " private_promotions=" << P.GreedyPublishes << " stable=1"
              << std::endl;
  }
  return Ms;
}
} // namespace

int main(int Argc, char **Argv) {
  require(Argc == 2, "expected input wasm");
  std::ifstream File(Argv[1], std::ios::binary);
  std::vector<uint8_t> Bytes((std::istreambuf_iterator<char>(File)), {});
  require(!Bytes.empty(), "missing fixture");
  run(Bytes, true, "live", 42, false);
  for (bool Enable : {false, true})
    run(Bytes, Enable, "bits", uint32_t(uint64_t(N) * (N + 1) / 2 + 1));

  uint32_t A = 0, B = 1;
  for (unsigned I = 0; I < N; ++I) {
    auto T = A + B;
    A = B;
    B = T;
  }
  // Private indexes from arm_loop_osr.wat: fib has an empty loop stack;
  // live keeps a stack operand and must fall back to ordinary tiering.
  for (bool Enable : {false, true})
    for (bool Private : {false, true}) {
      run(Bytes, Enable, "fib", A, true, Private, 3);
      run(Bytes, Enable, "live", 42, false, Private, 5);
    }
  run(Bytes, true, "bits", uint32_t(uint64_t(N) * (N + 1) / 2 + 1), true, true);
  std::vector<double> Times[2];
  for (int I = 0; I < 7; ++I)
    for (bool Enable : {bool(I % 2), !bool(I % 2)})
      Times[Enable].push_back(run(Bytes, Enable, "fib", A));
  for (auto &T : Times)
    std::sort(T.begin(), T.end());
  std::cout << "first call median ms: lazy=" << Times[0][3]
            << " osr=" << Times[1][3] << " ratio=" << Times[0][3] / Times[1][3]
            << '\n';
}
