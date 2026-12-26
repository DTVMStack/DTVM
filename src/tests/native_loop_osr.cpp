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
           uint32_t Expected, bool Eligible = true) {
  RuntimeConfig Config;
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
