// Copyright (C) 2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "zetaengine.h"
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <pthread.h>

using namespace zen::runtime;
using namespace zen::common;

namespace {
void require(bool OK, const char *Message) {
  if (!OK) {
    std::cerr << Message << '\n';
    std::exit(EXIT_FAILURE);
  }
}

struct Worker {
  Runtime &RT;
  Instance &Inst;

  void checkTrap(const char *Name, ErrorCode Expected, unsigned Frames) {
    std::vector<TypedValue> Results;
    require(!RT.callWasmFunction(Inst, Name, {"1000000"}, Results) &&
                Inst.getError().getCode() == Expected &&
                Inst.getNumTraces() == Frames,
            Name);
    Inst.clearError();
    require(!Inst.getNumTraces(), "stale trace");
  }

  static void *run(void *Arg) {
    auto &Self = *static_cast<Worker *>(Arg);
    Self.checkTrap("deep", ErrorCode::CallStackExhausted, MAX_TRACE_LENGTH);
    Self.checkTrap("outer", ErrorCode::Unreachable, 3);
    std::vector<TypedValue> Results;
    require(Self.RT.callWasmFunction(Self.Inst, "deep", {"512"}, Results) &&
                Results.size() == 1 && Results[0].Value.I32 == 512,
            "recursion after trap");
    return nullptr;
  }
};

void check(std::vector<uint8_t> &Bytes, bool Lazy) {
  RuntimeConfig Config;
  Config.Mode = RunMode::MultipassMode;
  Config.EnableMultipassLazy = Lazy;
  Config.DisableMultipassMultithread = true;
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Config.DisableWASI = true;
#endif
  auto RT = Runtime::newRuntime(Config);
  require(RT && RT->getConfig().Mode == RunMode::MultipassMode, "runtime");
  auto Mod = RT->loadModule("stress", Bytes.data(), Bytes.size());
  require(Mod && (*Mod)->getNumInternalFunctions() == 1028 &&
              (Lazy ? (*Mod)->getLazyJITCompiler() != nullptr
                    : (*Mod)->getJITCodeSize() > 0),
          "module");
  auto *Iso = RT->createManagedIsolation();
  require(Iso, "isolation");
  auto Inst = Iso->createInstance(**Mod);
  require(bool(Inst), "instance");
  for (unsigned I : {0u, 3u, 4u, 515u, 1027u}) {
    auto *Func = (*Inst)->getFunctionInst(I);
    require(Func && Func->JITCodePtr, "missing JIT entry");
  }
  for (unsigned I : {0u, 511u, 1023u}) {
    std::vector<TypedValue> Results;
    require(
        RT->callWasmFunction(**Inst, "f" + std::to_string(I), {}, Results) &&
            Results.size() == 1 && Results[0].Value.I32 == int32_t(I),
        "large module");
  }
  Worker W{*RT, **Inst};
  pthread_attr_t Attr;
  pthread_t Thread;
  require(pthread_attr_init(&Attr) == 0 &&
              pthread_attr_setstacksize(&Attr, 1024 * 1024) == 0 &&
              pthread_create(&Thread, &Attr, Worker::run, &W) == 0,
          "worker");
  pthread_attr_destroy(&Attr);
  require(pthread_join(Thread, nullptr) == 0, "join");
}
} // namespace

int main(int Argc, char **Argv) {
  require(Argc == 2, "usage: jitStressChecks <stress.wasm>");
  std::ifstream File(Argv[1], std::ios::binary);
  require(File.good(), "fixture");
  std::vector<uint8_t> Bytes((std::istreambuf_iterator<char>(File)), {});
  check(Bytes, false);
  check(Bytes, true);
}
