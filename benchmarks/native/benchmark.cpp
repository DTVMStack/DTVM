// Copyright (C) 2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "compiler/compiler.h"
#include "host/wasi/wasi.h"
#include "runtime/evm_instance.h"
#include "utils/logging.h"
#include "zetaengine.h"
#include <evmc/mocked_host.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sys/resource.h>
#include <thread>
#include <vector>

using zen::common::RunMode;
using zen::runtime::Runtime;
using zen::runtime::RuntimeConfig;

namespace {
using Clock = std::chrono::steady_clock;

void require(bool OK, const char *Message) {
  if (!OK) {
    std::cerr << Message << '\n';
    std::exit(EXIT_FAILURE);
  }
}

double elapsed(Clock::time_point Start) {
  return std::chrono::duration<double>(Clock::now() - Start).count();
}

template <typename Call> void measure(Call Invoke, bool Contended) {
  double First;
  if (Contended) {
    std::atomic<bool> Ready{false}, Go{false};
    std::thread Peer([&] {
      Ready = true;
      while (!Go) {
        std::this_thread::yield();
      }
      Invoke(true);
    });
    while (!Ready) {
      std::this_thread::yield();
    }
    auto Start = Clock::now();
    Go = true;
    Invoke(false);
    Peer.join();
    First = elapsed(Start);
  } else {
    auto Start = Clock::now();
    Invoke(false);
    First = elapsed(Start);
  }

  for (int I = 0; I < 5; ++I) {
    Invoke(false);
  }
  auto Start = Clock::now();
  unsigned Count = 0;
  double Seconds;
  do {
    for (int I = 0; I < 16; ++I) {
      Invoke(false);
    }
    Count += 16;
    Seconds = elapsed(Start);
  } while (Seconds < 0.15);
  std::cout << "first_us=" << First * 1e6 << "\ncalls_s=" << Count / Seconds
            << '\n';
}

void swapPool(RuntimeConfig Config, const std::vector<uint8_t> &Bytes,
              bool Contended) {
  auto RT = Runtime::newRuntime(Config);
  require(RT && RT->getConfig().Mode == Config.Mode, "wrong Wasm mode");
  RT->setWASIDeterministic(true);
  require(LOAD_HOST_MODULE(RT, zen::host, wasi_snapshot_preview1),
          "missing WASI");
  auto Mod = RT->loadModule("swap", Bytes.data(), Bytes.size());
  require(bool(Mod), "cannot load swap");
  auto *Iso = RT->createManagedIsolation();
  require(Iso, "missing isolation");
  auto Inst = Iso->createInstance(**Mod);
  require(bool(Inst), "cannot instantiate swap");
  auto *Other = *Inst;
  if (Contended) {
    auto Peer = Iso->createInstance(**Mod);
    require(bool(Peer), "cannot instantiate peer");
    Other = *Peer;
  }
  auto *Lazy =
      Config.EnableMultipassLazy ? (*Mod)->getLazyJITCompiler() : nullptr;
  require(bool(Lazy) == Config.EnableMultipassLazy, "wrong lazy mode");
  if (Config.Mode == RunMode::MultipassMode) {
    uint32_t Index;
    require((*Mod)->getExportFunc(std::string("test_traditional"), Index) &&
                (*Inst)->getFunctionInst(Index)->JITCodePtr &&
                Other->getFunctionInst(Index)->JITCodePtr,
            "missing swap JIT entry");
    require(!Lazy || !Lazy->getForegroundCompileCount(), "not cold");
  }
  uint32_t ColdBodies = 0;
  measure(
      [&](bool Peer) {
        std::vector<zen::common::TypedValue> Results;
        require(RT->callWasmFunction(Peer ? *Other : **Inst, "test_traditional",
                                     {"1000", "1000"}, Results) &&
                    Results.size() == 1 &&
                    Results[0].Value.I64 == 500 * (3987 + 249),
                "incorrect swap total");
        if (!Peer && Lazy && !ColdBodies)
          ColdBodies = Lazy->getForegroundCompileCount();
      },
      Contended);
  if (Lazy) {
    require(ColdBodies > 0 && Lazy->getForegroundCompileCount() == ColdBodies,
            "missing or repeated lazy compilation");
    std::cout << "bodies=" << Lazy->getForegroundCompileCount() << '\n';
  }
  if (Config.Mode == RunMode::MultipassMode) {
    auto &Pool = (*Mod)->getJITCodeMemPool();
    std::cout << "code_bytes=" << Pool.getMemEnd() - Pool.getMemStart() << '\n';
  }
  RT->getStatistics().report();
}

void merkle(RuntimeConfig Config, const std::vector<uint8_t> &Bytes) {
  Config.EnableEvmGasMetering = true;
  evmc::MockedHost Host;
  auto RT = Runtime::newEVMRuntime(Config, &Host);
  require(RT && RT->getConfig().Mode == Config.Mode, "wrong EVM mode");
  auto Mod =
      RT->loadEVMModule("merkle", Bytes.data(), Bytes.size(), EVMC_CANCUN);
  require(bool(Mod), "cannot load merkle");
  if (Config.Mode == RunMode::MultipassMode) {
    require(!(*Mod)->ShouldFallbackToInterp && (*Mod)->getJITCode(),
            "EVM fallback");
    std::cout << "code_bytes=" << (*Mod)->getJITCodeSize() << '\n';
  }
  auto *Iso = RT->createManagedIsolation();
  require(Iso, "missing isolation");
  uint8_t Input[] = {0x89, 0x03, 0xc5, 0xa2};
  evmc_message Msg{};
  Msg.kind = EVMC_CALL;
  Msg.input_data = Input;
  Msg.input_size = sizeof(Input);
  Msg.gas = 21000000;
  auto Inst = Iso->createEVMInstance(**Mod, Msg.gas);
  require(bool(Inst), "cannot instantiate merkle");
  constexpr int64_t ExpectedGas = 831273;
  measure(
      [&](bool) {
        (*Inst)->resetForNewCall(EVMC_CANCUN);
        evmc::Result Result;
        RT->callEVMMain(**Inst, Msg, Result);
        // The fixture builds the root left-to-right but verifies alternating
        // sides.
        require(Result.status_code == EVMC_SUCCESS &&
                    Result.output_size == 32 &&
                    std::all_of(Result.output_data, Result.output_data + 32,
                                [](uint8_t B) { return B == 0; }),
                "incorrect Merkle result");
        require(Result.gas_left == Msg.gas - ExpectedGas,
                "incorrect Merkle gas");
      },
      false);
  std::cout << "gas=" << ExpectedGas << '\n';
  RT->getStatistics().report();
}
} // namespace

int main(int Argc, char **Argv) {
  require(Argc == 4, "nativePerf swap|merkle interp|eager|lazy|paired FILE");
  zen::setGlobalLogger(
      zen::utils::createConsoleLogger("perf", zen::utils::LoggerLevel::Info));
  std::string Case = Argv[1], Mode = Argv[2];
#ifndef ZEN_USE_LLVM_IR
  // The x86 serial lazy compiler does not lock its shared frontend.
  require(Mode != "paired", "paired cold calls require LLVM");
#endif
  std::ifstream File(Argv[3], std::ios::binary);
  require(File.good(), "missing input");
  std::vector<uint8_t> Bytes((std::istreambuf_iterator<char>(File)), {});
  RuntimeConfig Config;
  Config.EnableStatistics = true;
  Config.DisableMultipassMultithread = true;
  Config.Mode = Mode == "interp" ? RunMode::InterpMode : RunMode::MultipassMode;
  Config.EnableMultipassLazy = Mode == "lazy" || Mode == "paired";
  require(Mode == "interp" || Mode == "eager" || Config.EnableMultipassLazy,
          "unknown mode");
  if (Case == "swap") {
    swapPool(Config, Bytes, Mode == "paired");
  } else {
    require(Case == "merkle" && !Config.EnableMultipassLazy,
            "unsupported case");
    merkle(Config, Bytes);
  }
  struct rusage Usage {};
  require(getrusage(RUSAGE_SELF, &Usage) == 0, "cannot read peak RSS");
#ifdef __APPLE__
  std::cout << "rss_kib=" << Usage.ru_maxrss / 1024 << '\n';
#else
  std::cout << "rss_kib=" << Usage.ru_maxrss << '\n';
#endif
}
