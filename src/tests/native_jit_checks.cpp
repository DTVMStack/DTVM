// Copyright (C) 2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "compiler/compiler.h"
#include "runtime/evm_instance.h"
#include "zetaengine.h"
#include <evmc/mocked_host.hpp>

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <utility>
#include <vector>

using zen::common::RunMode;
using zen::common::TypedValue;
using zen::runtime::Runtime;
using zen::runtime::RuntimeConfig;

namespace {

void require(bool Condition, const char *Message) {
  if (!Condition) {
    std::cerr << Message << '\n';
    std::exit(EXIT_FAILURE);
  }
}

void checkWasm(const std::vector<uint8_t> &Bytes, RunMode Mode, bool Lazy) {
  RuntimeConfig Config;
  Config.Mode = Mode;
  Config.EnableMultipassLazy = Lazy;
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Config.DisableWASI = true;
#endif
  Config.DisableMultipassMultithread = true;
  auto RT = Runtime::newRuntime(Config);
  require(RT && RT->getConfig().Mode == Mode, "unexpected Wasm runtime mode");
  auto Mod = RT->loadModule("fib", Bytes.data(), Bytes.size());
  require(bool(Mod), "cannot load fib");
  auto *Iso = RT->createManagedIsolation();
  require(Iso, "cannot create Wasm isolation");
  auto Inst = Iso->createInstance(**Mod);
  require(bool(Inst), "cannot instantiate fib");

  auto *Compiler = Lazy ? (*Mod)->getLazyJITCompiler() : nullptr;
  require(!Lazy || Compiler, "missing lazy compiler");
  if (Mode == RunMode::MultipassMode) {
    auto *Func = (*Inst)->getFunctionInst(0);
    require(Func && Func->JITCodePtr, "missing Wasm JIT entry");
    if (Lazy) {
      require(Compiler->getForegroundCompileCount() == 0,
              "lazy body compiled before first call");
    } else {
      require((*Mod)->getJITCode() && (*Mod)->getJITCodeSize(),
              "missing eager Wasm code");
    }
  }

  constexpr std::pair<int, int> Cases[] = {
      {10, 55}, {0, 0}, {1, 1}, {30, 832040}, {10, 55}};
  for (auto [N, Expected] : Cases) {
    std::vector<TypedValue> Results;
    require(RT->callWasmFunction(**Inst, "fib", {std::to_string(N)}, Results),
            "fib call failed");
    require(Results.size() == 1, "wrong fib result count");
    require(Results[0].Value.I32 == Expected, "wrong fib result");
    if (Lazy) {
      require(Compiler->getForegroundCompileCount() == 1,
              "expected one on-demand compilation across all calls");
    }
    std::cout << "fib(" << N << ")=" << Results[0].Value.I32 << '\n';
  }
}

void checkEVM(RunMode Mode) {
  RuntimeConfig Config;
  Config.Mode = Mode;
  Config.DisableMultipassMultithread = true;
  Config.EnableEvmGasMetering = true;
  evmc::MockedHost Host;
  auto RT = Runtime::newEVMRuntime(Config, &Host);
  require(RT && RT->getConfig().Mode == Mode, "unexpected EVM runtime mode");

  // Exceed the small-contract interpreter threshold. Return calldata[0] + 1
  // with a carry across a 64-bit limb.
  std::vector<uint8_t> Code(64, 0x5b);
  Code.insert(Code.end(), {0x60, 0, 0x35, 0x60, 1, 0x01, 0x60, 0, 0x52, 0x60,
                           32, 0x60, 0, 0xf3});
  constexpr auto Revision = EVMC_CANCUN;
  auto Mod = RT->loadEVMModule("carry", Code.data(), Code.size(), Revision);
  require(bool(Mod), "cannot load EVM bytecode");
  auto *Iso = RT->createManagedIsolation();
  require(Iso, "cannot create EVM isolation");
  constexpr int64_t Gas = 1000000;
  auto Inst = Iso->createEVMInstance(**Mod, Gas);
  require(bool(Inst), "cannot instantiate EVM contract");
  (*Inst)->setRevision(Revision);
  std::vector<uint8_t> Input(32);
  std::fill(Input.end() - 8, Input.end(), 0xff);
  evmc_message Msg{};
  Msg.kind = EVMC_CALL;
  Msg.gas = Gas;
  Msg.input_data = Input.data();
  Msg.input_size = Input.size();
  evmc::Result Result;
  if (Mode == RunMode::MultipassMode) {
    require(!(*Mod)->ShouldFallbackToInterp && (*Mod)->getJITCode() &&
                (*Mod)->getJITCodeSize(),
            "EVM would dispatch to interpreter");
  }
  RT->callEVMMain(**Inst, Msg, Result);
  require(Result.status_code == EVMC_SUCCESS, "EVM call failed");
  std::vector<uint8_t> Expected(32);
  Expected[23] = 1;
  require(Result.output_size == Expected.size() &&
              std::equal(Expected.begin(), Expected.end(), Result.output_data),
          "wrong EVM return data");
  // 64 JUMPDEST, eight very-low operations and one word of memory.
  require(Gas - Result.gas_left == 64 + 8 * 3 + 3, "wrong EVM gas");
  std::cout << "EVM carry, gas=" << Gas - Result.gas_left << '\n';
}

} // namespace

int main(int Argc, char **Argv) {
  require(Argc == 2, "usage: nativeJitChecks fib_iter_onefn.wasm");
  std::ifstream File(Argv[1], std::ios::binary);
  require(File.good(), "cannot open fib fixture");
  std::vector<uint8_t> Bytes((std::istreambuf_iterator<char>(File)), {});
  for (auto Mode : {RunMode::InterpMode, RunMode::MultipassMode}) {
    std::cout << (Mode == RunMode::InterpMode ? "interpreter" : "multipass")
              << std::endl;
    checkWasm(Bytes, Mode, false);
    checkEVM(Mode);
  }
  std::cout << "lazy" << std::endl;
  checkWasm(Bytes, RunMode::MultipassMode, true);
}
