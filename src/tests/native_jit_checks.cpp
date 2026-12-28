// Copyright (C) 2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "compiler/compiler.h"
#include "runtime/evm_instance.h"
#include "zetaengine.h"
#include <evmc/hex.hpp>
#include <evmc/mocked_host.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <thread>
#include <unordered_set>
#include <utility>
#include <vector>

using zen::common::RunMode;
using zen::common::TypedValue;
using zen::runtime::Runtime;
using zen::runtime::RuntimeConfig;

#ifdef ZEN_USE_LLVM_IR
namespace COMPILER {
struct LazyJITTestPeer {
  using Hooks = LazyJITCompiler::ResolverHooks;

  static void setHooks(LazyJITCompiler &Compiler, Hooks *H) {
    Compiler.TestHooks = H;
  }

  static const uint8_t *target(LazyJITCompiler &Compiler, unsigned Index) {
    return Compiler.Slots[Index].load(std::memory_order_acquire);
  }
};
} // namespace COMPILER
#endif

namespace {

void require(bool Condition, const char *Message) {
  if (!Condition) {
    std::cerr << Message << '\n';
    std::exit(EXIT_FAILURE);
  }
}

std::vector<uint8_t> readFixture(const std::string &Dir, const char *Name) {
  std::ifstream File(Dir + "/" + Name + ".wasm", std::ios::binary);
  require(File.good(), Name);
  return std::vector<uint8_t>((std::istreambuf_iterator<char>(File)), {});
}

void checkWasm(const std::string &Dir, RunMode Mode, bool Lazy) {
  RuntimeConfig Config;
  Config.Mode = Mode;
  Config.EnableMultipassLazy = Lazy;
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Config.DisableWASI = true;
#endif
  Config.DisableMultipassMultithread = true;
  auto RT = Runtime::newRuntime(Config);
  require(RT && RT->getConfig().Mode == Mode, "unexpected Wasm runtime mode");
  auto Bytes = readFixture(Dir, "fib_iter_onefn");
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

int32_t callI32(Runtime &RT, zen::runtime::Instance &Inst, const char *Name,
                int Arg) {
  std::vector<TypedValue> Results;
  require(RT.callWasmFunction(Inst, Name, {std::to_string(Arg)}, Results) &&
              Results.size() == 1,
          Name);
  return Results[0].Value.I32;
}

void waitForPublication(COMPILER::LazyJITCompiler &Compiler, unsigned Count) {
  auto Deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
  while (Compiler.getBackgroundPublishCount() < Count) {
    require(std::chrono::steady_clock::now() < Deadline,
            "lazy code publication timed out");
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
}

#ifdef ZEN_USE_LLVM_IR
void checkColdCalls(Runtime &RT, COMPILER::LazyJITCompiler &Compiler,
                    zen::runtime::Instance &A, zen::runtime::Instance &B) {
  using Peer = COMPILER::LazyJITTestPeer;
  // Private unary functions in lazy_entry_seeds, untouched by start or the
  // background export queue. There are no imports, so indices match slots.
  constexpr unsigned Leaf = 2, Twice = 4, PlusThousand = 5, MinusThree = 6;
  auto Call = [&](zen::runtime::Instance &Inst, unsigned Index, int X,
                  int Expected) {
    std::vector<TypedValue> Results;
    require(RT.callWasmFunction(Inst, Index, {{X, zen::common::WASMType::I32}},
                                Results) &&
                Results.size() == 1 && Results[0].Value.I32 == Expected,
            "wrong concurrent lazy result");
  };
  auto Target = [&](unsigned I) { return Peer::target(Compiler, I); };
  auto Race = [&](unsigned Left, int ExpectedLeft, unsigned Right,
                  int ExpectedRight) {
    require(!Target(Left) && !Target(Right), "expected cold slots");
    const auto Before = Compiler.getForegroundCompileCount();
    // Rendezvous inside the resolver: both stubs must have seen null before
    // either thread can acquire the foreground lock.
    std::atomic<unsigned> Arrived{0};
    Peer::Hooks Hooks;
    Hooks.BeforeLock = [&] {
      ++Arrived;
      auto Deadline =
          std::chrono::steady_clock::now() + std::chrono::seconds(30);
      while (Arrived.load() < 2) {
        require(std::chrono::steady_clock::now() < Deadline,
                "second cold resolver did not arrive");
        std::this_thread::yield();
      }
    };
    Peer::setHooks(Compiler, &Hooks);
    std::thread Worker([&] { Call(A, Left, 7, ExpectedLeft); });
    Call(B, Right, 19, ExpectedRight);
    Worker.join();
    auto *L = Target(Left);
    auto *R = Target(Right);
    require(L && R && ((L == R) == (Left == Right)),
            "unexpected cold-call targets");
    Call(B, Left, 7, ExpectedLeft);
    Call(A, Right, 19, ExpectedRight);
    Peer::setHooks(Compiler, nullptr);
    require(Arrived == 2 && L == Target(Left) && R == Target(Right) &&
                Compiler.getForegroundCompileCount() ==
                    Before + (Left == Right ? 1u : 2u),
            "cold calls did not publish one stable body per function");
  };
  Race(Twice, 14, Twice, 38);
  Race(PlusThousand, 1007, MinusThree, 16);

  // Foreground first: a later background publication must upgrade the slot.
  const auto Foreground = Compiler.getForegroundCompileCount();
  const auto Background = Compiler.getBackgroundPublishCount();
  auto *First = Target(Twice);
  Compiler.dispatchCompileTask(Twice);
  waitForPublication(Compiler, Background + 1);
  Call(B, Twice, 9, 18);
  require(Target(Twice) && Target(Twice) != First &&
              Target(Twice) == Compiler.getGreedyRACodePtr(Twice) &&
              Compiler.getForegroundCompileCount() == Foreground,
          "background did not upgrade foreground body");

  // Background first: start the worker after the foreground miss and hold
  // the foreground CAS until the worker has published the same function.
  require(!Target(Leaf), "expected cold leaf");
  Peer::Hooks Hooks;
  Hooks.BeforeCompile = [&](unsigned I) {
    require(I == Leaf, "unexpected foreground compile");
    Compiler.dispatchCompileTask(I);
  };
  Hooks.BeforePublish = [&](unsigned) {
    waitForPublication(Compiler, Background + 2);
    require(Target(Leaf) && Target(Leaf) == Compiler.getGreedyRACodePtr(Leaf),
            "missing background body before foreground publication");
  };
  Peer::setHooks(Compiler, &Hooks);
  Call(A, Leaf, 13, 14);
  Peer::setHooks(Compiler, nullptr);
  Call(B, Leaf, 23, 24);
  require(Target(Leaf) && Target(Leaf) == Compiler.getGreedyRACodePtr(Leaf) &&
              Compiler.getForegroundCompileCount() == Foreground + 1 &&
              Compiler.getBackgroundCompileCount() == Background + 2 &&
              Compiler.getBackgroundPublishCount() == Background + 2,
          "foreground replaced or recompiled a background body");
  std::cout << "concurrent cold calls and publication races passed\n";
}
#endif

void checkCallsAndMemory(const std::string &Dir, RunMode Mode, bool Lazy) {
  RuntimeConfig Config;
  Config.Mode = Mode;
  Config.EnableMultipassLazy = Lazy;
  Config.DisableMultipassMultithread = !Lazy;
  Config.NumMultipassThreads = 2;
  Config.DisableWasmMemoryMap = true;
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Config.DisableWASI = true;
#endif
  auto RT = Runtime::newRuntime(Config);
  require(RT && RT->getConfig().Mode == Mode, "unexpected Wasm runtime mode");
  auto *Iso = RT->createManagedIsolation();
  require(Iso, "cannot create Wasm isolation");

  auto Calls = readFixture(Dir, "lazy_entry_seeds");
  auto Seeds = RT->loadModule("calls", Calls.data(), Calls.size());
  require(bool(Seeds), "cannot load calls");
  if (Lazy) {
    auto *Compiler = (*Seeds)->getLazyJITCompiler();
    require(Compiler && Compiler->hasBackgroundCompilePool(),
            "missing background compiler");
    // Start and the exported entry (including its alias) are the two seeds.
    waitForPublication(*Compiler, 2);
    require(Compiler->getForegroundCompileCount() == 0,
            "unexpected foreground compile before instantiation");
  }
  auto Entry = Iso->createInstance(**Seeds);
  require(bool(Entry), "cannot instantiate calls");
  auto CheckEntry = [&](zen::runtime::Instance &Inst, int X) {
    require(callI32(*RT, Inst, "entry", X) == 3 * X + 11 &&
                callI32(*RT, Inst, "entry_alias", X) == 3 * X + 11,
            "wrong direct or indirect call result");
  };
  for (int X : {0, 7, 42}) {
    CheckEntry(**Entry, X);
  }
  if (Lazy) {
    auto *Compiler = (*Seeds)->getLazyJITCompiler();
    const auto Compiles = Compiler->getForegroundCompileCount();
    require(Compiles > 0, "private callees never compiled on demand");
    auto Peer = Iso->createInstance(**Seeds);
    require(bool(Peer), "cannot instantiate second caller");
    // Share published code, not mutable instance state.
    std::atomic<unsigned> Ready{0};
    auto Run = [&](zen::runtime::Instance *Inst, int Base) {
      ++Ready;
      while (Ready.load() != 2) {
        std::this_thread::yield();
      }
      for (int I = 0; I < 64; ++I) {
        CheckEntry(*Inst, Base + I);
      }
    };
    std::thread Worker(Run, *Peer, 100);
    Run(*Entry, 0);
    Worker.join();
    require(Compiler->getForegroundCompileCount() == Compiles,
            "concurrent callers recompiled published bodies");
    std::cout << "background publication and concurrent reuse passed\n";
#ifdef ZEN_USE_LLVM_IR
    auto Cold = RT->loadModule("cold", Calls.data(), Calls.size());
    require(bool(Cold), "cannot load cold-call fixture");
    auto *ColdCompiler = (*Cold)->getLazyJITCompiler();
    require(ColdCompiler && ColdCompiler->hasBackgroundCompilePool(),
            "missing cold-call background compiler");
    waitForPublication(*ColdCompiler, 2);
    auto A = Iso->createInstance(**Cold);
    auto B = Iso->createInstance(**Cold);
    require(A && B, "cannot instantiate cold callers");
    checkColdCalls(*RT, *ColdCompiler, **A, **B);
#endif
  }

  auto AbiBytes = readFixture(Dir, "native_abi");
  auto Abi = RT->loadModule("abi", AbiBytes.data(), AbiBytes.size());
  require(bool(Abi), "cannot load ABI fixture");
  auto Caller = Iso->createInstance(**Abi);
  require(bool(Caller), "cannot instantiate ABI fixture");
  std::vector<TypedValue> Spills;
  require(RT->callWasmFunction(
              **Caller, "spills",
              {"1", "2", "3", "4", "5", "6", "7", "8", "9", "10"}, Spills) &&
              Spills.size() == 1 && Spills[0].Value.I32 == 34,
          "wrong stack arguments");
  require(callI32(*RT, **Caller, "dense", 0) == 13 &&
              callI32(*RT, **Caller, "dense", 1) == 23 &&
              callI32(*RT, **Caller, "dense", 2) == 37,
          "wrong br_table case");
  require((callI32(*RT, **Caller, "quiet", 0x7fa00000) & 0x7fc00000) ==
              0x7fc00000,
          "signaling NaN not quieted");

  auto Bytes = readFixture(Dir, "bucket_memory_grow");
  auto Mod = RT->loadModule("memory", Bytes.data(), Bytes.size());
  require(bool(Mod), "cannot load memory");
  auto Inst = Iso->createInstance(**Mod);
  require(bool(Inst), "cannot instantiate memory");
  require(callI32(*RT, **Inst, "read", 0) == 42, "wrong initial memory");
  std::vector<TypedValue> Results;
  require(RT->callWasmFunction(**Inst, "write", {"65535", "173"}, Results),
          "last-byte write failed");
  require(!RT->callWasmFunction(**Inst, "read", {"65536"}, Results) &&
              (*Inst)->getError().getCode() ==
                  zen::common::ErrorCode::OutOfBoundsMemory,
          "missing out-of-bounds trap");
  (*Inst)->clearError();
  require(callI32(*RT, **Inst, "grow", 1) == 1 &&
              callI32(*RT, **Inst, "read", 65535) == 173 &&
              callI32(*RT, **Inst, "read", 65536) == 0,
          "memory recovery or growth failed");
  std::cout << "direct and indirect calls, memory trap and growth passed\n";
}

const char *path(RunMode Mode, bool Lazy = false) {
  return Mode == RunMode::InterpMode ? "interp" : Lazy ? "lazy" : "eager";
}

void checkDeterminism(const std::string &Dir, RunMode Mode, bool Lazy) {
  using zen::common::ErrorCode;
  RuntimeConfig Config;
  Config.Mode = Mode;
  Config.EnableMultipassLazy = Lazy;
  Config.DisableMultipassMultithread = true;
  Config.DisableWasmMemoryMap = true;
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Config.DisableWASI = true;
#endif
  auto RT = Runtime::newRuntime(Config);
  require(RT && RT->getConfig().Mode == Mode, "unexpected execution mode");
  auto Bytes = readFixture(Dir, "determinism");
  auto Mod = RT->loadModule("determinism", Bytes.data(), Bytes.size());
  require(bool(Mod), "cannot load determinism fixture");
  auto *Iso = RT->createManagedIsolation();
  require(Iso, "cannot create isolation");
  auto Inst = Iso->createInstance(**Mod);
  require(bool(Inst), "cannot instantiate determinism fixture");
  auto *Compiler = Lazy ? (*Mod)->getLazyJITCompiler() : nullptr;
  require(!Lazy || Compiler, "missing lazy compiler");
  if (Mode == RunMode::MultipassMode && !Lazy)
    require((*Mod)->getJITCode() && (*Mod)->getJITCodeSize(),
            "missing eager code");
  constexpr uint32_t NaN32 = 0x7fc00000;
  constexpr uint64_t NaN64 = 0x7ff8000000000000;
  struct Case {
    const char *Name;
    uint64_t Input;
    uint64_t Expected;
    ErrorCode Trap = ErrorCode::NoError;
  };
  // Repeated inputs exercise the same published body, including after traps.
  constexpr Case Cases[] = {
      {"add32", 0xffc12345, NaN32},
      {"sub32", 0x7fa12345, NaN32},
      {"min32", 0x7fc12345, NaN32},
      {"neg32", 0x7fa12345, 0xffa12345},
      {"promote", 0xffc12345, NaN64},
      {"demote", 0xfff8123456789abc, NaN32},
      {"add64", 0x7ff0000000000001, NaN64},
      {"sqrt64", 0xbff0000000000000, NaN64},
      {"round64", 0xfff8123456789abc, NaN64},
      {"mul64", 0x8000000000000000, 0x8000000000000000},
      {"div32", 0x40400000, 0x3fc00000},
      {"loop", 0xffc12345, NaN32},
      {"store", 65535, 0, ErrorCode::OutOfBoundsMemory},
      {"read", 0, 65535},
      {"wrap", 0xffffffff, 65535},
      {"offset", 0xffffffff, 0, ErrorCode::OutOfBoundsMemory},
      {"quotient", 0x8000000000000000, 0, ErrorCode::IntegerOverflow},
      {"remainder", 0x8000000000000000, 0},
      {"rotate", 0x8000000000000001, 3},
      {"saturate", 0x7ff8000000000001, 0},
      {"saturate", 0x41f0000000000000, 0xffffffff},
      {"lookup", 42, 0x20000102},
      {"lookup", 43, 0, ErrorCode::OutOfBoundsMemory},
      {"lookup", 0, 129},
      {"div", 0, 0, ErrorCode::IntegerDivByZero},
  };
  std::unordered_set<uint32_t> Called;
  for (const auto &C : Cases) {
    uint32_t Index;
    require((*Mod)->getExportFunc(std::string(C.Name), Index), C.Name);
    if (Mode == RunMode::MultipassMode) {
      auto *Func = (*Inst)->getFunctionInst(Index);
      require(Func && Func->JITCodePtr, "missing JIT entry");
    }
    std::vector<TypedValue> Results;
    bool Success = RT->callWasmFunction(**Inst, C.Name,
                                        {std::to_string(C.Input)}, Results);
    Called.insert(Index);
    require(!Lazy || Compiler->getForegroundCompileCount() == Called.size(),
            "missing on-demand compilation");
    std::cout << path(Mode, Lazy) << "\twasm\t" << C.Name
              << "\tinput=" << C.Input;
    if (!Success) {
      auto Trap = (*Inst)->getError().getCode();
      std::cout << "\ttrap=" << static_cast<uint32_t>(Trap) << std::endl;
      require(C.Trap != ErrorCode::NoError && C.Trap == Trap, C.Name);
      (*Inst)->clearError();
      continue;
    }
    require(C.Trap == ErrorCode::NoError && Results.size() == 1, C.Name);
    const auto &Result = Results.front();
    bool Wide = Result.Type == zen::common::WASMType::I64;
    uint64_t Bits =
        Wide ? uint64_t(Result.Value.I64) : uint32_t(Result.Value.I32);
    std::cout << (Wide ? "\ti64=" : "\ti32=") << std::hex << Bits << std::dec
              << std::endl;
    require(Bits == C.Expected, C.Name);
  }
}

// 64 JUMPDEST, eight very-low operations and one word of memory.
constexpr int64_t CarryGas = 64 + 8 * 3 + 3;

// 64 JUMPDEST, PUSH1, cold SLOAD, POP, GAS, four very-low operations
// and one word of memory. At exactly this budget GAS must return 15.
constexpr int64_t StorageGas = 64 + 3 + 2100 + 2 + 2 + 4 * 3 + 3;

enum class Contract { Carry, StorageLog, Revert, StorageGasRead };

void checkEVM(RunMode Mode, int64_t Gas, Contract Test = Contract::Carry) {
  RuntimeConfig Config;
  Config.Mode = Mode;
  Config.DisableMultipassMultithread = true;
  Config.EnableEvmGasMetering = true;
  evmc::MockedHost Host;
  auto RT = Runtime::newEVMRuntime(Config, &Host);
  require(RT && RT->getConfig().Mode == Mode, "unexpected EVM runtime mode");

  // Exceed the small-contract interpreter threshold.
  std::vector<uint8_t> Code(64, 0x5b);
  const char *Name = "carry";
  const bool ReadsGas = Test == Contract::StorageGasRead;
  if (ReadsGas) {
    Name = "storage-gas";
    // Observe the gas reloaded after the runtime charges a cold slot.
    Code.insert(Code.end(), {0x60, 0, 0x54, 0x50, 0x5a});
  } else {
    // Add one to calldata[0] with a carry across a 64-bit limb.
    Code.insert(Code.end(), {0x60, 0, 0x35, 0x60, 1, 0x01});
  }
  Code.insert(Code.end(), {0x60, 0, 0x52});
  if (Test == Contract::StorageLog) {
    Name = "storage-log";
    // Clear slot 8 for a refund, store the result at 7 and emit LOG1.
    Host.accounts[evmc::address{0x42}].storage[evmc::bytes32{8}] =
        evmc::bytes32{1};
    Code.insert(Code.end(), {0x60, 0, 0x60, 8, 0x55});
    Code.insert(Code.end(), {0x60, 0, 0x51, 0x60, 7, 0x55, 0x60, 42, 0x60, 32,
                             0x60, 0, 0xa1});
  } else if (Test == Contract::Revert) {
    Name = "revert";
  }
  Code.insert(Code.end(), {0x60, 32, 0x60, 0});
  Code.push_back(Test == Contract::Revert ? 0xfd : 0xf3);
  constexpr auto Revision = EVMC_CANCUN;
  auto Mod = RT->loadEVMModule(Name, Code.data(), Code.size(), Revision);
  require(bool(Mod), "cannot load EVM bytecode");
  auto *Iso = RT->createManagedIsolation();
  require(Iso, "cannot create EVM isolation");
  auto Inst = Iso->createEVMInstance(**Mod, Gas);
  require(bool(Inst), "cannot instantiate EVM contract");
  (*Inst)->setRevision(Revision);
  std::vector<uint8_t> Input(32);
  std::fill(Input.end() - 8, Input.end(), 0xff);
  evmc_message Msg{};
  Msg.kind = EVMC_CALL;
  Msg.recipient.bytes[19] = 0x42;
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
  std::cout << path(Mode) << "\tevm\t" << Name << "\tgas=" << Gas
            << "\tstatus=" << int(Result.status_code)
            << "\tleft=" << Result.gas_left << "\trefund=" << Result.gas_refund
            << "\toutput=";
  if (Result.output_size)
    std::cout << evmc::hex({Result.output_data, Result.output_size});
  for (const auto &Log : Host.recorded_logs) {
    std::cout << "\tlog=" << evmc::hex(Log.creator) << ":"
              << evmc::hex(Log.data);
    for (const auto &Topic : Log.topics)
      std::cout << ":" << evmc::hex(Topic);
  }
  std::vector<std::string> Storage;
  for (const auto &[Address, Account] : Host.accounts) {
    for (const auto &[Key, Slot] : Account.storage)
      Storage.push_back(evmc::hex(Address) + ":" + evmc::hex(Key) + ":" +
                        evmc::hex(Slot.current));
  }
  std::sort(Storage.begin(), Storage.end());
  for (const auto &Slot : Storage)
    std::cout << "\tstorage=" << Slot;
  std::cout << std::endl;
  const bool Writes = Test == Contract::StorageLog;
  // MockedHost materializes a zero slot when SLOAD warms it.
  const size_t ExpectedSlots = Writes ? 2 : size_t(ReadsGas);
  require(Host.recorded_logs.size() == size_t(Writes) &&
              Storage.size() == ExpectedSlots,
          "unexpected host side effects");
  require(Result.gas_refund == (Writes ? 4800 : 0), "wrong gas refund");
  const auto Cost = ReadsGas ? StorageGas : CarryGas;
  if (Gas < Cost) {
    require(Result.status_code == EVMC_OUT_OF_GAS && Result.gas_left == 0 &&
                !Result.output_size,
            "expected EVM out-of-gas with no output");
    std::cout << "EVM out of gas at " << Gas << '\n';
    return;
  }
  require(Result.status_code ==
              (Test == Contract::Revert ? EVMC_REVERT : EVMC_SUCCESS),
          "EVM call failed");
  std::vector<uint8_t> Expected(32);
  if (ReadsGas)
    Expected.back() = 15;
  else
    Expected[23] = 1;
  require(Result.output_size == Expected.size() &&
              std::equal(Expected.begin(), Expected.end(), Result.output_data),
          "wrong EVM return data");
  if (Writes) {
    auto &Log = Host.recorded_logs.front();
    const std::vector<evmc::bytes32> Topics{evmc::bytes32{42}};
    require(Log.creator == evmc::address{Msg.recipient}, "wrong LOG1 creator");
    require(Log.topics == Topics, "wrong LOG1 topics");
    require(std::equal(Log.data.begin(), Log.data.end(), Expected.begin(),
                       Expected.end()),
            "wrong LOG1 data");
    require(Host.get_storage(Msg.recipient, evmc::bytes32{8}) ==
                evmc::bytes32{},
            "slot not cleared");
    auto Value = Host.get_storage(Msg.recipient, evmc::bytes32{7});
    require(std::equal(Expected.begin(), Expected.end(), Value.bytes),
            "wrong storage");
  }
  // Two cold SSTOREs, LOG1 with 32 bytes, seven PUSH1 and one MLOAD.
  require(Gas - Result.gas_left ==
              Cost + (Writes ? 5000 + 22100 + 1006 + 24 : 0),
          "wrong EVM gas");
}

} // namespace

int main(int Argc, char **Argv) {
  require(Argc == 2, "usage: nativeJitChecks <fixture-directory>");
  for (auto Mode : {RunMode::InterpMode, RunMode::MultipassMode}) {
    std::cout << (Mode == RunMode::InterpMode ? "interpreter" : "multipass")
              << std::endl;
    checkWasm(Argv[1], Mode, false);
    checkCallsAndMemory(Argv[1], Mode, false);
    checkEVM(Mode, 1000000);
    checkEVM(Mode, CarryGas);
    checkEVM(Mode, CarryGas - 1);
    checkEVM(Mode, StorageGas, Contract::StorageGasRead);
    checkEVM(Mode, StorageGas - 1, Contract::StorageGasRead);
    checkEVM(Mode, 1000000, Contract::StorageLog);
    checkEVM(Mode, 1000000, Contract::Revert);
    checkDeterminism(Argv[1], Mode, false);
  }
  std::cout << "lazy" << std::endl;
  checkDeterminism(Argv[1], RunMode::MultipassMode, true);
  checkWasm(Argv[1], RunMode::MultipassMode, true);
  checkCallsAndMemory(Argv[1], RunMode::MultipassMode, true);
}
