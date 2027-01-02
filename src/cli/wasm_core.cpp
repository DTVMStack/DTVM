// Copyright (C) 2021-2027 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "cli/wasm_core.h"
#include "runtime/instance.h"
#include "runtime/runtime.h"
#include "utils/unicode.h"
#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#include <vector>

namespace zen::cli {
namespace {
using Bytes = std::vector<uint8_t>;

void appendU32(Bytes &Out, uint32_t Value) {
  while (Value >= 128) {
    Out.push_back((Value & 127) | 128);
    Value >>= 7;
  }
  Out.push_back(Value);
}

void appendName(Bytes &Out, const std::string &Name) {
  appendU32(Out, Name.size());
  Out.insert(Out.end(), Name.begin(), Name.end());
}

void appendSection(Bytes &Out, uint8_t Id, const Bytes &Payload) {
  Out.push_back(Id);
  appendU32(Out, Payload.size());
  Out.insert(Out.end(), Payload.begin(), Payload.end());
}

Bytes custom(const std::string &Name) {
  Bytes Payload;
  appendName(Payload, Name);
  return Payload;
}

// https://github.com/WebAssembly/tool-conventions/blob/main/Coredump.md
Bytes encode(const std::string &ModuleName, const runtime::Instance &Inst,
             const runtime::WasmTrapTrace &Trace) {
  Bytes Out = {0, 'a', 's', 'm', 1, 0, 0, 0};
  auto Core = custom("core");
  Core.push_back(0);
  appendName(Core, ModuleName);
  appendSection(Out, 0, Core);

  auto Modules = custom("coremodules");
  Modules.insert(Modules.end(), {1, 0});
  appendName(Modules, ModuleName);
  appendSection(Out, 0, Modules);

  auto Instances = custom("coreinstances");
  Instances.insert(Instances.end(), {1, 0, 0}); // one instance of module 0
  if (Inst.hasMemory()) {
    Instances.insert(Instances.end(), {1, 0}); // memory 0
  } else {
    Instances.push_back(0);
  }
  Instances.push_back(0); // no globals
  appendSection(Out, 0, Instances);

  auto Stack = custom("corestack");
  Stack.push_back(0);
  appendName(Stack, "main");
  appendU32(Stack, Trace.Count);
  for (uint32_t I = 0; I < Trace.Count; ++I) {
    Stack.insert(Stack.end(), {0, 0}); // frame in instance 0
    appendU32(Stack, Trace.Functions[I]);
    Stack.insert(Stack.end(), {0, 0, 0}); // unknown PC, no locals or operands
  }
  appendSection(Out, 0, Stack);

  auto Trap = custom("dtvm.trap");
  appendName(Trap, Inst.getError().getMessage());
  appendSection(Out, 0, Trap);

  if (Inst.hasMemory()) {
    const auto &Mem = Inst.getDefaultMemoryInst();
    Bytes Memory = {1, 0};
    appendU32(Memory, Mem.CurPages);
    appendSection(Out, 5, Memory);

    // Bound the snapshot even when the guest has grown memory to its limit.
    constexpr uint32_t MaxBytes = 1 << 20;
    uint32_t Size = std::min<uint64_t>(Mem.MemSize, MaxBytes);
    if (Size) {
      Bytes Data = {1, 0, 0x41, 0, 0x0b}; // active segment at i32.const 0
      appendU32(Data, Size);
      Data.insert(Data.end(), Mem.MemBase, Mem.MemBase + Size);
      appendSection(Out, 11, Data);
    }
  }
  return Out;
}
} // namespace

bool writeWasmCore(const std::string &Path, const std::string &ModuleName,
                   const runtime::Instance &Inst,
                   const runtime::WasmTrapTrace &Trace) noexcept {
  Bytes Data;
  try {
    // POSIX paths need not be valid Wasm names.
    bool ValidName = utils::validateUTF8String(
        reinterpret_cast<const uint8_t *>(ModuleName.data()),
        ModuleName.size());
    Data = encode(ValidName ? ModuleName : "<unknown>", Inst, Trace);
  } catch (...) {
    return false;
  }
  int FD = open(Path.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (FD < 0) {
    return false;
  }
  size_t Offset = 0;
  while (Offset < Data.size()) {
    ssize_t N = write(FD, Data.data() + Offset, Data.size() - Offset);
    if (N < 0 && errno == EINTR) {
      continue;
    }
    if (N <= 0) {
      break;
    }
    Offset += N;
  }
  return close(FD) == 0 && Offset == Data.size();
}
} // namespace zen::cli
