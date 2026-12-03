// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "singlepass/singlepass.h"

#include "common/errors.h"
#include "platform/map.h"
#include "runtime/memory.h"
#include "runtime/module.h"
#include "singlepass/common/compiler.h"
#include "utils/statistics.h"

#ifdef ZEN_BUILD_TARGET_X86_64
#include "singlepass/x64/compiler.h"
#elif defined(ZEN_BUILD_TARGET_AARCH64)
#include "singlepass/a64/compiler.h"
#else
#error "unsupported cpu architecture"
#endif

#ifdef ZEN_ENABLE_LINUX_PERF
#include "utils/perf.h"
#endif

#if defined(__linux__) && defined(ZEN_BUILD_TARGET_X86_64) &&                  \
    !defined(ZEN_ENABLE_SGX) && !defined(ZEN_ENABLE_SINGLEPASS_JIT_LOGGING)
#define ZEN_SINGLEPASS_PARALLEL_COMPILE
#include <future>
#include <sched.h>
#include <system_error>
#endif

namespace zen::singlepass {

using namespace common;
using namespace runtime;

static constexpr uint32_t MinGroupedFunctions = 128;
static constexpr uint32_t MaxFunctionsPerGroup = 64;
static constexpr uint64_t MaxWasmBytesPerGroup = 512 * 1024;

// Choose the same code groups regardless of thread availability. Bound both
// the number of functions and guest bytes held by any one assembler buffer.
static std::vector<uint32_t> getGroupStarts(const Module &Mod) {
  const uint32_t NumFunctions = Mod.getNumInternalFunctions();
#ifdef ZEN_SINGLEPASS_PARALLEL_COMPILE
  constexpr bool SupportsGroups = true;
#else
  constexpr bool SupportsGroups = false;
#endif
  std::vector<uint32_t> Starts;
  if (!SupportsGroups || NumFunctions < MinGroupedFunctions) {
    Starts.reserve(size_t{NumFunctions} + 1);
    for (uint32_t I = 0; I < NumFunctions; ++I) {
      Starts.push_back(I);
    }
  } else {
    const uint32_t First = Mod.getNumImportFunctions();
    for (uint32_t Begin = 0; Begin < NumFunctions;) {
      Starts.push_back(Begin);
      uint64_t Bytes = Mod.getCodeEntry(First + Begin)->CodeSize;
      uint32_t End = Begin + 1;
      while (End < NumFunctions && End - Begin < MaxFunctionsPerGroup) {
        uint32_t NextBytes = Mod.getCodeEntry(First + End)->CodeSize;
        if (Bytes + NextBytes > MaxWasmBytesPerGroup) {
          break;
        }
        Bytes += NextBytes;
        ++End;
      }
      Begin = End;
    }
  }
  Starts.push_back(NumFunctions);
  return Starts;
}

#ifdef ZEN_SINGLEPASS_PARALLEL_COMPILE
static uint32_t findCompileSplit(const Module &Mod,
                                 const std::vector<uint32_t> &GroupStarts) {
  const uint32_t NumFunctions = Mod.getNumInternalFunctions();
  const uint32_t NumGroups = GroupStarts.size() - 1;
  if (NumFunctions < MinGroupedFunctions || NumGroups < 2) {
    return NumGroups;
  }
  const uint32_t First = Mod.getNumImportFunctions();
  const auto *Last = Mod.getCodeEntry(First + NumFunctions - 1);
  const uint32_t Start = Mod.getCodeEntry(First)->CodeOffset;
  const uint64_t End = uint64_t{Last->CodeOffset} + Last->CodeSize;
  if (End - Start < 64 * 1024) {
    return NumGroups;
  }
  cpu_set_t CPUs;
  if (sched_getaffinity(0, sizeof(CPUs), &CPUs) != 0 || CPU_COUNT(&CPUs) < 2) {
    return NumGroups;
  }

  const uint64_t Midpoint = Start + (End - Start) / 2;
  auto GroupOffset = [&](uint32_t I) {
    return uint64_t{Mod.getCodeEntry(First + GroupStarts[I])->CodeOffset};
  };
  uint32_t Low = 1;
  uint32_t High = NumGroups - 1;
  while (Low < High) {
    const uint32_t Mid = Low + (High - Low) / 2;
    if (GroupOffset(Mid) < Midpoint) {
      Low = Mid + 1;
    } else {
      High = Mid;
    }
  }
  if (Low > 1 && GroupOffset(Low) > Midpoint &&
      GroupOffset(Low) - Midpoint > Midpoint - GroupOffset(Low - 1)) {
    --Low;
  }
  return Low;
}
#endif

static void checkAsmJit(asmjit::Error Err) {
  if (Err != asmjit::kErrorOk) {
    throw getErrorWithExtraMessage(ErrorCode::AsmJitFailed,
                                   asmjit::DebugUtils::errorAsString(Err));
  }
}

void JITCompiler::compile(Module *Mod) {
  auto &Stats = Mod->getRuntime()->getStatistics();
  auto Timer = Stats.startRecord(utils::StatisticPhase::JITCompilation);

#ifdef ZEN_BUILD_TARGET_X86_64
  OnePassCompiler<X86OnePassCompiler> Compiler;
#elif defined(ZEN_BUILD_TARGET_AARCH64)
  OnePassCompiler<A64OnePassCompiler> Compiler;
#else
#error "unsupported cpu architecture"
#endif

  asmjit::Environment Env = asmjit::Environment::host();

  JITCompilerContext Ctx = {
      .Mod = Mod,
      .UseSoftMemCheck = Mod->checkUseSoftLinearMemoryCheck(),
  };
  Compiler.initModule(&Ctx);

  const uint32_t NumImportFunctions = Mod->getNumImportFunctions();
  const uint32_t NumInternalFunctions = Mod->getNumInternalFunctions();
  ZEN_ASSERT(NumInternalFunctions > 0);

  OnePassErrorHandler ErrHandler;
#ifdef ZEN_ENABLE_SINGLEPASS_JIT_LOGGING
  asmjit::FileLogger Logger(stdout);
#endif
  const auto GroupStarts = getGroupStarts(*Mod);
  const uint32_t NumGroups = GroupStarts.size() - 1;
  std::vector<asmjit::CodeHolder> CodeHolders(NumGroups);
  std::vector<size_t> FunctionOffsets(NumInternalFunctions);
#ifdef ZEN_ENABLE_LINUX_PERF
  std::vector<size_t> CodeSizes(NumInternalFunctions);
#endif

  using FunctionCompiler = decltype(Compiler);
  auto CompileRange = [&](FunctionCompiler &RangeCompiler,
                          JITCompilerContext &RangeCtx, uint32_t Begin,
                          uint32_t End) {
    size_t RangeSize = 0;
    for (uint32_t Group = Begin; Group < End; ++Group) {
      auto &Holder = CodeHolders[Group];
      checkAsmJit(Holder.init(Env));
#ifdef ZEN_ENABLE_SINGLEPASS_JIT_LOGGING
      Holder.setLogger(&Logger);
#endif
      Holder.setErrorHandler(&ErrHandler);
      for (uint32_t I = GroupStarts[Group]; I < GroupStarts[Group + 1]; ++I) {
        uint32_t FuncIdx = I + NumImportFunctions;
        RangeCtx.FuncType = Mod->getFunctionType(FuncIdx);
        RangeCtx.Func = Mod->getCodeEntry(FuncIdx);
        ZEN_ASSERT(RangeCtx.FuncType && RangeCtx.Func);
        RangeCtx.InternalFuncIdx = I;
        FunctionOffsets[I] = Holder.textSection()->bufferSize();
#ifdef ZEN_ENABLE_SINGLEPASS_JIT_LOGGING
        ZEN_LOG_DEBUG("########## Function[%d] ##########\n", I);
#endif
        RangeCompiler.compile(&Holder);
#ifdef ZEN_ENABLE_SINGLEPASS_JIT_LOGGING
        ZEN_LOG_DEBUG("\n\n");
#endif
#ifdef ZEN_ENABLE_LINUX_PERF
        CodeSizes[I] = Holder.textSection()->bufferSize() - FunctionOffsets[I];
#endif
      }
      checkAsmJit(Holder.flatten());
      checkAsmJit(Holder.resolveUnresolvedLinks());
      RangeSize += Holder.codeSize();
    }
    return RangeSize;
  };

#ifdef ZEN_SINGLEPASS_PARALLEL_COMPILE
  FunctionCompiler Worker;
  JITCompilerContext WorkerCtx = Ctx;
  uint32_t Split = findCompileSplit(*Mod, GroupStarts);
  std::future<size_t> Task;
  if (Split < NumGroups) {
    try {
      Task = std::async(std::launch::async, [&] {
        Worker.initModule(&WorkerCtx);
        return CompileRange(Worker, WorkerCtx, Split, NumGroups);
      });
    } catch (const std::system_error &) {
      Split = NumGroups;
    }
  }
  size_t CodeSize = CompileRange(Compiler, Ctx, 0, Split);
  if (Task.valid()) {
    CodeSize += Task.get();
  }
#else
  size_t CodeSize = CompileRange(Compiler, Ctx, 0, NumGroups);
#endif

  // allocate an executable memory buffer
  ZEN_ASSERT(CodeSize <= UINT32_MAX);
  auto &CodeMemPool = Mod->getJITCodeMemPool();
  void *JITCode = CodeMemPool.allocate(CodeSize);
  if (CodeSize > 0 && !JITCode) {
    throw getErrorWithPhase(ErrorCode::MmapFailed, ErrorPhase::Compilation);
  }

  // Publish entry points in module order before applying direct calls.
  size_t CodeOffset = 0;
  for (uint32_t Group = 0; Group < NumGroups; ++Group) {
    auto &Holder = CodeHolders[Group];
    auto *GroupCode = static_cast<uint8_t *>(JITCode) + CodeOffset;
    // Relocation can shrink the address table. Keep the reserved group extent
    // so following groups always start at their original boundaries.
    CodeOffset += Holder.codeSize();
    checkAsmJit(Holder.relocateToBase(reinterpret_cast<uint64_t>(GroupCode)));
    checkAsmJit(
        Holder.copyFlattenedData(GroupCode, Holder.codeSize(),
                                 asmjit::CopySectionFlags::kPadSectionBuffer));
    for (uint32_t I = GroupStarts[Group]; I < GroupStarts[Group + 1]; ++I) {
      auto *Func = Mod->getCodeEntry(I + NumImportFunctions);
      ZEN_ASSERT(Func);
      Func->JITCodePtr = GroupCode + FunctionOffsets[I];
    }
  }

  // do some code patching
  Compiler.finalizeModule();
#ifdef ZEN_SINGLEPASS_PARALLEL_COMPILE
  if (Split < NumGroups) {
    Worker.finalizeModule();
  }
#endif

#ifdef ZEN_ENABLE_LINUX_PERF
  utils::JitDumpWriter DumpWriter;
  for (uint32_t I = 0; I < NumInternalFunctions; ++I) {
    uint32_t RealFuncIdx = NumImportFunctions + I;
    CodeEntry *Func = Mod->getCodeEntry(RealFuncIdx);
    DumpWriter.writeFunc(Mod->getWasmFuncDebugName(RealFuncIdx),
                         reinterpret_cast<uint64_t>(Func->JITCodePtr),
                         CodeSizes[I]);
  }
#endif

  platform::mprotect(JITCode, CodeSize, PROT_READ | PROT_EXEC);
  Mod->setJITCodeAndSize(JITCode, CodeSize);

  Stats.stopRecord(Timer);
}

} // namespace zen::singlepass
