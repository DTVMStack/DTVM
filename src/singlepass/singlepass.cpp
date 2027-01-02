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
#include <mutex>
#include <unistd.h>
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
#include <mutex>
#include <sched.h>
#include <system_error>
#ifndef ZEN_ENABLE_LINUX_PERF
#define ZEN_SINGLEPASS_LAZY_COMPILE
#endif
#endif

namespace zen::singlepass {

using namespace common;
using namespace runtime;

static constexpr uint32_t MinGroupedFunctions = 128;
static constexpr uint32_t MaxFunctionsPerGroup = 64;
static constexpr uint64_t MaxWasmBytesPerGroup = 512 * 1024;
#ifdef ZEN_SINGLEPASS_LAZY_COMPILE
static constexpr uint32_t MinLazySinglepassFunctions = 64;
#endif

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

#ifdef ZEN_SINGLEPASS_LAZY_COMPILE
static uint64_t compileSinglepassOnRequestTrampoline(Instance *Inst,
                                                     uint8_t *NextStubPtr) {
  auto *Compiler = Inst->getModule()->getLazySinglepassCompiler();
  ZEN_ASSERT(Compiler);
  return reinterpret_cast<uint64_t>(
      Compiler->compileFunctionOnRequest(NextStubPtr));
}

struct LazySinglepassCompiler::Impl {
  static constexpr size_t EachStubCodeSize = 16;

  Module *Mod = nullptr;
  uint8_t *CodeRangeStart = nullptr;
  uint8_t *ResolverPtr = nullptr;
  uint8_t *StubsBase = nullptr;
  size_t TotalStubCodeSize = 0;
  uint8_t *CodeSlabCursor = nullptr;
  uint8_t *CodeSlabEnd = nullptr;
  std::vector<uint8_t *> CompiledBodies;
  std::mutex CompileMtx;
  OnePassCompiler<X86OnePassCompiler> Compiler;
  JITCompilerContext Ctx = {};
  asmjit::Environment Env = asmjit::Environment::host();
  asmjit::CodeHolder Holder;
  OnePassErrorHandler ErrHandler;

  explicit Impl(Module *M) : Mod(M) {
    Ctx.Mod = M;
    Ctx.UseSoftMemCheck = M->checkUseSoftLinearMemoryCheck();
    Compiler.initModule(&Ctx);
  }

  uint8_t *allocateCodeBytes(size_t CodeSize) {
    constexpr size_t FuncAlign = 16;
    constexpr size_t SlabGranularity = 64 * 1024;
    const size_t AllocBytes =
        ZEN_ALIGN(std::max<size_t>(CodeSize, 1), FuncAlign);
    if (!CodeSlabCursor ||
        static_cast<size_t>(CodeSlabEnd - CodeSlabCursor) < AllocBytes) {
      const size_t SlabSize = ZEN_ALIGN(std::max(AllocBytes, SlabGranularity),
                                        CodeMemPool::PageSize);
      auto &CodeMemPool = Mod->getJITCodeMemPool();
      uint8_t *Slab = static_cast<uint8_t *>(
          CodeMemPool.allocate(SlabSize, CodeMemPool::PageSize));
      if (!Slab) {
        throw getErrorWithPhase(ErrorCode::MmapFailed, ErrorPhase::Compilation);
      }
      platform::mprotect(Slab, SlabSize, PROT_READ | PROT_WRITE | PROT_EXEC);
      CodeSlabCursor = Slab;
      CodeSlabEnd = Slab + SlabSize;
      Mod->setJITCodeAndSize(CodeRangeStart,
                             static_cast<size_t>(CodeSlabEnd - CodeRangeStart));
    }
    uint8_t *Ptr = CodeSlabCursor;
    CodeSlabCursor += AllocBytes;
    return Ptr;
  }

  void precompileStubs() {
    const uint32_t NumImportFunctions = Mod->getNumImportFunctions();
    const uint32_t NumInternalFunctions = Mod->getNumInternalFunctions();
    ZEN_ASSERT(NumInternalFunctions > 0);
    CompiledBodies.assign(NumInternalFunctions, nullptr);

    auto &CodeMemPool = Mod->getJITCodeMemPool();

    // 1. Emit the x86-64 Singlepass lazy resolver (saves all GPRs + FXSAVE64,
    // passes Instance* from r15 and NextStubPtr from [rbp+8], overwrites
    // [rbp+8] with the compiled body, restores state, and jumps via ret).
    {
      asmjit::CodeHolder ResHolder;
      checkAsmJit(ResHolder.init(Env));
      ResHolder.setErrorHandler(&ErrHandler);
      asmjit::x86::Assembler A(&ResHolder);
      using namespace asmjit::x86;
      A.push(rbp);
      A.mov(rbp, rsp);
      A.push(rax);
      A.push(rbx);
      A.push(rcx);
      A.push(rdx);
      A.push(rdi);
      A.push(rsi);
      A.push(r8);
      A.push(r9);
      A.push(r10);
      A.push(r11);
      A.push(r12);
      A.push(r13);
      A.push(r14);
      A.push(r15);
      A.sub(rsp, 520);
      A.fxsave64(ptr(rsp));
      A.mov(rdi, r15);
      A.mov(rsi, qword_ptr(rbp, 8));
      A.mov(rax,
            reinterpret_cast<uint64_t>(compileSinglepassOnRequestTrampoline));
      A.call(rax);
      A.mov(qword_ptr(rbp, 8), rax);
      A.fxrstor64(ptr(rsp));
      A.add(rsp, 520);
      A.pop(r15);
      A.pop(r14);
      A.pop(r13);
      A.pop(r12);
      A.pop(r11);
      A.pop(r10);
      A.pop(r9);
      A.pop(r8);
      A.pop(rsi);
      A.pop(rdi);
      A.pop(rdx);
      A.pop(rcx);
      A.pop(rbx);
      A.pop(rax);
      A.pop(rbp);
      A.ret();

      checkAsmJit(ResHolder.flatten());
      checkAsmJit(ResHolder.resolveUnresolvedLinks());
      size_t ResSize = ResHolder.codeSize();
      size_t ResAligned = ZEN_ALIGN(ResSize, CodeMemPool::PageSize);
      ResolverPtr = static_cast<uint8_t *>(
          CodeMemPool.allocate(ResAligned, CodeMemPool::PageSize));
      if (!ResolverPtr) {
        throw getErrorWithPhase(ErrorCode::MmapFailed, ErrorPhase::Compilation);
      }
      CodeRangeStart = ResolverPtr;
      checkAsmJit(
          ResHolder.relocateToBase(reinterpret_cast<uint64_t>(ResolverPtr)));
      checkAsmJit(ResHolder.copyFlattenedData(
          ResolverPtr, ResSize, asmjit::CopySectionFlags::kPadSectionBuffer));
      platform::mprotect(ResolverPtr, ResAligned, PROT_READ | PROT_EXEC);
    }

    // 2. Emit 16-byte stubs: `jmp +0` (5B), `call Resolver` (5B), 6x `int3`.
    TotalStubCodeSize = ZEN_ALIGN(
        size_t{NumInternalFunctions} * EachStubCodeSize, CodeMemPool::PageSize);
    StubsBase = static_cast<uint8_t *>(
        CodeMemPool.allocate(TotalStubCodeSize, CodeMemPool::PageSize));
    if (!StubsBase) {
      throw getErrorWithPhase(ErrorCode::MmapFailed, ErrorPhase::Compilation);
    }
    platform::mprotect(StubsBase, TotalStubCodeSize, PROT_WRITE);

    for (uint32_t I = 0; I < NumInternalFunctions; ++I) {
      uint8_t *Stub = StubsBase + size_t{I} * EachStubCodeSize;
      Stub[0] = 0xe9; // jmp rel32 (initially +0 -> falls into call Resolver)
      std::memset(Stub + 1, 0, 4);
      Stub[5] = 0xe8; // call rel32
      int64_t CallRel = ResolverPtr - (Stub + 10);
      ZEN_ASSERT(INT32_MIN <= CallRel && CallRel <= INT32_MAX);
      int32_t CallRel32 = static_cast<int32_t>(CallRel);
      std::memcpy(Stub + 6, &CallRel32, 4);
      std::memset(Stub + 10, 0xcc, EachStubCodeSize - 10);

      CodeEntry *Func = Mod->getCodeEntry(NumImportFunctions + I);
      ZEN_ASSERT(Func);
      Func->JITCodePtr = Stub;
    }

    platform::mprotect(StubsBase, TotalStubCodeSize,
                       PROT_READ | PROT_WRITE | PROT_EXEC);
    Mod->setJITCodeAndSize(
        CodeRangeStart,
        static_cast<size_t>((StubsBase + TotalStubCodeSize) - CodeRangeStart));
  }

  uint8_t *compileFunctionOnRequest(uint8_t *NextStubPtr) {
    uint8_t *StubPtr = NextStubPtr - 10;
    ZEN_ASSERT(StubPtr >= StubsBase);
    ZEN_ASSERT((StubPtr - StubsBase) % EachStubCodeSize == 0);
    const uint32_t FuncIdx =
        static_cast<uint32_t>((StubPtr - StubsBase) / EachStubCodeSize);
    ZEN_ASSERT(FuncIdx < Mod->getNumInternalFunctions());

    std::lock_guard<std::mutex> Lock(CompileMtx);
    if (CompiledBodies[FuncIdx]) {
      return CompiledBodies[FuncIdx];
    }

    auto &Stats = Mod->getRuntime()->getStatistics();
    auto Timer = Stats.startRecord(utils::StatisticPhase::JITLazyFgCompilation);

    const uint32_t RealFuncIdx = FuncIdx + Mod->getNumImportFunctions();
    Ctx.FuncType = Mod->getFunctionType(RealFuncIdx);
    Ctx.Func = Mod->getCodeEntry(RealFuncIdx);
    ZEN_ASSERT(Ctx.FuncType && Ctx.Func);
    Ctx.InternalFuncIdx = FuncIdx;

    Holder.reset(asmjit::ResetPolicy::kSoft);
    checkAsmJit(Holder.init(Env));
    Holder.setErrorHandler(&ErrHandler);
    Compiler.compile(&Holder);
    checkAsmJit(Holder.flatten());
    checkAsmJit(Holder.resolveUnresolvedLinks());

    const size_t CodeSize = Holder.codeSize();
    uint8_t *BodyPtr = allocateCodeBytes(CodeSize);

    checkAsmJit(Holder.relocateToBase(reinterpret_cast<uint64_t>(BodyPtr)));
    checkAsmJit(Holder.copyFlattenedData(
        BodyPtr, CodeSize, asmjit::CopySectionFlags::kPadSectionBuffer));
    Compiler.finalizeFunction(BodyPtr, CompiledBodies);

    CompiledBodies[FuncIdx] = BodyPtr;

    // Atomically patch Stub's 5-byte `jmp rel32` to jump straight to BodyPtr.
    int64_t JmpRel = BodyPtr - (StubPtr + 5);
    ZEN_ASSERT(INT32_MIN <= JmpRel && JmpRel <= INT32_MAX);
    int32_t JmpRel32 = static_cast<int32_t>(JmpRel);
    __atomic_store_n(reinterpret_cast<int32_t *>(StubPtr + 1), JmpRel32,
                     __ATOMIC_RELEASE);

    Stats.stopRecord(Timer);
    return BodyPtr;
  }
};

LazySinglepassCompiler::LazySinglepassCompiler(Module *Mod)
    : State(std::make_unique<Impl>(Mod)) {}
LazySinglepassCompiler::~LazySinglepassCompiler() = default;
void LazySinglepassCompiler::precompileStubs() { State->precompileStubs(); }
uint8_t *
LazySinglepassCompiler::compileFunctionOnRequest(uint8_t *NextStubPtr) {
  return State->compileFunctionOnRequest(NextStubPtr);
}

#else
struct LazySinglepassCompiler::Impl {};
LazySinglepassCompiler::LazySinglepassCompiler(Module *) {}
LazySinglepassCompiler::~LazySinglepassCompiler() = default;
void LazySinglepassCompiler::precompileStubs() {}
uint8_t *LazySinglepassCompiler::compileFunctionOnRequest(uint8_t *) {
  ZEN_UNREACHABLE();
}

#endif

#if defined(ZEN_SINGLEPASS_LAZY_COMPILE) || defined(ZEN_BUILD_TARGET_AARCH64)
struct Tier0SinglepassCompiler::Impl {
  Module *Mod = nullptr;
#ifdef ZEN_SINGLEPASS_LAZY_COMPILE
  uint8_t *CodeSlabCursor = nullptr;
  uint8_t *CodeSlabEnd = nullptr;
#endif
  std::vector<uint8_t *> CompiledBodies;
  std::deque<OSRLoopSite> OSRSites;
  std::mutex CompileMtx;
#ifdef ZEN_SINGLEPASS_LAZY_COMPILE
  OnePassCompiler<X86OnePassCompiler> Compiler;
#endif
  JITCompilerContext Ctx = {};
  asmjit::Environment Env = asmjit::Environment::host();
  asmjit::CodeHolder Holder;
  OnePassErrorHandler ErrHandler;

  explicit Impl(Module *M, bool EnableLoopOSR, int64_t OSRThreshold,
                OSRRequestFn RequestFn)
      : Mod(M), CompiledBodies(M->getNumInternalFunctions(), nullptr) {
    Ctx.Mod = M;
    Ctx.UseSoftMemCheck = M->checkUseSoftLinearMemoryCheck();
    Ctx.SelfContainedABI = true;
    Ctx.EnableLoopOSR = EnableLoopOSR && RequestFn != nullptr;
    Ctx.OSRThreshold = OSRThreshold;
    Ctx.RequestOSR = RequestFn;
    Ctx.OSRSites = &OSRSites;
#ifdef ZEN_SINGLEPASS_LAZY_COMPILE
    Compiler.initModule(&Ctx);
#endif
  }

#ifdef ZEN_SINGLEPASS_LAZY_COMPILE
  uint8_t *allocateCodeBytes(size_t CodeSize) {
    constexpr size_t FuncAlign = 16;
    constexpr size_t SlabGranularity = 64 * 1024;
    const size_t AllocBytes =
        ZEN_ALIGN(std::max<size_t>(CodeSize, 1), FuncAlign);
    if (!CodeSlabCursor ||
        static_cast<size_t>(CodeSlabEnd - CodeSlabCursor) < AllocBytes) {
      const size_t SlabSize = ZEN_ALIGN(std::max(AllocBytes, SlabGranularity),
                                        CodeMemPool::PageSize);
      auto &CodeMemPool = Mod->getJITCodeMemPool();
      uint8_t *Slab = static_cast<uint8_t *>(
          CodeMemPool.allocate(SlabSize, CodeMemPool::PageSize));
      if (!Slab) {
        throw getErrorWithPhase(ErrorCode::MmapFailed, ErrorPhase::Compilation);
      }
      platform::mprotect(Slab, SlabSize, PROT_READ | PROT_WRITE | PROT_EXEC);
      CodeSlabCursor = Slab;
      CodeSlabEnd = Slab + SlabSize;
    }
    uint8_t *Ptr = CodeSlabCursor;
    CodeSlabCursor += AllocBytes;
    return Ptr;
  }

#endif

  uint8_t *compileFunction(uint32_t FuncIdx) {
    ZEN_ASSERT(FuncIdx < Mod->getNumInternalFunctions());
    std::lock_guard<std::mutex> Lock(CompileMtx);
    if (CompiledBodies[FuncIdx]) {
      return CompiledBodies[FuncIdx];
    }

    const uint32_t RealFuncIdx = FuncIdx + Mod->getNumImportFunctions();
    Ctx.FuncType = Mod->getFunctionType(RealFuncIdx);
    Ctx.Func = Mod->getCodeEntry(RealFuncIdx);
    ZEN_ASSERT(Ctx.FuncType && Ctx.Func);
    Ctx.InternalFuncIdx = FuncIdx;

    const size_t OSRSitesBefore = OSRSites.size();
    try {
      Holder.reset(asmjit::ResetPolicy::kSoft);
      checkAsmJit(Holder.init(Env));
      Holder.setErrorHandler(&ErrHandler);
#ifdef ZEN_BUILD_TARGET_AARCH64
      OnePassCompiler<A64OnePassCompiler> Compiler;
      Compiler.initModule(&Ctx);
      if (!Compiler.compile(&Holder) || OSRSites.size() == OSRSitesBefore) {
        OSRSites.resize(OSRSitesBefore);
        return nullptr;
      }
#else
      Compiler.compile(&Holder);
#endif
      checkAsmJit(Holder.flatten());
      checkAsmJit(Holder.resolveUnresolvedLinks());

      const size_t CodeSize = Holder.codeSize();
#ifdef ZEN_BUILD_TARGET_AARCH64
      const size_t Page = getpagesize();
      const size_t Bytes = ZEN_ALIGN(CodeSize, Page);
      auto *BodyPtr = static_cast<uint8_t *>(
          Mod->getJITCodeMemPool().allocate(Bytes, Page));
      platform::mprotect(BodyPtr, Bytes, PROT_READ | PROT_WRITE);
#else
      uint8_t *BodyPtr = allocateCodeBytes(CodeSize);
#endif

      checkAsmJit(Holder.relocateToBase(reinterpret_cast<uint64_t>(BodyPtr)));
      checkAsmJit(Holder.copyFlattenedData(
          BodyPtr, CodeSize, asmjit::CopySectionFlags::kPadSectionBuffer));
#ifdef ZEN_BUILD_TARGET_AARCH64
      platform::mprotect(BodyPtr, Bytes, PROT_READ | PROT_EXEC);
      auto *Start = reinterpret_cast<char *>(BodyPtr);
      __builtin___clear_cache(Start, Start + CodeSize);
#else
      Compiler.finalizeFunctionToStubs(BodyPtr);
#endif

      CompiledBodies[FuncIdx] = BodyPtr;
      return BodyPtr;
    } catch (...) {
      OSRSites.resize(OSRSitesBefore);
#ifdef ZEN_SINGLEPASS_LAZY_COMPILE
      Compiler.clearPatchInfos();
#endif
      throw;
    }
  }
};

Tier0SinglepassCompiler::Tier0SinglepassCompiler(Module *Mod,
                                                 bool EnableLoopOSR,
                                                 int64_t OSRThreshold,
                                                 OSRRequestFn RequestFn)
    : State(std::make_unique<Impl>(Mod, EnableLoopOSR, OSRThreshold,
                                   RequestFn)) {}
Tier0SinglepassCompiler::~Tier0SinglepassCompiler() = default;
bool Tier0SinglepassCompiler::isSupported() { return true; }
uint8_t *Tier0SinglepassCompiler::compileFunction(uint32_t FuncIdx) {
  return State->compileFunction(FuncIdx);
}
size_t Tier0SinglepassCompiler::getNumOSRSites() const {
  std::lock_guard<std::mutex> Lock(State->CompileMtx);
  return State->OSRSites.size();
}
#else
struct Tier0SinglepassCompiler::Impl {};
Tier0SinglepassCompiler::Tier0SinglepassCompiler(Module *, bool, int64_t,
                                                 OSRRequestFn) {}
Tier0SinglepassCompiler::~Tier0SinglepassCompiler() = default;
bool Tier0SinglepassCompiler::isSupported() { return false; }
uint8_t *Tier0SinglepassCompiler::compileFunction(uint32_t) {
  ZEN_UNREACHABLE();
}
size_t Tier0SinglepassCompiler::getNumOSRSites() const { return 0; }
#endif

// Order is part of the persistent image ABI.
static const uintptr_t Helpers[] = {
    uintptr_t(Instance::triggerInstanceExceptionOnJIT),
    uintptr_t(Instance::throwInstanceExceptionOnJIT),
    uintptr_t(Instance::growInstanceMemoryOnJIT),
    uintptr_t(Instance::memoryInitOnJIT),
    uintptr_t(Instance::dataDropOnJIT),
    uintptr_t(Instance::memoryCopyOnJIT),
    uintptr_t(Instance::memoryFillOnJIT),
    uintptr_t(Instance::tableInitOnJIT),
    uintptr_t(Instance::elemDropOnJIT),
    uintptr_t(Instance::tableCopyOnJIT),
#ifdef ZEN_ENABLE_WASM_SIMD
    uintptr_t(action::simd::runHelper),
#endif
};

uint32_t NativeImage::helperIndex(uintptr_t Address) {
  auto *It = std::find(std::begin(Helpers), std::end(Helpers), Address);
  if (It == std::end(Helpers)) {
    throw getError(ErrorCode::InvalidRawData);
  }
  return It - Helpers;
}

#ifdef ZEN_BUILD_TARGET_AARCH64
void NativeImage::appendCPUFeatures(std::vector<uint8_t> &Key) {
  const auto &Features = asmjit::CpuInfo::host().features();
  auto *Bits = reinterpret_cast<const uint8_t *>(Features.bits());
  Key.insert(Key.end(), Bits,
             Bits + Features.bitWordCount() * sizeof(*Features.bits()));
}
#endif

uintptr_t NativeImage::resolve(const Module &Mod, uint64_t Word,
                               uintptr_t CodeBase, size_t Size) {
  if (Word - Base < Size) {
    return CodeBase + (Word - Base);
  }
  if (Word - Import < Mod.getNumImportFunctions()) {
    return uintptr_t(Mod.getImportFunction(Word - Import).FuncPtr);
  }
  if (Word < std::size(Helpers)) {
    return Helpers[Word];
  }
  throw getError(ErrorCode::InvalidRawData);
}

static void captureFixups(NativeImage &Image, asmjit::CodeHolder &Holder,
                          size_t Start, uint32_t NumImports) {
  for (const auto *R : Holder.relocEntries()) {
    switch (R->relocType()) {
    case asmjit::RelocType::kRelToAbs:
      // Absolute labels in br_table already contain Base + image offset.
      if (R->format().valueSize() != sizeof(uint64_t)) {
        throw getError(ErrorCode::InvalidRawData);
      }
      Image.Fixups.push_back(
          Start + Holder.sectionById(R->sourceSectionId())->offset() +
          R->sourceOffset() + R->format().valueOffset());
      break;
    case asmjit::RelocType::kX64AddressEntry:
    case asmjit::RelocType::kNone:
      break;
    default:
      throw getError(ErrorCode::InvalidRawData);
    }
  }

  if (auto *Table = Holder.addressTableSection()) {
    for (size_t I = 0; I < Table->bufferSize(); I += sizeof(uint64_t)) {
      size_t Offset = Start + Table->offset() + I;
      auto *Slot = Image.Code.data() + Offset;
      uint64_t Word;
      std::memcpy(&Word, Slot, sizeof(Word));
      if (Word - NativeImage::Import >= NumImports) {
        Word = NativeImage::helperIndex(Word);
        std::memcpy(Slot, &Word, sizeof(Word));
      }
      Image.Fixups.push_back(Offset);
    }
  }
}

void JITCompiler::compile(Module *Mod) { compileImpl(Mod, nullptr); }

#ifdef ZEN_HAS_WASM_PRECOMPILATION
NativeImage JITCompiler::precompile(Module *Mod) {
  NativeImage Image;
  compileImpl(Mod, &Image);
  return Image;
}
#endif

void JITCompiler::compileImpl(Module *Mod, NativeImage *Image) {
  auto &Stats = Mod->getRuntime()->getStatistics();
  auto Timer = Stats.startRecord(utils::StatisticPhase::JITCompilation);

#ifdef ZEN_SINGLEPASS_LAZY_COMPILE
  if (!Image && Mod->getNumInternalFunctions() >= MinLazySinglepassFunctions &&
      !Mod->getRuntime()->getConfig().EnableModuleCodeCache) {
    auto *LazySP = Mod->newLazySinglepassCompiler();
    LazySP->precompileStubs();
    Stats.stopRecord(Timer);
    return;
  }
#endif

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
  Ctx.Precompile = Image != nullptr;
#ifdef ZEN_BUILD_TARGET_AARCH64
  if (Image) {
    Ctx.HelperFixups = &Image->Fixups;
  }
#endif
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
#ifdef ZEN_BUILD_TARGET_AARCH64
      // ARM64 emits one sequential range; assembler offsets are group-local.
      RangeCtx.ImageOffset = RangeSize;
#endif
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

  void *JITCode;
  if (Image) {
    if (CodeSize > INT32_MAX) {
      throw getError(ErrorCode::ModuleSizeTooLarge);
    }
    Image->Code.resize(CodeSize);
    JITCode = Image->Code.data();
  } else {
    ZEN_ASSERT(CodeSize <= UINT32_MAX);
    JITCode = Mod->getJITCodeMemPool().allocate(CodeSize);
  }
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
    const size_t Start = CodeOffset;
    CodeOffset += Holder.codeSize();
    // A synthetic base forces external calls through the address table,
    // independent of how close the process maps code to runtime helpers.
    checkAsmJit(
        Holder.relocateToBase(Image ? NativeImage::Base + Start
                                    : reinterpret_cast<uint64_t>(GroupCode)));
    checkAsmJit(
        Holder.copyFlattenedData(GroupCode, Holder.codeSize(),
                                 asmjit::CopySectionFlags::kPadSectionBuffer));
    if (Image) {
      captureFixups(*Image, Holder, Start, NumImportFunctions);
    }
    for (uint32_t I = GroupStarts[Group]; I < GroupStarts[Group + 1]; ++I) {
      if (Image) {
        Image->Entries.push_back(Start + FunctionOffsets[I]);
      }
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

  if (Image) {
    std::sort(Image->Fixups.begin(), Image->Fixups.end());
    Stats.stopRecord(Timer);
    return;
  }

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
