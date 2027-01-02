// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "compiler/compiler.h"
#include "common/thread_pool.h"
#ifndef ZEN_USE_LLVM_IR
#include "compiler/cgir/cg_function.h"
#if defined(ZEN_BUILD_TARGET_X86_64) && defined(ZEN_BUILD_PLATFORM_LINUX) &&   \
    !defined(ZEN_ENABLE_DWASM) && !defined(ZEN_ENABLE_SGX) &&                  \
    !defined(ZEN_ENABLE_OCCLUM) && !defined(ZEN_ENABLE_LINUX_PERF) &&          \
    !defined(ZEN_ENABLE_MULTIPASS_JIT_LOGGING) &&                              \
    !defined(ZEN_ENABLE_DUMP_CALL_STACK)
#include "compiler/target/x86/lazy_walk_gate.h"
#define ZEN_LAZY_WALK_GATE
#endif
#include "compiler/cgir/pass/dead_cg_instruction_elim.h"
#include "compiler/cgir/pass/expand_post_ra_pseudos.h"
#include "compiler/cgir/pass/fast_ra.h"
#include "compiler/cgir/pass/phi_elimination.h"
#include "compiler/cgir/pass/prolog_epilog_inserter.h"
#include "compiler/cgir/pass/reg_alloc_basic.h"
#include "compiler/cgir/pass/reg_alloc_greedy.h"
#include "compiler/cgir/pass/register_coalescer.h"
#endif
#include "compiler/context.h"
#include "compiler/frontend/parser.h"
#include "compiler/lazy_promotion_budget.h"
#include "compiler/mir/function.h"
#include "compiler/mir/module.h"
#include "compiler/mir/pass/dead_basicblock_elim.h"
#include "compiler/mir/pass/peephole.h"
#include "compiler/mir/pass/verifier.h"
#ifndef ZEN_USE_LLVM_IR
#include "compiler/target/x86/scalar_avx_policy.h"
#include "compiler/target/x86/x86_cg_loop_opt.h"
#include "compiler/target/x86/x86_cg_peephole.h"
#include "compiler/target/x86/x86_mc_lowering.h"
#include "compiler/target/x86/x86lowering.h"
#endif
#include "compiler/wasm_frontend/wasm_mir_compiler.h"
#include "llvm/ADT/ScopeExit.h"
#include "llvm/Object/ELFObjectFile.h"
#include "llvm/Object/ObjectFile.h"
#include "llvm/Support/Host.h"
#include "llvm/Support/MemoryBuffer.h"
#include <algorithm>
#include <chrono>
#include <cstring>
#include <deque>
#include <limits>
#include <thread>

#ifdef ZEN_ENABLE_SINGLEPASS_JIT
#include "singlepass/singlepass.h"
#endif

#if defined(ZEN_ENABLE_SINGLEPASS_JIT) && defined(ZEN_BUILD_TARGET_X86_64) &&  \
    defined(ZEN_BUILD_PLATFORM_LINUX) && !defined(ZEN_ENABLE_SGX) &&           \
    !defined(ZEN_ENABLE_LINUX_PERF) &&                                         \
    !defined(ZEN_ENABLE_MULTIPASS_JIT_LOGGING) &&                              \
    !defined(ZEN_ENABLE_SINGLEPASS_JIT_LOGGING) &&                             \
    !defined(ZEN_ENABLE_DUMP_CALL_STACK)
#define ZEN_MULTIPASS_LAZY_TIER0_SINGLEPASS
#endif

#if defined(ZEN_ENABLE_SINGLEPASS_JIT) && defined(ZEN_BUILD_TARGET_AARCH64) && \
    defined(ZEN_USE_LLVM_IR) && !defined(ZEN_ENABLE_DWASM) &&                  \
    !defined(ZEN_ENABLE_SGX) && !defined(ZEN_ENABLE_SINGLEPASS_JIT_LOGGING) && \
    !defined(ZEN_ENABLE_DUMP_CALL_STACK) && !defined(ZEN_ENABLE_LINUX_PERF)
#define ZEN_MULTIPASS_LAZY_TIER0_SINGLEPASS
#endif

#if defined(ZEN_ENABLE_MULTIPASS_JIT_LOGGING) || defined(ZEN_ENABLE_LINUX_PERF)
#include "utils/asm_dump.h"
#endif

#ifdef ZEN_ENABLE_LINUX_PERF
#include "utils/perf.h"
#endif

using namespace COMPILER;

// mprotect need protect by chunks(0x1000) in occulum
// so align code size space to 0x1000
const size_t MPROTECT_CHUNK_SIZE = 0x1000;

#define TO_MPROTECT_CODE_SIZE(CodeSize)                                        \
  ((((CodeSize) + MPROTECT_CHUNK_SIZE - 1) / MPROTECT_CHUNK_SIZE) *            \
   MPROTECT_CHUNK_SIZE)

#ifdef ZEN_ENABLE_DEBUG_GREEDY_RA
static inline bool isFuncNeedGreedyRA(uint32_t FuncIdx) {
  uint32_t StartIdx =
      (uint32_t)strtoul(getenv("GREEDY_FUNC_IDX_START"), NULL, 0);
  uint32_t EndIdx = (uint32_t)strtoul(getenv("GREEDY_FUNC_IDX_END"), NULL, 0);
  return FuncIdx >= StartIdx && FuncIdx <= EndIdx;
}
#endif // ZEN_ENABLE_DEBUG_GREEDY_RA

void JITCompilerBase::optimizeMIR(MModule &MMod, MFunction &MFunc,
                                  bool VerifyMIR) {
#ifdef ZEN_ENABLE_MULTIPASS_JIT_LOGGING
  llvm::DebugFlag = true;
  llvm::dbgs() << "\n########## MIR Dump ##########\n\n";
  MFunc.dump();
#endif

  if (VerifyMIR) {
    MVerifier Verifier(MMod, MFunc, llvm::errs());
    if (!Verifier.verify()) {
      throw getError(ErrorCode::MIRVerifyingFailed);
    }
  }

  MIRPeephole Peep;
  Peep.runOnMFunction(MFunc);

  DeadMBasicBlockElim MBBDCE;
  MBBDCE.runOnMFunction(MFunc);

  if (VerifyMIR) {
    MVerifier Verifier(MMod, MFunc, llvm::errs());
    if (!Verifier.verify()) {
      throw getError(ErrorCode::MIRVerifyingFailed);
    }
  }
}

#ifndef ZEN_USE_LLVM_IR
void JITCompilerBase::compileMIRToCgIR(MModule &MMod, MFunction &MFunc,
                                       CgFunction &CgFunc, bool DisableGreedyRA,
                                       bool KeepFirstParamInRegister,
                                       bool VerifyMIR, bool WasmWithLoops) {
  optimizeMIR(MMod, MFunc, VerifyMIR);
  CgFunction &MF = CgFunc;
  const uint32_t MFuncIdx = MFunc.getFuncIdx();
  bool UseFastRA = DisableGreedyRA;
#ifdef ZEN_ENABLE_DEBUG_GREEDY_RA
  UseFastRA = UseFastRA || !isFuncNeedGreedyRA(MFuncIdx);
#endif

  if (UseFastRA) {
    MF.getRegInfo().disablePhysRegUseDefTracking();
  }

  // TODO: refactor to pass
  X86CgLowering CgLowering(MF, UseFastRA, WasmWithLoops);
  X86CgPeephole CgPeephole(MF);
  CgPhiElimination PhiElimination;
  PhiElimination.runOnCgFunction(MF);

  if (UseFastRA) {
    ZEN_LOG_DEBUG("using fast ra for function %d", MFuncIdx);
    MF.getContext().getFastRA().runOnCgFunction(MF);
  } else {
    ZEN_LOG_DEBUG("using greedy ra for function %d", MFuncIdx);
    CgDeadCgInstructionElim DCE(MF);
    CgDominatorTree DomTree(MF);
    CgLoopInfo Loops(MF);
    X86CgLoopOpt LoopOpt(MF);
    CgSlotIndexes Indexes(MF);
    CgLiveIntervals LIS(MF);
    CgLiveStacks LSS(MF);
    CgBlockFrequencyInfo MBFI(MF);
    // CgRegisterCoalescer must before CgVirtRegMap
    CgRegisterCoalescer Coalescer(MF);
    CgVirtRegMap VRM(MF);
    if (KeepFirstParamInRegister) {
      LIS.getInterval(CgLowering.getVarReg(0)).markNotSpillable();
    }
    CgLiveRegMatrix Matrix(MF);
    // RABasic ra(MF);

    CgEdgeBundles EdgeBundles(MF);
    CgSpillPlacement SpillPlacer(MF);
    MF.EvictAdvisor = std::unique_ptr<CgRegAllocEvictionAdvisorAnalysis>(
        createReleaseModeAdvisor());
    std::shared_ptr<CgRAGreedy> RA = std::make_shared<CgRAGreedy>(MF);

    CgVirtRegRewriter Rewriter(MF);
  }

#ifdef ZEN_ENABLE_MULTIPASS_JIT_LOGGING
  llvm::dbgs() << "\n########## CgIR Dump After Register Allocation "
                  "##########\n\n";
  MF.dump();
#endif

  MF.getContext().LastSpillSlots = 0;
  if (MF.getContext().CollectTieringMetadata)
    for (int I = MF.getFrameInfo().getObjectIndexBegin();
         I < MF.getFrameInfo().getObjectIndexEnd(); ++I)
      if (MF.getFrameInfo().isSpillSlotObjectIndex(I))
        ++MF.getContext().LastSpillSlots;
  PrologEpilogInserter PEInserter;
  PEInserter.runOnCgFunction(MF);
#ifdef ZEN_ENABLE_MULTIPASS_JIT_LOGGING
  llvm::dbgs() << "\n########## CgIR Dump After Prologue/Epilogue Insertion "
                  "##########\n\n";
  MF.dump();
#endif

  ExpandPostRAPseudos PseudosExpander;
  PseudosExpander.runOnCgFunction(MF);
#ifdef ZEN_ENABLE_MULTIPASS_JIT_LOGGING
  llvm::dbgs() << "\n########## CgIR Dump After Post-RA Pseudo "
                  "Instruction Expansion "
                  "##########\n\n";
  MF.dump();
#endif
  if (MF.EvictAdvisor) {
    MF.EvictAdvisor.reset();
  }
}

static void copyObjectText(CompileContext &Ctx, llvm::ArrayRef<uint8_t> Text) {
  Ctx.CodeSize = Text.size();
  constexpr size_t EagerCodeAlign = 32;
  const size_t Align =
      Ctx.Lazy
          ? common::CodeMemPool::PageSize
          : std::max<size_t>(common::CodeMemPool::DefaultAlign, EagerCodeAlign);
  Ctx.CodePtr = reinterpret_cast<uint8_t *>(
      Ctx.CodeMPool->allocate(TO_MPROTECT_CODE_SIZE(Ctx.CodeSize), Align));
  Ctx.CodeOffset = Ctx.CodePtr - Ctx.CodeMPool->getMemStart();
  std::memcpy(Ctx.CodePtr, Text.data(), Ctx.CodeSize);
}

#if defined(ZEN_BUILD_PLATFORM_LINUX) && !defined(ZEN_ENABLE_LINUX_PERF) &&    \
    !defined(ZEN_ENABLE_MULTIPASS_JIT_LOGGING)
// A lazy WASM object defines one function at the start of .text. The caller
// already knows its entry offset and needs only the undefined call targets.
static bool loadLazyWasmELF(CompileContext &Ctx, llvm::StringRef Bytes,
                            uint32_t NumFunctions) {
  using namespace llvm::ELF;
  using ElfType = llvm::object::ELF64LE;
  auto File = llvm::object::ELFFile<ElfType>::create(Bytes);
  if (!File) {
    llvm::consumeError(File.takeError());
    return false;
  }

  const auto &Header = File->getHeader();
  if (!Header.checkMagic() || Header.getFileClass() != ELFCLASS64 ||
      Header.getDataEncoding() != ELFDATA2LSB || Header.e_type != ET_REL ||
      Header.e_machine != EM_X86_64)
    return false;

  auto Sections = File->sections();
  if (!Sections) {
    llvm::consumeError(Sections.takeError());
    return false;
  }

  const ElfType::Shdr *Text = nullptr;
  const ElfType::Shdr *Relocations = nullptr;
  for (const auto &Section : *Sections) {
    if (Section.sh_flags & SHF_EXECINSTR) {
      if (Text || Section.sh_type != SHT_PROGBITS)
        return false;
      Text = &Section;
    } else if (Section.sh_size && Section.sh_type == SHT_RELA) {
      if (Relocations)
        return false;
      Relocations = &Section;
    } else if (Section.sh_size && Section.sh_type == SHT_REL) {
      return false;
    }
  }
  if (!Text)
    return false;

  auto Code = File->getSectionContents(*Text);
  if (!Code) {
    llvm::consumeError(Code.takeError());
    return false;
  }

  auto &ExternRelocs = Ctx.ExternRelocs;
  ZEN_ASSERT(Ctx.Lazy && ExternRelocs.empty());
  auto Discard = llvm::make_scope_exit([&] { ExternRelocs.clear(); });
  if (Relocations) {
    if (Relocations->sh_info !=
            static_cast<uint32_t>(Text - Sections->data()) ||
        Relocations->sh_link >= Sections->size())
      return false;
    const auto &Symtab = (*Sections)[Relocations->sh_link];
    auto Symbols = File->symbols(&Symtab);
    auto Strings = File->getStringTableForSymtab(Symtab, *Sections);
    auto Relas = File->relas(*Relocations);
    if (!Symbols || !Strings || !Relas) {
      llvm::consumeError(Symbols.takeError());
      llvm::consumeError(Strings.takeError());
      llvm::consumeError(Relas.takeError());
      return false;
    }

    ExternRelocs.reserve(Relas->size());
    constexpr llvm::StringLiteral Prefix(JIT_FUNCTION_NAME_PREFIX);
    for (const auto &Rela : *Relas) {
      const uint64_t Offset = Rela.r_offset;
      const uint32_t Symbol = Rela.getSymbol(false);
      if (Rela.getType(false) != R_X86_64_PLT32 || Offset > Code->size() ||
          Code->size() - Offset < sizeof(int32_t) ||
          Symbol >= Symbols->size() || (*Symbols)[Symbol].st_shndx != SHN_UNDEF)
        return false;

      auto Name = (*Symbols)[Symbol].getName(*Strings);
      if (!Name) {
        llvm::consumeError(Name.takeError());
        return false;
      }
      uint32_t FuncIdx;
      if (!Name->consume_front(Prefix) || Name->getAsInteger(10, FuncIdx) ||
          FuncIdx >= NumFunctions)
        return false;
      ExternRelocs.emplace_back(Offset, Rela.r_addend, FuncIdx);
    }
  }

  copyObjectText(Ctx, *Code);
  Discard.release();
  return true;
}
#endif

static void emitObjectBufferImpl(CompileContext *Ctx,
                                 [[maybe_unused]] uint32_t LazyWasmFunctions) {
  ZEN_ASSERT(Ctx);

  // Do nothing if no function is compiled in current thread
  if (!Ctx->Inited) {
    return;
  }

  Ctx->finalize();

  auto &Buffer = Ctx->getObjBuffer();
  const auto ClearBuffer = llvm::make_scope_exit([&Buffer] {
    constexpr size_t MaxRetainedObjectBytes = 64 * 1024;
    if (Buffer.capacity() > MaxRetainedObjectBytes) {
      // Release the backing storage of unusually large objects.
      llvm::SmallVector<char, 0> Released(std::move(Buffer));
    } else {
      Buffer.clear();
    }
  });
  if (Ctx->getMCLowering().hasDirectText()) {
    const auto *Text = reinterpret_cast<const uint8_t *>(Buffer.data());
    copyObjectText(*Ctx, {Text, Buffer.size()});
    return;
  }

  // ObjectFile and its section views borrow the bytes until copying finishes.
  // Keep the backing capacity in this compilation context for the next object.
  const llvm::MemoryBufferRef ObjectToLoad(
      llvm::StringRef(Buffer.data(), Buffer.size()), "");
#if defined(ZEN_BUILD_PLATFORM_LINUX) && !defined(ZEN_ENABLE_LINUX_PERF) &&    \
    !defined(ZEN_ENABLE_MULTIPASS_JIT_LOGGING)
  if (LazyWasmFunctions &&
      loadLazyWasmELF(*Ctx, ObjectToLoad.getBuffer(), LazyWasmFunctions))
    return;
#endif
  auto LoadedObject = llvm::object::ObjectFile::createObjectFile(ObjectToLoad);
  if (!LoadedObject) {
    throw getError(ErrorCode::ObjectFileCreationFailed);
  }

  const llvm::object::ObjectFile &Obj = *LoadedObject->get();
  if (!Obj.isELF()) {
    throw getError(ErrorCode::UnexpectedObjectFileFormat);
  }

  // Find the text section and relocation section
  llvm::object::section_iterator TextSection = Obj.section_end();
  llvm::object::section_iterator RelSection = Obj.section_end();
  for (const auto &Sec : Obj.sections()) {
    if (Sec.isText()) {
      TextSection = Sec;
    } else {
      llvm::object::relocation_iterator I = Sec.relocation_begin();
      llvm::object::relocation_iterator E = Sec.relocation_end();
      if (I != E) {
        RelSection = Sec;
      }
    }
  }

  // Must have a text section
  if (TextSection == Obj.section_end()) {
    throw getError(ErrorCode::ObjectFileResolvingFailed);
  }

  constexpr size_t FuncSymbolPrefixLen = sizeof(JIT_FUNCTION_NAME_PREFIX) - 1;

  uint32_t FuncIdx = 0;
  size_t NumSymbols = std::distance(Obj.symbol_begin(), Obj.symbol_end());
  auto &FuncOffsetMap = Ctx->FuncOffsetMap;
  FuncOffsetMap.reserve(NumSymbols);
#ifdef ZEN_ENABLE_LINUX_PERF
  auto &FuncSizeMap = Ctx->FuncSizeMap;
  FuncSizeMap.reserve(NumSymbols);
#ifdef ZEN_ENABLE_EVM
  Ctx->FuncNameMap.reserve(NumSymbols);
  uint32_t BBSymIdx = 1;
#endif
#endif
  for (const auto &Sym : Obj.symbols()) {
    // Get symbol flags
    auto FlagsOrErr = Sym.getFlags();
    if (!FlagsOrErr) {
      continue;
    }

    // Skip undefined symbols
    if (*FlagsOrErr & llvm::object::SymbolRef::SF_Undefined) {
      continue;
    }

    // Get the symbol type
    auto SymTypeOrErr = Sym.getType();
    if (!SymTypeOrErr) {
      continue;
    }

    // Skip non-function symbols
    if (*SymTypeOrErr != llvm::object::SymbolRef::ST_Function) {
      continue;
    }

    // Get symbol name.
    auto NameOrErr = Sym.getName();
    if (!NameOrErr) {
      continue;
    }

#if defined(ZEN_ENABLE_EVM) && defined(ZEN_ENABLE_LINUX_PERF)
    // Skip non-EVMBB symbols
    if (!NameOrErr->startswith("EVMBB")) {
      continue;
    }
#else
    // Skip non-JIT function symbols
    if (!NameOrErr->startswith(JIT_FUNCTION_NAME_PREFIX)) {
      continue;
    }

    // Get function index
    if (NameOrErr->substr(FuncSymbolPrefixLen).getAsInteger(10, FuncIdx)) {
      continue;
    }
#endif

    // Get symbol section
    llvm::object::section_iterator SI = Obj.section_end();
    if (auto SIOrErr = Sym.getSection())
      SI = *SIOrErr;
    else {
      continue;
    }
    if (SI != TextSection) {
      continue;
    }

    // Get symbol address
    auto AddressOrErr = Sym.getAddress();
    if (!AddressOrErr) {
      continue;
    }

    // Get symbol offset
    uint64_t SymOffset = *AddressOrErr - SI->getAddress();

#if defined(ZEN_ENABLE_EVM) && defined(ZEN_ENABLE_LINUX_PERF)
    if (NameOrErr->startswith("EVMBB")) {
      FuncSizeMap[BBSymIdx] = llvm::object::ELFSymbolRef(Sym).getSize();
      FuncOffsetMap[BBSymIdx] = SymOffset;
      Ctx->FuncNameMap[BBSymIdx] = NameOrErr->str();
      BBSymIdx++;
      continue;
    }
#endif

#ifdef ZEN_ENABLE_LINUX_PERF
    FuncSizeMap[FuncIdx] = llvm::object::ELFSymbolRef(Sym).getSize();
#endif

    FuncOffsetMap[FuncIdx] = SymOffset; // TODO: offset based on section?
  }

  // Record external relocations
  if (RelSection != Obj.section_end()) {
    auto &ExternRelocs = Ctx->ExternRelocs;
    size_t NumRelocs = std::distance(RelSection->relocation_begin(),
                                     RelSection->relocation_end());
    // TODO: reserve the exact size considering lazy compilation
    ExternRelocs.reserve(NumRelocs);
    for (const auto &Reloc : RelSection->relocations()) {
      int64_t Addend = 0;
#if defined(ZEN_ENABLE_EVM) && defined(ZEN_ENABLE_LINUX_PERF)
      if (Reloc.getType() != llvm::ELF::R_X86_64_PLT32) {
        continue;
      }
#endif
      ZEN_ASSERT(Reloc.getType() == llvm::ELF::R_X86_64_PLT32);
      if (auto AddendOrErr =
              llvm::object::ELFRelocationRef(Reloc).getAddend()) {
        Addend = *AddendOrErr;
      } else {
        throw getError(ErrorCode::ObjectFileResolvingFailed);
      }

      llvm::object::symbol_iterator SI = Reloc.getSymbol();
      if (SI == Obj.symbol_end()) {
        throw getError(ErrorCode::ObjectFileResolvingFailed);
      }

      // Get relocation symbol name
      auto SymNameOrErr = SI->getName();
      if (!SymNameOrErr) {
        throw getError(ErrorCode::ObjectFileResolvingFailed);
      }

      // Must be function symbol
      if (!SymNameOrErr->startswith(JIT_FUNCTION_NAME_PREFIX)) {
        throw getError(ErrorCode::ObjectFileResolvingFailed);
      }

      // Get function index
      if (SymNameOrErr->substr(FuncSymbolPrefixLen).getAsInteger(10, FuncIdx)) {
        throw getError(ErrorCode::ObjectFileResolvingFailed);
      }

      // Must be external symbol
      if (FuncOffsetMap.find(FuncIdx) != FuncOffsetMap.end()) {
        throw getError(ErrorCode::ObjectFileResolvingFailed);
      }

      ExternRelocs.emplace_back(Reloc.getOffset(), Addend, FuncIdx);
    }
  }

#ifdef ZEN_ENABLE_MULTIPASS_JIT_LOGGING
  dumpAsm(ObjectToLoad.getBufferStart(), ObjectToLoad.getBufferSize());
#endif

  auto CodeOrErr = TextSection->getContents();
  if (!CodeOrErr) {
    throw getError(ErrorCode::ObjectFileResolvingFailed);
  }
  copyObjectText(*Ctx, llvm::arrayRefFromStringRef(*CodeOrErr));

#if defined(ZEN_ENABLE_EVM) && defined(ZEN_ENABLE_LINUX_PERF) &&               \
    !defined(ZEN_ENABLE_MULTIPASS_JIT_LOGGING)
  dumpAsm(ObjectToLoad.getBufferStart(), ObjectToLoad.getBufferSize(),
          Ctx->CodePtr);
#endif
}

void JITCompilerBase::emitObjectBuffer(CompileContext *Ctx) {
  emitObjectBufferImpl(Ctx, 0);
}

bool WasmJITCompiler::compileWasmToMC(
    WasmFrontendContext &Ctx, MModule &Mod, uint32_t FuncIdx,
    bool DisableGreedyRA, uint8_t *LoopTick, bool AllowLoopGreedy,
    const LazyInitialRAPolicy::Timer *CompileTimer, bool CollectPrivateMetadata,
    [[maybe_unused]] WalkRegion *DeferredWalk) {
  if (Ctx.Inited) {
    // Release all memory allocated by previous function compilation
    Ctx.MemPool.reset();
    if (Ctx.Lazy) {
      Ctx.reinitialize();
    }
  } else {
    Ctx.initialize();
  }

  Ctx.LoopTick = LoopTick;
  Ctx.CollectTieringMetadata = false;
  uint32_t RealFuncIdx = FuncIdx + WasmMod->getNumImportFunctions();
  TypeEntry *FuncType = WasmMod->getFunctionType(RealFuncIdx);
  ZEN_ASSERT(FuncType);
  CodeEntry *FuncCode = WasmMod->getCodeEntry(RealFuncIdx);
  ZEN_ASSERT(FuncCode);
  Ctx.setCurFunc(FuncIdx, FuncType, FuncCode);
  MFunction MFunc(Ctx, FuncIdx);
  CgFunction CgFunc(Ctx, MFunc);
  MFunc.setFunctionType(Mod.getFuncType(FuncIdx));
  const bool Allowed = AllowLoopGreedy && !Config.DisableMultipassGreedyRA;
  const bool CollectInitialRAHints =
      InitialRAPolicy.eligibility(Allowed, FuncCode->CodeSize,
                                  CompileTimer ? CompileTimer->elapsed() : 0) ==
      LazyInitialRAPolicy::Decision::Eligible;
  FunctionMirBuilder MIRBuilder(Ctx, MFunc, CollectInitialRAHints);
  MIRBuilder.compile(&Ctx); // pass the ctx argument only for compatibility
  const bool FP = MIRBuilder.hasCallFreeNestedFPLoop();
  const bool Word = MIRBuilder.hasCallFreeDeepWordLoop();
  const bool LoopCarried = CollectInitialRAHints && !FP && !Word &&
                           MIRBuilder.hasIntegerLoopCarriedLocals();
  const bool LoopGreedy = LazyInitialRAPolicy::isGreedy(InitialRAPolicy.select(
      Allowed, FuncCode->CodeSize, {FP, Word, LoopCarried},
      CompileTimer ? CompileTimer->elapsed() : 0));
  if (LoopGreedy)
    DisableGreedyRA = false;
  bool UsesGreedyRA = !DisableGreedyRA;
#ifdef ZEN_ENABLE_DEBUG_GREEDY_RA
  if (UsesGreedyRA)
    UsesGreedyRA = isFuncNeedGreedyRA(FuncIdx);
#endif
  Ctx.EnableGreedyScalarAVX = false;
  // The integer-local hint selects only the allocator.
  const bool AutoScalarAVX = LoopGreedy && (FP || Word);
  if ((Config.EnableGreedyScalarAVX ||
       (!Config.DisableAutoGreedyScalarAVX && AutoScalarAVX)) &&
      UsesGreedyRA) {
    static const bool HostHasAVX = [] {
      llvm::StringMap<bool> Features;
      return llvm::sys::getHostCPUFeatures(Features) && Features.lookup("avx");
    }();
    Ctx.EnableGreedyScalarAVX = ScalarAVXPolicy::enabled(
        Config.EnableGreedyScalarAVX, !Config.DisableAutoGreedyScalarAVX,
        HostHasAVX, UsesGreedyRA, AutoScalarAVX);
  }
  // Spill-slot metadata is only consumed by eligible demanded FastRA helpers.
  // Background/initial Greedy, callful and loop-free functions cannot use it.
  Ctx.CollectTieringMetadata = CollectPrivateMetadata && DisableGreedyRA &&
                               Ctx.NumWasmLoops && !Ctx.NumGuestCalls;
#ifdef NDEBUG
  constexpr bool VerifyWasmMIR = false;
#else
  constexpr bool VerifyWasmMIR = true;
#endif
  compileMIRToCgIR(Mod, MFunc, CgFunc, DisableGreedyRA, false, VerifyWasmMIR,
                   Ctx.NumWasmLoops != 0);
  WalkMemory Memory;
#ifndef ZEN_ENABLE_DWASM
  if (Ctx.Lazy && !Ctx.UseSoftMemCheck && !Ctx.isOSR() &&
      Ctx.NumWasmLoops >= 2 && !FuncCode->Summary.hasGasCharge() &&
      !FuncCode->Summary.hasMemoryGrow() &&
      WasmMod->getNumInternalMemories() == 1 &&
      WasmMod->getNumTotalMemories() == 1)
    Memory = {WasmMod->getLayout().MemoryBaseOffset,
              WasmMod->getDefaultMemoryEntry().InitSize};
#ifdef ZEN_LAZY_WALK_GATE
  if (FuncType->NumParams && FuncType->getParamTypes()[0] == WASMType::I32)
    Memory.DeferredWalk = DeferredWalk;
#endif
#endif
  Ctx.getMCLowering().runOnCgFunction(
      CgFunc, Ctx.Lazy ? NumInternalFunctions : 0, Memory);
  return LoopGreedy;
}

void EagerJITCompiler::compile() {
  auto Timer = Stats.startRecord(zen::utils::StatisticPhase::JITCompilation);

  WasmFrontendContext MainContext(*WasmMod);
  auto &MainMemPool = MainContext.ThreadMemPool;

  MModule Mod(MainContext);
  buildAllMIRFuncTypes(MainContext, Mod, *WasmMod);
  MainContext.CodeMPool = &WasmMod->getJITCodeMemPool();

  const uint32_t NumImportFunctions = WasmMod->getNumImportFunctions();
  ZEN_ASSERT(NumInternalFunctions > 0);

#ifdef ZEN_ENABLE_LINUX_PERF
  utils::JitDumpWriter JitDumpWriter;
#define JIT_DUMP_WRITE_FUNC(FuncIdx, FuncAddr, FuncSize)                       \
  JitDumpWriter.writeFunc(WasmMod->getWasmFuncDebugName(FuncIdx),              \
                          reinterpret_cast<uint64_t>(FuncAddr), FuncSize)
#else
#define JIT_DUMP_WRITE_FUNC(...)
#endif

#ifdef ZEN_ENABLE_DUMP_CALL_STACK
  auto &SortedJITFuncPtrs = WasmMod->getSortedJITFuncPtrs();
#define INSERT_JITED_FUNC_PTR(JITCodePtr, FuncIdx)                             \
  SortedJITFuncPtrs.emplace_back(JITCodePtr, FuncIdx)
#define SORT_JITED_FUNC_PTRS                                                   \
  std::sort(                                                                   \
      SortedJITFuncPtrs.begin(), SortedJITFuncPtrs.end(),                      \
      [](const auto &A, const auto &B) -> bool { return A.first > B.first; })
#else
#define INSERT_JITED_FUNC_PTR(...)
#define SORT_JITED_FUNC_PTRS
#endif // ZEN_ENABLE_DUMP_CALL_STACK

  auto &CodeMPool = WasmMod->getJITCodeMemPool();
  uint8_t *JITCode = const_cast<uint8_t *>(CodeMPool.getMemStart());
  if (Config.DisableMultipassMultithread) {
    for (uint32_t I = 0; I < NumInternalFunctions; ++I) {
      compileWasmToMC(MainContext, Mod, I, Config.DisableMultipassGreedyRA);
    }
    emitObjectBuffer(&MainContext);
    ZEN_ASSERT(MainContext.ExternRelocs.empty());
    for (const auto &[FuncIdx, FuncOffset] : MainContext.FuncOffsetMap) {
      uint32_t RealFuncIdx = NumImportFunctions + FuncIdx;
      CodeEntry *CE = WasmMod->getCodeEntry(RealFuncIdx);
      ZEN_ASSERT(CE);
      CE->JITCodePtr = MainContext.CodePtr + FuncOffset;
      JIT_DUMP_WRITE_FUNC(RealFuncIdx, CE->JITCodePtr,
                          MainContext.FuncSizeMap[FuncIdx]);
      INSERT_JITED_FUNC_PTR((void *)(CE->JITCodePtr), RealFuncIdx);
    }
  } else {
    common::ThreadPool<WasmFrontendContext> ThreadPool(
        std::min(Config.NumMultipassThreads, NumInternalFunctions));
    uint32_t NumThreads = ThreadPool.getThreadCount();
    ZEN_LOG_DEBUG("using %u threads for multipass JIT compilation", NumThreads);

    CompileVector<WasmFrontendContext> AuxContexts(NumThreads - 1, MainContext,
                                                   MainMemPool);
    // Some threads may not have compiled functions, so when all compilation
    // tasks are completed, in the context of these threads:
    // - Inited == false
    // - CodePtr == nullptr
    // - CodeSize == 0
    // - CodeOffset == 0
    // - FuncOffsetMap.empty() == true
    // - ExternRelocs.empty() == true
    CompileVector<WasmFrontendContext *> Contexts(MainMemPool);

    ThreadPool.setThreadContext(0, &MainContext, emitObjectBuffer);
    Contexts.push_back(&MainContext);
    for (uint32_t I = 0; I < NumThreads - 1; ++I) {
      ThreadPool.setThreadContext(I + 1, &AuxContexts[I], emitObjectBuffer);
      Contexts.push_back(&AuxContexts[I]);
    }

    // Sort functions by code size in descending order in order to compile
    // larger functions first
    CompileVector<std::pair<uint32_t, uint32_t>> FuncIdxAndSizes(MainMemPool);
    FuncIdxAndSizes.reserve(NumInternalFunctions);
    for (uint32_t I = 0; I < NumInternalFunctions; ++I) {
      CodeEntry *CE = WasmMod->getCodeEntry(NumImportFunctions + I);
      ZEN_ASSERT(CE);
      FuncIdxAndSizes.emplace_back(I, CE->CodeSize);
    }
    std::sort(FuncIdxAndSizes.begin(), FuncIdxAndSizes.end(),
              [](const auto &LHS, const auto &RHS) {
                return LHS.second > RHS.second;
              });

    for (const auto &[FuncIdx, FuncSize] : FuncIdxAndSizes) {
      ThreadPool.pushTask([&, FuncIdx = FuncIdx](WasmFrontendContext *Ctx) {
        compileWasmToMC(*Ctx, Mod, FuncIdx, Config.DisableMultipassGreedyRA);
      });
    }

    ThreadPool.setNoNewTask();
    // Must call the `waitForTasks` method explicitly, because `Contexts` will
    // be destructed before `ThreadPool`
    ThreadPool.waitForTasks();

    CompileUnorderedMap<uint32_t, WasmFrontendContext *> FuncIdxToCtxIdMap(
        MainMemPool);
    FuncIdxToCtxIdMap.reserve(NumInternalFunctions);
    for (WasmFrontendContext *Ctx : Contexts) {
      for (const auto &[FuncIdx, FuncSymOffset] : Ctx->FuncOffsetMap) {
        FuncIdxToCtxIdMap[FuncIdx] = Ctx;
        uint32_t RealFuncIdx = NumImportFunctions + FuncIdx;
        CodeEntry *CE = WasmMod->getCodeEntry(RealFuncIdx);
        ZEN_ASSERT(CE);
        CE->JITCodePtr = Ctx->CodePtr + FuncSymOffset;
        JIT_DUMP_WRITE_FUNC(RealFuncIdx, CE->JITCodePtr,
                            Ctx->FuncSizeMap[FuncIdx]);
        INSERT_JITED_FUNC_PTR((void *)(CE->JITCodePtr), RealFuncIdx);
      }
    }
    for (WasmFrontendContext *Ctx : Contexts) {
      for (const auto &Reloc : Ctx->ExternRelocs) {
        auto It = FuncIdxToCtxIdMap.find(Reloc.CalleeFuncIdx);
        if (It == FuncIdxToCtxIdMap.end()) {
          throw getError(ErrorCode::ObjectFileResolvingFailed);
        }
        WasmFrontendContext *CalleeCtx = It->second;
        uint64_t RelOffset = Ctx->CodeOffset + Reloc.Offset;
        uint64_t FuncSymValue = CalleeCtx->CodeOffset +
                                CalleeCtx->FuncOffsetMap[Reloc.CalleeFuncIdx];
        uint64_t RelValue = FuncSymValue + Reloc.Addend - RelOffset;
        JITCode[RelOffset] = RelValue & 0xff;
        JITCode[RelOffset + 1] = (RelValue >> 8) & 0xff;
        JITCode[RelOffset + 2] = (RelValue >> 16) & 0xff;
        JITCode[RelOffset + 3] = (RelValue >> 24) & 0xff;
      }
    }
  }
  size_t CodeSize = CodeMPool.getMemEnd() - JITCode;

  platform::mprotect(JITCode, TO_MPROTECT_CODE_SIZE(CodeSize),
                     PROT_READ | PROT_EXEC);
  WasmMod->setJITCodeAndSize(JITCode, CodeSize);

  SORT_JITED_FUNC_PTRS;

  Stats.noteEagerFunctionsCompiled(NumInternalFunctions);
  Stats.stopRecord(Timer);
}

// A small loop nest driving private loops is a poor fit for two concurrent
// entry compilations and separate OSR compilations of the helpers. Reuse
// serial lazy publication, still compiling only the functions actually called.
static bool preferDemandOnlyLoops(runtime::Module &Module,
                                  const LazyInitialRAPolicy &Policy) {
#if defined(ZEN_MULTIPASS_LAZY_TIER0_SINGLEPASS) && !defined(ZEN_ENABLE_DWASM)
  constexpr uint32_t MaxFunctions = std::numeric_limits<uint8_t>::digits;
  constexpr uint32_t MaxTotalBytes = 2048;
  const auto &Config = Module.getRuntime()->getConfig();
  const auto &Exports = Module.getExportedFuncIdxs();
  const auto Count = Module.getNumInternalFunctions();
  if (Module.usesReferenceTypes() || Count > MaxFunctions ||
      Exports.size() != 1 || Module.getNumImportFunctions() ||
      Module.getStartFuncIdx() != -1u || Config.EnableLazyPrivateTiering ||
      Config.DisableMultipassGreedyRA || Config.LazyAutoGreedyBudgetMs ||
      !zen::singlepass::Tier0SinglepassCompiler::isSupported())
    return false;

  const auto Entry = Exports.front();
  const auto &Root = Module.getCodeEntry(Entry)->Summary;
  if (!Root.hasCall() || Root.MaxLoopDepth < 2 ||
      !Module.getFunctionType(Entry)->NumReturns)
    return false;

  uint32_t Remaining = MaxTotalBytes;
  bool PrivateLoop = false;
  for (uint32_t I = 0; I < Count; ++I) {
    const auto *Code = Module.getCodeEntry(I);
    const auto &Summary = Code->Summary;
    if (Code->CodeSize > Remaining || Summary.hasIndirectCall() ||
        Summary.hasMemoryGrow() || Summary.hasGasCharge() ||
        Summary.hasCheckedArithmetic() ||
        Policy.eligibility(true, Code->CodeSize, 0) !=
            LazyInitialRAPolicy::Decision::Eligible)
      return false;
    Remaining -= Code->CodeSize;
    PrivateLoop |= I != Entry && Summary.hasLoop();
  }
  return PrivateLoop;
#else
  (void)Module;
  (void)Policy;
  return false;
#endif
}

#else
void EagerJITCompiler::compile() {
  auto Timer = Stats.startRecord(utils::StatisticPhase::JITCompilation);
  WasmFrontendContext Ctx(*WasmMod);
  MModule Mod(Ctx);
  buildAllMIRFuncTypes(Ctx, Mod, *WasmMod);
  auto &Pool = WasmMod->getJITCodeMemPool();
  Ctx.CodeMPool = &Pool;
  auto Entries = native::compileWasm(Ctx, Mod, Config.DisableMultipassGreedyRA);
  for (unsigned I = 0; I < Entries.size(); ++I)
    WasmMod->getCodeEntry(I + WasmMod->getNumImportFunctions())->JITCodePtr =
        Entries[I];
  WasmMod->setJITCodeAndSize(const_cast<uint8_t *>(Pool.getMemStart()),
                             Pool.getMemEnd() - Pool.getMemStart());
  Stats.noteEagerFunctionsCompiled(NumInternalFunctions);
  Stats.stopRecord(Timer);
}
#endif

LazyJITCompiler::LazyJITCompiler(Module *WasmMod)
    : WasmJITCompiler(WasmMod)
#ifndef ZEN_USE_LLVM_IR
      ,
      StubBuilder(WasmMod->getJITCodeMemPool())
#endif
{
  MainContext = new WasmFrontendContext(*WasmMod);
  MainContext->Lazy = true;
  MainContext->CodeMPool = &WasmMod->getJITCodeMemPool();
  Mod = MainContext->ThreadMemPool.newObject<MModule>(*MainContext);

  const runtime::RuntimeConfig &Config = WasmMod->getRuntime()->getConfig();

  // Single-internal-function modules skip the FastRA FG + Greedy BG split.
  // Measured tradeoff for fib-like loops: Greedy on-demand matches eager-G
  // / lazy-G-ST quality and avoids a duplicate FastRA body on the first
  // long-running call. This is not a claim that no one-function module can
  // benefit from FastRA-first tiering (a large, short-lived one-fn compile
  // might still want it). No ThreadPool means compileFunctionOnRequest
  // uses the configured allocator (Greedy unless DisableMultipassGreedyRA)
  // and unconditional stub publish; there is no concurrent FastRA.
  const bool UseBackgroundGreedy =
      !Config.DisableMultipassMultithread && NumInternalFunctions > 1;
  if (UseBackgroundGreedy) {
#ifndef ZEN_USE_LLVM_IR
    CompactReactor = preferDemandOnlyLoops(*WasmMod, InitialRAPolicy);
#endif
    uint32_t MaxPoolThreads =
        std::min(Config.NumMultipassThreads, NumInternalFunctions);
    const uint32_t SeedTasks =
        findDeferredWasiEntry() != -1u
            ? 0u
            : static_cast<uint32_t>(WasmMod->getExportedFuncIdxs().size()) +
                  (WasmMod->getStartFuncIdx() != -1u ? 1u : 0u);
    const bool PrivateActive =
        Config.EnableLazyPrivateTiering && !Config.DisableMultipassGreedyRA &&
        Config.LazyTierMaxFunctions && Config.LazyTierMaxBytes &&
        Config.LazyTierBudgetMs;
    const uint32_t NeededThreads =
        std::max<uint32_t>(1u, SeedTasks + (PrivateActive ? 1u : 0u));
    MaxPoolThreads = std::min(MaxPoolThreads, NeededThreads);
    ThreadPool = std::make_unique<common::ThreadPool<WasmFrontendContext>>(
        MaxPoolThreads);
    uint32_t NumThreads = ThreadPool->getThreadCount();
    ZEN_LOG_DEBUG("using %u threads for multipass JIT background compilation",
                  NumThreads);
    std::vector<WasmFrontendContext> Contexts(NumThreads, *MainContext);
    for (uint32_t I = 0; I < NumThreads; ++I) {
      ThreadPool->setThreadContext(I, &Contexts[I]);
    }
    AuxContexts = std::move(Contexts);
    CompileStatuses =
        std::make_unique<std::atomic<CompileStatus>[]>(NumInternalFunctions);
    GreedyRACodePtrs =
        std::make_unique<std::atomic<uint8_t *>[]>(NumInternalFunctions);
    for (uint32_t I = 0; I < NumInternalFunctions; ++I) {
      CompileStatuses[I] = CompileStatus::None;
      GreedyRACodePtrs[I] = nullptr;
    }
  }

#if !defined(ZEN_ENABLE_SGX)
  if (ThreadPool && Config.EnableLazyPrivateTiering &&
      !Config.DisableMultipassGreedyRA && Config.LazyTierMaxFunctions &&
      Config.LazyTierMaxBytes && Config.LazyTierBudgetMs) {
    PrivateBudget = std::make_unique<LazyPromotionBudget>(
        Config.LazyTierMaxFunctions, Config.LazyTierMaxBytes,
        uint64_t(Config.LazyTierBudgetMs) * 1000000);
    PrivateFunctions =
        std::make_unique<PrivateFunction[]>(NumInternalFunctions);
  }
#endif
}

LazyJITCompiler::~LazyJITCompiler() {
  if (ThreadPool) {
    ThreadPool->interrupt();
  }
  if (PrivateBudget && Config.EnableStatistics) {
    const auto S = getPrivateTieringStats();
    ZEN_LOG_INFO(
        "Private tiering: admitted=%u bytes=%llu compile_ms=%.3f profiles=%u "
        "greedy=%u",
        S.AdmittedFunctions, static_cast<unsigned long long>(S.AdmittedBytes),
        S.CompileTimeNs / 1000000.0, S.ProfilingPublishes, S.GreedyPublishes);
    for (uint32_t I = 0; I < NumInternalFunctions; ++I) {
      const auto &P = PrivateFunctions[I];
      if (P.OriginalFast)
        ZEN_LOG_INFO("Private tier function: internal=%u spills=%u "
                     "observed_loops=%llu estimated_loops=%llu "
                     "sample_calls=%llu fast_ns=%llu profile_ns=%llu",
                     I, P.SpillSlots,
                     static_cast<unsigned long long>(P.ObservedLoops),
                     static_cast<unsigned long long>(P.EstimatedLoops),
                     static_cast<unsigned long long>(P.SampledCalls),
                     static_cast<unsigned long long>(P.FastCompileNs),
                     static_cast<unsigned long long>(P.ProfileCompileNs));
    }
  }
  if (Config.EnableStatistics &&
      (OSRQueuedCount.load(std::memory_order_relaxed) > 0 ||
       OSRPromotedCount.load(std::memory_order_relaxed) > 0)) {
    const auto O = getOSRStats();
    ZEN_LOG_INFO("Loop OSR: queued=%u compiled=%u promoted=%u failed=%u",
                 O.QueuedSites, O.CompiledSites, O.PromotedFunctions,
                 O.FailedSites);
  }
  MainContext->ThreadMemPool.deleteObject(Mod);
  delete MainContext;
}

bool LazyJITCompiler::tryDispatchCompileTask(uint32_t FuncIdx) {
  if (!ThreadPool || !CompileStatuses || FuncIdx >= NumInternalFunctions) {
    return false;
  }
  CompileStatus Expected = CompileStatus::None;
  if (!CompileStatuses[FuncIdx].compare_exchange_strong(
          Expected, CompileStatus::Pending, std::memory_order_acq_rel)) {
    return false;
  }
  ThreadPool->pushTask([this, FuncIdx](WasmFrontendContext *Ctx) {
    compileFunctionInBackgroud(*Ctx, FuncIdx);
  });
  ZEN_LOG_DEBUG("push function %d compile task into thread pool", FuncIdx);
  return true;
}

void LazyJITCompiler::dispatchCompileTask(uint32_t FuncIdx) {
  (void)tryDispatchCompileTask(FuncIdx);
}

void LazyJITCompiler::dispatchEntryCompileTasks(WasmFrontendContext &Ctx) {
  // Unexported callees stay on stubs until demanded.
  (void)Ctx;
  uint32_t NumImportFunctions = WasmMod->getNumImportFunctions();
  if (uint32_t StartFuncIdx = WasmMod->getStartFuncIdx();
      StartFuncIdx != -1u && StartFuncIdx >= NumImportFunctions) {
    dispatchCompileTask(StartFuncIdx - NumImportFunctions);
  }
  // The loader appends the hinted entry to the end. Preserve the old DFS
  // priority: start first, then entry, then remaining exports. Tasks are FIFO.
  // dispatchCompileTask deduplicates aliases and a start exported by name.
  const auto &ExportedFuncIdxs = WasmMod->getExportedFuncIdxs();
  for (auto It = ExportedFuncIdxs.rbegin(); It != ExportedFuncIdxs.rend();
       ++It) {
    uint32_t FuncIdx = *It;
    if (FuncIdx >= NumImportFunctions) {
      dispatchCompileTask(FuncIdx - NumImportFunctions);
    }
  }
}

uint32_t LazyJITCompiler::findDeferredWasiEntry() const {
  if (WasmMod->getStartFuncIdx() != -1u ||
      WasmMod->getExportedFuncIdxs().size() != 1)
    return -1u;

  uint32_t Entry;
  if (!WasmMod->getExportFunc("_start", Entry))
    return -1u;
  const auto *Code = WasmMod->getCodeEntry(Entry);
  const auto *Type = WasmMod->getFunctionType(Entry);
  constexpr uint32_t MaxDeferredEntryBytes = 512;
  if (!Code || Code->CodeSize > MaxDeferredEntryBytes || Type->NumParams ||
      Type->NumReturns)
    return -1u;
  return Entry - WasmMod->getNumImportFunctions();
}

void LazyJITCompiler::precompile() {
  LazyInitialRAPolicy::Timer BudgetTimer(InitialRAPolicy, true);
  auto Timer =
      Stats.startRecord(zen::utils::StatisticPhase::JITLazyPrecompilation);
  buildAllMIRFuncTypes(*MainContext, *Mod, *WasmMod);
#ifdef ZEN_USE_LLVM_IR
  Slots = std::make_unique<native::Slot[]>(NumInternalFunctions);
  for (unsigned I = 0; I < NumInternalFunctions; ++I)
    Slots[I] = nullptr;
  Stubs = native::compileStubs(*Mod, *this, Slots.get());
#else
  StubBuilder.allocateStubSpace(NumInternalFunctions);
  StubBuilder.compileStubResolver();
  for (uint32_t I = 0; I < NumInternalFunctions; ++I) {
    StubBuilder.compileFunctionToStub(I);
  }
  StubBuilder.finalizeStubs();
#endif
  if (ThreadPool) {
    DeferredWasiEntry = findDeferredWasiEntry();
    if (DeferredWasiEntry == -1u && !CompactReactor)
      ThreadPool->pushTask([this](WasmFrontendContext *Ctx) {
        dispatchEntryCompileTasks(*Ctx);
      });
  }
  uint32_t NumImportFunctions = WasmMod->getNumImportFunctions();
  for (uint32_t I = 0; I < NumInternalFunctions; ++I) {
    uint32_t RealFuncIdx = NumImportFunctions + I;
    CodeEntry *CE = WasmMod->getCodeEntry(RealFuncIdx);
    ZEN_ASSERT(CE);
#ifdef ZEN_USE_LLVM_IR
    CE->JITCodePtr = Stubs[I];
#else
    CE->JITCodePtr = StubBuilder.getFuncStubCodePtr(I);
#endif
    // JIT_DUMP_WRITE_FUNC(RealFuncIdx, CE->JITCodePtr,
    //                     MainContext.FuncSizeMap[FuncIdx]);
    // INSERT_JITED_FUNC_PTR((void *)(CE->JITCodePtr), RealFuncIdx);
  }
  Stats.noteLazyStubsPrecompiled(NumInternalFunctions);
  Stats.stopRecord(Timer);
}

uint8_t *LazyJITCompiler::compileFunction(
    WasmFrontendContext &Ctx, uint32_t FuncIdx, bool DisableGreedyRA,
    uint8_t *LoopTick, bool AllowLoopGreedy, bool *SelectedLoopGreedy,
    bool CollectPrivateMetadata, [[maybe_unused]] WalkRegion *DeferredWalk) {
#ifdef ZEN_USE_LLVM_IR
  Ctx.LoopTick = LoopTick;
  return native::compileWasm(Ctx, *Mod, DisableGreedyRA, Stubs, FuncIdx)
      .front();
#else
  LazyInitialRAPolicy::Timer BudgetTimer(InitialRAPolicy, AllowLoopGreedy);
  const bool LoopGreedy = compileWasmToMC(
      Ctx, *Mod, FuncIdx, DisableGreedyRA, LoopTick, AllowLoopGreedy,
      &BudgetTimer, CollectPrivateMetadata, DeferredWalk);
  if (SelectedLoopGreedy)
    *SelectedLoopGreedy = LoopGreedy;
  emitObjectBufferImpl(&Ctx, NumInternalFunctions);
  uint8_t *JITCode = const_cast<uint8_t *>(Ctx.CodeMPool->getMemStart());
  for (const auto &Reloc : Ctx.ExternRelocs) {
    uint64_t RelOffset = Ctx.CodeOffset + Reloc.Offset;
    uint64_t FuncSymValue =
        StubBuilder.getFuncStubCodePtr(Reloc.CalleeFuncIdx) - JITCode;
    uint64_t RelValue = FuncSymValue + Reloc.Addend - RelOffset;
    JITCode[RelOffset] = RelValue & 0xff;
    JITCode[RelOffset + 1] = (RelValue >> 8) & 0xff;
    JITCode[RelOffset + 2] = (RelValue >> 16) & 0xff;
    JITCode[RelOffset + 3] = (RelValue >> 24) & 0xff;
  }
  Ctx.ExternRelocs.clear();
  Ctx.FuncOffsetMap.clear();
  uint8_t *JITFuncCodePtr = Ctx.CodePtr;
  auto *Entry = JITFuncCodePtr;
#ifdef ZEN_LAZY_WALK_GATE
  if (DeferredWalk && DeferredWalk->ExitBlock &&
      Ctx.getMCLowering().hasDirectText()) {
    Entry = LazyWalkGate::emit(
        JITFuncCodePtr, Ctx.CodeSize, TO_MPROTECT_CODE_SIZE(Ctx.CodeSize),
        StubBuilder.getFuncStubCodePtr(FuncIdx), *DeferredWalk, this,
        [](LazyJITCompiler *Owner, uint8_t *Stub, uint8_t *Cold) noexcept {
          // Recheck publication under ForegroundMutex. Only complete
          // page-aligned bodies have a compatible continuation offset.
          try {
            auto *Entry =
                Owner->resolveFunction(Stub, LazyWalkGate::Threshold, true);
            if (Entry && reinterpret_cast<uintptr_t>(Entry) %
                                 zen::common::CodeMemPool::PageSize ==
                             0)
              return Entry;
          } catch (...) {
            // Optional compilation must never unwind through a guest frame.
          }
          return Cold;
        });
  }
#endif
  platform::mprotect(JITFuncCodePtr, TO_MPROTECT_CODE_SIZE(Ctx.CodeSize),
                     PROT_READ | PROT_EXEC);
  if (LoopGreedy)
    ForegroundLoopGreedyCount.fetch_add(1, std::memory_order_release);
  return Entry;
#endif
}

void LazyJITCompiler::compileFunctionInBackgroud(WasmFrontendContext &Ctx,
                                                 uint32_t FuncIdx) {
  ZEN_LOG_DEBUG("compile function %d in background", FuncIdx);
  // Attempt/start count: incremented at entry, before compile/Done/stub patch.
  BackgroundCompileCount.fetch_add(1, std::memory_order_relaxed);
  CompileStatuses[FuncIdx] = CompileStatus::InProgress;
  auto Timer = Stats.startRecord(utils::StatisticPhase::JITLazyBgCompilation);
  uint8_t *JITFuncCodePtr =
      compileFunction(Ctx, FuncIdx, Config.DisableMultipassGreedyRA);
  // Publish order: GreedyRA pointer, then Done, then stub patch.
  // Done-before-patch lets a foreground thread that observes Done return
  // GreedyRA even if the stub still points at the trampoline. Stub quality is
  // monotonic (trampoline -> FastRA -> GreedyRA): FastRA may only CAS from
  // trampoline, so this unconditional GreedyRA patch upgrades and cannot be
  // rolled back.
  GreedyRACodePtrs[FuncIdx] = JITFuncCodePtr;
  CompileStatuses[FuncIdx] = CompileStatus::Done;
#ifdef ZEN_USE_LLVM_IR
  Slots[FuncIdx].store(JITFuncCodePtr, std::memory_order_release);
#else
  JITStubBuilder::updateStubJmpTargetPtr(
      StubBuilder.getFuncStubCodePtr(FuncIdx), JITFuncCodePtr);
#endif
  // Completion/publication count: after canonical pointer, Done, and stub
  // xchg. Release pairs with acquire loads of getBackgroundPublishCount.
  BackgroundPublishCount.fetch_add(1, std::memory_order_release);
  Stats.stopRecord(Timer);
}

#ifdef ZEN_USE_LLVM_IR
uint8_t *LazyJITCompiler::compileFunctionOnRequest(uint32_t FuncIdx) {
  if (TestHooks && TestHooks->BeforeLock)
    TestHooks->BeforeLock();
  std::lock_guard<std::mutex> Guard(ForegroundMutex);
  auto &Slot = Slots[FuncIdx];
  if (auto *Ready = Slot.load(std::memory_order_acquire))
    return Ready;
  ++ForegroundCompileCount;
  if (TestHooks && TestHooks->BeforeCompile)
    TestHooks->BeforeCompile(FuncIdx);
  auto Timer = Stats.startRecord(utils::StatisticPhase::JITLazyFgCompilation);
  uint8_t *Code = nullptr;
#if defined(ZEN_MULTIPASS_LAZY_TIER0_SINGLEPASS) &&                            \
    defined(ZEN_BUILD_TARGET_AARCH64)
  if (Config.EnableLazyLoopOSR && Config.LazyLoopOSRMaxSites &&
      !Config.DisableMultipassGreedyRA && canUseTier0Singlepass()) {
    const auto Real = FuncIdx + WasmMod->getNumImportFunctions();
    const auto *Body = WasmMod->getCodeEntry(Real);
    const auto *Type = WasmMod->getFunctionType(Real);
    const auto &Summary = Body->Summary;
    if (Summary.hasLoop() && !Summary.hasIndirectCall() &&
        !isExportedOrStartFunc(Real) && Type->NumReturns <= 1 &&
        Body->CodeSize <= 40 * 1024 && Summary.LoopCount <= 64 &&
        Type->NumParams + Body->NumLocals <= 4096) {
      Code = compileTier0Function(FuncIdx);
    }
  }
#endif
  if (!Code && PrivateFunctions && isPrivateCandidate(FuncIdx) &&
      canInstallPrivateGate()) {
    auto &P = PrivateFunctions[FuncIdx];
    const native::Counter Entry{
        &P.EntryRemaining, &P, [](void *Cookie) noexcept {
          auto &Helper = *static_cast<PrivateFunction *>(Cookie);
          try {
            Helper.Owner->handlePrivateEntry(Helper.Index);
          } catch (...) {
            Helper.Owner->stopPrivateProfiling(Helper.Index);
          }
        }};
    const auto Start = std::chrono::steady_clock::now();
    auto Code =
        native::compileWasm(*MainContext, *Mod, true, Stubs, FuncIdx, &Entry);
    Stats.stopRecord(Timer);
    std::lock_guard<std::mutex> Lock(PrivateMutex);
    P.Owner = this;
    P.Index = FuncIdx;
    P.FastCompileNs = std::chrono::duration_cast<std::chrono::nanoseconds>(
                          std::chrono::steady_clock::now() - Start)
                          .count();
    // LLVM does not expose FastRA spills. Estimate loop pressure from locals.
    P.SpillSlots = MainContext->getWasmFuncCode().NumLocals;
    P.EntryQuantum = Config.LazyTierCallThreshold;
    P.EntryRemaining.store(P.EntryQuantum, std::memory_order_relaxed);
    P.OriginalFast = Code.front();
    P.EntryGate = Code.back();
    PrivateEntryGates.fetch_add(1, std::memory_order_relaxed);
    uint8_t *Expected = nullptr;
    return Slot.compare_exchange_strong(Expected, P.EntryGate) ? P.OriginalFast
                                                               : Expected;
  }
  if (!Code)
    Code = compileFunction(*MainContext, FuncIdx,
                           ThreadPool || Config.DisableMultipassGreedyRA);
  Stats.stopRecord(Timer);
  if (TestHooks && TestHooks->BeforePublish)
    TestHooks->BeforePublish(FuncIdx);
  uint8_t *Expected = nullptr;
  return Slot.compare_exchange_strong(Expected, Code) ? Code : Expected;
}
#endif

bool LazyJITCompiler::isExportedOrStartFunc(uint32_t RealFuncIdx) const {
  if (RealFuncIdx == WasmMod->getStartFuncIdx()) {
    return true;
  }
  for (uint32_t Export : WasmMod->getExportedFuncIdxs()) {
    if (Export == RealFuncIdx) {
      return true;
    }
  }
  return false;
}

bool LazyJITCompiler::canUseTier0Singlepass() const {
#ifdef ZEN_MULTIPASS_LAZY_TIER0_SINGLEPASS
  return ThreadPool && !WasmMod->usesReferenceTypes() &&
         zen::singlepass::Tier0SinglepassCompiler::isSupported();
#else
  return false;
#endif
}

uint8_t *LazyJITCompiler::compileTier0Function(uint32_t FuncIdx) {
#ifdef ZEN_MULTIPASS_LAZY_TIER0_SINGLEPASS
  LazyInitialRAPolicy::Timer BudgetTimer(InitialRAPolicy, true);
  std::call_once(Tier0InitOnce, [this] {
    const bool EnableOSR = Config.EnableLazyLoopOSR &&
                           Config.LazyLoopOSRMaxSites > 0 &&
                           !Config.DisableMultipassGreedyRA && ThreadPool;
    Tier0Compiler = std::make_unique<zen::singlepass::Tier0SinglepassCompiler>(
        WasmMod, EnableOSR, static_cast<int64_t>(Config.LazyLoopOSRThreshold),
        EnableOSR ? &LazyJITCompiler::requestLoopOSR : nullptr);
  });
  uint8_t *BodyPtr = Tier0Compiler->compileFunction(FuncIdx);
  if (BodyPtr)
    ForegroundTier0CompileCount.fetch_add(1, std::memory_order_release);
  return BodyPtr;
#else
  (void)FuncIdx;
  ZEN_UNREACHABLE();
#endif
}

#ifdef ZEN_ENABLE_SINGLEPASS_JIT
uint8_t *
LazyJITCompiler::requestLoopOSR(runtime::Instance *Inst,
                                zen::singlepass::OSRLoopSite *Site) noexcept {
  if (!Inst || !Site) {
    return nullptr;
  }
  try {
    auto *Compiler = Inst->getModule()->getLazyJITCompiler();
    if (uint8_t *Ready = Site->OSRCodePtr.load(std::memory_order_acquire)) {
#ifdef ZEN_BUILD_TARGET_AARCH64
      if (Compiler) {
        const auto *Body = Compiler->WasmMod->getCodeEntry(
            Site->FuncIdx + Compiler->WasmMod->getNumImportFunctions());
        const auto Limit = Compiler->Config.osrPromotionReentries(
            Body->CodeSize, Body->Summary.LoopCount);
        if (Limit &&
            Site->Entries.fetch_add(1, std::memory_order_relaxed) + 1 ==
                Limit &&
            Compiler->tryDispatchCompileTask(Site->FuncIdx))
          Compiler->OSRPromotedCount.fetch_add(1, std::memory_order_release);
      }
#endif
      return Ready;
    }
    if (!Compiler || !Compiler->ThreadPool) {
      Site->State.store(3, std::memory_order_relaxed);
      Site->Countdown.store(1000000000LL, std::memory_order_relaxed);
      return nullptr;
    }

    uint8_t Expected = 0; // Cold
    if (Site->State.compare_exchange_strong(Expected, 1,
                                            std::memory_order_acq_rel)) {
#ifndef ZEN_ENABLE_DWASM
      if (Site->LoopOrdinal == zen::singlepass::OSRLoopSite::PromotionOnly) {
        // Heat-only sites never request or publish a continuation. The
        // function-level CAS also deduplicates normal OSR promotions.
        Site->State.store(3, std::memory_order_release);
        if (!Compiler->CompactReactor && !Compiler->PrivateFunctions &&
            Compiler->tryDispatchCompileTask(Site->FuncIdx))
          Compiler->OSRPromotedCount.fetch_add(1, std::memory_order_release);
        return nullptr;
      }
#endif
      uint32_t PrevQueued =
          Compiler->OSRQueuedCount.load(std::memory_order_relaxed);
      bool Admitted = false;
      while (PrevQueued < Compiler->Config.LazyLoopOSRMaxSites) {
        if (Compiler->OSRQueuedCount.compare_exchange_weak(
                PrevQueued, PrevQueued + 1, std::memory_order_acq_rel,
                std::memory_order_relaxed)) {
          Admitted = true;
          break;
        }
      }
      if (!Admitted) {
        Site->State.store(3, std::memory_order_release);
        Site->Countdown.store(1000000000LL, std::memory_order_release);
        return nullptr;
      }
      Site->Countdown.store(
          static_cast<int64_t>(Compiler->Config.LazyLoopOSRCooldown),
          std::memory_order_release);
      Compiler->ThreadPool->pushTask(
          [Compiler, Site](WasmFrontendContext *Ctx) {
            Compiler->compileLoopOSR(*Ctx, Site);
          });
      return nullptr;
    }

    const uint8_t CurState = Site->State.load(std::memory_order_acquire);
    if (CurState == 1) {
      if (uint8_t *Ready = Site->OSRCodePtr.load(std::memory_order_acquire)) {
        return Ready;
      }
      Site->Countdown.store(
          static_cast<int64_t>(Compiler->Config.LazyLoopOSRCooldown),
          std::memory_order_release);
      return nullptr;
    }

    if (CurState == 2) {
      return Site->OSRCodePtr.load(std::memory_order_acquire);
    }

    Site->Countdown.store(1000000000LL, std::memory_order_relaxed);
    return nullptr;
  } catch (...) {
    Site->State.store(3, std::memory_order_release);
    Site->Countdown.store(1000000000LL, std::memory_order_release);
    return nullptr;
  }
}

void LazyJITCompiler::compileLoopOSR(WasmFrontendContext &Ctx,
                                     zen::singlepass::OSRLoopSite *Site) {
  try {
    if (Ctx.Inited) {
      Ctx.MemPool.reset();
      if (Ctx.Lazy) {
        Ctx.reinitialize();
      }
    } else {
      Ctx.initialize();
    }

    const uint32_t FuncIdx = Site->FuncIdx;
    const uint32_t RealFuncIdx = FuncIdx + WasmMod->getNumImportFunctions();
    TypeEntry *FuncType = WasmMod->getFunctionType(RealFuncIdx);
    CodeEntry *FuncCode = WasmMod->getCodeEntry(RealFuncIdx);
    ZEN_ASSERT(FuncType && FuncCode);

    Ctx.LoopTick = nullptr;
    Ctx.CollectTieringMetadata = false;
    Ctx.setCurFunc(FuncIdx, FuncType, FuncCode);
    Ctx.OSRLoopOrdinal = Site->LoopOrdinal;

    MFunction MFunc(Ctx, NumInternalFunctions);
#ifndef ZEN_USE_LLVM_IR
    CgFunction CgFunc(Ctx, MFunc);
#endif
    MType *MRetType =
        Ctx.getMIRTypeFromWASMType(FuncType->getNativeReturnType());
    MType *VoidPtrTy = MPointerType::create(Ctx, Ctx.VoidType);
    MType *OSRParamTypes[2] = {VoidPtrTy, VoidPtrTy};
    MFunc.setFunctionType(MFunctionType::create(Ctx, *MRetType, OSRParamTypes));

    FunctionMirBuilder MIRBuilder(Ctx, MFunc, /*CollectInitialRAHints=*/true);
    if (!MIRBuilder.compile(&Ctx)) {
      Ctx.OSRLoopOrdinal = WasmFrontendContext::NoOSRLoop;
      OSRFailedCount.fetch_add(1, std::memory_order_relaxed);
      Site->State.store(3, std::memory_order_release);
      Site->Countdown.store(1000000000LL, std::memory_order_release);
      return;
    }
    Ctx.OSRLoopOrdinal = WasmFrontendContext::NoOSRLoop;
    uint32_t LiveBBs = 0;
    uint32_t LiveStmts = 0;
    for (const MBasicBlock *BB : MFunc) {
      if (!BB->empty()) {
        ++LiveBBs;
        LiveStmts += BB->getNumStatements();
      }
    }
    // Allow compact br_table FSM loops (e.g., json_scanner: 79 BBs / 271 stmts)
    // while continuing to reject giant functions (e.g., irb.wasm: 304..8912
    // BBs).
    static constexpr uint32_t MaxOSRLiveBBs = 96;
    static constexpr uint32_t MaxOSRLiveStmts = 800;
    if (LiveBBs > MaxOSRLiveBBs || LiveStmts > MaxOSRLiveStmts) {
      OSRFailedCount.fetch_add(1, std::memory_order_relaxed);
      Site->State.store(3, std::memory_order_release);
      Site->Countdown.store(std::numeric_limits<int64_t>::max() / 2,
                            std::memory_order_release);
      return;
    }

#ifdef ZEN_USE_LLVM_IR
    optimizeMIR(*Mod, MFunc);
    auto *PublishPtr = native::compileOSR(MFunc, Stubs, LLVMOSREntries);
#else
    const bool FP = MIRBuilder.hasCallFreeNestedFPLoop();
    const bool Word = MIRBuilder.hasCallFreeDeepWordLoop();
    const bool AutoScalarAVX = FP || Word;
    Ctx.EnableGreedyScalarAVX = false;
    if (Config.EnableGreedyScalarAVX ||
        (!Config.DisableAutoGreedyScalarAVX && AutoScalarAVX)) {
      static const bool HostHasAVX = [] {
        llvm::StringMap<bool> Features;
        return llvm::sys::getHostCPUFeatures(Features) &&
               Features.lookup("avx");
      }();
      Ctx.EnableGreedyScalarAVX = ScalarAVXPolicy::enabled(
          Config.EnableGreedyScalarAVX, !Config.DisableAutoGreedyScalarAVX,
          HostHasAVX, /*UsesGreedyRA=*/true, AutoScalarAVX);
    }

#ifdef NDEBUG
    constexpr bool VerifyWasmMIR = false;
#else
    constexpr bool VerifyWasmMIR = true;
#endif
    compileMIRToCgIR(*Mod, MFunc, CgFunc, /*DisableGreedyRA=*/false, false,
                     VerifyWasmMIR, Ctx.NumWasmLoops != 0);
    Ctx.getMCLowering().runOnCgFunction(CgFunc, NumInternalFunctions);
    emitObjectBufferImpl(&Ctx, NumInternalFunctions);
    uint8_t *JITCode = const_cast<uint8_t *>(Ctx.CodeMPool->getMemStart());
    for (const auto &Reloc : Ctx.ExternRelocs) {
      uint64_t RelOffset = Ctx.CodeOffset + Reloc.Offset;
      uint64_t FuncSymValue =
          StubBuilder.getFuncStubCodePtr(Reloc.CalleeFuncIdx) - JITCode;
      uint64_t RelValue = FuncSymValue + Reloc.Addend - RelOffset;
      JITCode[RelOffset] = RelValue & 0xff;
      JITCode[RelOffset + 1] = (RelValue >> 8) & 0xff;
      JITCode[RelOffset + 2] = (RelValue >> 16) & 0xff;
      JITCode[RelOffset + 3] = (RelValue >> 24) & 0xff;
    }
    Ctx.ExternRelocs.clear();
    Ctx.FuncOffsetMap.clear();
    uint8_t *OSRPtr = Ctx.CodePtr;
    platform::mprotect(OSRPtr, TO_MPROTECT_CODE_SIZE(Ctx.CodeSize),
                       PROT_READ | PROT_EXEC);

    // Gate ready OSR continuations behind a Tier-0 re-entry counter so short
    // runs pay zero wasted background GreedyRA compiles while sustained loops
    // promote the enclosing function stub once and then bypass the gate.
    // Design references:
    // - D'Elia & Demetrescu, "On-Stack Replacement, Distilled" (PLDI 2018)
    // - HotSpot C1/C2 OSR-to-method promotion counters (Paleczny et al., 2001)
    // - V8 Maglev/TurboFan invocation feedback before full-function tier-up
    uint8_t *PublishPtr = OSRPtr;
    const uint64_t Reentries = Config.osrPromotionReentries(
        FuncCode->CodeSize, FuncCode->Summary.LoopCount);
    if (!CompactReactor && !PrivateFunctions && Reentries &&
        !Config.DisableMultipassGreedyRA && ThreadPool && CompileStatuses &&
        FuncIdx < NumInternalFunctions &&
        CompileStatuses[FuncIdx].load(std::memory_order_acquire) ==
            CompileStatus::None) {
      static_assert(sizeof(std::atomic<uint64_t>) == sizeof(uint64_t));
      static_assert(std::atomic<uint64_t>::is_always_lock_free);
      std::lock_guard<std::mutex> Lock(OSRPromoteMutex);
      if (CompileStatuses[FuncIdx].load(std::memory_order_acquire) ==
          CompileStatus::None) {
        OSRPromoteRecords.emplace_back();
        OSRPromoteRecord &Rec = OSRPromoteRecords.back();
        Rec.Owner = this;
        Rec.Site = Site;
        Rec.RealOSRPtr = OSRPtr;
        Rec.FuncIdx = FuncIdx;
        Rec.Remaining.store(Reentries, std::memory_order_relaxed);
        if (uint8_t *Gate = StubBuilder.compileOSREntryPromoteGate(
                reinterpret_cast<uint64_t *>(&Rec.Remaining), OSRPtr, &Rec,
                &LazyJITCompiler::osrPromoteCallback)) {
          PublishPtr = Gate;
        } else {
          OSRPromoteRecords.pop_back();
        }
      }
    }

#endif
    Site->OSRCodePtr.store(PublishPtr, std::memory_order_release);
    Site->State.store(2, std::memory_order_release);
    Site->Countdown.store(0, std::memory_order_release);
    OSRCompiledCount.fetch_add(1, std::memory_order_release);
  } catch (...) {
    Ctx.OSRLoopOrdinal = WasmFrontendContext::NoOSRLoop;
    Ctx.ExternRelocs.clear();
    Ctx.FuncOffsetMap.clear();
    Ctx.getObjBuffer().clear();
    OSRFailedCount.fetch_add(1, std::memory_order_relaxed);
    Site->State.store(3, std::memory_order_release);
    Site->Countdown.store(1000000000LL, std::memory_order_release);
  }
}

void LazyJITCompiler::osrPromoteCallback(void *Cookie) noexcept {
  if (!Cookie) {
    return;
  }
  auto *Rec = static_cast<OSRPromoteRecord *>(Cookie);
  try {
    // Bypass the gate immediately so steady-state OSR entries jump directly
    // to RealOSRPtr with zero counter overhead.
    if (Rec->Site && Rec->RealOSRPtr) {
      Rec->Site->OSRCodePtr.store(Rec->RealOSRPtr, std::memory_order_release);
    }
    if (!Rec->Dispatched.exchange(true, std::memory_order_acq_rel) &&
        Rec->Owner && Rec->Owner->tryDispatchCompileTask(Rec->FuncIdx)) {
      Rec->Owner->OSRPromotedCount.fetch_add(1, std::memory_order_release);
    }
  } catch (...) {
    // No C++ exception may unwind through the generated OSR promotion gate.
  }
}
#endif

#ifndef ZEN_USE_LLVM_IR
uint8_t *LazyJITCompiler::installPrivateEntryGate(
    uint32_t FuncIdx, uint8_t *FuncStubCodePtr, uint8_t *FastCodePtr,
    uint32_t SpillSlots, uint64_t FastCompileNs, bool FromTier0) {
  std::lock_guard<std::mutex> PrivateLock(PrivateMutex);
  auto &P = PrivateFunctions[FuncIdx];
  P.Owner = this;
  P.Index = FuncIdx;
  P.OriginalFast = FastCodePtr;
  P.SpillSlots = SpillSlots;
  P.FromTier0 = FromTier0;
  P.FastCompileNs = FastCompileNs;
  P.EntryQuantum = Config.LazyTierCallThreshold;
  P.EntryRemaining.store(P.EntryQuantum, std::memory_order_relaxed);
  static_assert(sizeof(std::atomic<uint64_t>) == sizeof(uint64_t));
  static_assert(std::atomic<uint64_t>::is_always_lock_free);
  PrivateEntryGates.fetch_add(1, std::memory_order_relaxed);
  P.EntryGate = StubBuilder.compileEntryCounterGate(
      reinterpret_cast<uint64_t *>(&P.EntryRemaining), FastCodePtr,
      FuncStubCodePtr);
  if (CompileStatuses[FuncIdx] == CompileStatus::Done)
    return GreedyRACodePtrs[FuncIdx];
  JITStubBuilder::tryUpdateStubJmpTargetIfTrampoline(FuncStubCodePtr,
                                                     P.EntryGate);
  if (CompileStatuses[FuncIdx] == CompileStatus::Done)
    return GreedyRACodePtrs[FuncIdx];
  return FastCodePtr;
}

uint8_t *LazyJITCompiler::compileFunctionOnRequest(uint8_t *FuncStubCodePtr,
                                                   uint32_t FirstArg) {
  return resolveFunction(FuncStubCodePtr, FirstArg, false);
}

uint8_t *LazyJITCompiler::resolveFunction(uint8_t *FuncStubCodePtr,
                                          [[maybe_unused]] uint32_t FirstArg,
                                          [[maybe_unused]] bool DeepBatch) {
  uint32_t FuncIdx = StubBuilder.getFuncIdxByStubCodePtr(FuncStubCodePtr);
  std::unique_lock<std::mutex> ForegroundGuard;
  WalkRegion *WalkRequest = nullptr;
  bool Serialize = CompactReactor || PrivateFunctions;
#ifdef ZEN_LAZY_WALK_GATE
  WalkRegion Deferred;
  WalkFeedbackSource Feedback{WalkFeedback, NextFeedback, FeedbackSlots};
  Serialize |= !ThreadPool;
#endif
  if (Serialize)
    ForegroundGuard = std::unique_lock<std::mutex>(ForegroundMutex);
#ifdef ZEN_LAZY_WALK_GATE
  if (!ThreadPool) {
    // A stale resolver entry can race either publication. Only an
    // installed short gate may request a second compilation.
    const int32_t Offset = stub_jmp::loadRel32(FuncStubCodePtr);
    if (Offset != stub_jmp::kTrampolineRel32) {
      auto *Entry = FuncStubCodePtr + 5 + Offset;
      const bool FirstDemand = LazyWalkGate::installed(Entry + 1);
      const bool Sampling =
          LazyWalkGate::installed(Entry + LazyWalkGate::SampleToGate);
      // A racing call at the original stub has no depth evidence,
      // regardless of the size of its argument.
      if (Sampling && !DeepBatch)
        return Entry;
      auto *Gate = Sampling ? Entry + LazyWalkGate::SampleToGate
                            : (FirstDemand ? Entry + 1 : Entry);
      if (!LazyWalkGate::installed(Gate) || FirstArg < LazyWalkGate::Threshold)
        return Entry;
      if (FirstDemand && FirstArg < LazyWalkGate::Immediate) {
        JITStubBuilder::updateStubJmpTargetPtr(FuncStubCodePtr, Gate);
        return LazyWalkGate::body(Gate);
      }
      WalkRegion Recipe;
      Recipe.load(Gate - 1);
      auto &Pool = WasmMod->getJITCodeMemPool();
      constexpr size_t Page = zen::common::CodeMemPool::PageSize;
      static_assert(zen::common::CodeMemPool::MaxCodeSize / Page < (1u << 19));
      auto *Base = const_cast<uint8_t *>(Pool.getMemStart());
      uint32_t ExitPrefix = 0;
      if (Recipe.LocalBytes) {
        // Many helpers agree through the latch but compute different
        // results. Reject those before walking either packed recipe.
        // Equal prefixes still require full recipe and body equality.
        if (Recipe.ExitOffset < Recipe.LocalBytes)
          std::memcpy(&ExitPrefix, LazyWalkGate::body(Gate) + Recipe.ExitOffset,
                      std::min<size_t>(sizeof(ExitPrefix),
                                       Recipe.LocalBytes - Recipe.ExitOffset));
        ExitPrefix = (ExitPrefix ^ (ExitPrefix >> 24)) & 0xffffff;
        auto SharedPage = WalkTemplates.find(ExitPrefix, [&](size_t End) {
          return LazyWalkGate::matches(
              Gate, Base + End * Page - LazyWalkGate::Size, Recipe);
        });
        if (SharedPage) {
          auto *Shared = Base + SharedPage * Page;
          JITStubBuilder::updateStubJmpTargetPtr(FuncStubCodePtr, Shared);
          return Shared;
        }
      }
      auto Timer =
          Stats.startRecord(utils::StatisticPhase::JITLazyFgCompilation);
      uint8_t *Hint = nullptr;
      if (Recipe.LocalBytes && Recipe.LinkIndex < 16 && Recipe.Predicate.Size)
        Hint = Feedback.take();
      auto *Hot = LazyWalkGate::promote(Gate, Pool, Recipe, Hint);
      Stats.stopRecord(Timer);
      if (Hot != LazyWalkGate::body(Gate)) {
        ForegroundCompileCount.fetch_add(1, std::memory_order_relaxed);
        if (Recipe.LocalBytes) {
          WalkTemplates.insert({ExitPrefix,
                                size_t(Gate + LazyWalkGate::Size - Base) / Page,
                                size_t(Hot - Base) / Page, 0});
        }
      }
      JITStubBuilder::updateStubJmpTargetPtr(FuncStubCodePtr, Hot);
      return Hot;
    } else {
      Deferred.ExitBlock = 0;
      Deferred.CanDefer = FirstArg < LazyWalkGate::Threshold;
      Deferred.ProbeFeedback = &Feedback;
      WalkRequest = &Deferred;
    }
  }
#endif
  if (CompactReactor) {
    // Another foreground caller may have resolved this stub while we waited.
    const int32_t Offset = stub_jmp::loadRel32(FuncStubCodePtr);
    if (Offset != stub_jmp::kTrampolineRel32)
      return FuncStubCodePtr + 5 + Offset;
  }
  if (PrivateFunctions && PrivateFunctions[FuncIdx].OriginalFast)
    return handlePrivateEntry(FuncIdx);
  if (!ThreadPool || CompactReactor || FuncIdx == DeferredWasiEntry) {
    // A deferred entry has no background compiler. Use Tier-0 Singlepass when
    // available and the small _start wrapper has no loop; otherwise use the
    // configured Multipass allocator directly, as in serial lazy.
    // Compact reactors keep a pool for OSR only. All stub writes here
    // are foreground writes.
    ForegroundCompileCount.fetch_add(1, std::memory_order_relaxed);
    auto Timer = Stats.startRecord(utils::StatisticPhase::JITLazyFgCompilation);
    uint8_t *JITFuncCodePtr = nullptr;
#ifdef ZEN_MULTIPASS_LAZY_TIER0_SINGLEPASS
    // Leave the trampoline installed after a multi-loop helper's first
    // execution. A second demand pays for Greedy. Keep the pool for OSR
    // during a long first call, but never queue a competing whole body.
    if (CompactReactor && Config.EnableLazyLoopOSR &&
        Config.LazyLoopOSRMaxSites &&
        FuncIdx != WasmMod->getExportedFuncIdxs().front() &&
        WasmMod->getCodeEntry(FuncIdx)->Summary.LoopCount > 1 &&
        !(ProbedLoops & (1u << FuncIdx))) {
      JITFuncCodePtr = compileTier0Function(FuncIdx);
      ProbedLoops |= 1u << FuncIdx;
      Stats.stopRecord(Timer);
      return JITFuncCodePtr;
    }
    if (FuncIdx == DeferredWasiEntry && canUseTier0Singlepass()) {
      const uint32_t RealFuncIdx = FuncIdx + WasmMod->getNumImportFunctions();
      const auto *FuncCode = WasmMod->getCodeEntry(RealFuncIdx);
      if (!FuncCode->Summary.hasLoop()) {
        JITFuncCodePtr = compileTier0Function(FuncIdx);
      }
    }
#endif
    if (!JITFuncCodePtr) {
      JITFuncCodePtr = compileFunction(*MainContext, FuncIdx,
                                       Config.DisableMultipassGreedyRA, nullptr,
                                       false, nullptr, false, WalkRequest);
    }
    JITStubBuilder::updateStubJmpTargetPtr(FuncStubCodePtr, JITFuncCodePtr);
    Stats.stopRecord(Timer);
    return JITFuncCodePtr;
  }
  // After background GreedyRA is Done, never downgrade the stub.
  if (CompileStatuses[FuncIdx] == CompileStatus::Done) {
    return GreedyRACodePtrs[FuncIdx];
  }
  ZEN_LOG_DEBUG("compile function %d on request", FuncIdx);
  // Attempt/start count: entered foreground compilation, before Done
  // re-check / CAS.
  ForegroundCompileCount.fetch_add(1, std::memory_order_relaxed);
  auto Timer = Stats.startRecord(utils::StatisticPhase::JITLazyFgCompilation);
  const bool PrivateCandidate = PrivateFunctions && isPrivateCandidate(FuncIdx);
#ifdef ZEN_MULTIPASS_LAZY_TIER0_SINGLEPASS
  if (canUseTier0Singlepass()) {
    const uint32_t RealFuncIdx = FuncIdx + WasmMod->getNumImportFunctions();
    const auto *FuncCode = WasmMod->getCodeEntry(RealFuncIdx);
    const auto &Summary = FuncCode->Summary;
    const bool ExportedLoop =
        Summary.hasLoop() && isExportedOrStartFunc(RealFuncIdx);
    const bool AllowLoopGreedy = !Config.DisableMultipassGreedyRA;
    const bool MaybeGreedy =
        Summary.initialGreedyQualifies() &&
        InitialRAPolicy.eligibility(AllowLoopGreedy, FuncCode->CodeSize, 0) ==
            LazyInitialRAPolicy::Decision::Eligible;
    if (!ExportedLoop && !MaybeGreedy) {
      const auto PrivateStart = PrivateCandidate
                                    ? std::chrono::steady_clock::now()
                                    : std::chrono::steady_clock::time_point{};
      uint8_t *JITFuncCodePtr = compileTier0Function(FuncIdx);
      const auto PrivateNs =
          PrivateCandidate
              ? std::chrono::duration_cast<std::chrono::nanoseconds>(
                    std::chrono::steady_clock::now() - PrivateStart)
                    .count()
              : 0;
      Stats.stopRecord(Timer);
      if (PrivateCandidate && canInstallPrivateGate()) {
        return installPrivateEntryGate(FuncIdx, FuncStubCodePtr, JITFuncCodePtr,
                                       0, static_cast<uint64_t>(PrivateNs),
                                       /*FromTier0=*/true);
      }
      if (CompileStatuses[FuncIdx] == CompileStatus::Done) {
        return GreedyRACodePtrs[FuncIdx];
      }
      JITStubBuilder::tryUpdateStubJmpTargetIfTrampoline(FuncStubCodePtr,
                                                         JITFuncCodePtr);
      if (CompileStatuses[FuncIdx] == CompileStatus::Done) {
        return GreedyRACodePtrs[FuncIdx];
      }
      return JITFuncCodePtr;
    }
  }
#endif
  // Prefer FastRA for startup, allowing bounded numeric loop nests to use
  // Greedy immediately. Parallel foreground requests may each produce a body;
  // at least this caller gets a runnable pointer even if stub CAS loses.
  const auto PrivateStart = PrivateCandidate
                                ? std::chrono::steady_clock::now()
                                : std::chrono::steady_clock::time_point{};
  bool SelectedLoopGreedy = false;
  uint8_t *JITFuncCodePtr = compileFunction(
      *MainContext, FuncIdx, true, nullptr, !Config.DisableMultipassGreedyRA,
      &SelectedLoopGreedy, PrivateCandidate);
  const auto PrivateNs =
      PrivateCandidate ? std::chrono::duration_cast<std::chrono::nanoseconds>(
                             std::chrono::steady_clock::now() - PrivateStart)
                             .count()
                       : 0;
  Stats.stopRecord(Timer);
  if (!SelectedLoopGreedy && PrivateCandidate && MainContext->NumWasmLoops &&
      !MainContext->NumGuestCalls && MainContext->LastSpillSlots >= 2 &&
      canInstallPrivateGate()) {
    return installPrivateEntryGate(FuncIdx, FuncStubCodePtr, JITFuncCodePtr,
                                   MainContext->LastSpillSlots,
                                   static_cast<uint64_t>(PrivateNs),
                                   /*FromTier0=*/false);
  }
  // Re-check immediately before any FastRA stub publish. Litmus this closes:
  //   FG: FastRA compile; load Done == false
  //   BG: store GreedyRA ptr; store Done; xchg stub -> GreedyRA
  //   FG: xchg stub -> FastRA   // illegal permanent downgrade
  // xchg of rel32 is tear-free but not monotonic; skip FastRA patch after Done
  // and only CAS from trampoline so a late FastRA store cannot win.
  if (CompileStatuses[FuncIdx] == CompileStatus::Done) {
    return GreedyRACodePtrs[FuncIdx];
  }
  JITStubBuilder::tryUpdateStubJmpTargetIfTrampoline(FuncStubCodePtr,
                                                     JITFuncCodePtr);
  if (CompileStatuses[FuncIdx] == CompileStatus::Done) {
    return GreedyRACodePtrs[FuncIdx];
  }
  return JITFuncCodePtr;
}

#endif

bool LazyJITCompiler::replacePrivateTarget(uint32_t FuncIdx, uint8_t *Expected,
                                           uint8_t *Target) {
#ifdef ZEN_USE_LLVM_IR
  return Slots[FuncIdx].compare_exchange_strong(Expected, Target);
#else
  return stub_jmp::tryUpdateTarget(StubBuilder.getFuncStubCodePtr(FuncIdx),
                                   Expected, Target);
#endif
}

namespace {
uint64_t saturatedProduct(uint64_t A, uint64_t B) {
  const auto Max = std::numeric_limits<uint64_t>::max();
  return B && A > Max / B ? Max : A * B;
}
uint64_t saturatedSum(uint64_t A, uint64_t B) {
  const auto Max = std::numeric_limits<uint64_t>::max();
  return A > Max - B ? Max : A + B;
}
} // namespace

bool LazyJITCompiler::canInstallPrivateGate() const {
  return PrivateEntryGates.load(std::memory_order_relaxed) <
             std::min<uint64_t>(64,
                                uint64_t(Config.LazyTierMaxFunctions) * 4) &&
         PrivateBudget->getTimeNs() <
             uint64_t(Config.LazyTierBudgetMs) * 1000000;
}

bool LazyJITCompiler::isPrivateCandidate(uint32_t FuncIdx) const {
  const uint32_t Imports = WasmMod->getNumImportFunctions();
  const uint32_t Real = FuncIdx + Imports;
  const auto *Code = WasmMod->getCodeEntry(Real);
  if (!Code->Summary.hasLoop() || Code->Summary.hasGuestCall() ||
      Code->CodeSize > Config.LazyTierMaxFunctionBytes ||
      Code->CodeSize > Config.LazyTierMaxBytes || Code->NumLocals > 32 ||
      Code->Stats != Module::SF_none || Real == WasmMod->getStartFuncIdx())
    return false;
  for (uint32_t Export : WasmMod->getExportedFuncIdxs())
    if (Export == Real)
      return false;
  return true;
}

uint8_t *LazyJITCompiler::handlePrivateEntry(uint32_t FuncIdx) {
  auto &P = PrivateFunctions[FuncIdx];
  if (CompileStatuses[FuncIdx] == CompileStatus::Done)
    return GreedyRACodePtrs[FuncIdx];
  bool Queue = false;
  {
    std::lock_guard<std::mutex> Lock(PrivateMutex);
    const auto Remaining = P.EntryRemaining.load(std::memory_order_relaxed);
    // A caller which raced initial trampoline publication is not a heat event.
    if ((P.Status == PrivateStatus::Cold ||
         P.Status == PrivateStatus::WaitingHeat) &&
        (Remaining == 0 || Remaining > P.EntryQuantum)) {
      replacePrivateTarget(FuncIdx, P.EntryGate, P.OriginalFast);
      const uint32_t Bytes =
          WasmMod->getCodeEntry(FuncIdx + WasmMod->getNumImportFunctions())
              ->CodeSize;
      P.CountedCalls = saturatedSum(P.CountedCalls, P.EntryQuantum);
      if (P.Status == PrivateStatus::Cold) {
        if (PrivateBudget->tryReserve(Bytes)) {
          P.Status =
              Config.LazyTierPolicy == runtime::LazyPrivateTierPolicy::Calls
                  ? PrivateStatus::GreedyPending
                  : PrivateStatus::ProfilingPending;
          Queue = true;
        } else
          P.Status = PrivateStatus::Stopped;
      } else {
        P.EstimatedLoops = saturatedSum(
            P.EstimatedLoops,
            saturatedProduct(P.EntryQuantum, P.SampledLoops) / P.SampledCalls);
        P.Status = PrivateStatus::GreedyPending;
        Queue = true;
      }
    }
  }
  if (Queue)
    ThreadPool->pushTask([this, FuncIdx](WasmFrontendContext *Ctx) {
      bool Greedy;
      {
        std::lock_guard<std::mutex> Lock(PrivateMutex);
        Greedy =
            PrivateFunctions[FuncIdx].Status == PrivateStatus::GreedyPending;
      }
      if (Greedy)
        compilePrivateGreedy(*Ctx, FuncIdx);
      else
        compilePrivateProfile(*Ctx, FuncIdx);
    });
  if (CompileStatuses[FuncIdx] == CompileStatus::Done)
    return GreedyRACodePtrs[FuncIdx];
  return P.OriginalFast;
}

void LazyJITCompiler::stopPrivateLoopCounter(PrivateFunction &P) {
#ifdef ZEN_USE_LLVM_IR
  P.LoopRemaining.store(0, std::memory_order_relaxed);
#else
  if (P.LoopGate)
    StubBuilder.stopLoopCounterGate(P.LoopGate);
#endif
}

void LazyJITCompiler::stopPrivateProfiling(uint32_t FuncIdx) {
  std::lock_guard<std::mutex> Lock(PrivateMutex);
  auto &P = PrivateFunctions[FuncIdx];
  if (!P.OriginalFast || P.Status == PrivateStatus::Done ||
      CompileStatuses[FuncIdx] == CompileStatus::Done)
    return;
  P.Status = PrivateStatus::Stopped;
  stopPrivateLoopCounter(P);
  if (P.ProfileEntryGate)
    replacePrivateTarget(FuncIdx, P.ProfileEntryGate, P.OriginalFast);
  if (P.EntryGate)
    replacePrivateTarget(FuncIdx, P.EntryGate, P.OriginalFast);
}

void LazyJITCompiler::retireExhaustedProfilers() {
  if (PrivateBudget->getTimeNs() <
          uint64_t(Config.LazyTierBudgetMs) * 1000000 ||
      PrivateProfilersRetired.exchange(true, std::memory_order_acq_rel))
    return;
  for (uint32_t I = 0; I < NumInternalFunctions; ++I)
    stopPrivateProfiling(I);
}

void LazyJITCompiler::compilePrivateProfile(WasmFrontendContext &Ctx,
                                            uint32_t FuncIdx) {
  try {
    const bool Ran = PrivateBudget->runIfTimeAvailable([&] {
      auto &P = PrivateFunctions[FuncIdx];
      const auto Start = std::chrono::steady_clock::now();
      P.LoopRemaining.store(
          std::min<uint64_t>(Config.LazyTierLoopThreshold, 4096),
          std::memory_order_relaxed);
      P.SampleEntries.store(std::numeric_limits<uint64_t>::max(),
                            std::memory_order_relaxed);
#ifdef ZEN_USE_LLVM_IR
      auto *Gate = native::compileLoopCounter(
          *Mod, {&P.LoopRemaining, &P, privateLoopCallback});
      Ctx.LoopTick = Gate;
      const native::Counter Sample{&P.SampleEntries, nullptr, nullptr};
      auto Code = native::compileWasm(Ctx, *Mod, true, Stubs, FuncIdx, &Sample);
      auto *Body = Code.front();
      auto *SampleGate = Code.back();
#else
      const bool FromTier0 = P.FromTier0;
      auto *Gate = StubBuilder.compileLoopCounterGate(
          reinterpret_cast<uint64_t *>(&P.LoopRemaining), &P,
          privateLoopCallback);
      auto *Body =
          compileFunction(Ctx, FuncIdx, true, Gate, false, nullptr, FromTier0);
      const uint32_t FastSpills = Ctx.LastSpillSlots;
      auto *SampleGate = StubBuilder.compileEntryCounterGate(
          reinterpret_cast<uint64_t *>(&P.SampleEntries), Body,
          StubBuilder.getFuncStubCodePtr(FuncIdx));
#endif
      const auto Ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                          std::chrono::steady_clock::now() - Start)
                          .count();
      std::lock_guard<std::mutex> Lock(PrivateMutex);
#ifndef ZEN_USE_LLVM_IR
      if (FromTier0) {
        const uint32_t LocalSlots =
            WasmMod->getCodeEntry(FuncIdx + WasmMod->getNumImportFunctions())
                ->NumLocals;
        P.SpillSlots = std::max(FastSpills, LocalSlots);
      }
      P.LoopGate = Gate;
#endif
      P.ProfileEntryGate = SampleGate;
      P.ProfileFast = Body;
      P.ProfileCompileNs = static_cast<uint64_t>(Ns);
      P.Status = PrivateStatus::Profiling;
      if (replacePrivateTarget(FuncIdx, P.OriginalFast, SampleGate))
        PrivateProfilePublishes.fetch_add(1, std::memory_order_release);
      else {
        P.Status = PrivateStatus::Stopped;
        stopPrivateLoopCounter(P);
      }
    });
    if (!Ran)
      stopPrivateProfiling(FuncIdx);
    retireExhaustedProfilers();
  } catch (...) {
    stopPrivateProfiling(FuncIdx);
    retireExhaustedProfilers();
  }
}

void LazyJITCompiler::privateLoopCallback(void *Cookie) noexcept {
  auto *P = static_cast<PrivateFunction *>(Cookie);
  P->Owner->recordPrivateLoops(P->Index);
}

void LazyJITCompiler::recordPrivateLoops(uint32_t FuncIdx) noexcept {
  try {
    bool Queue = false;
    {
      std::lock_guard<std::mutex> Lock(PrivateMutex);
      auto &P = PrivateFunctions[FuncIdx];
      if (P.Status != PrivateStatus::Profiling)
        return;
      stopPrivateLoopCounter(P);
      replacePrivateTarget(FuncIdx, P.ProfileEntryGate, P.OriginalFast);
      P.SampledLoops = std::min<uint64_t>(Config.LazyTierLoopThreshold, 4096);
      P.SampledCalls = std::max<uint64_t>(
          1, std::numeric_limits<uint64_t>::max() -
                 P.SampleEntries.load(std::memory_order_relaxed));
      P.ObservedLoops = P.SampledLoops;
      P.EstimatedLoops = P.SampledLoops;
      // Infer future loop work from a bounded sample, then restore unprofiled
      // Tier-0/FastRA. Counter values are lower-bound samples during concurrent
      // use.
      const uint64_t SavedOps =
          std::min<uint64_t>(uint64_t(P.SpillSlots) * 2, 16);
      const uint64_t SavedPerCallNs =
          saturatedProduct(P.SampledLoops, SavedOps) /
          saturatedProduct(P.SampledCalls, 3);
      constexpr uint64_t EntryTickNs = 8; // conservative nominal fast-gate cost
      const uint64_t BaseFastNs =
          P.FromTier0 ? std::max(P.FastCompileNs, P.ProfileCompileNs)
                      : P.FastCompileNs;
      const uint64_t GreedyCost =
          std::max<uint64_t>(saturatedProduct(BaseFastNs, 32), 100000);
      const uint64_t CompileCost =
          saturatedProduct(saturatedSum(P.ProfileCompileNs, GreedyCost),
                           Config.LazyTierBenefitRatio);
      const uint64_t ProbeCost =
          saturatedSum(saturatedProduct(P.SampledLoops, 30),
                       saturatedProduct(P.CountedCalls, EntryTickNs));
      if (SavedPerCallNs <= EntryTickNs &&
          Config.LazyTierPolicy == runtime::LazyPrivateTierPolicy::Budgeted) {
        P.Status = PrivateStatus::Stopped;
      } else {
        auto CeilDiv = [](uint64_t N, uint64_t D) {
          return N / D + (N % D != 0);
        };
        const uint64_t HeatCalls =
            P.SampledLoops >= Config.LazyTierLoopThreshold
                ? 0
                : CeilDiv(saturatedProduct(Config.LazyTierLoopThreshold -
                                               P.SampledLoops,
                                           P.SampledCalls),
                          P.SampledLoops);
        uint64_t ProfitCalls = 0;
        if (Config.LazyTierPolicy == runtime::LazyPrivateTierPolicy::Budgeted)
          ProfitCalls = CeilDiv(saturatedSum(CompileCost, ProbeCost),
                                SavedPerCallNs - EntryTickNs);
        const uint64_t Calls = std::max(HeatCalls, ProfitCalls);
        if (Calls == 0) {
          P.Status = PrivateStatus::GreedyPending;
          Queue = true;
        } else {
          P.EntryQuantum = Calls;
          P.EntryRemaining.store(Calls, std::memory_order_relaxed);
          P.Status = PrivateStatus::WaitingHeat;
          replacePrivateTarget(FuncIdx, P.OriginalFast, P.EntryGate);
        }
      }
    }
    if (Queue)
      ThreadPool->pushTask([this, FuncIdx](WasmFrontendContext *Ctx) {
        compilePrivateGreedy(*Ctx, FuncIdx);
      });
  } catch (...) {
    // No C++ exception may unwind through the generated register-saving thunk.
    try {
      stopPrivateProfiling(FuncIdx);
    } catch (...) {
    }
  }
}

void LazyJITCompiler::compilePrivateGreedy(WasmFrontendContext &Ctx,
                                           uint32_t FuncIdx) {
  try {
    const bool Ran = PrivateBudget->runIfTimeAvailable([&] {
      compileFunctionInBackgroud(Ctx, FuncIdx);
      std::lock_guard<std::mutex> Lock(PrivateMutex);
      PrivateFunctions[FuncIdx].Status = PrivateStatus::Done;
      PrivateGreedyPublishes.fetch_add(1, std::memory_order_release);
    });
    if (!Ran)
      stopPrivateProfiling(FuncIdx);
    retireExhaustedProfilers();
  } catch (...) {
    auto Expected = CompileStatus::InProgress;
    CompileStatuses[FuncIdx].compare_exchange_strong(Expected,
                                                     CompileStatus::None);
    stopPrivateProfiling(FuncIdx);
    retireExhaustedProfilers();
  }
}

LazyJITCompiler::PrivateTieringStats
LazyJITCompiler::getPrivateTieringStats() const {
  PrivateTieringStats S;
  if (PrivateBudget) {
    S.AdmittedFunctions = PrivateBudget->getFunctions();
    S.AdmittedBytes = PrivateBudget->getBytes();
    S.CompileTimeNs = PrivateBudget->getTimeNs();
    S.ProfilingPublishes =
        PrivateProfilePublishes.load(std::memory_order_acquire);
    S.GreedyPublishes = PrivateGreedyPublishes.load(std::memory_order_acquire);
  }
  return S;
}
uint64_t LazyJITCompiler::getObservedLoopHeat(uint32_t FuncIdx) const {
  if (!PrivateFunctions || FuncIdx >= NumInternalFunctions)
    return 0;
  std::lock_guard<std::mutex> Lock(PrivateMutex);
  return PrivateFunctions[FuncIdx].ObservedLoops;
}

LazyJITCompiler::OSRStats LazyJITCompiler::getOSRStats() const {
  OSRStats S;
  S.QueuedSites = OSRQueuedCount.load(std::memory_order_acquire);
  S.CompiledSites = OSRCompiledCount.load(std::memory_order_acquire);
  S.PromotedFunctions = OSRPromotedCount.load(std::memory_order_acquire);
  S.FailedSites = OSRFailedCount.load(std::memory_order_acquire);
#ifdef ZEN_USE_LLVM_IR
  S.LLVMEntries = LLVMOSREntries.load(std::memory_order_relaxed);
#endif
  return S;
}

#ifndef ZEN_USE_LLVM_IR
std::pair<std::unique_ptr<MModule>, std::vector<void *>>
MIRTextJITCompiler::compile(CompileContext &Context, const char *Ptr,
                            size_t Size) {
  if (!Context.Inited) {
    Context.initialize();
  }
  Parser Parser(Context, Ptr, Size);
  std::unique_ptr<MModule> Mod = Parser.parse();
  for (uint32_t I = 0; I < Mod->getNumFunctions(); ++I) {
    MFunction &MFunc = *Mod->getFunction(I);
    CgFunction CgFunc(Context, MFunc);
    compileMIRToCgIR(*Mod, MFunc, CgFunc, false);
    Context.getMCLowering().runOnCgFunction(CgFunc);
  }
  emitObjectBuffer(&Context);
  std::vector<void *> FuncPtrs(Mod->getNumFunctions());
  platform::mprotect(Context.CodePtr, TO_MPROTECT_CODE_SIZE(Context.CodeSize),
                     PROT_READ | PROT_EXEC);
  for (const auto &[FuncIdx, FuncOffset] : Context.FuncOffsetMap) {
    FuncPtrs[FuncIdx] = Context.CodePtr + FuncOffset;
  }
  return {std::move(Mod), FuncPtrs};
}

#endif
