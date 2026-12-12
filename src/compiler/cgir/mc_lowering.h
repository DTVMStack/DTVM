// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "compiler/cgir/cg_function.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/BinaryFormat/ELF.h"
#include "llvm/MC/MCCodeEmitter.h"
#include "llvm/MC/MCContext.h"
#include "llvm/MC/MCObjectFileInfo.h"
#include "llvm/MC/MCSectionELF.h"
#include "llvm/MC/MCStreamer.h"
#include "llvm/MC/MCSymbol.h"
#include "llvm/MC/TargetRegistry.h"
#include "llvm/Target/TargetLoweringObjectFile.h"
#include "llvm/Target/TargetMachine.h"
#include <array>
#include <mutex>

#ifdef ZEN_ENABLE_LINUX_PERF
#include "llvm/MC/MCAsmInfo.h"
#endif

namespace COMPILER {

// Lazy Wasm emits a single ELF text section without data or debug directives.
class LazyWasmObjectFileInfo final : public llvm::MCObjectFileInfo {
public:
  void initialize(llvm::MCContext &Context) {
    TextSection =
        Context.getELFSection(".text", llvm::ELF::SHT_PROGBITS,
                              llvm::ELF::SHF_EXECINSTR | llvm::ELF::SHF_ALLOC);
  }
};

template <typename T> class MCLowering : public NonCopyable {
public:
  MCLowering(llvm::LLVMTargetMachine &TM, llvm::MCContext &Context,
             llvm::SmallVectorImpl<char> &SV)
      : TM(TM), Context(Context), OS(SV), STI(TM.getMCSubtargetInfo()) {}

  ~MCLowering() = default;

  void initialize(bool TextOnly = false) {
    TextOnlyMode = TextOnly;
    if (TextOnly) {
      DirectEncoder.reset(
          TM.getTarget().createMCCodeEmitter(*TM.getMCInstrInfo(), Context));
      if (!DirectEncoder) {
        ZEN_LOG_FATAL("failed to create MCCodeEmitter");
        ZEN_UNREACHABLE();
      }
      return;
    }
    createStreamerAndSections();
  }

  void finalize(bool WriteObject) {
    if (!WriteObject && !StreamerUsed) {
      Reusable = true;
      return;
    }
    if (WriteObject)
      Streamer->finish();
    Streamer->reset();
    // Reset retains some LLVM container capacity. Rebuild after large objects.
    constexpr size_t MaxReusableObjectBytes = 64 * 1024;
    // LLVM 15's x86 backend retains branch-padding state across reset().
    Reusable =
        !Streamer->getAllowAutoPadding() && OS.tell() <= MaxReusableObjectBytes;
  }

  bool tryReuseObject() {
    if (!Reusable) {
      return false;
    }
    Reusable = false;
    MF = nullptr;
    if (!StreamerUsed) {
      return true;
    }
    StreamerUsed = false;
    // finalize() cleared streamer references before the sections are freed.
    Context.reset();
    initializeSections();
    return true;
  }

protected:
  void ensureStreamer() {
    if (!Streamer) {
      createStreamerAndSections();
    }
    StreamerUsed = true;
  }

  void createStreamerAndSections() {
    if (TextOnlyMode) {
      TextSections = std::make_unique<LazyWasmObjectFileInfo>();
      Context.setObjectFileInfo(TextSections.get());
      static std::mutex StreamerCreateMtx;
      std::lock_guard<std::mutex> Lock(StreamerCreateMtx);
      auto StreamerOrErr = TM.createMCStreamer(
          OS, nullptr, llvm::CodeGenFileType::CGFT_ObjectFile, Context);
      if (auto Err = StreamerOrErr.takeError()) {
        ZEN_LOG_FATAL("failed to create MCStreamer");
        ZEN_UNREACHABLE();
      }
      Streamer = std::move(*StreamerOrErr);
    } else {
      auto StreamerOrErr = TM.createMCStreamer(
          OS, nullptr, llvm::CodeGenFileType::CGFT_ObjectFile, Context);
      if (auto Err = StreamerOrErr.takeError()) {
        ZEN_LOG_FATAL("failed to create MCStreamer");
        ZEN_UNREACHABLE();
      }
      Streamer = std::move(*StreamerOrErr);
    }
    initializeSections();
  }

  void initializeSections() {
    if (TextSections) {
      TextSections->initialize(Context);
    } else {
      TM.getObjFileLowering()->Initialize(Context, TM);
    }
    Streamer->initSections(false, *STI);
#if defined(ZEN_ENABLE_LINUX_PERF) && defined(ZEN_ENABLE_EVM)
    // Because actual dwarf source is evm bytecode, set to ./evm-bytecode
    // as a placeholder whether or not this file exists.
    // fileNo: 1, directive: ".", filename: "evm-bytecode"
    Streamer->emitDwarfFileDirective(1, ".", "evm-bytecode");
#endif // ZEN_ENABLE_LINUX_PERF
  }

  void emitFunctionBody() {
    llvm::MCSymbol *FuncSym = MF->getSymbol();
    Streamer->emitSymbolAttribute(FuncSym, llvm::MCSA_ELF_TypeFunction);
    Streamer->emitLabel(FuncSym);
    for (CgBasicBlock *BB : *MF) {
      emitBasicBlock(BB);
    }

#ifdef ZEN_ENABLE_LINUX_PERF
    if (TM.getMCAsmInfo()->hasDotTypeDotSizeDirective()) {
#ifdef ZEN_ENABLE_EVM
      // If last BB has emitSymbolAttribute in emitBasicBlock, emit its ELFSize
      if (LastBBSymbol) {
        llvm::MCSymbol *BlockEndSym = Context.createTempSymbol();
        Streamer->emitLabel(BlockEndSym);
        const llvm::MCExpr *SizeExp = llvm::MCBinaryExpr::createSub(
            MCSymbolRefExpr::create(BlockEndSym, Context),
            MCSymbolRefExpr::create(LastBBSymbol, Context), Context);
        Streamer->emitELFSize(LastBBSymbol, SizeExp);
      }
#endif
      llvm::MCSymbol *FuncEndSym = Context.createTempSymbol();
      Streamer->emitLabel(FuncEndSym);
      const llvm::MCExpr *SizeExp = llvm::MCBinaryExpr::createSub(
          MCSymbolRefExpr::create(FuncEndSym, Context),
          MCSymbolRefExpr::create(FuncSym, Context), Context);
      Streamer->emitELFSize(FuncSym, SizeExp);
    }
#endif

    emitJumpTableInfo();
  }

  void emitBasicBlock(CgBasicBlock *MBB) {
    if (const uint32_t AlignBytes = MBB->getAlignmentBytes()) {
      Streamer->emitCodeAlignment(AlignBytes, STI,
                                  MBB->getMaxBytesForAlignment());
    }
    bool Emitted = false;
#if defined(ZEN_ENABLE_LINUX_PERF) && defined(ZEN_ENABLE_EVM)
    if (!MBB->getSourceName().empty()) {
      // Emit dwarf location in source file
      Streamer->emitDwarfLocDirective(1, // fileNo
                                      MBB->getSourceOffset(),
                                      0,     // column
                                      0,     // flags
                                      0,     // isa (unused)
                                      false, // discriminator
                                      MBB->getSourceName());
      // Emit block symbol attribute as MCSA_ELF_TypeFunction
      Streamer->emitSymbolAttribute(MBB->getSymbol(),
                                    llvm::MCSA_ELF_TypeFunction);
      Streamer->emitLabel(MBB->getSymbol());
      Emitted = true;
      // Treat current BB as LastBB's end and emit size of LastBB
      if (LastBBSymbol && TM.getMCAsmInfo()->hasDotTypeDotSizeDirective()) {
        const llvm::MCExpr *SizeExp = llvm::MCBinaryExpr::createSub(
            MCSymbolRefExpr::create(MBB->getSymbol(), Context),
            MCSymbolRefExpr::create(LastBBSymbol, Context), Context);
        Streamer->emitELFSize(LastBBSymbol, SizeExp);
      }
      LastBBSymbol = MBB->getSymbol();
    }
#endif
    // Refer to the following URL:
    // https://github.com/llvm/llvm-project/blob/release%2F15.x/llvm/lib/CodeGen/AsmPrinter/AsmPrinter.cpp#L3629-L3642
    if (!MBB->pred_empty() && (!isBlockOnlyReachableByFallthrough(MBB)) &&
        !Emitted) {
      Streamer->emitLabel(MBB->getSymbol());
    }
    SELF.emitBasicBlockInstructions(MBB);
  }

  bool isBlockOnlyReachableByFallthrough(const CgBasicBlock *MBB) const {
    // If there isn't exactly one predecessor, it can't be a fall through.
    if (MBB->pred_size() > 1) {
      return false;
    }

    // The predecessor has to be immediately before this block.
    CgBasicBlock *Pred = *MBB->pred_begin();
    if (!Pred->isLayoutSuccessor(MBB)) {
      return false;
    }

    // If the block is completely empty, then it definitely does fall through.
    if (Pred->empty()) {
      return false;
    }

    // Check the terminators in the previous blocks
    for (const auto &MI : Pred->terminators()) {
      // If it is not a simple branch, we are in a table somewhere.
      if (!MI.isBranch() || MI.isIndirectBranch()) {
        return false;
      }
      for (const auto &MO : MI) {
        if (MO.isJTI()) {
          return false;
        }
        if (MO.isMBB() && MO.getMBB() == MBB) {
          return false;
        }
      }
    }

    return true;
  }

  void emitJumpTableInfo() {
    const auto &JumpTables = MF->getJumpTables();
    if (JumpTables.empty()) {
      return;
    }
    constexpr uint32_t JTEntrySize = 4;
    // Beware of alignment(Rel32, 4 bytes)
    Streamer->emitCodeAlignment(JTEntrySize, STI, 0);
    for (uint32_t JTI = 0, E = JumpTables.size(); JTI != E; ++JTI) {
      const auto &JTBBs = JumpTables[JTI];
      if (JTBBs.empty()) {
        continue;
      }
      llvm::MCSymbol *JTISymbol = MF->getJTISymbol(JTI);
      Streamer->emitLabel(JTISymbol);
      const auto *Base = llvm::MCSymbolRefExpr::create(JTISymbol, Context);
      struct Entry {
        const CgBasicBlock *Target = nullptr;
        const llvm::MCExpr *Offset = nullptr;
      };
      // Keep a small cache for repeated targets without changing entry order.
      std::array<Entry, 8> RecentTargets{};
      for (const auto &MBB : JTBBs) {
        auto &Cached = RecentTargets[MBB->getNumber() % RecentTargets.size()];
        if (Cached.Target != MBB) {
          const auto *Target =
              llvm::MCSymbolRefExpr::create(MBB->getSymbol(), Context);
          Cached = {MBB, llvm::MCBinaryExpr::createSub(Target, Base, Context)};
        }
        // Beware of size(Rel32, 4 bytes)
        Streamer->emitValue(Cached.Offset, JTEntrySize);
      }
    }
  }

  // Following fields are used for all functions lowering
  llvm::LLVMTargetMachine &TM;
  llvm::MCContext &Context;
  llvm::raw_svector_ostream OS;
  std::unique_ptr<LazyWasmObjectFileInfo> TextSections;
  std::unique_ptr<llvm::MCStreamer> Streamer;
  std::unique_ptr<llvm::MCCodeEmitter> DirectEncoder;
  const llvm::MCSubtargetInfo *STI = nullptr;
  bool TextOnlyMode = false;
  bool StreamerUsed = false;
  bool Reusable = false;

  // Following fields are used for single function lowering
  CgFunction *MF = nullptr;

#if defined(ZEN_ENABLE_LINUX_PERF) && defined(ZEN_ENABLE_EVM)
  MCSymbol *LastBBSymbol = nullptr;
#endif
};

} // namespace COMPILER
