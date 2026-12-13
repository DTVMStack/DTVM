/**
 * Copyright (C) 2021-2023 the DTVM authors
 */
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "compiler/target/x86/x86_mc_lowering.h"
#include "MCTargetDesc/X86BaseInfo.h"
#include "compiler/mir/function.h"
#include "compiler/target/x86/x86_mc_inst_lower.h"
#include "llvm/ADT/ScopeExit.h"
#include "llvm/MC/MCAsmBackend.h"
#include "llvm/MC/MCAssembler.h"
#include "llvm/MC/MCCodeEmitter.h"
#include "llvm/MC/MCFragment.h"
#include "llvm/MC/MCObjectStreamer.h"
#include "llvm/Support/Alignment.h"
#include "llvm/Support/Endian.h"
using namespace COMPILER;

namespace {

bool isMetaInstruction(const CgInstruction &MI) {
  const unsigned Opc = MI.getOpcode();
  return Opc == llvm::TargetOpcode::KILL ||
         Opc == llvm::TargetOpcode::IMPLICIT_DEF;
}

// Find the trailing backward branch (JMP_1/JCC_1) and optional immediately
// preceding macro-fusible compare (for JCC_1) so a 32-byte boundary alignment
// guard keeps the branch (or fused cmp/test+jcc pair) from crossing or ending
// on a 32-byte boundary (Intel JCC erratum / DSB line split mitigation).
void findBackedgeBoundaryPair(CgBasicBlock &MBB,
                              const CgInstruction *&BoundaryStart,
                              const CgInstruction *&BackedgeBranch) {
  BoundaryStart = nullptr;
  BackedgeBranch = nullptr;
  if (!MBB.shouldAlignBackedge()) {
    return;
  }
  auto It = MBB.rbegin();
  const auto End = MBB.rend();
  while (It != End && isMetaInstruction(*It)) {
    ++It;
  }
  if (It == End) {
    return;
  }
  const unsigned Opc = It->getOpcode();
  if ((Opc != llvm::X86::JMP_1 && Opc != llvm::X86::JCC_1) ||
      It->getNumOperands() == 0 || !It->getOperand(0).isMBB()) {
    return;
  }
  const CgBasicBlock *Target = It->getOperand(0).getMBB();
  if (!Target || Target->getNumber() > MBB.getNumber()) {
    return;
  }
  BackedgeBranch = &*It;
  BoundaryStart = BackedgeBranch;
  if (Opc == llvm::X86::JCC_1) {
    ++It;
    while (It != End && isMetaInstruction(*It)) {
      ++It;
    }
    if (It != End && It->isCompare()) {
      BoundaryStart = &*It;
    }
  }
}

} // namespace

void X86MCLowering::runOnCgFunction(CgFunction &Function,
                                    uint32_t LazyWasmFunctions) {
  MF = &Function;
  DirectText = false;
#if defined(ZEN_BUILD_PLATFORM_LINUX) && !defined(ZEN_ENABLE_LINUX_PERF) &&    \
    !defined(ZEN_ENABLE_MULTIPASS_JIT_LOGGING)
  if (LazyWasmFunctions && TextSections && !Streamer->getAllowAutoPadding())
    DirectText = tryEmitDirectText(LazyWasmFunctions);
#else
  (void)LazyWasmFunctions;
#endif
  if (!DirectText)
    emitFunctionBody();
}

void X86MCLowering::emitBasicBlockInstructions(CgBasicBlock *MBB) {
  const CgInstruction *BoundaryStart = nullptr;
  const CgInstruction *BackedgeBranch = nullptr;
  findBackedgeBoundaryPair(*MBB, BoundaryStart, BackedgeBranch);

  llvm::MCBoundaryAlignFragment *BoundaryFrag = nullptr;
  auto &ObjStreamer = static_cast<llvm::MCObjectStreamer &>(*Streamer);

  for (CgInstruction &MI : *MBB) {
    if (isMetaInstruction(MI)) {
      continue;
    }
    if (&MI == BoundaryStart) {
      if (llvm::MCSection *CurSec = ObjStreamer.getCurrentSectionOnly()) {
        if (CurSec->getAlignment() < 32) {
          CurSec->setAlignment(llvm::Align(32));
        }
      }
      BoundaryFrag = new llvm::MCBoundaryAlignFragment(llvm::Align(32), *STI);
      ObjStreamer.insert(BoundaryFrag);
    }
    emitInstruction(&MI);
    if (BoundaryFrag && &MI == BackedgeBranch) {
      llvm::MCFragment *LastFrag = ObjStreamer.getCurrentFragment();
      if (LastFrag && LastFrag != BoundaryFrag &&
          llvm::isa<llvm::MCRelaxableFragment>(LastFrag)) {
        BoundaryFrag->setLastFragment(LastFrag);
      }
      BoundaryFrag = nullptr;
    }
  }
}

void X86MCLowering::emitInstruction(CgInstruction *MI) {
  emitInstructions(MI, [&](const llvm::MCInst &Inst) {
    Streamer->emitInstruction(Inst, *STI);
  });
}

template <typename Emit>
void X86MCLowering::emitInstructions(CgInstruction *MI, Emit &&Add) {
  llvm::MCInst TmpInst;
  X86MCInstLower MCInstLowering(*MF);
  MCInstLowering.lower(MI, TmpInst);
  // Legacy scalar GPR-to-XMM conversions preserve upper destination lanes.
  // They define a fresh scalar, so those lanes are dead, but CPUs may still
  // depend on the previous destination (e.g. the last iteration's DIVSD).
  // Break that false dependency after RA, using the allocated destination.
  // XORPS preserves EFLAGS and cannot alias the integer source register.
  switch (TmpInst.getOpcode()) {
  case llvm::X86::CVTSI2SSrr:
  case llvm::X86::CVTSI2SDrr:
  case llvm::X86::CVTSI642SSrr:
  case llvm::X86::CVTSI642SDrr: {
    llvm::MCInst Zero;
    Zero.setOpcode(llvm::X86::XORPSrr);
    for (unsigned I = 0; I < 3; ++I) {
      Zero.addOperand(TmpInst.getOperand(0));
    }
    Add(Zero);
    break;
  }
  default:
    break;
  }
  Add(TmpInst);
}

#if defined(ZEN_BUILD_PLATFORM_LINUX) && !defined(ZEN_ENABLE_LINUX_PERF) &&    \
    !defined(ZEN_ENABLE_MULTIPASS_JIT_LOGGING)
namespace {

enum class FixupKind : uint8_t { Jump, CondJump, Self, GuestCall, JumpTable };

struct TextFixup {
  uint32_t Offset;
  uint32_t Target;
  FixupKind Kind;
  bool Wide = false;
  uint32_t FinalOffset = 0;

  bool isBranch() const {
    return Kind == FixupKind::Jump || Kind == FixupKind::CondJump;
  }

  unsigned growth() const {
    return Wide ? (Kind == FixupKind::Jump ? 3 : 4) : 0;
  }

  unsigned patchSize() const { return isBranch() && !Wide ? 1 : 4; }
  unsigned patchOffset() const {
    return FinalOffset +
           (isBranch() ? (Wide && Kind == FixupKind::CondJump ? 2 : 1) : 0);
  }
};

struct BackedgeBoundaryAlign {
  uint32_t Offset;
  uint32_t FixupIdx;
  uint32_t Pad = 0;
};

bool layoutBranches(llvm::SmallVectorImpl<TextFixup> &Fixups,
                    llvm::ArrayRef<uint32_t> BlockOffsets,
                    llvm::ArrayRef<uint32_t> BlockAlignBytes,
                    llvm::ArrayRef<uint8_t> BlockMaxPads,
                    llvm::MutableArrayRef<uint32_t> BlockPads,
                    llvm::MutableArrayRef<BackedgeBoundaryAlign> Backedges,
                    llvm::MutableArrayRef<uint32_t> FinalBlocks,
                    uint32_t &SpareBytes) {
  // Like MC relaxation, only widen. Leave unusually long relaxation chains
  // to LLVM instead of repeatedly walking them on the common path.
  for (unsigned Pass = 0; Pass < 8; ++Pass) {
    SpareBytes = 0;
    size_t NextBlock = 0;
    size_t NextBackedge = 0;
    auto AdvanceBlock = [&](size_t B) {
      const uint32_t Raw = BlockOffsets[B] + SpareBytes;
      uint32_t Pad = 0;
      if (const uint32_t Align = BlockAlignBytes[B]) {
        Pad = (Align - (Raw & (Align - 1))) & (Align - 1);
        if (BlockMaxPads[B] && Pad > BlockMaxPads[B]) {
          Pad = 0;
        }
      }
      BlockPads[B] = Pad;
      SpareBytes += Pad;
      FinalBlocks[B] = Raw + Pad;
    };
    for (size_t FI = 0; FI < Fixups.size(); ++FI) {
      auto &F = Fixups[FI];
      while (NextBlock < BlockOffsets.size() &&
             BlockOffsets[NextBlock] <= F.Offset) {
        AdvanceBlock(NextBlock++);
      }
      if (NextBackedge < Backedges.size() &&
          Backedges[NextBackedge].FixupIdx == FI) {
        auto &BA = Backedges[NextBackedge++];
        const uint32_t RawStart = BA.Offset + SpareBytes;
        const uint32_t Len = (F.Offset - BA.Offset) + 2 + F.growth();
        const uint32_t RawEnd = RawStart + Len;
        uint32_t Pad = 0;
        if (Len < 32 && (RawStart >> 5) != (RawEnd >> 5)) {
          Pad = 32u - (RawStart & 31u);
        }
        BA.Pad = Pad;
        SpareBytes += Pad;
      }
      F.FinalOffset = F.Offset + SpareBytes;
      SpareBytes += F.growth();
    }
    while (NextBlock < BlockOffsets.size()) {
      AdvanceBlock(NextBlock++);
    }
    bool Changed = false;
    for (auto &F : Fixups) {
      if (F.isBranch() && !F.Wide &&
          !llvm::isInt<8>(int64_t(FinalBlocks[F.Target]) - F.FinalOffset - 2)) {
        F.Wide = true;
        Changed = true;
      }
    }
    if (!Changed)
      return true;
  }
  return false;
}

void widenBranches(llvm::SmallVectorImpl<char> &Bytes,
                   llvm::ArrayRef<TextFixup> Fixups, uint32_t SpareBytes) {
  size_t ReadEnd = Bytes.size();
  size_t WriteEnd = ReadEnd + SpareBytes;
  Bytes.resize(WriteEnd);
  for (const auto &F : llvm::reverse(Fixups)) {
    if (!F.Wide)
      continue;

    // Work backwards so moving the suffix cannot clobber a short branch
    // that has yet to be expanded.
    const size_t TailStart = F.Offset + 2;
    const size_t TailBytes = ReadEnd - TailStart;
    WriteEnd -= TailBytes;
    std::memmove(Bytes.data() + WriteEnd, Bytes.data() + TailStart, TailBytes);
    const uint8_t OldOpcode = Bytes[F.Offset];
    WriteEnd -= 2 + F.growth();
    if (F.Kind == FixupKind::Jump) {
      Bytes[WriteEnd] = char(0xe9);
    } else {
      Bytes[WriteEnd] = char(0x0f);
      Bytes[WriteEnd + 1] = char(0x80 | (OldOpcode & 0x0f));
    }
    ReadEnd = F.Offset;
  }
}

bool materializeAlignedLayout(llvm::SmallVectorImpl<char> &Bytes,
                              llvm::ArrayRef<TextFixup> Fixups,
                              llvm::ArrayRef<uint32_t> BlockOffsets,
                              llvm::ArrayRef<uint32_t> BlockPads,
                              llvm::ArrayRef<BackedgeBoundaryAlign> Backedges,
                              uint32_t SpareBytes, llvm::MCAsmBackend &Backend,
                              const llvm::MCSubtargetInfo *STI) {
  llvm::SmallVector<char, 256> Out;
  Out.reserve(Bytes.size() + SpareBytes);
  llvm::raw_svector_ostream OutOS(Out);
  size_t Pos = 0;
  size_t NextBlock = 0;
  size_t NextBackedge = 0;

  auto FlushAlignedBlocksUpTo = [&](uint32_t Limit) -> bool {
    while (NextBlock < BlockOffsets.size() &&
           BlockOffsets[NextBlock] <= Limit) {
      const uint32_t Pad = BlockPads[NextBlock];
      if (Pad) {
        const uint32_t BO = BlockOffsets[NextBlock];
        if (BO > Pos) {
          Out.append(Bytes.data() + Pos, Bytes.data() + BO);
          Pos = BO;
        }
        if (!Backend.writeNopData(OutOS, Pad, STI)) {
          return false;
        }
      }
      ++NextBlock;
    }
    return true;
  };

  for (size_t FI = 0; FI < Fixups.size(); ++FI) {
    const auto &F = Fixups[FI];
    if (!FlushAlignedBlocksUpTo(F.Offset)) {
      return false;
    }
    if (NextBackedge < Backedges.size() &&
        Backedges[NextBackedge].FixupIdx == FI) {
      const auto &BA = Backedges[NextBackedge++];
      if (BA.Pad) {
        if (BA.Offset > Pos) {
          Out.append(Bytes.data() + Pos, Bytes.data() + BA.Offset);
          Pos = BA.Offset;
        }
        if (!Backend.writeNopData(OutOS, BA.Pad, STI)) {
          return false;
        }
      }
    }
    if (!F.Wide) {
      continue;
    }
    if (F.Offset > Pos) {
      Out.append(Bytes.data() + Pos, Bytes.data() + F.Offset);
    }
    const uint8_t OldOpcode = Bytes[F.Offset];
    if (F.Kind == FixupKind::Jump) {
      OutOS << char(0xe9);
      Out.append(4, 0);
    } else {
      OutOS << char(0x0f) << char(0x80 | (OldOpcode & 0x0f));
      Out.append(4, 0);
    }
    Pos = F.Offset + 2;
  }
  if (!FlushAlignedBlocksUpTo(Bytes.size())) {
    return false;
  }
  if (Pos < Bytes.size()) {
    Out.append(Bytes.data() + Pos, Bytes.data() + Bytes.size());
  }
  ZEN_ASSERT(Out.size() == Bytes.size() + SpareBytes);
  Bytes.swap(Out);
  return true;
}

} // namespace

bool X86MCLowering::tryEmitDirectText(uint32_t NumFunctions) {
  using namespace llvm;
  constexpr uint32_t MaxTextBytes = 16 * 1024 * 1024;

  auto &Compile = MF->getContext();
  auto &Bytes = Compile.getObjBuffer();
  auto &Relocs = Compile.ExternRelocs;
  ZEN_ASSERT(Bytes.empty() && Relocs.empty() && Compile.Lazy);
  if (!Bytes.empty() || !Relocs.empty())
    return false;
  auto Discard = make_scope_exit([&] {
    Bytes.clear();
    Relocs.clear();
  });

  auto &Assembler = static_cast<MCObjectStreamer &>(*Streamer).getAssembler();
  if (Assembler.getRelaxAll())
    return false;
  auto &Encoder = Assembler.getEmitter();
  const auto &JumpTables = MF->getJumpTables();
  const uint32_t Self = MF->getFunction().getFuncIdx();
  SmallVector<uint32_t, 64> BlockOffsets;
  BlockOffsets.reserve(MF->size());
  SmallVector<uint32_t, 64> BlockAlignBytes;
  BlockAlignBytes.reserve(MF->size());
  SmallVector<uint8_t, 64> BlockMaxPads;
  BlockMaxPads.reserve(MF->size());
  SmallVector<BackedgeBoundaryAlign, 8> Backedges;
  bool HasLayoutPadding = false;
  SmallVector<TextFixup, 32> Fixups;
  SmallVector<MCFixup, 2> InstrFixups;
  constexpr unsigned TableDisplacement = 1 + X86::AddrDisp;
  auto ValidBlock = [&](const CgBasicBlock *BB) {
    return BB && BB->getNumber() < MF->size() &&
           MF->getCgBasicBlock(BB->getNumber()) == BB;
  };

  for (auto *BB : *MF) {
    if (BB->getNumber() != BlockOffsets.size())
      return false;
    BlockOffsets.push_back(Bytes.size());
    const uint32_t AlignBytes = BB->getAlignmentBytes();
    BlockAlignBytes.push_back(AlignBytes);
    BlockMaxPads.push_back(BB->getMaxBytesForAlignment());
    HasLayoutPadding |= AlignBytes != 0;

    const CgInstruction *BoundaryStart = nullptr;
    const CgInstruction *BackedgeBranch = nullptr;
    findBackedgeBoundaryPair(*BB, BoundaryStart, BackedgeBranch);
    uint32_t BoundaryStartOffset = 0;
    bool TrackingBoundary = false;

    for (auto &MI : *BB) {
      if (&MI == BoundaryStart) {
        BoundaryStartOffset = uint32_t(Bytes.size());
        TrackingBoundary = true;
      }
      switch (MI.getOpcode()) {
      case TargetOpcode::KILL:
      case TargetOpcode::IMPLICIT_DEF:
        break;
      case X86::JMP_1:
      case X86::JCC_1: {
        if (!MI.getOperand(0).isMBB() || !ValidBlock(MI.getOperand(0).getMBB()))
          return false;
        auto Kind = FixupKind::Jump;
        uint8_t Opcode = 0xeb;
        if (MI.getOpcode() == X86::JCC_1) {
          if (!MI.getOperand(1).isImm() ||
              uint64_t(MI.getOperand(1).getImm()) >= 16)
            return false;
          Kind = FixupKind::CondJump;
          Opcode = 0x70 | uint8_t(MI.getOperand(1).getImm());
        }
        Fixups.push_back({uint32_t(Bytes.size()),
                          MI.getOperand(0).getMBB()->getNumber(), Kind});
        if (TrackingBoundary && &MI == BackedgeBranch) {
          Backedges.push_back(
              {BoundaryStartOffset, uint32_t(Fixups.size() - 1), 0});
          HasLayoutPadding = true;
          TrackingBoundary = false;
        }
        OS << char(Opcode) << char(0);
        break;
      }
      case X86::CALL64pcrel32: {
        if (!MI.getOperand(0).isFunc() ||
            MI.getOperand(0).getFunc() >= NumFunctions)
          return false;
        const uint32_t Target = MI.getOperand(0).getFunc();
        OS << char(0xe8);
        Fixups.push_back(
            {uint32_t(Bytes.size()), Target,
             Target == Self ? FixupKind::Self : FixupKind::GuestCall});
        Bytes.append(4, 0);
        break;
      }
      case X86::LEA64r:
        if (MI.getNumOperands() > TableDisplacement &&
            MI.getOperand(TableDisplacement).isJTI()) {
          if (MI.getNumOperands() != 1 + X86::AddrNumOperands)
            return false;

          const auto IsRegister = [&](unsigned Index, unsigned Reg) {
            const auto &Op = MI.getOperand(Index);
            return Op.isReg() && !Op.isImplicit() && Op.getReg() == Reg;
          };
          const auto &Dest = MI.getOperand(0);
          const auto &Scale = MI.getOperand(1 + X86::AddrScaleAmt);
          const uint32_t JTI = MI.getOperand(TableDisplacement).getIndex();
          if (!Dest.isReg() || Dest.isImplicit() ||
              !X86::GR64RegClass.contains(Dest.getReg()) ||
              !IsRegister(1 + X86::AddrBaseReg, X86::RIP) || !Scale.isImm() ||
              Scale.getImm() != 0 ||
              !IsRegister(1 + X86::AddrIndexReg, X86::NoRegister) ||
              !IsRegister(1 + X86::AddrSegmentReg, X86::NoRegister) ||
              JTI >= JumpTables.size() || JumpTables[JTI].empty())
            return false;

          // Encode the RIP-relative LEA with a placeholder disp32. The
          // direct layout owns the table offset and needs no LLVM expression.
          MCInst Inst;
          Inst.setOpcode(X86::LEA64r);
          Inst.addOperand(MCOperand::createReg(Dest.getReg()));
          Inst.addOperand(MCOperand::createReg(X86::RIP));
          Inst.addOperand(MCOperand::createImm(0));
          Inst.addOperand(MCOperand::createReg(X86::NoRegister));
          Inst.addOperand(MCOperand::createImm(0));
          Inst.addOperand(MCOperand::createReg(X86::NoRegister));
          const auto Start = Bytes.size();
          Encoder.encodeInstruction(Inst, OS, InstrFixups, *STI);
          // REX, opcode, ModR/M, and the four-byte displacement.
          if (!InstrFixups.empty() || Bytes.size() - Start != 7)
            return false;
          Fixups.push_back(
              {uint32_t(Bytes.size() - 4), JTI, FixupKind::JumpTable});
          break;
        }
        [[fallthrough]];
      default:
        emitInstructions(&MI, [&](const MCInst &Inst) {
          Encoder.encodeInstruction(Inst, OS, InstrFixups, *STI);
        });
        if (!InstrFixups.empty())
          return false;
        break;
      }
      if (Bytes.size() > MaxTextBytes)
        return false;
    }
  }
  if (Bytes.empty())
    return false;

  SmallVector<uint32_t, 64> BlockPads(BlockOffsets.size(), 0);
  SmallVector<uint32_t, 64> FinalBlocks(BlockOffsets.size());
  uint32_t SpareBytes = 0;
  if (!layoutBranches(Fixups, BlockOffsets, BlockAlignBytes, BlockMaxPads,
                      BlockPads, Backedges, FinalBlocks, SpareBytes) ||
      Bytes.size() + SpareBytes > MaxTextBytes)
    return false;
  if (SpareBytes) {
    if (HasLayoutPadding) {
      if (!materializeAlignedLayout(Bytes, Fixups, BlockOffsets, BlockPads,
                                    Backedges, SpareBytes,
                                    Assembler.getBackend(), STI))
        return false;
    } else {
      widenBranches(Bytes, Fixups, SpareBytes);
    }
  }

  SmallVector<uint32_t, 4> TableOffsets(JumpTables.size());
  if (!JumpTables.empty()) {
    const unsigned Padding = (0u - Bytes.size()) & 3;
    if (Padding && !Assembler.getBackend().writeNopData(OS, Padding, STI))
      return false;
    for (uint32_t I = 0; I < JumpTables.size(); ++I) {
      const auto &Entries = JumpTables[I];
      if (Entries.size() > (MaxTextBytes - Bytes.size()) / 4)
        return false;
      const uint32_t Base = Bytes.size();
      TableOffsets[I] = Base;
      for (const auto *BB : Entries) {
        if (!ValidBlock(BB))
          return false;
        const int64_t Disp = int64_t(FinalBlocks[BB->getNumber()]) - Base;
        const size_t Start = Bytes.size();
        Bytes.append(4, 0);
        support::endian::write32le(Bytes.data() + Start, Disp);
      }
    }
  }

  for (const auto &F : Fixups) {
    const uint32_t Offset = F.patchOffset();
    uint32_t Target = 0;
    switch (F.Kind) {
    case FixupKind::Jump:
    case FixupKind::CondJump:
      Target = FinalBlocks[F.Target];
      break;
    case FixupKind::Self:
      break;
    case FixupKind::GuestCall:
      Relocs.emplace_back(Offset, -4, F.Target);
      continue;
    case FixupKind::JumpTable:
      Target = TableOffsets[F.Target];
      break;
    }
    const int64_t Disp = int64_t(Target) - Offset - F.patchSize();
    if (F.patchSize() == 1) {
      ZEN_ASSERT(llvm::isInt<8>(Disp));
      Bytes[Offset] = char(Disp);
    } else {
      support::endian::write32le(Bytes.data() + Offset, Disp);
    }
  }
  Discard.release();
  return true;
}
#endif
