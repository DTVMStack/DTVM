/**
 * Copyright (C) 2021-2023 the DTVM authors
 */
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#include "compiler/target/x86/x86_mc_lowering.h"
#include "MCTargetDesc/X86BaseInfo.h"
#include "compiler/mir/function.h"
#include "compiler/target/x86/walk_proof_policy.h"
#include "compiler/target/x86/x86_mc_inst_lower.h"
#include "llvm/ADT/STLExtras.h"
#include "llvm/ADT/ScopeExit.h"
#include "llvm/ADT/StringMap.h"
#include "llvm/MC/MCAsmBackend.h"
#include "llvm/MC/MCAssembler.h"
#include "llvm/MC/MCCodeEmitter.h"
#include "llvm/MC/MCFragment.h"
#include "llvm/MC/MCObjectStreamer.h"
#include "llvm/Support/Alignment.h"
#include "llvm/Support/Endian.h"
#include "llvm/Support/Host.h"
using namespace COMPILER;

namespace {

bool isMetaInstruction(const CgInstruction &MI) {
  const unsigned Opc = MI.getOpcode();
  return Opc == llvm::TargetOpcode::KILL ||
         Opc == llvm::TargetOpcode::IMPLICIT_DEF;
}

// A shared loop latch can be the common destination of many switch arms.
// Only bypass a single real jump. The original latch stays in the layout
// for fallthrough and jump-table entries.
const CgBasicBlock *dispatchHeader(const CgBasicBlock &From,
                                   const CgBasicBlock &Latch) {
  if (!Latch.shouldAlignBackedge() || Latch.getNumber() <= From.getNumber() ||
      Latch.pred_size() < 2 || !llvm::hasSingleElement(Latch))
    return nullptr;
  const auto &Jump = Latch.front();
  if (Jump.getOpcode() != llvm::X86::JMP_1 || Jump.getNumOperands() != 1 ||
      !Jump.getOperand(0).isMBB())
    return nullptr;
  const auto *Header = Jump.getOperand(0).getMBB();
  return Header && Header->getNumber() <= From.getNumber() ? Header : nullptr;
}

struct BackedgeBoundary {
  const CgInstruction *Start;
  const CgInstruction *Branch;
  const CgBasicBlock *Redirect;
};

// Find the trailing backward branch (JMP_1/JCC_1) and optional immediately
// preceding macro-fusible compare (for JCC_1) so a 32-byte boundary alignment
// guard keeps the branch (or fused cmp/test+jcc pair) from crossing or ending
// on a 32-byte boundary (Intel JCC erratum / DSB line split mitigation).
BackedgeBoundary findBackedgeBoundaryPair(CgBasicBlock &MBB,
                                          bool ThreadDispatch = false) {
  if (!MBB.shouldAlignBackedge() && !ThreadDispatch) {
    return {};
  }
  auto It = MBB.rbegin();
  const auto End = MBB.rend();
  while (It != End && isMetaInstruction(*It)) {
    ++It;
  }
  if (It == End) {
    return {};
  }
  const unsigned Opc = It->getOpcode();
  if ((Opc != llvm::X86::JMP_1 && Opc != llvm::X86::JCC_1) ||
      It->getNumOperands() == 0 || !It->getOperand(0).isMBB()) {
    return {};
  }
  const CgBasicBlock *Target = It->getOperand(0).getMBB();
  const auto *Header =
      ThreadDispatch && Target ? dispatchHeader(MBB, *Target) : nullptr;
  if (!Header && (!MBB.shouldAlignBackedge() || !Target ||
                  Target->getNumber() > MBB.getNumber())) {
    return {};
  }
  const auto *BackedgeBranch = &*It;
  const auto *BoundaryStart = BackedgeBranch;
  if (Opc == llvm::X86::JCC_1) {
    ++It;
    while (It != End && isMetaInstruction(*It)) {
      ++It;
    }
    if (It != End && It->isCompare()) {
      BoundaryStart = &*It;
    }
  }
  return {BoundaryStart, BackedgeBranch, Header};
}

} // namespace

void X86MCLowering::runOnCgFunction(CgFunction &Function,
                                    uint32_t LazyWasmFunctions,
                                    WalkMemory Memory) {
  MF = &Function;
  DirectText = false;
#if defined(ZEN_BUILD_PLATFORM_LINUX) && !defined(ZEN_ENABLE_LINUX_PERF) &&    \
    !defined(ZEN_ENABLE_MULTIPASS_JIT_LOGGING)
  if (LazyWasmFunctions && DirectEncoder &&
      (!Streamer || !Streamer->getAllowAutoPadding()))
    DirectText = tryEmitDirectText(LazyWasmFunctions, Memory);
#else
  (void)LazyWasmFunctions;
  (void)Memory;
#endif
  if (!DirectText) {
    ensureStreamer();
    emitFunctionBody();
  }
}

void X86MCLowering::emitBasicBlockInstructions(CgBasicBlock *MBB) {
  const auto Boundary = findBackedgeBoundaryPair(*MBB);

  llvm::MCBoundaryAlignFragment *BoundaryFrag = nullptr;
  auto &ObjStreamer = static_cast<llvm::MCObjectStreamer &>(*Streamer);

  for (CgInstruction &MI : *MBB) {
    if (isMetaInstruction(MI)) {
      continue;
    }
    if (&MI == Boundary.Start) {
      if (llvm::MCSection *CurSec = ObjStreamer.getCurrentSectionOnly()) {
        if (CurSec->getAlignment() < 32) {
          CurSec->setAlignment(llvm::Align(32));
        }
      }
      BoundaryFrag = new llvm::MCBoundaryAlignFragment(llvm::Align(32), *STI);
      ObjStreamer.insert(BoundaryFrag);
    }
    emitInstruction(&MI);
    if (BoundaryFrag && &MI == Boundary.Branch) {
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

void emitX86NopData(llvm::SmallVectorImpl<char> &Out, uint32_t Count) {
  static constexpr uint8_t Nop1[1] = {0x90};
  static constexpr uint8_t Nop2[2] = {0x66, 0x90};
  static constexpr uint8_t Nop3[3] = {0x0f, 0x1f, 0x00};
  static constexpr uint8_t Nop4[4] = {0x0f, 0x1f, 0x40, 0x00};
  static constexpr uint8_t Nop5[5] = {0x0f, 0x1f, 0x44, 0x00, 0x00};
  static constexpr uint8_t Nop6[6] = {0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00};
  static constexpr uint8_t Nop7[7] = {0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00};
  static constexpr uint8_t Nop8[8] = {0x0f, 0x1f, 0x84, 0x00,
                                      0x00, 0x00, 0x00, 0x00};
  static constexpr uint8_t Nop9[9] = {0x66, 0x0f, 0x1f, 0x84, 0x00,
                                      0x00, 0x00, 0x00, 0x00};
  static constexpr const uint8_t *Nops[10] = {nullptr, Nop1, Nop2, Nop3, Nop4,
                                              Nop5,    Nop6, Nop7, Nop8, Nop9};
  while (Count > 0) {
    const uint32_t Chunk = Count > 9 ? 9 : Count;
    const auto *P = reinterpret_cast<const char *>(Nops[Chunk]);
    Out.append(P, P + Chunk);
    Count -= Chunk;
  }
}

bool materializeAlignedLayout(llvm::SmallVectorImpl<char> &Bytes,
                              llvm::ArrayRef<TextFixup> Fixups,
                              llvm::ArrayRef<uint32_t> BlockOffsets,
                              llvm::ArrayRef<uint32_t> BlockPads,
                              llvm::ArrayRef<BackedgeBoundaryAlign> Backedges,
                              uint32_t SpareBytes) {
  llvm::SmallVector<char, 256> Out;
  Out.reserve(Bytes.size() + SpareBytes);
  size_t Pos = 0;
  size_t NextBlock = 0;
  size_t NextBackedge = 0;

  auto FlushAlignedBlocksUpTo = [&](uint32_t Limit) {
    while (NextBlock < BlockOffsets.size() &&
           BlockOffsets[NextBlock] <= Limit) {
      const uint32_t Pad = BlockPads[NextBlock];
      if (Pad) {
        const uint32_t BO = BlockOffsets[NextBlock];
        if (BO > Pos) {
          Out.append(Bytes.data() + Pos, Bytes.data() + BO);
          Pos = BO;
        }
        emitX86NopData(Out, Pad);
      }
      ++NextBlock;
    }
  };

  for (size_t FI = 0; FI < Fixups.size(); ++FI) {
    const auto &F = Fixups[FI];
    FlushAlignedBlocksUpTo(F.Offset);
    if (NextBackedge < Backedges.size() &&
        Backedges[NextBackedge].FixupIdx == FI) {
      const auto &BA = Backedges[NextBackedge++];
      if (BA.Pad) {
        if (BA.Offset > Pos) {
          Out.append(Bytes.data() + Pos, Bytes.data() + BA.Offset);
          Pos = BA.Offset;
        }
        emitX86NopData(Out, BA.Pad);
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
      Out.push_back(char(0xe9));
      Out.append(4, 0);
    } else {
      Out.push_back(char(0x0f));
      Out.push_back(char(0x80 | (OldOpcode & 0x0f)));
      Out.append(4, 0);
    }
    Pos = F.Offset + 2;
  }
  FlushAlignedBlocksUpTo(Bytes.size());
  if (Pos < Bytes.size()) {
    Out.append(Bytes.data() + Pos, Bytes.data() + Bytes.size());
  }
  ZEN_ASSERT(Out.size() == Bytes.size() + SpareBytes);
  Bytes.swap(Out);
  return true;
}

static inline uint8_t encodeGPR64(unsigned Reg) {
  switch (Reg) {
  case X86::RAX:
    return 0;
  case X86::RCX:
    return 1;
  case X86::RDX:
    return 2;
  case X86::RBX:
    return 3;
  case X86::RSP:
    return 4;
  case X86::RBP:
    return 5;
  case X86::RSI:
    return 6;
  case X86::RDI:
    return 7;
  case X86::R8:
    return 8;
  case X86::R9:
    return 9;
  case X86::R10:
    return 10;
  case X86::R11:
    return 11;
  case X86::R12:
    return 12;
  case X86::R13:
    return 13;
  case X86::R14:
    return 14;
  case X86::R15:
    return 15;
  default:
    return 0xff;
  }
}

static inline uint8_t encodeGPR32(unsigned Reg) {
  switch (Reg) {
  case X86::EAX:
    return 0;
  case X86::ECX:
    return 1;
  case X86::EDX:
    return 2;
  case X86::EBX:
    return 3;
  case X86::ESP:
    return 4;
  case X86::EBP:
    return 5;
  case X86::ESI:
    return 6;
  case X86::EDI:
    return 7;
  case X86::R8D:
    return 8;
  case X86::R9D:
    return 9;
  case X86::R10D:
    return 10;
  case X86::R11D:
    return 11;
  case X86::R12D:
    return 12;
  case X86::R13D:
    return 13;
  case X86::R14D:
    return 14;
  case X86::R15D:
    return 15;
  default:
    return 0xff;
  }
}

static inline uint8_t encodeGPR16(unsigned Reg) {
  switch (Reg) {
  case X86::AX:
    return 0;
  case X86::CX:
    return 1;
  case X86::DX:
    return 2;
  case X86::BX:
    return 3;
  case X86::SP:
    return 4;
  case X86::BP:
    return 5;
  case X86::SI:
    return 6;
  case X86::DI:
    return 7;
  case X86::R8W:
    return 8;
  case X86::R9W:
    return 9;
  case X86::R10W:
    return 10;
  case X86::R11W:
    return 11;
  case X86::R12W:
    return 12;
  case X86::R13W:
    return 13;
  case X86::R14W:
    return 14;
  case X86::R15W:
    return 15;
  default:
    return 0xff;
  }
}

static inline uint8_t encodeGPR8(unsigned Reg, bool &NeedRex) {
  switch (Reg) {
  case X86::AL:
    return 0;
  case X86::CL:
    return 1;
  case X86::DL:
    return 2;
  case X86::BL:
    return 3;
  case X86::SPL:
    NeedRex = true;
    return 4;
  case X86::BPL:
    NeedRex = true;
    return 5;
  case X86::SIL:
    NeedRex = true;
    return 6;
  case X86::DIL:
    NeedRex = true;
    return 7;
  case X86::R8B:
    NeedRex = true;
    return 8;
  case X86::R9B:
    NeedRex = true;
    return 9;
  case X86::R10B:
    NeedRex = true;
    return 10;
  case X86::R11B:
    NeedRex = true;
    return 11;
  case X86::R12B:
    NeedRex = true;
    return 12;
  case X86::R13B:
    NeedRex = true;
    return 13;
  case X86::R14B:
    NeedRex = true;
    return 14;
  case X86::R15B:
    NeedRex = true;
    return 15;
  default:
    return 0xff;
  }
}

static inline uint8_t encodeXMM(unsigned Reg) {
  if (Reg >= X86::XMM0 && Reg <= X86::XMM15)
    return uint8_t(Reg - X86::XMM0);
  return 0xff;
}

static inline void appendU32LE(llvm::SmallVectorImpl<char> &Out, uint32_t V) {
  char Buf[4];
  std::memcpy(Buf, &V, 4);
  Out.append(Buf, Buf + 4);
}

static inline void appendU64LE(llvm::SmallVectorImpl<char> &Out, uint64_t V) {
  char Buf[8];
  std::memcpy(Buf, &V, 8);
  Out.append(Buf, Buf + 8);
}

static inline void emitRR(llvm::SmallVectorImpl<char> &Out, uint8_t Prefix,
                          uint8_t Op0, uint8_t Op1, uint8_t Reg, uint8_t RM,
                          bool RexW, bool NeedRex = false) {
  if (Prefix)
    Out.push_back(char(Prefix));
  uint8_t Rex = (RexW ? 0x48 : 0) | ((Reg & 8) ? 0x44 : 0) |
                ((RM & 8) ? 0x41 : 0) | (NeedRex ? 0x40 : 0);
  if (Rex)
    Out.push_back(char(Rex));
  if (Op0)
    Out.push_back(char(Op0));
  Out.push_back(char(Op1));
  Out.push_back(char(0xc0 | ((Reg & 7) << 3) | (RM & 7)));
}

static inline bool emitMemOp(llvm::SmallVectorImpl<char> &Out,
                             const CgInstruction &MI, unsigned MemOpStart,
                             uint8_t Prefix, uint8_t Op0, uint8_t Op1,
                             uint8_t RegField, bool RexW,
                             bool NeedRex = false) {
  if (MI.getNumOperands() < MemOpStart + X86::AddrNumOperands)
    return false;
  const auto &BaseOp = MI.getOperand(MemOpStart + X86::AddrBaseReg);
  const auto &ScaleOp = MI.getOperand(MemOpStart + X86::AddrScaleAmt);
  const auto &IndexOp = MI.getOperand(MemOpStart + X86::AddrIndexReg);
  const auto &DispOp = MI.getOperand(MemOpStart + X86::AddrDisp);
  const auto &SegOp = MI.getOperand(MemOpStart + X86::AddrSegmentReg);

  if (!BaseOp.isReg() || !ScaleOp.isImm() || !IndexOp.isReg() ||
      !DispOp.isImm() || !SegOp.isReg() || SegOp.getReg() != X86::NoRegister)
    return false;

  const unsigned BaseReg = BaseOp.getReg();
  const unsigned IndexReg = IndexOp.getReg();
  if (BaseReg == X86::NoRegister)
    return false;
  const uint8_t B = encodeGPR64(BaseReg);
  if (B == 0xff)
    return false;

  uint8_t X = 0;
  uint8_t ScaleBits = 0;
  const bool HasIndex = (IndexReg != X86::NoRegister);
  if (HasIndex) {
    if (IndexReg == X86::RSP)
      return false;
    X = encodeGPR64(IndexReg);
    if (X == 0xff)
      return false;
    switch (ScaleOp.getImm()) {
    case 1:
      ScaleBits = 0;
      break;
    case 2:
      ScaleBits = 1;
      break;
    case 4:
      ScaleBits = 2;
      break;
    case 8:
      ScaleBits = 3;
      break;
    default:
      return false;
    }
  } else if (ScaleOp.getImm() != 1) {
    return false;
  }

  const int64_t Disp = DispOp.getImm();
  if (Disp < INT32_MIN || Disp > INT32_MAX)
    return false;

  uint8_t Mod;
  if (Disp == 0 && (B & 7) != 5) {
    Mod = 0;
  } else if (Disp >= -128 && Disp <= 127) {
    Mod = 1;
  } else {
    Mod = 2;
  }

  if (Prefix)
    Out.push_back(char(Prefix));
  uint8_t Rex = (RexW ? 0x48 : 0) | ((RegField & 8) ? 0x44 : 0) |
                ((HasIndex && (X & 8)) ? 0x42 : 0) | ((B & 8) ? 0x41 : 0) |
                (NeedRex ? 0x40 : 0);
  if (Rex)
    Out.push_back(char(Rex));
  if (Op0)
    Out.push_back(char(Op0));
  Out.push_back(char(Op1));

  const bool NeedSIB = HasIndex || ((B & 7) == 4);
  const uint8_t RM = NeedSIB ? 4 : (B & 7);
  Out.push_back(char((Mod << 6) | ((RegField & 7) << 3) | RM));
  if (NeedSIB) {
    const uint8_t SIB =
        HasIndex ? uint8_t((ScaleBits << 6) | ((X & 7) << 3) | (B & 7))
                 : uint8_t(0x24);
    Out.push_back(char(SIB));
  }
  if (Mod == 1) {
    Out.push_back(char(int8_t(Disp)));
  } else if (Mod == 2) {
    appendU32LE(Out, uint32_t(int32_t(Disp)));
  }
  return true;
}

static bool tryFastEncodeInstruction(const CgInstruction &MI,
                                     llvm::SmallVectorImpl<char> &Out);

#ifndef ZEN_ENABLE_DWASM
// Replace a wrapping i32 base+counter with a single running address. Adding a
// constant modulo 2^32 is a bijection, so even an arbitrary initial counter,
// a negative step, or wraparound preserves the first equality (or lack of one).
// Ordered compares and scaled indices don't have this property.
template <class EmitFP>
static bool tryCarryAddress(CgBasicBlock &BB, SmallVectorImpl<char> &Bytes,
                            EmitFP Emit) {
  if (BB.empty() || BB.front().getOpcode() != X86::LEA64_32r ||
      BB.back().getOpcode() != X86::JCC_1 || !BB.back().getOperand(0).isMBB() ||
      BB.back().getOperand(0).getMBB() != &BB ||
      !BB.back().getOperand(1).isImm() ||
      BB.back().getOperand(1).getImm() != X86::COND_NE)
    return false;
  SmallVector<CgInstruction *, 16> Ops;
  for (auto &MI : BB) {
    if (Ops.size() == 16)
      return false;
    Ops.push_back(&MI);
  }
  const unsigned N = Ops.size();
  if (N < 6 || Ops[N - 3]->getOpcode() != X86::LEA64_32r ||
      Ops[N - 2]->getOpcode() != X86::CMP32ri)
    return false;
  const auto &Addr = *Ops.front(), &Inc = *Ops[N - 3], &Cmp = *Ops[N - 2];
  const unsigned IV = Inc.getOperand(0).getReg();
  const auto C = encodeGPR32(IV), A = encodeGPR32(Addr.getOperand(0).getReg());
  if (C >= 16 || A >= 16 || C == A || C == 4 || A == 4 ||
      Cmp.getOperand(0).getReg() != IV || !Cmp.getOperand(1).isImm() ||
      encodeGPR64(Inc.getOperand(1).getReg()) != C ||
      Inc.getOperand(2).getImm() != 1 || Inc.getOperand(3).getReg() ||
      !Inc.getOperand(4).isImm() ||
      !llvm::isInt<8>(Inc.getOperand(4).getImm()) ||
      Inc.getOperand(5).getReg() || Addr.getOperand(2).getImm() != 1)
    return false;
  auto Base = Addr.getOperand(1).getReg(), Index = Addr.getOperand(3).getReg();
  if (encodeGPR64(Base) == C)
    std::swap(Base, Index);
  const auto B = encodeGPR64(Base);
  if (B >= 16 || B == A || B == C || B == 4 || encodeGPR64(Index) != C)
    return false;
  SmallVector<char, 128> Out;
  if (!tryFastEncodeInstruction(Addr, Out))
    return false;
  // LEA r32, [r64 + disp]. Only the low 32 bits are significant.
  auto Lea = [&](unsigned Dst, unsigned Src, int32_t Disp) {
    if ((Dst | Src) & 8)
      Out.push_back(char(0x40 | ((Dst & 8) >> 1) | (Src >> 3)));
    Out.push_back(char(0x8d));
    Out.push_back(char((llvm::isInt<8>(Disp) ? 0x40 : 0x80) | ((Dst & 7) << 3) |
                       (Src & 7)));
    if ((Src & 7) == 4)
      Out.push_back(char(0x24));
    if (llvm::isInt<8>(Disp))
      Out.push_back(char(Disp));
    else
      appendU32LE(Out, uint32_t(Disp));
  };
  const uint32_t Limit = Cmp.getOperand(1).getImm();
  const int Step = Inc.getOperand(4).getImm();
  // A nonzero step toggles its lowest set bit on every iteration. Enter
  // the second half for odd trip counts, including backward strides. For
  // an unreachable limit both the original and paired loop run forever
  // (or trap at the same operation). LEA preserves the TEST flags.
  if (!Step)
    return false;
  const uint32_t Bit = uint32_t(Step) & -uint32_t(Step);
  emitRR(Out, 0, 0, 0xf7, 0, C, false);
  appendU32LE(Out, Bit);
  Lea(C, B, int32_t(Limit + uint32_t(Addr.getOperand(4).getImm())));
  Out.push_back(char((Limit & Bit) ? 0x74 : 0x75));
  Out.push_back(0);
  const unsigned Start = Out.size();
  auto *TRI = &BB.getParent()->getRegisterInfo();
  unsigned Loads = 0;
  bool Used = false;
  for (unsigned I = 1; I < N - 3; ++I) {
    auto &MI = *Ops[I];
    for (const auto &Op : MI.operands())
      if (Op.isReg() && Op.getReg() && TRI->regsOverlap(Op.getReg(), IV))
        return false;
    if (MI.modifiesRegister(Base, TRI) ||
        MI.modifiesRegister(Addr.getOperand(0).getReg(), TRI))
      return false;
    // Keep memory operations in place. No control flow, implicit GPRs or
    // flag consumers (CMP need only reproduce flags on equal fallthrough).
    switch (MI.getOpcode()) {
    case X86::VMULSDrr:
    case X86::VADDSDrr:
    case X86::VMULSSrr:
    case X86::VADDSSrr:
    case X86::MULSDrr:
    case X86::ADDSDrr:
    case X86::MULSSrr:
    case X86::ADDSSrr:
      if (!Emit(MI, Out))
        return false;
      break;
    case X86::MOVSDrm:
    case X86::MOVSSrm:
      ++Loads;
      Used |= MI.readsRegister(Addr.getOperand(0).getReg(), TRI);
      [[fallthrough]];
    case X86::MOVSDmr:
    case X86::MOVSSmr:
    case X86::LEA64_32r:
      if (!tryFastEncodeInstruction(MI, Out))
        return false;
      break;
    default:
      return false;
    }
  }
  // Restrict pairing to multi-load FP loops. A simple integer scan
  // can lose throughput to the serial address updates.
  if (Loads < 2 || !Used || Out.size() - Start > 48)
    return false;
  emitRR(Out, 0, 0, 0x83, 0, A, false);
  Out.push_back(char(Step));
  Out[Start - 1] = char(Out.size() - Start);
  SmallVector<char, 64> First(Out.begin() + Start, Out.end());
  Out.append(First.begin(), First.end());
  emitRR(Out, 0, 0, 0x39, C, A, false);
  Out.push_back(char(0x75));
  Out.push_back(char(int(Start) - int(Out.size()) - 1));
  // Restore the last address and final IV as zero-extended i32s. Neither
  // instruction changes the equal CMP flags on loop exit.
  Lea(A, A, -Step);
  if (C & 8)
    Out.push_back(char(0x41));
  Out.push_back(char(0xb8 | (C & 7)));
  appendU32LE(Out, Limit);
  Bytes.append(Out.begin(), Out.end());
  return true;
}

// The search and reversal still execute every memory operation. After
// advancing the same number of links, a successful comparison lets the CPU
// start the remaining loads from an already available register.
struct WalkCheckpoint {
  // Peel one step and reuse a three-step loop for both distances.
  static constexpr unsigned Group = 3;
  static constexpr unsigned Rounds = 4;
  static constexpr unsigned Triples = 1 + Rounds;
  static constexpr unsigned MaxLaneBytes = 30;
  // Per lane add the miss branch and growth of both short exits.
  // The byte decrement and conditional backedge take five more bytes.
  static_assert(Group * (MaxLaneBytes + 2 + 2 * 4) + 5 <= 128);
  const CgBasicBlock *Reverse = nullptr;
  SmallVector<const CgBasicBlock *, 2> Searches;
  unsigned Hint = 16, Spare = 16;

  static void init(SmallVectorImpl<char> &Out, unsigned Reg, unsigned Count) {
    if (Reg >= 8)
      Out.push_back(0x41);
    Out.push_back(char(0xb8 | (Reg & 7)));
    appendU32LE(Out, Count);
  }

  // Only borrow a caller-saved register if every path either overwrites
  // the entire register before a read or returns without using it.
  static bool available(const CgBasicBlock &Start, unsigned Reg) {
    const auto *TRI = &Start.getParent()->getRegisterInfo();
    SmallVector<const CgBasicBlock *, 16> Blocks{&Start};
    unsigned Budget = 80;
    for (unsigned I = 0; I < Blocks.size(); ++I) {
      const auto *B = Blocks[I];
      bool Dead = false;
      for (const auto &MI : *B) {
        if (!Budget-- || MI.isCall() || MI.readsRegister(Reg, TRI))
          return false;
        // A conditional exit before RET may still use the incoming value.
        if (MI.isReturn() && B->succ_size())
          return false;
        if (MI.isReturn() || (MI.getOpcode() == X86::MOV64rm &&
                              MI.getOperand(0).getReg() == Reg)) {
          Dead = true;
          break;
        }
        if (MI.modifiesRegister(Reg, TRI))
          return false;
      }
      if (Dead)
        continue;
      if (!B->succ_size() || B->succ_size() > 2)
        return false;
      for (auto *Next : B->successors()) {
        if (!Next || Blocks.size() == 16)
          return false;
        if (!llvm::is_contained(Blocks, Next))
          Blocks.push_back(Next);
      }
    }
    return true;
  }

  // Reject unrelated entries. A latch has only its search header as
  // predecessor, and each search has one private fallthrough entry.
  bool covers(const CgBasicBlock &BB) const {
    if (&BB != Reverse)
      return false;
    SmallVector<const CgBasicBlock *, 16> Blocks{&BB};
    unsigned Budget = 80;
    for (unsigned I = 0; I < Blocks.size(); ++I) {
      auto *B = Blocks[I];
      // A reload on a side exit ends liveness. On a path to the
      // reversal it would also replace the saved guest cursor.
      for (const auto &MI : *B)
        if (!Budget-- || (MI.getOpcode() == X86::MOV64rm &&
                          encodeGPR64(MI.getOperand(0).getReg()) == Hint))
          return false;
      if (!B->pred_size() || B->pred_size() > 4)
        return false;
      for (auto *P : B->predecessors()) {
        if ((B == &BB && P == B) || llvm::is_contained(Searches, P))
          continue;
        if (P->getNumber() >= B->getNumber() || Blocks.size() == 16)
          return false;
        if (!llvm::is_contained(Blocks, P))
          Blocks.push_back(P);
      }
    }
    return true;
  }
};

// Rotate a link reversal (save cursor, load next, store previous, advance).
// Peel the first iteration: its load can see a full 64-bit input index, while
// the store uses the zero-extended saved cursor. Later cursors are i32 loads.
static bool tryRotateLinks(const CgBasicBlock &BB, const WalkCheckpoint &Plan,
                           SmallVectorImpl<char> &Bytes) {
  if (BB.empty() || BB.front().getOpcode() != X86::MOV32rr ||
      BB.back().getOpcode() != X86::JCC_1 || !BB.back().getOperand(0).isMBB() ||
      BB.back().getOperand(0).getMBB() != &BB ||
      !BB.back().getOperand(1).isImm() ||
      BB.back().getOperand(1).getImm() != X86::COND_NE)
    return false;
  auto It = BB.begin();
  const auto &Save = *It++;
  const unsigned Cursor = Save.getOperand(1).getReg();
  const unsigned Saved = Save.getOperand(0).getReg();
  unsigned Result = Saved;
  if (It->getOpcode() == X86::MOV32rr) {
    if (It->getOperand(1).getReg() != Cursor)
      return false;
    Result = It++->getOperand(0).getReg();
  }
  const auto &Load = *It++;
  if (Load.getOpcode() != X86::MOV32rm || Load.getOperand(0).getReg() != Cursor)
    return false;
  const auto &Store = *It++;
  if (Store.getOpcode() != X86::MOV32mr)
    return false;
  const unsigned Prev = Store.getOperand(5).getReg();
  const auto &Move = *It++;
  if (Move.getOpcode() != X86::MOV32rr || Move.getOperand(0).getReg() != Prev ||
      Move.getOperand(1).getReg() != Saved)
    return false;
  const auto &Test = *It++;
  if (Test.getOpcode() != X86::TEST32rr ||
      Test.getOperand(0).getReg() != Cursor ||
      Test.getOperand(1).getReg() != Cursor || &*It != &BB.back())
    return false;

  SmallVector<char, 96> Out;
  if (!tryFastEncodeInstruction(Save, Out) ||
      !tryFastEncodeInstruction(Load, Out) ||
      !tryFastEncodeInstruction(Store, Out) ||
      !tryFastEncodeInstruction(Test, Out))
    return false;
  const unsigned C = encodeGPR32(Cursor), S = encodeGPR32(Saved),
                 P = encodeGPR32(Prev), R = encodeGPR32(Result),
                 B = encodeGPR64(Load.getOperand(1).getReg());
  if (C >= 16 || S >= 16 || P >= 16 || R >= 16 || B >= 16 || C == 4 || S == 4 ||
      P == 4 || R == 4 || (B & 7) == 5 || C == S || C == R || P == C ||
      P == S || P == R || B == C || B == S || B == R || B == P ||
      Store.getOperand(0).getReg() != Load.getOperand(1).getReg() ||
      encodeGPR64(Load.getOperand(3).getReg()) != C ||
      encodeGPR64(Store.getOperand(2).getReg()) != S ||
      Load.getOperand(2).getImm() != 1 || Store.getOperand(1).getImm() != 1 ||
      Load.getOperand(4).getImm() || Store.getOperand(3).getImm())
    return false;

  auto Jump = [&](uint8_t Op) {
    Out.push_back(char(Op));
    Out.push_back(0);
    return Out.size() - 1;
  };
  auto Here = [&](unsigned At) { Out[At] = char(Out.size() - At - 1); };
  // Only [base + index] with no displacement. RBP/R13 bases require a
  // displacement, and RSP cannot be an index. Both were excluded above.
  auto Mem = [&](uint8_t Op, unsigned Reg, unsigned Index) {
    const unsigned Rex = (Reg >> 3) * 4 + (Index >> 3) * 2 + (B >> 3);
    if (Rex)
      Out.push_back(char(0x40 | Rex));
    Out.push_back(char(Op));
    Out.push_back(char(((Reg & 7) << 3) | 4));
    Out.push_back(char(((Index & 7) << 3) | (B & 7)));
  };
  auto Step = [&](unsigned Cur, unsigned Old, unsigned Next) {
    Mem(0x8b, Next, Cur);
    Mem(0x89, Old, Cur);
    emitRR(Out, 0, 0, 0x85, Next, Next, false);
  };
  auto Copy = [&](unsigned From, unsigned To) {
    if (From != To)
      emitRR(Out, 0, 0, 0x89, From, To, false);
  };
  // At the group entry C is current, S is previous and P is free. Each
  // step makes its old previous register available for the next load.
  // Never read the next node before completing the store and null test.
  unsigned Early[3]{};
  const unsigned Counter = R == S ? Plan.Spare : R;
  const bool Split = Counter < 16 && Plan.covers(BB);
  // A singleton needs only the previous-node copy when the two
  // result registers coincide. MOV preserves the peeled null test.
  const bool DirectExit = Split && R == S;
  if (DirectExit)
    Copy(S, P);
  const auto First = Jump(0x74);
  if (Split) {
    const auto Hint = Plan.Hint;
    WalkCheckpoint::init(Out, Counter, WalkCheckpoint::Triples);
    emitRR(Out, 0, 0, 0x83, 7, Hint, false);
    Out.push_back(WalkCheckpoint::Rounds);
    const auto Long = Jump(0x77);
    // Extract the earlier cursor. A bare countdown or a small final
    // cursor (1..Rounds) has an empty upper half. SHR sets ZF in both
    // cases, so resume the ordinary reversal without a handoff.
    emitRR(Out, 0, 0, 0xc1, 5, Hint, true);
    Out.push_back(32);
    const auto Skip = Jump(0x74);
    WalkCheckpoint::init(Out, Counter, 1);
    Here(Long);
    const int Prefix = Out.size();
    Step(C, S, P);
    Early[0] = Jump(0x74);
    Step(P, C, S);
    Early[1] = Jump(0x74);
    Step(S, P, C);
    Early[2] = Jump(0x74);
    emitRR(Out, 0, 0, 0xff, 1, Counter, false);
    Out.push_back(char(0x75));
    Out.push_back(char(Prefix - int(Out.size()) - 1));
    // The branch, unlike CMOV, breaks the address dependency on a hit.
    // Both inputs are i32. Never use the hint as an unchecked address.
    emitRR(Out, 0, 0, 0x39, Hint, C, false);
    const auto Mismatch = Jump(0x75);
    Copy(Hint, C);
    Here(Mismatch);
    Here(Skip);
  }
  const int Start = Out.size();
  Step(C, S, P);
  const auto One = Jump(0x74);
  Step(P, C, S);
  const auto Two = Jump(0x74);
  Step(S, P, C);
  Out.push_back(char(0x75));
  Out.push_back(char(Start - int(Out.size()) - 1));
  // The peel and the third step leave the last node in S and C zero.
  // The other exits have the last node in C or P. Reconstruct all live
  // copies and the flags of TEST 0,0 on each path.
  if (Out.size() - First - 1 > 127)
    return false;
  Here(First);
  if (Split)
    Here(Early[2]);
  Copy(S, P);
  Copy(S, R);
  const auto End = Jump(0xeb);
  Here(One);
  if (Split)
    Here(Early[0]);
  Copy(C, P);
  Here(Two);
  if (Split)
    Here(Early[1]);
  Copy(P, S);
  if (R != S)
    Copy(P, R);
  emitRR(Out, 0, 0, 0x31, C, C, false);
  Here(End);
  // Extended registers can put the end just beyond rel8. Keep the
  // normal exit above in that case. Its repeated MOV is harmless.
  if (DirectExit && Out.size() - First - 1 <= 127)
    Here(First);
  Bytes.append(Out.begin(), Out.end());
  return true;
}

// Two copies of the same input can feed a recurrence and a loop result.
// Keep the recurrence copy and materialize the result only on fallthrough.
// The saved register may be read but must survive the whole iteration.
static bool trySinkLoopCopy(const CgBasicBlock &BB,
                            SmallVectorImpl<char> &Bytes) {
  if (BB.empty() || BB.front().getOpcode() != X86::MOV32rr ||
      BB.back().getOpcode() != X86::JCC_1 || !BB.back().getOperand(0).isMBB() ||
      BB.back().getOperand(0).getMBB() != &BB ||
      !BB.back().getOperand(1).isImm() ||
      uint64_t(BB.back().getOperand(1).getImm()) >= 16)
    return false;
  auto It = BB.begin();
  const auto &First = *It++;
  const auto &Second = *It++;
  if (Second.getOpcode() != X86::MOV32rr ||
      First.getOperand(1).getReg() != Second.getOperand(1).getReg())
    return false;
  auto Saved = First.getOperand(0).getReg();
  auto Result = Second.getOperand(0).getReg();
  auto Src = First.getOperand(1).getReg();
  auto A = encodeGPR32(Saved), B = encodeGPR32(Result);
  if (A >= 16 || B >= 16 || A == 4 || B == 4 || A == B || Src == Result)
    return false;
  SmallVector<char, 64> Out;
  if (!tryFastEncodeInstruction(First, Out))
    return false;
  auto *TRI = &BB.getParent()->getRegisterInfo();
  for (; &*It != &BB.back(); ++It) {
    if (It->isTerminator() || It->isCall() || It->readsRegister(Result, TRI) ||
        It->modifiesRegister(Result, TRI) || It->modifiesRegister(Saved, TRI) ||
        !tryFastEncodeInstruction(*It, Out) || Out.size() > 96)
      return false;
  }
  Bytes.append(Out.begin(), Out.end());
  Bytes.push_back(char(0x70 | BB.back().getOperand(1).getImm()));
  Bytes.push_back(char(-int(Out.size() + 2)));
  emitRR(Bytes, 0, 0, 0x89, A, B, false);
  return true;
}

// Fold a single add/subtract followed by a unit i32 countdown. Keep the
// exact four-instruction body, allowing only an optional zero extension
// of the counter before a wide register update.
static bool tryFoldCountdownReduction(const CgBasicBlock &BB,
                                      SmallVectorImpl<char> &Bytes) {
  if (BB.empty() || BB.back().getOpcode() != X86::JCC_1 ||
      !BB.back().getOperand(0).isMBB() ||
      BB.back().getOperand(0).getMBB() != &BB ||
      !BB.back().getOperand(1).isImm() ||
      BB.back().getOperand(1).getImm() != X86::COND_NE)
    return false;
  auto It = BB.begin();
  const auto *Extend = It->getOpcode() == X86::MOV32rr ? &*It++ : nullptr;
  const auto &Add = *It++;
  const auto Op = Add.getOpcode();
  const bool Memory = Op == X86::ADD64rm || Op == X86::ADD32rm;
  if (!Memory && Op != X86::ADD32rr && Op != X86::SUB32rr &&
      Op != X86::ADD64rr && Op != X86::SUB64rr)
    return false;
  const auto &Step = *It++;
  if (Step.getOpcode() != X86::LEA64_32r)
    return false;
  const auto &Test = *It++;
  if (Test.getOpcode() != X86::TEST32rr || &*It != &BB.back())
    return false;
  const bool Wide =
      Op == X86::ADD64rm || Op == X86::ADD64rr || Op == X86::SUB64rr;
  const uint8_t Update = Op == X86::SUB32rr || Op == X86::SUB64rr ? 0x29 : 0x01;
  unsigned Dst = Add.getOperand(0).getReg();
  unsigned A = Wide ? encodeGPR64(Dst) : encodeGPR32(Dst);
  unsigned IV = Step.getOperand(0).getReg();
  unsigned C = encodeGPR32(IV);
  if (A >= 16 || C >= 16 || A == C || A == 4 || C == 4 ||
      Add.getOperand(1).getReg() != Dst ||
      encodeGPR64(Step.getOperand(1).getReg()) != C ||
      Step.getOperand(3).getReg() || !Step.getOperand(4).isImm() ||
      Step.getOperand(4).getImm() != -1 || Step.getOperand(5).getReg() ||
      Test.getOperand(0).getReg() != IV || Test.getOperand(1).getReg() != IV)
    return false;
  SmallVector<char, 48> Out;
  if (Extend) {
    // Add n, then sum 1..m for m = (n-1) mod 2^32. This handles n=0
    // without overflowing the 64-bit product m*(m+1). Only the explicit
    // extension register is scratch. Its last loop value is always 1.
    unsigned S = encodeGPR32(Extend->getOperand(0).getReg());
    if (!Wide || Memory || S >= 16 || S == 4 || S == A || S == C ||
        Extend->getOperand(1).getReg() != IV ||
        encodeGPR64(Add.getOperand(2).getReg()) != S)
      return false;
    emitRR(Out, 0, 0, 0x89, C, S, false);
    emitRR(Out, 0, 0, Update, S, A, true);
    emitRR(Out, 0, 0, 0x83, 5, C, false);
    Out.push_back(1);
    emitRR(Out, 0, 0, 0x89, C, S, false);
    emitRR(Out, 0, 0, 0x83, 0, S, true);
    Out.push_back(1);
    emitRR(Out, 0, 0x0f, 0xaf, C, S, true);
    emitRR(Out, 0, 0, 0xd1, 5, C, true);
    emitRR(Out, 0, 0, 0x31, S, S, false);
    emitRR(Out, 0, 0, 0x83, 0, S, false);
    Out.push_back(1);
  } else if (!Wide && !Memory && Add.getOperand(2).getReg() == IV) {
    // N = zeroExtend32(n-1)+1 is the trip count, including 2^32
    // when n is zero. (2*N+1)^2 = 8*T(N)+1 for T(N)=N*(N+1)/2.
    // The low 35 product bits suffice for T(N) mod 2^32. This needs
    // no temporary register and the first addend N wraps to n.
    emitRR(Out, 0, 0, 0x83, 5, C, false);
    Out.push_back(1);
    emitRR(Out, 0, 0, 0x01, C, C, true);
    emitRR(Out, 0, 0, 0x83, 0, C, true);
    Out.push_back(3);
    emitRR(Out, 0, 0x0f, 0xaf, C, C, true);
    emitRR(Out, 0, 0, 0xc1, 5, C, true);
    Out.push_back(3);
  } else {
    if (Wide) {
      // An invariant addend contributes N times. For i32 the product
      // already wraps correctly when n is zero.
      emitRR(Out, 0, 0, 0x83, 5, C, false);
      Out.push_back(1);
      emitRR(Out, 0, 0, 0x83, 0, C, true);
      Out.push_back(1);
    }
    if (Memory) {
      // Ordinary unshared memory. The first read still traps at the
      // original address, and the loop has no stores or calls.
      for (unsigned I : {2u, 4u}) {
        if (!Add.getOperand(I).isReg())
          return false;
        unsigned R = encodeGPR64(Add.getOperand(I).getReg());
        if (R == A || R == C)
          return false;
      }
      if (!emitMemOp(Out, Add, 2, 0, 0x0f, 0xaf, C, Wide))
        return false;
    } else {
      unsigned Src = Add.getOperand(2).getReg();
      unsigned S = Wide ? encodeGPR64(Src) : encodeGPR32(Src);
      if (S >= 16 || S == C || S == A)
        return false;
      emitRR(Out, 0, 0x0f, 0xaf, C, S, Wide);
    }
  }
  emitRR(Out, 0, 0, Update, C, A, Wide);
  emitRR(Out, 0, 0, 0x31, C, C, false); // Restore zero IV and TEST flags.
  Bytes.append(Out.begin(), Out.end());
  return true;
}

// A single-block loop can carry a stored accumulator directly into the
// next iteration. Every entry except the local backedge still loads it.
// Keep all stores, including those observable by aliasing reads or traps.
// This assumes ordinary unshared Wasm memory (ModuleLoader::readLimits).
// Do not use it for atomics or shared memories if those are added.
static bool tryCarryFrom(const CgBasicBlock &BB, const CgInstruction &Load,
                         SmallVectorImpl<char> &Bytes) {
  const unsigned Op = Load.getOpcode();
  const bool Wide = Op == X86::MOV64rm;
  const bool Byte = Op == X86::MOVZX32rm8 || Op == X86::MOVSX32rm8;
  const bool Word = Op == X86::MOVZX32rm16 || Op == X86::MOVSX32rm16;
  if (!Wide && !Byte && !Word && Op != X86::MOV32rm)
    return false;
  const int64_t AccWidth = Wide ? 8 : Byte ? 1 : Word ? 2 : 4;
  auto Reg = Load.getOperand(0).getReg();
  const uint8_t Dst = Wide ? encodeGPR64(Reg) : encodeGPR32(Reg);
  auto Base = Load.getOperand(1).getReg();
  auto Index = Load.getOperand(3).getReg();
  auto *TRI = &BB.getParent()->getRegisterInfo();
  if (!Base || Base == X86::RSP || Base == X86::RBP ||
      !Load.getOperand(4).isImm() || Dst >= 16 || Dst == 4)
    return false;
  // A prior 32-bit definition also clears the upper half, like the
  // eliminated reload. Reject writes to any alias after the store.
  unsigned Stored = 0;
  uint8_t Source = Dst;
  bool Defined = false;
  unsigned Budget = 15;
  SmallVector<char, 64> Out;
  unsigned Start = 0;
  const uint8_t Extend =
      ((Op == X86::MOVSX32rm8 || Op == X86::MOVSX32rm16) ? 0xbe : 0xb6) + Word;
  for (const auto &MI : BB) {
    if (&MI == &BB.back())
      break;
    if (!Budget-- || MI.modifiesRegister(Base, TRI) ||
        (Index && MI.modifiesRegister(Index, TRI)))
      return false;
    if (Stored && MI.modifiesRegister(Stored, TRI))
      return false;
    if (&MI == &Load && (Byte || Word)) {
      if (!emitMemOp(Out, Load, 1, 0, 0x0f, Extend, Dst, false))
        return false;
      Start = Out.size();
      continue;
    }
    switch (MI.getOpcode()) {
    case X86::MOV8mr:
    case X86::MOV16mr:
    case X86::MOV32mr:
    case X86::MOV64mr: {
      // Only compare byte ranges for the same invariant address expression.
      // The encoder requires signed disp32 and no segment override. Widen
      // before computing either end so extreme displacements cannot wrap.
      if (MI.getOperand(0).getReg() != Base ||
          MI.getOperand(2).getReg() != Index || !MI.getOperand(3).isImm() ||
          !MI.getOperand(1).isImm() ||
          MI.getOperand(1).getImm() != Load.getOperand(2).getImm())
        return false;
      const int64_t Offset = MI.getOperand(3).getImm();
      const int64_t Acc = Load.getOperand(4).getImm();
      const int64_t Width = MI.getOpcode() == X86::MOV8mr    ? 1
                            : MI.getOpcode() == X86::MOV16mr ? 2
                            : MI.getOpcode() == X86::MOV32mr ? 4
                                                             : 8;
      if (Offset < INT32_MIN || Offset > INT32_MAX)
        return false;
      const unsigned Src = MI.getOperand(5).getReg();
      if (Offset + Width > Acc && Acc + AccWidth > Offset) {
        if (Stored || Width != AccWidth || Offset != Acc)
          return false;
        if (Byte || Word) {
          bool NeedRex = false;
          Source = Byte ? encodeGPR8(Src, NeedRex) : encodeGPR16(Src);
          if (Source >= 16 || Source == 4)
            return false;
        } else if (!Defined || Src != Reg) {
          return false;
        }
        Stored = Src;
      }
      if (Width == 2) {
        const auto R = encodeGPR16(Src);
        if (R >= 16 || !emitMemOp(Out, MI, 0, 0x66, 0, 0x89, R, false) ||
            Out.size() > 96)
          return false;
        continue;
      }
      break;
    }
    case X86::ADD64rm: {
      if (!Wide || MI.getOperand(0).getReg() != Reg ||
          MI.getOperand(1).getReg() != Reg ||
          !emitMemOp(Out, MI, 2, 0, 0, 0x03, encodeGPR64(Reg), true) ||
          Out.size() > 96)
        return false;
      Defined = true;
      continue;
    }
    case X86::IMUL32rr: {
      const auto D = encodeGPR32(MI.getOperand(0).getReg());
      const auto S = encodeGPR32(MI.getOperand(2).getReg());
      if (D >= 16 || S >= 16 ||
          MI.getOperand(0).getReg() != MI.getOperand(1).getReg())
        return false;
      emitRR(Out, 0, 0x0f, 0xaf, D, S, false);
      if (Out.size() > 96)
        return false;
      if (MI.getOperand(0).getReg() == Reg)
        Defined = true;
      continue;
    }
    case X86::SHL32ri:
    case X86::SHR32ri:
    case X86::SAR32ri:
      if (MI.getOperand(0).getReg() != MI.getOperand(1).getReg())
        return false;
      if (MI.getOperand(0).getReg() == Reg)
        Defined = true;
      break;
    case X86::MOV64rm:
    case X86::MOV64rr:
    case X86::ADD64rr:
    case X86::SUB64rr:
    case X86::XOR64rr:
    case X86::LEA64r:
      if (!Wide)
        return false;
      [[fallthrough]];
    case X86::MOV32rm:
    case X86::MOVZX32rm8:
    case X86::MOVZX32rm16:
    case X86::MOV32rr:
    case X86::ADD32rr:
    case X86::SUB32rr:
    case X86::XOR32rr:
    case X86::AND32ri:
    case X86::AND32ri8:
    case X86::LEA64_32r:
      if (&MI != &Load && MI.getOperand(0).getReg() == Reg)
        Defined = true;
      break;
    case X86::CMP32ri:
    case X86::CMP32ri8:
    case X86::CMP32rr:
    case X86::TEST32rr:
      break;
    default:
      return false;
    }
    if (!tryFastEncodeInstruction(MI, Out) || Out.size() > 96)
      return false;
    if (&MI == &Load)
      Start = Out.size();
  }
  if (!Stored)
    return false;
  // Re-extend on the local backedge only. Initial entry performs the
  // original loads in order and skips any copy from a different source.
  // Every store, exit value and flag remains observable as before.
  SmallVector<char, 16> Carry;
  if (Byte || Word)
    emitRR(Carry, 0, 0x0f, Extend, Dst, Source, false, Byte && Source >= 4);
  if (&Load != &BB.front()) {
    // A single independent read can precede the accumulator. Repeat it
    // after the register copy, even if that read would overwrite Source.
    const auto &First = BB.front();
    if (First.modifiesRegister(Reg, TRI) || First.readsRegister(Reg, TRI) ||
        !tryFastEncodeInstruction(First, Carry))
      return false;
  }
  Bytes.append(Out.begin(), Out.begin() + Start);
  if (Source != Dst || &Load != &BB.front()) {
    Bytes.push_back(char(0xeb));
    Bytes.push_back(char(Carry.size()));
  }
  Bytes.append(Carry.begin(), Carry.end());
  Bytes.append(Out.begin() + Start, Out.end());
  Bytes.push_back(char(0x70 | BB.back().getOperand(1).getImm()));
  Bytes.push_back(char(-int(Carry.size() + Out.size() - Start + 2)));
  return true;
}

static bool tryForwardLoopStore(const CgBasicBlock &BB,
                                SmallVectorImpl<char> &Bytes) {
  if (BB.empty() || BB.back().getOpcode() != X86::JCC_1 ||
      !BB.back().getOperand(0).isMBB() ||
      BB.back().getOperand(0).getMBB() != &BB ||
      !BB.back().getOperand(1).isImm() ||
      uint64_t(BB.back().getOperand(1).getImm()) >= 16)
    return false;
  if (tryCarryFrom(BB, BB.front(), Bytes))
    return true;
  const auto Op = BB.front().getOpcode();
  if (Op != X86::MOVZX32rm8 && Op != X86::MOVZX32rm16 && Op != X86::MOV32rm)
    return false;
  return tryCarryFrom(BB, *std::next(BB.begin()), Bytes);
}
#endif

// Pair adjacent iterations of a load-only reduction. The counter is otherwise
// dead inside the loop, so preserve modulo-32 countdowns by entering halfway
// through the first pair for odd counts. Keep loads and address updates in
// program order, including the i32 wrap before each zero-extension.
static bool tryPairReduction(const CgBasicBlock &BB,
                             SmallVectorImpl<char> &Bytes) {
  if (BB.empty() || BB.back().getOpcode() != X86::JCC_1 ||
      !BB.back().getOperand(0).isMBB() ||
      BB.back().getOperand(0).getMBB() != &BB ||
      !BB.back().getOperand(1).isImm() ||
      BB.back().getOperand(1).getImm() != X86::COND_NE)
    return false;
  SmallVector<const CgInstruction *, 16> Ops;
  for (const auto &MI : BB) {
    if (Ops.size() >= 16)
      return false;
    Ops.push_back(&MI);
  }
  unsigned N = Ops.size();
  if (N < 8 || Ops[N - 3]->getOpcode() != X86::LEA64_32r ||
      Ops[N - 2]->getOpcode() != X86::TEST32rr)
    return false;
  const auto &Step = *Ops[N - 3];
  unsigned IV = Step.getOperand(0).getReg();
  unsigned Reg = encodeGPR32(IV);
  if (Reg >= 16 || Reg == 4 ||
      encodeGPR64(Step.getOperand(1).getReg()) != Reg ||
      Step.getOperand(3).getReg() || !Step.getOperand(4).isImm() ||
      Step.getOperand(4).getImm() != -1 || Step.getOperand(5).getReg() ||
      Ops[N - 2]->getOperand(0).getReg() != IV ||
      Ops[N - 2]->getOperand(1).getReg() != IV)
    return false;
  auto *TRI = &BB.getParent()->getRegisterInfo();
  SmallVector<char, 64> Body;
  unsigned Loads = 0, Muls = 0;
  for (unsigned I = 0; I < N - 3; ++I) {
    const auto &MI = *Ops[I];
    for (const auto &Op : MI.operands())
      if (Op.isReg() && Op.getReg() && TRI->regsOverlap(Op.getReg(), IV))
        return false;
    switch (MI.getOpcode()) {
    case X86::MOVZX32rm16:
    case X86::MOVZX32rm8:
    case X86::MOV32rm:
      ++Loads;
      break;
    case X86::IMUL32rr: {
      ++Muls;
      auto D = encodeGPR32(MI.getOperand(0).getReg()),
           S = encodeGPR32(MI.getOperand(2).getReg());
      if (D >= 16 || S >= 16 ||
          MI.getOperand(0).getReg() != MI.getOperand(1).getReg())
        return false;
      emitRR(Body, 0, 0x0f, 0xaf, D, S, false);
      continue;
    }
    case X86::MOV32rr:
    case X86::SHR32ri:
    case X86::AND32ri8:
    case X86::AND32ri:
    case X86::LEA64_32r:
    case X86::ADD32rr:
      break;
    default:
      return false;
    }
    if (!tryFastEncodeInstruction(MI, Body))
      return false;
  }
  if (Loads < 2 || !Muls || Body.size() > 56)
    return false;
  // TEST low byte, 1. For odd counts round up modulo 2^32, then
  // skip the first body. The 56-byte limit keeps both jumps short.
  emitRR(Bytes, 0, 0, 0xf6, 0, Reg, false, Reg >= 4);
  Bytes.push_back(1);
  Bytes.push_back(char(0x74));
  Bytes.push_back(char(Reg >= 8 ? 6 : 5));
  emitRR(Bytes, 0, 0, 0x83, 0, Reg, false);
  Bytes.push_back(1);
  Bytes.push_back(char(0xeb));
  Bytes.push_back(char(Body.size()));
  unsigned Start = Bytes.size();
  Bytes.append(Body.begin(), Body.end());
  Bytes.append(Body.begin(), Body.end());
  emitRR(Bytes, 0, 0, 0x83, 5, Reg, false);
  Bytes.push_back(2);
  Bytes.push_back(char(0x75));
  Bytes.push_back(char(-int(Bytes.size() - Start + 1)));
  // Restore the original TEST flags on the only exit.
  emitRR(Bytes, 0, 0, 0x85, Reg, Reg, false);
  return true;
}

struct AddressStep {
  unsigned Offset;
  uint32_t Stride;
};

// Fold an i32 affine address for one known induction value. The original
// shift and additions wrap before zero extension. A 32-bit LEA with an
// adjusted displacement has the same low word, even on overflow.
static unsigned foldIterationAddress(ArrayRef<const CgInstruction *> Body,
                                     unsigned IV,
                                     SmallVectorImpl<AddressStep> &Steps,
                                     SmallVectorImpl<char> &Out) {
  if (Body.size() < 2)
    return 0;
  unsigned Shift = 0;
  unsigned Index = encodeGPR32(IV);
  if (Body.front()->getOpcode() == X86::MOV32rr) {
    if (Body.size() < 4 || Body[0]->getOperand(1).getReg() != IV ||
        Body[1]->getOpcode() != X86::SHL32ri)
      return 0;
    auto Tmp = Body[0]->getOperand(0).getReg();
    if (Tmp == IV || encodeGPR32(Tmp) == 0xff ||
        Body[1]->getOperand(0).getReg() != Tmp ||
        Body[1]->getOperand(1).getReg() != Tmp ||
        !Body[1]->getOperand(2).isImm())
      return 0;
    Shift = unsigned(Body[1]->getOperand(2).getImm()) & 31;
    Index = encodeGPR32(Tmp);
    Body = Body.drop_front(2);
  }

  const auto &Add = *Body[0];
  const auto &Scale = *Body[1];
  if (Add.getOpcode() != X86::LEA64_32r ||
      Scale.getOpcode() != X86::LEA64_32r || !Add.getOperand(4).isImm() ||
      !Scale.getOperand(4).isImm() || Add.getOperand(2).getImm() != 1 ||
      Add.getOperand(5).getReg() || Scale.getOperand(5).getReg() ||
      Scale.getOperand(1).getReg())
    return 0;
  const auto Tmp = Add.getOperand(0).getReg();
  const unsigned Dst = encodeGPR32(Tmp);
  if (Tmp == IV || Dst == 0xff || Dst == 4 ||
      (Index != encodeGPR32(IV) && Index != Dst) ||
      Scale.getOperand(0).getReg() != Tmp ||
      encodeGPR64(Scale.getOperand(3).getReg()) != Dst)
    return 0;
  unsigned Base = encodeGPR64(Add.getOperand(1).getReg());
  unsigned Other = encodeGPR64(Add.getOperand(3).getReg());
  if (Base == Index)
    std::swap(Base, Other);
  if (Other != Index || Base == Index || Base == encodeGPR32(IV) ||
      Base == 0xff || Base == 4)
    return 0;
  unsigned Mult = unsigned(Scale.getOperand(2).getImm());
  if (!isPowerOf2_32(Mult) || Mult > 8)
    return 0;
  const uint32_t Disp = uint32_t(Scale.getOperand(4).getImm()) +
                        uint32_t(Add.getOperand(4).getImm()) * Mult;
  // lea dst32, [base64 * Mult + Disp32] (no SIB base).
  if (Dst >= 8 || Base >= 8)
    Out.push_back(char(0x40 | ((Dst >> 3) << 2) | ((Base >> 3) << 1)));
  Out.push_back(char(0x8d));
  Out.push_back(char(((Dst & 7) << 3) | 4));
  Out.push_back(char((Log2_32(Mult) << 6) | ((Base & 7) << 3) | 5));
  Steps.push_back({unsigned(Out.size()), (uint32_t(1) << Shift) * Mult});
  appendU32LE(Out, Disp);
  return Index == encodeGPR32(IV) ? 2 : 4;
}

// Permit one small, fixed-trip, branch-free reduction in a function. A
// fallthrough preheader zeroes the induction register. The sole other
// predecessor is the loop itself. Never move or merge memory accesses.
static bool tryExpandCountedLoop(const CgBasicBlock &BB,
                                 SmallVectorImpl<char> &Bytes) {
  if (!BB.getNumber() || BB.pred_size() != 2 || BB.empty() ||
      BB.back().getOpcode() != X86::JCC_1 || BB.back().getNumOperands() < 2 ||
      !BB.back().getOperand(0).isMBB() || !BB.back().getOperand(1).isImm() ||
      BB.back().getOperand(0).getMBB() != &BB ||
      BB.back().getOperand(1).getImm() != X86::COND_B)
    return false;
  auto *MF = BB.getParent();
  auto *Pre = MF->getCgBasicBlock(BB.getNumber() - 1);
  if (Pre->succ_size() != 1 || !Pre->isSuccessor(&BB) || !BB.isSuccessor(&BB) ||
      Pre->empty() || Pre->back().getOpcode() != X86::XOR32rr)
    return false;
  unsigned N = 0;
  for (const auto &MI : *Pre)
    if (++N > 16 || MI.isTerminator())
      return false;
  const auto &Zero = Pre->back();
  const unsigned IV = Zero.getOperand(0).getReg();
  if (Zero.getOperand(1).getReg() != IV || Zero.getOperand(2).getReg() != IV ||
      encodeGPR32(IV) == 0xff || encodeGPR32(IV) == 4)
    return false;

  SmallVector<const CgInstruction *, 16> Ops;
  for (const auto &MI : BB) {
    if (Ops.size() == 16)
      return false;
    Ops.push_back(&MI);
  }
  if (Ops.size() < 8)
    return false;
  const auto &Inc = *Ops[Ops.size() - 3];
  const auto &Cmp = *Ops[Ops.size() - 2];
  if (Inc.getOpcode() != X86::LEA64_32r || Inc.getOperand(0).getReg() != IV ||
      encodeGPR64(Inc.getOperand(1).getReg()) != encodeGPR32(IV) ||
      Inc.getOperand(3).getReg() || !Inc.getOperand(4).isImm() ||
      Inc.getOperand(4).getImm() != 1 || Inc.getOperand(5).getReg() ||
      Cmp.getOpcode() != X86::CMP32ri8 || Cmp.getOperand(0).getReg() != IV ||
      !Cmp.getOperand(1).isImm())
    return false;
  const uint64_t Count = Cmp.getOperand(1).getImm();
  if (Count < 4 || Count > 16)
    return false;

  SmallVector<char, 64> Out;
  SmallVector<AddressStep, 4> Steps;
  const auto *TRI = &MF->getRegisterInfo();

  auto Body = ArrayRef<const CgInstruction *>(Ops).drop_back(3);
  unsigned Folded = 0;
  while (!Body.empty()) {
    if (unsigned Used = foldIterationAddress(Body, IV, Steps, Out)) {
      Folded += Used - 1;
      Body = Body.drop_front(Used);
      continue;
    }
    const auto &MI = *Body.front();
    Body = Body.drop_front();
    for (unsigned I = 0; I < MI.getNumOperands(); ++I) {
      auto &Op = MI.getOperand(I);
      if (Op.isReg() && Op.getReg() && TRI->regsOverlap(Op.getReg(), IV))
        return false;
    }
    switch (MI.getOpcode()) {
    case X86::MOV32rm:
    case X86::MOVZX32rm8:
    case X86::MOVZX32rm16:
      if (!tryFastEncodeInstruction(MI, Out))
        return false;
      break;
    case X86::ADD32rr:
    case X86::SUB32rr:
    case X86::XOR32rr:
    case X86::OR32rr:
    case X86::AND32rr:
      if (MI.getOperand(0).getReg() != MI.getOperand(1).getReg() ||
          !tryFastEncodeInstruction(MI, Out))
        return false;
      break;
    case X86::IMUL32rr: {
      const auto Dst = encodeGPR32(MI.getOperand(0).getReg());
      const auto Src = encodeGPR32(MI.getOperand(2).getReg());
      if (Dst == 0xff || Src == 0xff ||
          MI.getOperand(0).getReg() != MI.getOperand(1).getReg())
        return false;
      emitRR(Out, 0, 0x0f, 0xaf, Dst, Src, false);
      break;
    }
    default:
      return false;
    }
  }
  const unsigned BodySize = Out.size();
  if (Folded < 3)
    return false;
  // Restore both the final IV and the flags left by the exit comparison.
  const unsigned Reg = encodeGPR32(IV);
  if (Reg >= 8)
    Out.push_back(0x41);
  Out.push_back(char(0xb8 | (Reg & 7)));
  appendU32LE(Out, Count);
  if (!tryFastEncodeInstruction(Cmp, Out) ||
      (Count - 1) * BodySize + Out.size() > 512)
    return false;
  // Encode once, then advance each displacement modulo 2^32. The only
  // memory operations accepted above are non-PC-relative scalar loads.
  for (unsigned K = 0; K < Count; ++K) {
    Bytes.append(Out.begin(), Out.begin() + BodySize);
    for (const auto &Step : Steps) {
      char *P = Out.data() + Step.Offset;
      support::endian::write32le(P, support::endian::read32le(P) + Step.Stride);
    }
  }
  Bytes.append(Out.begin() + BodySize, Out.end());
  return true;
}

static bool tryFastEncodeInstruction(const CgInstruction &MI,
                                     llvm::SmallVectorImpl<char> &Out) {
  switch (MI.getOpcode()) {
  case X86::MOV32rm: {
    const uint8_t Dst = encodeGPR32(MI.getOperand(0).getReg());
    if (Dst == 0xff)
      return false;
    return emitMemOp(Out, MI, 1, 0, 0, 0x8b, Dst, false);
  }
  case X86::MOV64rm: {
    const uint8_t Dst = encodeGPR64(MI.getOperand(0).getReg());
    if (Dst == 0xff)
      return false;
    return emitMemOp(Out, MI, 1, 0, 0, 0x8b, Dst, true);
  }
  case X86::MOV32mr: {
    const auto &SrcOp = MI.getOperand(X86::AddrNumOperands);
    if (!SrcOp.isReg())
      return false;
    const uint8_t Src = encodeGPR32(SrcOp.getReg());
    if (Src == 0xff)
      return false;
    return emitMemOp(Out, MI, 0, 0, 0, 0x89, Src, false);
  }
  case X86::MOV64mr: {
    const auto &SrcOp = MI.getOperand(X86::AddrNumOperands);
    if (!SrcOp.isReg())
      return false;
    const uint8_t Src = encodeGPR64(SrcOp.getReg());
    if (Src == 0xff)
      return false;
    return emitMemOp(Out, MI, 0, 0, 0, 0x89, Src, true);
  }
  case X86::MOV8mr: {
    const auto &SrcOp = MI.getOperand(X86::AddrNumOperands);
    if (!SrcOp.isReg())
      return false;
    bool NeedRex = false;
    const uint8_t Src = encodeGPR8(SrcOp.getReg(), NeedRex);
    if (Src == 0xff)
      return false;
    return emitMemOp(Out, MI, 0, 0, 0, 0x88, Src, false, NeedRex);
  }
  case X86::MOV32rr: {
    const uint8_t Dst = encodeGPR32(MI.getOperand(0).getReg());
    const uint8_t Src = encodeGPR32(MI.getOperand(1).getReg());
    if (Dst == 0xff || Src == 0xff)
      return false;
    emitRR(Out, 0, 0, 0x89, Src, Dst, false);
    return true;
  }
  case X86::MOV64rr: {
    const uint8_t Dst = encodeGPR64(MI.getOperand(0).getReg());
    const uint8_t Src = encodeGPR64(MI.getOperand(1).getReg());
    if (Dst == 0xff || Src == 0xff)
      return false;
    emitRR(Out, 0, 0, 0x89, Src, Dst, true);
    return true;
  }
  case X86::LEA64_32r: {
    const uint8_t Dst = encodeGPR32(MI.getOperand(0).getReg());
    if (Dst == 0xff)
      return false;
    return emitMemOp(Out, MI, 1, 0, 0, 0x8d, Dst, false);
  }
  case X86::LEA64r: {
    const uint8_t Dst = encodeGPR64(MI.getOperand(0).getReg());
    if (Dst == 0xff)
      return false;
    return emitMemOp(Out, MI, 1, 0, 0, 0x8d, Dst, true);
  }
  case X86::MOV32ri: {
    if (!MI.getOperand(1).isImm())
      return false;
    const uint8_t Dst = encodeGPR32(MI.getOperand(0).getReg());
    if (Dst == 0xff)
      return false;
    if (Dst & 8)
      Out.push_back(char(0x41));
    Out.push_back(char(0xb8 | (Dst & 7)));
    appendU32LE(Out, uint32_t(MI.getOperand(1).getImm()));
    return true;
  }
  case X86::MOV64ri: {
    if (!MI.getOperand(1).isImm())
      return false;
    const uint8_t Dst = encodeGPR64(MI.getOperand(0).getReg());
    if (Dst == 0xff)
      return false;
    Out.push_back(char(0x48 | ((Dst & 8) ? 1 : 0)));
    Out.push_back(char(0xb8 | (Dst & 7)));
    appendU64LE(Out, uint64_t(MI.getOperand(1).getImm()));
    return true;
  }
  case X86::MOV64ri32: {
    if (!MI.getOperand(1).isImm())
      return false;
    const uint8_t Dst = encodeGPR64(MI.getOperand(0).getReg());
    if (Dst == 0xff)
      return false;
    emitRR(Out, 0, 0, 0xc7, 0, Dst, true);
    appendU32LE(Out, uint32_t(MI.getOperand(1).getImm()));
    return true;
  }
  case X86::TEST32rr:
  case X86::CMP32rr: {
    const uint8_t Op0 = encodeGPR32(MI.getOperand(0).getReg());
    const uint8_t Op1 = encodeGPR32(MI.getOperand(1).getReg());
    if (Op0 == 0xff || Op1 == 0xff)
      return false;
    emitRR(Out, 0, 0, MI.getOpcode() == X86::TEST32rr ? 0x85 : 0x39, Op1, Op0,
           false);
    return true;
  }
  case X86::TEST64rr:
  case X86::CMP64rr: {
    const uint8_t Op0 = encodeGPR64(MI.getOperand(0).getReg());
    const uint8_t Op1 = encodeGPR64(MI.getOperand(1).getReg());
    if (Op0 == 0xff || Op1 == 0xff)
      return false;
    emitRR(Out, 0, 0, MI.getOpcode() == X86::TEST64rr ? 0x85 : 0x39, Op1, Op0,
           true);
    return true;
  }
  case X86::ADD32rr:
  case X86::OR32rr:
  case X86::AND32rr:
  case X86::SUB32rr:
  case X86::XOR32rr: {
    const uint8_t Dst = encodeGPR32(MI.getOperand(0).getReg());
    const uint8_t Src2 = encodeGPR32(MI.getOperand(2).getReg());
    if (Dst == 0xff || Src2 == 0xff)
      return false;
    uint8_t Op;
    switch (MI.getOpcode()) {
    case X86::ADD32rr:
      Op = 0x01;
      break;
    case X86::OR32rr:
      Op = 0x09;
      break;
    case X86::AND32rr:
      Op = 0x21;
      break;
    case X86::SUB32rr:
      Op = 0x29;
      break;
    default:
      Op = 0x31;
      break;
    }
    emitRR(Out, 0, 0, Op, Src2, Dst, false);
    return true;
  }
  case X86::ADD64rr:
  case X86::OR64rr:
  case X86::AND64rr:
  case X86::SUB64rr:
  case X86::XOR64rr: {
    const uint8_t Dst = encodeGPR64(MI.getOperand(0).getReg());
    const uint8_t Src2 = encodeGPR64(MI.getOperand(2).getReg());
    if (Dst == 0xff || Src2 == 0xff)
      return false;
    uint8_t Op;
    switch (MI.getOpcode()) {
    case X86::ADD64rr:
      Op = 0x01;
      break;
    case X86::OR64rr:
      Op = 0x09;
      break;
    case X86::AND64rr:
      Op = 0x21;
      break;
    case X86::SUB64rr:
      Op = 0x29;
      break;
    default:
      Op = 0x31;
      break;
    }
    emitRR(Out, 0, 0, Op, Src2, Dst, true);
    return true;
  }
  case X86::CMP32ri8:
  case X86::CMP64ri8: {
    if (!MI.getOperand(1).isImm())
      return false;
    const bool Is64 = MI.getOpcode() == X86::CMP64ri8;
    const uint8_t Op0 = Is64 ? encodeGPR64(MI.getOperand(0).getReg())
                             : encodeGPR32(MI.getOperand(0).getReg());
    if (Op0 == 0xff)
      return false;
    emitRR(Out, 0, 0, 0x83, 7, Op0, Is64);
    Out.push_back(char(int8_t(MI.getOperand(1).getImm())));
    return true;
  }
  case X86::CMP32ri:
  case X86::CMP64ri32: {
    if (!MI.getOperand(1).isImm())
      return false;
    const bool Is64 = MI.getOpcode() == X86::CMP64ri32;
    const uint8_t Op0 = Is64 ? encodeGPR64(MI.getOperand(0).getReg())
                             : encodeGPR32(MI.getOperand(0).getReg());
    if (Op0 == 0xff)
      return false;
    if (Op0 == 0) {
      if (Is64)
        Out.push_back(char(0x48));
      Out.push_back(char(0x3d));
    } else {
      emitRR(Out, 0, 0, 0x81, 7, Op0, Is64);
    }
    appendU32LE(Out, uint32_t(MI.getOperand(1).getImm()));
    return true;
  }
  case X86::ADD32ri8:
  case X86::OR32ri8:
  case X86::AND32ri8:
  case X86::SUB32ri8:
  case X86::XOR32ri8:
  case X86::ADD64ri8:
  case X86::OR64ri8:
  case X86::AND64ri8:
  case X86::SUB64ri8:
  case X86::XOR64ri8: {
    if (!MI.getOperand(2).isImm())
      return false;
    const unsigned Opc = MI.getOpcode();
    const bool Is64 =
        (Opc == X86::ADD64ri8 || Opc == X86::OR64ri8 || Opc == X86::AND64ri8 ||
         Opc == X86::SUB64ri8 || Opc == X86::XOR64ri8);
    const uint8_t Dst = Is64 ? encodeGPR64(MI.getOperand(0).getReg())
                             : encodeGPR32(MI.getOperand(0).getReg());
    if (Dst == 0xff)
      return false;
    uint8_t Ext;
    switch (Opc) {
    case X86::ADD32ri8:
    case X86::ADD64ri8:
      Ext = 0;
      break;
    case X86::OR32ri8:
    case X86::OR64ri8:
      Ext = 1;
      break;
    case X86::AND32ri8:
    case X86::AND64ri8:
      Ext = 4;
      break;
    case X86::SUB32ri8:
    case X86::SUB64ri8:
      Ext = 5;
      break;
    default:
      Ext = 6;
      break;
    }
    emitRR(Out, 0, 0, 0x83, Ext, Dst, Is64);
    Out.push_back(char(int8_t(MI.getOperand(2).getImm())));
    return true;
  }
  case X86::ADD32ri:
  case X86::OR32ri:
  case X86::AND32ri:
  case X86::SUB32ri:
  case X86::XOR32ri:
  case X86::ADD64ri32:
  case X86::OR64ri32:
  case X86::AND64ri32:
  case X86::SUB64ri32:
  case X86::XOR64ri32: {
    if (!MI.getOperand(2).isImm())
      return false;
    const unsigned Opc = MI.getOpcode();
    const bool Is64 = (Opc == X86::ADD64ri32 || Opc == X86::OR64ri32 ||
                       Opc == X86::AND64ri32 || Opc == X86::SUB64ri32 ||
                       Opc == X86::XOR64ri32);
    const uint8_t Dst = Is64 ? encodeGPR64(MI.getOperand(0).getReg())
                             : encodeGPR32(MI.getOperand(0).getReg());
    if (Dst == 0xff)
      return false;
    uint8_t Ext;
    switch (Opc) {
    case X86::ADD32ri:
    case X86::ADD64ri32:
      Ext = 0;
      break;
    case X86::OR32ri:
    case X86::OR64ri32:
      Ext = 1;
      break;
    case X86::AND32ri:
    case X86::AND64ri32:
      Ext = 4;
      break;
    case X86::SUB32ri:
    case X86::SUB64ri32:
      Ext = 5;
      break;
    default:
      Ext = 6;
      break;
    }
    if (Dst == 0) {
      if (Is64)
        Out.push_back(char(0x48));
      Out.push_back(char((Ext << 3) | 0x05));
    } else {
      emitRR(Out, 0, 0, 0x81, Ext, Dst, Is64);
    }
    appendU32LE(Out, uint32_t(MI.getOperand(2).getImm()));
    return true;
  }
  case X86::SHL32ri:
  case X86::SHR32ri:
  case X86::SAR32ri:
  case X86::SHL64ri:
  case X86::SHR64ri:
  case X86::SAR64ri: {
    if (!MI.getOperand(2).isImm())
      return false;
    const unsigned Opc = MI.getOpcode();
    const bool Is64 =
        (Opc == X86::SHL64ri || Opc == X86::SHR64ri || Opc == X86::SAR64ri);
    const uint8_t Dst = Is64 ? encodeGPR64(MI.getOperand(0).getReg())
                             : encodeGPR32(MI.getOperand(0).getReg());
    if (Dst == 0xff)
      return false;
    uint8_t Ext = (Opc == X86::SHL32ri || Opc == X86::SHL64ri)
                      ? 4
                      : ((Opc == X86::SHR32ri || Opc == X86::SHR64ri) ? 5 : 7);
    emitRR(Out, 0, 0, 0xc1, Ext, Dst, Is64);
    Out.push_back(char(uint8_t(MI.getOperand(2).getImm())));
    return true;
  }
  case X86::PUSH64r: {
    const uint8_t Reg = encodeGPR64(MI.getOperand(0).getReg());
    if (Reg == 0xff)
      return false;
    if (Reg & 8)
      Out.push_back(char(0x41));
    Out.push_back(char(0x50 | (Reg & 7)));
    return true;
  }
  case X86::POP64r: {
    const uint8_t Reg = encodeGPR64(MI.getOperand(0).getReg());
    if (Reg == 0xff)
      return false;
    if (Reg & 8)
      Out.push_back(char(0x41));
    Out.push_back(char(0x58 | (Reg & 7)));
    return true;
  }
  case X86::RET64: {
    if (MI.getNumExplicitOperands() != 0)
      return false;
    Out.push_back(char(0xc3));
    return true;
  }
  case X86::CALL64r: {
    const uint8_t Reg = encodeGPR64(MI.getOperand(0).getReg());
    if (Reg == 0xff)
      return false;
    if (Reg & 8)
      Out.push_back(char(0x41));
    Out.push_back(char(0xff));
    Out.push_back(char(0xd0 | (Reg & 7)));
    return true;
  }
  case X86::MOVZX32rr8: {
    const uint8_t Dst = encodeGPR32(MI.getOperand(0).getReg());
    bool NeedRex = false;
    const uint8_t Src = encodeGPR8(MI.getOperand(1).getReg(), NeedRex);
    if (Dst == 0xff || Src == 0xff)
      return false;
    emitRR(Out, 0, 0x0f, 0xb6, Dst, Src, false, NeedRex);
    return true;
  }
  case X86::MOVZX32rm8: {
    const uint8_t Dst = encodeGPR32(MI.getOperand(0).getReg());
    if (Dst == 0xff)
      return false;
    return emitMemOp(Out, MI, 1, 0, 0x0f, 0xb6, Dst, false);
  }
  case X86::MOVZX32rr16: {
    const uint8_t Dst = encodeGPR32(MI.getOperand(0).getReg());
    const uint8_t Src = encodeGPR16(MI.getOperand(1).getReg());
    if (Dst == 0xff || Src == 0xff)
      return false;
    emitRR(Out, 0, 0x0f, 0xb7, Dst, Src, false);
    return true;
  }
  case X86::MOVZX32rm16: {
    const uint8_t Dst = encodeGPR32(MI.getOperand(0).getReg());
    if (Dst == 0xff)
      return false;
    return emitMemOp(Out, MI, 1, 0, 0x0f, 0xb7, Dst, false);
  }
  case X86::MOVSX64rr32: {
    const uint8_t Dst = encodeGPR64(MI.getOperand(0).getReg());
    const uint8_t Src = encodeGPR32(MI.getOperand(1).getReg());
    if (Dst == 0xff || Src == 0xff)
      return false;
    if (Dst == 0 && Src == 0) {
      Out.push_back(char(0x48));
      Out.push_back(char(0x98));
      return true;
    }
    emitRR(Out, 0, 0, 0x63, Dst, Src, true);
    return true;
  }
  case X86::SETCCr: {
    if (!MI.getOperand(1).isImm() || uint64_t(MI.getOperand(1).getImm()) >= 16)
      return false;
    bool NeedRex = false;
    const uint8_t Dst = encodeGPR8(MI.getOperand(0).getReg(), NeedRex);
    if (Dst == 0xff)
      return false;
    emitRR(Out, 0, 0x0f, uint8_t(0x90 | MI.getOperand(1).getImm()), 0, Dst,
           false, NeedRex);
    return true;
  }
  case X86::CMOV32rr:
  case X86::CMOV64rr: {
    if (!MI.getOperand(3).isImm() || uint64_t(MI.getOperand(3).getImm()) >= 16)
      return false;
    const bool Is64 = MI.getOpcode() == X86::CMOV64rr;
    const uint8_t Dst = Is64 ? encodeGPR64(MI.getOperand(0).getReg())
                             : encodeGPR32(MI.getOperand(0).getReg());
    const uint8_t Src = Is64 ? encodeGPR64(MI.getOperand(2).getReg())
                             : encodeGPR32(MI.getOperand(2).getReg());
    if (Dst == 0xff || Src == 0xff)
      return false;
    emitRR(Out, 0, 0x0f, uint8_t(0x40 | MI.getOperand(3).getImm()), Dst, Src,
           Is64);
    return true;
  }
  case X86::MOVSDrm:
  case X86::MOVSDrm_alt: {
    const uint8_t Dst = encodeXMM(MI.getOperand(0).getReg());
    if (Dst == 0xff)
      return false;
    return emitMemOp(Out, MI, 1, 0xf2, 0x0f, 0x10, Dst, false);
  }
  case X86::MOVSDmr: {
    const auto &SrcOp = MI.getOperand(X86::AddrNumOperands);
    if (!SrcOp.isReg())
      return false;
    const uint8_t Src = encodeXMM(SrcOp.getReg());
    if (Src == 0xff)
      return false;
    return emitMemOp(Out, MI, 0, 0xf2, 0x0f, 0x11, Src, false);
  }
  case X86::MOVSSrm:
  case X86::MOVSSrm_alt: {
    const uint8_t Dst = encodeXMM(MI.getOperand(0).getReg());
    if (Dst == 0xff)
      return false;
    return emitMemOp(Out, MI, 1, 0xf3, 0x0f, 0x10, Dst, false);
  }
  case X86::MOVSSmr: {
    const auto &SrcOp = MI.getOperand(X86::AddrNumOperands);
    if (!SrcOp.isReg())
      return false;
    const uint8_t Src = encodeXMM(SrcOp.getReg());
    if (Src == 0xff)
      return false;
    return emitMemOp(Out, MI, 0, 0xf3, 0x0f, 0x11, Src, false);
  }
  default:
    return false;
  }
}

// A small switch lowered to a sequence of equality tests can have a known
// destination on a loop edge. Keep the exit check and every operation before
// the switch, in order. Only specialize direct text, never the shared CFG.
struct LoopDispatch {
  const CgBasicBlock *Header = nullptr;
  struct Arm {
    const CgBasicBlock *Test;
    const CgBasicBlock *Body;
    uint32_t Value;
  };
  SmallVector<Arm, 4> Arms;
  SmallVector<char, 32> Prefix;
  uint32_t ExitOffset = 0;
  unsigned State = 0;
  unsigned Copies = 0;

  static const CgBasicBlock *next(const CgBasicBlock &BB) {
    auto *MF = BB.getParent();
    unsigned N = BB.getNumber() + 1;
    return N < MF->size() ? MF->getCgBasicBlock(N) : nullptr;
  }

  static bool isCmp(const CgInstruction &MI) {
    return MI.getOpcode() == X86::CMP32ri || MI.getOpcode() == X86::CMP32ri8;
  }

  static bool isPair(const CgBasicBlock &BB) {
    return !BB.empty() && std::next(BB.begin()) != BB.end() &&
           std::next(BB.begin(), 2) == BB.end();
  }

  bool match(const CgBasicBlock &H) {
    if (!isPair(H) || !isCmp(H.front()) || H.back().getOpcode() != X86::JCC_1 ||
        !tryFastEncodeInstruction(H.front(), Prefix))
      return false;
    ExitOffset = Prefix.size();
    Prefix.push_back(char(0x70 | H.back().getOperand(1).getImm()));
    Prefix.push_back(0);

    const auto *First = next(H);
    if (!First || First->empty() || First->back().getOpcode() != X86::JCC_1)
      return false;
    auto It = First->begin();
    for (; It != First->end() && !isCmp(*It); ++It) {
      // Only position-independent, non-branching memory/address operations
      // accepted by the direct encoder. No calls, relocations or trap stubs.
      switch (It->getOpcode()) {
      case X86::LEA64_32r:
      case X86::LEA64r:
      case X86::MOVZX32rm8:
      case X86::MOVZX32rm16:
      case X86::MOV32rm:
      case X86::MOV64rm:
        if (!tryFastEncodeInstruction(*It, Prefix) || Prefix.size() > 32)
          return false;
        break;
      default:
        return false;
      }
    }
    if (It == First->end() || std::next(It) != std::prev(First->end()))
      return false;
    State = It->getOperand(0).getReg();
    for (auto I = First->begin(); I != It; ++I)
      if (I->modifiesRegister(State, &H.getParent()->getRegisterInfo()))
        return false;

    for (auto *BB = First; BB && Arms.size() < 4; BB = next(*BB)) {
      if (BB != First && !isPair(*BB))
        break;
      const auto &Cmp = BB == First ? *It : BB->front();
      const auto &Br = BB->back();
      if (!isCmp(Cmp) || Cmp.getOperand(0).getReg() != State ||
          !Cmp.getOperand(1).isImm() || Br.getOpcode() != X86::JCC_1 ||
          Br.getNumOperands() < 2 || !Br.getOperand(0).isMBB() ||
          !Br.getOperand(1).isImm() || Br.getOperand(1).getImm() != X86::COND_E)
        break;
      const auto Imm = Cmp.getOperand(1).getImm();
      if ((Cmp.getOpcode() == X86::CMP32ri8 && !llvm::isInt<8>(Imm)) ||
          llvm::any_of(Arms,
                       [&](const Arm &A) { return A.Value == uint32_t(Imm); }))
        return false;
      Arms.push_back({BB, Br.getOperand(0).getMBB(), uint32_t(Imm)});
    }
    return Arms.size() >= 3;
  }

  // Walk a bounded unique-predecessor path. A full-width assignment or
  // taking an equality edge proves the value. Stop at merges and alias defs.
  const CgBasicBlock *knownBody(const CgBasicBlock *BB) const {
    const auto *TRI = &BB->getParent()->getRegisterInfo();
    unsigned Budget = 16;
    for (unsigned Depth = 0; Depth < 3; ++Depth) {
      for (const auto &MI : llvm::reverse(*BB)) {
        if (!Budget-- || MI.isCall())
          return nullptr;
        if (!MI.modifiesRegister(State, TRI))
          continue;
        // In predecessors an earlier branch could skip the assignment.
        if (Depth == 0 && MI.getOpcode() == X86::MOV32ri &&
            MI.getOperand(0).getReg() == State && MI.getOperand(1).isImm())
          for (const auto &A : Arms)
            if (A.Value == uint32_t(MI.getOperand(1).getImm()))
              return A.Body;
        return nullptr;
      }
      if (BB->getNumber() == 0 || BB->pred_size() != 1)
        return nullptr;
      const auto *Pred = *BB->pred_begin();
      for (const auto &A : Arms)
        if (A.Body == BB && A.Test == Pred && next(*Pred) != BB)
          return BB;
      if (Pred->getNumber() >= BB->getNumber() || Pred->succ_size() > 2)
        return nullptr;
      BB = Pred;
    }
    return nullptr;
  }

  template <typename Validate>
  const CgBasicBlock *specialize(const CgBasicBlock &From,
                                 const CgBasicBlock *Target,
                                 const Validate &ValidBlock) {
    if (Copies >= 8 || (Header && Arms.empty()) ||
        Target->getNumber() <= From.getNumber())
      return nullptr;
    // Look through empty fallthroughs and unconditional jumps only.
    for (unsigned I = 0; Target && I < 4; ++I) {
      // Further hops can point at blocks the emitter has not visited yet.
      if (!ValidBlock(Target))
        return nullptr;
      if (auto *H = dispatchHeader(From, *Target)) {
        // Only reuse a guard already validated by the main emission loop.
        if (!ValidBlock(H) || H->getNumber() >= From.getNumber())
          return nullptr;
        if (!Header) {
          Header = H;
          if (!match(*H))
            Arms.clear();
        }
        if (Header != H || Arms.empty())
          return nullptr;
        const auto *Body = knownBody(&From);
        // The skipped comparisons only define flags. Require a fresh
        // flags definition before any instruction can consume them.
        if (!ValidBlock(Body) || Body->empty() || !isCmp(Body->front()))
          return nullptr;
        ++Copies;
        return Body;
      }
      if (Target->empty())
        Target = next(*Target);
      else if (llvm::hasSingleElement(*Target) &&
               Target->front().getOpcode() == X86::JMP_1 &&
               Target->front().getNumOperands() == 1 &&
               Target->front().getOperand(0).isMBB())
        Target = Target->front().getOperand(0).getMBB();
      else
        break;
    }
    return nullptr;
  }
};
#ifndef ZEN_ENABLE_DWASM
// Look for a nearby reversal after an optional empty-list test and
// initialization of the previous pointer. Require a private fallthrough
// entry so the search latch cannot run the countdown a second time.
static bool planCheckpoint(const CgBasicBlock &Header,
                           const CgBasicBlock &Latch, const CgBasicBlock *Hit,
                           unsigned Base, WalkCheckpoint &Plan) {
  if (!Header.getNumber() || Header.pred_size() != 2 ||
      Latch.pred_size() != 1 || Header.getAlignmentBytes() ||
      !Header.isSuccessor(&Latch))
    return false;
  const auto *Prev =
      Header.getParent()->getCgBasicBlock(Header.getNumber() - 1);
  if (!Prev->isSuccessor(&Header) || !Latch.isSuccessor(&Header) ||
      Prev->empty() || Prev->back().isTerminator() || Prev->succ_size() != 1)
    return false;
  auto *Init = Hit;
  if (!Hit->empty() && Hit->front().getOpcode() == X86::TEST32rr &&
      Hit->back().getOpcode() == X86::JCC_1 &&
      Hit->back().getOperand(0).isMBB() && Hit->back().getOperand(1).isImm() &&
      Hit->back().getOperand(1).getImm() == X86::COND_NE)
    Init = Hit->back().getOperand(0).getMBB();
  if (!Init || !llvm::hasSingleElement(*Init) ||
      Init->front().getOpcode() != X86::XOR32rr)
    return false;
  auto *Rev = LoopDispatch::next(*Init);
  if (!Rev || Rev->getNumber() <= Header.getNumber() ||
      (Plan.Reverse && Plan.Reverse != Rev) || Rev->empty() ||
      Rev->front().getOpcode() != X86::MOV32rr ||
      Rev->back().getOpcode() != X86::JCC_1 ||
      !Rev->back().getOperand(0).isMBB() ||
      Rev->back().getOperand(0).getMBB() != Rev)
    return false;
  auto It = std::next(Rev->begin());
  const bool Extra = It->getOpcode() == X86::MOV32rr;
  if (Extra)
    ++It;
  if (It->getOpcode() != X86::MOV32rm || It->getOperand(1).getReg() != Base)
    return false;

  // Confirm the complete reversal before adding a prefix to the search.
  SmallVector<char, 96> Check;
  if (!tryRotateLinks(*Rev, WalkCheckpoint{}, Check))
    return false;

  unsigned Hint = 16, Spare = 16;
  for (unsigned Reg : {X86::R11, X86::R8, X86::R9, X86::R10}) {
    if (!WalkCheckpoint::available(Header, Reg) ||
        !WalkCheckpoint::available(*Rev, Reg))
      continue;
    const unsigned Id = encodeGPR64(Reg);
    if (Hint == 16)
      Hint = Id;
    else
      Spare = Id;
    if (Extra || Spare != 16)
      break;
  }
  if (Hint == 16 || (!Extra && Spare == 16) ||
      (Plan.Reverse && (Hint != Plan.Hint || Spare != Plan.Spare)))
    return false;
  Plan.Reverse = Rev;
  Plan.Hint = Hint;
  Plan.Spare = Spare;
  Plan.Searches.push_back(&Header);
  return true;
}

// Pair short searches with a dependent key and a pointer-chasing latch.
// Duplicate the original header and latch before the regular header. Both
// exits are kept, so no load moves ahead of a check or a possible trap.
template <typename Validate>
static bool tryPairPointerWalk(const CgBasicBlock &BB, WalkCheckpoint &Plan,
                               uint32_t &HeaderOffset,
                               const Validate &ValidBlock,
                               SmallVectorImpl<char> &Bytes,
                               SmallVectorImpl<TextFixup> &Fixups) {
  if (BB.empty() || BB.front().getOpcode() != X86::MOV32rm ||
      BB.back().getOpcode() != X86::JCC_1)
    return false;
  const auto *Latch = LoopDispatch::next(BB);
  if (!ValidBlock(Latch) || Latch->empty() ||
      Latch->front().getOpcode() != X86::MOV32rm)
    return false;
  auto H = BB.begin();
  const auto &Key = *H++;
  if (H == BB.end() ||
      (H->getOpcode() != X86::MOVZX32rm8 &&
       H->getOpcode() != X86::MOVZX32rm16 && H->getOpcode() != X86::MOV32rm))
    return false;
  const auto &Value = *H++;
  if (H == BB.end() || H->getOpcode() != X86::CMP32rr)
    return false;
  const auto &Cmp = *H++;
  if (H != std::prev(BB.end()))
    return false;
  const auto &Hit = *H;
  auto L = Latch->begin();
  const auto &Link = *L++;
  if (L == Latch->end() || L->getOpcode() != X86::TEST32rr)
    return false;
  const auto &Test = *L++;
  if (L == Latch->end() || L->getOpcode() != X86::JCC_1)
    return false;
  const auto &Again = *L++;
  if (Hit.getNumOperands() < 2 || Again.getNumOperands() < 2 ||
      !Hit.getOperand(0).isMBB() || !Hit.getOperand(1).isImm() ||
      Hit.getOperand(1).getImm() != X86::COND_E ||
      !Again.getOperand(0).isMBB() || Again.getOperand(0).getMBB() != &BB ||
      !Again.getOperand(1).isImm() ||
      Again.getOperand(1).getImm() != X86::COND_NE)
    return false;
  const CgBasicBlock *Miss = LoopDispatch::next(*Latch);
  if (L != Latch->end()) {
    if (std::next(L) != Latch->end() || L->getOpcode() != X86::JMP_1 ||
        L->getNumOperands() != 1 || !L->getOperand(0).isMBB())
      return false;
    Miss = L->getOperand(0).getMBB();
  }
  auto *Match = Hit.getOperand(0).getMBB();
  if (!ValidBlock(Match) || !ValidBlock(Miss))
    return false;
  // Validate address operands with the direct encoder before reading them.
  SmallVector<char, 32> Out;
  if (!tryFastEncodeInstruction(Key, Out) ||
      !tryFastEncodeInstruction(Value, Out) ||
      !tryFastEncodeInstruction(Cmp, Out))
    return false;
  auto Off = Out.size();
  Out.push_back(0x74);
  Out.push_back(0);
  if (!tryFastEncodeInstruction(Link, Out) ||
      !tryFastEncodeInstruction(Test, Out) ||
      Out.size() > WalkCheckpoint::MaxLaneBytes)
    return false;
  const auto Cursor = encodeGPR64(Link.getOperand(3).getReg());
  if (Cursor >= 16 || Cursor != encodeGPR32(Link.getOperand(0).getReg()) ||
      Cursor != encodeGPR64(Key.getOperand(3).getReg()) ||
      Key.getOperand(1).getReg() != Link.getOperand(1).getReg() ||
      encodeGPR32(Key.getOperand(0).getReg()) !=
          encodeGPR64(Value.getOperand(3).getReg()) ||
      Value.getOperand(0).getReg() != Cmp.getOperand(0).getReg() ||
      Test.getOperand(0).getReg() != Link.getOperand(0).getReg() ||
      Test.getOperand(1).getReg() != Link.getOperand(0).getReg())
    return false;
  auto Emit = [&](bool Wide) {
    Fixups.push_back({uint32_t(Bytes.size() + Off), Match->getNumber(),
                      FixupKind::CondJump, Wide});
    Bytes.append(Out.begin(), Out.end());
    Fixups.push_back(
        {uint32_t(Bytes.size()), Miss->getNumber(), FixupKind::CondJump, Wide});
    Bytes.push_back(0x74);
    Bytes.push_back(0);
  };
  if (Link.getOperand(2).getImm() == 1 && !Link.getOperand(4).getImm() &&
      planCheckpoint(BB, *Latch, Match, Link.getOperand(1).getReg(), Plan)) {
    // Keep the early cursor in the upper half of the same scratch
    // register while counting groups in the low byte. Completing the
    // prefix replaces both with the latest zero-extended cursor.
    const auto Hint = Plan.Hint;
    WalkCheckpoint::init(Bytes, Hint, 1);
    Emit(false);
    const auto Start = Bytes.size();
    const auto FirstFixup = Fixups.size();
    // Force both exits per lane wide. The local countdown displacement
    // must include their growth even if the outer layout later changes.
    for (unsigned I = 0; I < WalkCheckpoint::Group; ++I)
      Emit(true);
    emitRR(Bytes, 0, 0, 0xfe, 1, Hint, false);
    unsigned Growth = 0;
    for (auto I = FirstFixup; I < Fixups.size(); ++I)
      Growth += Fixups[I].growth();
    auto Backedge = [&](unsigned Width) {
      return -int(Bytes.size() - Start + Growth + Width);
    };
    Bytes.push_back(char(0x75));
    ZEN_ASSERT(llvm::isInt<8>(Backedge(1)));
    Bytes.push_back(char(Backedge(1)));
    // After four non-null hops the countdown is zero. On the second
    // visit the saved non-null cursor makes the full register nonzero.
    emitRR(Bytes, 0, 0, 0x85, Hint, Hint, true);
    Bytes.push_back(0x75);
    const auto Done = Bytes.size();
    Bytes.push_back(0);
    emitRR(Bytes, 0, 0, 0x89, Cursor, Hint, false);
    emitRR(Bytes, 0, 0, 0xc1, 4, Hint, true);
    Bytes.push_back(32);
    emitRR(Bytes, 0, 0, 0xc6, 0, Hint, false);
    Bytes.push_back(WalkCheckpoint::Rounds);
    if (llvm::isInt<8>(Backedge(2))) {
      Bytes.push_back(char(0xeb));
      Bytes.push_back(char(Backedge(1)));
    } else {
      Bytes.push_back(char(0xe9));
      appendU32LE(Bytes, uint32_t(Backedge(4)));
    }
    Bytes[Done] = char(Bytes.size() - Done - 1);
    emitRR(Bytes, 0, 0, 0x89, Cursor, Hint, false);
    // Only fallthrough enters the countdown. Branches still enter the
    // recurring search, so a long walk pays the extra cost just once.
    HeaderOffset = Bytes.size();
  }
  Emit(false);
  return true;
}

// This direct text backend runs in the current process. LLVM checks both
// CPU support and OS-enabled vector state. Never rely on build-host flags.
static bool supportsWideLookup() {
  static const bool Available = [] {
    llvm::StringMap<bool> Features;
    return llvm::sys::getHostCPUFeatures(Features) && Features.lookup("avx") &&
           Features.lookup("avx2");
  }();
  return Available;
}

#include "compiler/target/x86/x86_walk_version.inc"
#endif

// An assignment on one incoming edge can determine the next case even
// when a shared latch contains loads and early exits. Keep the original
// blocks for all other entries. Stage the copy until the whole path matches.
struct GuardedDispatch {
  SmallVector<char, 64> Code;
  SmallVector<TextFixup, 2> Exits;
  unsigned State = 0;
  uint32_t Value = 0;

  const CgBasicBlock *Selected = nullptr;

  // An arm that immediately defines fresh flags does not need the state
  // comparison. Invert the header guard to reach the arm on one branch.
  static bool overwritesFlags(const CgBasicBlock &Body) {
    unsigned Budget = 6;
    for (const auto &MI : Body) {
      if (!Budget--)
        break;
      if (LoopDispatch::isCmp(MI))
        return true;
      switch (MI.getOpcode()) {
      case X86::MOV32ri:
      case X86::MOV32rr:
      case X86::LEA64_32r:
      case X86::AND32ri:
        break;
      default:
        return false;
      }
    }
    return false;
  }

  void appendTo(SmallVectorImpl<char> &Bytes,
                SmallVectorImpl<TextFixup> &Fixups) const {
    for (auto F : Exits) {
      F.Offset += Bytes.size();
      Fixups.push_back(F);
    }
    Bytes.append(Code.begin(), Code.end());
  }

#ifndef ZEN_ENABLE_DWASM
  // A private transition can own assignments that the recurring path
  // immediately overwrites. Match only a short, register-only prefix, so
  // neither flags, memory, trap order nor existing fixups can change.
  void sinkSideMoves(const CgBasicBlock &From, const CgBasicBlock &Next,
                     SmallVectorImpl<char> &Bytes, uint32_t Start) {
    const auto *TRI = &From.getParent()->getRegisterInfo();
    auto Killed = [&](unsigned Reg) {
      unsigned Budget = 4;
      for (const auto &MI : Next) {
        if (!Budget-- ||
            (MI.getOpcode() != X86::MOV32ri && MI.getOpcode() != X86::MOV32rr &&
             MI.getOpcode() != X86::LEA64_32r))
          return false;
        // A 32-bit write also kills the high half. Check address inputs
        // for aliases first, including a read of the full register.
        if (MI.readsRegister(Reg, TRI))
          return false;
        if (MI.getOperand(0).getReg() == Reg)
          return true;
      }
      return false;
    };
    SmallVector<char, 16> Prefix;
    auto End = From.begin();
    for (unsigned N = 0;
         N < 4 && End != From.end() &&
         (End->getOpcode() == X86::MOV32ri || End->getOpcode() == X86::MOV32rr);
         ++N, ++End) {
      const auto Dst = End->getOperand(0).getReg();
      if (Dst == X86::ESP || !Killed(Dst))
        break;
      if (!tryFastEncodeInstruction(*End, Prefix))
        return;
    }
    if (End == From.end() || Prefix.empty() ||
        Start + Prefix.size() > Bytes.size() ||
        !std::equal(Prefix.begin(), Prefix.end(), Bytes.begin() + Start))
      return;

    // Only cross independent instructions. Keep the order of moves in
    // the prefix, which can depend on one another.
    unsigned Budget = 6;
    for (auto I = End; &*I != &From.back(); ++I) {
      if (!Budget-- ||
          (!LoopDispatch::isCmp(*I) && I->getOpcode() != X86::MOV32rr &&
           I->getOpcode() != X86::AND32ri))
        return;
      for (auto M = From.begin(); M != End; ++M) {
        const auto Reg = M->getOperand(0).getReg();
        if (I->readsRegister(Reg, TRI) || I->modifiesRegister(Reg, TRI) ||
            (M->getOperand(1).isReg() &&
             I->modifiesRegister(M->getOperand(1).getReg(), TRI)))
          return;
      }
    }
    Bytes.erase(Bytes.begin() + Start, Bytes.begin() + Start + Prefix.size());
    Code.insert(Code.begin(), Prefix.begin(), Prefix.end());
    for (auto &F : Exits)
      F.Offset += Prefix.size();
  }
#endif

  bool findAssignment(const CgBasicBlock &BB) {
    auto *TRI = &BB.getParent()->getRegisterInfo();
    unsigned Budget = 8;
    for (const auto &MI : llvm::reverse(BB)) {
      if (!Budget-- || MI.isCall())
        return false;
      if (MI.getOpcode() != X86::MOV32ri || !MI.getOperand(1).isImm())
        continue;
      State = MI.getOperand(0).getReg();
      Value = uint32_t(MI.getOperand(1).getImm());
      for (auto I = std::next(MI.getIterator()); I != BB.end(); ++I)
        if (I->modifiesRegister(State, TRI))
          return false;
      return true;
    }
    return false;
  }

  static bool isBranch(const CgInstruction &MI) {
    return MI.getOpcode() == X86::JCC_1 && MI.getOperand(0).isMBB() &&
           MI.getOperand(0).getMBB() && MI.getOperand(1).isImm() &&
           uint64_t(MI.getOperand(1).getImm()) < 16;
  }

  bool isStateTest(const CgInstruction &MI) const {
    return LoopDispatch::isCmp(MI) && MI.getOperand(0).getReg() == State &&
           MI.getOperand(1).isImm() &&
           (MI.getOpcode() != X86::CMP32ri8 ||
            llvm::isInt<8>(MI.getOperand(1).getImm()));
  }

  void copyExit(const CgInstruction &Br) {
    Exits.push_back({uint32_t(Code.size()),
                     Br.getOperand(0).getMBB()->getNumber(),
                     FixupKind::CondJump});
    Code.push_back(char(0x70 | Br.getOperand(1).getImm()));
    Code.push_back(0);
  }

  const CgBasicBlock *match(const CgBasicBlock &From, const CgBasicBlock *BB) {
    if (!findAssignment(From))
      return nullptr;
    auto *TRI = &From.getParent()->getRegisterInfo();
    unsigned Budget = 12;
    // Follow fallthrough only, up to a known taken loop backedge.
    for (unsigned N = 0; BB && N < 4; ++N, BB = LoopDispatch::next(*BB)) {
      for (auto I = BB->begin(); I != BB->end(); ++I) {
        if (!Budget-- || I->modifiesRegister(State, TRI))
          return nullptr;
        if (isStateTest(*I) && std::next(I) != BB->end()) {
          const auto &Br = *std::next(I);
          if (!isBranch(Br) || Br.getOperand(1).getImm() != X86::COND_NE ||
              uint32_t(I->getOperand(1).getImm()) == Value ||
              Br.getOperand(0).getMBB()->getNumber() >= From.getNumber())
            return nullptr;
          return dispatch(*Br.getOperand(0).getMBB());
        }
        if (isBranch(*I) && &*I == &BB->back() && Exits.empty()) {
          copyExit(*I);
          continue;
        }
        // Only position-independent instructions with no control transfer.
        switch (I->getOpcode()) {
        case X86::MOV32rr:
        case X86::MOV32mr:
        case X86::MOV32rm:
        case X86::LEA64_32r:
        case X86::MOVZX32rm8:
        case X86::MOVZX32rm16:
        case X86::TEST32rr:
        case X86::CMP32ri:
        case X86::CMP32ri8:
          if (!tryFastEncodeInstruction(*I, Code) || Code.size() > 40)
            return nullptr;
          break;
        default:
          return nullptr;
        }
      }
    }
    return nullptr;
  }

  const CgBasicBlock *dispatch(const CgBasicBlock &H) {
    // The header comparison replaces the flags from the backedge.
    if (!LoopDispatch::isPair(H) || !LoopDispatch::isCmp(H.front()) ||
        !isBranch(H.back()) || !tryFastEncodeInstruction(H.front(), Code))
      return nullptr;
    copyExit(H.back());
    auto *BB = LoopDispatch::next(H);
    for (unsigned N = 0; BB && N < 8; ++N, BB = LoopDispatch::next(*BB)) {
      if (!LoopDispatch::isPair(*BB) || !isStateTest(BB->front()) ||
          !isBranch(BB->back()) ||
          BB->back().getOperand(1).getImm() != X86::COND_E)
        return nullptr;
      if (uint32_t(BB->front().getOperand(1).getImm()) == Value) {
        if (N < 2)
          return nullptr;
        Selected = BB->back().getOperand(0).getMBB();
        if (overwritesFlags(*Selected)) {
          auto &Guard = Exits.back();
          Code[Guard.Offset] ^= 1;
          Guard.Target = Selected->getNumber();
          return H.back().getOperand(0).getMBB();
        }
        // The original comparison may feed a flag consumer in the arm.
        return tryFastEncodeInstruction(BB->front(), Code) ? Selected : nullptr;
      }
    }
    return nullptr;
  }
};

#ifndef ZEN_ENABLE_DWASM
// An unsigned byte comparison agrees with the masked i32 comparison on
// CF and ZF, but not necessarily on SF and OF. Walk both successor paths
// through short straight-line regions to a fresh flag definition or return.
template <typename Valid>
static bool discardsCompareFlags(const CgBasicBlock *BB, Valid ValidBlock) {
  unsigned Budget = 16;
  for (unsigned N = 0; N < 4 && ValidBlock(BB); ++N) {
    const auto *Next = LoopDispatch::next(*BB);
    for (const auto &MI : *BB) {
      if (!Budget--)
        return false;
      switch (MI.getOpcode()) {
      case X86::TEST32rr:
      case X86::CMP32ri:
      case X86::CMP32ri8:
      case X86::RET64:
        return true;
      case X86::JMP_1:
        if (&MI != &BB->back() || !MI.getOperand(0).isMBB())
          return false;
        Next = MI.getOperand(0).getMBB();
        break;
      case X86::AND32ri:
      case X86::MOV32ri:
      case X86::MOV32rr:
      case X86::MOV32rm:
      case X86::MOV32mr:
      case X86::LEA64_32r:
      case X86::MOVZX32rm8:
      case X86::POP64r:
        break;
      default:
        return false;
      }
    }
    BB = Next;
  }
  return false;
}

// Keep a standalone dispatch test and its branch compact. TEST r,r has
// the same condition codes as CMP r,0 except AF, which no Jcc reads.
// Require the flags to die on both edges and leave aligned pairs alone.
template <typename Valid>
static bool tryZeroGuard(const CgBasicBlock &BB, SmallVectorImpl<char> &Bytes,
                         Valid ValidBlock) {
  if (!LoopDispatch::isPair(BB) || !GuardedDispatch::isBranch(BB.back()) ||
      BB.front().getOpcode() != X86::CMP32ri8 ||
      !BB.front().getOperand(1).isImm() || BB.front().getOperand(1).getImm())
    return false;
  const auto Reg = encodeGPR32(BB.front().getOperand(0).getReg());
  if (Reg >= 16 ||
      !discardsCompareFlags(BB.back().getOperand(0).getMBB(), ValidBlock) ||
      !discardsCompareFlags(LoopDispatch::next(BB), ValidBlock))
    return false;
  emitRR(Bytes, 0, 0, 0x85, Reg, Reg, false);
  return true;
}

template <typename Valid>
static const CgInstruction *tryByteGuard(CgBasicBlock &BB, CgInstruction &Mask,
                                         SmallVectorImpl<char> &Bytes,
                                         Valid ValidBlock) {
  if (!Mask.getOperand(2).isImm() || Mask.getOperand(2).getImm() != 255 ||
      Mask.getOperand(0).getReg() != Mask.getOperand(1).getReg() ||
      !GuardedDispatch::isBranch(BB.back()))
    return nullptr;
  const auto Cmp = std::next(Mask.getIterator());
  if (Cmp == BB.end() || Cmp->getOpcode() != X86::CMP32ri ||
      &*std::next(Cmp) != &BB.back() || !Cmp->getOperand(1).isImm() ||
      !llvm::isUInt<8>(Cmp->getOperand(1).getImm()) ||
      Cmp->getOperand(0).getReg() != Mask.getOperand(0).getReg())
    return nullptr;
  const auto &Br = BB.back();
  switch (Br.getOperand(1).getImm()) {
  case X86::COND_E:
  case X86::COND_NE:
  case X86::COND_B:
  case X86::COND_BE:
  case X86::COND_A:
  case X86::COND_AE:
    break;
  default:
    return nullptr;
  }
  const uint8_t Reg = encodeGPR32(Mask.getOperand(0).getReg());
  if (Reg >= 16 || Reg == 4 ||
      !discardsCompareFlags(Br.getOperand(0).getMBB(), ValidBlock) ||
      !discardsCompareFlags(LoopDispatch::next(BB), ValidBlock))
    return nullptr;
  // Retain the zero-extended result even if it is live on either edge.
  // REX selects the low bytes instead of AH..BH for encodings 4..7.
  emitRR(Bytes, 0, 0x0f, 0xb6, Reg, Reg, false, Reg >= 4);
  emitRR(Bytes, 0, 0, 0x80, 7, Reg, false, Reg >= 4);
  Bytes.push_back(char(Cmp->getOperand(1).getImm()));
  return &*Cmp;
}
#endif

} // namespace

#ifndef ZEN_ENABLE_DWASM
bool WalkRegion::generate(llvm::SmallVectorImpl<char> &Bytes,
                          uint8_t *Hint) const {
  WalkVersion W;
  W.First = 1;
  W.Last = ExitBlock - 1;
  WalkVersion::LookupAccess Access;
  Access.Address = Address;
  Access.AddressShift = AddressShift;
  Access.PatchKey = PatchKey;
  Access.LinkIndex = LinkIndex;
  Access.PatchBeforeLink = PatchBeforeLink;
  Read.appendTo(Access.Read);
  Compare.appendTo(Access.Compare);
  Advance.appendTo(Access.Advance);
  if (!W.emitLookup(
          nullptr, Join, Trips, Cursor, Value, Key, {}, Access, nullptr,
          [](auto &, auto &) { return false; }, this, Hint))
    return false;
  Bytes.append(W.Code.begin(), W.Code.end());
  return true;
}
#endif

bool X86MCLowering::tryEmitDirectText(uint32_t NumFunctions,
                                      [[maybe_unused]] WalkMemory Memory) {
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

  if (TM.Options.MCOptions.MCRelaxAll)
    return false;
  auto &Encoder = *DirectEncoder;
  const auto &JumpTables = MF->getJumpTables();
  const uint32_t Self = MF->getFunction().getFuncIdx();
  SmallVector<uint32_t, 64> BlockOffsets;
  BlockOffsets.reserve(MF->size());
  SmallVector<uint32_t, 64> BlockAlignBytes;
  BlockAlignBytes.reserve(MF->size());
  SmallVector<uint8_t, 64> BlockMaxPads;
  BlockMaxPads.reserve(MF->size());
  SmallVector<BackedgeBoundaryAlign, 8> Backedges;
  LoopDispatch Dispatch;
  struct SideTrace {
    GuardedDispatch Trace;
    uint32_t Destination;
  };
  SmallVector<SideTrace, 0> Outlined;
  bool HasLayoutPadding = false;
  SmallVector<TextFixup, 32> Fixups;
  SmallVector<MCFixup, 2> InstrFixups;
#ifndef ZEN_ENABLE_DWASM
  unsigned WalkBudget = Memory.InitialPages && JumpTables.empty() ? 3 : 0;
  WalkCheckpoint Plan;
  unsigned WalkPairs = 0, Rotations = 0, AddressLoops = 0;
#endif
  bool Expanded = false;
  constexpr unsigned TableDisplacement = 1 + X86::AddrDisp;
  auto ValidBlock = [&](const CgBasicBlock *BB) {
    return BB && BB->getNumber() < MF->size() &&
           MF->getCgBasicBlock(BB->getNumber()) == BB;
  };

  for (auto *BB : *MF) {
    if (BB->getNumber() != BlockOffsets.size())
      return false;
#ifndef ZEN_ENABLE_DWASM
    if (WalkBudget && BB->getNumber() && BB->pred_size() == 2) {
      const auto *Prev = MF->getCgBasicBlock(BB->getNumber() - 1);
      for (auto *Latch : BB->predecessors()) {
        if (Prev->succ_size() != 1 || !Prev->isSuccessor(BB) ||
            (!Prev->empty() && Prev->back().isTerminator()) ||
            Latch->getNumber() < BB->getNumber() + 3 ||
            Latch->getNumber() - BB->getNumber() >= WalkVersion::Limit ||
            Latch->getNumber() + 1 >= MF->size() || Latch->empty())
          continue;
        --WalkBudget;
        WalkVersion V;
        // A promoted entry copies the straight-line prologue. Never
        // move a relative branch, call or reference to a constant pool.
        auto Candidate = Memory;
        if (!Fixups.empty() || Bytes.size() > 128)
          Candidate.DeferredWalk = nullptr;
        if (!V.build(*BB, *Latch, Candidate, ValidBlock,
                     [&](CgInstruction &MI, SmallVectorImpl<char> &Out) {
                       raw_svector_ostream Buffer(Out);
                       SmallVector<MCFixup, 2> Local;
                       emitInstructions(&MI, [&](const MCInst &Inst) {
                         Encoder.encodeInstruction(Inst, Buffer, Local, *STI);
                       });
                       return Local.empty();
                     }))
          break;
        Bytes.append(V.Code.begin(), V.Code.end());
        Fixups.push_back({uint32_t(Bytes.size()), Latch->getNumber() + 1,
                          FixupKind::Jump, true});
        Bytes.push_back(char(0xeb));
        Bytes.push_back(0);
        WalkBudget = 0;
        break;
      }
    }
#endif
    BlockOffsets.push_back(Bytes.size());
    const uint32_t AlignBytes = BB->getAlignmentBytes();
    BlockAlignBytes.push_back(AlignBytes);
    BlockMaxPads.push_back(BB->getMaxBytesForAlignment());
    HasLayoutPadding |= AlignBytes != 0;

#ifndef ZEN_ENABLE_DWASM
    if (AddressLoops < 4 &&
        tryCarryAddress(
            *BB, Bytes, [&](CgInstruction &MI, SmallVectorImpl<char> &Out) {
              raw_svector_ostream Buffer(Out);
              SmallVector<MCFixup, 2> LocalFixups;
              emitInstructions(&MI, [&](const MCInst &Inst) {
                Encoder.encodeInstruction(Inst, Buffer, LocalFixups, *STI);
              });
              return LocalFixups.empty();
            })) {
      ++AddressLoops;
      if (Bytes.size() > MaxTextBytes)
        return false;
      continue;
    }
    // Bound the paired walk and optional checkpoints to two searches.
    if (WalkPairs < 2 && tryPairPointerWalk(*BB, Plan, BlockOffsets.back(),
                                            ValidBlock, Bytes, Fixups))
      ++WalkPairs;
    // Limit three-way expansion to two reversals in layout order.
    const bool Rotated = Rotations < 2 && tryRotateLinks(*BB, Plan, Bytes);
    Rotations += Rotated;
    if (Rotated || tryForwardLoopStore(*BB, Bytes) ||
        trySinkLoopCopy(*BB, Bytes) || tryFoldCountdownReduction(*BB, Bytes)) {
      if (Bytes.size() > MaxTextBytes)
        return false;
      continue;
    }
#endif
    if (!Expanded &&
        (tryExpandCountedLoop(*BB, Bytes) || tryPairReduction(*BB, Bytes))) {
      Expanded = true;
      if (Bytes.size() > MaxTextBytes)
        return false;
      continue;
    }

    const auto Boundary = findBackedgeBoundaryPair(*BB, !JumpTables.empty());
    if (Boundary.Redirect && !ValidBlock(Boundary.Redirect))
      return false;
    uint32_t BoundaryStartOffset = 0;
    bool TrackingBoundary = false;
#ifndef ZEN_ENABLE_DWASM
    const CgInstruction *ByteCmp = nullptr;
#endif

    for (auto &MI : *BB) {
#ifndef ZEN_ENABLE_DWASM
      if (MI.getOpcode() == X86::CMP32ri8 && !Boundary.Start &&
          tryZeroGuard(*BB, Bytes, ValidBlock))
        continue;
      if (&MI == ByteCmp)
        continue;
      if (MI.getOpcode() == X86::AND32ri && !Boundary.Start &&
          (ByteCmp = tryByteGuard(*BB, MI, Bytes, ValidBlock)))
        continue;
#endif
      if (&MI == Boundary.Start) {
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
        const auto *Target = Boundary.Redirect && &MI == Boundary.Branch
                                 ? Boundary.Redirect
                                 : MI.getOperand(0).getMBB();
        if (&MI == &BB->back()) {
          // Conditional edges need to branch over the private copy on
          // their original fallthrough path.
          auto BeginCopy = [&]() {
            if (Kind == FixupKind::CondJump) {
              auto *Fallthrough = LoopDispatch::next(*BB);
              if (!Fallthrough)
                return false;
              Fixups.push_back(
                  {uint32_t(Bytes.size()), Fallthrough->getNumber(), Kind});
              Bytes.push_back(char(Opcode ^ 1));
              Bytes.push_back(0);
              Kind = FixupKind::Jump;
              Opcode = 0xeb;
            }
            return true;
          };
          if (!JumpTables.empty()) {
            if (auto *Body = Dispatch.specialize(*BB, MI.getOperand(0).getMBB(),
                                                 ValidBlock)) {
              if (!BeginCopy())
                return false;
              auto *Exit = Dispatch.Header->back().getOperand(0).getMBB();
              Fixups.push_back({uint32_t(Bytes.size() + Dispatch.ExitOffset),
                                Exit->getNumber(), FixupKind::CondJump});
              Bytes.append(Dispatch.Prefix.begin(), Dispatch.Prefix.end());
              Target = Body;
              BoundaryStartOffset = Bytes.size();
            }
          } else if (Dispatch.Copies < 10 && MF->size() >= 8 &&
                     Target->getNumber() > BB->getNumber() &&
                     Target->pred_size() >= 2) {
            GuardedDispatch Trace;
            if (auto *Dest = Trace.match(*BB, Target)) {
              if (!ValidBlock(Dest) || !ValidBlock(Trace.Selected))
                return false;
              // A repeated state follows the fallthrough edge back to this
              // arm. Keep that cycle contiguous by moving the alternative
              // transition to a private label after the regular blocks.
              if (!TrackingBoundary && Kind == FixupKind::CondJump &&
                  MI.getOperand(1).getImm() == X86::COND_E) {
                auto *Next = LoopDispatch::next(*BB);
                if (Next && !Next->empty() &&
                    GuardedDispatch::isBranch(Next->back())) {
                  auto *Latch = Next->back().getOperand(0).getMBB();
                  GuardedDispatch Follow;
                  if (ValidBlock(Latch) &&
                      Latch->getNumber() > Next->getNumber() &&
                      Latch->pred_size() >= 2 && Dispatch.Copies + 1 < 10 &&
                      Follow.match(*Next, Latch) && Follow.Selected == BB) {
                    const uint32_t Label = MF->size() + Outlined.size();
#ifndef ZEN_ENABLE_DWASM
                    Trace.sinkSideMoves(*BB, *Next, Bytes, BlockOffsets.back());
#endif
                    Outlined.push_back({std::move(Trace), Dest->getNumber()});
                    Fixups.push_back({uint32_t(Bytes.size()), Label, Kind});
                    Bytes.push_back(char(Opcode));
                    Bytes.push_back(0);
                    ++Dispatch.Copies;
                    break;
                  }
                }
              }
              if (!BeginCopy())
                return false;
              Trace.appendTo(Bytes, Fixups);
              Target = Dest;
              BoundaryStartOffset = Bytes.size();
              ++Dispatch.Copies;
            }
          }
        }
        Fixups.push_back({uint32_t(Bytes.size()), Target->getNumber(), Kind});
        if (TrackingBoundary && &MI == Boundary.Branch) {
          Backedges.push_back(
              {BoundaryStartOffset, uint32_t(Fixups.size() - 1), 0});
          HasLayoutPadding = true;
          TrackingBoundary = false;
        }
        Bytes.push_back(char(Opcode));
        Bytes.push_back(0);
        break;
      }
      case X86::CALL64pcrel32: {
        if (!MI.getOperand(0).isFunc() ||
            MI.getOperand(0).getFunc() >= NumFunctions)
          return false;
        const uint32_t Target = MI.getOperand(0).getFunc();
        Bytes.push_back(char(0xe8));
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

          const uint8_t DstEnc = encodeGPR64(Dest.getReg());
          if (DstEnc == 0xff)
            return false;
          // Encode RIP-relative `lea disp32(%rip), %dst` directly (7 bytes).
          Bytes.push_back(char(0x48 | ((DstEnc & 8) ? 4 : 0)));
          Bytes.push_back(char(0x8d));
          Bytes.push_back(char(((DstEnc & 7) << 3) | 5));
          Fixups.push_back({uint32_t(Bytes.size()), JTI, FixupKind::JumpTable});
          Bytes.append(4, 0);
          break;
        }
        [[fallthrough]];
      default:
        if (tryFastEncodeInstruction(MI, Bytes)) {
#ifndef NDEBUG
          SmallVector<char, 16> RefBytes;
          raw_svector_ostream RefOS(RefBytes);
          SmallVector<MCFixup, 2> RefFixups;
          emitInstructions(&MI, [&](const MCInst &Inst) {
            Encoder.encodeInstruction(Inst, RefOS, RefFixups, *STI);
          });
          ZEN_ASSERT(RefFixups.empty() && Bytes.size() >= RefBytes.size() &&
                     std::memcmp(Bytes.end() - RefBytes.size(), RefBytes.data(),
                                 RefBytes.size()) == 0 &&
                     "fast x86 encoder mismatch with LLVM MCCodeEmitter");
#endif
          break;
        }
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

  // Synthetic labels share the ordinary alignment and relaxation pass.
  // Never allow the original text to fall through into an outlined copy.
  if (!Outlined.empty()) {
    auto *Last = MF->getCgBasicBlock(MF->size() - 1);
    if (Last->empty() || !Last->back().isBarrier())
      return false;
    for (const auto &Side : Outlined) {
      BlockOffsets.push_back(Bytes.size());
      BlockAlignBytes.push_back(0);
      BlockMaxPads.push_back(0);
      Side.Trace.appendTo(Bytes, Fixups);
      Fixups.push_back(
          {uint32_t(Bytes.size()), Side.Destination, FixupKind::Jump});
      Bytes.push_back(char(0xeb));
      Bytes.push_back(0);
    }
  }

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
                                    Backedges, SpareBytes))
        return false;
    } else {
      widenBranches(Bytes, Fixups, SpareBytes);
    }
  }

  SmallVector<uint32_t, 4> TableOffsets(JumpTables.size());
  if (!JumpTables.empty()) {
    const unsigned Padding = (0u - Bytes.size()) & 3;
    if (Padding) {
      static constexpr char Nop1[] = {char(0x90)};
      static constexpr char Nop2[] = {char(0x66), char(0x90)};
      static constexpr char Nop3[] = {char(0x0f), char(0x1f), char(0x00)};
      const char *Nop = Padding == 1 ? Nop1 : (Padding == 2 ? Nop2 : Nop3);
      Bytes.append(Nop, Nop + Padding);
    }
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
  if (auto *R = Memory.DeferredWalk; R && R->ExitBlock) {
    // Sharing a promoted entry also shares its original fallback and
    // epilogue. Only internal branches are independent of body placement.
    if (Bytes.size() <= 4096 &&
        llvm::all_of(Fixups, [](const TextFixup &F) { return F.isBranch(); }))
      R->LocalBytes = Bytes.size();
    R->PackedBytes = R->packedSize();
    R->ScanOffset = FinalBlocks[1];
    R->InnerOffset = FinalBlocks[2];
    R->ExitOffset = FinalBlocks[R->ExitBlock];
  }
  Discard.release();
  return true;
}
#endif
