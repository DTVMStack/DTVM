/*
 * Copyright (C) 2021-2023 the DTVM authors.
 */
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include "compiler/cgir/pass/fast_ra.h"
#include "compiler/cgir/pass/cg_frame_info.h"
#include "compiler/cgir/pass/cg_register_class_info.h"
#include "compiler/common/llvm_workaround.h"
#include "compiler/context.h"
#include "llvm/ADT/BitVector.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/IndexedMap.h"
#include "llvm/ADT/STLExtras.h"
#include "llvm/ADT/SparseSet.h"
#include "llvm/MC/MCRegister.h"
#include "llvm/Support/Debug.h"

using namespace COMPILER;

using namespace llvm;

#define DEBUG_TYPE "regalloc"

static bool isCoalescable(const CgInstruction &MI) { return MI.isFullCopy(); }

class FastRA::Impl {
public:
  using inst_reverse_iterator = CgBasicBlock::reverse_iterator;
  using inst_iterator = CgBasicBlock::iterator;
  enum RegUnitState {
    regFree,
    regPreAssigned,
    regLiveIn,
    regPinned,
  };

  struct LiveReg {
    CgInstruction *LastUse = nullptr; ///< Last instr to use reg.

    CgRegister VirtReg;
    MCPhysReg PhysReg = 0;
    bool Reloaded = false;
    bool LiveOut = false; ///< Register is possibly live out.

    explicit LiveReg(CgRegister vreg) : VirtReg(vreg) {}

    unsigned getSparseSetIndex() const {
      return Register::virtReg2Index(VirtReg);
    }
  };

  enum : unsigned {
    spillClean = 50,
    spillDirty = 100,
    spillPrefBonus = 20,
    spillImpossible = ~0u
  };

  struct RegUnitEntry {
    uint16_t Units[2] = {0, 0};
    uint8_t Count = 0; // >2 falls back to MCRegUnitIterator
  };

  struct SmallUnitBitSet {
    static constexpr unsigned InlineBits = 256;
    uint64_t Words[InlineBits / 64] = {0, 0, 0, 0};
    BitVector Fallback;
    bool UseFallback = false;

    void init(unsigned NumBits) {
      if (NumBits <= InlineBits) {
        UseFallback = false;
        Words[0] = Words[1] = Words[2] = Words[3] = 0;
      } else {
        UseFallback = true;
        Fallback.resize(NumBits);
        Fallback.reset();
      }
    }

    void reset() {
      if (ZEN_LIKELY(!UseFallback)) {
        Words[0] = Words[1] = Words[2] = Words[3] = 0;
      } else {
        Fallback.reset();
      }
    }

    void set(unsigned Bit) {
      if (ZEN_LIKELY(!UseFallback)) {
        Words[Bit >> 6] |= (uint64_t(1) << (Bit & 63));
      } else {
        Fallback.set(Bit);
      }
    }

    void resetBit(unsigned Bit) {
      if (ZEN_LIKELY(!UseFallback)) {
        Words[Bit >> 6] &= ~(uint64_t(1) << (Bit & 63));
      } else {
        Fallback.reset(Bit);
      }
    }

    bool test(unsigned Bit) const {
      if (ZEN_LIKELY(!UseFallback)) {
        return (Words[Bit >> 6] & (uint64_t(1) << (Bit & 63))) != 0;
      }
      return Fallback.test(Bit);
    }
  };

  CgFunction *_cg_func = nullptr;
  const TargetRegisterInfo *TRI = nullptr;
  const TargetRegisterInfo *CachedTRI = nullptr;
  const TargetInstrInfo *TII = nullptr;
  unsigned NumRegUnits = 0;
  std::vector<RegUnitEntry> PhysRegUnits;

  CgFrameInfo *MFI = nullptr;
  LLVMWorkaround *_llvm_workaround = nullptr;
  CgRegisterInfo *MRI = nullptr;
  CgBasicBlock *MBB = nullptr;

  std::vector<unsigned> RegUnitStates; // RegUnitState or vreg

  SmallVector<CgInstruction *, 32> coalesced;

  // The default 8-bit sparse index probes the dense set in strides of 256.
  // Use full-width indices so large-block clobber discovery stays bounded by
  // physical units rather than reintroducing a virtual-live-set scan.
  using LiveRegMap = SparseSet<LiveReg, identity<unsigned>, uint32_t>;
  LiveRegMap LiveVirtRegs;
  unsigned LiveVirtRegsUniverse = 0;

  BitVector MayLiveAcrossBlocks;
  BitVector ReadBeforeDefInSomeBB;

  // These sets use membership queries only. Register units have dense IDs.
  SmallUnitBitSet UsedInInstr;
  SmallUnitBitSet PhysRegUses;
  SmallUnitBitSet UsedOrClobberedPhysUnits;
  SmallUnitBitSet PinnedPhysUnits;
  SmallVector<unsigned, 8> DefOperandIndexes;
  SmallVector<CgOperand *, 8> VirtUseOperands;
  // Register masks attached to the current instruction.
  SmallVector<const uint32_t *> RegMasks;

  CgRegisterClassInfo *RegClassInfo = nullptr;
  std::vector<int> StackSlotForVirtReg;
  std::vector<const CgBasicBlock *> VRegBlock;
  std::vector<MCPhysReg> VRegCopyHint;
  std::vector<Register> VRegCopySrc;
  std::vector<uint8_t> VRegDefCount;
  std::vector<uint32_t> VRegSelfLoopDefGen;
  std::vector<uint32_t> VRegPinScore;
  std::vector<uint8_t> VRegPinDisqualified;
  std::vector<MCPhysReg> VRegPinnedPhys;
  std::vector<MCPhysReg> VRegPinnedSuper;
  std::vector<Register> VRegPinnedRoot;
  std::vector<uint32_t> VRegBBGen;
  std::vector<uint32_t> VRegFirstPos;
  std::vector<uint32_t> VRegLastPos;
  SmallVector<MCPhysReg, 16> PinnedCSRs;
  uint32_t CurSelfLoopGen = 0;
  uint32_t CurFoldBBGen = 0;
  SmallVector<unsigned, 64> CopyHintWorklist;

  Impl() = default;

  void ensureRegUnitCache() {
    if (ZEN_LIKELY(CachedTRI == TRI))
      return;
    CachedTRI = TRI;
    NumRegUnits = TRI->getNumRegUnits();
    unsigned NumRegs = TRI->getNumRegs();
    PhysRegUnits.assign(NumRegs, RegUnitEntry{});
    for (unsigned Reg = 1; Reg < NumRegs; ++Reg) {
      unsigned Count = 0;
      for (MCRegUnitIterator UI(Reg, TRI); UI.isValid(); ++UI) {
        if (Count < 2)
          PhysRegUnits[Reg].Units[Count] = static_cast<uint16_t>(*UI);
        ++Count;
      }
      PhysRegUnits[Reg].Count = Count > 2 ? 3 : static_cast<uint8_t>(Count);
    }
    UsedInInstr.init(NumRegUnits);
    PhysRegUses.init(NumRegUnits);
    UsedOrClobberedPhysUnits.init(NumRegUnits);
    PinnedPhysUnits.init(NumRegUnits);
  }

  void markPhysUnitsInBitSet(SmallUnitBitSet &Set, MCPhysReg Reg) {
    const auto &E = PhysRegUnits[Reg];
    if (ZEN_LIKELY(E.Count == 1)) {
      Set.set(E.Units[0]);
      return;
    }
    if (ZEN_LIKELY(E.Count == 2)) {
      Set.set(E.Units[0]);
      Set.set(E.Units[1]);
      return;
    }
    for (MCRegUnitIterator UI(Reg, TRI); UI.isValid(); ++UI)
      Set.set(*UI);
  }

  bool anyPhysUnitInBitSet(const SmallUnitBitSet &Set, MCPhysReg Reg) const {
    const auto &E = PhysRegUnits[Reg];
    if (ZEN_LIKELY(E.Count == 1)) {
      return Set.test(E.Units[0]);
    }
    if (ZEN_LIKELY(E.Count == 2)) {
      return Set.test(E.Units[0]) || Set.test(E.Units[1]);
    }
    for (MCRegUnitIterator UI(Reg, TRI); UI.isValid(); ++UI) {
      if (Set.test(*UI))
        return true;
    }
    return false;
  }

  void precomputeVRegInfo(CgFunction &cg_func, unsigned NumVirtRegs) {
    constexpr unsigned MaxRetainedVRegs = 16384;
    if (VRegBlock.capacity() > MaxRetainedVRegs && NumVirtRegs <= 4096) {
      std::vector<const CgBasicBlock *>().swap(VRegBlock);
      std::vector<MCPhysReg>().swap(VRegCopyHint);
      std::vector<Register>().swap(VRegCopySrc);
      std::vector<uint8_t>().swap(VRegDefCount);
      std::vector<uint32_t>().swap(VRegSelfLoopDefGen);
      std::vector<uint32_t>().swap(VRegPinScore);
      std::vector<uint8_t>().swap(VRegPinDisqualified);
      std::vector<MCPhysReg>().swap(VRegPinnedPhys);
      std::vector<MCPhysReg>().swap(VRegPinnedSuper);
      std::vector<Register>().swap(VRegPinnedRoot);
      std::vector<uint32_t>().swap(VRegBBGen);
      std::vector<uint32_t>().swap(VRegFirstPos);
      std::vector<uint32_t>().swap(VRegLastPos);
      CurSelfLoopGen = 0;
      CurFoldBBGen = 0;
    }
    VRegBlock.assign(NumVirtRegs, nullptr);
    VRegCopyHint.assign(NumVirtRegs, 0);
    VRegCopySrc.assign(NumVirtRegs, Register());
    VRegDefCount.assign(NumVirtRegs, 0);
    VRegPinScore.assign(NumVirtRegs, 0);
    VRegPinDisqualified.assign(NumVirtRegs, 0);
    if (VRegSelfLoopDefGen.size() < NumVirtRegs) {
      VRegSelfLoopDefGen.resize(NumVirtRegs, 0);
    }
    PinnedCSRs.clear();
    UsedOrClobberedPhysUnits.reset();
    PinnedPhysUnits.reset();
    CopyHintWorklist.clear();

    // Collect allocatable non-reserved callee-saved registers once.
    // Prefer registers whose x86 ModRM encoding does not force a disp8=0 byte
    // when used as a memory base (R13 has low-3-bit encoding 5, like RBP).
    SmallVector<MCPhysReg, 8> CandidateCSRs;
    SmallVector<MCPhysReg, 4> DeferredCSRs;
    if (const MCPhysReg *CSRs = MRI->getCalleeSavedRegs()) {
      for (const MCPhysReg *P = CSRs; *P; ++P) {
        if (MRI->isAllocatable(*P) && !MRI->isReserved(*P)) {
          if ((TRI->getEncodingValue(*P) & 7u) == 5u) {
            DeferredCSRs.push_back(*P);
          } else {
            CandidateCSRs.push_back(*P);
          }
        }
      }
      CandidateCSRs.append(DeferredCSRs.begin(), DeferredCSRs.end());
    }

    bool HasAnyRegMask = false;
    bool HasCall = false;
    bool HasAnyLoop = false;

    for (const CgBasicBlock *BB : cg_func) {
      const bool IsSelfLoop = BB->isSuccessor(BB);
      bool HasBackedge = IsSelfLoop;
      if (!HasBackedge) {
        const uint32_t BBNum = BB->getNumber();
        for (const CgBasicBlock *Succ : BB->successors()) {
          if (Succ->getNumber() <= BBNum) {
            HasBackedge = true;
            break;
          }
        }
      }
      if (HasBackedge) {
        HasAnyLoop = true;
      }
      const uint32_t OpWeight = IsSelfLoop ? 8u : (HasBackedge ? 4u : 1u);

      ++CurSelfLoopGen;
      if (CurSelfLoopGen == 0) {
        std::fill(VRegSelfLoopDefGen.begin(), VRegSelfLoopDefGen.end(), 0);
        CurSelfLoopGen = 1;
      }

      for (const CgInstruction &MI : *BB) {
        HasCall |= MI.isCall();
        // Check reads BEFORE defs so `v = op v, ...` marks ReadBeforeDef.
        for (const CgOperand &MO : MI) {
          if (!MO.isReg())
            continue;
          Register Reg = MO.getReg();
          if (!Reg.isVirtual())
            continue;
          unsigned Idx = Register::virtReg2Index(Reg);
          if (MO.readsReg() && VRegSelfLoopDefGen[Idx] != CurSelfLoopGen) {
            ReadBeforeDefInSomeBB.set(Idx);
            if (IsSelfLoop) {
              MayLiveAcrossBlocks.set(Idx);
            }
          }
        }

        for (const CgOperand &MO : MI) {
          if (MO.isRegMask()) {
            HasAnyRegMask = true;
            const uint32_t *Mask = MO.getRegMask();
            for (MCPhysReg CSR : CandidateCSRs) {
              if (CgOperand::clobbersPhysReg(Mask, CSR)) {
                markPhysUnitsInBitSet(UsedOrClobberedPhysUnits, CSR);
              }
            }
            continue;
          }
          if (!MO.isReg())
            continue;
          Register Reg = MO.getReg();
          if (Reg.isPhysical()) {
            if (!MRI->isReserved(Reg)) {
              markPhysUnitsInBitSet(UsedOrClobberedPhysUnits, Reg);
            }
            continue;
          }
          if (!Reg.isVirtual())
            continue;
          unsigned Idx = Register::virtReg2Index(Reg);
          VRegPinScore[Idx] += OpWeight;
          if (MO.getSubReg() != 0 || MO.isEarlyClobber()) {
            VRegPinDisqualified[Idx] = 1;
          }
          const CgBasicBlock *PrevBB = VRegBlock[Idx];
          if (PrevBB == nullptr) {
            VRegBlock[Idx] = BB;
          } else if (PrevBB != BB) {
            MayLiveAcrossBlocks.set(Idx);
          }
          if (MO.isDef()) {
            if (VRegDefCount[Idx] < 2)
              ++VRegDefCount[Idx];
            if (MO.getSubReg() == 0)
              VRegSelfLoopDefGen[Idx] = CurSelfLoopGen;
          }
        }

        if (isCoalescable(MI)) {
          Register Dst = MI.getOperand(0).getReg();
          if (Dst.isVirtual()) {
            unsigned DstIdx = Register::virtReg2Index(Dst);
            if (VRegCopyHint[DstIdx] == 0) {
              Register Src = MI.getOperand(1).getReg();
              if (Src.isPhysical()) {
                VRegCopyHint[DstIdx] = Src;
              } else if (Src.isVirtual() && !VRegCopySrc[DstIdx].isValid()) {
                VRegCopySrc[DstIdx] = Src;
                CopyHintWorklist.push_back(DstIdx);
              }
            }
          }
        }
      }
    }

    // A virtual register that is always fully defined before any read in every
    // basic block where it appears can never carry a live value across blocks.
    MayLiveAcrossBlocks &= ReadBeforeDefInSomeBB;

    for (unsigned DstIdx : CopyHintWorklist) {
      if (VRegCopyHint[DstIdx] != 0)
        continue;
      Register Cur = VRegCopySrc[DstIdx];
      for (unsigned Hop = 0; Hop <= 3 && Cur.isVirtual(); ++Hop) {
        unsigned CurIdx = Register::virtReg2Index(Cur);
        if (VRegDefCount[CurIdx] != 1)
          break;
        if (VRegCopyHint[CurIdx] != 0) {
          VRegCopyHint[DstIdx] = VRegCopyHint[CurIdx];
          break;
        }
        Cur = VRegCopySrc[CurIdx];
      }
    }

    // Only pin global registers in functions with at least one loop so cold
    // straight-line functions (e.g. WAPM CLI startup) incur zero compile-time
    // or prologue/epilogue overhead.
    if (!HasAnyLoop) {
      return;
    }

    // Pin hot cross-block virtual registers into free physical registers for
    // the entire function, eliminating stack reloads/spills at BB boundaries.
    // For functions with calls, only callee-saved registers are eligible.
    // For call-free functions, unused caller-saved GPRs and XMMs are also
    // eligible (leaving ample registers free for local FastRA allocation).
    constexpr unsigned MaxPinnedCSRs = 5;
    constexpr unsigned MaxPinnedCallerFree = 8;
    constexpr uint32_t MinPinScore = 6;
    SmallVector<MCPhysReg, 8> FreeCSRs;
    for (MCPhysReg CSR : CandidateCSRs) {
      if (!anyPhysUnitInBitSet(UsedOrClobberedPhysUnits, CSR)) {
        FreeCSRs.push_back(CSR);
      }
    }

    // A value produced by two arms and read by the next two arms scores
    // only four when none of those blocks contains the loop backedge.
    // Admit these cheaper candidates only in small, call-free live sets.
    // Keep the candidate list inline and the original pins first.
    constexpr unsigned InlineCandidates = 16;
    constexpr uint32_t MinLeafScore = 4;
    const bool CompactLeaf = !HasAnyRegMask && !HasCall &&
                             MayLiveAcrossBlocks.count() <= InlineCandidates;
    const uint32_t MinScore = CompactLeaf ? MinLeafScore : MinPinScore;
    SmallVector<std::pair<uint32_t, unsigned>, InlineCandidates> TopVRegs;
    for (int Idx = MayLiveAcrossBlocks.find_first(); Idx >= 0;
         Idx = MayLiveAcrossBlocks.find_next(Idx)) {
      const unsigned UIdx = static_cast<unsigned>(Idx);
      if (VRegPinDisqualified[UIdx] || VRegPinScore[UIdx] < MinScore) {
        continue;
      }
      const Register VReg = Register::index2VirtReg(UIdx);
      const TargetRegisterClass *RC = MRI->getRegClass(VReg);
      if (!RC || TRI->getSpillSize(*RC) < 4) {
        continue;
      }
      TopVRegs.emplace_back(VRegPinScore[UIdx], UIdx);
    }
    if (TopVRegs.empty()) {
      return;
    }
    VRegPinnedPhys.assign(NumVirtRegs, 0);
    VRegPinnedSuper.assign(NumVirtRegs, 0);
    VRegPinnedRoot.assign(NumVirtRegs, Register());
    // Deterministic sort: highest score first, lowest vreg index tie-break.
    llvm::sort(TopVRegs, [](const auto &A, const auto &B) {
      if (A.first != B.first)
        return A.first > B.first;
      return A.second < B.second;
    });

    SmallVector<bool, 8> CSRTaken(FreeCSRs.size(), false);
    unsigned PinnedCSRCount = 0;
    unsigned PinnedExtraCount = 0;
    for (const auto &[Score, UIdx] : TopVRegs) {
      const Register VReg = Register::index2VirtReg(UIdx);
      const TargetRegisterClass *RC = MRI->getRegClass(VReg);

      // First try free callee-saved registers.
      bool Assigned = false;
      if (Score >= MinPinScore && PinnedCSRCount < MaxPinnedCSRs) {
        for (size_t CI = 0; CI < FreeCSRs.size(); ++CI) {
          if (CSRTaken[CI]) {
            continue;
          }
          const MCPhysReg CSR = FreeCSRs[CI];
          MCPhysReg Mapped = 0;
          if (RC->contains(CSR)) {
            Mapped = CSR;
          } else {
            for (MCSubRegIterator Sub(CSR, TRI); Sub.isValid(); ++Sub) {
              if (RC->contains(*Sub) && MRI->isAllocatable(*Sub)) {
                Mapped = *Sub;
                break;
              }
            }
          }
          if (Mapped != 0) {
            CSRTaken[CI] = true;
            VRegPinnedPhys[UIdx] = Mapped;
            VRegPinnedSuper[UIdx] = CSR;
            VRegPinnedRoot[UIdx] = VReg;
            PinnedCSRs.push_back(CSR);
            markPhysUnitsInBitSet(PinnedPhysUnits, CSR);
            MRI->markPhysRegDef(CSR);
            ++PinnedCSRCount;
            Assigned = true;
            break;
          }
        }
      }

      // In call-free functions, also allow pinning into unused caller-saved
      // registers (e.g. R8..R11, XMM8..XMM15), leaving at least 5 registers in
      // the class unpinned for local allocation.
      if (!Assigned && !HasAnyRegMask &&
          PinnedExtraCount < MaxPinnedCallerFree) {
        ArrayRef<MCPhysReg> Order = RegClassInfo->getOrder(RC);
        unsigned UnpinnedInClass = 0;
        MCPhysReg Chosen = 0;
        for (MCPhysReg Reg : Order) {
          if (MRI->isReserved(Reg) ||
              anyPhysUnitInBitSet(PinnedPhysUnits, Reg)) {
            continue;
          }
          ++UnpinnedInClass;
          // The allocation order includes CSR aliases at the end. Avoid
          // adding a save/restore pair for a low-score pin.
          if (Score < MinPinScore && RegClassInfo->getLastCalleeSavedAlias(Reg))
            continue;
          if (!anyPhysUnitInBitSet(UsedOrClobberedPhysUnits, Reg)) {
            // Prefer high-numbered caller-saved regs (less likely to collide).
            Chosen = Reg;
          }
        }
        if (Chosen != 0 && UnpinnedInClass > 5) {
          // Find 64-bit super-reg if Chosen is a 32-bit GPR so SUBREG_TO_REG
          // folding works seamlessly on pinned caller-saved 32-bit GPRs too.
          MCPhysReg Super = Chosen;
          if (TRI->getSpillSize(*RC) == 4) {
            for (MCSuperRegIterator Sup(Chosen, TRI); Sup.isValid(); ++Sup) {
              const TargetRegisterClass *SupRC =
                  TRI->getMinimalPhysRegClass(*Sup);
              if (SupRC && TRI->getSpillSize(*SupRC) == 8 &&
                  MRI->isAllocatable(*Sup) && !MRI->isReserved(*Sup) &&
                  !anyPhysUnitInBitSet(UsedOrClobberedPhysUnits, *Sup) &&
                  !anyPhysUnitInBitSet(PinnedPhysUnits, *Sup)) {
                Super = *Sup;
                break;
              }
            }
          }
          VRegPinnedPhys[UIdx] = Chosen;
          VRegPinnedSuper[UIdx] = Super;
          VRegPinnedRoot[UIdx] = VReg;
          PinnedCSRs.push_back(Super);
          markPhysUnitsInBitSet(PinnedPhysUnits, Super);
          MRI->markPhysRegDef(Super);
          ++PinnedExtraCount;
        }
      }
    }
  }

  void computeBBPositions(const CgBasicBlock &bb) {
    const unsigned NumVirtRegs = MRI->getNumVirtRegs();
    if (VRegBBGen.size() < NumVirtRegs) {
      VRegBBGen.resize(NumVirtRegs, 0);
      VRegFirstPos.resize(NumVirtRegs, 0);
      VRegLastPos.resize(NumVirtRegs, 0);
    }
    ++CurFoldBBGen;
    if (CurFoldBBGen == 0) {
      std::fill(VRegBBGen.begin(), VRegBBGen.end(), 0);
      CurFoldBBGen = 1;
    }
    uint32_t Pos = 0;
    for (const CgInstruction &MI : bb) {
      for (const CgOperand &MO : MI) {
        if (!MO.isReg()) {
          continue;
        }
        const Register Reg = MO.getReg();
        if (!Reg.isVirtual()) {
          continue;
        }
        const unsigned Idx = Register::virtReg2Index(Reg);
        if (VRegBBGen[Idx] != CurFoldBBGen) {
          VRegBBGen[Idx] = CurFoldBBGen;
          VRegFirstPos[Idx] = Pos;
          VRegLastPos[Idx] = Pos;
        } else {
          VRegLastPos[Idx] = Pos;
        }
      }
      ++Pos;
    }
  }

  void foldPinnedSubregToReg(CgBasicBlock &bb) {
    if (PinnedCSRs.empty() || bb.empty()) {
      return;
    }

    constexpr uint32_t MaxSafeScanWindow = 64;

    auto usesAfterCopyAreSafe = [&](CgBasicBlock::iterator AfterCopy,
                                    uint32_t AfterPos, Register TmpReg,
                                    Register SrcReg, Register PinReg) -> bool {
      const unsigned TmpIdx = Register::virtReg2Index(TmpReg);
      if (VRegBBGen[TmpIdx] != CurFoldBBGen || VRegLastPos[TmpIdx] < AfterPos) {
        return true;
      }
      const uint32_t LastPos = VRegLastPos[TmpIdx];
      if (LastPos - AfterPos > MaxSafeScanWindow) {
        return false;
      }
      bool PinRedefined = false;
      uint32_t ScanPos = AfterPos;
      for (auto ScanIt = AfterCopy; ScanIt != bb.end() && ScanPos <= LastPos;
           ++ScanIt, ++ScanPos) {
        for (const CgOperand &MO : *ScanIt) {
          if (!MO.isReg()) {
            continue;
          }
          if (MO.getReg() == TmpReg) {
            if (PinRedefined || MO.isDef() || MO.getSubReg() != 0) {
              return false;
            }
          }
        }
        for (const CgOperand &MO : *ScanIt) {
          if (MO.isReg() && MO.isDef() &&
              (MO.getReg() == PinReg ||
               (SrcReg.isValid() && MO.getReg() == SrcReg))) {
            PinRedefined = true;
          }
        }
      }
      return true;
    };

    auto usedBeforePos = [&](uint32_t LimitPos, Register TmpReg) -> bool {
      const unsigned TmpIdx = Register::virtReg2Index(TmpReg);
      return VRegBBGen[TmpIdx] == CurFoldBBGen &&
             VRegFirstPos[TmpIdx] < LimitPos;
    };

    // Pass 1: Fold single-block COPY and SUBREG_TO_REG chains reading pinned
    // virtual registers so uses consume the pinned register (or its 64-bit
    // super-register) directly without intermediate MOVs.
    computeBBPositions(bb);
    uint32_t CurPos = 0;
    for (auto It = bb.begin(); It != bb.end();) {
      CgInstruction &MI = *It;
      auto NextIt = std::next(It);
      const uint32_t ThisPos = CurPos++;

      bool IsCopy = MI.isFullCopy() && MI.getNumOperands() >= 2 &&
                    MI.getOperand(0).isReg() && MI.getOperand(0).isDef() &&
                    MI.getOperand(1).isReg() && !MI.getOperand(0).getSubReg() &&
                    !MI.getOperand(1).getSubReg();
      bool IsSubreg = !IsCopy &&
                      MI.getOpcode() == TargetOpcode::SUBREG_TO_REG &&
                      MI.getNumOperands() >= 4 && MI.getOperand(0).isReg() &&
                      MI.getOperand(0).isDef() && MI.getOperand(1).isImm() &&
                      MI.getOperand(1).getImm() == 0 &&
                      MI.getOperand(2).isReg() && MI.getOperand(3).isImm();
      if (!IsCopy && !IsSubreg) {
        It = NextIt;
        continue;
      }

      const Register DstReg = MI.getOperand(0).getReg();
      const Register SrcReg = MI.getOperand(IsCopy ? 1 : 2).getReg();
      if (!DstReg.isVirtual() || !SrcReg.isVirtual()) {
        It = NextIt;
        continue;
      }
      const unsigned DstIdx = Register::virtReg2Index(DstReg);
      const unsigned SrcIdx = Register::virtReg2Index(SrcReg);
      const MCPhysReg SrcPinned = VRegPinnedPhys[SrcIdx];
      const MCPhysReg SuperCSR = VRegPinnedSuper[SrcIdx];
      const Register RootReg = VRegPinnedRoot[SrcIdx];
      if (!SrcPinned || !RootReg.isValid() || VRegPinnedPhys[DstIdx] != 0 ||
          MayLiveAcrossBlocks.test(DstIdx) || VRegDefCount[DstIdx] != 1 ||
          VRegPinDisqualified[DstIdx]) {
        It = NextIt;
        continue;
      }

      MCPhysReg TargetPhys = 0;
      MCPhysReg TargetSuper = 0;
      if (IsCopy) {
        TargetPhys = SrcPinned;
        TargetSuper = SuperCSR;
      } else {
        if (!SuperCSR || SrcPinned == SuperCSR) {
          It = NextIt;
          continue;
        }
        const unsigned SubIdx =
            static_cast<unsigned>(MI.getOperand(3).getImm());
        if (TRI->getSubReg(SuperCSR, SubIdx) != SrcPinned) {
          It = NextIt;
          continue;
        }
        TargetPhys = SuperCSR;
        TargetSuper = SuperCSR;
      }

      const TargetRegisterClass *DstRC = MRI->getRegClass(DstReg);
      if (!DstRC || !DstRC->contains(TargetPhys)) {
        It = NextIt;
        continue;
      }

      if (!usedBeforePos(ThisPos, DstReg) &&
          usesAfterCopyAreSafe(NextIt, ThisPos + 1, DstReg, SrcReg, RootReg)) {
        VRegPinnedPhys[DstIdx] = TargetPhys;
        VRegPinnedSuper[DstIdx] = TargetSuper;
        VRegPinnedRoot[DstIdx] = RootReg;
        bb.erase(It);
      }
      It = NextIt;
    }

    // Pass 2: Coalesce writes into root pinned registers:
    //  (1) 2-address self-update:
    //        %t = COPY %p; %t = OP %t, ...; %p = COPY %t  -> %p = OP %p, ...
    //  (2) Direct non-tied def (e.g. LEA64_32r, MOV32ri, MOV64rm):
    //        %t = OP ...; %p = COPY %t                    -> %p = OP ...
    computeBBPositions(bb);
    CurPos = 0;
    for (auto It = bb.begin(); It != bb.end();) {
      auto NextIt = std::next(It);
      CgInstruction &MI = *It;
      const uint32_t ThisPos = CurPos;

      // Pattern 1: 3-instruction 2-address self-update on a root pinned vreg.
      if (MI.isFullCopy() && MI.getNumOperands() >= 2 &&
          MI.getOperand(0).isReg() && MI.getOperand(0).isDef() &&
          MI.getOperand(1).isReg() && !MI.getOperand(0).getSubReg() &&
          !MI.getOperand(1).getSubReg() && NextIt != bb.end()) {
        auto ThirdIt = std::next(NextIt);
        if (ThirdIt != bb.end()) {
          CgInstruction &OpMI = *NextIt;
          CgInstruction &BackMI = *ThirdIt;
          const Register TmpReg = MI.getOperand(0).getReg();
          const Register SrcReg = MI.getOperand(1).getReg();
          if (TmpReg.isVirtual() && SrcReg.isVirtual() && TmpReg != SrcReg &&
              BackMI.isFullCopy() && BackMI.getNumOperands() >= 2 &&
              BackMI.getOperand(0).isReg() && BackMI.getOperand(0).isDef() &&
              BackMI.getOperand(0).getReg().isVirtual() &&
              BackMI.getOperand(1).isReg() &&
              BackMI.getOperand(1).getReg() == TmpReg &&
              !BackMI.getOperand(0).getSubReg() &&
              !BackMI.getOperand(1).getSubReg() && !OpMI.isCall() &&
              !OpMI.isTerminator() && !OpMI.isPHI() &&
              OpMI.getNumOperands() >= 2 && OpMI.getOperand(0).isReg() &&
              OpMI.getOperand(0).isDef() &&
              OpMI.getOperand(0).getReg() == TmpReg &&
              OpMI.getOperand(0).isTied() && !OpMI.getOperand(0).getSubReg() &&
              OpMI.getOperand(1).isReg() && OpMI.getOperand(1).isUse() &&
              OpMI.getOperand(1).getReg() == TmpReg &&
              !OpMI.getOperand(1).getSubReg()) {
            const Register PinReg = BackMI.getOperand(0).getReg();
            const unsigned TmpIdx = Register::virtReg2Index(TmpReg);
            const unsigned SrcIdx = Register::virtReg2Index(SrcReg);
            const unsigned PinIdx = Register::virtReg2Index(PinReg);
            const MCPhysReg PinPhys = VRegPinnedPhys[PinIdx];
            if (PinReg != TmpReg && PinPhys != 0 &&
                VRegPinnedRoot[PinIdx] == PinReg &&
                VRegPinnedPhys[SrcIdx] == PinPhys &&
                VRegPinnedRoot[SrcIdx] == PinReg &&
                VRegPinnedPhys[TmpIdx] == 0 &&
                !MayLiveAcrossBlocks.test(TmpIdx) &&
                !VRegPinDisqualified[TmpIdx] &&
                MRI->getRegClass(TmpReg)->contains(PinPhys) &&
                !usedBeforePos(ThisPos, TmpReg) &&
                usesAfterCopyAreSafe(std::next(ThirdIt), ThisPos + 3, TmpReg,
                                     Register(), PinReg)) {
              VRegPinnedPhys[TmpIdx] = PinPhys;
              VRegPinnedSuper[TmpIdx] = VRegPinnedSuper[PinIdx];
              VRegPinnedRoot[TmpIdx] = PinReg;
              auto ResumeIt = std::next(ThirdIt);
              bb.erase(ThirdIt);
              bb.erase(It);
              It = ResumeIt;
              CurPos += 3;
              continue;
            }
          }
        }
      }

      // Pattern 2: Non-tied single-def producer immediately copied to root pin.
      if (!MI.isCopy() && !MI.isCall() && !MI.isTerminator() && !MI.isPHI() &&
          !MI.isImplicitDef() && MI.getNumOperands() >= 1 &&
          MI.getOperand(0).isReg() && MI.getOperand(0).isDef() &&
          !MI.getOperand(0).isTied() && !MI.getOperand(0).getSubReg() &&
          NextIt != bb.end()) {
        CgInstruction &BackMI = *NextIt;
        const Register TmpReg = MI.getOperand(0).getReg();
        if (TmpReg.isVirtual() && BackMI.isFullCopy() &&
            BackMI.getNumOperands() >= 2 && BackMI.getOperand(0).isReg() &&
            BackMI.getOperand(0).isDef() && BackMI.getOperand(1).isReg() &&
            BackMI.getOperand(1).getReg() == TmpReg &&
            !BackMI.getOperand(0).getSubReg() &&
            !BackMI.getOperand(1).getSubReg()) {
          const Register PinReg = BackMI.getOperand(0).getReg();
          if (PinReg.isVirtual() && PinReg != TmpReg) {
            const unsigned TmpIdx = Register::virtReg2Index(TmpReg);
            const unsigned PinIdx = Register::virtReg2Index(PinReg);
            const MCPhysReg PinPhys = VRegPinnedPhys[PinIdx];
            if (PinPhys != 0 && VRegPinnedRoot[PinIdx] == PinReg &&
                VRegPinnedPhys[TmpIdx] == 0 &&
                !MayLiveAcrossBlocks.test(TmpIdx) &&
                VRegDefCount[TmpIdx] == 1 && !VRegPinDisqualified[TmpIdx] &&
                MRI->getRegClass(TmpReg)->contains(PinPhys) &&
                !usedBeforePos(ThisPos, TmpReg) &&
                usesAfterCopyAreSafe(std::next(NextIt), ThisPos + 2, TmpReg,
                                     Register(), PinReg)) {
              VRegPinnedPhys[TmpIdx] = PinPhys;
              VRegPinnedSuper[TmpIdx] = VRegPinnedSuper[PinIdx];
              VRegPinnedRoot[TmpIdx] = PinReg;
              auto ResumeIt = std::next(NextIt);
              bb.erase(NextIt);
              It = ResumeIt;
              CurPos += 2;
              continue;
            }
          }
        }
      }

      It = NextIt;
      ++CurPos;
    }
  }

  void runOnCgFunction(CgFunction &cg_func) {
    _cg_func = &cg_func;

    TRI = &(cg_func.getRegisterInfo());
    TII = &(cg_func.getTargetInstrInfo());
    MRI = &(cg_func.getRegInfo());
    MFI = &(cg_func.getFrameInfo());
    _llvm_workaround = &(cg_func.getContext().getLLVMWorkaround());
    MRI->freezeReservedRegs(cg_func);
    RegClassInfo = &cg_func.getContext().getFastRAClassInfo();
    RegClassInfo->runOnCgFunction(cg_func);
    ensureRegUnitCache();

    UsedInInstr.reset();
    PhysRegUses.reset();

    unsigned NumVirtRegs = MRI->getNumVirtRegs();
    constexpr unsigned MaxRetainedVRegs = 16384;
    if (StackSlotForVirtReg.capacity() > MaxRetainedVRegs &&
        NumVirtRegs <= 4096) {
      std::vector<int>().swap(StackSlotForVirtReg);
    }
    StackSlotForVirtReg.assign(NumVirtRegs, -1);

    LiveVirtRegs.clear();
    unsigned TargetUniverse = std::max(NumVirtRegs, 256u);
    if (NumVirtRegs > LiveVirtRegsUniverse ||
        (LiveVirtRegsUniverse > MaxRetainedVRegs && NumVirtRegs <= 4096)) {
      LiveVirtRegs.setUniverse(TargetUniverse);
      LiveVirtRegsUniverse = TargetUniverse;
    }

    MayLiveAcrossBlocks.resize(NumVirtRegs);
    MayLiveAcrossBlocks.reset();
    ReadBeforeDefInSomeBB.resize(NumVirtRegs);
    ReadBeforeDefInSomeBB.reset();

    precomputeVRegInfo(cg_func, NumVirtRegs);
    // No pass after FastRA's pre-scan queries virtual or physical use-def
    // chains (PEI checks UsedPhysRegMask). Disabling list updates avoids
    // doubly-linked pointer chasing during operand rewriting, spills, reloads,
    // PEI, and post-RA pseudo expansion.
    MRI->disableAllUseDefTracking();

    for (auto *bb : cg_func) {
      allocateCgBasicBlock(*bb);
    }

    LiveVirtRegs.clear();
  }

  void allocateCgBasicBlock(CgBasicBlock &bb) {
    MBB = &bb;
    foldPinnedSubregToReg(bb);
    RegUnitStates.assign(NumRegUnits, regFree);
    for (MCPhysReg CSR : PinnedCSRs) {
      setPhysRegState(CSR, regPinned);
    }
    coalesced.clear();

    for (auto &inst : reverse(bb)) {
      allocateCgInstruction(inst);
    }

    reloadAtBegin(bb);

    for (auto it : coalesced)
      bb.erase(it);
  }

  /// Returns false if \p VirtReg is known to not live out of the current
  /// block.
  bool mayLiveOut(Register VirtReg) const {
    return !MBB->succ_empty() &&
           MayLiveAcrossBlocks.test(Register::virtReg2Index(VirtReg));
  }

  unsigned checkUnitSpillCost(unsigned Unit) const {
    unsigned VirtReg = RegUnitStates[Unit];
    switch (VirtReg) {
    case regFree:
      return 0;
    case regPreAssigned:
    case regPinned:
      return spillImpossible;
    default: {
      bool SureSpill =
          StackSlotForVirtReg[Register::virtReg2Index(VirtReg)] != -1 ||
          findLiveVirtReg(VirtReg)->LiveOut;
      return SureSpill ? spillClean : spillDirty;
    }
    }
  }

  unsigned calcSpillCost(MCPhysReg PhysReg) const {
    const auto &E = PhysRegUnits[PhysReg];
    if (ZEN_LIKELY(E.Count == 1)) {
      return checkUnitSpillCost(E.Units[0]);
    }
    if (ZEN_LIKELY(E.Count == 2)) {
      unsigned Cost = checkUnitSpillCost(E.Units[0]);
      if (Cost != 0)
        return Cost;
      return checkUnitSpillCost(E.Units[1]);
    }
    for (MCRegUnitIterator UI(PhysReg, TRI); UI.isValid(); ++UI) {
      unsigned Cost = checkUnitSpillCost(*UI);
      if (Cost != 0)
        return Cost;
    }
    return 0;
  }

  void allocateCgInstruction(CgInstruction &inst);

  // Allocates a register for a VirtReg use.
  void useVirtReg(CgInstruction &inst, CgOperand &opnd, CgRegister vreg);
  bool usePhysReg(CgInstruction &inst, MCPhysReg Reg) {
    ZEN_ASSERT(Register::isPhysicalRegister(Reg) && "expected physreg");
    bool displacedAny = displacePhysReg(inst, Reg);
    setPhysRegState(Reg, regPreAssigned);
    markRegUsedInInstr(Reg);
    return displacedAny;
  }
  bool definePhysReg(CgInstruction &MI, MCPhysReg Reg) {
    bool displacedAny = displacePhysReg(MI, Reg);
    setPhysRegState(Reg, regPreAssigned);
    return displacedAny;
  }

  void defineLiveThroughVirtReg(CgInstruction &MI, unsigned OpNum,
                                Register VirtReg);
  void defineVirtReg(CgInstruction &MI, unsigned OpNum, CgRegister VirtReg,
                     bool LookAtPhysRegUses = false);
  void allocVirtReg(CgInstruction &inst, LiveReg &vreg_info, CgRegister hint,
                    bool LookAtPhysRegUses);

  void assignVirtToPhysReg(CgInstruction &inst, LiveReg &vreg_info,
                           MCRegister preg) {
    auto vreg = vreg_info.VirtReg;
    ZEN_ASSERT(vreg_info.PhysReg == 0);
    ZEN_ASSERT(preg != 0);
    vreg_info.PhysReg = preg;
    setPhysRegState(preg, vreg);
    // TODO: assignDanglingDebugValues
  }

  void setPhysRegState(MCPhysReg preg, unsigned new_state) {
    const auto &E = PhysRegUnits[preg];
    if (ZEN_LIKELY(E.Count == 1)) {
      RegUnitStates[E.Units[0]] = new_state;
      return;
    }
    if (ZEN_LIKELY(E.Count == 2)) {
      RegUnitStates[E.Units[0]] = new_state;
      RegUnitStates[E.Units[1]] = new_state;
      return;
    }
    for (MCRegUnitIterator unit(preg, TRI); unit.isValid(); ++unit)
      RegUnitStates[*unit] = new_state;
  }

  // Check if physreg is clobbered by instruction's regmask(s).
  bool isClobberedByRegMasks(MCPhysReg PhysReg) const {
    return llvm::any_of(RegMasks, [PhysReg](const uint32_t *Mask) {
      return CgOperand::clobbersPhysReg(Mask, PhysReg);
    });
  }

  /// Check if a physreg or any of its aliases are used in this instruction.
  bool isRegUsedInInstr(MCPhysReg PhysReg, bool LookAtPhysRegUses) const {
    if (LookAtPhysRegUses && isClobberedByRegMasks(PhysReg))
      return true;
    const auto &E = PhysRegUnits[PhysReg];
    if (ZEN_LIKELY(E.Count == 1)) {
      unsigned U = E.Units[0];
      return UsedInInstr.test(U) || (LookAtPhysRegUses && PhysRegUses.test(U));
    }
    if (ZEN_LIKELY(E.Count == 2)) {
      unsigned U0 = E.Units[0];
      unsigned U1 = E.Units[1];
      if (UsedInInstr.test(U0) || UsedInInstr.test(U1))
        return true;
      if (LookAtPhysRegUses && (PhysRegUses.test(U0) || PhysRegUses.test(U1)))
        return true;
      return false;
    }
    for (MCRegUnitIterator Units(PhysReg, TRI); Units.isValid(); ++Units) {
      if (UsedInInstr.test(*Units))
        return true;
      if (LookAtPhysRegUses && PhysRegUses.test(*Units))
        return true;
    }
    return false;
  }

  /// Mark a physreg as used in this instruction.
  void markRegUsedInInstr(MCPhysReg PhysReg) {
    const auto &E = PhysRegUnits[PhysReg];
    if (ZEN_LIKELY(E.Count == 1)) {
      UsedInInstr.set(E.Units[0]);
      return;
    }
    if (ZEN_LIKELY(E.Count == 2)) {
      UsedInInstr.set(E.Units[0]);
      UsedInInstr.set(E.Units[1]);
      return;
    }
    for (MCRegUnitIterator Units(PhysReg, TRI); Units.isValid(); ++Units)
      UsedInInstr.set(*Units);
  }

  /// Remove mark of physical register being used in the instruction.
  void unmarkRegUsedInInstr(MCPhysReg PhysReg) {
    const auto &E = PhysRegUnits[PhysReg];
    if (ZEN_LIKELY(E.Count == 1)) {
      UsedInInstr.resetBit(E.Units[0]);
      return;
    }
    if (ZEN_LIKELY(E.Count == 2)) {
      UsedInInstr.resetBit(E.Units[0]);
      UsedInInstr.resetBit(E.Units[1]);
      return;
    }
    for (MCRegUnitIterator Units(PhysReg, TRI); Units.isValid(); ++Units)
      UsedInInstr.resetBit(*Units);
  }

  /// Mark physical register as being used in a register use operand.
  /// This is only used by the special livethrough handling code.
  void markPhysRegUsedInInstr(MCPhysReg PhysReg) {
    const auto &E = PhysRegUnits[PhysReg];
    if (ZEN_LIKELY(E.Count == 1)) {
      PhysRegUses.set(E.Units[0]);
      return;
    }
    if (ZEN_LIKELY(E.Count == 2)) {
      PhysRegUses.set(E.Units[0]);
      PhysRegUses.set(E.Units[1]);
      return;
    }
    for (MCRegUnitIterator Units(PhysReg, TRI); Units.isValid(); ++Units)
      PhysRegUses.set(*Units);
  }

  bool isPhysRegFree(MCPhysReg PhysReg) const {
    const auto &E = PhysRegUnits[PhysReg];
    if (ZEN_LIKELY(E.Count == 1)) {
      return RegUnitStates[E.Units[0]] == regFree;
    }
    if (ZEN_LIKELY(E.Count == 2)) {
      return RegUnitStates[E.Units[0]] == regFree &&
             RegUnitStates[E.Units[1]] == regFree;
    }
    for (MCRegUnitIterator UI(PhysReg, TRI); UI.isValid(); ++UI) {
      if (RegUnitStates[*UI] != regFree)
        return false;
    }
    return true;
  }

  void setPhysReg(CgInstruction &MI, CgOperand &MO, MCPhysReg PhysReg) {
    if (!MO.getSubReg()) {
      MRI->setOperandReg(MO, PhysReg);
      return;
    }

    // Handle subregister index.
    MRI->setOperandReg(MO, PhysReg ? TRI->getSubReg(PhysReg, MO.getSubReg())
                                   : MCRegister());
    if (!MO.isDef()) {
      MO.setSubReg(0);
    }
  }

  LiveRegMap::iterator findLiveVirtReg(CgRegister vreg) {
    return LiveVirtRegs.find(Register::virtReg2Index(vreg));
  }

  LiveRegMap::const_iterator findLiveVirtReg(CgRegister vreg) const {
    return LiveVirtRegs.find(Register::virtReg2Index(vreg));
  }

  /// This allocates space for the specified virtual register to be held on
  /// the
  /// stack.
  int getStackSpaceFor(Register VirtReg) {
    unsigned Idx = Register::virtReg2Index(VirtReg);
    // Find the location Reg would belong...
    int SS = StackSlotForVirtReg[Idx];
    // Already has space allocated?
    if (SS != -1)
      return SS;

    // Allocate a new stack object for this spill location...
    const TargetRegisterClass &RC = *MRI->getRegClass(VirtReg);
    unsigned Size = TRI->getSpillSize(RC);
    Align Alignment = TRI->getSpillAlign(RC);
    int FrameIdx = MFI->CreateSpillStackObject(Size, Alignment);

    // Assign the slot.
    StackSlotForVirtReg[Idx] = FrameIdx;
    return FrameIdx;
  }

  /// Insert spill instruction for \p AssignedReg before \p Before. Update
  /// DBG_VALUEs with \p VirtReg operands with the stack slot.
  void spill(CgBasicBlock::iterator Before, Register VirtReg,
             MCPhysReg AssignedReg, bool Kill, bool LiveOut) {
    LLVM_DEBUG(dbgs() << "Spilling " << printReg(VirtReg, TRI) << " in "
                      << printReg(AssignedReg, TRI));
    int FI = getStackSpaceFor(VirtReg);
    LLVM_DEBUG(dbgs() << " to stack slot #" << FI << '\n');

    const TargetRegisterClass &RC = *MRI->getRegClass(VirtReg);
    _llvm_workaround->storeRegToStackSlot(*TII, *MBB, Before, AssignedReg, Kill,
                                          FI, &RC, TRI);
  }

  void reload(inst_iterator Before, Register VirtReg, MCPhysReg PhysReg) {
    int FI = getStackSpaceFor(VirtReg);
    const TargetRegisterClass &RC = *MRI->getRegClass(VirtReg);
    _llvm_workaround->loadRegFromStackSlot(*TII, *MBB, Before, PhysReg, FI, &RC,
                                           TRI);
  }

  /// Reload all currently assigned virtual registers.
  void reloadAtBegin(CgBasicBlock &MBB) {
    if (LiveVirtRegs.empty())
      return;
    CgBasicBlock::iterator InsertBefore = MBB.begin();

    for (const LiveReg &LR : LiveVirtRegs) {
      MCPhysReg PhysReg = LR.PhysReg;
      if (PhysReg == 0)
        continue;

      const auto &E = PhysRegUnits[PhysReg];
      unsigned FirstUnit =
          ZEN_LIKELY(E.Count >= 1 && E.Count <= 2)
              ? E.Units[0]
              : static_cast<unsigned>(*MCRegUnitIterator(PhysReg, TRI));
      if (RegUnitStates[FirstUnit] == regLiveIn)
        continue;
      reload(InsertBefore, LR.VirtReg, PhysReg);
    }
    LiveVirtRegs.clear();
  }

  Register traceCopies(Register VirtReg) const {
    return VRegCopyHint[Register::virtReg2Index(VirtReg)];
  }

  bool displaceUnit(CgInstruction &inst, unsigned Unit) {
    unsigned VirtReg = RegUnitStates[Unit];
    switch (VirtReg) {
    default: {
      LiveRegMap::iterator LRI = findLiveVirtReg(VirtReg);
      ZEN_ASSERT(LRI != LiveVirtRegs.end() && "datastructures in sync");
      auto ReloadBefore = std::next(inst.getIterator());
      reload(ReloadBefore, VirtReg, LRI->PhysReg);

      setPhysRegState(LRI->PhysReg, regFree);
      LRI->PhysReg = 0;
      LRI->Reloaded = true;
      return true;
    }
    case regPreAssigned:
      RegUnitStates[Unit] = regFree;
      return true;
    case regPinned:
    case regFree:
      return false;
    }
  }

  /// Mark PhysReg as reserved or free after spilling any virtregs. This is
  /// very similar to defineVirtReg except the physreg is reserved instead of
  /// allocated.
  bool displacePhysReg(CgInstruction &inst, MCPhysReg PhysReg) {
    const auto &E = PhysRegUnits[PhysReg];
    if (ZEN_LIKELY(E.Count == 1)) {
      return displaceUnit(inst, E.Units[0]);
    }
    if (ZEN_LIKELY(E.Count == 2)) {
      bool D0 = displaceUnit(inst, E.Units[0]);
      bool D1 = displaceUnit(inst, E.Units[1]);
      return D0 || D1;
    }
    bool displacedAny = false;
    for (MCRegUnitIterator UI(PhysReg, TRI); UI.isValid(); ++UI) {
      if (displaceUnit(inst, *UI))
        displacedAny = true;
    }
    return displacedAny;
  }

  void freePhysReg(MCPhysReg preg) {
    const auto &E = PhysRegUnits[preg];
    unsigned first_unit =
        ZEN_LIKELY(E.Count >= 1 && E.Count <= 2)
            ? E.Units[0]
            : static_cast<unsigned>(*MCRegUnitIterator(preg, TRI));
    unsigned state = RegUnitStates[first_unit];
    switch (state) {
    case regFree:
    case regPinned:
      break;
    case regPreAssigned:
      setPhysRegState(preg, regFree);
      break;
    default: {
      auto it = findLiveVirtReg(state);
      ZEN_ASSERT(it != LiveVirtRegs.end());
      setPhysRegState(preg, regFree);
      it->PhysReg = 0;
    }
    }
  }
};

void FastRA::Impl::allocVirtReg(CgInstruction &MI, LiveReg &LR,
                                CgRegister Hint0, bool LookAtPhysRegUses) {
  const CgRegister VirtReg = LR.VirtReg;
  ZEN_ASSERT(LR.PhysReg == 0);
  const TargetRegisterClass &RC = *(MRI->getRegClass(VirtReg));

  if (Hint0.isPhysical() && MRI->isAllocatable(Hint0) && RC.contains(Hint0) &&
      !isRegUsedInInstr(Hint0, LookAtPhysRegUses) && isPhysRegFree(Hint0)) {
    assignVirtToPhysReg(MI, LR, Hint0);
    return;
  } else {
    Hint0 = CgRegister();
  }

  // Try other hint.
  Register Hint1 = traceCopies(VirtReg);
  if (Hint1.isPhysical() && MRI->isAllocatable(Hint1) && RC.contains(Hint1) &&
      !isRegUsedInInstr(Hint1, LookAtPhysRegUses)) {
    // Take hint if the register is currently free.
    if (isPhysRegFree(Hint1)) {
      LLVM_DEBUG(dbgs() << "\tPreferred Register 0: " << printReg(Hint1, TRI)
                        << '\n');
      assignVirtToPhysReg(MI, LR, Hint1);
      return;
    } else {
      LLVM_DEBUG(dbgs() << "\tPreferred Register 1: " << printReg(Hint1, TRI)
                        << " occupied\n");
    }
  } else {
    Hint1 = Register();
  }

  MCPhysReg BestReg = 0;
  unsigned BestCost = spillImpossible;
  ArrayRef<MCPhysReg> CgAllocationOrder = RegClassInfo->getOrder(&RC);
  for (MCPhysReg PhysReg : CgAllocationOrder) {
    if (isRegUsedInInstr(PhysReg, LookAtPhysRegUses)) {
      continue;
    }

    unsigned Cost = calcSpillCost(PhysReg);
    if (Cost == 0) {
      assignVirtToPhysReg(MI, LR, PhysReg);
      return;
    }

    if (PhysReg == Hint0)
      Cost -= spillPrefBonus;

    if (Cost < BestCost) {
      BestReg = PhysReg;
      BestCost = Cost;
    }
  }

  if (!BestReg) {
    throw getError(ErrorCode::RegAllocFailed);
  }

  displacePhysReg(MI, BestReg);
  assignVirtToPhysReg(MI, LR, BestReg);
}

/// Variation of defineVirtReg() with special handling for livethrough regs
/// (tied or earlyclobber) that may interfere with preassigned uses.
void FastRA::Impl::defineLiveThroughVirtReg(CgInstruction &MI, unsigned OpNum,
                                            Register VirtReg) {
  LiveRegMap::iterator LRI = findLiveVirtReg(VirtReg);
  if (LRI != LiveVirtRegs.end()) {
    MCPhysReg PrevReg = LRI->PhysReg;
    if (PrevReg != 0 && isRegUsedInInstr(PrevReg, true)) {
      LLVM_DEBUG(dbgs() << "Need new assignment for " << printReg(PrevReg, TRI)
                        << " (tied/earlyclobber resolution)\n");
      freePhysReg(PrevReg);
      LRI->PhysReg = 0;
      allocVirtReg(MI, *LRI, 0, true);
      CgBasicBlock::iterator InsertBefore =
          std::next((CgBasicBlock::iterator)MI.getIterator());
      LLVM_DEBUG(dbgs() << "Copy " << printReg(LRI->PhysReg, TRI) << " to "
                        << printReg(PrevReg, TRI) << '\n');

      // BuildMI(*MBB, InsertBefore, MI.getDebugLoc(),
      //         TII->get(TargetOpcode::COPY), PrevReg)
      //     .addReg(LRI->PhysReg, llvm::RegState::Kill);
      SmallVector<CgOperand, 2> CopyOperands{
          CgOperand::createRegOperand(PrevReg, true),
          CgOperand::createRegOperand(LRI->PhysReg, false),
      };
      CgFunction *MF = MBB->getParent();
      MF->createCgInstruction(*MBB, InsertBefore, TII->get(TargetOpcode::COPY),
                              CopyOperands);
    }
    CgOperand &MO = MI.getOperand(OpNum);
    if (MO.getSubReg()) {
      LRI->LastUse = &MI;
    }
  }
  return defineVirtReg(MI, OpNum, VirtReg, true);
}

void FastRA::Impl::defineVirtReg(CgInstruction &MI, unsigned OpNum,
                                 CgRegister VirtReg, bool LookAtPhysRegUses) {
  ZEN_ASSERT(VirtReg.isVirtual() && "Not a virtual register");
  CgOperand &MO = MI.getOperand(OpNum);

  auto [LRI, inserted] = LiveVirtRegs.insert(LiveReg(VirtReg));
  if (inserted) {
    if (mayLiveOut(VirtReg)) {
      LRI->LiveOut = true;
    }
  }

  if (LRI->PhysReg == 0) {
    allocVirtReg(MI, *LRI, 0, LookAtPhysRegUses);
  } else {
    ZEN_ASSERT(!isRegUsedInInstr(LRI->PhysReg, LookAtPhysRegUses));
  }

  MCPhysReg PhysReg = LRI->PhysReg;
  ZEN_ASSERT(PhysReg != 0);

  if (LRI->Reloaded || LRI->LiveOut) {
    if (!MI.isImplicitDef()) {
      CgBasicBlock::iterator SpillBefore = std::next(MI.getIterator());
      LLVM_DEBUG(dbgs() << "Spill Reason: LO: " << LRI->LiveOut
                        << " RL: " << LRI->Reloaded << '\n');
      bool Kill = LRI->LastUse == nullptr;
      spill(SpillBefore, VirtReg, PhysReg, Kill, LRI->LiveOut);
      LRI->LastUse = nullptr;
    }
    LRI->LiveOut = false;
    LRI->Reloaded = false;
  }

  markRegUsedInInstr(PhysReg);
  setPhysReg(MI, MO, PhysReg);
}
void FastRA::Impl::useVirtReg(CgInstruction &MI, CgOperand &opnd,
                              CgRegister vreg) {
  auto [LRI, inserted] = LiveVirtRegs.insert(LiveReg(vreg));

  if (inserted) {
    if (mayLiveOut(vreg)) {
      LRI->LiveOut = true;
    }
  }

  if (LRI->PhysReg == 0) {
    CgRegister hint;
    // TODO, check with llvm
    if (MI.isCopy() && MI.getOperand(1).getSubReg() == 0) {
      hint = MI.getOperand(0).getReg();
      ZEN_ASSERT(hint);
    }
    allocVirtReg(MI, *LRI, hint, false);
  } else {
    // TODO:     assert((!MO.isKill() || LRI->LastUse == &MI) && "Invalid
    // kill flag");
  }

  ZEN_ASSERT(LRI->PhysReg);

  LRI->LastUse = &MI;

  markRegUsedInInstr(LRI->PhysReg);
  setPhysReg(MI, opnd, LRI->PhysReg);
}

void FastRA::Impl::allocateCgInstruction(CgInstruction &MI) {
  UsedInInstr.reset();
  RegMasks.clear();

  DefOperandIndexes.clear();
  VirtUseOperands.clear();
  bool HasPhysRegUse = false;
  bool HasDef = false;
  bool HasVRegDef = false;
  bool NeedToAssignLiveThroughs = false;

  // Classify virtual operands and apply pre-assigned register defs.
  for (unsigned I = 0, E = MI.getNumOperands(); I != E; ++I) {
    CgOperand &MO = MI.getOperand(I);
    if (!MO.isReg()) {
      if (MO.isRegMask())
        RegMasks.push_back(MO.getRegMask());
      continue;
    }

    Register Reg = MO.getReg();
    if (Reg.isVirtual() && !PinnedCSRs.empty()) {
      const MCPhysReg Pinned = VRegPinnedPhys[Register::virtReg2Index(Reg)];
      if (Pinned != 0) {
        MRI->setOperandReg(MO, Pinned);
        if (MO.isUse()) {
          MO.setIsKill(false);
        }
        continue;
      }
    }
    if (MO.isDef()) {
      DefOperandIndexes.push_back(I);
      if (Reg.isVirtual()) {
        HasDef = HasVRegDef = true;
        NeedToAssignLiveThroughs |= MO.isTied();
      }
    } else if (Reg.isVirtual()) {
      VirtUseOperands.push_back(&MO);
    }

    if (Reg.isPhysical() && !MRI->isReserved(Reg)) {
      if (MO.isDef()) {
        HasDef = true;
        definePhysReg(MI, Reg);
      }
      HasPhysRegUse |= MO.readsReg();
    }
  }

  if (HasDef) {
    // Tied defs cannot use a register pre-assigned for a use operand.
    if (NeedToAssignLiveThroughs) {
      PhysRegUses.reset();
      for (const CgOperand &MO : MI) {
        if (MO.isReg() && MO.getReg().isPhysical() && MO.readsReg())
          markPhysRegUsedInInstr(MO.getReg());
      }
    }

    if (HasVRegDef) {
      for (unsigned OpIdx : DefOperandIndexes) {
        const CgOperand &MO = MI.getOperand(OpIdx);
        Register Reg = MO.getReg();
        if (!Reg.isVirtual())
          continue;
        if (MO.isTied())
          defineLiveThroughVirtReg(MI, OpIdx, Reg);
        else
          defineVirtReg(MI, OpIdx, Reg);
      }
    }

    // Free registers occupied by defs.
    // Iterate operands in reverse order, so we see the implicit super
    // register defs first (we added them earlier in case of
    // <def,read-undef>).
    for (unsigned OpIdx : reverse(DefOperandIndexes)) {
      CgOperand &MO = MI.getOperand(OpIdx);

      // subreg defs don't free the full register. We left the subreg
      // number around as a marker in setPhysReg() to recognize this case
      // here.
      if (MO.getSubReg() != 0) {
        MO.setSubReg(0);
        continue;
      }

      ZEN_ASSERT((!MO.isTied() || !isClobberedByRegMasks(MO.getReg())) &&
                 "tied def assigned to clobbered register");
      // Do not free tied operands
      if (MO.isTied()) {
        continue;
      }
      auto Reg = MO.getReg();
      if (!Reg) {
        continue;
      }
      ZEN_ASSERT(Reg.isPhysical());
      if (MRI->isReserved(Reg)) {
        continue;
      }
      freePhysReg(Reg);
      unmarkRegUsedInInstr(Reg);
    }
  }

  // Displace clobbered registers.
  if (!RegMasks.empty()) {
    // MRI bookkeeping.
    for (const auto *RM : RegMasks) {
      MRI->addPhysRegsUsedFromRegMask(RM);
    }

    // Spilled values remain in LiveVirtRegs with PhysReg == 0. Scanning all
    // of them at every call can become quadratic in a long block. For large
    // sets, discover assigned values through the bounded physical-unit map.
    if (LiveVirtRegs.size() > RegUnitStates.size()) {
      SmallVector<LiveReg *, 16> Clobbered;
      for (unsigned State : RegUnitStates) {
        if (!Register::isVirtualRegister(State))
          continue;
        auto LRI = findLiveVirtReg(State);
        ZEN_ASSERT(LRI != LiveVirtRegs.end());
        MCPhysReg PhysReg = LRI->PhysReg;
        if (PhysReg != 0 && isClobberedByRegMasks(PhysReg))
          Clobbered.push_back(&*LRI);
      }
      // SparseSet's dense entries are contiguous. Preserve the original scan
      // order and handle multi-unit physical registers only once. Displacement
      // clears assignments but does not insert/erase LiveVirtRegs entries.
      llvm::sort(Clobbered);
      Clobbered.erase(std::unique(Clobbered.begin(), Clobbered.end()),
                      Clobbered.end());
      for (const LiveReg *LR : Clobbered) {
        if (LR->PhysReg != 0)
          displacePhysReg(MI, LR->PhysReg);
      }
    } else {
      for (const LiveReg &LR : LiveVirtRegs) {
        MCPhysReg PhysReg = LR.PhysReg;
        if (PhysReg != 0 && isClobberedByRegMasks(PhysReg)) {
          displacePhysReg(MI, PhysReg);
        }
      }
    }
  }

  // Apply pre-assigned register uses to state.
  if (HasPhysRegUse) {
    for (CgOperand &MO : MI) {
      if (!MO.isReg() || !MO.readsReg()) {
        continue;
      }
      Register Reg = MO.getReg();
      if (!Reg.isPhysical()) {
        continue;
      }
      if (MRI->isReserved(Reg) || anyPhysUnitInBitSet(PinnedPhysUnits, Reg)) {
        continue;
      }
      usePhysReg(MI, Reg);
    }
  }

  // Def allocation rewrites only def operands. Virtual uses still have their
  // original registers and can be visited in their original order.
  for (CgOperand *MO : VirtUseOperands) {
    Register Reg = MO->getReg();
    ZEN_ASSERT(MO->readsReg() && "reading use");
    useVirtReg(MI, *MO, Reg);
  }

  // process coalescing regs
  if (MI.isCopy() && MI.getOperand(0).getReg() == MI.getOperand(1).getReg() &&
      MI.getNumOperands() == 2) {
    coalesced.push_back(&MI);
  }
}

FastRA::FastRA() : _impl(new Impl()) {}
FastRA::FastRA(CgFunction &MF) : _impl(new Impl()) { runOnCgFunction(MF); }
FastRA::~FastRA() = default;

void FastRA::runOnCgFunction(CgFunction &cg_func) {
  _impl->runOnCgFunction(cg_func);
}
