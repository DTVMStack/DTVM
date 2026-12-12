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

  // These sets use membership queries only. Register units have dense IDs.
  SmallUnitBitSet UsedInInstr;
  SmallUnitBitSet PhysRegUses;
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
  uint32_t CurSelfLoopGen = 0;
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
  }

  void precomputeVRegInfo(CgFunction &cg_func, unsigned NumVirtRegs) {
    constexpr unsigned MaxRetainedVRegs = 16384;
    if (VRegBlock.capacity() > MaxRetainedVRegs && NumVirtRegs <= 4096) {
      std::vector<const CgBasicBlock *>().swap(VRegBlock);
      std::vector<MCPhysReg>().swap(VRegCopyHint);
      std::vector<Register>().swap(VRegCopySrc);
      std::vector<uint8_t>().swap(VRegDefCount);
      std::vector<uint32_t>().swap(VRegSelfLoopDefGen);
      CurSelfLoopGen = 0;
    }
    VRegBlock.assign(NumVirtRegs, nullptr);
    VRegCopyHint.assign(NumVirtRegs, 0);
    VRegCopySrc.assign(NumVirtRegs, Register());
    VRegDefCount.assign(NumVirtRegs, 0);
    CopyHintWorklist.clear();

    for (const CgBasicBlock *BB : cg_func) {
      const bool IsSelfLoop = BB->isSuccessor(BB);
      if (IsSelfLoop) {
        if (VRegSelfLoopDefGen.size() < NumVirtRegs) {
          VRegSelfLoopDefGen.resize(NumVirtRegs, 0);
        }
        ++CurSelfLoopGen;
        if (CurSelfLoopGen == 0) {
          std::fill(VRegSelfLoopDefGen.begin(), VRegSelfLoopDefGen.end(), 0);
          CurSelfLoopGen = 1;
        }
      }

      for (const CgInstruction &MI : *BB) {
        if (IsSelfLoop) {
          for (const CgOperand &MO : MI) {
            if (!MO.isReg())
              continue;
            Register Reg = MO.getReg();
            if (!Reg.isVirtual())
              continue;
            unsigned Idx = Register::virtReg2Index(Reg);
            if (MO.readsReg() && VRegSelfLoopDefGen[Idx] != CurSelfLoopGen) {
              MayLiveAcrossBlocks.set(Idx);
            }
          }
        }

        for (const CgOperand &MO : MI) {
          if (!MO.isReg())
            continue;
          Register Reg = MO.getReg();
          if (!Reg.isVirtual())
            continue;
          unsigned Idx = Register::virtReg2Index(Reg);
          const CgBasicBlock *PrevBB = VRegBlock[Idx];
          if (PrevBB == nullptr) {
            VRegBlock[Idx] = BB;
          } else if (PrevBB != BB) {
            MayLiveAcrossBlocks.set(Idx);
          }
          if (MO.isDef()) {
            if (VRegDefCount[Idx] < 2)
              ++VRegDefCount[Idx];
            if (IsSelfLoop)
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
    RegUnitStates.assign(NumRegUnits, regFree);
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
      !isRegUsedInInstr(Hint0, LookAtPhysRegUses)) {
    ZEN_ASSERT(isPhysRegFree(Hint0));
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
      if (MRI->isReserved(Reg)) {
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
