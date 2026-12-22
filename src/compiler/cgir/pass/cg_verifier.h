// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_COMPILER_CGIR_PASS_CG_VERIFIER_H
#define ZEN_COMPILER_CGIR_PASS_CG_VERIFIER_H

#include "compiler/cgir/cg_basic_block.h"
#include "compiler/cgir/cg_function.h"
#include "compiler/cgir/cg_instruction.h"
#include "compiler/cgir/cg_operand.h"
#include "compiler/cgir/pass/cg_frame_info.h"
#include "compiler/cgir/pass/cg_register_info.h"
#include "compiler/context.h"
#include "compiler/llvm-prebuild/Target/X86/X86InstrInfo.h"
#include "compiler/llvm-prebuild/Target/X86/X86RegisterInfo.h"
#include "llvm/ADT/BitVector.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/CodeGen/TargetFrameLowering.h"
#include "llvm/CodeGen/TargetInstrInfo.h"
#include "llvm/CodeGen/TargetRegisterInfo.h"
#include "llvm/Support/raw_ostream.h"

// Post-RA x86-64 CgIR verifier.
// Design reference:
//   Modeled after LLVM's `MachineVerifier` post-RA checks (CFG pred/succ
//   consistency, no leftover vregs/PHIs/FrameIndices, reserved & callee-saved
//   register discipline, forward def-before-use with call RegMask clobbers,
//   and EFLAGS liveness).
#include <algorithm>
#include <queue>
#include <string>
#include <vector>

namespace COMPILER {

/// Header-only post-RA CgIR symbolic, liveness, EFLAGS, and ABI verifier
/// inspired by Cranelift's regalloc2::checker.
class CgVerifier {
public:
  struct Options {
    bool CheckCFG = true;
    bool CheckVirtRegs = true;
    bool CheckReservedRegs = true;
    bool CheckDefUse = true;
    bool CheckLiveIns = true;
    bool CheckEFlags = true;
    bool CheckCSRSymmetry = true;
  };

  static bool verifyFunction(const CgFunction &MF,
                             std::string *ErrMsg = nullptr) {
    return verifyFunction(MF, ErrMsg, Options());
  }

  static bool verifyFunction(const CgFunction &MF, std::string *ErrMsg,
                             const Options &Opts) {
    Impl Verifier(MF, Opts);
    const bool Ok = Verifier.run();
    if (!Ok && ErrMsg != nullptr) {
      *ErrMsg = Verifier.Error;
    }
    return Ok;
  }

  static bool verifyFunction(const CgFunction &MF, llvm::raw_ostream &OS) {
    return verifyFunction(MF, OS, Options());
  }

  static bool verifyFunction(const CgFunction &MF, llvm::raw_ostream &OS,
                             const Options &Opts) {
    std::string Err;
    if (!verifyFunction(MF, &Err, Opts)) {
      OS << "[CgVerifier] " << Err << "\n";
      return false;
    }
    return true;
  }

private:
  class Impl {
  public:
    Impl(const CgFunction &MF, const Options &Opts)
        : MF(MF), Opts(Opts), MRI(MF.getRegInfo()), TRI(&MF.getRegisterInfo()),
          TII(&MF.getTargetInstrInfo()) {}

    std::string Error;

    bool run() {
      if (MF.size() == 0) {
        return fail("CgFunction has zero basic blocks");
      }

      const size_t NumBBs = MF.size();
      BBIndex.reserve(NumBBs);
      size_t Index = 0;
      for (const CgBasicBlock *BB : MF) {
        if (BB == nullptr) {
          return fail("null CgBasicBlock in CgFunction");
        }
        if (BB->getParent() != &MF) {
          return fail("CgBasicBlock parent mismatch in BB #" +
                      std::to_string(BB->getNumber()));
        }
        if (BB->getNumber() != Index) {
          return fail("CgBasicBlock number mismatch: expected " +
                      std::to_string(Index) + ", got " +
                      std::to_string(BB->getNumber()));
        }
        if (!BBIndex.try_emplace(BB, Index).second) {
          return fail("duplicate CgBasicBlock pointer in CgFunction");
        }
        ++Index;
      }

      if (Opts.CheckCFG && !verifyCFG()) {
        return false;
      }
      if (Opts.CheckVirtRegs && !verifyNoVirtRegsOrUnresolvedFI()) {
        return false;
      }
      if (Opts.CheckReservedRegs && !verifyReservedRegs()) {
        return false;
      }
      if (Opts.CheckCSRSymmetry && !verifyCSRSymmetry()) {
        return false;
      }
      if ((Opts.CheckDefUse || Opts.CheckLiveIns || Opts.CheckEFlags) &&
          !verifySymbolicDataflow()) {
        return false;
      }
      return true;
    }

  private:
    const CgFunction &MF;
    const Options &Opts;
    const CgRegisterInfo &MRI;
    const TargetRegisterInfo *TRI = nullptr;
    const TargetInstrInfo *TII = nullptr;
    llvm::DenseMap<const CgBasicBlock *, size_t> BBIndex;
    llvm::DenseMap<const uint32_t *, llvm::BitVector> RegMaskUnitCache;

    bool fail(const std::string &Msg) {
      if (Error.empty()) {
        Error = Msg;
      }
      return false;
    }

    static std::string regName(MCRegister Reg, const TargetRegisterInfo *TRI) {
      if (!Reg.isValid()) {
        return "noreg";
      }
      if (const char *Name = TRI->getName(Reg)) {
        return Name;
      }
      return "phys#" + std::to_string(Reg.id());
    }

    static bool isStackPointerReg(MCRegister Reg,
                                  const TargetRegisterInfo *TRI) {
      return Reg.isValid() && TRI->regsOverlap(Reg, llvm::X86::RSP);
    }

    static bool isSPAdjustOpcode(unsigned Opc) {
      switch (Opc) {
      case llvm::X86::ADD64ri8:
      case llvm::X86::ADD64ri32:
      case llvm::X86::SUB64ri8:
      case llvm::X86::SUB64ri32:
      case llvm::X86::ADD32ri8:
      case llvm::X86::ADD32ri:
      case llvm::X86::SUB32ri8:
      case llvm::X86::SUB32ri:
      case llvm::X86::LEA64r:
      case llvm::X86::LEA32r:
      case llvm::X86::LEA64_32r:
        return true;
      default:
        return false;
      }
    }

    static bool isSPAdjustmentInst(const CgInstruction &MI,
                                   const TargetRegisterInfo *TRI) {
      if (!isSPAdjustOpcode(MI.getOpcode()) || MI.getNumOperands() < 2) {
        return false;
      }
      const CgOperand &Op0 = MI.getOperand(0);
      const CgOperand &Op1 = MI.getOperand(1);
      return Op0.isReg() && Op1.isReg() &&
             isStackPointerReg(Op0.getReg(), TRI) &&
             isStackPointerReg(Op1.getReg(), TRI);
    }

    static bool isExplicitDef(const CgInstruction &MI, unsigned OpIdx,
                              const CgOperand &MO) {
      if (!MO.isReg()) {
        return false;
      }
      if (MO.isDef()) {
        return !MO.isImplicit();
      }
      return !MO.isImplicit() && OpIdx < MI.getNumExplicitDefs();
    }

    static bool isAnyDef(const CgInstruction &MI, unsigned OpIdx,
                         const CgOperand &MO) {
      if (!MO.isReg()) {
        return false;
      }
      if (MO.isDef()) {
        return true;
      }
      return !MO.isImplicit() && OpIdx < MI.getNumExplicitDefs();
    }

    static bool isCMOVOpcode(unsigned Opc) {
      switch (Opc) {
      case llvm::X86::CMOV16rr:
      case llvm::X86::CMOV32rr:
      case llvm::X86::CMOV64rr:
      case llvm::X86::CMOV16rm:
      case llvm::X86::CMOV32rm:
      case llvm::X86::CMOV64rm:
        return true;
      default:
        return false;
      }
    }

    static bool isFlagConsumerOpcode(unsigned Opc) {
      switch (Opc) {
      case llvm::X86::JCC_1:
      case llvm::X86::SETCCr:
      case llvm::X86::ADC8rr:
      case llvm::X86::ADC16rr:
      case llvm::X86::ADC32rr:
      case llvm::X86::ADC64rr:
      case llvm::X86::ADC8ri:
      case llvm::X86::ADC16ri:
      case llvm::X86::ADC32ri:
      case llvm::X86::ADC64ri32:
      case llvm::X86::ADCX32rr:
      case llvm::X86::ADCX64rr:
      case llvm::X86::SBB8rr:
      case llvm::X86::SBB16rr:
      case llvm::X86::SBB32rr:
      case llvm::X86::SBB64rr:
      case llvm::X86::SBB8ri:
      case llvm::X86::SBB16ri:
      case llvm::X86::SBB32ri:
      case llvm::X86::SBB64ri32:
        return true;
      default:
        return isCMOVOpcode(Opc);
      }
    }

    bool verifyCFG() {
      const auto &JumpTables = MF.getJumpTables();
      for (const CgBasicBlock *BB : MF) {
        for (const CgBasicBlock *Succ : BB->successors()) {
          if (Succ == nullptr || BBIndex.count(Succ) == 0) {
            return fail("BB #" + std::to_string(BB->getNumber()) +
                        " has invalid successor");
          }
          const size_t SuccCountInBB =
              std::count(BB->succ_begin(), BB->succ_end(), Succ);
          const size_t BBCountInSucc =
              std::count(Succ->pred_begin(), Succ->pred_end(), BB);
          if (SuccCountInBB != BBCountInSucc) {
            return fail("CFG pred/succ asymmetry between BB #" +
                        std::to_string(BB->getNumber()) + " and BB #" +
                        std::to_string(Succ->getNumber()));
          }
        }
        for (const CgBasicBlock *Pred : BB->predecessors()) {
          if (Pred == nullptr || BBIndex.count(Pred) == 0) {
            return fail("BB #" + std::to_string(BB->getNumber()) +
                        " has invalid predecessor");
          }
          if (!Pred->isSuccessor(BB)) {
            return fail("CFG pred/succ asymmetry: BB #" +
                        std::to_string(Pred->getNumber()) + " is pred of BB #" +
                        std::to_string(BB->getNumber()) +
                        " but not vice versa");
          }
        }

        bool SeenTerminator = false;
        for (const CgInstruction &MI : *BB) {
          if (MI.getParent() != BB) {
            return fail("CgInstruction parent mismatch in BB #" +
                        std::to_string(BB->getNumber()));
          }
          if (MI.isDebugOrPseudoInstr() || MI.isPosition()) {
            continue;
          }
          if (SeenTerminator && !MI.isTerminator()) {
            return fail("non-terminator instruction after terminator in BB #" +
                        std::to_string(BB->getNumber()));
          }
          if (MI.isTerminator()) {
            SeenTerminator = true;
          }
          if (MI.isBranch()) {
            for (const CgOperand &MO : MI.operands()) {
              if (MO.isMBB()) {
                const CgBasicBlock *Target = MO.getMBB();
                if (Target == nullptr || BBIndex.count(Target) == 0) {
                  return fail("branch target MBB is not in CgFunction (BB #" +
                              std::to_string(BB->getNumber()) + ")");
                }
                if (!BB->isSuccessor(Target)) {
                  return fail("branch target BB #" +
                              std::to_string(Target->getNumber()) +
                              " missing from successors of BB #" +
                              std::to_string(BB->getNumber()));
                }
              } else if (MO.isJTI()) {
                const int JTI = MO.getIndex();
                if (JTI < 0 || static_cast<size_t>(JTI) >= JumpTables.size()) {
                  return fail("invalid JTI in BB #" +
                              std::to_string(BB->getNumber()));
                }
                for (const CgBasicBlock *Target : JumpTables[JTI]) {
                  if (Target == nullptr || BBIndex.count(Target) == 0 ||
                      !BB->isSuccessor(Target)) {
                    return fail("jump table target missing from CFG successors "
                                "of BB #" +
                                std::to_string(BB->getNumber()));
                  }
                }
              }
            }
          }
        }
      }
      return true;
    }

    bool verifyNoVirtRegsOrUnresolvedFI() {
      const unsigned NumPhysRegs = TRI->getNumRegs();
      for (const CgBasicBlock *BB : MF) {
        for (const CgInstruction &MI : *BB) {
          if (MI.isPHI()) {
            return fail("uneliminated PHI remains in BB #" +
                        std::to_string(BB->getNumber()));
          }
          for (const CgOperand &MO : MI.operands()) {
            if (MO.isFI()) {
              return fail("unresolved FrameIndex remains post-PEI in BB #" +
                          std::to_string(BB->getNumber()));
            }
            if (!MO.isReg()) {
              continue;
            }
            const CgRegister Reg = MO.getReg();
            if (Reg.isVirtual()) {
              return fail("virtual register %vreg" +
                          std::to_string(Register::virtReg2Index(Reg)) +
                          " remains post-RA in BB #" +
                          std::to_string(BB->getNumber()));
            }
            if (Reg.isValid()) {
              if (!Reg.isPhysical() || Reg.id() >= NumPhysRegs) {
                return fail("invalid physical register id " +
                            std::to_string(Reg.id()) + " in BB #" +
                            std::to_string(BB->getNumber()));
              }
            }
          }
        }
      }
      return true;
    }

    bool verifyReservedRegs() {
      const llvm::BitVector &Reserved =
          MF.getContext().getCachedReservedRegs(MF);
      for (const CgBasicBlock *BB : MF) {
        for (const CgInstruction &MI : *BB) {
          if (MI.getFlag(CgInstruction::FrameSetup) ||
              MI.getFlag(CgInstruction::FrameDestroy) ||
              MI.isDebugOrPseudoInstr() || MI.isPosition() ||
              isSPAdjustmentInst(MI, TRI)) {
            continue;
          }
          for (unsigned I = 0, E = MI.getNumOperands(); I < E; ++I) {
            const CgOperand &MO = MI.getOperand(I);
            if (!isExplicitDef(MI, I, MO)) {
              continue;
            }
            const CgRegister Reg = MO.getReg();
            if (Reg.isValid() && Reg.isPhysical() && Reserved.test(Reg.id())) {
              return fail("illegal write to reserved register " +
                          regName(Reg.asMCReg(), TRI) + " in BB #" +
                          std::to_string(BB->getNumber()));
            }
          }
        }
      }
      return true;
    }

    bool isCSROrAlias(MCRegister Reg,
                      const llvm::SmallVectorImpl<MCPhysReg> &CSRs) const {
      for (MCPhysReg CSR : CSRs) {
        if (TRI->regsOverlap(Reg, CSR)) {
          return true;
        }
      }
      return false;
    }

    MCPhysReg
    findCanonicalCSR(MCRegister Reg,
                     const llvm::SmallVectorImpl<MCPhysReg> &CSRs) const {
      for (MCPhysReg CSR : CSRs) {
        if (TRI->regsOverlap(Reg, CSR)) {
          return CSR;
        }
      }
      return 0;
    }

    bool verifyCSRSymmetry() {
      const MCPhysReg *RawCSRs = MRI.getCalleeSavedRegs();
      if (!RawCSRs || RawCSRs[0] == 0) {
        return true;
      }

      llvm::SmallVector<MCPhysReg, 8> CSRList;
      for (const MCPhysReg *P = RawCSRs; *P; ++P) {
        CSRList.push_back(*P);
      }

      const CgBasicBlock &Entry = MF.front();
      llvm::SmallVector<MCPhysReg, 8> EntryPushedCSRs;
      llvm::SmallVector<MCPhysReg, 8> EntrySpilledCSRs;

      for (const CgInstruction &MI : Entry) {
        if (!MI.getFlag(CgInstruction::FrameSetup)) {
          continue;
        }
        const unsigned Opc = MI.getOpcode();
        if (Opc == llvm::X86::PUSH64r || Opc == llvm::X86::PUSH32r) {
          if (MI.getNumOperands() >= 1 && MI.getOperand(0).isReg()) {
            const CgRegister Reg = MI.getOperand(0).getReg();
            if (Reg.isValid()) {
              if (MCPhysReg CSR = findCanonicalCSR(Reg.asMCReg(), CSRList)) {
                EntryPushedCSRs.push_back(CSR);
              }
            }
          }
        } else if (MI.mayStore() && MI.getNumOperands() >= 6 &&
                   MI.getOperand(5).isReg()) {
          const CgRegister Reg = MI.getOperand(5).getReg();
          if (Reg.isValid()) {
            if (MCPhysReg CSR = findCanonicalCSR(Reg.asMCReg(), CSRList)) {
              EntrySpilledCSRs.push_back(CSR);
            }
          }
        }
      }

      // Every non-RBP CSR modified in the function body must be saved in Entry.
      llvm::SmallPtrSet<const CgBasicBlock *, 16> Reachable;
      computeReachableBlocks(Reachable);
      for (const CgBasicBlock *BB : MF) {
        if (!Reachable.count(BB)) {
          continue;
        }
        for (const CgInstruction &MI : *BB) {
          if (MI.getFlag(CgInstruction::FrameSetup) ||
              MI.getFlag(CgInstruction::FrameDestroy) ||
              MI.isDebugOrPseudoInstr() || MI.isPosition()) {
            continue;
          }
          for (unsigned I = 0, E = MI.getNumOperands(); I < E; ++I) {
            const CgOperand &MO = MI.getOperand(I);
            if (!isAnyDef(MI, I, MO)) {
              continue;
            }
            const CgRegister Reg = MO.getReg();
            if (!Reg.isValid() || !Reg.isPhysical()) {
              continue;
            }
            MCPhysReg CSR = findCanonicalCSR(Reg.asMCReg(), CSRList);
            if (CSR == 0 || CSR == llvm::X86::RBP) {
              continue;
            }
            if (!llvm::is_contained(EntryPushedCSRs, CSR) &&
                !llvm::is_contained(EntrySpilledCSRs, CSR)) {
              return fail("callee-saved register " + regName(CSR, TRI) +
                          " modified in BB #" +
                          std::to_string(BB->getNumber()) +
                          " without Entry prologue save");
            }
          }
        }
      }

      // Every reachable return block must restore CSRs symmetrically.
      for (const CgBasicBlock *BB : MF) {
        if (!Reachable.count(BB) || !BB->isReturnBlock()) {
          continue;
        }
        llvm::SmallVector<MCPhysReg, 8> RetPoppedCSRs;
        llvm::SmallVector<MCPhysReg, 8> RetReloadedCSRs;
        for (const CgInstruction &MI : *BB) {
          const unsigned Opc = MI.getOpcode();
          if ((Opc == llvm::X86::POP64r || Opc == llvm::X86::POP32r) &&
              MI.getFlag(CgInstruction::FrameDestroy) &&
              MI.getNumOperands() >= 1 && MI.getOperand(0).isReg()) {
            const CgRegister Reg = MI.getOperand(0).getReg();
            if (Reg.isValid()) {
              if (MCPhysReg CSR = findCanonicalCSR(Reg.asMCReg(), CSRList)) {
                RetPoppedCSRs.push_back(CSR);
              }
            }
          } else if (MI.getFlag(CgInstruction::FrameDestroy) && MI.mayLoad() &&
                     MI.getNumOperands() >= 1 && MI.getOperand(0).isReg()) {
            const CgRegister Reg = MI.getOperand(0).getReg();
            if (Reg.isValid()) {
              if (MCPhysReg CSR = findCanonicalCSR(Reg.asMCReg(), CSRList)) {
                RetReloadedCSRs.push_back(CSR);
              }
            }
          }
        }

        if (RetPoppedCSRs.size() != EntryPushedCSRs.size() ||
            !std::equal(RetPoppedCSRs.begin(), RetPoppedCSRs.end(),
                        EntryPushedCSRs.rbegin())) {
          return fail("SysV CSR push/pop asymmetry between Entry and Return "
                      "BB #" +
                      std::to_string(BB->getNumber()));
        }
        if (RetReloadedCSRs.size() != EntrySpilledCSRs.size()) {
          return fail("SysV CSR spill/reload asymmetry between Entry and "
                      "Return BB #" +
                      std::to_string(BB->getNumber()));
        }
      }

      return true;
    }

    void computeReachableBlocks(
        llvm::SmallPtrSetImpl<const CgBasicBlock *> &Reachable) const {
      std::queue<const CgBasicBlock *> Work;
      const CgBasicBlock *Entry = &MF.front();
      Reachable.insert(Entry);
      Work.push(Entry);
      while (!Work.empty()) {
        const CgBasicBlock *BB = Work.front();
        Work.pop();
        for (const CgBasicBlock *Succ : BB->successors()) {
          if (Reachable.insert(Succ).second) {
            Work.push(Succ);
          }
        }
      }
    }

    const llvm::BitVector &
    getPreservedUnitsForRegMask(const uint32_t *Mask, unsigned NumUnits,
                                const llvm::BitVector &Reserved) {
      auto It = RegMaskUnitCache.find(Mask);
      if (It != RegMaskUnitCache.end()) {
        return It->second;
      }
      llvm::BitVector Preserved(NumUnits, false);
      const unsigned NumPhysRegs = TRI->getNumRegs();
      for (unsigned R = 1; R < NumPhysRegs; ++R) {
        if (Reserved.test(R) || !CgOperand::clobbersPhysReg(Mask, R)) {
          for (MCRegUnitIterator UI(R, TRI); UI.isValid(); ++UI) {
            Preserved.set(*UI);
          }
        }
      }
      auto [InsertedIt, _] =
          RegMaskUnitCache.try_emplace(Mask, std::move(Preserved));
      return InsertedIt->second;
    }

    void setRegUnits(llvm::BitVector &Units, MCRegister Reg) const {
      for (MCRegUnitIterator UI(Reg, TRI); UI.isValid(); ++UI) {
        Units.set(*UI);
      }
    }

    bool allRegUnitsSet(const llvm::BitVector &Units, MCRegister Reg) const {
      for (MCRegUnitIterator UI(Reg, TRI); UI.isValid(); ++UI) {
        if (!Units.test(*UI)) {
          return false;
        }
      }
      return true;
    }

    bool verifySymbolicDataflow() {
      const size_t NumBBs = MF.size();
      const unsigned NumUnits = TRI->getNumRegUnits();
      const llvm::BitVector &Reserved =
          MF.getContext().getCachedReservedRegs(MF);

      llvm::SmallPtrSet<const CgBasicBlock *, 16> Reachable;
      computeReachableBlocks(Reachable);

      // Compute RPO order over reachable blocks for fast convergence.
      std::vector<const CgBasicBlock *> PostOrder;
      PostOrder.reserve(Reachable.size());
      llvm::SmallPtrSet<const CgBasicBlock *, 16> Visited;
      struct Frame {
        const CgBasicBlock *BB;
        CgBasicBlock::const_succ_iterator It;
      };
      std::vector<Frame> Stack;
      const CgBasicBlock *Entry = &MF.front();
      Visited.insert(Entry);
      Stack.push_back({Entry, Entry->succ_begin()});
      while (!Stack.empty()) {
        auto &Top = Stack.back();
        if (Top.It != Top.BB->succ_end()) {
          const CgBasicBlock *Succ = *Top.It++;
          if (Visited.insert(Succ).second) {
            Stack.push_back({Succ, Succ->succ_begin()});
          }
        } else {
          PostOrder.push_back(Top.BB);
          Stack.pop_back();
        }
      }
      std::vector<const CgBasicBlock *> RPO(PostOrder.rbegin(),
                                            PostOrder.rend());

      llvm::BitVector EntryUnits(NumUnits, false);
      const unsigned NumPhysRegs = TRI->getNumRegs();
      for (unsigned R = 1; R < NumPhysRegs; ++R) {
        if (Reserved.test(R)) {
          setRegUnits(EntryUnits, R);
        }
      }
      for (const auto &LI : Entry->liveins()) {
        if (LI.PhysReg != llvm::X86::EFLAGS) {
          setRegUnits(EntryUnits, LI.PhysReg);
        }
      }
      for (const auto &LI : MRI.liveins()) {
        if (LI.first != llvm::X86::EFLAGS) {
          setRegUnits(EntryUnits, LI.first);
        }
      }
      if (const MCPhysReg *CSRegs = MRI.getCalleeSavedRegs()) {
        for (const MCPhysReg *P = CSRegs; *P; ++P) {
          setRegUnits(EntryUnits, *P);
        }
      }

      std::vector<llvm::BitVector> OutUnits(NumBBs,
                                            llvm::BitVector(NumUnits, true));
      std::vector<bool> OutEFlags(NumBBs, true);

      auto stepBlock = [&](const CgBasicBlock *BB, llvm::BitVector Units,
                           bool EFlagsLive, bool EnforceChecks) -> bool {
        const std::string BBTail = " in BB #" + std::to_string(BB->getNumber());
        if (EnforceChecks && Opts.CheckLiveIns && BB != Entry) {
          for (const auto &LI : BB->liveins()) {
            if (LI.PhysReg == llvm::X86::EFLAGS) {
              if (Opts.CheckEFlags && !EFlagsLive) {
                return fail("EFLAGS listed in liveins but not live on all "
                            "predecessor paths" +
                            BBTail);
              }
              continue;
            }
            if (Reserved.test(LI.PhysReg)) {
              continue;
            }
            if (!allRegUnitsSet(Units, LI.PhysReg)) {
              return fail("MBB live-in physical register " +
                          regName(LI.PhysReg, TRI) +
                          " is not defined on all predecessor paths" + BBTail);
            }
          }
        }

        for (const CgInstruction &MI : *BB) {
          if (MI.isDebugInstr() || MI.isPosition()) {
            continue;
          }
          const unsigned Opc = MI.getOpcode();
          const bool IsFrameSetupPush =
              MI.getFlag(CgInstruction::FrameSetup) &&
              (Opc == llvm::X86::PUSH64r || Opc == llvm::X86::PUSH32r);
          const bool IsFrameDestroyPop =
              MI.getFlag(CgInstruction::FrameDestroy) &&
              (Opc == llvm::X86::POP64r || Opc == llvm::X86::POP32r);
          const bool IsSPAdjust = isSPAdjustmentInst(MI, TRI);

          // 1. Check register reads before defs and regmask clobbers.
          if (EnforceChecks && Opts.CheckDefUse && !MI.isKill() &&
              !IsFrameSetupPush && !IsFrameDestroyPop) {
            for (unsigned I = 0, E = MI.getNumOperands(); I < E; ++I) {
              const CgOperand &MO = MI.getOperand(I);
              if (!MO.isReg() || !MO.readsReg()) {
                continue;
              }
              if (IsSPAdjust && I == 0) {
                continue;
              }
              const CgRegister Reg = MO.getReg();
              if (!Reg.isValid() || !Reg.isPhysical()) {
                continue;
              }
              if (Reg.id() == llvm::X86::EFLAGS) {
                continue;
              }
              if (!allRegUnitsSet(Units, Reg.asMCReg())) {
                return fail("physical register " + regName(Reg.asMCReg(), TRI) +
                            " read before definition or after clobber" +
                            BBTail);
              }
            }
          }

          // 2. Check EFLAGS consumers before EFLAGS defs/clobbers.
          const bool IsMovZeroClobber = (Opc == llvm::X86::MOV32r0);
          if (EnforceChecks && Opts.CheckEFlags && !IsMovZeroClobber &&
              !MI.isCopyLike() && !MI.isImplicitDef() && !MI.isKill()) {
            const bool ReadsEFlags = isFlagConsumerOpcode(Opc) ||
                                     MI.readsRegister(llvm::X86::EFLAGS, TRI);
            if (ReadsEFlags && !EFlagsLive) {
              return fail("EFLAGS consumed without preceding valid flag "
                          "definition or after EFLAGS clobber" +
                          BBTail);
            }
          }

          // 3. Apply RegMask clobbers.
          bool ClobbersEFlagsByMask = false;
          for (const CgOperand &MO : MI.operands()) {
            if (!MO.isRegMask()) {
              continue;
            }
            const llvm::BitVector &Preserved = getPreservedUnitsForRegMask(
                MO.getRegMask(), NumUnits, Reserved);
            Units &= Preserved;
            if (MO.clobbersPhysReg(llvm::X86::EFLAGS)) {
              ClobbersEFlagsByMask = true;
            }
          }
          if (ClobbersEFlagsByMask || MI.isCall()) {
            EFlagsLive = false;
          }

          // 4. Apply EFLAGS defs/clobbers.
          if (IsMovZeroClobber || IsSPAdjust ||
              MI.getFlag(CgInstruction::FrameSetup) ||
              MI.getFlag(CgInstruction::FrameDestroy)) {
            if (MI.modifiesRegister(llvm::X86::EFLAGS, TRI)) {
              EFlagsLive = false;
            }
          } else if (MI.modifiesRegister(llvm::X86::EFLAGS, TRI)) {
            const bool DeadEFlagsDef =
                MI.findRegisterDefOperandIdx(llvm::X86::EFLAGS, true, false,
                                             TRI) != -1;
            EFlagsLive = !DeadEFlagsDef;
          }

          // 5. Apply physical register defs.
          for (unsigned I = 0, E = MI.getNumOperands(); I < E; ++I) {
            const CgOperand &MO = MI.getOperand(I);
            if (!MO.isReg()) {
              continue;
            }
            const bool DefinesReg =
                isAnyDef(MI, I, MO) || (IsFrameDestroyPop && I == 0);
            if (!DefinesReg) {
              continue;
            }
            const CgRegister Reg = MO.getReg();
            if (!Reg.isValid() || !Reg.isPhysical()) {
              continue;
            }
            if (Reg.id() == llvm::X86::EFLAGS) {
              continue;
            }
            setRegUnits(Units, Reg.asMCReg());
          }
        }

        const size_t BBIdx = BBIndex.lookup(BB);
        const bool Changed =
            (Units != OutUnits[BBIdx]) || (EFlagsLive != OutEFlags[BBIdx]);
        OutUnits[BBIdx] = std::move(Units);
        OutEFlags[BBIdx] = EFlagsLive;
        return Changed;
      };

      // Fixed-point iteration (optimistic intersection at join points).
      constexpr unsigned MaxIters = 64;
      for (unsigned Iter = 0; Iter < MaxIters; ++Iter) {
        bool AnyChanged = false;
        for (const CgBasicBlock *BB : RPO) {
          llvm::BitVector InUnits;
          bool InEFlags = false;
          if (BB == Entry) {
            InUnits = EntryUnits;
            InEFlags = Entry->isLiveIn(llvm::X86::EFLAGS);
          } else {
            InUnits.resize(NumUnits, true);
            InEFlags = true;
            bool HasReachablePred = false;
            for (const CgBasicBlock *Pred : BB->predecessors()) {
              if (!Reachable.count(Pred)) {
                continue;
              }
              HasReachablePred = true;
              const size_t PredIdx = BBIndex.lookup(Pred);
              InUnits &= OutUnits[PredIdx];
              InEFlags = InEFlags && OutEFlags[PredIdx];
            }
            if (!HasReachablePred) {
              InUnits = EntryUnits;
              InEFlags = false;
            }
            if (BB->isLiveIn(llvm::X86::EFLAGS)) {
              InEFlags = true;
            }
          }
          if (stepBlock(BB, std::move(InUnits), InEFlags, false)) {
            AnyChanged = true;
          }
        }
        if (!AnyChanged) {
          break;
        }
      }

      // Final verification pass over converged states.
      for (const CgBasicBlock *BB : RPO) {
        llvm::BitVector InUnits;
        bool InEFlags = false;
        if (BB == Entry) {
          InUnits = EntryUnits;
          InEFlags = Entry->isLiveIn(llvm::X86::EFLAGS);
        } else {
          InUnits.resize(NumUnits, true);
          InEFlags = true;
          bool HasReachablePred = false;
          for (const CgBasicBlock *Pred : BB->predecessors()) {
            if (!Reachable.count(Pred)) {
              continue;
            }
            HasReachablePred = true;
            const size_t PredIdx = BBIndex.lookup(Pred);
            InUnits &= OutUnits[PredIdx];
            InEFlags = InEFlags && OutEFlags[PredIdx];
          }
          if (!HasReachablePred) {
            InUnits = EntryUnits;
            InEFlags = false;
          }
          if (BB->isLiveIn(llvm::X86::EFLAGS)) {
            InEFlags = true;
          }
        }
        if (!stepBlock(BB, std::move(InUnits), InEFlags, true) &&
            !Error.empty()) {
          return false;
        }
        if (!Error.empty()) {
          return false;
        }
      }

      return true;
    }
  };
};

} // namespace COMPILER

#endif // ZEN_COMPILER_CGIR_PASS_CG_VERIFIER_H
