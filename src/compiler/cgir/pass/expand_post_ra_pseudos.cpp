/*
 * Copyright (C) 2021-2023 the DTVM authors.
 */
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception

#include "compiler/cgir/pass/expand_post_ra_pseudos.h"
#include "compiler/common/llvm_workaround.h"
#include "compiler/context.h"
#include "compiler/llvm-prebuild/Target/X86/X86InstrInfo.h"
#include "compiler/llvm-prebuild/Target/X86/X86RegisterInfo.h"

using namespace COMPILER;

class ExpandPostRAPseudos::Impl {
public:
  void runOnCgFunction(CgFunction &MF) {
    _llvm_workaround = &(MF.getContext().getLLVMWorkaround());
    this->MF = &MF;
    TRI = &(MF.getRegisterInfo());
    TII = &(MF.getTargetInstrInfo());
    Mov32Desc = &TII->get(X86::MOV32rr);
    Mov64Desc = &TII->get(X86::MOV64rr);

    for (CgBasicBlock *MBB : MF) {
      for (CgInstruction &MI : llvm::make_early_inc_range(*MBB)) {
        // Only expand pseudos.
        if (!MI.isPseudo()) {
          continue;
        }

        // Fast-path standard COPY before target pseudo expansion.
        if (MI.getOpcode() == TargetOpcode::COPY) {
          lowerCopy(&MI);
          continue;
        }

        // Give targets a chance to expand even standard pseudos.
        if (_llvm_workaround->expandPostRAPseudo(*TII, MI)) {
          continue;
        }

        // Expand standard pseudos.
        switch (MI.getOpcode()) {
        case TargetOpcode::SUBREG_TO_REG:
          lowerSubregToReg(&MI);
          break;
        case TargetOpcode::IMPLICIT_DEF:
        case TargetOpcode::KILL:
          break;
        default:
          ZEN_ASSERT_TODO();
        }
      }
    }
  }

private:
  void lowerSubregToReg(CgInstruction *MI) {
    ZEN_ASSERT((MI->getOperand(0).isReg() && MI->getOperand(0).isDef()) &&
               MI->getOperand(1).isImm() &&
               (MI->getOperand(2).isReg() && MI->getOperand(2).isUse()) &&
               MI->getOperand(3).isImm() && "Invalid subreg_to_reg");

    CgRegister DstReg = MI->getOperand(0).getReg();
    CgRegister InsReg = MI->getOperand(2).getReg();
    ZEN_ASSERT(!MI->getOperand(2).getSubReg() && "SubIdx on physreg?");
    unsigned SubIdx = MI->getOperand(3).getImm();

    ZEN_ASSERT(SubIdx != 0 && "Invalid index for insert_subreg");
    Register DstSubReg = TRI->getSubReg(DstReg, SubIdx);

    ZEN_ASSERT(Register::isPhysicalRegister(DstReg) &&
               "Insert destination must be in a physical register");
    ZEN_ASSERT(Register::isPhysicalRegister(InsReg) &&
               "Inserted value must be in a physical register");

    CgBasicBlock &MBB = *MI->getParent();
    if (DstSubReg == InsReg) {
      if (DstReg != InsReg) {
        SmallVector<CgOperand, 2> Operands{
            CgOperand::createRegOperand(DstReg, true),
            CgOperand::createRegOperand(InsReg, false)};
        MF->createCgInstruction(MBB, CgBasicBlock::iterator(MI),
                                TII->get(TargetOpcode::KILL), Operands);
      }
    } else {
      _llvm_workaround->copyPhysReg(*TII, MBB, CgBasicBlock::iterator(MI),
                                    DebugLoc(), DstSubReg, InsReg, false);
    }

    MBB.erase(MI);
  }
  void lowerCopy(CgInstruction *MI) {
    CgBasicBlock &MBB = *MI->getParent();
    CgOperand &DstMO = MI->getOperand(0);
    CgOperand &SrcMO = MI->getOperand(1);
    MCRegister DstReg = DstMO.getReg();
    MCRegister SrcReg = SrcMO.getReg();

    if (SrcReg == DstReg) {
      MBB.erase(MI);
      return;
    }
    if (MI->getNumOperands() == 2) {
      if (X86::GR32RegClass.contains(DstReg, SrcReg)) {
        MI->setDesc(*Mov32Desc);
        return;
      }
      if (X86::GR64RegClass.contains(DstReg, SrcReg)) {
        MI->setDesc(*Mov64Desc);
        return;
      }
    }
    _llvm_workaround->copyPhysReg(*TII, MBB, CgBasicBlock::iterator(MI),
                                  DebugLoc(), DstReg, SrcReg, false);
    MBB.erase(MI);
  }

  LLVMWorkaround *_llvm_workaround;
  CgFunction *MF;
  const TargetRegisterInfo *TRI;
  const TargetInstrInfo *TII;
  const MCInstrDesc *Mov32Desc = nullptr;
  const MCInstrDesc *Mov64Desc = nullptr;
};

ExpandPostRAPseudos::ExpandPostRAPseudos() = default;
ExpandPostRAPseudos::~ExpandPostRAPseudos() = default;

void ExpandPostRAPseudos::runOnCgFunction(CgFunction &MF) {
  Impl Runner;
  Runner.runOnCgFunction(MF);
}
