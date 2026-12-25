// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "compiler/target/x86/x86_cg_peephole.h"
#include "compiler/cgir/pass/cg_register_info.h"
#include "compiler/llvm-prebuild/Target/X86/X86Subtarget.h"
#include "compiler/target/x86/x86_constants.h"
#include "llvm/ADT/STLExtras.h"

using namespace llvm;

namespace COMPILER {
namespace {
// Inspired by LLVM X86InstrInfo::optimizeCompareInstr and Cranelift
// simplify_cmp_zero. Only 32/64-bit ADD/SUB/AND are included:
// - Never include LEA, MOV, shifts, or IMUL.
// - Intentionally exclude OR and XOR: per Intel 64 and IA-32 Architectures
//   Optimization Reference Manual (Sandy Bridge+ macro-fusion rules), ADD, SUB,
//   and AND can macro-fuse with conditional jumps, whereas OR and XOR cannot.
//   Measured in 11r ABBA on json_scanner (where OR was the sole trigger),
//   deleting TEST after OR regressed mp-G by +4.6%..+9.1% and mp-F by
//   +3.6%..+4.8%; excluding OR/XOR eliminated the regression completely.
bool isFlagSettingALU(unsigned Opc, bool &Is64) {
  switch (Opc) {
  case X86::ADD32rr:
  case X86::SUB32rr:
  case X86::AND32rr:
  case X86::ADD32ri:
  case X86::SUB32ri:
  case X86::AND32ri:
  case X86::ADD32ri8:
  case X86::SUB32ri8:
  case X86::AND32ri8:
  case X86::ADD32rm:
  case X86::SUB32rm:
  case X86::AND32rm:
    Is64 = false;
    return true;
  case X86::ADD64rr:
  case X86::SUB64rr:
  case X86::AND64rr:
  case X86::ADD64ri32:
  case X86::SUB64ri32:
  case X86::AND64ri32:
  case X86::ADD64ri8:
  case X86::SUB64ri8:
  case X86::AND64ri8:
  case X86::ADD64rm:
  case X86::SUB64rm:
  case X86::AND64rm:
    Is64 = true;
    return true;
  default:
    return false;
  }
}

// Strictly allow ZF/SF-only conditions. NEVER allow COND_L/G/LE/GE (or
// O/NO/B/AE/BE/A/P/NP) because ADD/SUB can set OF=1/CF=1 whereas TEST rr and
// CMP $0 clear OF=0 and CF=0.
bool isZeroSignCond(unsigned CC) {
  return CC == X86::COND_E || CC == X86::COND_NE || CC == X86::COND_S ||
         CC == X86::COND_NS;
}

bool getFlagConsumerCC(const CgInstruction &MI, unsigned &CC) {
  switch (MI.getOpcode()) {
  case X86::JCC_1:
  case X86::SETCCr:
    if (MI.getNumOperands() >= 2 && MI.getOperand(1).isImm()) {
      CC = static_cast<unsigned>(MI.getOperand(1).getImm());
      return true;
    }
    return false;
  case X86::CMOV16rr:
  case X86::CMOV32rr:
  case X86::CMOV64rr:
    if (MI.getNumOperands() >= 4 && MI.getOperand(3).isImm()) {
      CC = static_cast<unsigned>(MI.getOperand(3).getImm());
      return true;
    }
    return false;
  case X86::CMOV16rm:
  case X86::CMOV32rm:
  case X86::CMOV64rm:
    if (MI.getNumOperands() >= 8 && MI.getOperand(7).isImm()) {
      CC = static_cast<unsigned>(MI.getOperand(7).getImm());
      return true;
    }
    return false;
  default:
    return false;
  }
}

bool isPureVirtCopy(const CgInstruction &MI) {
  return MI.isFullCopy() && !MI.getFlags() &&
         MI.getNumExplicitOperands() == 2 && MI.getOperand(0).isReg() &&
         MI.getOperand(1).isReg() && MI.getOperand(0).getReg().isVirtual() &&
         MI.getOperand(1).getReg().isVirtual() &&
         !MI.getOperand(0).getSubReg() && !MI.getOperand(1).getSubReg();
}

// A tied XOR whose only result use is a zero branch is an equality
// comparison. Replace both operations to keep CMP/Jcc macro-fusion.
void foldXorBranch(CgBasicBlock &BB, CgBasicBlock::iterator &It) {
  const bool Is64 = It->getOpcode() == X86::XOR64rr;
  auto Test = std::next(It);
  if (Test == BB.end() ||
      Test->getOpcode() != (Is64 ? X86::TEST64rr : X86::TEST32rr) ||
      It == BB.begin() || It->getFlags() || Test->getFlags())
    return;
  const auto Branch = std::next(Test);
  unsigned CC;
  if (Branch == BB.end() || Branch->getOpcode() != X86::JCC_1 ||
      !getFlagConsumerCC(*Branch, CC) ||
      (CC != X86::COND_E && CC != X86::COND_NE))
    return;
  // Only ZF agrees. Exclude any other use of the outgoing flags.
  auto End = std::next(Branch);
  if (End != BB.end() &&
      (End->getOpcode() != X86::JMP_1 || std::next(End) != BB.end()))
    return;
  for (const auto *Succ : BB.successors())
    if (Succ->isLiveIn(X86::EFLAGS))
      return;

  auto Copy = std::prev(It);
  if (!isPureVirtCopy(*Copy))
    return;
  const auto Tmp = Copy->getOperand(0).getReg();
  const auto &LHS = Copy->getOperand(1);
  const auto &RHS = It->getOperand(2);
  if (LHS.getReg() == Tmp || RHS.getReg() == Tmp || RHS.getSubReg() ||
      !RHS.getReg().isVirtual() || It->getOperand(0).getReg() != Tmp ||
      It->getOperand(1).getReg() != Tmp ||
      Test->getOperand(0).getReg() != Tmp ||
      Test->getOperand(1).getReg() != Tmp)
    return;

  auto &MF = *BB.getParent();
  auto &MRI = MF.getRegInfo();
  const auto *RC = Is64 ? &X86::GR64RegClass : &X86::GR32RegClass;
  if (!RC->hasSubClassEq(MRI.getRegClass(LHS.getReg())) ||
      !RC->hasSubClassEq(MRI.getRegClass(RHS.getReg())))
    return;
  unsigned Count = 0;
  for (const auto &Op : MRI.reg_operands(Tmp)) {
    auto *Parent = Op.getParent();
    if (Op.getSubReg() ||
        (Parent != &*Copy && Parent != &*It && Parent != &*Test))
      return;
    ++Count;
  }
  if (Count != 5)
    return;

  SmallVector<CgOperand, 2> Ops{LHS.detachedCopy(), RHS.detachedCopy()};
  const auto &Desc =
      MF.getTargetInstrInfo().get(Is64 ? X86::CMP64rr : X86::CMP32rr);
  Copy->eraseFromParent();
  Test->eraseFromParent();
  It = MF.replaceCgInstruction(&*It, Desc, Ops)->getIterator();
}

bool clobbersEFlags(const CgInstruction &MI, const TargetRegisterInfo *TRI) {
  if (MI.isCall() || MI.modifiesRegister(X86::EFLAGS, TRI))
    return true;
  for (const CgOperand &MO : MI.operands()) {
    if (MO.isRegMask() && MO.clobbersPhysReg(X86::EFLAGS))
      return true;
  }
  return false;
}
} // namespace

void X86CgPeephole::peepholeOptimizeBB(CgBasicBlock &MBB) {
  if (MBB.empty()) {
    return;
  }

  CgInstruction &LastMI = MBB.back();
  if (LastMI.isUnconditionalBranch()) {
    optimizeBranchInBlockEnd(MBB, LastMI);
  }
}

void X86CgPeephole::peepholeOptimize(CgBasicBlock &MBB,
                                     CgBasicBlock::iterator &MII) {
  auto &Inst = *MII;
  const unsigned Opc = Inst.getOpcode();
  if (Opc == X86::XOR32rr || Opc == X86::XOR64rr) {
    foldXorBranch(MBB, MII);
    return;
  }
  if (Opc == X86::MOVSDrm || Opc == X86::MOVSSrm || Opc == X86::MOV32rm ||
      Opc == X86::MOV64rm) {
    foldScalarLoad(MBB, MII);
    return;
  }
  if (Inst.isCompare()) {
    optimizeCmp(MBB, MII);
  }
  bool Is64 = false;
  if (isFlagSettingALU(Inst.getOpcode(), Is64)) {
    optimizeRedundantTestAfterALU(MBB, MII);
  }
}
// Fold only the RHS of scalar arithmetic/compare across at most four virtual-
// register COPYs (value forwarding, tied scalar LHS, or independent address
// copies). No memory operation, call, branch, or other potentially trapping
// instruction is crossed so Guarded-mode SIGSEGV trap order is preserved.
// Never commute FP operands, SUB, or CMP. For 2-address integer ADD/AND/OR/XOR,
// rewriting a live tied LHS (`v = MOVrm; d = COPY v; d = OP d, other`) into
// `d = COPY other; d = OP d, [mem]` regressed keccak256 in 11r ABBA, so only
// RHS folding (zero extra COPYs) is performed.
void X86CgPeephole::foldScalarLoad(CgBasicBlock &MBB,
                                   CgBasicBlock::iterator &MII) {
  auto &Load = *MII;
  const unsigned LoadOpc = Load.getOpcode();
  const bool IsInt = (LoadOpc == X86::MOV32rm || LoadOpc == X86::MOV64rm);
  const bool Is64 = (LoadOpc == X86::MOV64rm);
  const bool Double = (LoadOpc == X86::MOVSDrm);
  if (Load.getNumExplicitOperands() != 6 || Load.getFlags() ||
      !Load.getOperand(0).isReg() || !Load.getOperand(0).isDef() ||
      Load.getOperand(0).getSubReg())
    return;
  const auto Reg = Load.getOperand(0).getReg();
  auto &MF = *MBB.getParent();
  auto &MRI = MF.getRegInfo();
  if (!Reg.isVirtual() || !MRI.hasOneNonDBGUse(Reg) ||
      !llvm::hasSingleElement(MRI.def_instructions(Reg)))
    return;
  auto Next = std::next(MII);
  auto ValueReg = Reg;
  SmallVector<CgInstruction *, 4> ValueCopies;
  unsigned Copies = 0;
  // Frontend expression/local reads introduce forwarding COPYs, in addition
  // to the tied LHS and address COPYs. Bound the walk; commit no edits until
  // the final arithmetic and every use/def/address check have succeeded.
  while (Next != MBB.end() && Next->isCopy() && Copies < 4) {
    if (Next->getFlags() || Next->getNumExplicitOperands() != 2 ||
        !Next->getOperand(0).isReg() || !Next->getOperand(1).isReg() ||
        !Next->getOperand(0).getReg().isVirtual() ||
        !Next->getOperand(1).getReg().isVirtual() ||
        Next->getOperand(0).getSubReg() || Next->getOperand(1).getSubReg() ||
        Next->getOperand(1).isKill())
      return;
    const auto Dst = Next->getOperand(0).getReg();
    const auto Src = Next->getOperand(1).getReg();
    if (Dst == ValueReg)
      return;
    for (unsigned I = 1; I < 6; ++I)
      if (Load.getOperand(I).isReg() && Load.getOperand(I).getReg() == Dst)
        return;
    if (Src == ValueReg) {
      if (MRI.getRegClass(Dst) != MRI.getRegClass(Reg) ||
          !MRI.hasOneNonDBGUse(Dst) ||
          !llvm::hasSingleElement(MRI.def_instructions(Dst)))
        return;
      ValueReg = Dst;
      ValueCopies.push_back(&*Next);
    }
    ++Next;
    ++Copies;
  }
  if (Next == MBB.end())
    return;
  auto &Arith = *Next;
  unsigned MemOpc = 0;
  bool IsCmp = false;
  switch (Arith.getOpcode()) {
  case X86::ADDSDrr:
    if (!IsInt && Double)
      MemOpc = X86::ADDSDrm;
    break;
  case X86::SUBSDrr:
    if (!IsInt && Double)
      MemOpc = X86::SUBSDrm;
    break;
  case X86::MULSDrr:
    if (!IsInt && Double)
      MemOpc = X86::MULSDrm;
    break;
  case X86::DIVSDrr:
    if (!IsInt && Double)
      MemOpc = X86::DIVSDrm;
    break;
  case X86::ADDSSrr:
    if (!IsInt && !Double)
      MemOpc = X86::ADDSSrm;
    break;
  case X86::SUBSSrr:
    if (!IsInt && !Double)
      MemOpc = X86::SUBSSrm;
    break;
  case X86::MULSSrr:
    if (!IsInt && !Double)
      MemOpc = X86::MULSSrm;
    break;
  case X86::DIVSSrr:
    if (!IsInt && !Double)
      MemOpc = X86::DIVSSrm;
    break;
  case X86::ADD32rr:
    if (IsInt && !Is64)
      MemOpc = X86::ADD32rm;
    break;
  case X86::SUB32rr:
    if (IsInt && !Is64)
      MemOpc = X86::SUB32rm;
    break;
  case X86::AND32rr:
    if (IsInt && !Is64)
      MemOpc = X86::AND32rm;
    break;
  case X86::OR32rr:
    if (IsInt && !Is64)
      MemOpc = X86::OR32rm;
    break;
  case X86::XOR32rr:
    if (IsInt && !Is64)
      MemOpc = X86::XOR32rm;
    break;
  case X86::CMP32rr:
    if (IsInt && !Is64) {
      MemOpc = X86::CMP32rm;
      IsCmp = true;
    }
    break;
  case X86::ADD64rr:
    if (IsInt && Is64)
      MemOpc = X86::ADD64rm;
    break;
  case X86::SUB64rr:
    if (IsInt && Is64)
      MemOpc = X86::SUB64rm;
    break;
  case X86::AND64rr:
    if (IsInt && Is64)
      MemOpc = X86::AND64rm;
    break;
  case X86::OR64rr:
    if (IsInt && Is64)
      MemOpc = X86::OR64rm;
    break;
  case X86::XOR64rr:
    if (IsInt && Is64)
      MemOpc = X86::XOR64rm;
    break;
  case X86::CMP64rr:
    if (IsInt && Is64) {
      MemOpc = X86::CMP64rm;
      IsCmp = true;
    }
    break;
  default:
    break;
  }
  if (!MemOpc || Arith.getFlag(CgInstruction::NoMerge) ||
      Arith.getFlag(CgInstruction::BundledPred) ||
      Arith.getFlag(CgInstruction::BundledSucc))
    return;

  CgInstruction *Folded = nullptr;
  const unsigned Flags = Arith.getFlags();
  const auto &TII = MF.getTargetInstrInfo();
  if (IsCmp) {
    if (Arith.getNumExplicitOperands() != 2 || !Arith.getOperand(0).isReg() ||
        Arith.getOperand(0).getSubReg() || !Arith.getOperand(1).isReg() ||
        Arith.getOperand(1).getSubReg() ||
        Arith.getOperand(0).getReg() == ValueReg ||
        Arith.getOperand(1).getReg() != ValueReg)
      return;
    SmallVector<CgOperand, 6> Ops{Arith.getOperand(0).detachedCopy()};
    for (unsigned I = 1; I < 6; ++I)
      Ops.push_back(Load.getOperand(I).detachedCopy());
    Folded = MF.replaceCgInstruction(&Arith, TII.get(MemOpc), Ops);
  } else {
    if (Arith.getNumExplicitOperands() != 3 || !Arith.getOperand(0).isReg() ||
        !Arith.getOperand(0).isDef() || Arith.getOperand(0).getSubReg() ||
        !Arith.getOperand(1).isReg() || Arith.getOperand(1).getSubReg() ||
        !Arith.getOperand(2).isReg() || Arith.getOperand(2).getSubReg() ||
        Arith.getOperand(0).getReg() != Arith.getOperand(1).getReg() ||
        Arith.getOperand(1).getReg() == ValueReg ||
        Arith.getOperand(2).getReg() != ValueReg)
      return;
    SmallVector<CgOperand, 7> Ops{Arith.getOperand(0).detachedCopy(),
                                  Arith.getOperand(1).detachedCopy()};
    for (unsigned I = 1; I < 6; ++I)
      Ops.push_back(Load.getOperand(I).detachedCopy());
    Folded = MF.replaceCgInstruction(&Arith, TII.get(MemOpc), Ops);
  }
  Folded->setFlags(Flags);
  for (auto *Copy : llvm::reverse(ValueCopies))
    Copy->eraseFromParent();
  Load.eraseFromParent();
  MII = Folded->getIterator();
  if (Folded->isCompare()) {
    optimizeCmp(MBB, MII);
  }
  bool Is64Fold = false;
  if (isFlagSettingALU(Folded->getOpcode(), Is64Fold)) {
    optimizeRedundantTestAfterALU(MBB, MII);
  }
}

void X86CgPeephole::optimizeCmp(CgBasicBlock &MBB,
                                CgBasicBlock::iterator &MII) {
  auto MIE = MBB.end();
  // cmp/test -> setcc cond -> [movzx] -> test -> jne
  // optimized to: cmp/test -> jcc cond
  auto LocalMII = MII;
  LocalMII++;
  if (LocalMII == MIE)
    return;
  auto &Inst1 = *LocalMII;
  if (Inst1.getOpcode() != X86::SETCCr)
    return;
  const auto &Op1 = Inst1.getOperand(0);
  if (!Op1.isReg())
    return;
  auto CC = Inst1.getOperand(1).getImm();
  unsigned TestReg = Op1.getReg();
  CgInstruction *MovzxInst = nullptr;

  LocalMII++;
  if (LocalMII == MIE)
    return;
  auto &Inst2 = *LocalMII;
  if (Inst2.getOpcode() == X86::MOVZX32rr8) {
    const auto &MovzxDst = Inst2.getOperand(0);
    const auto &MovzxSrc = Inst2.getOperand(1);
    if (!MovzxDst.isReg() || !MovzxSrc.isReg() ||
        MovzxSrc.getReg() != Op1.getReg())
      return;
    TestReg = MovzxDst.getReg();
    MovzxInst = &Inst2;
    LocalMII++;
    if (LocalMII == MIE)
      return;
  }

  auto &TestInst = *LocalMII;
  switch (TestInst.getOpcode()) {
  case X86::TEST8rr:
  case X86::TEST16rr:
  case X86::TEST32rr:
  case X86::TEST64rr:
    break;
  default:
    return;
  }
  const auto &TestOp0 = TestInst.getOperand(0);
  const auto &TestOp1 = TestInst.getOperand(1);
  if (!TestOp0.isReg() || !TestOp1.isReg() || TestOp0.getReg() != TestReg ||
      TestOp1.getReg() != TestReg)
    return;

  LocalMII++;
  if (LocalMII == MIE)
    return;
  auto &Inst3 = *LocalMII;
  if (Inst3.getOpcode() != X86::JCC_1)
    return;
  const unsigned JccCC = static_cast<unsigned>(Inst3.getOperand(1).getImm());
  unsigned NewCC;
  if (JccCC == X86::CondCode::COND_NE) {
    NewCC = static_cast<unsigned>(CC);
  } else if (JccCC == X86::CondCode::COND_E && CC <= X86::LAST_VALID_COND) {
    // Diamond lowering jumps on the false (zero) path: invert SETCC's CC.
    NewCC = static_cast<unsigned>(CC) ^ 1u;
  } else {
    return;
  }

  // Ensure the SETCC/MOVZX registers have no uses beyond this chain.
  // Count consumer instructions, not operands: TEST rr mentions the same
  // vreg twice. The lowering cache (_expr_reg_map) may share these
  // virtual registers with other consumers; erasing them would leave
  // dangling references.
  const auto &RegInfo = MBB.getParent()->getRegInfo();
  if (!llvm::hasSingleElement(RegInfo.use_nodbg_instructions(Op1.getReg())))
    return;
  if (MovzxInst != nullptr &&
      !llvm::hasSingleElement(RegInfo.use_nodbg_instructions(TestReg)))
    return;

  Inst1.eraseFromParent();
  if (MovzxInst != nullptr) {
    MovzxInst->eraseFromParent();
  }
  TestInst.eraseFromParent();
  Inst3.getOperand(1).setImm(NewCC);
}

void X86CgPeephole::optimizeRedundantTestAfterALU(CgBasicBlock &MBB,
                                                  CgBasicBlock::iterator &MII) {
  auto &ALU = *MII;
  bool Is64 = false;
  if (!isFlagSettingALU(ALU.getOpcode(), Is64) ||
      ALU.getNumExplicitOperands() < 1 || !ALU.getOperand(0).isReg() ||
      !ALU.getOperand(0).isDef() || ALU.getOperand(0).getSubReg())
    return;

  const auto DefReg = ALU.getOperand(0).getReg();
  auto &MF = *MBB.getParent();
  const auto &MRI = MF.getRegInfo();
  const TargetRegisterInfo *TRI = &MF.getRegisterInfo();
  if (!DefReg.isVirtual())
    return;
  const TargetRegisterClass *ExpectedRC =
      Is64 ? &X86::GR64RegClass : &X86::GR32RegClass;
  if (!ExpectedRC->hasSubClassEq(MRI.getRegClass(DefReg)))
    return;

  CgOperand *EFlagsDef = nullptr;
  for (CgOperand &MO : ALU.operands()) {
    if (MO.isReg() && MO.isDef() && MO.getReg() == X86::EFLAGS) {
      EFlagsDef = &MO;
      break;
    }
  }
  if (!EFlagsDef)
    return;

  SmallVector<CgRegister, 8> EquivRegs{DefReg};
  auto It = std::next(MII);
  auto TestIt = MBB.end();
  while (It != MBB.end()) {
    auto &MI = *It;
    const unsigned Opc = MI.getOpcode();
    const bool IsMatchingTest =
        Is64 ? (Opc == X86::TEST64rr) : (Opc == X86::TEST32rr);
    const bool IsMatchingCmp0 =
        Is64 ? (Opc == X86::CMP64ri8) : (Opc == X86::CMP32ri8);
    if (IsMatchingTest || IsMatchingCmp0) {
      if (MI.getFlags() || MI.getNumExplicitOperands() != 2 ||
          !MI.getOperand(0).isReg() || MI.getOperand(0).getSubReg() ||
          !llvm::is_contained(EquivRegs, MI.getOperand(0).getReg()))
        return;
      if (IsMatchingTest) {
        if (!MI.getOperand(1).isReg() || MI.getOperand(1).getSubReg() ||
            MI.getOperand(1).getReg() != MI.getOperand(0).getReg())
          return;
      } else {
        if (!MI.getOperand(1).isImm() || MI.getOperand(1).getImm() != 0)
          return;
      }
      TestIt = It;
      break;
    }
    if (!isPureVirtCopy(MI) || MI.readsRegister(X86::EFLAGS, TRI) ||
        clobbersEFlags(MI, TRI))
      return;
    const auto Dst = MI.getOperand(0).getReg();
    const auto Src = MI.getOperand(1).getReg();
    const bool SrcEquiv = llvm::is_contained(EquivRegs, Src);
    llvm::erase_value(EquivRegs, Dst);
    if (SrcEquiv && ExpectedRC->hasSubClassEq(MRI.getRegClass(Dst))) {
      EquivRegs.push_back(Dst);
    }
    if (EquivRegs.empty())
      return;
    ++It;
  }
  if (TestIt == MBB.end())
    return;

  // Validate that there is strictly one EFLAGS consumer before the next
  // EFLAGS def/clobber or BB exit, and that its condition depends only on
  // ZF/SF. Also bail if any successor marks EFLAGS live-in.
  for (const CgBasicBlock *Succ : MBB.successors()) {
    if (Succ->isLiveIn(X86::EFLAGS))
      return;
  }

  unsigned FlagConsumers = 0;
  for (auto Scan = std::next(TestIt); Scan != MBB.end(); ++Scan) {
    const auto &MI = *Scan;
    if (MI.readsRegister(X86::EFLAGS, TRI)) {
      unsigned CC = 0;
      if (!getFlagConsumerCC(MI, CC) || !isZeroSignCond(CC))
        return;
      if (++FlagConsumers > 1)
        return;
    }
    if (clobbersEFlags(MI, TRI))
      break;
  }
  if (FlagConsumers != 1)
    return;

  EFlagsDef->setIsDead(false);
  TestIt->eraseFromParent();
}
} // namespace COMPILER

void X86CgPeephole::optimizeBranchInBlockEnd(CgBasicBlock &MBB,
                                             CgInstruction &MI) {
  ZEN_ASSERT(MI.getNumOperands() > 0);
  CgOperand &MO = MI.getOperand(0);
  ZEN_ASSERT(MO.isMBB());
  CgBasicBlock *TargetMBB = MO.getMBB();
  if (MBB.isLayoutSuccessor(TargetMBB)) {
    // remove the unconditional branch
    MI.eraseFromParent();
    return;
  }

  auto It = MI.getIterator();
  if (It == MBB.begin()) {
    return;
  }
  CgInstruction &PrevMI = *std::prev(It);
  if (PrevMI.getOpcode() != X86::JCC_1 || PrevMI.getNumOperands() < 2 ||
      !PrevMI.getOperand(0).isMBB() || !PrevMI.getOperand(1).isImm()) {
    return;
  }
  CgBasicBlock *CondTarget = PrevMI.getOperand(0).getMBB();
  const unsigned CC = static_cast<unsigned>(PrevMI.getOperand(1).getImm());
  if (!MBB.isLayoutSuccessor(CondTarget) || CC > X86::LAST_VALID_COND) {
    return;
  }
  PrevMI.getOperand(0).setMBB(TargetMBB);
  PrevMI.getOperand(1).setImm(CC ^ 1u);
  MI.eraseFromParent();
}
