// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "compiler/target/x86/x86_cg_loop_opt.h"
#include "compiler/cgir/pass/cg_dominators.h"
#include "compiler/cgir/pass/cg_loop_info.h"
#include "compiler/cgir/pass/cg_register_info.h"
#include "compiler/llvm-prebuild/Target/X86/X86InstrInfo.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/CodeGen/TargetOpcodes.h"

using namespace llvm;

namespace COMPILER {

namespace {

constexpr unsigned MaxHoistedPerLoop = 6;
constexpr uint8_t LoopHeaderAlignLog2 = 4; // 16-byte loop header alignment

bool isHoistableOpcode(unsigned Opc) {
  switch (Opc) {
  case X86::MOV64ri:
  case TargetOpcode::SUBREG_TO_REG:
  case X86::MOV32rr:
  case X86::MOVSX64rr32:
  case X86::MOVSX64rr16:
  case X86::MOVSX64rr8:
  case X86::MOVSX32rr16:
  case X86::MOVSX32rr8:
  case X86::MOVZX32rr16:
  case X86::MOVZX32rr8:
  case X86::MOVZX64rr16:
  case X86::MOVZX64rr8:
  case X86::LEA64r:
  case X86::LEA64_32r:
  case X86::RORX32ri:
  case X86::RORX64ri:
  case X86::SHLX32rr:
  case X86::SHLX64rr:
  case X86::SHRX32rr:
  case X86::SHRX64rr:
  case X86::SARX32rr:
  case X86::SARX64rr:
    return true;
  default:
    return false;
  }
}

bool loopContainsCallOrInlineAsm(const CgLoop &L) {
  for (const CgBasicBlock *BB : L.getBlocks()) {
    for (const CgInstruction &MI : *BB) {
      if (MI.isCall() || MI.isInlineAsm()) {
        return true;
      }
    }
  }
  return false;
}

// Design reference: CVE-2026-156171 (Wasmtime before 51.0.1 fuel metering
// bypass via Cranelift LICM). Reject hoisting from any loop containing (or
// nested inside a loop containing) a GasLimitExceeded check edge so loop work
// is never speculatively moved ahead of a gas charge.
bool loopContainsGasCheck(const CgLoop &L, const CgBasicBlock *GasExceedMBB) {
  if (!GasExceedMBB) {
    return false;
  }
  const CgLoop *Root = &L;
  while (Root->getParentLoop()) {
    Root = Root->getParentLoop();
  }
  for (const CgBasicBlock *BB : Root->getBlocks()) {
    if (BB == GasExceedMBB || BB->isSuccessor(GasExceedMBB)) {
      return true;
    }
  }
  return false;
}

Register resolveLoopInvariantReg(Register Reg, const CgLoop &L,
                                 const CgBasicBlock *Preheader,
                                 const CgDominatorTree &DomTree,
                                 const CgRegisterInfo &MRI,
                                 SmallVectorImpl<CgInstruction *> *Copies) {
  const TargetRegisterClass *OrigRC = MRI.getRegClass(Reg);
  Register Cur = Reg;
  for (unsigned Depth = 0; Depth < 4; ++Depth) {
    if (!Cur.isVirtual() || MRI.def_empty(Cur)) {
      return Register();
    }
    bool AllOutside = true;
    const CgInstruction *SingleInLoopDef = nullptr;
    unsigned DefCount = 0;
    for (const CgInstruction &DefMI : MRI.def_instructions(Cur)) {
      ++DefCount;
      const CgBasicBlock *DefBB = DefMI.getParent();
      if (!DefBB) {
        return Register();
      }
      if (L.contains(DefBB)) {
        AllOutside = false;
        SingleInLoopDef = &DefMI;
      } else {
        if (!DomTree.dominates(DefBB, Preheader)) {
          return Register();
        }
        if (DefBB == Preheader && DefMI.isTerminator()) {
          return Register();
        }
      }
    }
    if (AllOutside) {
      return Cur;
    }
    // Look through a single-def full-register COPY inside the loop (e.g. from
    // Wasm frontend protectUnsafeValue on local.get of an unmodified local).
    if (DefCount != 1 || !SingleInLoopDef || !SingleInLoopDef->isCopy() ||
        SingleInLoopDef->getNumOperands() != 2) {
      return Register();
    }
    const CgOperand &DstMO = SingleInLoopDef->getOperand(0);
    const CgOperand &SrcMO = SingleInLoopDef->getOperand(1);
    if (!DstMO.isReg() || !SrcMO.isReg() || DstMO.getSubReg() != 0 ||
        SrcMO.getSubReg() != 0 || !SrcMO.getReg().isVirtual() ||
        SrcMO.isUndef()) {
      return Register();
    }
    const Register Next = SrcMO.getReg();
    if (MRI.getRegClass(Next) != OrigRC) {
      return Register();
    }
    if (Copies) {
      Copies->push_back(const_cast<CgInstruction *>(SingleInLoopDef));
    }
    Cur = Next;
  }
  return Register();
}

bool canHoistInstruction(
    const CgInstruction &MI, const CgLoop &L, const CgBasicBlock *Preheader,
    const CgDominatorTree &DomTree, const CgRegisterInfo &MRI,
    SmallVectorImpl<std::pair<unsigned, Register>> &Rewrites,
    SmallVectorImpl<CgInstruction *> &CandidateCopies) {
  Rewrites.clear();
  CandidateCopies.clear();
  if (!isHoistableOpcode(MI.getOpcode())) {
    return false;
  }
  if (MI.isTerminator() || MI.isPHI() || MI.isCall() || MI.isBranch() ||
      MI.isReturn() || MI.mayLoad() || MI.mayStore() ||
      MI.hasUnmodeledSideEffects() || MI.isInlineAsm()) {
    return false;
  }
  if (MI.getNumOperands() == 0) {
    return false;
  }

  // Require exactly one explicit full-register virtual def at operand 0 and no
  // other defs (neither explicit nor implicit, including EFLAGS).
  const CgOperand &DefMO = MI.getOperand(0);
  if (!DefMO.isReg() || !DefMO.isDef() || DefMO.isImplicit() ||
      !DefMO.getReg().isVirtual() || DefMO.getSubReg() != 0 || DefMO.isTied()) {
    return false;
  }
  const Register DefReg = DefMO.getReg();
  if (!llvm::hasSingleElement(MRI.def_instructions(DefReg)) ||
      MRI.use_nodbg_empty(DefReg)) {
    return false;
  }

  for (unsigned I = 1, E = MI.getNumOperands(); I != E; ++I) {
    const CgOperand &MO = MI.getOperand(I);
    if (MO.isReg()) {
      if (MO.isDef()) {
        return false;
      }
      const Register Reg = MO.getReg();
      if (Reg == 0 || MO.isUndef()) {
        continue;
      }
      if (!Reg.isVirtual()) {
        return false;
      }
      Register Resolved = resolveLoopInvariantReg(Reg, L, Preheader, DomTree,
                                                  MRI, &CandidateCopies);
      if (!Resolved.isValid()) {
        return false;
      }
      if (Resolved != Reg) {
        if (MO.getSubReg() != 0) {
          return false;
        }
        Rewrites.emplace_back(I, Resolved);
      }
    } else if (!MO.isImm()) {
      // Reject frame indices, jump table indices, symbols, block refs, etc.
      return false;
    }
  }

  return true;
}

bool isPureCompareWithoutVRegDef(const CgInstruction &MI) {
  if (!MI.isCompare() || MI.isTerminator() || MI.mayLoad() || MI.mayStore() ||
      MI.isCall() || MI.hasUnmodeledSideEffects()) {
    return false;
  }
  for (const CgOperand &MO : MI.operands()) {
    if (MO.isReg() && MO.isDef() && MO.getReg().isVirtual()) {
      return false;
    }
  }
  return true;
}

} // namespace

X86CgLoopOpt::X86CgLoopOpt(CgFunction &MF) {
  if (!MF.Loops || !MF.DomTree || MF.Loops->empty()) {
    return;
  }
  hoistLoopInvariants(MF);
  alignLoopHeaders(MF);
}

void X86CgLoopOpt::hoistLoopInvariants(CgFunction &MF) {
  CgRegisterInfo &MRI = MF.getRegInfo();
  const CgDominatorTree &DomTree = *MF.DomTree;
  const CgLoopInfo &Loops = *MF.Loops;

  // Process loops bottom-up (innermost first) in deterministic traversal order
  // so multi-level invariants hoist across nested loops in one pass.
  SmallVector<CgLoop *, 8> Worklist;
  auto Collect = [&](auto &&Self, CgLoop *L) -> void {
    for (CgLoop *Sub : *L) {
      Self(Self, Sub);
    }
    Worklist.push_back(L);
  };
  for (CgLoop *Top : Loops) {
    Collect(Collect, Top);
  }

  SmallVector<std::pair<unsigned, Register>, 4> Rewrites;
  SmallVector<CgInstruction *, 4> CandidateCopies;
  SmallVector<CgInstruction *, 8> DeadCopyCandidates;
  SmallPtrSet<CgInstruction *, 8> DeadCopySeen;

  for (CgLoop *L : Worklist) {
    CgBasicBlock *Header = L->getHeader();
    if (!Header || Header == &MF.front()) {
      continue;
    }
    if (loopContainsCallOrInlineAsm(*L)) {
      continue;
    }
    // Check 1 (CVE-2026-156171): skip gas-metered loops (and loops enclosed
    // by one) so no loop work executes speculatively before gas is charged.
    if (loopContainsGasCheck(*L, MF.getGasExceedMBB())) {
      continue;
    }

    // Check 2 (CVE-2026-156171): collect all backedge latch blocks inside L
    // and only hoist from blocks that dominate every latch, preventing
    // hoisting out of conditionally executed or never-taken branches.
    SmallVector<const CgBasicBlock *, 4> Latches;
    for (const CgBasicBlock *Pred : Header->predecessors()) {
      if (L->contains(Pred)) {
        Latches.push_back(Pred);
      }
    }
    if (Latches.empty()) {
      continue;
    }

    CgBasicBlock *Preheader = L->getLoopPreheader();
    if (!Preheader) {
      CgBasicBlock *Pred = L->getLoopPredecessor();
      if (Pred && !Pred->isReturnBlock() && DomTree.dominates(Pred, Header)) {
        Preheader = Pred;
      }
    }
    if (!Preheader) {
      continue;
    }

    auto InsertPt = Preheader->getFirstTerminator();
    // Preserve cmp/test + jcc macro-fusion in the preheader when backing up
    // over a pure compare that defines no virtual registers.
    while (InsertPt != Preheader->begin() &&
           isPureCompareWithoutVRegDef(*std::prev(InsertPt))) {
      --InsertPt;
    }

    // Visit blocks in dominator-tree pre-order starting from the loop header
    // so dominating defs hoist before dependent uses and header instructions
    // receive budget priority.
    SmallVector<CgBasicBlock *, 16> LoopBlocks;
    if (auto *Root = DomTree.getNode(Header)) {
      SmallVector<llvm::DomTreeNodeBase<CgBasicBlock> *, 16> Stack;
      Stack.push_back(Root);
      while (!Stack.empty()) {
        auto *Node = Stack.pop_back_val();
        CgBasicBlock *BB = Node->getBlock();
        if (!L->contains(BB)) {
          continue;
        }
        LoopBlocks.push_back(BB);
        for (auto *Child : llvm::reverse(Node->children())) {
          Stack.push_back(Child);
        }
      }
    }

    unsigned HoistedCount = 0;
    DeadCopyCandidates.clear();
    DeadCopySeen.clear();
    for (CgBasicBlock *BB : LoopBlocks) {
      bool DominatesAllLatches = true;
      for (const CgBasicBlock *LatchBB : Latches) {
        if (!DomTree.dominates(BB, LatchBB)) {
          DominatesAllLatches = false;
          break;
        }
      }
      if (!DominatesAllLatches) {
        continue;
      }
      for (auto It = BB->begin(), End = BB->end(); It != End;) {
        auto CurIt = It++;
        CgInstruction &MI = *CurIt;
        const bool IsZeroCostPseudo =
            MI.getOpcode() == TargetOpcode::SUBREG_TO_REG;
        if (!IsZeroCostPseudo && HoistedCount >= MaxHoistedPerLoop) {
          continue;
        }
        if (!canHoistInstruction(MI, *L, Preheader, DomTree, MRI, Rewrites,
                                 CandidateCopies)) {
          continue;
        }
        for (auto [OpIdx, NewReg] : Rewrites) {
          MI.getOperand(OpIdx).setReg(NewReg);
        }
        for (CgInstruction *CopyMI : CandidateCopies) {
          if (DeadCopySeen.insert(CopyMI).second) {
            DeadCopyCandidates.push_back(CopyMI);
          }
        }
        for (CgOperand &MO : MI.operands()) {
          if (MO.isReg() && MO.isUse()) {
            MO.setIsKill(false);
          }
        }
        Preheader->splice(InsertPt, BB, CurIt);
        if (!IsZeroCostPseudo) {
          ++HoistedCount;
        }
      }
    }

    // Clean up any in-loop COPYs that became dead after operand substitution.
    // Candidates are deduplicated via DeadCopySeen and nulled upon erasure so
    // no freed instruction pointer is ever revisited; iterate to fixpoint to
    // clean multi-hop COPY chains regardless of discovery order.
    bool ErasedAny = true;
    while (ErasedAny) {
      ErasedAny = false;
      for (CgInstruction *&CopyMI : DeadCopyCandidates) {
        if (!CopyMI) {
          continue;
        }
        const Register CopyDef = CopyMI->getOperand(0).getReg();
        if (MRI.use_nodbg_empty(CopyDef)) {
          CopyMI->eraseFromParent();
          CopyMI = nullptr;
          ErasedAny = true;
        }
      }
    }
  }
}

void X86CgLoopOpt::alignLoopHeaders(CgFunction &MF) {
  const CgLoopInfo &Loops = *MF.Loops;
  for (CgBasicBlock *BB : MF) {
    if (BB->empty()) {
      continue;
    }
    if (BB != &MF.front() && Loops.isLoopHeader(BB) &&
        Loops.getLoopDepth(BB) == 1) {
      BB->setAlignment(LoopHeaderAlignLog2, 0);
    }
    if (!Loops.getLoopFor(BB)) {
      continue;
    }
    for (auto It = BB->rbegin(), End = BB->rend(); It != End; ++It) {
      const unsigned Opc = It->getOpcode();
      if (Opc == TargetOpcode::KILL || Opc == TargetOpcode::IMPLICIT_DEF) {
        continue;
      }
      if ((Opc == X86::JMP_1 || Opc == X86::JCC_1) &&
          It->getNumOperands() > 0 && It->getOperand(0).isMBB()) {
        const CgBasicBlock *Target = It->getOperand(0).getMBB();
        if (Target && Target->getNumber() <= BB->getNumber() &&
            Loops.isLoopHeader(Target)) {
          BB->setAlignBackedge(true);
        }
      }
      break;
    }
  }
}

} // namespace COMPILER
