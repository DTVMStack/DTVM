// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "compiler/mir/pass/peephole.h"
#include "compiler/context.h"
#include "compiler/mir/basic_block.h"
#include "compiler/mir/constants.h"
#include "compiler/mir/instruction.h"
#include "compiler/mir/instructions.h"
#include "compiler/mir/opcode.h"
#include "compiler/mir/pass/loop_idiom.h"
#include "compiler/mir/pass/loop_opt.h"
#include "compiler/mir/pass/value_opt.h"
#include "compiler/mir/variable.h"
#include "compiler/utils/magic_div.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Support/Casting.h"

using namespace COMPILER;

void MIRPeephole::runOnMFunction(MFunction &Func) {
  F = &Func;
  LastAssignments.clear();
  CacheBlockAssignments = false;
  AssignedVars.clear();
  for (MBasicBlock *BB : Func) {
    rewriteBlock(*BB);
  }
  MIRLoopIdiom LoopIdiom;
  LoopIdiom.runOnMFunction(Func);
  MIRValueOpt ValueOpt;
  ValueOpt.runOnMFunction(Func);
  MIRLoopOpt LoopOpt;
  LoopOpt.runOnMFunction(Func);
  hoistNonEntryFPConsts(Func);

#ifdef ZEN_ENABLE_MULTIPASS_JIT_LOGGING
  llvm::dbgs() << "\n########## MIR Dump After MIR Peephole ##########\n\n";
  Func.dump();
#endif
}

const DassignInstruction *
MIRPeephole::findLastAssignment(uint32_t VarIdx) const {
  if (!CacheBlockAssignments) {
    for (size_t I = CurStmtIndex; I > 0; --I) {
      const auto *DA =
          llvm::dyn_cast<DassignInstruction>(CurBB->begin()[I - 1]);
      if (DA && DA->getVarIdx() == VarIdx) {
        return DA;
      }
    }
    return nullptr;
  }
  ZEN_ASSERT(VarIdx < LastAssignments.size());
  return LastAssignments[VarIdx];
}

bool MIRPeephole::readsVarInBlock(const MInstruction *Inst,
                                  uint32_t TargetVar) const {
  const auto *Dr = llvm::dyn_cast_or_null<DreadInstruction>(Inst);
  if (!Dr) {
    return false;
  }
  if (Dr->getVarIdx() == TargetVar) {
    return true;
  }
  const DassignInstruction *Last = findLastAssignment(Dr->getVarIdx());
  if (!Last) {
    return false;
  }
  const auto *SrcDr =
      llvm::dyn_cast_or_null<DreadInstruction>(Last->getOperand<0>());
  return SrcDr && SrcDr->getVarIdx() == TargetVar;
}

void MIRPeephole::commuteSelfAssignBinOp(DassignInstruction &DA) const {
  MInstruction *Bin = DA.getOperand<0>();
  if (!Bin || Bin->getKind() != MInstruction::BINARY ||
      !Bin->getType()->isInteger()) {
    return;
  }
  switch (Bin->getOpcode()) {
  case OP_add:
  case OP_mul:
  case OP_and:
  case OP_or:
  case OP_xor:
    break;
  default:
    return;
  }
  MInstruction *LHS = Bin->getOperand(0);
  MInstruction *RHS = Bin->getOperand(1);
  if (!LHS || !RHS || llvm::isa<ConstantInstruction>(LHS)) {
    return;
  }
  const uint32_t TargetVar = DA.getVarIdx();
  if (!readsVarInBlock(RHS, TargetVar) || readsVarInBlock(LHS, TargetVar)) {
    return;
  }
  if (!isNontrappingPureExpr(LHS) || !isNontrappingPureExpr(RHS)) {
    return;
  }
  Bin->setOperand(0, RHS);
  Bin->setOperand(1, LHS);
}

void MIRPeephole::rewriteBlock(MBasicBlock &BB) {
  CurBB = &BB;
  for (uint32_t Var : AssignedVars) {
    LastAssignments[Var] = nullptr;
  }
  AssignedVars.clear();
  // Short blocks make prefix scans cheap. Allocate the index only when a
  // sufficiently long block can otherwise exhibit quadratic lookup work.
  CacheBlockAssignments = BB.getNumStatements() >= 32;
  if (CacheBlockAssignments && LastAssignments.empty()) {
    LastAssignments.assign(F->getNumVariables(), nullptr);
  }
  CurBlockHasCarryChain = false;
  auto hasCarryOp = [](auto &&Self, const MInstruction *Inst) -> bool {
    if (!Inst) {
      return false;
    }
    if (Inst->getKind() == MInstruction::ADC ||
        Inst->getKind() == MInstruction::SBB) {
      return true;
    }
    for (OperandNum I = 0, E = Inst->getNumOperands(); I != E; ++I) {
      if (Self(Self, Inst->getOperand(I))) {
        return true;
      }
    }
    return false;
  };
  for (const MInstruction *S : BB) {
    if (hasCarryOp(hasCarryOp, S)) {
      CurBlockHasCarryChain = true;
      break;
    }
  }
  // Use an index so branch folding can replace or erase the current
  // statement. Erasure moves the next statement into the same slot.
  for (CurStmtIndex = 0; CurStmtIndex < BB.getNumStatements();) {
    MInstruction *Inst = BB.begin()[CurStmtIndex];
    for (OperandNum I = 0, E = Inst->getNumOperands(); I != E; ++I) {
      MInstruction *Op = Inst->getOperand(I);
      if (Op == nullptr) {
        continue;
      }
      MInstruction *NewOp = rewriteExpr(Op);
      if (NewOp != Op) {
        Inst->setOperand(I, NewOp);
      }
    }
    // Update after rewriting operands: x = x + 1 must see the old x.
    if (auto *DA = llvm::dyn_cast<DassignInstruction>(Inst)) {
      commuteSelfAssignBinOp(*DA);
      if (CacheBlockAssignments) {
        const uint32_t Var = DA->getVarIdx();
        if (LastAssignments[Var] == nullptr) {
          AssignedVars.push_back(Var);
        }
        LastAssignments[Var] = DA;
      }
    }
    if (auto *BrIf = llvm::dyn_cast<BrIfInstruction>(Inst);
        BrIf && foldConstBrIf(BB, *BrIf)) {
      continue;
    }
    ++CurStmtIndex;
  }
}

MInstruction *MIRPeephole::rewriteExpr(MInstruction *Inst) {
  ZEN_ASSERT(Inst);
  // These leaves are used by their parent's folds and have no folds of
  // their own.
  if (Inst->getKind() == MInstruction::DREAD ||
      Inst->getKind() == MInstruction::CONSTANT) {
    return Inst;
  }
  for (OperandNum I = 0, E = Inst->getNumOperands(); I != E; ++I) {
    MInstruction *Op = Inst->getOperand(I);
    if (Op == nullptr) {
      continue;
    }
    MInstruction *NewOp = rewriteExpr(Op);
    if (NewOp != Op) {
      Inst->setOperand(I, NewOp);
    }
  }
  return foldExpr(Inst);
}

MInstruction *MIRPeephole::foldExpr(MInstruction *Inst) {
  if (MInstruction *New = foldConversion(Inst)) {
    return New;
  }
  if (MInstruction *New = foldBitCountEqZero(Inst)) {
    return New;
  }
  if (MInstruction *New = foldSelectICmp(Inst)) {
    return New;
  }
  if (MInstruction *New = foldSelectConstCond(Inst)) {
    return New;
  }
  if (MInstruction *New = foldSelectCmpZero(Inst)) {
    return New;
  }
  if (MInstruction *New = foldConstCmp(Inst)) {
    return New;
  }
  if (MInstruction *New = foldRotate(Inst)) {
    return New;
  }
  if (MInstruction *New = foldAlgebra(Inst)) {
    if (New == Inst) {
      return New;
    }
    // Re-fold add/sub/shl so add-imm reassoc and mul→shl compose. Do not
    // re-fold and/mul-by-zero: urem(x,1) becomes and(x,0) when x may trap,
    // and a second algebra pass would drop the nested udiv/fptosi/DIV.
    const Opcode NewOpc = New->getOpcode();
    if (NewOpc == OP_add || NewOpc == OP_sub || NewOpc == OP_shl) {
      return foldExpr(New);
    }
    return New;
  }
  if (MInstruction *New = foldSignedPositivePow2Div(Inst)) {
    return New;
  }
  if (MInstruction *New = foldU32MagicDivRem(Inst)) {
    return New;
  }
  return Inst;
}

MInstruction *MIRPeephole::foldBitCountEqZero(MInstruction *Inst) {
  auto *Cmp = llvm::dyn_cast<CmpInstruction>(Inst);
  if (!Cmp) {
    return nullptr;
  }
  const CmpInstruction::Predicate Pred = Cmp->getPredicate();
  if (Pred != CmpInstruction::ICMP_EQ && Pred != CmpInstruction::ICMP_NE) {
    return nullptr;
  }

  MInstruction *LHS = Cmp->getOperand<0>();
  MInstruction *RHS = Cmp->getOperand<1>();
  MInstruction *BitCount = nullptr;
  if (isIntZero(RHS) && LHS &&
      (LHS->getOpcode() == OP_ctz || LHS->getOpcode() == OP_clz)) {
    BitCount = LHS;
  } else if (isIntZero(LHS) && RHS &&
             (RHS->getOpcode() == OP_ctz || RHS->getOpcode() == OP_clz)) {
    BitCount = RHS;
  } else {
    return nullptr;
  }

  MInstruction *X = BitCount->getOperand<0>();
  MType *XTy = X->getType();
  if (!XTy->isInteger()) {
    return nullptr;
  }

  const bool WantEq = Pred == CmpInstruction::ICMP_EQ;
  if (BitCount->getOpcode() == OP_ctz) {
    // ctz(x)==0  <=>  (x & 1) != 0
    // ctz(x)!=0  <=>  (x & 1) == 0
    MInstruction *One = makeIntConst(XTy, 1);
    MInstruction *Masked = makeAnd(XTy, X, One);
    MInstruction *Zero = makeIntConst(XTy, 0);
    return makeICmp(WantEq ? CmpInstruction::ICMP_NE : CmpInstruction::ICMP_EQ,
                    Cmp->getType(), Masked, Zero);
  }

  // clz(x)==0  <=>  sign bit set  <=>  x < 0 (signed)
  // clz(x)!=0  <=>  x >= 0
  MInstruction *Zero = makeIntConst(XTy, 0);
  return makeICmp(WantEq ? CmpInstruction::ICMP_SLT : CmpInstruction::ICMP_SGE,
                  Cmp->getType(), X, Zero);
}

MInstruction *MIRPeephole::foldSelectICmp(MInstruction *Inst) {
  auto *Cmp = llvm::dyn_cast<CmpInstruction>(Inst);
  if (!Cmp) {
    return nullptr;
  }
  const CmpInstruction::Predicate Pred = Cmp->getPredicate();
  if (Pred != CmpInstruction::ICMP_EQ && Pred != CmpInstruction::ICMP_NE) {
    return nullptr;
  }

  MInstruction *LHS = Cmp->getOperand<0>();
  MInstruction *RHS = Cmp->getOperand<1>();
  SelectInstruction *Sel = nullptr;
  MInstruction *Key = nullptr;
  if (auto *S = llvm::dyn_cast<SelectInstruction>(LHS)) {
    Sel = S;
    Key = RHS;
  } else if (auto *S = llvm::dyn_cast<SelectInstruction>(RHS)) {
    Sel = S;
    Key = LHS;
  } else {
    return nullptr;
  }

  llvm::APInt TrueVal, FalseVal, KeyVal;
  if (!matchIntConst(Sel->getOperand<1>(), TrueVal) ||
      !matchIntConst(Sel->getOperand<2>(), FalseVal) ||
      !matchIntConst(Key, KeyVal)) {
    return nullptr;
  }

  MInstruction *Cond = Sel->getOperand<0>();
  if (TrueVal == FalseVal) {
    if (!isPureExpr(Sel)) {
      return nullptr;
    }
    const bool Eq = TrueVal == KeyVal;
    const bool Result = Pred == CmpInstruction::ICMP_EQ ? Eq : !Eq;
    return makeIntConst(Cmp->getType(), Result ? 1 : 0);
  }
  if (KeyVal != TrueVal && KeyVal != FalseVal) {
    if (!isPureExpr(Sel)) {
      return nullptr;
    }
    return makeIntConst(Cmp->getType(),
                        Pred == CmpInstruction::ICMP_EQ ? 0 : 1);
  }

  const bool CmpToTrueArm = KeyVal == TrueVal;
  const bool TrueWhenCondTrue =
      Pred == CmpInstruction::ICMP_EQ ? CmpToTrueArm : !CmpToTrueArm;
  MInstruction *Zero = makeIntConst(Cond->getType(), 0);
  return makeICmp(TrueWhenCondTrue ? CmpInstruction::ICMP_NE
                                   : CmpInstruction::ICMP_EQ,
                  Cmp->getType(), Cond, Zero);
}

MInstruction *MIRPeephole::foldSelectConstCond(MInstruction *Inst) {
  auto *Sel = llvm::dyn_cast<SelectInstruction>(Inst);
  if (!Sel) {
    return nullptr;
  }
  MInstruction *Cond = Sel->getOperand<0>();
  MInstruction *TrueV = Sel->getOperand<1>();
  MInstruction *FalseV = Sel->getOperand<2>();
  if (samePureValue(TrueV, FalseV)) {
    // Dropping Cond is only safe if it has no effects or traps.
    return isNontrappingPureExpr(Cond) ? TrueV : nullptr;
  }
  llvm::APInt CondVal;
  if (!matchIntConst(Cond, CondVal)) {
    return nullptr;
  }
  MInstruction *Keep = CondVal.isZero() ? FalseV : TrueV;
  MInstruction *Drop = CondVal.isZero() ? TrueV : FalseV;
  if (!isNontrappingPureExpr(Drop)) {
    return nullptr;
  }
  return Keep;
}

// LLVM InstCombine / Cranelift isle pattern:
//   select(cmp_ne(x, 0), a, b) -> select(x, a, b)
// Restricted to i8/i32 because X86CgLowering::lowerSelectExpr emits
// TEST8rr/TEST32rr on non-cmp select conditions (i64 would ignore high 32
// bits).
MInstruction *MIRPeephole::foldSelectCmpZero(MInstruction *Inst) {
  auto *Sel = llvm::dyn_cast<SelectInstruction>(Inst);
  if (!Sel) {
    return nullptr;
  }
  auto *Cmp = llvm::dyn_cast<CmpInstruction>(Sel->getOperand<0>());
  if (!Cmp || Cmp->getPredicate() != CmpInstruction::ICMP_NE) {
    return nullptr;
  }
  MInstruction *LHS = Cmp->getOperand<0>();
  MInstruction *RHS = Cmp->getOperand<1>();
  MInstruction *Dyn = nullptr;
  if (isIntZero(RHS) && isPureExpr(RHS)) {
    Dyn = LHS;
  } else if (isIntZero(LHS) && isPureExpr(LHS)) {
    Dyn = RHS;
  } else {
    return nullptr;
  }
  MType *DynTy = Dyn->getType();
  if (!DynTy || (!DynTy->isI32() && !DynTy->isI8())) {
    return nullptr;
  }
  return F->createInstruction<SelectInstruction>(false, *CurBB, Sel->getType(),
                                                 Dyn, Sel->getOperand<1>(),
                                                 Sel->getOperand<2>());
}

// LLVM InstCombine (foldOrOfBitShr/matchRotate) & Cranelift isle rotate rules:
//   (x << c) | (x >>> (W - c)) -> rotl(x, c)  (and ^ / commuted forms)
// Masks shift counts modulo W to preserve Wasm shift semantics and rejects
// trapping/effectful x so evaluating x once stays semantically identical.
MInstruction *MIRPeephole::foldRotate(MInstruction *Inst) {
  if (Inst->getKind() != MInstruction::BINARY) {
    return nullptr;
  }
  const Opcode Opc = Inst->getOpcode();
  if (Opc != OP_or && Opc != OP_xor) {
    return nullptr;
  }
  MType *Ty = Inst->getType();
  if (!Ty || (!Ty->isI32() && !Ty->isI64())) {
    return nullptr;
  }
  const unsigned Width = Ty->getBitWidth();
  const unsigned ShiftMask = Width - 1u;

  auto tryMatch = [&](MInstruction *A, MInstruction *B) -> MInstruction * {
    if (!A || !B || A->getKind() != MInstruction::BINARY ||
        B->getKind() != MInstruction::BINARY) {
      return nullptr;
    }
    if (A->getOpcode() != OP_shl || B->getOpcode() != OP_ushr) {
      return nullptr;
    }
    llvm::APInt ShLVal, ShRVal;
    if (!matchIntConstLookThrough(A->getOperand<1>(), ShLVal) ||
        !matchIntConstLookThrough(B->getOperand<1>(), ShRVal)) {
      return nullptr;
    }
    if (ShLVal.getBitWidth() != Width || ShRVal.getBitWidth() != Width) {
      return nullptr;
    }
    const unsigned ShL =
        static_cast<unsigned>(ShLVal.getZExtValue()) & ShiftMask;
    const unsigned ShR =
        static_cast<unsigned>(ShRVal.getZExtValue()) & ShiftMask;
    if (ShL == 0 || ShR == 0 || ShL + ShR != Width) {
      return nullptr;
    }
    MInstruction *X1 = A->getOperand<0>();
    MInstruction *X2 = B->getOperand<0>();
    if (!samePureValue(X1, X2)) {
      return nullptr;
    }
    return makeBin(OP_rotl, Ty, X1, makeIntConst(Ty, ShL));
  };

  if (MInstruction *New =
          tryMatch(Inst->getOperand<0>(), Inst->getOperand<1>())) {
    return New;
  }
  return tryMatch(Inst->getOperand<1>(), Inst->getOperand<0>());
}

// LLVM InstCombine / Cranelift isle conversion folds:
//   trunc(uext/sext(x)) -> x | trunc(x) | uext/sext(x)
//   trunc(trunc(x)) -> trunc(x), uext(uext(x)) -> uext(x), sext(sext(x)) ->
//   sext(x) trunc(and(uext(x), C)) -> and(x, trunc(C))
MInstruction *MIRPeephole::foldConversion(MInstruction *Inst) {
  if (Inst->getKind() != MInstruction::CONVERSION) {
    return nullptr;
  }
  const Opcode Opc = Inst->getOpcode();
  if (Opc != OP_trunc && Opc != OP_uext && Opc != OP_sext) {
    return nullptr;
  }
  MType *DstTy = Inst->getType();
  MInstruction *Op = Inst->getOperand<0>();
  if (!DstTy || !Op || !DstTy->isInteger() || !Op->getType()->isInteger()) {
    return nullptr;
  }
  const unsigned DstW = DstTy->getBitWidth();

  llvm::APInt CV;
  if (matchIntConst(Op, CV)) {
    if (Opc == OP_uext) {
      return makeIntConst(DstTy, CV.zext(DstW).getZExtValue());
    }
    if (Opc == OP_sext) {
      return makeIntConst(DstTy, CV.sext(DstW).getZExtValue());
    }
    return makeIntConst(DstTy, CV.trunc(DstW).getZExtValue());
  }

  const unsigned MidW = Op->getType()->getBitWidth();
  if (Op->getKind() == MInstruction::CONVERSION) {
    const Opcode InnerOpc = Op->getOpcode();
    MInstruction *InnerOp = Op->getOperand<0>();
    MType *SrcTy = InnerOp ? InnerOp->getType() : nullptr;
    if (SrcTy && SrcTy->isInteger()) {
      const unsigned SrcW = SrcTy->getBitWidth();
      if (Opc == OP_trunc && (InnerOpc == OP_uext || InnerOpc == OP_sext)) {
        if (SrcTy->getKind() == DstTy->getKind()) {
          return InnerOp;
        }
        if (DstW < SrcW && SrcW < MidW) {
          return makeConv(OP_trunc, DstTy, InnerOp);
        }
        if (SrcW < DstW && DstW < MidW) {
          return makeConv(InnerOpc, DstTy, InnerOp);
        }
      }
      if (Opc == OP_trunc && InnerOpc == OP_trunc && DstW < MidW &&
          MidW < SrcW) {
        return makeConv(OP_trunc, DstTy, InnerOp);
      }
      if ((Opc == OP_uext || Opc == OP_sext) && InnerOpc == Opc &&
          SrcW < MidW && MidW < DstW) {
        return makeConv(Opc, DstTy, InnerOp);
      }
    }
  }

  if (Opc == OP_trunc) {
    MInstruction *Masked = nullptr;
    llvm::APInt Mask;
    if (matchBinImm(Op, OP_and, Masked, Mask) &&
        Masked->getOpcode() == OP_uext &&
        Masked->getOperand<0>()->getType()->getKind() == DstTy->getKind() &&
        Mask.getBitWidth() == MidW) {
      const uint64_t NarrowMask = Mask.trunc(DstW).getZExtValue();
      return makeAnd(DstTy, Masked->getOperand<0>(),
                     makeIntConst(DstTy, NarrowMask));
    }
  }
  return nullptr;
}

MInstruction *MIRPeephole::foldConstCmp(MInstruction *Inst) {
  auto *Cmp = llvm::dyn_cast<CmpInstruction>(Inst);
  if (!Cmp) {
    return nullptr;
  }
  MInstruction *LHS = Cmp->getOperand<0>();
  MInstruction *RHS = Cmp->getOperand<1>();
  if (LHS == RHS && LHS->getType()->isInteger() && isPureExpr(LHS)) {
    switch (Cmp->getPredicate()) {
    case CmpInstruction::ICMP_EQ:
    case CmpInstruction::ICMP_UGE:
    case CmpInstruction::ICMP_ULE:
    case CmpInstruction::ICMP_SGE:
    case CmpInstruction::ICMP_SLE:
      return makeIntConst(Cmp->getType(), 1);
    case CmpInstruction::ICMP_NE:
    case CmpInstruction::ICMP_UGT:
    case CmpInstruction::ICMP_ULT:
    case CmpInstruction::ICMP_SGT:
    case CmpInstruction::ICMP_SLT:
      return makeIntConst(Cmp->getType(), 0);
    default:
      break;
    }
  }

  llvm::APInt LV, RV;
  if (!LHS->getType()->isInteger() || !matchIntConst(LHS, LV) ||
      !matchIntConst(RHS, RV)) {
    return nullptr;
  }
  if (LV.getBitWidth() != RV.getBitWidth()) {
    return nullptr;
  }
  return makeIntConst(Cmp->getType(),
                      evalICmp(Cmp->getPredicate(), LV, RV) ? 1 : 0);
}

MInstruction *MIRPeephole::foldAlgebra(MInstruction *Inst) {
  if (Inst->getOpcode() == OP_not) {
    MInstruction *Op = Inst->getOperand<0>();
    if (Op->getOpcode() == OP_not) {
      return Op->getOperand<0>();
    }
    llvm::APInt CV;
    if (matchIntConst(Op, CV)) {
      return makeIntConst(Inst->getType(), (~CV).getZExtValue());
    }
    return nullptr;
  }

  if (Inst->getKind() != MInstruction::BINARY) {
    return nullptr;
  }
  if (!Inst->getType()->isInteger()) {
    return nullptr;
  }

  MInstruction *LHS = Inst->getOperand<0>();
  MInstruction *RHS = Inst->getOperand<1>();
  const Opcode Opc = Inst->getOpcode();
  MType *Ty = Inst->getType();
  if (CurBlockHasCarryChain && (Opc == OP_add || Opc == OP_sub)) {
    return nullptr;
  }

  llvm::APInt LV, RV;
  const bool LConst = matchIntConst(LHS, LV) || matchAssignedIntConst(LHS, LV);
  const bool RConst = matchIntConst(RHS, RV) || matchAssignedIntConst(RHS, RV);

  if (LConst && RConst && LV.getBitWidth() == RV.getBitWidth()) {
    const unsigned Width = LV.getBitWidth();
    const unsigned ShiftMask = Width - 1;
    switch (Opc) {
    case OP_add:
      return makeIntConst(Ty, (LV + RV).getZExtValue());
    case OP_sub:
      return makeIntConst(Ty, (LV - RV).getZExtValue());
    case OP_mul:
      return makeIntConst(Ty, (LV * RV).getZExtValue());
    case OP_and:
      return makeIntConst(Ty, (LV & RV).getZExtValue());
    case OP_or:
      return makeIntConst(Ty, (LV | RV).getZExtValue());
    case OP_xor:
      return makeIntConst(Ty, (LV ^ RV).getZExtValue());
    case OP_shl:
      return makeIntConst(Ty,
                          LV.shl(RV.getZExtValue() & ShiftMask).getZExtValue());
    case OP_ushr:
      return makeIntConst(
          Ty, LV.lshr(RV.getZExtValue() & ShiftMask).getZExtValue());
    case OP_sshr:
      return makeIntConst(
          Ty, LV.ashr(RV.getZExtValue() & ShiftMask).getZExtValue());
    case OP_rotl:
      return makeIntConst(
          Ty, LV.rotl(static_cast<unsigned>(RV.getZExtValue() & ShiftMask))
                  .getZExtValue());
    case OP_rotr:
      return makeIntConst(
          Ty, LV.rotr(static_cast<unsigned>(RV.getZExtValue() & ShiftMask))
                  .getZExtValue());
    // Unsigned div/rem by a *nonzero* constant cannot trap. Zero-divisor
    // stays as udiv/urem so wasm IntegerDivisionByZero is preserved.
    case OP_udiv:
      if (!RV.isZero()) {
        return makeIntConst(Ty, LV.udiv(RV).getZExtValue());
      }
      break;
    case OP_urem:
      if (!RV.isZero()) {
        return makeIntConst(Ty, LV.urem(RV).getZExtValue());
      }
      break;
    default:
      break;
    }
  }

  auto same = [&](MInstruction *A, MInstruction *B) { return A == B; };

  // Folds that return a constant or one operand discard the other
  // subtree. Refuse that unless the discarded tree is pure (no load /
  // call / wasm-check). Frontend nesting currently avoids this, but the
  // pass must not rely on that discipline.
  switch (Opc) {
  case OP_add:
    if (isIntZero(RHS) && isPureExpr(RHS)) {
      return LHS;
    }
    if (isIntZero(LHS) && isPureExpr(LHS)) {
      return RHS;
    }
    // i64 ADD may feed EVM ADC: reassociation preserves the value but
    // can change the carry-out of the final addition.
    if (!Ty->isI32()) {
      break;
    }
    {
      // add(add(x, C1), C2) → add(x, C1+C2) (two's complement wrap).
      MInstruction *InnerDyn = nullptr;
      llvm::APInt C1, C2;
      auto tryReassoc = [&](MInstruction *AddOp,
                            MInstruction *Other) -> MInstruction * {
        if (!matchIntConst(Other, C2) || !matchAddImm(AddOp, InnerDyn, C1)) {
          return nullptr;
        }
        if (C1.getBitWidth() != C2.getBitWidth()) {
          return nullptr;
        }
        llvm::APInt Sum = C1 + C2;
        if (Sum.isZero()) {
          return InnerDyn;
        }
        return makeAdd(Ty, InnerDyn, makeIntConst(Ty, Sum.getZExtValue()));
      };
      if (MInstruction *New = tryReassoc(LHS, RHS)) {
        return New;
      }
      if (MInstruction *New = tryReassoc(RHS, LHS)) {
        return New;
      }
    }
    break;
  case OP_sub:
    if (isIntZero(RHS) && isPureExpr(RHS)) {
      return LHS;
    }
    if (same(LHS, RHS) && isPureExpr(LHS)) {
      return makeIntConst(Ty, 0);
    }
    // Only i32: i64 SUB can produce the borrow consumed by EVM SBB.
    // ADD(x, -C) has the same value but a different CF for nonzero C.
    if (Ty->isI32() && RConst && !RV.isZero()) {
      llvm::APInt Neg = -RV;
      return makeAdd(Ty, LHS, makeIntConst(Ty, Neg.getZExtValue()));
    }
    break;
  case OP_mul:
    if (isIntZero(LHS) && isPureExpr(RHS)) {
      return makeIntConst(Ty, 0);
    }
    if (isIntZero(RHS) && isPureExpr(LHS)) {
      return makeIntConst(Ty, 0);
    }
    if (isIntOne(RHS) && isPureExpr(RHS)) {
      return LHS;
    }
    if (isIntOne(LHS) && isPureExpr(LHS)) {
      return RHS;
    }
    {
      auto tryShl = [&](MInstruction *Dyn,
                        const llvm::APInt &C) -> MInstruction * {
        if (!C.isPowerOf2() || C.isOne() || C.isZero()) {
          return nullptr;
        }
        const unsigned Sh = C.logBase2();
        if (Sh >= Ty->getBitWidth()) {
          return nullptr;
        }
        return makeShl(Ty, Dyn, makeIntConst(Ty, Sh));
      };
      if (RConst) {
        if (MInstruction *New = tryShl(LHS, RV)) {
          return New;
        }
      }
      if (LConst) {
        if (MInstruction *New = tryShl(RHS, LV)) {
          return New;
        }
      }
    }
    break;
  case OP_and:
    if (isIntZero(LHS) && isPureExpr(RHS)) {
      return makeIntConst(Ty, 0);
    }
    if (isIntZero(RHS) && isPureExpr(LHS)) {
      return makeIntConst(Ty, 0);
    }
    if (isIntAllOnes(RHS) && isPureExpr(RHS)) {
      return LHS;
    }
    if (isIntAllOnes(LHS) && isPureExpr(LHS)) {
      return RHS;
    }
    if (same(LHS, RHS)) {
      return LHS;
    }
    // x & (x | y) -> x ; (x | y) & x -> x
    if (RHS->getOpcode() == OP_or &&
        (RHS->getOperand<0>() == LHS || RHS->getOperand<1>() == LHS) &&
        isPureExpr(RHS)) {
      return LHS;
    }
    if (LHS->getOpcode() == OP_or &&
        (LHS->getOperand<0>() == RHS || LHS->getOperand<1>() == RHS) &&
        isPureExpr(LHS)) {
      return RHS;
    }
    // (x & y) & y -> x & y
    if (LHS->getOpcode() == OP_and &&
        (LHS->getOperand<0>() == RHS || LHS->getOperand<1>() == RHS) &&
        isPureExpr(RHS)) {
      return LHS;
    }
    if (MInstruction *New = foldConstAssoc(Inst)) {
      return New;
    }
    if (MInstruction *New = foldAndKnownZeroMask(Inst)) {
      return New;
    }
    break;
  case OP_or:
    if (isIntZero(RHS) && isPureExpr(RHS)) {
      return LHS;
    }
    if (isIntZero(LHS) && isPureExpr(LHS)) {
      return RHS;
    }
    if (isIntAllOnes(LHS) && isPureExpr(RHS)) {
      return makeIntConst(
          Ty, llvm::APInt::getAllOnes(Ty->getBitWidth()).getZExtValue());
    }
    if (isIntAllOnes(RHS) && isPureExpr(LHS)) {
      return makeIntConst(
          Ty, llvm::APInt::getAllOnes(Ty->getBitWidth()).getZExtValue());
    }
    if (same(LHS, RHS)) {
      return LHS;
    }
    // x | (x & y) -> x
    if (RHS->getOpcode() == OP_and &&
        (RHS->getOperand<0>() == LHS || RHS->getOperand<1>() == LHS) &&
        isPureExpr(RHS)) {
      return LHS;
    }
    if (LHS->getOpcode() == OP_and &&
        (LHS->getOperand<0>() == RHS || LHS->getOperand<1>() == RHS) &&
        isPureExpr(LHS)) {
      return RHS;
    }
    if (LHS->getOpcode() == OP_or &&
        (LHS->getOperand<0>() == RHS || LHS->getOperand<1>() == RHS) &&
        isPureExpr(RHS)) {
      return LHS;
    }
    if (MInstruction *New = foldConstAssoc(Inst)) {
      return New;
    }
    break;
  case OP_xor:
    if (isIntZero(RHS) && isPureExpr(RHS)) {
      return LHS;
    }
    if (isIntZero(LHS) && isPureExpr(LHS)) {
      return RHS;
    }
    if (same(LHS, RHS) && isPureExpr(LHS)) {
      return makeIntConst(Ty, 0);
    }
    if (MInstruction *New = foldConstAssoc(Inst)) {
      return New;
    }
    break;
  case OP_shl:
  case OP_ushr:
  case OP_sshr:
  case OP_rotl:
  case OP_rotr:
    if (isIntZero(RHS)) {
      return LHS;
    }
    break;
  default:
    break;
  }

  // Strength-reduce unsigned pow2 div/rem. lowerDivRemExpr always emits
  // DIV/IDIV (EAX:EDX constrained); the ISD::UDIV→SRL rewrite in
  // fastEmit_ri_ is unreachable for these opcodes. Signed div/rem are
  // left alone: wasm srem rounds toward zero, so it is not an AND, and
  // sdiv-by-2 is not an arithmetic shift.
  if (RConst && RV.isPowerOf2()) {
    if (Opc == OP_udiv) {
      const unsigned ShAmt = RV.logBase2();
      if (ShAmt == 0) {
        return LHS;
      }
      return makeUShr(Ty, LHS, makeIntConst(Ty, ShAmt));
    }
    if (Opc == OP_urem) {
      if (RV.isOne()) {
        // x % 1 == 0, but only fold to a constant when x cannot trap or
        // have effects. Otherwise keep evaluating x (and(x, 0) still
        // avoids DIV). isPureExpr alone is not enough: it does not
        // reject nested udiv/urem/sdiv/srem, wasm_fptosi/fptoui, i128
        // overflow ops, or EVM_UDIV128_BY64 (unguarded DIV64r).
        if (isNontrappingPureExpr(LHS)) {
          return makeIntConst(Ty, 0);
        }
        return makeAnd(Ty, LHS, makeIntConst(Ty, 0));
      }
      return makeAnd(Ty, LHS, makeIntConst(Ty, (RV - 1).getZExtValue()));
    }
  }
  return nullptr;
}

void MIRPeephole::removeEdgeAndPhiIncomings(MBasicBlock &From,
                                            MBasicBlock *To) {
  if (To == nullptr) {
    return;
  }
  bool IsSucc = false;
  for (MBasicBlock *Succ : From.successors()) {
    if (Succ == To) {
      IsSucc = true;
      break;
    }
  }
  if (!IsSucc) {
    return;
  }
  From.removeSuccessor(To);
  // Drop may stay reachable via other preds (shared EVM JUMPDEST).
  // Strip this edge's phi incomings so pred-count == incoming-count.
  for (MInstruction *Inst : To->phis()) {
    auto *Phi = llvm::dyn_cast<PhiInstruction>(Inst);
    if (!Phi) {
      continue;
    }
    for (int J = static_cast<int>(Phi->getNumIncoming()) - 1; J >= 0; --J) {
      if (Phi->getIncomingBlock(static_cast<size_t>(J)) == &From) {
        Phi->removeIncoming(static_cast<size_t>(J));
      }
    }
  }
}

bool MIRPeephole::foldConstBrIf(MBasicBlock &BB, BrIfInstruction &BrIf) {
  llvm::APInt CondVal;
  if (!matchIntConst(BrIf.getOperand<0>(), CondVal)) {
    return false;
  }

  MBasicBlock *TrueBB = BrIf.getTrueBlock();
  MBasicBlock *FalseBB = BrIf.hasFalseBlock() ? BrIf.getFalseBlock() : nullptr;
  const bool Taken = !CondVal.isZero();
  MBasicBlock *Keep = Taken ? TrueBB : FalseBB;
  MBasicBlock *Drop = Taken ? FalseBB : TrueBB;

  if (Keep == nullptr) {
    // br_if 0, T (no false) → fall through to the next statement.
    if (Drop) {
      removeEdgeAndPhiIncomings(BB, Drop);
    }
    BB.eraseStatement(&BrIf);
    return true;
  }

  if (Drop && Drop != Keep) {
    removeEdgeAndPhiIncomings(BB, Drop);
  }

  BrInstruction *NewBr =
      F->createInstruction<BrInstruction>(false, BB, F->getContext(), Keep);
  BB.replaceStatement(&BrIf, NewBr);
  return false;
}

MInstruction *MIRPeephole::foldU32MagicDivRem(MInstruction *Inst) {
  const bool IsRem = Inst->getOpcode() == OP_urem;
  if (Inst->getOpcode() != OP_udiv && !IsRem) {
    return nullptr;
  }
  MType *Ty = Inst->getType();
  if (!Ty || !Ty->isI32()) {
    return nullptr;
  }
  MInstruction *LHS = Inst->getOperand<0>();
  MInstruction *RHS = Inst->getOperand<1>();
  llvm::APInt RV;
  if (!matchIntConstLookThrough(RHS, RV) || RV.isZero()) {
    return nullptr;
  }
  if (RV.getBitWidth() != 32) {
    return nullptr;
  }
  // Remainder reuses the dividend in q and x - q*d. The Wasm frontend
  // materializes source expressions once; raw effectful/trapping MIR trees
  // must remain intact.
  if (IsRem && !isNontrappingPureExpr(LHS)) {
    return nullptr;
  }
  const auto Mag = tryU32MagicUDiv(static_cast<uint32_t>(RV.getZExtValue()));
  if (!Mag) {
    return nullptr;
  }
  // The add-indicator expansion shares LHS and its high product. Keep
  // effectful expression trees intact, as in the signed pow2 fold;
  // frontend dividends already materialized in locals remain eligible.
  if (Mag->IsAdd && !isPureExpr(LHS)) {
    return nullptr;
  }

  MType *I64 = &CompileContext::I64Type;
  MInstruction *X64 = makeConv(OP_uext, I64, LHS);
  MInstruction *Prod = makeBin(OP_mul, I64, X64, makeIntConst(I64, Mag->Magic));
  MInstruction *Q;
  if (!Mag->IsAdd) {
    MInstruction *Shifted =
        makeBin(OP_ushr, I64, Prod, makeIntConst(I64, 32u + Mag->ShiftAmount));
    Q = makeConv(OP_trunc, Ty, Shifted);
  } else {
    MInstruction *Hi = makeConv(
        OP_trunc, Ty, makeBin(OP_ushr, I64, Prod, makeIntConst(I64, 32)));
    MInstruction *Half =
        makeBin(OP_ushr, Ty, makeBin(OP_sub, Ty, LHS, Hi), makeIntConst(Ty, 1));
    MInstruction *Sum = makeBin(OP_add, Ty, Half, Hi);
    Q = Mag->ShiftAmount <= 1
            ? Sum
            : makeBin(OP_ushr, Ty, Sum, makeIntConst(Ty, Mag->ShiftAmount - 1));
  }
  if (!IsRem) {
    return Q;
  }
  return makeBin(OP_sub, Ty, LHS,
                 makeBin(OP_mul, Ty, Q, makeIntConst(Ty, RV.getZExtValue())));
}

MInstruction *MIRPeephole::makeIntConst(MType *Ty, uint64_t Val) {
  ZEN_ASSERT(F && CurBB && Ty);
  MConstantInt *C = MConstantInt::get(F->getContext(), *Ty, Val);
  return F->createInstruction<ConstantInstruction>(false, *CurBB, Ty, *C);
}

MInstruction *MIRPeephole::makeConv(Opcode Opc, MType *Ty, MInstruction *Op) {
  return F->createInstruction<ConversionInstruction>(false, *CurBB, Opc, Ty,
                                                     Op);
}

MInstruction *MIRPeephole::makeICmp(CmpInstruction::Predicate Pred, MType *Ty,
                                    MInstruction *LHS, MInstruction *RHS) {
  return F->createInstruction<CmpInstruction>(false, *CurBB, Pred, Ty, LHS,
                                              RHS);
}

MInstruction *MIRPeephole::makeAnd(MType *Ty, MInstruction *LHS,
                                   MInstruction *RHS) {
  return makeBin(OP_and, Ty, LHS, RHS);
}

MInstruction *MIRPeephole::makeBin(Opcode Opc, MType *Ty, MInstruction *LHS,
                                   MInstruction *RHS) {
  return F->createInstruction<BinaryInstruction>(false, *CurBB, Opc, Ty, LHS,
                                                 RHS);
}

MInstruction *MIRPeephole::makeUShr(MType *Ty, MInstruction *LHS,
                                    MInstruction *RHS) {
  return F->createInstruction<BinaryInstruction>(false, *CurBB, OP_ushr, Ty,
                                                 LHS, RHS);
}

MInstruction *MIRPeephole::makeAdd(MType *Ty, MInstruction *LHS,
                                   MInstruction *RHS) {
  return F->createInstruction<BinaryInstruction>(false, *CurBB, OP_add, Ty, LHS,
                                                 RHS);
}

MInstruction *MIRPeephole::makeShl(MType *Ty, MInstruction *LHS,
                                   MInstruction *RHS) {
  return F->createInstruction<BinaryInstruction>(false, *CurBB, OP_shl, Ty, LHS,
                                                 RHS);
}

bool MIRPeephole::matchBinImm(MInstruction *Inst, Opcode Opc,
                              MInstruction *&Dyn, llvm::APInt &Imm) const {
  if (Inst == nullptr || Inst->getOpcode() != Opc) {
    return false;
  }
  if (matchIntConst(Inst->getOperand<1>(), Imm)) {
    Dyn = Inst->getOperand<0>();
    return true;
  }
  if (matchIntConst(Inst->getOperand<0>(), Imm)) {
    Dyn = Inst->getOperand<1>();
    return true;
  }
  return false;
}

bool MIRPeephole::matchAddImm(MInstruction *Inst, MInstruction *&Dyn,
                              llvm::APInt &Imm) const {
  return matchBinImm(Inst, OP_add, Dyn, Imm);
}

// LLVM InstCombine associative constant folds:
//   (x & C1) & C2 -> x & (C1 & C2)
//   (x | C1) | C2 -> x | (C1 | C2)
//   (x ^ C1) ^ C2 -> x ^ (C1 ^ C2)
MInstruction *MIRPeephole::foldConstAssoc(MInstruction *Inst) {
  const Opcode Opc = Inst->getOpcode();
  if (Opc != OP_and && Opc != OP_or && Opc != OP_xor) {
    return nullptr;
  }
  MType *Ty = Inst->getType();
  if (!Ty || !Ty->isInteger()) {
    return nullptr;
  }
  const unsigned Width = Ty->getBitWidth();

  auto tryFold = [&](MInstruction *Inner,
                     MInstruction *Other) -> MInstruction * {
    llvm::APInt C1, C2;
    MInstruction *X = nullptr;
    if (!matchIntConst(Other, C2) || !matchBinImm(Inner, Opc, X, C1)) {
      return nullptr;
    }
    if (C1.getBitWidth() != Width || C2.getBitWidth() != Width) {
      return nullptr;
    }
    if (Opc == OP_and) {
      llvm::APInt Comb = C1 & C2;
      if (Comb.isZero()) {
        return isNontrappingPureExpr(X) ? makeIntConst(Ty, 0)
                                        : makeAnd(Ty, X, makeIntConst(Ty, 0));
      }
      if (Comb == C1) {
        return Inner;
      }
      return makeBin(OP_and, Ty, X, makeIntConst(Ty, Comb.getZExtValue()));
    }
    if (Opc == OP_or) {
      llvm::APInt Comb = C1 | C2;
      if (Comb.isAllOnes()) {
        MInstruction *AllOnes = makeIntConst(Ty, Comb.getZExtValue());
        return isNontrappingPureExpr(X) ? AllOnes
                                        : makeBin(OP_or, Ty, X, AllOnes);
      }
      if (Comb == C1) {
        return Inner;
      }
      return makeBin(OP_or, Ty, X, makeIntConst(Ty, Comb.getZExtValue()));
    }
    llvm::APInt Comb = C1 ^ C2;
    if (Comb.isZero()) {
      return X;
    }
    return makeBin(OP_xor, Ty, X, makeIntConst(Ty, Comb.getZExtValue()));
  };

  if (MInstruction *New =
          tryFold(Inst->getOperand<0>(), Inst->getOperand<1>())) {
    return New;
  }
  return tryFold(Inst->getOperand<1>(), Inst->getOperand<0>());
}

// LLVM InstCombine / DemandedBits-style redundant mask elimination:
//   and(uext(x:iN), mask) -> uext(x)      when mask covers [0, N)
//   and(load_u(iN), mask) -> load_u(iN)   when mask covers [0, N)
//   and(ushr(x, c), mask) -> ushr(x, c)   when mask covers [0, W - c)
//   and(shl(x, c), mask)  -> shl(x, c)    when mask covers [c, W)
MInstruction *MIRPeephole::foldAndKnownZeroMask(MInstruction *Inst) {
  MType *Ty = Inst->getType();
  if (!Ty || (!Ty->isI32() && !Ty->isI64())) {
    return nullptr;
  }
  MInstruction *Dyn = nullptr;
  llvm::APInt Mask;
  if (!matchBinImm(Inst, OP_and, Dyn, Mask)) {
    return nullptr;
  }
  const unsigned Width = Ty->getBitWidth();
  if (Mask.getBitWidth() != Width || !Dyn) {
    return nullptr;
  }
  if (Dyn->getOpcode() == OP_uext) {
    MType *SrcTy = Dyn->getOperand<0>()->getType();
    if (SrcTy && SrcTy->isInteger() && SrcTy->getBitWidth() < Width) {
      llvm::APInt Need =
          llvm::APInt::getLowBitsSet(Width, SrcTy->getBitWidth());
      if ((Mask & Need) == Need) {
        return Dyn;
      }
    }
  }
  if (const auto *Ld = llvm::dyn_cast<LoadInstruction>(Dyn)) {
    MType *SrcTy = Ld->getSrcType();
    if (!Ld->getSext() && SrcTy && SrcTy->isInteger() &&
        SrcTy->getBitWidth() < Width) {
      llvm::APInt Need =
          llvm::APInt::getLowBitsSet(Width, SrcTy->getBitWidth());
      if ((Mask & Need) == Need) {
        return Dyn;
      }
    }
  }
  if (Dyn->getKind() == MInstruction::BINARY &&
      (Dyn->getOpcode() == OP_ushr || Dyn->getOpcode() == OP_shl)) {
    llvm::APInt ShVal;
    if (matchIntConstLookThrough(Dyn->getOperand<1>(), ShVal) &&
        ShVal.getBitWidth() == Width) {
      const unsigned Sh =
          static_cast<unsigned>(ShVal.getZExtValue()) & (Width - 1u);
      if (Sh > 0) {
        llvm::APInt Need = Dyn->getOpcode() == OP_ushr
                               ? llvm::APInt::getLowBitsSet(Width, Width - Sh)
                               : llvm::APInt::getHighBitsSet(Width, Width - Sh);
        if ((Mask & Need) == Need) {
          return Dyn;
        }
      }
    }
  }
  return nullptr;
}

MInstruction *MIRPeephole::foldSignedPositivePow2Div(MInstruction *Inst) {
  if (Inst->getOpcode() != OP_sdiv) {
    return nullptr;
  }
  if (!Inst->getType()->isInteger()) {
    return nullptr;
  }
  MInstruction *LHS = Inst->getOperand<0>();
  MInstruction *RHS = Inst->getOperand<1>();
  unsigned ShiftAmt = 0;
  if (!matchPositivePow2Const(RHS, ShiftAmt) || !isPureExpr(RHS)) {
    return nullptr;
  }
  // /1 is identity. Discarding the constant rhs is safe.
  if (ShiftAmt == 0) {
    return LHS;
  }
  // LHS is evaluated twice in the bias formula; refuse loads/calls.
  if (!isPureExpr(LHS)) {
    return nullptr;
  }
  MType *Ty = Inst->getType();
  const unsigned BitWidth = Ty->getBitWidth();
  if (BitWidth != 32 && BitWidth != 64) {
    return nullptr;
  }
  if (ShiftAmt >= BitWidth - 1) {
    return nullptr;
  }
  const uint64_t BiasMask = (uint64_t(1) << ShiftAmt) - 1;
  MInstruction *Sign =
      makeBin(OP_sshr, Ty, LHS, makeIntConst(Ty, BitWidth - 1));
  MInstruction *Bias = makeBin(OP_and, Ty, Sign, makeIntConst(Ty, BiasMask));
  MInstruction *Biased = makeBin(OP_add, Ty, LHS, Bias);
  return makeBin(OP_sshr, Ty, Biased, makeIntConst(Ty, ShiftAmt));
}

bool MIRPeephole::matchIntConst(const MInstruction *Inst,
                                llvm::APInt &Val) const {
  if (Inst == nullptr) {
    return false;
  }
  const auto *C = llvm::dyn_cast<ConstantInstruction>(Inst);
  if (!C) {
    return false;
  }
  const auto *CI = llvm::dyn_cast<MConstantInt>(&C->getConstant());
  if (!CI) {
    return false;
  }
  Val = CI->getValue();
  return true;
}

bool MIRPeephole::matchAssignedIntConst(const MInstruction *Inst,
                                        llvm::APInt &Val) const {
  const auto *Dr = llvm::dyn_cast_or_null<DreadInstruction>(Inst);
  if (!Dr) {
    return false;
  }
  const DassignInstruction *DA = findLastAssignment(Dr->getVarIdx());
  return DA && matchIntConst(DA->getOperand<0>(), Val);
}

bool MIRPeephole::matchPositivePow2Const(const MInstruction *Inst,
                                         unsigned &ShiftAmt) const {
  llvm::APInt V;
  if (!matchIntConst(Inst, V) || !V.isStrictlyPositive() || !V.isPowerOf2()) {
    return false;
  }
  ShiftAmt = V.logBase2();
  return true;
}

bool MIRPeephole::matchIntConstLookThrough(const MInstruction *Inst,
                                           llvm::APInt &Val) const {
  return matchIntConst(Inst, Val) || matchAssignedIntConst(Inst, Val);
}

bool MIRPeephole::isIntZero(const MInstruction *Inst) const {
  llvm::APInt V;
  return matchIntConst(Inst, V) && V.isZero();
}

bool MIRPeephole::isIntOne(const MInstruction *Inst) const {
  llvm::APInt V;
  return matchIntConst(Inst, V) && V.isOne();
}

bool MIRPeephole::isIntAllOnes(const MInstruction *Inst) const {
  llvm::APInt V;
  return matchIntConst(Inst, V) && V.isAllOnes();
}

bool MIRPeephole::isPureExpr(const MInstruction *Inst) {
  if (Inst == nullptr) {
    return true;
  }
  switch (Inst->getKind()) {
  case MInstruction::LOAD:
  case MInstruction::STORE:
  case MInstruction::CALL:
  case MInstruction::WASM_CHECK:
  case MInstruction::PHI:
    return false;
  default:
    break;
  }
  for (OperandNum I = 0, E = Inst->getNumOperands(); I != E; ++I) {
    if (!isPureExpr(Inst->getOperand(I))) {
      return false;
    }
  }
  return true;
}

bool MIRPeephole::exprMayTrap(const MInstruction *Inst) {
  if (Inst == nullptr) {
    return false;
  }
  const Opcode Opc = Inst->getOpcode();
  if (Opc == OP_udiv || Opc == OP_urem || Opc == OP_sdiv || Opc == OP_srem) {
    return true;
  }
  if (Opc == OP_wasm_fptosi || Opc == OP_wasm_fptoui) {
    return true;
  }
  if (Opc >= OP_OVERFLOW_BIN_EXPR_START && Opc <= OP_OVERFLOW_BIN_EXPR_END) {
    return true;
  }
  if (Inst->getKind() == MInstruction::OVERFLOW_I128_BINARY) {
    return true;
  }
  // Unguarded x86 DIV64r: traps on divisor 0 or a quotient that does
  // not fit in 64 bits. EVM_UREM128_BY64 is an extractor; recursion
  // on its operand covers it once the division is classified.
  if (Inst->getKind() == MInstruction::EVM_UDIV128_BY64) {
    return true;
  }
  for (OperandNum I = 0, E = Inst->getNumOperands(); I != E; ++I) {
    if (exprMayTrap(Inst->getOperand(I))) {
      return true;
    }
  }
  return false;
}

bool MIRPeephole::isNontrappingPureExpr(const MInstruction *Inst) {
  return isPureExpr(Inst) && !exprMayTrap(Inst);
}

bool MIRPeephole::samePureValue(const MInstruction *A,
                                const MInstruction *B) const {
  if (!A || !B || !isNontrappingPureExpr(A) || !isNontrappingPureExpr(B)) {
    return false;
  }
  if (A == B) {
    return true;
  }
  if (const auto *DA = llvm::dyn_cast<DreadInstruction>(A)) {
    if (const auto *DB = llvm::dyn_cast<DreadInstruction>(B)) {
      return DA->getVarIdx() == DB->getVarIdx();
    }
  }
  llvm::APInt VA, VB;
  if (matchIntConst(A, VA) && matchIntConst(B, VB)) {
    return VA.getBitWidth() == VB.getBitWidth() && VA == VB;
  }
  return false;
}

bool MIRPeephole::evalICmp(CmpInstruction::Predicate Pred,
                           const llvm::APInt &LHS, const llvm::APInt &RHS) {
  switch (Pred) {
  case CmpInstruction::ICMP_EQ:
    return LHS == RHS;
  case CmpInstruction::ICMP_NE:
    return LHS != RHS;
  case CmpInstruction::ICMP_UGT:
    return LHS.ugt(RHS);
  case CmpInstruction::ICMP_UGE:
    return LHS.uge(RHS);
  case CmpInstruction::ICMP_ULT:
    return LHS.ult(RHS);
  case CmpInstruction::ICMP_ULE:
    return LHS.ule(RHS);
  case CmpInstruction::ICMP_SGT:
    return LHS.sgt(RHS);
  case CmpInstruction::ICMP_SGE:
    return LHS.sge(RHS);
  case CmpInstruction::ICMP_SLT:
    return LHS.slt(RHS);
  case CmpInstruction::ICMP_SLE:
    return LHS.sle(RHS);
  default:
    ZEN_ASSERT(false && "evalICmp: non-integer predicate");
    return false;
  }
}

static MConstantFloat *matchNonZeroFPConst(MInstruction *Inst) {
  auto *C = llvm::dyn_cast<ConstantInstruction>(Inst);
  if (!C || !C->getType()->isFloat()) {
    return nullptr;
  }
  auto *CF = llvm::dyn_cast<MConstantFloat>(&C->getConstant());
  if (!CF || CF->getValue().isExactlyValue(+0.0)) {
    return nullptr;
  }
  return CF;
}

// Materialize each distinct non-+0.0 FP constant used outside the entry
// block once in entry. This is not loop/preheader analysis and has no
// use-frequency or cold-path filter: every eligible constant is initialized
// on every invocation, which can grow the frame and live ranges.
void MIRPeephole::hoistNonEntryFPConsts(MFunction &Func) {
  if (!Func.mayHaveFPConstant() || Func.getNumBasicBlocks() < 2) {
    return;
  }
  MBasicBlock *Entry = Func.getEntryBasicBlock();
  if (!Entry->predecessors().empty()) {
    // Backedge into the entry would re-execute a hoisted dassign.
    return;
  }

  llvm::DenseMap<MConstantFloat *, MType *> ToHoist;
  llvm::SmallVector<std::pair<MConstantFloat *, MType *>, 4> Ordered;
  auto Collect = [&](auto &&Self, MInstruction *Inst) -> void {
    if (Inst == nullptr) {
      return;
    }
    if (MConstantFloat *CF = matchNonZeroFPConst(Inst)) {
      if (ToHoist.try_emplace(CF, Inst->getType()).second) {
        Ordered.emplace_back(CF, Inst->getType());
      }
      return;
    }
    for (OperandNum I = 0, E = Inst->getNumOperands(); I != E; ++I) {
      Self(Self, Inst->getOperand(I));
    }
  };

  for (MBasicBlock *BB : Func) {
    if (BB == Entry) {
      continue;
    }
    for (MInstruction *Stmt : *BB) {
      Collect(Collect, Stmt);
    }
  }
  if (Ordered.empty()) {
    return;
  }

  llvm::DenseMap<MConstantFloat *, uint32_t> VarOf;
  llvm::SmallPtrSet<MInstruction *, 8> InitAssigns;
  size_t InsertIdx = 0;
  for (MInstruction *Stmt : *Entry) {
    if (Stmt->getOpcode() != OP_phi) {
      break;
    }
    ++InsertIdx;
  }

  CompileContext &Ctx = Func.getContext();
  for (auto [CF, Ty] : Ordered) {
    Variable *Var = Func.createVariable(Ty);
    const uint32_t VarIdx = Var->getVarIdx();
    VarOf[CF] = VarIdx;
    MInstruction *Init =
        Func.createInstruction<ConstantInstruction>(false, *Entry, Ty, *CF);
    MInstruction *Assign = Func.createInstruction<DassignInstruction>(
        false, *Entry, &Ctx.VoidType, Init, VarIdx);
    Entry->addStatement(InsertIdx++, Assign);
    InitAssigns.insert(Assign);
  }

  auto Replace = [&](auto &&Self, MInstruction *Inst) -> void {
    if (Inst == nullptr) {
      return;
    }
    if (InitAssigns.contains(Inst)) {
      return;
    }
    for (OperandNum I = 0, E = Inst->getNumOperands(); I != E; ++I) {
      MInstruction *Op = Inst->getOperand(I);
      if (Op == nullptr) {
        continue;
      }
      if (MConstantFloat *CF = matchNonZeroFPConst(Op)) {
        auto It = VarOf.find(CF);
        if (It != VarOf.end()) {
          MInstruction *Dr = Func.createInstruction<DreadInstruction>(
              false, *Entry, Op->getType(), It->second);
          Inst->setOperand(I, Dr);
          continue;
        }
      }
      Self(Self, Op);
    }
  };

  for (MBasicBlock *BB : Func) {
    for (MInstruction *Stmt : *BB) {
      Replace(Replace, Stmt);
    }
  }
}
