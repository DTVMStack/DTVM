// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "compiler/mir/pass/loop_opt.h"
#include "compiler/context.h"
#include "compiler/mir/basic_block.h"
#include "compiler/mir/constants.h"
#include "compiler/mir/instruction.h"
#include "compiler/mir/instructions.h"
#include "compiler/mir/opcode.h"
#include "compiler/mir/pointer.h"
#include "compiler/mir/type.h"
#include "compiler/mir/variable.h"
#include "runtime/instance.h"
#include "llvm/ADT/APInt.h"
#include "llvm/ADT/BitVector.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/Hashing.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Support/Casting.h"
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <utility>

using namespace COMPILER;

namespace {

constexpr uint32_t kNoVar = ~0u;
constexpr size_t kMaxPartALoopStmts = 256;
constexpr uint32_t kMaxStepMag = 65536;
constexpr uint32_t kMaxGuardedLoadHoist = 4;
constexpr uint32_t kMaxPromotedStores = 2;
constexpr size_t kMaxLICMLoopBlocks = 16;
constexpr size_t kMaxLICMLoopStmts = 256;
constexpr uint32_t kMaxLICMHoistsPerLoop = 16;
constexpr uint64_t kMaxSafeMemEndOff = (1ULL << 34);

template <typename Fn>
void forEachChildExpr(const MInstruction *Inst, Fn &&Callback) {
  if (!Inst) {
    return;
  }
  for (OperandNum I = 0, E = Inst->getNumOperands(); I != E; ++I) {
    if (const MInstruction *Op = Inst->getOperand(I)) {
      Callback(Op);
    }
  }
  switch (Inst->getKind()) {
  case MInstruction::LOAD:
    if (const MInstruction *Idx =
            llvm::cast<LoadInstruction>(Inst)->getIndex()) {
      Callback(Idx);
    }
    break;
  case MInstruction::STORE:
    if (const MInstruction *Idx =
            llvm::cast<StoreInstruction>(Inst)->getIndex()) {
      Callback(Idx);
    }
    break;
  case MInstruction::WASM_CHECK:
    if (const auto *Chk =
            llvm::dyn_cast<WasmCheckMemoryAccessInstruction>(Inst)) {
      if (const MInstruction *Base = Chk->getBase()) {
        Callback(Base);
      }
    }
    break;
  case MInstruction::CALL:
    if (const auto *IC = llvm::dyn_cast<ICallInstruction>(Inst)) {
      if (const MInstruction *Callee = IC->getCalleeAddr()) {
        Callback(Callee);
      }
    }
    break;
  default:
    break;
  }
}

bool matchIntConstU64(const MInstruction *Inst, uint64_t &Val) {
  const auto *CI = llvm::dyn_cast_or_null<ConstantInstruction>(Inst);
  if (!CI || !CI->getType()->isInteger()) {
    return false;
  }
  const auto *IntC = llvm::dyn_cast<MConstantInt>(&CI->getConstant());
  if (!IntC) {
    return false;
  }
  Val = IntC->getValue().getZExtValue();
  return true;
}

bool isPowerOf2U32(uint32_t V) { return V != 0 && (V & (V - 1u)) == 0; }

uint32_t log2U32(uint32_t V) {
  ZEN_ASSERT(isPowerOf2U32(V));
  uint32_t Shift = 0;
  while ((V >> Shift) > 1u) {
    ++Shift;
  }
  return Shift;
}

CmpInstruction::Predicate invertICmpPred(CmpInstruction::Predicate Pred) {
  switch (Pred) {
  case CmpInstruction::ICMP_EQ:
    return CmpInstruction::ICMP_NE;
  case CmpInstruction::ICMP_NE:
    return CmpInstruction::ICMP_EQ;
  case CmpInstruction::ICMP_UGT:
    return CmpInstruction::ICMP_ULE;
  case CmpInstruction::ICMP_UGE:
    return CmpInstruction::ICMP_ULT;
  case CmpInstruction::ICMP_ULT:
    return CmpInstruction::ICMP_UGE;
  case CmpInstruction::ICMP_ULE:
    return CmpInstruction::ICMP_UGT;
  case CmpInstruction::ICMP_SGT:
    return CmpInstruction::ICMP_SLE;
  case CmpInstruction::ICMP_SGE:
    return CmpInstruction::ICMP_SLT;
  case CmpInstruction::ICMP_SLT:
    return CmpInstruction::ICMP_SGE;
  case CmpInstruction::ICMP_SLE:
    return CmpInstruction::ICMP_SGT;
  default:
    ZEN_ASSERT(false && "non-integer predicate");
    return Pred;
  }
}

CmpInstruction::Predicate swapICmpPred(CmpInstruction::Predicate Pred) {
  switch (Pred) {
  case CmpInstruction::ICMP_EQ:
  case CmpInstruction::ICMP_NE:
    return Pred;
  case CmpInstruction::ICMP_UGT:
    return CmpInstruction::ICMP_ULT;
  case CmpInstruction::ICMP_UGE:
    return CmpInstruction::ICMP_ULE;
  case CmpInstruction::ICMP_ULT:
    return CmpInstruction::ICMP_UGT;
  case CmpInstruction::ICMP_ULE:
    return CmpInstruction::ICMP_UGE;
  case CmpInstruction::ICMP_SGT:
    return CmpInstruction::ICMP_SLT;
  case CmpInstruction::ICMP_SGE:
    return CmpInstruction::ICMP_SLE;
  case CmpInstruction::ICMP_SLT:
    return CmpInstruction::ICMP_SGT;
  case CmpInstruction::ICMP_SLE:
    return CmpInstruction::ICMP_SGE;
  default:
    ZEN_ASSERT(false && "non-integer predicate");
    return Pred;
  }
}

bool isExceptionBlock(const MFunction &Func, const MBasicBlock *BB) {
  if (!BB) {
    return false;
  }
  if (BB == Func.getExceptionHandlingBB() ||
      BB == Func.getExceptionReturnBB()) {
    return true;
  }
  for (const auto &Entry : Func.getExceptionSetBBs()) {
    if (Entry.second == BB) {
      return true;
    }
  }
  return false;
}

const MBasicBlock *getExceptionSetBB(const MFunction &Func, ErrorCode Code) {
  const auto &Map = Func.getExceptionSetBBs();
  auto It = Map.find(Code);
  return It == Map.end() ? nullptr : It->second;
}

struct WasmMemInfo {
  uint32_t MemBaseVarIdx = kNoVar;
  uint32_t MemSizeVarIdx = kNoVar;
  uint64_t MemBaseOffset = 0;
  uint64_t MemSizeOffset = 0;
  bool UseSoftMemCheck = false;
};

bool findWasmLinearMemoryInfo(const MFunction &Func, WasmMemInfo &Out) {
  static_assert(offsetof(zen::runtime::MemoryInstance, MemBase) >
                offsetof(zen::runtime::MemoryInstance, MemSize));
  constexpr uint64_t kMemBaseToSizeDelta =
      offsetof(zen::runtime::MemoryInstance, MemBase) -
      offsetof(zen::runtime::MemoryInstance, MemSize);
  constexpr uint64_t kMinMemBaseOffset =
      sizeof(zen::runtime::Instance) +
      offsetof(zen::runtime::MemoryInstance, MemBase);

  const MFunctionType *FTy = Func.getFunctionType();
  if (!FTy || FTy->getNumParams() == 0 ||
      !FTy->getParamTypes()[0]->isPointer()) {
    return false;
  }

  const MBasicBlock *Entry = Func.getEntryBasicBlock();
  const size_t NumStmts = Entry->getNumStatements();
  if (NumStmts < 2) {
    return false;
  }

  const MBasicBlock *StackExhaustedBB =
      getExceptionSetBB(Func, ErrorCode::CallStackExhausted);

  size_t StackCheckIdx = NumStmts;
  for (size_t I = 0; I + 1 < NumStmts; ++I) {
    const MInstruction *Stmt = Entry->begin()[I];
    const Opcode Opc = Stmt->getOpcode();
    if (Opc == OP_wasm_visit_stack_guard ||
        Opc == OP_wasm_check_stack_boundary) {
      StackCheckIdx = I;
      break;
    }
    if (StackExhaustedBB) {
      if (const auto *BrIf = llvm::dyn_cast<BrIfInstruction>(Stmt);
          BrIf && !BrIf->hasFalseBlock() &&
          BrIf->getTrueBlock() == StackExhaustedBB) {
        StackCheckIdx = I;
        break;
      }
    }
  }
  if (StackCheckIdx + 1 >= NumStmts) {
    return false;
  }

  const auto *BaseDA =
      llvm::dyn_cast<DassignInstruction>(Entry->begin()[StackCheckIdx + 1]);
  if (!BaseDA) {
    return false;
  }
  const auto *BaseLd =
      llvm::dyn_cast_or_null<LoadInstruction>(BaseDA->getOperand<0>());
  if (!BaseLd || BaseLd->getIndex() != nullptr ||
      !BaseLd->getDestType()->isI64() || !BaseLd->getSrcType()->isI64() ||
      BaseLd->getOffset() < 0) {
    return false;
  }
  const auto *BaseDr =
      llvm::dyn_cast_or_null<DreadInstruction>(BaseLd->getBase());
  if (!BaseDr || BaseDr->getVarIdx() != 0) {
    return false;
  }
  const uint64_t BaseOff = static_cast<uint64_t>(BaseLd->getOffset());
  if (BaseOff < kMinMemBaseOffset) {
    return false;
  }

  Out.MemBaseVarIdx = BaseDA->getVarIdx();
  Out.MemBaseOffset = BaseOff;
  Out.MemSizeOffset = BaseOff - kMemBaseToSizeDelta;
  Out.MemSizeVarIdx = kNoVar;
  Out.UseSoftMemCheck = false;

  if (StackCheckIdx + 2 < NumStmts) {
    if (const auto *SizeDA = llvm::dyn_cast<DassignInstruction>(
            Entry->begin()[StackCheckIdx + 2])) {
      const auto *SizeLd =
          llvm::dyn_cast_or_null<LoadInstruction>(SizeDA->getOperand<0>());
      if (SizeLd && SizeLd->getIndex() == nullptr &&
          SizeLd->getDestType()->isI32() && SizeLd->getSrcType()->isI32() &&
          SizeLd->getOffset() >= 0 &&
          static_cast<uint64_t>(SizeLd->getOffset()) == Out.MemSizeOffset) {
        const auto *SizeDr =
            llvm::dyn_cast_or_null<DreadInstruction>(SizeLd->getBase());
        if (SizeDr && SizeDr->getVarIdx() == 0) {
          Out.MemSizeVarIdx = SizeDA->getVarIdx();
          Out.UseSoftMemCheck = true;
        }
      }
    }
  }
  return true;
}

bool matchLinearMemBase(const MInstruction *Base, uint32_t MemBaseVarIdx,
                        uint64_t &HighDelta) {
  HighDelta = 0;
  if (!Base || Base->getOpcode() != OP_inttoptr) {
    return false;
  }
  const MInstruction *Addr = Base->getOperand(0);
  if (const auto *Dr = llvm::dyn_cast_or_null<DreadInstruction>(Addr)) {
    return Dr->getVarIdx() == MemBaseVarIdx;
  }
  if (Addr && Addr->getKind() == MInstruction::BINARY &&
      Addr->getOpcode() == OP_add) {
    const MInstruction *L = Addr->getOperand(0);
    const MInstruction *R = Addr->getOperand(1);
    uint64_t C = 0;
    if (const auto *Dr = llvm::dyn_cast_or_null<DreadInstruction>(L);
        Dr && Dr->getVarIdx() == MemBaseVarIdx && matchIntConstU64(R, C) &&
        C == (uint64_t(INT32_MAX) + 1ULL)) {
      HighDelta = C;
      return true;
    }
    if (const auto *Dr = llvm::dyn_cast_or_null<DreadInstruction>(R);
        Dr && Dr->getVarIdx() == MemBaseVarIdx && matchIntConstU64(L, C) &&
        C == (uint64_t(INT32_MAX) + 1ULL)) {
      HighDelta = C;
      return true;
    }
  }
  return false;
}

bool isInstanceFieldBase(const MInstruction *Base) {
  const auto *Dr = llvm::dyn_cast_or_null<DreadInstruction>(Base);
  return Dr && Dr->getVarIdx() == 0;
}

// ============================================================================
// Part A: Counted Affine Loop Bounds-Check Versioning, Guarded Load Hoisting,
//         Invariant Store Sinking (Pattern A), and Load-Modify-Store Register
//         Promotion (Pattern B)
//
// Design references:
//   - Carr & Kennedy (SPE 1994, scalar replacement / register promotion)
//   - LLVM LoopVersioning / LICM register promotion, adapted to Wasm flat
//     linear memory with exact uint64 non-overlap, wraparound, and MemSize
//     preheader guards.
// ============================================================================

struct AffineI32 {
  struct Term {
    uint32_t VarIdx;
    uint32_t Coeff; // non-zero mod 2^32
  };
  llvm::SmallVector<Term, 4> Terms; // sorted by VarIdx
  uint32_t Const = 0;
  bool Valid = false;

  static AffineI32 makeInvalid() { return AffineI32{}; }

  static AffineI32 makeConst(uint32_t C) {
    AffineI32 A;
    A.Const = C;
    A.Valid = true;
    return A;
  }

  static AffineI32 makeVar(uint32_t VarIdx) {
    AffineI32 A;
    A.Terms.push_back({VarIdx, 1u});
    A.Valid = true;
    return A;
  }

  bool isConst() const { return Valid && Terms.empty(); }

  bool isSingleVarWithCoeffOne(uint32_t &VarIdx, uint32_t &Off) const {
    if (!Valid || Terms.size() != 1 || Terms[0].Coeff != 1u) {
      return false;
    }
    VarIdx = Terms[0].VarIdx;
    Off = Const;
    return true;
  }

  static AffineI32 add(const AffineI32 &LHS, const AffineI32 &RHS) {
    if (!LHS.Valid || !RHS.Valid) {
      return makeInvalid();
    }
    AffineI32 Res;
    Res.Valid = true;
    Res.Const = LHS.Const + RHS.Const;
    size_t I = 0, J = 0;
    while (I < LHS.Terms.size() && J < RHS.Terms.size()) {
      if (LHS.Terms[I].VarIdx < RHS.Terms[J].VarIdx) {
        Res.Terms.push_back(LHS.Terms[I++]);
      } else if (RHS.Terms[J].VarIdx < LHS.Terms[I].VarIdx) {
        Res.Terms.push_back(RHS.Terms[J++]);
      } else {
        uint32_t C = LHS.Terms[I].Coeff + RHS.Terms[J].Coeff;
        if (C != 0) {
          Res.Terms.push_back({LHS.Terms[I].VarIdx, C});
        }
        ++I;
        ++J;
      }
    }
    while (I < LHS.Terms.size()) {
      Res.Terms.push_back(LHS.Terms[I++]);
    }
    while (J < RHS.Terms.size()) {
      Res.Terms.push_back(RHS.Terms[J++]);
    }
    if (Res.Terms.size() > 6) {
      return makeInvalid();
    }
    return Res;
  }

  static AffineI32 mulConst(const AffineI32 &A, uint32_t Factor) {
    if (!A.Valid) {
      return makeInvalid();
    }
    if (Factor == 0) {
      return makeConst(0);
    }
    AffineI32 Res;
    Res.Valid = true;
    Res.Const = A.Const * Factor;
    for (const Term &T : A.Terms) {
      uint32_t C = T.Coeff * Factor;
      if (C != 0) {
        Res.Terms.push_back({T.VarIdx, C});
      }
    }
    return Res;
  }

  static AffineI32 sub(const AffineI32 &LHS, const AffineI32 &RHS) {
    return add(LHS, mulConst(RHS, 0xffffffffu));
  }

  bool sameTerms(const AffineI32 &Other) const {
    if (!Valid || !Other.Valid || Terms.size() != Other.Terms.size()) {
      return false;
    }
    for (size_t I = 0; I < Terms.size(); ++I) {
      if (Terms[I].VarIdx != Other.Terms[I].VarIdx ||
          Terms[I].Coeff != Other.Terms[I].Coeff) {
        return false;
      }
    }
    return true;
  }

  bool operator==(const AffineI32 &Other) const {
    return sameTerms(Other) && Const == Other.Const;
  }
};

enum class PartALoopShape : uint8_t {
  PostTest1,
  PreTest2,
};

struct PartALoopTopology {
  PartALoopShape Shape = PartALoopShape::PostTest1;
  MBasicBlock *HeaderBB = nullptr;
  MBasicBlock *BodyBB = nullptr;
  MBasicBlock *ExitBB = nullptr;
  llvm::SmallVector<MBasicBlock *, 2> LoopBlocks;
  const MInstruction *HCond = nullptr;
  bool HContinueOnTrue = false;

  bool contains(const MBasicBlock *BB) const {
    return std::find(LoopBlocks.begin(), LoopBlocks.end(), BB) !=
           LoopBlocks.end();
  }
};

bool checkPartABlockControlFlow(const MBasicBlock *BB,
                                const MBasicBlock *AllowedOOBBB,
                                llvm::ArrayRef<MBasicBlock *> AllowedTargets) {
  if (!BB || BB->empty() || !BB->phis().empty()) {
    return false;
  }
  const size_t NumStmts = BB->getNumStatements();
  for (size_t I = 0; I + 1 < NumStmts; ++I) {
    const MInstruction *Stmt = BB->begin()[I];
    switch (Stmt->getKind()) {
    case MInstruction::BR:
    case MInstruction::BR_IF:
    case MInstruction::SWITCH:
    case MInstruction::RETURN:
    case MInstruction::PHI:
    case MInstruction::CALL:
      return false;
    default:
      break;
    }
  }
  for (MBasicBlock *Succ : BB->successors()) {
    if (Succ == AllowedOOBBB) {
      continue;
    }
    if (std::find(AllowedTargets.begin(), AllowedTargets.end(), Succ) ==
        AllowedTargets.end()) {
      return false;
    }
  }
  return true;
}

bool matchPartALoopTopology(const MFunction &Func, MBasicBlock *HeaderBB,
                            const MBasicBlock *AllowedOOBBB,
                            PartALoopTopology &Out) {
  if (!HeaderBB || HeaderBB == Func.getEntryBasicBlock() || HeaderBB->empty() ||
      !HeaderBB->phis().empty() || isExceptionBlock(Func, HeaderBB)) {
    return false;
  }
  const MInstruction *Term =
      HeaderBB->begin()[HeaderBB->getNumStatements() - 1];
  const auto *HBrIf = llvm::dyn_cast<BrIfInstruction>(Term);
  if (!HBrIf || !HBrIf->hasFalseBlock()) {
    return false;
  }
  MBasicBlock *HTrue = HBrIf->getTrueBlock();
  MBasicBlock *HFalse = HBrIf->getFalseBlock();
  if (!HTrue || !HFalse || HTrue == HFalse) {
    return false;
  }

  // Case 1: Single-block bottom-tested loop.
  if (HTrue == HeaderBB || HFalse == HeaderBB) {
    MBasicBlock *ExitBB = (HTrue == HeaderBB) ? HFalse : HTrue;
    if (isExceptionBlock(Func, ExitBB) || !ExitBB->phis().empty()) {
      return false;
    }
    MBasicBlock *Allowed[2] = {HeaderBB, ExitBB};
    if (!checkPartABlockControlFlow(HeaderBB, AllowedOOBBB, Allowed)) {
      return false;
    }
    Out.Shape = PartALoopShape::PostTest1;
    Out.HeaderBB = HeaderBB;
    Out.BodyBB = nullptr;
    Out.ExitBB = ExitBB;
    Out.LoopBlocks = {HeaderBB};
    Out.HCond = HBrIf->getOperand<0>();
    Out.HContinueOnTrue = (HTrue == HeaderBB);
    return true;
  }

  // Case 2: Two-block top-tested loop (Header -> Body -> Header, Header ->
  // Exit).
  for (int Side = 0; Side < 2; ++Side) {
    MBasicBlock *BodyBB = (Side == 0) ? HTrue : HFalse;
    MBasicBlock *ExitBB = (Side == 0) ? HFalse : HTrue;
    if (isExceptionBlock(Func, BodyBB) || isExceptionBlock(Func, ExitBB) ||
        BodyBB->empty() || !BodyBB->phis().empty() || !ExitBB->phis().empty()) {
      continue;
    }
    auto BodyPreds = BodyBB->predecessors();
    if (std::distance(BodyPreds.begin(), BodyPreds.end()) != 1 ||
        *BodyPreds.begin() != HeaderBB) {
      continue;
    }
    const MInstruction *BTerm = BodyBB->begin()[BodyBB->getNumStatements() - 1];
    const auto *BBr = llvm::dyn_cast<BrInstruction>(BTerm);
    if (!BBr || BBr->getTargetBlock() != HeaderBB) {
      continue;
    }
    MBasicBlock *HAllowed[2] = {BodyBB, ExitBB};
    MBasicBlock *BAllowed[1] = {HeaderBB};
    if (!checkPartABlockControlFlow(HeaderBB, AllowedOOBBB, HAllowed) ||
        !checkPartABlockControlFlow(BodyBB, AllowedOOBBB, BAllowed)) {
      continue;
    }
    Out.Shape = PartALoopShape::PreTest2;
    Out.HeaderBB = HeaderBB;
    Out.BodyBB = BodyBB;
    Out.ExitBB = ExitBB;
    Out.LoopBlocks = {HeaderBB, BodyBB};
    Out.HCond = HBrIf->getOperand<0>();
    Out.HContinueOnTrue = (Side == 0);
    return true;
  }

  return false;
}

bool collectPartAExternalPreds(const PartALoopTopology &Topo,
                               llvm::SmallVectorImpl<MBasicBlock *> &Preds) {
  Preds.clear();
  uint32_t LatchCount = 0;
  MBasicBlock *ExpectedLatch =
      (Topo.Shape == PartALoopShape::PostTest1) ? Topo.HeaderBB : Topo.BodyBB;
  for (MBasicBlock *Pred : Topo.HeaderBB->predecessors()) {
    if (Pred == ExpectedLatch) {
      ++LatchCount;
      continue;
    }
    if (Topo.contains(Pred)) {
      return false;
    }
    if (std::find(Preds.begin(), Preds.end(), Pred) != Preds.end()) {
      continue;
    }
    bool FoundEdge = false;
    for (const MInstruction *Stmt : *Pred) {
      if (const auto *Br = llvm::dyn_cast<BrInstruction>(Stmt)) {
        if (Br->getTargetBlock() == Topo.HeaderBB) {
          FoundEdge = true;
        }
      } else if (const auto *BrIf = llvm::dyn_cast<BrIfInstruction>(Stmt)) {
        if (BrIf->getTrueBlock() == Topo.HeaderBB ||
            (BrIf->hasFalseBlock() && BrIf->getFalseBlock() == Topo.HeaderBB)) {
          FoundEdge = true;
        }
      } else if (const auto *Sw = llvm::dyn_cast<SwitchInstruction>(Stmt)) {
        if (Sw->getDefaultBlock() == Topo.HeaderBB) {
          return false;
        }
        for (uint32_t I = 0; I < Sw->getNumCases(); ++I) {
          if (Sw->getCaseBlock(I) == Topo.HeaderBB) {
            return false;
          }
        }
      }
    }
    if (!FoundEdge) {
      return false;
    }
    Preds.push_back(Pred);
  }
  return LatchCount == 1 && !Preds.empty();
}

bool isSafeExprInPartALoop(const MInstruction *Inst, uint32_t MemBaseVarIdx) {
  if (!Inst) {
    return true;
  }
  switch (Inst->getKind()) {
  case MInstruction::CALL:
  case MInstruction::PHI:
  case MInstruction::SWITCH:
  case MInstruction::RETURN:
  case MInstruction::OVERFLOW_I128_BINARY:
  case MInstruction::EVM_UMUL128:
  case MInstruction::EVM_UMUL128_HI:
  case MInstruction::EVM_U256_MUL:
  case MInstruction::EVM_U256_MUL_RESULT:
  case MInstruction::EVM_UDIV128_BY64:
  case MInstruction::EVM_UREM128_BY64:
  case MInstruction::ADC:
  case MInstruction::SBB:
    return false;
  case MInstruction::WASM_CHECK:
    if (Inst->getOpcode() != OP_wasm_check_memory_access) {
      return false;
    }
    break;
  default:
    break;
  }
  const Opcode Opc = Inst->getOpcode();
  if (Opc == OP_sdiv || Opc == OP_udiv || Opc == OP_srem || Opc == OP_urem ||
      Opc == OP_wasm_fptosi || Opc == OP_wasm_fptoui ||
      (Opc >= OP_OVERFLOW_BIN_EXPR_START && Opc <= OP_OVERFLOW_BIN_EXPR_END)) {
    return false;
  }
  if (const auto *Ld = llvm::dyn_cast<LoadInstruction>(Inst)) {
    uint64_t HighDelta = 0;
    const bool IsLinear =
        matchLinearMemBase(Ld->getBase(), MemBaseVarIdx, HighDelta) &&
        Ld->getScale() == 1 && Ld->getOffset() >= 0;
    const bool IsGlobal = isInstanceFieldBase(Ld->getBase()) &&
                          Ld->getIndex() == nullptr && Ld->getScale() == 1 &&
                          Ld->getOffset() >= 0;
    if (!IsLinear && !IsGlobal) {
      return false;
    }
  } else if (const auto *St = llvm::dyn_cast<StoreInstruction>(Inst)) {
    uint64_t HighDelta = 0;
    const bool IsLinear =
        matchLinearMemBase(St->getBase(), MemBaseVarIdx, HighDelta) &&
        St->getScale() == 1 && St->getOffset() >= 0;
    const bool IsGlobal = isInstanceFieldBase(St->getBase()) &&
                          St->getIndex() == nullptr && St->getScale() == 1 &&
                          St->getOffset() >= 0;
    if (!IsLinear && !IsGlobal) {
      return false;
    }
  }
  bool Ok = true;
  forEachChildExpr(Inst, [&](const MInstruction *Child) {
    if (Ok && !isSafeExprInPartALoop(Child, MemBaseVarIdx)) {
      Ok = false;
    }
  });
  return Ok;
}

struct PartACheckRec {
  AffineI32 Base;
  uint64_t MemArgOff = 0;
  uint32_t Size = 0;
  uint32_t BlockPos = 0;
  bool BoundaryIsConst = false;
  uint32_t BoundaryConst = 0;
  uint32_t BoundaryVar = kNoVar;
};

bool rangesOverlapU64(uint64_t A0, uint64_t AW, uint64_t B0, uint64_t BW) {
  return (A0 + AW) > B0 && (B0 + BW) > A0;
}

bool isScalarPromotableType(const MType *Ty) {
  return Ty && (Ty->isI32() || Ty->isI64() || Ty->isF32() || Ty->isF64());
}

struct PartAStoreRec {
  const StoreInstruction *Inst = nullptr;
  AffineI32 Addr;
  uint64_t MemArgOff = 0;
  uint32_t Width = 0;
  uint32_t BlockPos = 0;
  uint32_t MemOpSeq = 0;
  int64_t Step = 0;
  bool IsLinear = false;
  bool AffineValid = false;
};

struct PartALoadRec {
  const LoadInstruction *Inst = nullptr;
  AffineI32 Addr;
  uint64_t MemArgOff = 0;
  uint32_t Width = 0;
  uint32_t BlockPos = 0;
  uint32_t MemOpSeq = 0;
  int64_t Step = 0;
  bool AffineValid = false;
};

struct PartAPromotedStore {
  const StoreInstruction *Inst = nullptr;
  AffineI32 Addr;
  uint64_t MemArgOff = 0;
  uint32_t Width = 0;
  uint32_t BlockPos = 0;
  MType *ValType = nullptr;
  llvm::SmallVector<const LoadInstruction *, 2> MatchedLoads;
  bool IsLoadModifyStore = false; // true = Pattern B, false = Pattern A
};

struct PartALoadCand {
  const LoadInstruction *Inst = nullptr;
  AffineI32 Addr;
  uint64_t MemArgOff = 0;
  uint32_t Width = 0;
  uint32_t BlockPos = 0;
};

struct PartALoopAnalysis {
  llvm::BitVector ModifiedVars;
  llvm::BitVector IsLinearIV;
  llvm::SmallVector<int32_t, 16> IVSteps;
  llvm::SmallVector<AffineI32, 16> HeaderExitEnv;
  llvm::SmallVector<const CmpInstruction *, 16> HeaderCmpDef;
  llvm::SmallVector<PartACheckRec, 8> Checks;
  llvm::SmallVector<PartAStoreRec, 8> Stores;
  llvm::SmallVector<PartALoadRec, 8> Loads;
  llvm::SmallVector<PartALoadCand, 4> LoadCands;
  bool AllLinearStoresAffine = true;
  bool AllLinearLoadsAffine = true;
  bool HasStorePromoteCand = false;

  bool affineDependsOnlyOnIVsAndInvariants(const AffineI32 &A) const {
    if (!A.Valid) {
      return false;
    }
    for (const auto &T : A.Terms) {
      if (ModifiedVars[T.VarIdx] && !IsLinearIV[T.VarIdx]) {
        return false;
      }
    }
    return true;
  }

  bool computeAffineStep(const AffineI32 &A, int64_t &StepOut) const {
    if (!A.Valid) {
      return false;
    }
    int64_t Step = 0;
    for (const auto &T : A.Terms) {
      if (!ModifiedVars[T.VarIdx]) {
        continue;
      }
      if (!IsLinearIV[T.VarIdx]) {
        return false;
      }
      uint32_t DeltaU32 = T.Coeff * static_cast<uint32_t>(IVSteps[T.VarIdx]);
      Step += static_cast<int64_t>(static_cast<int32_t>(DeltaU32));
    }
    if (Step < std::numeric_limits<int32_t>::min() + 1 ||
        Step > std::numeric_limits<int32_t>::max()) {
      return false;
    }
    StepOut = Step;
    return true;
  }
};

bool analyzePartALoop(MFunction &Func, const PartALoopTopology &Topo,
                      const WasmMemInfo &MemInfo, PartALoopAnalysis &LA) {
  size_t TotalStmts = 0;
  for (const MBasicBlock *BB : Topo.LoopBlocks) {
    TotalStmts += BB->getNumStatements();
  }
  if (TotalStmts > kMaxPartALoopStmts) {
    return false;
  }

  const uint32_t NumVars = Func.getNumVariables();
  LA.ModifiedVars.resize(NumVars, false);

  bool HasMemCheck = false;
  for (const MBasicBlock *BB : Topo.LoopBlocks) {
    for (const MInstruction *Stmt : *BB) {
      if (!isSafeExprInPartALoop(Stmt, MemInfo.MemBaseVarIdx)) {
        return false;
      }
      if (llvm::isa<WasmCheckMemoryAccessInstruction>(Stmt)) {
        HasMemCheck = true;
      }
      if (const auto *DA = llvm::dyn_cast<DassignInstruction>(Stmt)) {
        LA.ModifiedVars.set(DA->getVarIdx());
      }
    }
  }
  if (MemInfo.UseSoftMemCheck && !HasMemCheck) {
    return false;
  }
  if (LA.ModifiedVars[0] || LA.ModifiedVars[MemInfo.MemBaseVarIdx]) {
    return false;
  }
  if (MemInfo.MemSizeVarIdx != kNoVar &&
      LA.ModifiedVars[MemInfo.MemSizeVarIdx]) {
    return false;
  }

  // Fixed-point Linear IV discovery (allows non-IV modified vars like fp
  // accumulators, while ensuring IsLinearIV vars only depend on themselves).
  llvm::BitVector CandidateIVs(NumVars, false);
  for (uint32_t V = 0; V < NumVars; ++V) {
    if (LA.ModifiedVars[V] && Func.getVariableType(V)->isI32()) {
      CandidateIVs.set(V);
    }
  }

  llvm::SmallVector<AffineI32, 16> Env(NumVars);
  auto EvalAffine =
      [&](auto &&Self, const MInstruction *Inst,
          const llvm::SmallVectorImpl<AffineI32> &CurEnv) -> AffineI32 {
    if (!Inst || !Inst->getType()->isI32()) {
      return AffineI32::makeInvalid();
    }
    switch (Inst->getKind()) {
    case MInstruction::CONSTANT: {
      uint64_t Val = 0;
      if (matchIntConstU64(Inst, Val)) {
        return AffineI32::makeConst(static_cast<uint32_t>(Val));
      }
      return AffineI32::makeInvalid();
    }
    case MInstruction::DREAD: {
      uint32_t V = llvm::cast<DreadInstruction>(Inst)->getVarIdx();
      return CurEnv[V];
    }
    case MInstruction::BINARY: {
      AffineI32 L = Self(Self, Inst->getOperand(0), CurEnv);
      AffineI32 R = Self(Self, Inst->getOperand(1), CurEnv);
      if (!L.Valid || !R.Valid) {
        return AffineI32::makeInvalid();
      }
      switch (Inst->getOpcode()) {
      case OP_add:
        return AffineI32::add(L, R);
      case OP_sub:
        return AffineI32::sub(L, R);
      case OP_mul:
        if (R.isConst()) {
          return AffineI32::mulConst(L, R.Const);
        }
        if (L.isConst()) {
          return AffineI32::mulConst(R, L.Const);
        }
        return AffineI32::makeInvalid();
      case OP_shl:
        if (R.isConst()) {
          return AffineI32::mulConst(L, 1u << (R.Const & 31u));
        }
        return AffineI32::makeInvalid();
      default:
        return AffineI32::makeInvalid();
      }
    }
    default:
      return AffineI32::makeInvalid();
    }
  };

  for (unsigned Pass = 0; Pass < 8; ++Pass) {
    for (uint32_t V = 0; V < NumVars; ++V) {
      if (Func.getVariableType(V)->isI32() &&
          (!LA.ModifiedVars[V] || CandidateIVs[V])) {
        Env[V] = AffineI32::makeVar(V);
      } else {
        Env[V] = AffineI32::makeInvalid();
      }
    }
    for (const MBasicBlock *BB : Topo.LoopBlocks) {
      for (const MInstruction *Stmt : *BB) {
        if (const auto *DA = llvm::dyn_cast<DassignInstruction>(Stmt)) {
          Env[DA->getVarIdx()] =
              EvalAffine(EvalAffine, DA->getOperand<0>(), Env);
        }
      }
    }
    bool Demoted = false;
    for (uint32_t V = 0; V < NumVars; ++V) {
      if (!CandidateIVs[V]) {
        continue;
      }
      uint32_t BaseV = kNoVar, Off = 0;
      if (!Env[V].isSingleVarWithCoeffOne(BaseV, Off) || BaseV != V) {
        CandidateIVs.reset(V);
        Demoted = true;
      }
    }
    if (!Demoted) {
      break;
    }
  }

  LA.IsLinearIV = CandidateIVs;
  LA.IVSteps.assign(NumVars, 0);
  for (uint32_t V = 0; V < NumVars; ++V) {
    if (LA.IsLinearIV[V]) {
      uint32_t BaseV = kNoVar, Off = 0;
      bool Ok = Env[V].isSingleVarWithCoeffOne(BaseV, Off);
      ZEN_ASSERT(Ok && BaseV == V);
      (void)Ok;
      LA.IVSteps[V] = static_cast<int32_t>(Off);
    }
  }

  // Final sequential symbolic execution to capture Checks, Stores, LoadCands,
  // and HeaderExitEnv.
  for (uint32_t V = 0; V < NumVars; ++V) {
    if (Func.getVariableType(V)->isI32() &&
        (!LA.ModifiedVars[V] || LA.IsLinearIV[V])) {
      Env[V] = AffineI32::makeVar(V);
    } else {
      Env[V] = AffineI32::makeInvalid();
    }
  }
  LA.HeaderCmpDef.assign(NumVars, nullptr);

  const uint32_t TargetStoreBlockPos =
      (Topo.Shape == PartALoopShape::PreTest2) ? 1u : 0u;
  uint32_t NextMemOpSeq = 0;
  llvm::SmallPtrSet<const LoadInstruction *, 8> SeenLoads;

  auto InspectLoadsInExpr = [&](auto &&Self, const MInstruction *Inst,
                                uint32_t BlockPos) -> void {
    if (!Inst) {
      return;
    }
    forEachChildExpr(
        Inst, [&](const MInstruction *Child) { Self(Self, Child, BlockPos); });
    const auto *Ld = llvm::dyn_cast<LoadInstruction>(Inst);
    if (!Ld) {
      return;
    }
    uint64_t HighDelta = 0;
    if (!matchLinearMemBase(Ld->getBase(), MemInfo.MemBaseVarIdx, HighDelta)) {
      return;
    }
    if (!SeenLoads.insert(Ld).second) {
      return;
    }
    PartALoadRec LRec;
    LRec.Inst = Ld;
    LRec.BlockPos = BlockPos;
    LRec.MemOpSeq = NextMemOpSeq++;
    LRec.MemArgOff = HighDelta + static_cast<uint32_t>(Ld->getOffset());
    LRec.Width = Ld->getSrcType()->getNumBytes();
    LRec.Addr = Ld->getIndex() ? EvalAffine(EvalAffine, Ld->getIndex(), Env)
                               : AffineI32::makeConst(0);
    if (!LRec.Addr.Valid || !LA.computeAffineStep(LRec.Addr, LRec.Step) ||
        LRec.Width == 0 || LRec.MemArgOff + LRec.Width > kMaxSafeMemEndOff) {
      LA.AllLinearLoadsAffine = false;
      LA.Loads.push_back(LRec);
      return;
    }
    LRec.AffineValid = true;
    LA.Loads.push_back(LRec);
    if (LRec.Step == 0 && LA.LoadCands.size() < kMaxGuardedLoadHoist) {
      LA.LoadCands.push_back(
          {Ld, LRec.Addr, LRec.MemArgOff, LRec.Width, BlockPos});
    }
  };

  for (uint32_t BlockPos = 0; BlockPos < Topo.LoopBlocks.size(); ++BlockPos) {
    const MBasicBlock *BB = Topo.LoopBlocks[BlockPos];
    const size_t NumStmts = BB->getNumStatements();
    for (size_t I = 0; I < NumStmts; ++I) {
      const MInstruction *Stmt = BB->begin()[I];
      if (const auto *DA = llvm::dyn_cast<DassignInstruction>(Stmt)) {
        InspectLoadsInExpr(InspectLoadsInExpr, DA->getOperand<0>(), BlockPos);
        Env[DA->getVarIdx()] = EvalAffine(EvalAffine, DA->getOperand<0>(), Env);
        if (BlockPos == 0) {
          LA.HeaderCmpDef.assign(NumVars, nullptr);
          if (const auto *Cmp =
                  llvm::dyn_cast<CmpInstruction>(DA->getOperand<0>())) {
            LA.HeaderCmpDef[DA->getVarIdx()] = Cmp;
          }
        }
      } else if (const auto *St = llvm::dyn_cast<StoreInstruction>(Stmt)) {
        InspectLoadsInExpr(InspectLoadsInExpr, St->getValue(), BlockPos);
        if (St->getIndex()) {
          InspectLoadsInExpr(InspectLoadsInExpr, St->getIndex(), BlockPos);
        }
        uint64_t HighDelta = 0;
        if (matchLinearMemBase(St->getBase(), MemInfo.MemBaseVarIdx,
                               HighDelta)) {
          PartAStoreRec SRec;
          SRec.Inst = St;
          SRec.IsLinear = true;
          SRec.BlockPos = BlockPos;
          SRec.MemOpSeq = NextMemOpSeq++;
          SRec.MemArgOff = HighDelta + static_cast<uint32_t>(St->getOffset());
          MType *ValTy = St->getValue()->getType();
          SRec.Width = ValTy->getNumBytes();
          SRec.Addr = St->getIndex()
                          ? EvalAffine(EvalAffine, St->getIndex(), Env)
                          : AffineI32::makeConst(0);
          if (!SRec.Addr.Valid || !LA.computeAffineStep(SRec.Addr, SRec.Step) ||
              SRec.Width == 0 ||
              SRec.MemArgOff + SRec.Width > kMaxSafeMemEndOff) {
            LA.AllLinearStoresAffine = false;
          } else {
            SRec.AffineValid = true;
            LA.Stores.push_back(SRec);
            if (SRec.Step == 0 && BlockPos == TargetStoreBlockPos &&
                isScalarPromotableType(ValTy) &&
                (SRec.Width == 4 || SRec.Width == 8)) {
              LA.HasStorePromoteCand = true;
            }
          }
        }
      } else if (const auto *Chk =
                     llvm::dyn_cast<WasmCheckMemoryAccessInstruction>(Stmt)) {
        PartACheckRec CRec;
        CRec.BlockPos = BlockPos;
        CRec.MemArgOff = Chk->getOffset();
        CRec.Size = Chk->getSize();
        if (CRec.Size == 0 || CRec.MemArgOff > kMaxSafeMemEndOff - CRec.Size) {
          return false;
        }
        if (Chk->getBase()) {
          InspectLoadsInExpr(InspectLoadsInExpr, Chk->getBase(), BlockPos);
          CRec.Base = EvalAffine(EvalAffine, Chk->getBase(), Env);
          int64_t Step = 0;
          if (!CRec.Base.Valid || !LA.computeAffineStep(CRec.Base, Step)) {
            return false;
          }
        } else {
          CRec.Base = AffineI32::makeConst(0);
        }
        const MInstruction *Bnd = Chk->getBoundary();
        uint64_t BndConst = 0;
        if (matchIntConstU64(Bnd, BndConst) && Bnd->getType()->isI32()) {
          CRec.BoundaryIsConst = true;
          CRec.BoundaryConst = static_cast<uint32_t>(BndConst);
        } else if (const auto *Dr =
                       llvm::dyn_cast_or_null<DreadInstruction>(Bnd);
                   Dr && Dr->getType()->isI32() &&
                   !LA.ModifiedVars[Dr->getVarIdx()] && Dr->getVarIdx() != 0) {
          CRec.BoundaryIsConst = false;
          CRec.BoundaryVar = Dr->getVarIdx();
        } else {
          return false;
        }
        LA.Checks.push_back(CRec);
      } else if (const auto *BrIf = llvm::dyn_cast<BrIfInstruction>(Stmt)) {
        InspectLoadsInExpr(InspectLoadsInExpr, BrIf->getOperand<0>(), BlockPos);
        if (BlockPos == 0) {
          LA.HeaderExitEnv = Env;
        }
      } else if (llvm::isa<BrInstruction>(Stmt)) {
        // Nothing to evaluate.
      } else {
        return false;
      }
    }
  }

  const bool CanPromoteStores = LA.AllLinearStoresAffine &&
                                LA.AllLinearLoadsAffine &&
                                LA.HasStorePromoteCand;
  if (MemInfo.UseSoftMemCheck) {
    return !LA.Checks.empty() || CanPromoteStores;
  }
  return (LA.AllLinearStoresAffine && !LA.LoadCands.empty()) ||
         CanPromoteStores;
}

void unwrapPartACondCmp(
    const MInstruction *&Cond, bool &ContinueOnTrue,
    const llvm::SmallVectorImpl<const CmpInstruction *> &CmpDefs) {
  for (int Depth = 0; Depth < 3; ++Depth) {
    if (const auto *Dr = llvm::dyn_cast<DreadInstruction>(Cond)) {
      if (Dr->getVarIdx() < CmpDefs.size() && CmpDefs[Dr->getVarIdx()]) {
        Cond = CmpDefs[Dr->getVarIdx()];
        continue;
      }
    }
    if (const auto *Cmp = llvm::dyn_cast<CmpInstruction>(Cond)) {
      const auto P = Cmp->getPredicate();
      if (P == CmpInstruction::ICMP_EQ || P == CmpInstruction::ICMP_NE) {
        uint64_t C = 0;
        const MInstruction *Inner = nullptr;
        if (matchIntConstU64(Cmp->getOperand<1>(), C) && C == 0) {
          Inner = Cmp->getOperand<0>();
        } else if (matchIntConstU64(Cmp->getOperand<0>(), C) && C == 0) {
          Inner = Cmp->getOperand<1>();
        }
        if (Inner) {
          const MInstruction *Resolved = Inner;
          if (const auto *Dr = llvm::dyn_cast<DreadInstruction>(Inner)) {
            if (Dr->getVarIdx() < CmpDefs.size() && CmpDefs[Dr->getVarIdx()]) {
              Resolved = CmpDefs[Dr->getVarIdx()];
            }
          }
          if (llvm::isa<CmpInstruction>(Resolved)) {
            Cond = Resolved;
            if (P == CmpInstruction::ICMP_EQ) {
              ContinueOnTrue = !ContinueOnTrue;
            }
            continue;
          }
        }
      }
    }
    break;
  }
}

enum class PartACountKind : uint8_t {
  None,
  CountupUlt,
  CountupUle,
  CountupNe,
  CountupSlt,
  CountupSle,
  CountdownNe,
  CountdownUgt,
  CountdownUge,
  CountdownSgt,
  CountdownSge,
};

struct PartACountedExit {
  PartACountKind Kind = PartACountKind::None;
  uint32_t IVVar = kNoVar;
  uint32_t StepMag = 0; // positive power of 2
  AffineI32 BoundAffine;
  bool PreUpdatePostCountdown = false;
};

AffineI32 evalPureAffineWithEnv(const MInstruction *Inst,
                                const llvm::SmallVectorImpl<AffineI32> &Env) {
  if (!Inst || !Inst->getType()->isI32()) {
    return AffineI32::makeInvalid();
  }
  switch (Inst->getKind()) {
  case MInstruction::CONSTANT: {
    uint64_t V = 0;
    return matchIntConstU64(Inst, V)
               ? AffineI32::makeConst(static_cast<uint32_t>(V))
               : AffineI32::makeInvalid();
  }
  case MInstruction::DREAD:
    return Env[llvm::cast<DreadInstruction>(Inst)->getVarIdx()];
  case MInstruction::BINARY: {
    AffineI32 L = evalPureAffineWithEnv(Inst->getOperand(0), Env);
    AffineI32 R = evalPureAffineWithEnv(Inst->getOperand(1), Env);
    if (!L.Valid || !R.Valid) {
      return AffineI32::makeInvalid();
    }
    switch (Inst->getOpcode()) {
    case OP_add:
      return AffineI32::add(L, R);
    case OP_sub:
      return AffineI32::sub(L, R);
    case OP_mul:
      if (R.isConst()) {
        return AffineI32::mulConst(L, R.Const);
      }
      if (L.isConst()) {
        return AffineI32::mulConst(R, L.Const);
      }
      return AffineI32::makeInvalid();
    case OP_shl:
      if (R.isConst()) {
        return AffineI32::mulConst(L, 1u << (R.Const & 31u));
      }
      return AffineI32::makeInvalid();
    default:
      return AffineI32::makeInvalid();
    }
  }
  default:
    return AffineI32::makeInvalid();
  }
}

bool matchPartACountedExit(const MInstruction *Cond, bool ContinueOnTrue,
                           bool IsPostTest, const PartALoopAnalysis &LA,
                           PartACountedExit &Out) {
  unwrapPartACondCmp(Cond, ContinueOnTrue, LA.HeaderCmpDef);
  CmpInstruction::Predicate Pred = CmpInstruction::ICMP_NE;
  AffineI32 LHS, RHS;

  if (const auto *Cmp = llvm::dyn_cast<CmpInstruction>(Cond)) {
    if (!Cmp->getOperand<0>()->getType()->isI32()) {
      return false;
    }
    Pred = ContinueOnTrue ? Cmp->getPredicate()
                          : invertICmpPred(Cmp->getPredicate());
    LHS = evalPureAffineWithEnv(Cmp->getOperand<0>(), LA.HeaderExitEnv);
    RHS = evalPureAffineWithEnv(Cmp->getOperand<1>(), LA.HeaderExitEnv);
  } else if (Cond && Cond->getType()->isI32()) {
    Pred = ContinueOnTrue ? CmpInstruction::ICMP_NE : CmpInstruction::ICMP_EQ;
    LHS = evalPureAffineWithEnv(Cond, LA.HeaderExitEnv);
    RHS = AffineI32::makeConst(0);
  } else {
    return false;
  }

  if (!LHS.Valid || !RHS.Valid) {
    return false;
  }

  auto TryExtract = [&](const AffineI32 &SideIV, const AffineI32 &SideBound,
                        CmpInstruction::Predicate P) -> bool {
    uint32_t IV = kNoVar, IVOff = 0;
    if (!SideIV.isSingleVarWithCoeffOne(IV, IVOff) || !LA.IsLinearIV[IV]) {
      return false;
    }
    const int32_t Step = LA.IVSteps[IV];
    if (Step == 0 || Step == INT32_MIN) {
      return false;
    }
    const uint32_t StepMag =
        Step > 0 ? static_cast<uint32_t>(Step) : static_cast<uint32_t>(-Step);
    if (!isPowerOf2U32(StepMag) || StepMag > kMaxStepMag) {
      return false;
    }
    // SideBound must be completely loop-invariant.
    for (const auto &T : SideBound.Terms) {
      if (LA.ModifiedVars[T.VarIdx]) {
        return false;
      }
    }

    bool PreUpdatePostCountdown = false;
    if (IsPostTest) {
      if (IVOff == static_cast<uint32_t>(Step)) {
        // Post-update check.
      } else if (IVOff == 0 && Step == -1 && SideBound.isConst()) {
        PreUpdatePostCountdown = true;
      } else {
        return false;
      }
    } else {
      if (IVOff != 0) {
        return false;
      }
    }

    Out.IVVar = IV;
    Out.StepMag = StepMag;
    Out.BoundAffine = SideBound;
    Out.PreUpdatePostCountdown = PreUpdatePostCountdown;

    if (Step < 0) {
      if (PreUpdatePostCountdown) {
        uint32_t BC = SideBound.Const;
        if (P == CmpInstruction::ICMP_NE && BC == 1) {
          Out.Kind = PartACountKind::CountdownNe;
          Out.BoundAffine = AffineI32::makeConst(0);
          return true;
        }
        if (P == CmpInstruction::ICMP_UGT && BC >= 1 && BC < 0xffffffffu) {
          Out.Kind = PartACountKind::CountdownUgt;
          Out.BoundAffine = AffineI32::makeConst(BC - 1);
          return true;
        }
        if (P == CmpInstruction::ICMP_UGE && BC >= 2) {
          Out.Kind = PartACountKind::CountdownUgt;
          Out.BoundAffine = AffineI32::makeConst(BC - 2);
          return true;
        }
        if (P == CmpInstruction::ICMP_SGT && static_cast<int32_t>(BC) >= 1) {
          Out.Kind = PartACountKind::CountdownSgt;
          Out.BoundAffine = AffineI32::makeConst(BC - 1);
          return true;
        }
        return false;
      }

      switch (P) {
      case CmpInstruction::ICMP_NE:
        Out.Kind = PartACountKind::CountdownNe;
        return true;
      case CmpInstruction::ICMP_UGT:
        Out.Kind = PartACountKind::CountdownUgt;
        return true;
      case CmpInstruction::ICMP_UGE:
        Out.Kind = PartACountKind::CountdownUge;
        return true;
      case CmpInstruction::ICMP_SGT:
        Out.Kind = PartACountKind::CountdownSgt;
        return true;
      case CmpInstruction::ICMP_SGE:
        Out.Kind = PartACountKind::CountdownSge;
        return true;
      default:
        return false;
      }
    }

    switch (P) {
    case CmpInstruction::ICMP_ULT:
      Out.Kind = PartACountKind::CountupUlt;
      return true;
    case CmpInstruction::ICMP_ULE:
      Out.Kind = PartACountKind::CountupUle;
      return true;
    case CmpInstruction::ICMP_NE:
      Out.Kind = PartACountKind::CountupNe;
      return true;
    case CmpInstruction::ICMP_SLT:
      Out.Kind = PartACountKind::CountupSlt;
      return true;
    case CmpInstruction::ICMP_SLE:
      Out.Kind = PartACountKind::CountupSle;
      return true;
    default:
      return false;
    }
  };

  if (TryExtract(LHS, RHS, Pred)) {
    return true;
  }
  return TryExtract(RHS, LHS, swapICmpPred(Pred));
}

struct PartAMIRBuilder {
  MFunction &Func;
  CompileContext &Ctx;
  MBasicBlock *CurBB;

  PartAMIRBuilder(MFunction &F, MBasicBlock *BB)
      : Func(F), Ctx(F.getContext()), CurBB(BB) {}

  static void addUniqueSucc(MBasicBlock *From, MBasicBlock *To) {
    for (MBasicBlock *S : From->successors()) {
      if (S == To) {
        return;
      }
    }
    From->addSuccessor(To);
  }

  MInstruction *constInt(MType *Ty, uint64_t Val) {
    MConstantInt *C = MConstantInt::get(Ctx, *Ty, Val);
    return Func.createInstruction<ConstantInstruction>(false, *CurBB, Ty, *C);
  }

  MInstruction *constI32(uint32_t V) { return constInt(&Ctx.I32Type, V); }
  MInstruction *constI64(uint64_t V) { return constInt(&Ctx.I64Type, V); }

  MInstruction *constZero(MType *Ty) {
    if (Ty->isF32()) {
      MConstantFloat *C = MConstantFloat::get(Ctx, *Ty, 0.0f);
      return Func.createInstruction<ConstantInstruction>(false, *CurBB, Ty, *C);
    }
    if (Ty->isF64()) {
      MConstantFloat *C = MConstantFloat::get(Ctx, *Ty, 0.0);
      return Func.createInstruction<ConstantInstruction>(false, *CurBB, Ty, *C);
    }
    return constInt(Ty, 0);
  }

  MInstruction *dread(uint32_t VarIdx) {
    return Func.createInstruction<DreadInstruction>(
        false, *CurBB, Func.getVariableType(VarIdx), VarIdx);
  }

  void dassign(uint32_t VarIdx, MInstruction *Val) {
    Func.createInstruction<DassignInstruction>(true, *CurBB, &Ctx.VoidType, Val,
                                               VarIdx);
  }

  uint32_t makeTemp(MType *Ty, MInstruction *Val) {
    uint32_t V = Func.createVariable(Ty)->getVarIdx();
    dassign(V, Val);
    return V;
  }

  MInstruction *bin(Opcode Opc, MType *Ty, MInstruction *L, MInstruction *R) {
    return Func.createInstruction<BinaryInstruction>(false, *CurBB, Opc, Ty, L,
                                                     R);
  }

  MInstruction *cmp(CmpInstruction::Predicate Pred, MInstruction *L,
                    MInstruction *R) {
    return Func.createInstruction<CmpInstruction>(false, *CurBB, Pred,
                                                  &Ctx.I8Type, L, R);
  }

  MInstruction *uextI32ToI64(MInstruction *V) {
    return Func.createInstruction<ConversionInstruction>(false, *CurBB, OP_uext,
                                                         &Ctx.I64Type, V);
  }

  MInstruction *loadInstanceI64(uint64_t Offset) {
    MPointerType *PtrTy = MPointerType::create(Ctx, Ctx.I64Type);
    MInstruction *InstPtr =
        Func.createInstruction<DreadInstruction>(false, *CurBB, PtrTy, 0u);
    return Func.createInstruction<LoadInstruction>(
        false, *CurBB, &Ctx.I64Type, InstPtr, static_cast<int32_t>(Offset));
  }

  void brIfFallthrough(MInstruction *Cond, MBasicBlock *TrueBB) {
    Func.createInstruction<BrIfInstruction>(true, *CurBB, Ctx, Cond, TrueBB);
    addUniqueSucc(CurBB, TrueBB);
  }

  void br(MBasicBlock *TargetBB) {
    Func.createInstruction<BrInstruction>(true, *CurBB, Ctx, TargetBB);
    addUniqueSucc(CurBB, TargetBB);
  }

  MInstruction *emitAffineI32(const AffineI32 &A) {
    MInstruction *Acc = nullptr;
    for (const auto &T : A.Terms) {
      MInstruction *TermVal = dread(T.VarIdx);
      if (T.Coeff != 1u) {
        if (T.Coeff == 0xffffffffu) {
          TermVal = bin(OP_sub, &Ctx.I32Type, constI32(0), TermVal);
        } else if (isPowerOf2U32(T.Coeff)) {
          TermVal =
              bin(OP_shl, &Ctx.I32Type, TermVal, constI32(log2U32(T.Coeff)));
        } else {
          TermVal = bin(OP_mul, &Ctx.I32Type, TermVal, constI32(T.Coeff));
        }
      }
      Acc = Acc ? bin(OP_add, &Ctx.I32Type, Acc, TermVal) : TermVal;
    }
    if (!Acc) {
      return constI32(A.Const);
    }
    if (A.Const != 0) {
      Acc = bin(OP_add, &Ctx.I32Type, Acc, constI32(A.Const));
    }
    return Acc;
  }

  uint32_t emitCountGuardAndIters(const PartACountedExit &CE,
                                  MBasicBlock *FallbackBB) {
    const uint32_t D = CE.StepMag;
    const uint32_t Shift = log2U32(D);
    uint32_t BoundVar = kNoVar;
    uint32_t BoundConstVal = 0;
    const bool BoundIsConst = CE.BoundAffine.isConst();
    if (BoundIsConst) {
      BoundConstVal = CE.BoundAffine.Const;
    } else {
      uint32_t SimpleVar = kNoVar, SimpleOff = 0;
      if (CE.BoundAffine.isSingleVarWithCoeffOne(SimpleVar, SimpleOff) &&
          SimpleOff == 0) {
        BoundVar = SimpleVar;
      } else {
        BoundVar = makeTemp(&Ctx.I32Type, emitAffineI32(CE.BoundAffine));
      }
    }
    auto GetBoundI32 = [&]() -> MInstruction * {
      return BoundIsConst ? constI32(BoundConstVal) : dread(BoundVar);
    };

    switch (CE.Kind) {
    case PartACountKind::CountupNe: {
      uint32_t DiffVar =
          makeTemp(&Ctx.I32Type,
                   bin(OP_sub, &Ctx.I32Type, GetBoundI32(), dread(CE.IVVar)));
      brIfFallthrough(cmp(CmpInstruction::ICMP_EQ, dread(DiffVar), constI32(0)),
                      FallbackBB);
      if (D > 1) {
        MInstruction *Rem =
            bin(OP_and, &Ctx.I32Type, dread(DiffVar), constI32(D - 1u));
        brIfFallthrough(cmp(CmpInstruction::ICMP_NE, Rem, constI32(0)),
                        FallbackBB);
      }
      MInstruction *Iters64 = uextI32ToI64(dread(DiffVar));
      if (Shift > 0) {
        Iters64 = bin(OP_ushr, &Ctx.I64Type, Iters64, constI64(Shift));
      }
      return makeTemp(&Ctx.I64Type, Iters64);
    }

    case PartACountKind::CountdownNe: {
      uint32_t DiffVar =
          makeTemp(&Ctx.I32Type,
                   bin(OP_sub, &Ctx.I32Type, dread(CE.IVVar), GetBoundI32()));
      brIfFallthrough(cmp(CmpInstruction::ICMP_EQ, dread(DiffVar), constI32(0)),
                      FallbackBB);
      if (D > 1) {
        MInstruction *Rem =
            bin(OP_and, &Ctx.I32Type, dread(DiffVar), constI32(D - 1u));
        brIfFallthrough(cmp(CmpInstruction::ICMP_NE, Rem, constI32(0)),
                        FallbackBB);
      }
      MInstruction *Iters64 = uextI32ToI64(dread(DiffVar));
      if (Shift > 0) {
        Iters64 = bin(OP_ushr, &Ctx.I64Type, Iters64, constI64(Shift));
      }
      return makeTemp(&Ctx.I64Type, Iters64);
    }

    case PartACountKind::CountupUlt:
    case PartACountKind::CountupUle: {
      if (CE.Kind == PartACountKind::CountupUle) {
        brIfFallthrough(
            cmp(CmpInstruction::ICMP_EQ, GetBoundI32(), constI32(0xffffffffu)),
            FallbackBB);
        brIfFallthrough(
            cmp(CmpInstruction::ICMP_UGT, dread(CE.IVVar), GetBoundI32()),
            FallbackBB);
      } else {
        brIfFallthrough(
            cmp(CmpInstruction::ICMP_UGE, dread(CE.IVVar), GetBoundI32()),
            FallbackBB);
      }
      MInstruction *Diff64 = uextI32ToI64(
          bin(OP_sub, &Ctx.I32Type, GetBoundI32(), dread(CE.IVVar)));
      if (CE.Kind == PartACountKind::CountupUle) {
        Diff64 = bin(OP_add, &Ctx.I64Type, Diff64, constI64(1));
      }
      MInstruction *Iters64 = Diff64;
      if (D > 1) {
        Iters64 = bin(OP_ushr, &Ctx.I64Type,
                      bin(OP_add, &Ctx.I64Type, Diff64, constI64(D - 1u)),
                      constI64(Shift));
      }
      uint32_t ItersVar = makeTemp(&Ctx.I64Type, Iters64);
      if (D > 1) {
        MInstruction *FinalIV =
            bin(OP_add, &Ctx.I64Type, uextI32ToI64(dread(CE.IVVar)),
                bin(OP_shl, &Ctx.I64Type, dread(ItersVar), constI64(Shift)));
        brIfFallthrough(
            cmp(CmpInstruction::ICMP_UGT, FinalIV, constI64(0xffffffffULL)),
            FallbackBB);
      }
      return ItersVar;
    }

    case PartACountKind::CountupSlt:
    case PartACountKind::CountupSle: {
      if (CE.Kind == PartACountKind::CountupSle) {
        brIfFallthrough(
            cmp(CmpInstruction::ICMP_EQ, GetBoundI32(), constI32(0x7fffffffu)),
            FallbackBB);
        brIfFallthrough(
            cmp(CmpInstruction::ICMP_SGT, dread(CE.IVVar), GetBoundI32()),
            FallbackBB);
      } else {
        brIfFallthrough(
            cmp(CmpInstruction::ICMP_SGE, dread(CE.IVVar), GetBoundI32()),
            FallbackBB);
      }
      MInstruction *Diff64 = uextI32ToI64(
          bin(OP_sub, &Ctx.I32Type, GetBoundI32(), dread(CE.IVVar)));
      if (CE.Kind == PartACountKind::CountupSle) {
        Diff64 = bin(OP_add, &Ctx.I64Type, Diff64, constI64(1));
      }
      MInstruction *Iters64 = Diff64;
      if (D > 1) {
        Iters64 = bin(OP_ushr, &Ctx.I64Type,
                      bin(OP_add, &Ctx.I64Type, Diff64, constI64(D - 1u)),
                      constI64(Shift));
      }
      uint32_t ItersVar = makeTemp(&Ctx.I64Type, Iters64);
      if (D > 1) {
        MInstruction *Biased =
            bin(OP_xor, &Ctx.I32Type, dread(CE.IVVar), constI32(0x80000000u));
        MInstruction *FinalBiased =
            bin(OP_add, &Ctx.I64Type, uextI32ToI64(Biased),
                bin(OP_shl, &Ctx.I64Type, dread(ItersVar), constI64(Shift)));
        brIfFallthrough(
            cmp(CmpInstruction::ICMP_UGT, FinalBiased, constI64(0xffffffffULL)),
            FallbackBB);
      }
      return ItersVar;
    }

    case PartACountKind::CountdownUgt:
    case PartACountKind::CountdownUge: {
      if (CE.Kind == PartACountKind::CountdownUge) {
        brIfFallthrough(
            cmp(CmpInstruction::ICMP_EQ, GetBoundI32(), constI32(0)),
            FallbackBB);
        brIfFallthrough(
            cmp(CmpInstruction::ICMP_ULT, dread(CE.IVVar), GetBoundI32()),
            FallbackBB);
      } else {
        brIfFallthrough(
            cmp(CmpInstruction::ICMP_ULE, dread(CE.IVVar), GetBoundI32()),
            FallbackBB);
      }
      MInstruction *Diff64 = uextI32ToI64(
          bin(OP_sub, &Ctx.I32Type, dread(CE.IVVar), GetBoundI32()));
      if (CE.Kind == PartACountKind::CountdownUge) {
        Diff64 = bin(OP_add, &Ctx.I64Type, Diff64, constI64(1));
      }
      MInstruction *Iters64 = Diff64;
      if (D > 1) {
        Iters64 = bin(OP_ushr, &Ctx.I64Type,
                      bin(OP_add, &Ctx.I64Type, Diff64, constI64(D - 1u)),
                      constI64(Shift));
      }
      uint32_t ItersVar = makeTemp(&Ctx.I64Type, Iters64);
      if (D > 1) {
        MInstruction *TotalStep =
            bin(OP_shl, &Ctx.I64Type, dread(ItersVar), constI64(Shift));
        brIfFallthrough(cmp(CmpInstruction::ICMP_ULT,
                            uextI32ToI64(dread(CE.IVVar)), TotalStep),
                        FallbackBB);
      }
      return ItersVar;
    }

    case PartACountKind::CountdownSgt:
    case PartACountKind::CountdownSge: {
      if (CE.Kind == PartACountKind::CountdownSge) {
        brIfFallthrough(
            cmp(CmpInstruction::ICMP_EQ, GetBoundI32(), constI32(0x80000000u)),
            FallbackBB);
        brIfFallthrough(
            cmp(CmpInstruction::ICMP_SLT, dread(CE.IVVar), GetBoundI32()),
            FallbackBB);
      } else {
        brIfFallthrough(
            cmp(CmpInstruction::ICMP_SLE, dread(CE.IVVar), GetBoundI32()),
            FallbackBB);
      }
      MInstruction *Diff64 = uextI32ToI64(
          bin(OP_sub, &Ctx.I32Type, dread(CE.IVVar), GetBoundI32()));
      if (CE.Kind == PartACountKind::CountdownSge) {
        Diff64 = bin(OP_add, &Ctx.I64Type, Diff64, constI64(1));
      }
      MInstruction *Iters64 = Diff64;
      if (D > 1) {
        Iters64 = bin(OP_ushr, &Ctx.I64Type,
                      bin(OP_add, &Ctx.I64Type, Diff64, constI64(D - 1u)),
                      constI64(Shift));
      }
      uint32_t ItersVar = makeTemp(&Ctx.I64Type, Iters64);
      if (D > 1) {
        MInstruction *Biased =
            bin(OP_xor, &Ctx.I32Type, dread(CE.IVVar), constI32(0x80000000u));
        MInstruction *TotalStep =
            bin(OP_shl, &Ctx.I64Type, dread(ItersVar), constI64(Shift));
        brIfFallthrough(
            cmp(CmpInstruction::ICMP_ULT, uextI32ToI64(Biased), TotalStep),
            FallbackBB);
      }
      return ItersVar;
    }

    default:
      ZEN_UNREACHABLE();
    }
  }

  MInstruction *emitScaleMul(MInstruction *CountVarRead, uint64_t Mag) {
    if (Mag == 1) {
      return CountVarRead;
    }
    if (Mag <= UINT32_MAX && isPowerOf2U32(static_cast<uint32_t>(Mag))) {
      return bin(OP_shl, &Ctx.I64Type, CountVarRead,
                 constI64(log2U32(static_cast<uint32_t>(Mag))));
    }
    return bin(OP_mul, &Ctx.I64Type, CountVarRead, constI64(Mag));
  }
};

void redirectPredecessorsToGuard(MFunction &Func, MBasicBlock *HeaderBB,
                                 MBasicBlock *GuardBB,
                                 llvm::ArrayRef<MBasicBlock *> ExternalPreds) {
  CompileContext &Ctx = Func.getContext();
  for (MBasicBlock *Pred : ExternalPreds) {
    for (size_t I = 0; I < Pred->getNumStatements(); ++I) {
      MInstruction *Stmt = Pred->begin()[I];
      if (auto *Br = llvm::dyn_cast<BrInstruction>(Stmt)) {
        if (Br->getTargetBlock() == HeaderBB) {
          MInstruction *NewBr =
              Func.createInstruction<BrInstruction>(false, *Pred, Ctx, GuardBB);
          Pred->replaceStatement(Stmt, NewBr);
        }
      } else if (auto *BrIf = llvm::dyn_cast<BrIfInstruction>(Stmt)) {
        MBasicBlock *T = BrIf->getTrueBlock();
        MBasicBlock *F =
            BrIf->hasFalseBlock() ? BrIf->getFalseBlock() : nullptr;
        if (T == HeaderBB || F == HeaderBB) {
          MBasicBlock *NewT = (T == HeaderBB) ? GuardBB : T;
          MBasicBlock *NewF = (F == HeaderBB) ? GuardBB : F;
          MInstruction *NewBrIf = Func.createInstruction<BrIfInstruction>(
              false, *Pred, Ctx, BrIf->getOperand<0>(), NewT, NewF);
          Pred->replaceStatement(Stmt, NewBrIf);
        }
      }
    }
    while (std::find(Pred->successors().begin(), Pred->successors().end(),
                     HeaderBB) != Pred->successors().end()) {
      Pred->replaceSuccessor(HeaderBB, GuardBB);
    }
  }
}

MInstruction *cloneLoopExpr(
    MFunction &F, MBasicBlock &DestBB, const MInstruction *Orig,
    llvm::DenseMap<const MInstruction *, MInstruction *> &Memo,
    const llvm::DenseMap<const MInstruction *, uint32_t> &HoistedLoadVars,
    const llvm::DenseMap<uint32_t, uint32_t> &LocalVarRemap) {
  if (!Orig) {
    return nullptr;
  }
  if (auto HIt = HoistedLoadVars.find(Orig); HIt != HoistedLoadVars.end()) {
    return F.createInstruction<DreadInstruction>(false, DestBB, Orig->getType(),
                                                 HIt->second);
  }
  if (auto It = Memo.find(Orig); It != Memo.end()) {
    return It->second;
  }
  MInstruction *Res = nullptr;
  switch (Orig->getKind()) {
  case MInstruction::CONSTANT: {
    const auto *C = llvm::cast<ConstantInstruction>(Orig);
    Res = F.createInstruction<ConstantInstruction>(
        false, DestBB, Orig->getType(),
        const_cast<MConstant &>(C->getConstant()));
    break;
  }
  case MInstruction::DREAD: {
    const auto *Dr = llvm::cast<DreadInstruction>(Orig);
    uint32_t VarIdx = Dr->getVarIdx();
    if (auto RIt = LocalVarRemap.find(VarIdx); RIt != LocalVarRemap.end()) {
      VarIdx = RIt->second;
    }
    Res = F.createInstruction<DreadInstruction>(false, DestBB, Orig->getType(),
                                                VarIdx);
    break;
  }
  case MInstruction::UNARY: {
    MInstruction *Op0 = cloneLoopExpr(F, DestBB, Orig->getOperand<0>(), Memo,
                                      HoistedLoadVars, LocalVarRemap);
    if (Orig->getOpcode() == OP_not) {
      Res = F.createInstruction<NotInstruction>(false, DestBB, Orig->getType(),
                                                Op0);
    } else {
      Res = F.createInstruction<UnaryInstruction>(
          false, DestBB, Orig->getOpcode(), Orig->getType(), Op0);
    }
    break;
  }
  case MInstruction::BINARY: {
    MInstruction *Op0 = cloneLoopExpr(F, DestBB, Orig->getOperand<0>(), Memo,
                                      HoistedLoadVars, LocalVarRemap);
    MInstruction *Op1 = cloneLoopExpr(F, DestBB, Orig->getOperand<1>(), Memo,
                                      HoistedLoadVars, LocalVarRemap);
    Res = F.createInstruction<BinaryInstruction>(
        false, DestBB, Orig->getOpcode(), Orig->getType(), Op0, Op1);
    break;
  }
  case MInstruction::CONVERSION: {
    MInstruction *Op0 = cloneLoopExpr(F, DestBB, Orig->getOperand<0>(), Memo,
                                      HoistedLoadVars, LocalVarRemap);
    Res = F.createInstruction<ConversionInstruction>(
        false, DestBB, Orig->getOpcode(), Orig->getType(), Op0);
    break;
  }
  case MInstruction::CMP: {
    const auto *Cmp = llvm::cast<CmpInstruction>(Orig);
    MInstruction *Op0 = cloneLoopExpr(F, DestBB, Orig->getOperand<0>(), Memo,
                                      HoistedLoadVars, LocalVarRemap);
    MInstruction *Op1 = cloneLoopExpr(F, DestBB, Orig->getOperand<1>(), Memo,
                                      HoistedLoadVars, LocalVarRemap);
    Res = F.createInstruction<CmpInstruction>(
        false, DestBB, Cmp->getPredicate(), Orig->getType(), Op0, Op1);
    break;
  }
  case MInstruction::SELECT: {
    MInstruction *Op0 = cloneLoopExpr(F, DestBB, Orig->getOperand<0>(), Memo,
                                      HoistedLoadVars, LocalVarRemap);
    MInstruction *Op1 = cloneLoopExpr(F, DestBB, Orig->getOperand<1>(), Memo,
                                      HoistedLoadVars, LocalVarRemap);
    MInstruction *Op2 = cloneLoopExpr(F, DestBB, Orig->getOperand<2>(), Memo,
                                      HoistedLoadVars, LocalVarRemap);
    Res = F.createInstruction<SelectInstruction>(false, DestBB, Orig->getType(),
                                                 Op0, Op1, Op2);
    break;
  }
  case MInstruction::LOAD: {
    const auto *L = llvm::cast<LoadInstruction>(Orig);
    MInstruction *Base = cloneLoopExpr(F, DestBB, L->getBase(), Memo,
                                       HoistedLoadVars, LocalVarRemap);
    MInstruction *Idx = L->getIndex()
                            ? cloneLoopExpr(F, DestBB, L->getIndex(), Memo,
                                            HoistedLoadVars, LocalVarRemap)
                            : nullptr;
    Res = F.createInstruction<LoadInstruction>(
        false, DestBB, L->getDestType(), L->getSrcType(), Base, L->getScale(),
        Idx, L->getOffset(), L->getSext());
    break;
  }
  default:
    ZEN_UNREACHABLE();
  }
  Memo[Orig] = Res;
  return Res;
}

bool isPureNontrappingLICMNode(const MInstruction *Inst,
                               bool BlockHasCarryChain);
void collectReadVarsInExpr(const MInstruction *Inst, llvm::BitVector &Reads);

bool isProfitableGuardedArithRoot(const MInstruction *Inst) {
  if (!Inst) {
    return false;
  }
  switch (Inst->getKind()) {
  case MInstruction::BINARY: {
    switch (Inst->getOpcode()) {
    case OP_add:
    case OP_sub:
    case OP_mul:
    case OP_and:
    case OP_or:
    case OP_xor:
    case OP_shl:
    case OP_sshr:
    case OP_ushr:
    case OP_fpdiv:
    case OP_fpmin:
    case OP_fpmax:
    case OP_fpcopysign:
      return true;
    default:
      return false;
    }
  }
  case MInstruction::UNARY: {
    switch (Inst->getOpcode()) {
    case OP_fpneg:
    case OP_fpsqrt:
    case OP_fpabs:
    case OP_fpround_ceil:
    case OP_fpround_floor:
    case OP_fpround_trunc:
    case OP_fpround_nearest:
      return true;
    default:
      return false;
    }
  }
  default:
    return false;
  }
}

/// Deterministic profitability gate for Guarded-mode (`!UseSoftMemCheck`)
/// invariant linear-memory load hoisting: keeps only candidate loads that feed
/// at least one downstream loop-invariant pure arithmetic expression (e.g.
/// `A[i][k] * 1.5` in `gemm`) so that Part B scalar LICM eliminates actual
/// per-iteration arithmetic rather than paying guard overhead for zero savings.
bool filterProfitableGuardedLoads(
    const MFunction &Func, const PartALoopTopology &Topo,
    const PartALoopAnalysis &LA,
    llvm::SmallVectorImpl<PartALoadCand> &HoistLoads) {
  if (HoistLoads.empty()) {
    return false;
  }
  ZEN_ASSERT(HoistLoads.size() <= 8);

  uint32_t ProtectedVar = kNoVar;
#ifdef ZEN_ENABLE_EVM_GAS_REGISTER
  ProtectedVar = Func.getGasRegisterVarIdx();
#endif

  llvm::DenseMap<const MInstruction *, uint32_t> LoadToIdx;
  for (uint32_t I = 0; I < HoistLoads.size(); ++I) {
    LoadToIdx[HoistLoads[I].Inst] = I;
  }

  const uint32_t NumVars = Func.getNumVariables();
  llvm::SmallVector<uint32_t, 64> WriteCount(NumVars, 0);
  llvm::SmallVector<const MBasicBlock *, 64> SingleDefBB(NumVars, nullptr);
  llvm::BitVector ReadBeforeWrite(NumVars, false);
  llvm::BitVector WrittenSoFar(NumVars, false);
  llvm::BitVector ReadVars(NumVars, false);

  for (const MBasicBlock *BB : Topo.LoopBlocks) {
    for (const MInstruction *Stmt : *BB) {
      if (const auto *DA = llvm::dyn_cast<DassignInstruction>(Stmt)) {
        ReadVars.reset();
        collectReadVarsInExpr(DA->getOperand<0>(), ReadVars);
        for (int V = ReadVars.find_first(); V >= 0; V = ReadVars.find_next(V)) {
          if (!WrittenSoFar[static_cast<uint32_t>(V)]) {
            ReadBeforeWrite.set(static_cast<uint32_t>(V));
          }
        }
        const uint32_t Dst = DA->getVarIdx();
        ++WriteCount[Dst];
        SingleDefBB[Dst] = BB;
        WrittenSoFar.set(Dst);
      } else {
        ReadVars.reset();
        collectReadVarsInExpr(Stmt, ReadVars);
        for (int V = ReadVars.find_first(); V >= 0; V = ReadVars.find_next(V)) {
          if (!WrittenSoFar[static_cast<uint32_t>(V)]) {
            ReadBeforeWrite.set(static_cast<uint32_t>(V));
          }
        }
      }
    }
  }

  // Track single-def loop-local variables that directly copy a hoisted load.
  llvm::SmallVector<uint8_t, 64> VarHoistMask(NumVars, 0);
  for (unsigned Pass = 0; Pass < 4; ++Pass) {
    bool Changed = false;
    for (const MBasicBlock *BB : Topo.LoopBlocks) {
      for (const MInstruction *Stmt : *BB) {
        const auto *DA = llvm::dyn_cast<DassignInstruction>(Stmt);
        if (!DA) {
          continue;
        }
        const uint32_t Dst = DA->getVarIdx();
        if (Dst == ProtectedVar || WriteCount[Dst] != 1 ||
            ReadBeforeWrite[Dst] || SingleDefBB[Dst] != BB) {
          continue;
        }
        uint8_t Mask = 0;
        const MInstruction *RHS = DA->getOperand<0>();
        if (auto It = LoadToIdx.find(RHS); It != LoadToIdx.end()) {
          Mask = static_cast<uint8_t>(1u << It->second);
        } else if (const auto *Dr = llvm::dyn_cast<DreadInstruction>(RHS)) {
          const uint32_t Src = Dr->getVarIdx();
          if (Src != Dst && Src < VarHoistMask.size()) {
            Mask = VarHoistMask[Src];
          }
        }
        if (Mask != 0 && VarHoistMask[Dst] != Mask) {
          VarHoistMask[Dst] = Mask;
          Changed = true;
        }
      }
    }
    if (!Changed) {
      break;
    }
  }

  auto EvalInvHoistMask = [&](auto &&Self, const MInstruction *Inst,
                              uint8_t &MaskOut) -> bool {
    MaskOut = 0;
    if (!Inst) {
      return false;
    }
    if (Inst->getKind() == MInstruction::CONSTANT) {
      return true;
    }
    if (Inst->getKind() == MInstruction::LOAD) {
      if (auto It = LoadToIdx.find(Inst); It != LoadToIdx.end()) {
        MaskOut = static_cast<uint8_t>(1u << It->second);
        return true;
      }
      return false;
    }
    if (Inst->getKind() == MInstruction::DREAD) {
      const uint32_t V = llvm::cast<DreadInstruction>(Inst)->getVarIdx();
      if (V == ProtectedVar) {
        return false;
      }
      if (V < VarHoistMask.size() && VarHoistMask[V] != 0) {
        MaskOut = VarHoistMask[V];
        return true;
      }
      return V < LA.ModifiedVars.size() && !LA.ModifiedVars[V];
    }
    if (!isPureNontrappingLICMNode(Inst, /*BlockHasCarryChain=*/false)) {
      return false;
    }
    for (OperandNum I = 0, E = Inst->getNumOperands(); I != E; ++I) {
      uint8_t SubMask = 0;
      if (!Self(Self, Inst->getOperand(I), SubMask)) {
        return false;
      }
      MaskOut = static_cast<uint8_t>(MaskOut | SubMask);
    }
    return true;
  };

  uint8_t ProfitableMask = 0;
  auto ScanExpr = [&](auto &&Self, const MInstruction *Inst) -> void {
    if (!Inst) {
      return;
    }
    if (isProfitableGuardedArithRoot(Inst)) {
      uint8_t Mask = 0;
      if (EvalInvHoistMask(EvalInvHoistMask, Inst, Mask) && Mask != 0) {
        ProfitableMask = static_cast<uint8_t>(ProfitableMask | Mask);
      }
    }
    for (OperandNum I = 0, E = Inst->getNumOperands(); I != E; ++I) {
      Self(Self, Inst->getOperand(I));
    }
  };

  for (const MBasicBlock *BB : Topo.LoopBlocks) {
    for (const MInstruction *Stmt : *BB) {
      if (const auto *DA = llvm::dyn_cast<DassignInstruction>(Stmt)) {
        ScanExpr(ScanExpr, DA->getOperand<0>());
      } else if (const auto *St = llvm::dyn_cast<StoreInstruction>(Stmt)) {
        ScanExpr(ScanExpr, St->getValue());
      } else if (const auto *BrIf = llvm::dyn_cast<BrIfInstruction>(Stmt)) {
        ScanExpr(ScanExpr, BrIf->getOperand<0>());
      }
    }
  }

  if (ProfitableMask == 0) {
    HoistLoads.clear();
    return false;
  }

  llvm::SmallVector<PartALoadCand, 4> Filtered;
  for (uint32_t I = 0; I < HoistLoads.size(); ++I) {
    if ((ProfitableMask & (1u << I)) != 0) {
      Filtered.push_back(HoistLoads[I]);
    }
  }
  HoistLoads = std::move(Filtered);
  return !HoistLoads.empty();
}

void collectPromotedStores(const PartALoopTopology &Topo,
                           const PartALoopAnalysis &LA, bool AllowPureStoreSink,
                           llvm::SmallVectorImpl<PartAPromotedStore> &Out) {
  Out.clear();
  if (!Topo.ExitBB->phis().empty()) {
    return;
  }
  if (!LA.AllLinearStoresAffine || !LA.AllLinearLoadsAffine ||
      !LA.HasStorePromoteCand) {
    return;
  }
  const uint32_t TargetBlockPos =
      (Topo.Shape == PartALoopShape::PreTest2) ? 1u : 0u;

  for (const PartAStoreRec &S : LA.Stores) {
    if (Out.size() >= kMaxPromotedStores) {
      break;
    }
    if (!S.IsLinear || !S.AffineValid || S.Step != 0 ||
        S.BlockPos != TargetBlockPos) {
      continue;
    }
    MType *ValTy = S.Inst->getValue()->getType();
    if (!isScalarPromotableType(ValTy) || (S.Width != 4 && S.Width != 8) ||
        S.Width != ValTy->getNumBytes()) {
      continue;
    }

    // Reject if any other linear store is non-affine or statically aliases S.
    bool AliasRejected = false;
    for (const PartAStoreRec &O : LA.Stores) {
      if (O.Inst == S.Inst || !O.IsLinear) {
        continue;
      }
      if (!O.AffineValid) {
        AliasRejected = true;
        break;
      }
      if (O.Step == 0 && O.Addr == S.Addr &&
          rangesOverlapU64(O.MemArgOff, O.Width, S.MemArgOff, S.Width)) {
        AliasRejected = true;
        break;
      }
    }
    if (AliasRejected) {
      continue;
    }

    // Partition matching invariant loads at the exact same address and scalar
    // type into Pattern B (load-modify-store promotion). Any non-matching load
    // that is non-affine or statically overlaps S rejects promotion.
    // Because all non-matching affine loads and stores receive exact uint64
    // non-overlap guards in GuardBB, no intervening op can alias S on the fast
    // path.
    llvm::SmallVector<const LoadInstruction *, 2> MatchedLoads;
    for (const PartALoadRec &L : LA.Loads) {
      if (!L.AffineValid) {
        AliasRejected = true;
        break;
      }
      const bool ExactAddr = (L.Step == 0 && L.Addr == S.Addr &&
                              L.MemArgOff == S.MemArgOff && L.Width == S.Width);
      const bool ExactType =
          (L.Inst->getDestType()->getKind() == ValTy->getKind() &&
           L.Inst->getSrcType()->getKind() == ValTy->getKind() &&
           !L.Inst->getSext());
      if (ExactAddr && ExactType && L.BlockPos == S.BlockPos) {
        MatchedLoads.push_back(L.Inst);
        continue;
      }
      if (L.Step == 0 && L.Addr == S.Addr &&
          rangesOverlapU64(L.MemArgOff, L.Width, S.MemArgOff, S.Width)) {
        AliasRejected = true;
        break;
      }
    }
    if (AliasRejected) {
      continue;
    }
    // Profitability gate: in Guarded mode (no soft bounds checks), pure store
    // sinking (Pattern A) is hidden by the x86 store buffer / FP add latency
    // while versioning adds foreground compile cost, so only promote Pattern B
    // (load-modify-store), which breaks the store-to-load forwarding stall.
    if (!AllowPureStoreSink && MatchedLoads.empty()) {
      continue;
    }

    PartAPromotedStore PS;
    PS.Inst = S.Inst;
    PS.Addr = S.Addr;
    PS.MemArgOff = S.MemArgOff;
    PS.Width = S.Width;
    PS.BlockPos = S.BlockPos;
    PS.ValType = ValTy;
    PS.IsLoadModifyStore = !MatchedLoads.empty();
    PS.MatchedLoads = std::move(MatchedLoads);
    Out.push_back(std::move(PS));
  }
}

bool tryVersionLoop(
    MFunction &Func, const WasmMemInfo &MemInfo, const PartALoopTopology &Topo,
    const PartALoopAnalysis &LA, const PartACountedExit &CE,
    llvm::ArrayRef<MBasicBlock *> ExternalPreds, bool EnableGuardedLoadHoist,
    llvm::SmallPtrSetImpl<const MBasicBlock *> &VersionedSlowHeaders) {
  // Deduplicate checks with identical (Base, BlockPos, Boundary) by max
  // EndOff.
  llvm::SmallVector<PartACheckRec, 8> DedupChecks;
  for (const PartACheckRec &C : LA.Checks) {
    bool Merged = false;
    for (PartACheckRec &D : DedupChecks) {
      if (D.BlockPos == C.BlockPos && D.Base == C.Base &&
          D.BoundaryIsConst == C.BoundaryIsConst &&
          (C.BoundaryIsConst ? D.BoundaryConst == C.BoundaryConst
                             : D.BoundaryVar == C.BoundaryVar)) {
        if (C.MemArgOff + C.Size > D.MemArgOff + D.Size) {
          D.MemArgOff = C.MemArgOff;
          D.Size = C.Size;
        }
        Merged = true;
        break;
      }
    }
    if (!Merged) {
      DedupChecks.push_back(C);
    }
  }

  // Collect Pattern A (invariant store sinking, SoftMemCheck only) and
  // Pattern B (load-modify-store accumulator register promotion, both modes).
  llvm::SmallVector<PartAPromotedStore, 2> PromotedStores;
  llvm::SmallPtrSet<const StoreInstruction *, 4> PromotedStoreSet;
  llvm::SmallPtrSet<const LoadInstruction *, 4> PromotedLoadSet;
  if (EnableGuardedLoadHoist || MemInfo.UseSoftMemCheck) {
    collectPromotedStores(Topo, LA,
                          /*AllowPureStoreSink=*/MemInfo.UseSoftMemCheck,
                          PromotedStores);
    for (const PartAPromotedStore &PS : PromotedStores) {
      PromotedStoreSet.insert(PS.Inst);
      for (const LoadInstruction *ML : PS.MatchedLoads) {
        PromotedLoadSet.insert(ML);
      }
    }
  }

  // Filter candidate invariant linear loads for non-overlap guarded hoisting.
  llvm::SmallVector<PartALoadCand, 4> HoistLoads;
  if (EnableGuardedLoadHoist && LA.AllLinearStoresAffine &&
      !LA.LoadCands.empty()) {
    for (const PartALoadCand &LC : LA.LoadCands) {
      if (PromotedLoadSet.contains(LC.Inst)) {
        continue;
      }
      bool StaticAlias = false;
      for (const PartAStoreRec &St : LA.Stores) {
        if (!St.IsLinear) {
          continue;
        }
        int64_t StStep = 0;
        if (!LA.computeAffineStep(St.Addr, StStep)) {
          StaticAlias = true;
          break;
        }
        if (StStep == 0 && St.Addr == LC.Addr) {
          const uint64_t L0 = LC.MemArgOff;
          const uint64_t L1 = L0 + LC.Width;
          const uint64_t S0 = St.MemArgOff;
          const uint64_t S1 = S0 + St.Width;
          if (L1 > S0 && S1 > L0) {
            StaticAlias = true;
            break;
          }
        }
      }
      if (!StaticAlias) {
        HoistLoads.push_back(LC);
      }
    }
  }

  if (!MemInfo.UseSoftMemCheck) {
    (void)filterProfitableGuardedLoads(Func, Topo, LA, HoistLoads);
    if (HoistLoads.empty() && PromotedStores.empty()) {
      return false;
    }
  } else if (LA.Checks.empty() && PromotedStores.empty()) {
    return false;
  }

  MBasicBlock *GuardBB = Func.createBasicBlock();
  MBasicBlock *FastHeaderBB = Func.createBasicBlock();
  MBasicBlock *FastBodyBB = (Topo.Shape == PartALoopShape::PreTest2)
                                ? Func.createBasicBlock()
                                : nullptr;
  MBasicBlock *FastExitBB =
      !PromotedStores.empty() ? Func.createBasicBlock() : nullptr;

  Func.appendBlock(GuardBB);
  Func.appendBlock(FastHeaderBB);
  if (FastBodyBB) {
    Func.appendBlock(FastBodyBB);
  }
  if (FastExitBB) {
    Func.appendBlock(FastExitBB);
  }

  redirectPredecessorsToGuard(Func, Topo.HeaderBB, GuardBB, ExternalPreds);

  PartAMIRBuilder B(Func, GuardBB);
  uint32_t ItersVar = B.emitCountGuardAndIters(CE, Topo.HeaderBB);
  uint32_t ItersMinus1Var = kNoVar;
  auto GetItersMinus1Var = [&]() -> uint32_t {
    if (ItersMinus1Var == kNoVar) {
      ItersMinus1Var =
          B.makeTemp(&B.Ctx.I64Type, B.bin(OP_sub, &B.Ctx.I64Type,
                                           B.dread(ItersVar), B.constI64(1)));
    }
    return ItersMinus1Var;
  };

  auto EmitBoundary64 = [&](bool IsConst, uint32_t ConstVal,
                            uint32_t VarIdx) -> MInstruction * {
    return IsConst ? B.constI64(ConstVal) : B.uextI32ToI64(B.dread(VarIdx));
  };

  auto EmitAddr0U64 = [&](const AffineI32 &A) -> uint32_t {
    if (A.isConst()) {
      return B.makeTemp(&B.Ctx.I64Type, B.constI64(A.Const));
    }
    return B.makeTemp(&B.Ctx.I64Type, B.uextI32ToI64(B.emitAffineI32(A)));
  };

  auto EmitLinearBaseAndOffset =
      [&](PartAMIRBuilder &Builder, uint64_t MemArgOff,
          MType *ElemTy) -> std::pair<MInstruction *, int32_t> {
    MInstruction *MemBase = Builder.dread(MemInfo.MemBaseVarIdx);
    uint64_t Offset = MemArgOff;
    if (Offset > INT32_MAX) {
      constexpr uint64_t Delta = uint64_t(INT32_MAX) + 1ULL;
      MemBase = Builder.bin(OP_add, &Builder.Ctx.I64Type, MemBase,
                            Builder.constI64(Delta));
      Offset -= Delta;
    }
    MPointerType *PtrTy = MPointerType::create(Builder.Ctx, *ElemTy);
    MInstruction *BasePtr = Func.createInstruction<ConversionInstruction>(
        false, *Builder.CurBB, OP_inttoptr, PtrTy, MemBase);
    return {BasePtr, static_cast<int32_t>(Offset)};
  };

  // Emit exact 64-bit bounds and 32-bit wraparound checks for all DedupChecks.
  for (const PartACheckRec &C : DedupChecks) {
    int64_t Stride = 0;
    bool Ok = LA.computeAffineStep(C.Base, Stride);
    ZEN_ASSERT(Ok);
    (void)Ok;

    const bool UseFullIters =
        (Topo.Shape == PartALoopShape::PreTest2 && C.BlockPos == 0);
    const uint64_t EndOff = C.MemArgOff + uint64_t(C.Size);

    if (Stride == 0) {
      uint64_t RawEnd = EndOff;
      if (C.Base.isConst()) {
        RawEnd += uint64_t(C.Base.Const);
        MInstruction *Bnd64 =
            EmitBoundary64(C.BoundaryIsConst, C.BoundaryConst, C.BoundaryVar);
        B.brIfFallthrough(
            B.cmp(CmpInstruction::ICMP_UGT, B.constI64(RawEnd), Bnd64),
            Topo.HeaderBB);
      } else {
        uint32_t Addr0Var = EmitAddr0U64(C.Base);
        MInstruction *EffEnd =
            (EndOff == 0) ? B.dread(Addr0Var)
                          : B.bin(OP_add, &B.Ctx.I64Type, B.dread(Addr0Var),
                                  B.constI64(EndOff));
        MInstruction *Bnd64 =
            EmitBoundary64(C.BoundaryIsConst, C.BoundaryConst, C.BoundaryVar);
        B.brIfFallthrough(B.cmp(CmpInstruction::ICMP_UGT, EffEnd, Bnd64),
                          Topo.HeaderBB);
      }
      continue;
    }

    uint32_t Addr0Var = EmitAddr0U64(C.Base);
    uint32_t CountVar = UseFullIters ? ItersVar : GetItersMinus1Var();
    if (Stride > 0) {
      MInstruction *Span =
          B.emitScaleMul(B.dread(CountVar), static_cast<uint64_t>(Stride));
      uint32_t MaxAddrVar =
          B.makeTemp(&B.Ctx.I64Type,
                     B.bin(OP_add, &B.Ctx.I64Type, B.dread(Addr0Var), Span));
      B.brIfFallthrough(B.cmp(CmpInstruction::ICMP_UGT, B.dread(MaxAddrVar),
                              B.constI64(0xffffffffULL)),
                        Topo.HeaderBB);
      MInstruction *EffEnd =
          (EndOff == 0) ? B.dread(MaxAddrVar)
                        : B.bin(OP_add, &B.Ctx.I64Type, B.dread(MaxAddrVar),
                                B.constI64(EndOff));
      MInstruction *Bnd64 =
          EmitBoundary64(C.BoundaryIsConst, C.BoundaryConst, C.BoundaryVar);
      B.brIfFallthrough(B.cmp(CmpInstruction::ICMP_UGT, EffEnd, Bnd64),
                        Topo.HeaderBB);
    } else {
      MInstruction *Span =
          B.emitScaleMul(B.dread(CountVar), static_cast<uint64_t>(-Stride));
      uint32_t SpanVar = B.makeTemp(&B.Ctx.I64Type, Span);
      B.brIfFallthrough(
          B.cmp(CmpInstruction::ICMP_ULT, B.dread(Addr0Var), B.dread(SpanVar)),
          Topo.HeaderBB);
      MInstruction *EffEnd = (EndOff == 0)
                                 ? B.dread(Addr0Var)
                                 : B.bin(OP_add, &B.Ctx.I64Type,
                                         B.dread(Addr0Var), B.constI64(EndOff));
      MInstruction *Bnd64 =
          EmitBoundary64(C.BoundaryIsConst, C.BoundaryConst, C.BoundaryVar);
      B.brIfFallthrough(B.cmp(CmpInstruction::ICMP_UGT, EffEnd, Bnd64),
                        Topo.HeaderBB);
    }
  }

  // Non-overlap guarded invariant load hoisting and store sinking/promotion.
  llvm::DenseMap<const MInstruction *, uint32_t> HoistedLoadVars;
  llvm::DenseMap<const StoreInstruction *, uint32_t> PromotedStoreVars;
  if (!HoistLoads.empty() || !PromotedStores.empty()) {
    struct RangeVars {
      uint32_t MinVar = kNoVar;
      uint32_t MaxVar = kNoVar;
      uint32_t Addr0Var = kNoVar;
    };
    struct CachedRange {
      AffineI32 Addr;
      uint64_t MemArgOff = 0;
      uint32_t Width = 0;
      bool UseFullIters = false;
      bool CheckedMemSize = false;
      RangeVars Vars;
    };
    llvm::SmallVector<CachedRange, 12> RangeCache;

    uint32_t MemSize64Var = kNoVar;
    if (MemInfo.MemSizeVarIdx != kNoVar) {
      MInstruction *MemSize64 = B.uextI32ToI64(B.dread(MemInfo.MemSizeVarIdx));
      MemSize64Var = B.makeTemp(&B.Ctx.I64Type, MemSize64);
    } else {
      MemSize64Var =
          B.makeTemp(&B.Ctx.I64Type, B.loadInstanceI64(MemInfo.MemSizeOffset));
    }

    auto GetOrEmitRange = [&](const AffineI32 &Addr, uint64_t MemArgOff,
                              uint32_t Width, uint32_t BlockPos, int64_t Stride,
                              bool CheckMemSize) -> RangeVars {
      const bool UseFullIters =
          (Topo.Shape == PartALoopShape::PreTest2 && BlockPos == 0);
      for (CachedRange &Entry : RangeCache) {
        if (Entry.Addr == Addr && Entry.MemArgOff == MemArgOff &&
            Entry.Width == Width && Entry.UseFullIters == UseFullIters) {
          if (CheckMemSize && !Entry.CheckedMemSize) {
            B.brIfFallthrough(B.cmp(CmpInstruction::ICMP_UGT,
                                    B.dread(Entry.Vars.MaxVar),
                                    B.dread(MemSize64Var)),
                              Topo.HeaderBB);
            Entry.CheckedMemSize = true;
          }
          return Entry.Vars;
        }
      }

      RangeVars RV;
      RV.Addr0Var = EmitAddr0U64(Addr);
      if (Stride == 0) {
        RV.MinVar =
            (MemArgOff == 0)
                ? RV.Addr0Var
                : B.makeTemp(&B.Ctx.I64Type,
                             B.bin(OP_add, &B.Ctx.I64Type, B.dread(RV.Addr0Var),
                                   B.constI64(MemArgOff)));
        RV.MaxVar = B.makeTemp(&B.Ctx.I64Type,
                               B.bin(OP_add, &B.Ctx.I64Type, B.dread(RV.MinVar),
                                     B.constI64(Width)));
      } else if (Stride > 0) {
        uint32_t CountVar = UseFullIters ? ItersVar : GetItersMinus1Var();
        MInstruction *Span =
            B.emitScaleMul(B.dread(CountVar), static_cast<uint64_t>(Stride));
        uint32_t MaxAddrVar =
            B.makeTemp(&B.Ctx.I64Type, B.bin(OP_add, &B.Ctx.I64Type,
                                             B.dread(RV.Addr0Var), Span));
        B.brIfFallthrough(B.cmp(CmpInstruction::ICMP_UGT, B.dread(MaxAddrVar),
                                B.constI64(0xffffffffULL)),
                          Topo.HeaderBB);
        RV.MinVar =
            (MemArgOff == 0)
                ? RV.Addr0Var
                : B.makeTemp(&B.Ctx.I64Type,
                             B.bin(OP_add, &B.Ctx.I64Type, B.dread(RV.Addr0Var),
                                   B.constI64(MemArgOff)));
        RV.MaxVar = B.makeTemp(
            &B.Ctx.I64Type, B.bin(OP_add, &B.Ctx.I64Type, B.dread(MaxAddrVar),
                                  B.constI64(MemArgOff + Width)));
      } else {
        uint32_t CountVar = UseFullIters ? ItersVar : GetItersMinus1Var();
        MInstruction *Span =
            B.emitScaleMul(B.dread(CountVar), static_cast<uint64_t>(-Stride));
        uint32_t SpanVar = B.makeTemp(&B.Ctx.I64Type, Span);
        B.brIfFallthrough(B.cmp(CmpInstruction::ICMP_ULT, B.dread(RV.Addr0Var),
                                B.dread(SpanVar)),
                          Topo.HeaderBB);
        MInstruction *MinAddr = B.bin(OP_sub, &B.Ctx.I64Type,
                                      B.dread(RV.Addr0Var), B.dread(SpanVar));
        RV.MinVar = (MemArgOff == 0)
                        ? B.makeTemp(&B.Ctx.I64Type, MinAddr)
                        : B.makeTemp(&B.Ctx.I64Type,
                                     B.bin(OP_add, &B.Ctx.I64Type, MinAddr,
                                           B.constI64(MemArgOff)));
        RV.MaxVar = B.makeTemp(
            &B.Ctx.I64Type, B.bin(OP_add, &B.Ctx.I64Type, B.dread(RV.Addr0Var),
                                  B.constI64(MemArgOff + Width)));
      }
      if (CheckMemSize) {
        B.brIfFallthrough(B.cmp(CmpInstruction::ICMP_UGT, B.dread(RV.MaxVar),
                                B.dread(MemSize64Var)),
                          Topo.HeaderBB);
      }
      RangeCache.push_back(
          {Addr, MemArgOff, Width, UseFullIters, CheckMemSize, RV});
      return RV;
    };

    struct DisjointPair {
      uint32_t MinA, MaxA, MinB, MaxB;
    };
    llvm::SmallVector<DisjointPair, 12> CheckedDisjoint;
    auto EmitDisjointGuard = [&](const RangeVars &A, const RangeVars &BVars) {
      uint32_t MinA = A.MinVar, MaxA = A.MaxVar;
      uint32_t MinB = BVars.MinVar, MaxB = BVars.MaxVar;
      if (MinA > MinB || (MinA == MinB && MaxA > MaxB)) {
        std::swap(MinA, MinB);
        std::swap(MaxA, MaxB);
      }
      for (const DisjointPair &P : CheckedDisjoint) {
        if (P.MinA == MinA && P.MaxA == MaxA && P.MinB == MinB &&
            P.MaxB == MaxB) {
          return;
        }
      }
      CheckedDisjoint.push_back({MinA, MaxA, MinB, MaxB});
      MInstruction *C1 =
          B.cmp(CmpInstruction::ICMP_UGT, B.dread(MaxA), B.dread(MinB));
      MInstruction *C2 =
          B.cmp(CmpInstruction::ICMP_UGT, B.dread(MaxB), B.dread(MinA));
      B.brIfFallthrough(B.bin(OP_and, &B.Ctx.I8Type, C1, C2), Topo.HeaderBB);
    };

    llvm::SmallVector<std::pair<const PartALoadCand *, uint32_t>, 4>
        CheckedLoads;
    if (!HoistLoads.empty()) {
      llvm::SmallVector<RangeVars, 4> StoreRanges;
      for (const PartAStoreRec &St : LA.Stores) {
        if (!St.IsLinear) {
          continue;
        }
        StoreRanges.push_back(GetOrEmitRange(
            St.Addr, St.MemArgOff, St.Width, St.BlockPos, St.Step,
            /*CheckMemSize=*/!PromotedStores.empty()));
      }
      for (const PartALoadCand &LC : HoistLoads) {
        RangeVars LdRV = GetOrEmitRange(LC.Addr, LC.MemArgOff, LC.Width,
                                        LC.BlockPos, 0, /*CheckMemSize=*/true);
        for (const RangeVars &SR : StoreRanges) {
          EmitDisjointGuard(LdRV, SR);
        }
        CheckedLoads.push_back({&LC, LdRV.Addr0Var});
      }
    }

    llvm::SmallVector<RangeVars, 2> PSRanges;
    if (!PromotedStores.empty()) {
      for (const PartAPromotedStore &PS : PromotedStores) {
        PSRanges.push_back(GetOrEmitRange(PS.Addr, PS.MemArgOff, PS.Width,
                                          PS.BlockPos, 0,
                                          /*CheckMemSize=*/true));
      }
      // Every other linear store and load must stay within MemSize64
      // (preventing OOB traps before FastExitBB in Guarded mode) and not
      // overlap any promoted store range.
      llvm::SmallVector<RangeVars, 8> OtherRanges;
      auto AddOtherRange = [&](const RangeVars &RV) {
        for (const RangeVars &Existing : OtherRanges) {
          if (Existing.MinVar == RV.MinVar && Existing.MaxVar == RV.MaxVar) {
            return;
          }
        }
        OtherRanges.push_back(RV);
      };
      for (const PartAStoreRec &St : LA.Stores) {
        if (!St.IsLinear || PromotedStoreSet.contains(St.Inst)) {
          continue;
        }
        AddOtherRange(GetOrEmitRange(St.Addr, St.MemArgOff, St.Width,
                                     St.BlockPos, St.Step,
                                     /*CheckMemSize=*/true));
      }
      for (const PartALoadRec &Ld : LA.Loads) {
        if (PromotedLoadSet.contains(Ld.Inst)) {
          continue;
        }
        AddOtherRange(GetOrEmitRange(Ld.Addr, Ld.MemArgOff, Ld.Width,
                                     Ld.BlockPos, Ld.Step,
                                     /*CheckMemSize=*/true));
      }
      for (size_t I = 0; I < PSRanges.size(); ++I) {
        for (size_t J = I + 1; J < PSRanges.size(); ++J) {
          EmitDisjointGuard(PSRanges[I], PSRanges[J]);
        }
        for (const RangeVars &OR : OtherRanges) {
          EmitDisjointGuard(PSRanges[I], OR);
        }
      }
    }

    // All bounds & non-overlap checks passed: perform the invariant scalar
    // loads once in GuardBB right before branching to FastHeaderBB.
    for (auto [LCPtr, LdAddr0Var] : CheckedLoads) {
      const LoadInstruction *OrigLd = LCPtr->Inst;
      auto [BasePtr, Offset] =
          EmitLinearBaseAndOffset(B, LCPtr->MemArgOff, OrigLd->getSrcType());
      MInstruction *IdxExpr =
          OrigLd->getIndex() ? B.dread(LdAddr0Var) : nullptr;
      MInstruction *NewLd = Func.createInstruction<LoadInstruction>(
          false, *GuardBB, OrigLd->getDestType(), OrigLd->getSrcType(), BasePtr,
          1u, IdxExpr, Offset, OrigLd->getSext());
      uint32_t HoistVar = B.makeTemp(OrigLd->getDestType(), NewLd);
      HoistedLoadVars[OrigLd] = HoistVar;
    }

    // Initialize promoted store accumulator variables after all guards pass.
    llvm::SmallVector<uint32_t, 2> PromotedAccVars;
    for (size_t I = 0; I < PromotedStores.size(); ++I) {
      const PartAPromotedStore &PS = PromotedStores[I];
      uint32_t AccVar = kNoVar;
      if (PS.IsLoadModifyStore) {
        // Pattern B: load initial accumulator value once after all guards pass.
        auto [BasePtr, Offset] =
            EmitLinearBaseAndOffset(B, PS.MemArgOff, PS.ValType);
        MInstruction *IdxExpr =
            PS.Inst->getIndex() ? B.dread(PSRanges[I].Addr0Var) : nullptr;
        MInstruction *InitLd = Func.createInstruction<LoadInstruction>(
            false, *GuardBB, PS.ValType, PS.ValType, BasePtr, 1u, IdxExpr,
            Offset, /*Sext=*/false);
        AccVar = B.makeTemp(PS.ValType, InitLd);
        for (const LoadInstruction *ML : PS.MatchedLoads) {
          HoistedLoadVars[ML] = AccVar;
        }
      } else {
        // Pattern A: fresh accumulator written on every fast-loop iteration.
        // For PreTest2, emit zero-init in GuardBB so static CFG dominance holds
        // for FastExitBB (runtime TripCount >= 1 always overwrites it).
        AccVar = Func.createVariable(PS.ValType)->getVarIdx();
        if (Topo.Shape == PartALoopShape::PreTest2) {
          B.dassign(AccVar, B.constZero(PS.ValType));
        }
      }
      PromotedStoreVars[PS.Inst] = AccVar;
      PromotedAccVars.push_back(AccVar);
    }

    // Emit one final store per promoted accumulator in FastExitBB.
    if (FastExitBB) {
      PartAMIRBuilder BExit(Func, FastExitBB);
      for (size_t I = 0; I < PromotedStores.size(); ++I) {
        const PartAPromotedStore &PS = PromotedStores[I];
        auto [BasePtr, Offset] =
            EmitLinearBaseAndOffset(BExit, PS.MemArgOff, PS.ValType);
        MInstruction *IdxExpr =
            PS.Inst->getIndex() ? BExit.dread(PSRanges[I].Addr0Var) : nullptr;
        Func.createInstruction<StoreInstruction>(
            true, *FastExitBB, &BExit.Ctx.VoidType,
            BExit.dread(PromotedAccVars[I]), BasePtr, 1u, IdxExpr, Offset);
      }
      BExit.br(Topo.ExitBB);
    }
  }

  B.br(FastHeaderBB);

  uint32_t ProtectedVar = kNoVar;
#ifdef ZEN_ENABLE_EVM_GAS_REGISTER
  ProtectedVar = Func.getGasRegisterVarIdx();
#endif

  auto CloneBlock = [&](MBasicBlock *SrcBB, MBasicBlock *DstBB) {
    // Privatize strictly block-local dead-in/dead-out temporaries (such as
    // Wasm `protectUnsafeValue` load temps) to fresh variable indices in the
    // cloned fast loop so each temp retains a single def/use and downstream
    // `X86CgPeephole::foldScalarLoad` can still fold `mulsd`/`addsd` mem ops.
    const uint32_t OrigNumVars = Func.getNumVariables();
    llvm::BitVector ReadOutside(OrigNumVars, false);
    llvm::BitVector ReadInSrc(OrigNumVars, false);
    llvm::BitVector WrittenInSrc(OrigNumVars, false);
    llvm::BitVector ReadBeforeWriteInSrc(OrigNumVars, false);
    llvm::BitVector TmpReads(OrigNumVars, false);
    for (const MBasicBlock *OtherBB : Func) {
      if (OtherBB == SrcBB) {
        continue;
      }
      for (const MInstruction *Stmt : *OtherBB) {
        if (const auto *Phi = llvm::dyn_cast<PhiInstruction>(Stmt)) {
          for (size_t J = 0; J < Phi->getNumIncoming(); ++J) {
            collectReadVarsInExpr(Phi->getIncomingValue(J), ReadOutside);
          }
        } else {
          collectReadVarsInExpr(Stmt, ReadOutside);
        }
      }
    }
    for (const MInstruction *Stmt : *SrcBB) {
      TmpReads.reset();
      if (const auto *DA = llvm::dyn_cast<DassignInstruction>(Stmt)) {
        collectReadVarsInExpr(DA->getOperand<0>(), TmpReads);
        for (int V = TmpReads.find_first(); V >= 0; V = TmpReads.find_next(V)) {
          const uint32_t UV = static_cast<uint32_t>(V);
          ReadInSrc.set(UV);
          if (!WrittenInSrc[UV]) {
            ReadBeforeWriteInSrc.set(UV);
          }
        }
        if (DA->getVarIdx() < OrigNumVars) {
          WrittenInSrc.set(DA->getVarIdx());
        }
      } else {
        collectReadVarsInExpr(Stmt, TmpReads);
        for (int V = TmpReads.find_first(); V >= 0; V = TmpReads.find_next(V)) {
          const uint32_t UV = static_cast<uint32_t>(V);
          ReadInSrc.set(UV);
          if (!WrittenInSrc[UV]) {
            ReadBeforeWriteInSrc.set(UV);
          }
        }
      }
    }
    llvm::DenseMap<uint32_t, uint32_t> LocalVarRemap;
    for (uint32_t V = 1; V < OrigNumVars; ++V) {
      if (V == MemInfo.MemBaseVarIdx || V == MemInfo.MemSizeVarIdx ||
          V == ProtectedVar) {
        continue;
      }
      if (WrittenInSrc[V] && ReadInSrc[V] && !ReadBeforeWriteInSrc[V] &&
          !ReadOutside[V]) {
        LocalVarRemap[V] =
            Func.createVariable(Func.getVariableType(V))->getVarIdx();
      }
    }

    llvm::DenseMap<const MInstruction *, MInstruction *> Memo;
    for (const MInstruction *Stmt : *SrcBB) {
      if (llvm::isa<WasmCheckMemoryAccessInstruction>(Stmt)) {
        continue;
      }
      if (const auto *DA = llvm::dyn_cast<DassignInstruction>(Stmt)) {
        MInstruction *Val = cloneLoopExpr(Func, *DstBB, DA->getOperand<0>(),
                                          Memo, HoistedLoadVars, LocalVarRemap);
        uint32_t DstVar = DA->getVarIdx();
        if (auto RIt = LocalVarRemap.find(DstVar); RIt != LocalVarRemap.end()) {
          DstVar = RIt->second;
        }
        Func.createInstruction<DassignInstruction>(
            true, *DstBB, &B.Ctx.VoidType, Val, DstVar);
      } else if (const auto *St = llvm::dyn_cast<StoreInstruction>(Stmt)) {
        MInstruction *Val = cloneLoopExpr(Func, *DstBB, St->getValue(), Memo,
                                          HoistedLoadVars, LocalVarRemap);
        if (auto PIt = PromotedStoreVars.find(St);
            PIt != PromotedStoreVars.end()) {
          Func.createInstruction<DassignInstruction>(
              true, *DstBB, &B.Ctx.VoidType, Val, PIt->second);
          continue;
        }
        MInstruction *Base = cloneLoopExpr(Func, *DstBB, St->getBase(), Memo,
                                           HoistedLoadVars, LocalVarRemap);
        MInstruction *Idx =
            St->getIndex() ? cloneLoopExpr(Func, *DstBB, St->getIndex(), Memo,
                                           HoistedLoadVars, LocalVarRemap)
                           : nullptr;
        Func.createInstruction<StoreInstruction>(true, *DstBB, St->getType(),
                                                 Val, Base, St->getScale(), Idx,
                                                 St->getOffset());
      } else if (const auto *BrIf = llvm::dyn_cast<BrIfInstruction>(Stmt)) {
        MInstruction *Cond =
            cloneLoopExpr(Func, *DstBB, BrIf->getOperand<0>(), Memo,
                          HoistedLoadVars, LocalVarRemap);
        auto RemapTarget = [&](MBasicBlock *T) -> MBasicBlock * {
          if (T == Topo.HeaderBB) {
            return FastHeaderBB;
          }
          if (Topo.BodyBB && T == Topo.BodyBB) {
            return FastBodyBB;
          }
          if (FastExitBB && T == Topo.ExitBB) {
            return FastExitBB;
          }
          return T;
        };
        MBasicBlock *NewT = RemapTarget(BrIf->getTrueBlock());
        MBasicBlock *NewF = BrIf->hasFalseBlock()
                                ? RemapTarget(BrIf->getFalseBlock())
                                : nullptr;
        Func.createInstruction<BrIfInstruction>(true, *DstBB, B.Ctx, Cond, NewT,
                                                NewF);
        PartAMIRBuilder::addUniqueSucc(DstBB, NewT);
        if (NewF) {
          PartAMIRBuilder::addUniqueSucc(DstBB, NewF);
        }
      } else if (const auto *Br = llvm::dyn_cast<BrInstruction>(Stmt)) {
        MBasicBlock *T = Br->getTargetBlock();
        MBasicBlock *NewT = (T == Topo.HeaderBB) ? FastHeaderBB : T;
        if (FastExitBB && T == Topo.ExitBB) {
          NewT = FastExitBB;
        }
        Func.createInstruction<BrInstruction>(true, *DstBB, B.Ctx, NewT);
        PartAMIRBuilder::addUniqueSucc(DstBB, NewT);
      } else {
        ZEN_UNREACHABLE();
      }
    }
  };

  CloneBlock(Topo.HeaderBB, FastHeaderBB);
  if (FastBodyBB) {
    CloneBlock(Topo.BodyBB, FastBodyBB);
  }

  VersionedSlowHeaders.insert(Topo.HeaderBB);
  return true;
}

bool runPartABoundsVersioning(
    MFunction &Func, bool EnableGuardedLoadHoist,
    llvm::SmallPtrSetImpl<const MBasicBlock *> &VersionedSlowHeaders) {
  if (Func.getNumBasicBlocks() < 2) {
    return false;
  }
  WasmMemInfo MemInfo;
  if (!findWasmLinearMemoryInfo(Func, MemInfo)) {
    return false;
  }
  if (!MemInfo.UseSoftMemCheck && !EnableGuardedLoadHoist) {
    return false;
  }
  const MBasicBlock *AllowedOOBBB =
      MemInfo.UseSoftMemCheck
          ? getExceptionSetBB(Func, ErrorCode::OutOfBoundsMemory)
          : nullptr;
  if (MemInfo.UseSoftMemCheck && !AllowedOOBBB) {
    return false;
  }
  const uint32_t OrigNumBBs = Func.getNumBasicBlocks();
  bool Changed = false;

  for (uint32_t BBIdx = 1; BBIdx < OrigNumBBs; ++BBIdx) {
    MBasicBlock *HeaderBB = Func.getBasicBlock(BBIdx);
    PartALoopTopology Topo;
    if (!matchPartALoopTopology(Func, HeaderBB, AllowedOOBBB, Topo)) {
      continue;
    }
    llvm::SmallVector<MBasicBlock *, 4> ExternalPreds;
    if (!collectPartAExternalPreds(Topo, ExternalPreds)) {
      continue;
    }
    PartALoopAnalysis LA;
    if (!analyzePartALoop(Func, Topo, MemInfo, LA)) {
      continue;
    }
    PartACountedExit CE;
    const bool IsPostTest = (Topo.Shape == PartALoopShape::PostTest1);
    if (!matchPartACountedExit(Topo.HCond, Topo.HContinueOnTrue, IsPostTest, LA,
                               CE)) {
      continue;
    }
    if (tryVersionLoop(Func, MemInfo, Topo, LA, CE, ExternalPreds,
                       EnableGuardedLoadHoist, VersionedSlowHeaders)) {
      Changed = true;
    }
  }

  return Changed;
}

// ============================================================================
// Part B: Deterministic Trap-Safe dMIR Scalar LICM
// ============================================================================

struct LICMExprKey {
  uint16_t Kind = 0;
  uint16_t Opcode = 0;
  uint32_t Aux = 0;
  uint32_t TypeKind = 0;
  uint64_t ConstOrVar = 0;
  uint32_t Ops[3] = {0, 0, 0};

  bool operator==(const LICMExprKey &O) const {
    return Kind == O.Kind && Opcode == O.Opcode && Aux == O.Aux &&
           TypeKind == O.TypeKind && ConstOrVar == O.ConstOrVar &&
           Ops[0] == O.Ops[0] && Ops[1] == O.Ops[1] && Ops[2] == O.Ops[2];
  }
};

struct LICMExprKeyInfo {
  static inline LICMExprKey getEmptyKey() {
    return LICMExprKey{0xFFFFu, 0xFFFFu, 0, 0, 0, {0, 0, 0}};
  }
  static inline LICMExprKey getTombstoneKey() {
    return LICMExprKey{0xFFFEu, 0xFFFFu, 0, 0, 0, {0, 0, 0}};
  }
  static unsigned getHashValue(const LICMExprKey &K) {
    return static_cast<unsigned>(
        llvm::hash_combine(K.Kind, K.Opcode, K.Aux, K.TypeKind, K.ConstOrVar,
                           K.Ops[0], K.Ops[1], K.Ops[2]));
  }
  static bool isEqual(const LICMExprKey &A, const LICMExprKey &B) {
    return A == B;
  }
};

bool isPureNontrappingLICMNode(const MInstruction *Inst,
                               bool BlockHasCarryChain) {
  if (!Inst) {
    return false;
  }
  switch (Inst->getKind()) {
  case MInstruction::CONSTANT:
  case MInstruction::DREAD:
  case MInstruction::CMP:
  case MInstruction::SELECT:
    return true;
  case MInstruction::UNARY:
    return true;
  case MInstruction::BINARY: {
    const Opcode Opc = Inst->getOpcode();
    if (Opc == OP_sdiv || Opc == OP_udiv || Opc == OP_srem || Opc == OP_urem) {
      return false;
    }
    if (Opc >= OP_OVERFLOW_BIN_EXPR_START && Opc <= OP_OVERFLOW_BIN_EXPR_END) {
      return false;
    }
    if (BlockHasCarryChain && (Opc == OP_add || Opc == OP_sub)) {
      return false;
    }
    return true;
  }
  case MInstruction::CONVERSION: {
    const Opcode Opc = Inst->getOpcode();
    return Opc != OP_wasm_fptosi && Opc != OP_wasm_fptoui &&
           Opc != OP_inttoptr && Opc != OP_ptrtoint;
  }
  default:
    return false;
  }
}

bool exprContainsCarryOp(const MInstruction *Inst) {
  if (!Inst) {
    return false;
  }
  if (Inst->getKind() == MInstruction::ADC ||
      Inst->getKind() == MInstruction::SBB) {
    return true;
  }
  bool Found = false;
  forEachChildExpr(Inst, [&](const MInstruction *Child) {
    if (!Found && exprContainsCarryOp(Child)) {
      Found = true;
    }
  });
  return Found;
}

void collectPhiPinnedExprs(const MInstruction *Inst,
                           llvm::SmallPtrSetImpl<const MInstruction *> &Out) {
  if (!Inst || Inst->getKind() == MInstruction::CONSTANT ||
      Inst->getKind() == MInstruction::DREAD ||
      Inst->getKind() == MInstruction::PHI) {
    return;
  }
  if (!Out.insert(Inst).second) {
    return;
  }
  forEachChildExpr(Inst, [&](const MInstruction *Child) {
    collectPhiPinnedExprs(Child, Out);
  });
}

void collectReadVarsInExpr(const MInstruction *Inst, llvm::BitVector &Reads) {
  if (!Inst || Inst->getKind() == MInstruction::PHI) {
    return;
  }
  if (const auto *Dr = llvm::dyn_cast<DreadInstruction>(Inst)) {
    Reads.set(Dr->getVarIdx());
    return;
  }
  forEachChildExpr(Inst, [&](const MInstruction *Child) {
    collectReadVarsInExpr(Child, Reads);
  });
}

bool runScalarLICM(
    MFunction &F,
    const llvm::SmallPtrSetImpl<const MBasicBlock *> &VersionedSlowHeaders) {
  const uint32_t InitNumBBs = F.getNumBasicBlocks();
  if (InitNumBBs < 2) {
    return false;
  }

  bool HasPotentialLoopHeader = false;
  for (uint32_t I = 1; I < InitNumBBs; ++I) {
    const MBasicBlock *BB = F.getBasicBlock(I);
    auto Preds = BB->predecessors();
    if (std::distance(Preds.begin(), Preds.end()) >= 2) {
      HasPotentialLoopHeader = true;
      break;
    }
  }
  if (!HasPotentialLoopHeader) {
    return false;
  }

  uint32_t ProtectedVar = kNoVar;
#ifdef ZEN_ENABLE_EVM_GAS_REGISTER
  ProtectedVar = F.getGasRegisterVarIdx();
#endif

  const MBasicBlock *GasExceedBB =
      getExceptionSetBB(F, ErrorCode::GasLimitExceeded);

  // Compute RPO directly from BB->successors().
  llvm::SmallVector<MBasicBlock *, 32> RPOBlocks;
  llvm::SmallVector<int32_t, 32> RPOIdxByBB(InitNumBBs, -1);
  {
    MBasicBlock *EntryBB = F.getEntryBasicBlock();
    llvm::SmallVector<uint8_t, 32> Visited(InitNumBBs, 0);
    llvm::SmallVector<MBasicBlock *, 32> PostOrder;
    struct Frame {
      MBasicBlock *BB;
      MBasicBlock::SuccIterator Cur;
      MBasicBlock::SuccIterator End;
    };
    llvm::SmallVector<Frame, 32> Stack;
    Visited[EntryBB->getIdx()] = 1;
    Stack.push_back(
        {EntryBB, EntryBB->successors().begin(), EntryBB->successors().end()});
    while (!Stack.empty()) {
      auto &Top = Stack.back();
      if (Top.Cur != Top.End) {
        MBasicBlock *Succ = *Top.Cur++;
        if (Succ && Succ->getIdx() < InitNumBBs && !Visited[Succ->getIdx()]) {
          Visited[Succ->getIdx()] = 1;
          Stack.push_back(
              {Succ, Succ->successors().begin(), Succ->successors().end()});
        }
      } else {
        PostOrder.push_back(Top.BB);
        Stack.pop_back();
      }
    }
    RPOBlocks.reserve(PostOrder.size());
    for (size_t I = PostOrder.size(); I > 0; --I) {
      MBasicBlock *BB = PostOrder[I - 1];
      RPOIdxByBB[BB->getIdx()] = static_cast<int32_t>(RPOBlocks.size());
      RPOBlocks.push_back(BB);
    }
  }

  const uint32_t NumReach = static_cast<uint32_t>(RPOBlocks.size());
  if (NumReach < 2) {
    return false;
  }

  llvm::SmallVector<llvm::SmallVector<uint32_t, 4>, 32> TrueSuccs(NumReach);
  llvm::SmallVector<llvm::SmallVector<uint32_t, 4>, 32> TruePreds(NumReach);
  llvm::BitVector GasChecks(GasExceedBB ? NumReach : 0);
  bool HasAnyBackedgeCand = false;
  for (uint32_t R = 0; R < NumReach; ++R) {
    for (MBasicBlock *S : RPOBlocks[R]->successors()) {
      if (GasExceedBB && S == GasExceedBB) {
        GasChecks.set(R);
      }
      if (S && S->getIdx() < InitNumBBs) {
        int32_t SR = RPOIdxByBB[S->getIdx()];
        if (SR >= 0) {
          uint32_t USR = static_cast<uint32_t>(SR);
          if (std::find(TrueSuccs[R].begin(), TrueSuccs[R].end(), USR) ==
              TrueSuccs[R].end()) {
            TrueSuccs[R].push_back(USR);
            TruePreds[USR].push_back(R);
            if (USR != 0 && USR <= R) {
              HasAnyBackedgeCand = true;
            }
          }
        }
      }
    }
  }
  if (!HasAnyBackedgeCand) {
    return false;
  }

  llvm::SmallVector<int32_t, 32> IDom(NumReach, -1);
  IDom[0] = 0;
  {
    auto Intersect = [&](int32_t B1, int32_t B2) {
      while (B1 != B2) {
        while (B1 > B2) {
          B1 = IDom[B1];
        }
        while (B2 > B1) {
          B2 = IDom[B2];
        }
      }
      return B1;
    };
    bool ChangedDom = true;
    while (ChangedDom) {
      ChangedDom = false;
      for (uint32_t B = 1; B < NumReach; ++B) {
        int32_t NewIDom = -1;
        for (uint32_t P : TruePreds[B]) {
          if (IDom[P] < 0) {
            continue;
          }
          NewIDom = (NewIDom < 0) ? static_cast<int32_t>(P)
                                  : Intersect(static_cast<int32_t>(P), NewIDom);
        }
        if (NewIDom >= 0 && IDom[B] != NewIDom) {
          IDom[B] = NewIDom;
          ChangedDom = true;
        }
      }
    }
  }

  auto dominatesRPO = [&](uint32_t A, uint32_t B) -> bool {
    int32_t Cur = static_cast<int32_t>(B);
    while (Cur >= 0 && static_cast<uint32_t>(Cur) > A) {
      if (Cur == IDom[Cur]) {
        break;
      }
      Cur = IDom[Cur];
    }
    return Cur == static_cast<int32_t>(A);
  };

  // Collect Phi-pinned expressions only when blocks actually have Phis.
  llvm::SmallPtrSet<const MInstruction *, 16> PinnedPhiExprs;
  for (MBasicBlock *BB : RPOBlocks) {
    if (BB->phis().empty()) {
      continue;
    }
    for (MInstruction *PStmt : BB->phis()) {
      if (const auto *Phi = llvm::dyn_cast<PhiInstruction>(PStmt)) {
        for (size_t J = 0; J < Phi->getNumIncoming(); ++J) {
          collectPhiPinnedExprs(Phi->getIncomingValue(J), PinnedPhiExprs);
        }
      }
    }
  }

  // Discover natural loops grouped by header RPO.
  struct NaturalLoop {
    uint32_t HeaderRPO = 0;
    llvm::SmallVector<uint32_t, 4> Latches;
    llvm::SmallVector<MBasicBlock *, 8> Blocks;
    llvm::SmallVector<uint32_t, 8> BlockRPOs;
  };
  llvm::DenseMap<uint32_t, uint32_t> HeaderToLoopIdx;
  llvm::SmallVector<NaturalLoop, 8> Loops;

  for (uint32_t R = 0; R < NumReach; ++R) {
    for (uint32_t SR : TrueSuccs[R]) {
      if (SR != 0 && dominatesRPO(SR, R)) {
        auto [It, Inserted] = HeaderToLoopIdx.try_emplace(SR, Loops.size());
        if (Inserted) {
          NaturalLoop NL;
          NL.HeaderRPO = SR;
          Loops.push_back(std::move(NL));
        }
        Loops[It->second].Latches.push_back(R);
      }
    }
  }

  if (Loops.empty()) {
    return false;
  }

  // Match x86 CgIR LICM: a gas edge anywhere in an enclosing loop
  // protects its nested loops, even if the outer loop exceeds LICM limits.
  llvm::BitVector MeteredBlocks(GasChecks.size());
  for (NaturalLoop &NL : Loops) {
    llvm::BitVector InLoop(NumReach, false);
    InLoop.set(NL.HeaderRPO);
    llvm::SmallVector<uint32_t, 8> Work;
    for (uint32_t L : NL.Latches) {
      if (!InLoop[L]) {
        InLoop.set(L);
        Work.push_back(L);
      }
    }
    while (!Work.empty()) {
      uint32_t Cur = Work.pop_back_val();
      for (uint32_t P : TruePreds[Cur]) {
        if (!InLoop[P]) {
          InLoop.set(P);
          Work.push_back(P);
        }
      }
    }
    if (GasExceedBB && InLoop.anyCommon(GasChecks)) {
      MeteredBlocks |= InLoop;
    }
    for (uint32_t R = 0; R < NumReach; ++R) {
      if (InLoop[R]) {
        NL.BlockRPOs.push_back(R);
        NL.Blocks.push_back(RPOBlocks[R]);
      }
    }
  }

  // Sort innermost loops first (smallest block count, then HeaderRPO).
  llvm::SmallVector<uint32_t, 8> LoopOrder(Loops.size());
  for (uint32_t I = 0; I < Loops.size(); ++I) {
    LoopOrder[I] = I;
  }
  std::sort(LoopOrder.begin(), LoopOrder.end(), [&](uint32_t A, uint32_t B) {
    if (Loops[A].Blocks.size() != Loops[B].Blocks.size()) {
      return Loops[A].Blocks.size() < Loops[B].Blocks.size();
    }
    return Loops[A].HeaderRPO < Loops[B].HeaderRPO;
  });

  bool AnyChanged = false;
  CompileContext &Ctx = F.getContext();

  // Map newly created inner preheader blocks to the RPO index of the loop
  // header they directly precede, so enclosing outer loops know their
  // dominance relation.
  llvm::DenseMap<const MBasicBlock *, uint32_t> CreatedPreheaderHeaderRPO;

  for (uint32_t LIdx : LoopOrder) {
    NaturalLoop &NL = Loops[LIdx];
    MBasicBlock *HeaderBB = RPOBlocks[NL.HeaderRPO];
    if ((GasExceedBB && MeteredBlocks[NL.HeaderRPO]) ||
        VersionedSlowHeaders.contains(HeaderBB) ||
        isExceptionBlock(F, HeaderBB)) {
      continue;
    }
    if (NL.Blocks.size() > kMaxLICMLoopBlocks) {
      continue;
    }

    size_t TotalStmts = 0;
    bool HasDisallowedEffect = false;
    llvm::SmallVector<uint8_t, 16> BlockCarry(NL.Blocks.size(), 0);
    for (size_t BI = 0; BI < NL.Blocks.size(); ++BI) {
      const MBasicBlock *BB = NL.Blocks[BI];
      if (isExceptionBlock(F, BB)) {
        HasDisallowedEffect = true;
        break;
      }
      TotalStmts += BB->getNumStatements();
      if (TotalStmts > kMaxLICMLoopStmts) {
        HasDisallowedEffect = true;
        break;
      }
      for (const MInstruction *Stmt : *BB) {
        const auto K = Stmt->getKind();
        if (K == MInstruction::CALL) {
          HasDisallowedEffect = true;
          break;
        }
        if (K == MInstruction::DASSIGN) {
          const MInstruction *RHS = Stmt->getOperand<0>();
          if (RHS->getKind() == MInstruction::CALL) {
            HasDisallowedEffect = true;
            break;
          }
          if (RHS->getKind() == MInstruction::ADC ||
              RHS->getKind() == MInstruction::SBB || exprContainsCarryOp(RHS)) {
            BlockCarry[BI] = 1;
          }
          continue;
        }
        if (Stmt->getOpcode() == OP_wasm_check_stack_boundary ||
            Stmt->getOpcode() == OP_wasm_visit_stack_guard) {
          HasDisallowedEffect = true;
          break;
        }
      }
      if (HasDisallowedEffect) {
        break;
      }
    }
    if (HasDisallowedEffect) {
      continue;
    }

    // Collect outside predecessors of HeaderBB.
    llvm::SmallVector<MBasicBlock *, 4> OutsidePreds;
    bool HasSwitchFromPred = false;
    for (MBasicBlock *Pred : HeaderBB->predecessors()) {
      if (std::find(NL.Blocks.begin(), NL.Blocks.end(), Pred) !=
          NL.Blocks.end()) {
        continue;
      }
      if (std::find(OutsidePreds.begin(), OutsidePreds.end(), Pred) !=
          OutsidePreds.end()) {
        continue;
      }
      for (const MInstruction *Stmt : *Pred) {
        if (const auto *Sw = llvm::dyn_cast<SwitchInstruction>(Stmt)) {
          if (Sw->getDefaultBlock() == HeaderBB) {
            HasSwitchFromPred = true;
          }
          for (uint32_t K = 0; K < Sw->getNumCases(); ++K) {
            if (Sw->getCaseBlock(K) == HeaderBB) {
              HasSwitchFromPred = true;
            }
          }
        }
      }
      OutsidePreds.push_back(Pred);
    }
    if (OutsidePreds.empty() || HasSwitchFromPred) {
      continue;
    }
    if (!HeaderBB->phis().empty() && OutsidePreds.size() > 1) {
      continue;
    }
    // Check if an existing single outside predecessor can serve directly as
    // preheader without creating a new block.
    MBasicBlock *ExistingPreheader = nullptr;
    if (OutsidePreds.size() == 1) {
      MBasicBlock *Pred = OutsidePreds[0];
      if (!isExceptionBlock(F, Pred) && !Pred->empty()) {
        const MInstruction *Last = Pred->begin()[Pred->getNumStatements() - 1];
        if (const auto *Br = llvm::dyn_cast<BrInstruction>(Last);
            Br && Br->getTargetBlock() == HeaderBB &&
            std::distance(Pred->successors().begin(),
                          Pred->successors().end()) == 1) {
          bool PredHasMidBranch = false;
          for (size_t I = 0; I + 1 < Pred->getNumStatements(); ++I) {
            const auto K = Pred->begin()[I]->getKind();
            if (K == MInstruction::BR || K == MInstruction::BR_IF ||
                K == MInstruction::SWITCH || K == MInstruction::RETURN) {
              PredHasMidBranch = true;
              break;
            }
          }
          if (!PredHasMidBranch) {
            ExistingPreheader = Pred;
          }
        }
      }
    }
    if (!ExistingPreheader && !HeaderBB->phis().empty()) {
      continue;
    }

    // Gather modified variables, write counts, and read-before-write info.
    const uint32_t NumVars = F.getNumVariables();
    llvm::BitVector ModVars(NumVars, false);
    llvm::SmallVector<uint32_t, 64> WriteCount(NumVars, 0);
    llvm::SmallVector<MBasicBlock *, 64> SingleDefBB(NumVars, nullptr);
    llvm::BitVector ReadBeforeWrite(NumVars, false);
    llvm::BitVector WrittenSoFar(NumVars, false);
    llvm::BitVector ReadVars(NumVars, false);

    for (const MBasicBlock *BB : NL.Blocks) {
      for (const MInstruction *Stmt : *BB) {
        if (const auto *DA = llvm::dyn_cast<DassignInstruction>(Stmt)) {
          ReadVars.reset();
          collectReadVarsInExpr(DA->getOperand<0>(), ReadVars);
          for (int V = ReadVars.find_first(); V >= 0;
               V = ReadVars.find_next(V)) {
            if (!WrittenSoFar[static_cast<uint32_t>(V)]) {
              ReadBeforeWrite.set(static_cast<uint32_t>(V));
            }
          }
          const uint32_t Dst = DA->getVarIdx();
          ModVars.set(Dst);
          ++WriteCount[Dst];
          SingleDefBB[Dst] = const_cast<MBasicBlock *>(BB);
          WrittenSoFar.set(Dst);
        } else {
          ReadVars.reset();
          collectReadVarsInExpr(Stmt, ReadVars);
          for (int V = ReadVars.find_first(); V >= 0;
               V = ReadVars.find_next(V)) {
            if (!WrittenSoFar[static_cast<uint32_t>(V)]) {
              ReadBeforeWrite.set(static_cast<uint32_t>(V));
            }
          }
        }
      }
    }

    // Only hoist from blocks guaranteed to execute on every loop iteration
    // (dominate all latches of the loop).
    llvm::SmallVector<uint8_t, 16> BlockSafeToHoist(NL.Blocks.size(), 0);
    for (size_t BI = 0; BI < NL.Blocks.size(); ++BI) {
      uint32_t R = 0;
      if (BI < NL.BlockRPOs.size()) {
        R = NL.BlockRPOs[BI];
      } else {
        auto PIt = CreatedPreheaderHeaderRPO.find(NL.Blocks[BI]);
        if (PIt == CreatedPreheaderHeaderRPO.end()) {
          continue;
        }
        R = PIt->second;
      }
      bool DomAll = true;
      for (uint32_t LatchR : NL.Latches) {
        if (!dominatesRPO(R, LatchR)) {
          DomAll = false;
          break;
        }
      }
      BlockSafeToHoist[BI] = DomAll ? 1 : 0;
    }

    // Track single-def loop-invariant variables whose defining RHS was hoisted
    // into a preheader temp so subsequent statements in the loop can also
    // hoist expressions using them!
    llvm::DenseMap<uint32_t, uint32_t> VarToHoistVar;
    llvm::DenseMap<const MInstruction *, uint32_t> SubtreeHoistMemo;

    auto resolveVar = [&](uint32_t V) -> uint32_t {
      auto It = VarToHoistVar.find(V);
      return (It != VarToHoistVar.end()) ? It->second : V;
    };

    auto isExprLoopInvariant = [&](auto &&Self, const MInstruction *Inst,
                                   bool BlockCarry,
                                   bool &HasNonTrivial) -> bool {
      if (!Inst || PinnedPhiExprs.contains(Inst)) {
        return false;
      }
      if (!isPureNontrappingLICMNode(Inst, BlockCarry)) {
        return false;
      }
      switch (Inst->getKind()) {
      case MInstruction::CONSTANT:
        return true;
      case MInstruction::DREAD: {
        uint32_t V = llvm::cast<DreadInstruction>(Inst)->getVarIdx();
        if (V == ProtectedVar) {
          return false;
        }
        if (V < ModVars.size() && ModVars[V]) {
          return VarToHoistVar.count(V) != 0;
        }
        return true;
      }
      default:
        HasNonTrivial = true;
        for (OperandNum I = 0, E = Inst->getNumOperands(); I != E; ++I) {
          if (!Self(Self, Inst->getOperand(I), BlockCarry, HasNonTrivial)) {
            return false;
          }
        }
        return true;
      }
    };

    struct DeferredAssign {
      uint32_t HoistVar;
      MType *Ty;
      MInstruction *OrigExpr;
      llvm::SmallVector<std::pair<uint32_t, uint32_t>, 4> VarSnapshot;
    };
    llvm::SmallVector<DeferredAssign, 16> DeferredHoists;
    uint32_t NextHoistCount = 0;

    // Exact collision-free expression interning for deduplicating hoisted
    // expressions within this loop.
    llvm::DenseMap<LICMExprKey, uint32_t, LICMExprKeyInfo> InternTable;
    uint32_t NextInternID = 1;

    auto internExpr = [&](auto &&Self, const MInstruction *Inst) -> uint32_t {
      LICMExprKey K;
      K.Kind = static_cast<uint16_t>(Inst->getKind());
      K.Opcode = static_cast<uint16_t>(Inst->getOpcode());
      K.TypeKind = static_cast<uint32_t>(Inst->getType()->getKind());
      if (const auto *Dr = llvm::dyn_cast<DreadInstruction>(Inst)) {
        K.ConstOrVar = resolveVar(Dr->getVarIdx());
      } else if (const auto *CI = llvm::dyn_cast<ConstantInstruction>(Inst)) {
        if (const auto *IntC =
                llvm::dyn_cast<MConstantInt>(&CI->getConstant())) {
          K.ConstOrVar = IntC->getValue().getZExtValue();
        } else if (const auto *FltC =
                       llvm::dyn_cast<MConstantFloat>(&CI->getConstant())) {
          K.ConstOrVar = FltC->getValue().bitcastToAPInt().getZExtValue();
        } else {
          return 0;
        }
      } else {
        if (const auto *Cmp = llvm::dyn_cast<CmpInstruction>(Inst)) {
          K.Aux = static_cast<uint32_t>(Cmp->getPredicate());
        } else if (Inst->getKind() == MInstruction::CONVERSION) {
          K.Aux = static_cast<uint32_t>(
              Inst->getOperand<0>()->getType()->getKind());
        }
        if (Inst->getNumOperands() > 3) {
          return 0;
        }
        for (OperandNum I = 0, E = Inst->getNumOperands(); I != E; ++I) {
          uint32_t SubID = Self(Self, Inst->getOperand(I));
          if (SubID == 0) {
            return 0;
          }
          K.Ops[I] = SubID;
        }
        if (Inst->getKind() == MInstruction::BINARY &&
            Inst->getType()->isInteger() && Inst->isCommutative() &&
            K.Ops[0] > K.Ops[1]) {
          std::swap(K.Ops[0], K.Ops[1]);
        }
      }
      auto [It, Inserted] = InternTable.try_emplace(K, NextInternID);
      if (Inserted) {
        ++NextInternID;
      }
      return It->second;
    };

    llvm::DenseMap<uint32_t, uint32_t> InternIDToHoistVar;
    llvm::DenseMap<const MInstruction *, MInstruction *> ReplacedLoadMemo;

    auto hoistExprToVar = [&](const MInstruction *Expr) -> uint32_t {
      if (auto MIt = SubtreeHoistMemo.find(Expr);
          MIt != SubtreeHoistMemo.end()) {
        return MIt->second;
      }
      uint32_t ID = internExpr(internExpr, Expr);
      if (ID != 0) {
        if (auto IIt = InternIDToHoistVar.find(ID);
            IIt != InternIDToHoistVar.end()) {
          SubtreeHoistMemo[Expr] = IIt->second;
          return IIt->second;
        }
      }
      if (NextHoistCount >= kMaxLICMHoistsPerLoop) {
        return kNoVar;
      }
      uint32_t HV = F.createVariable(Expr->getType())->getVarIdx();
      ++NextHoistCount;
      DeferredAssign DA;
      DA.HoistVar = HV;
      DA.Ty = Expr->getType();
      DA.OrigExpr = const_cast<MInstruction *>(Expr);
      llvm::SmallVector<uint32_t, 4> UsedVars;
      auto CollectUsed = [&](auto &&Self, const MInstruction *E) -> void {
        if (!E) {
          return;
        }
        if (const auto *Dr = llvm::dyn_cast<DreadInstruction>(E)) {
          uint32_t V = Dr->getVarIdx();
          if (VarToHoistVar.count(V)) {
            UsedVars.push_back(V);
          }
          return;
        }
        for (OperandNum I = 0, N = E->getNumOperands(); I != N; ++I) {
          Self(Self, E->getOperand(I));
        }
      };
      CollectUsed(CollectUsed, Expr);
      for (uint32_t V : UsedVars) {
        DA.VarSnapshot.push_back({V, VarToHoistVar[V]});
      }
      DeferredHoists.push_back(std::move(DA));
      if (ID != 0) {
        InternIDToHoistVar[ID] = HV;
      }
      SubtreeHoistMemo[Expr] = HV;
      return HV;
    };

    auto rewriteExprLICM = [&](auto &&Self, MBasicBlock &BB, MInstruction *Inst,
                               bool BlockCarry,
                               bool SkipRootHoist) -> MInstruction * {
      if (!Inst) {
        return nullptr;
      }
      if (!SkipRootHoist) {
        bool HasNonTrivial = false;
        if (isExprLoopInvariant(isExprLoopInvariant, Inst, BlockCarry,
                                HasNonTrivial) &&
            HasNonTrivial) {
          uint32_t HV = hoistExprToVar(Inst);
          if (HV != kNoVar) {
            return F.createInstruction<DreadInstruction>(false, BB,
                                                         Inst->getType(), HV);
          }
        }
      }
      if (auto *Ld = llvm::dyn_cast<LoadInstruction>(Inst)) {
        if (Ld->getIndex()) {
          MInstruction *OldIdx = const_cast<MInstruction *>(Ld->getIndex());
          MInstruction *NewIdx = Self(Self, BB, OldIdx, BlockCarry, false);
          if (NewIdx != OldIdx) {
            if (auto RIt = ReplacedLoadMemo.find(Ld);
                RIt != ReplacedLoadMemo.end()) {
              return RIt->second;
            }
            auto *NewLd = F.createInstruction<LoadInstruction>(
                false, BB, Ld->getDestType(), Ld->getSrcType(),
                const_cast<MInstruction *>(Ld->getBase()), Ld->getScale(),
                NewIdx, Ld->getOffset(), Ld->getSext());
            ReplacedLoadMemo[Ld] = NewLd;
            return NewLd;
          }
        }
        return Inst;
      }
      if (Inst->getKind() == MInstruction::CONSTANT ||
          Inst->getKind() == MInstruction::DREAD ||
          Inst->getKind() == MInstruction::PHI) {
        return Inst;
      }
      for (OperandNum I = 0, E = Inst->getNumOperands(); I != E; ++I) {
        MInstruction *Op = Inst->getOperand(I);
        if (!Op) {
          continue;
        }
        MInstruction *NewOp = Self(Self, BB, Op, BlockCarry, false);
        if (NewOp != Op) {
          Inst->setOperand(I, NewOp);
        }
      }
      return Inst;
    };

    for (size_t BI = 0; BI < NL.Blocks.size(); ++BI) {
      if (!BlockSafeToHoist[BI]) {
        continue;
      }
      MBasicBlock &BB = *NL.Blocks[BI];
      const bool HasCarry = (BlockCarry[BI] != 0);
      for (size_t SI = 0; SI < BB.getNumStatements(); ++SI) {
        MInstruction *Stmt = BB.begin()[SI];
        if (Stmt->getKind() == MInstruction::PHI) {
          continue;
        }
        if (auto *DA = llvm::dyn_cast<DassignInstruction>(Stmt)) {
          const uint32_t DstVar = DA->getVarIdx();
          if (DstVar == ProtectedVar) {
            continue;
          }
          MInstruction *OldRHS = DA->getOperand<0>();
          MInstruction *NewRHS =
              rewriteExprLICM(rewriteExprLICM, BB, OldRHS, HasCarry, false);
          if (NewRHS != OldRHS) {
            DA->setOperand<0>(NewRHS);
          }
          if (auto *NewDr = llvm::dyn_cast<DreadInstruction>(NewRHS);
              NewDr && WriteCount[DstVar] == 1 && !ReadBeforeWrite[DstVar] &&
              SingleDefBB[DstVar] == &BB && NewDr->getVarIdx() != DstVar &&
              (&BB == HeaderBB ||
               (NL.Blocks.size() == 2 && &BB == NL.Blocks[1]))) {
            const uint32_t SrcVar = NewDr->getVarIdx();
            const bool SrcInvariant =
                SrcVar != ProtectedVar &&
                (SrcVar >= ModVars.size() || !ModVars[SrcVar] ||
                 VarToHoistVar.count(SrcVar) != 0);
            if (SrcInvariant) {
              VarToHoistVar[DstVar] = resolveVar(SrcVar);
            }
          }
        } else if (auto *St = llvm::dyn_cast<StoreInstruction>(Stmt)) {
          MInstruction *OldVal = St->getOperand<0>();
          MInstruction *NewVal =
              rewriteExprLICM(rewriteExprLICM, BB, OldVal, HasCarry, false);
          if (NewVal != OldVal) {
            St->setOperand<0>(NewVal);
          }
          if (St->getIndex()) {
            MInstruction *OldIdx = const_cast<MInstruction *>(St->getIndex());
            MInstruction *NewIdx =
                rewriteExprLICM(rewriteExprLICM, BB, OldIdx, HasCarry, false);
            if (NewIdx != OldIdx) {
              auto *NewSt = F.createInstruction<StoreInstruction>(
                  false, BB, St->getType(), St->getOperand<0>(),
                  St->getOperand<1>(), St->getScale(), NewIdx, St->getOffset());
              BB.replaceStatement(St, NewSt);
            }
          }
        } else if (auto *BrIf = llvm::dyn_cast<BrIfInstruction>(Stmt)) {
          MInstruction *OldCond = BrIf->getOperand<0>();
          const bool SkipRoot = llvm::isa<CmpInstruction>(OldCond);
          MInstruction *NewCond =
              rewriteExprLICM(rewriteExprLICM, BB, OldCond, HasCarry, SkipRoot);
          if (NewCond != OldCond) {
            BrIf->setOperand<0>(NewCond);
          }
        } else if (auto *Chk =
                       llvm::dyn_cast<WasmCheckMemoryAccessInstruction>(Stmt)) {
          if (Chk->getBase()) {
            MInstruction *OldBase = const_cast<MInstruction *>(Chk->getBase());
            MInstruction *NewBase =
                rewriteExprLICM(rewriteExprLICM, BB, OldBase, HasCarry, false);
            if (NewBase != OldBase) {
              auto *NewChk =
                  F.createInstruction<WasmCheckMemoryAccessInstruction>(
                      false, BB, Ctx, NewBase, Chk->getOffset(), Chk->getSize(),
                      const_cast<MInstruction *>(Chk->getBoundary()));
              BB.replaceStatement(Chk, NewChk);
            }
          }
        }
      }
    }

    if (DeferredHoists.empty()) {
      continue;
    }

    AnyChanged = true;
    MBasicBlock *PreheaderBB = ExistingPreheader;
    if (!PreheaderBB) {
      PreheaderBB = F.createBasicBlock();
      F.appendBlock(PreheaderBB);
      CreatedPreheaderHeaderRPO[PreheaderBB] = NL.HeaderRPO;
      for (MBasicBlock *Pred : OutsidePreds) {
        for (size_t I = 0; I < Pred->getNumStatements(); ++I) {
          MInstruction *Stmt = Pred->begin()[I];
          if (auto *Br = llvm::dyn_cast<BrInstruction>(Stmt)) {
            if (Br->getTargetBlock() == HeaderBB) {
              Pred->replaceStatement(Br, F.createInstruction<BrInstruction>(
                                             false, *Pred, Ctx, PreheaderBB));
            }
          } else if (auto *BrIf = llvm::dyn_cast<BrIfInstruction>(Stmt)) {
            MBasicBlock *T = BrIf->getTrueBlock();
            MBasicBlock *Fl =
                BrIf->hasFalseBlock() ? BrIf->getFalseBlock() : nullptr;
            if (T == HeaderBB || Fl == HeaderBB) {
              Pred->replaceStatement(
                  BrIf, F.createInstruction<BrIfInstruction>(
                            false, *Pred, Ctx, BrIf->getOperand<0>(),
                            T == HeaderBB ? PreheaderBB : T,
                            Fl == HeaderBB ? PreheaderBB : Fl));
            }
          }
        }
        while (std::find(Pred->successors().begin(), Pred->successors().end(),
                         HeaderBB) != Pred->successors().end()) {
          Pred->replaceSuccessor(HeaderBB, PreheaderBB);
        }
      }
      F.createInstruction<BrInstruction>(true, *PreheaderBB, Ctx, HeaderBB);
      PreheaderBB->addSuccessor(HeaderBB);

      // If this loop is nested inside an outer loop, attach PreheaderBB to
      // enclosing loops that contain HeaderBB and all OutsidePreds so outer
      // LICM can hoist further.
      for (uint32_t OuterIdx : LoopOrder) {
        if (OuterIdx == LIdx) {
          continue;
        }
        NaturalLoop &Outer = Loops[OuterIdx];
        if (Outer.Blocks.size() <= NL.Blocks.size()) {
          continue;
        }
        if (std::find(Outer.Blocks.begin(), Outer.Blocks.end(), HeaderBB) ==
            Outer.Blocks.end()) {
          continue;
        }
        bool AllPredsInOuter = true;
        for (MBasicBlock *Pred : OutsidePreds) {
          if (std::find(Outer.Blocks.begin(), Outer.Blocks.end(), Pred) ==
              Outer.Blocks.end()) {
            AllPredsInOuter = false;
            break;
          }
        }
        if (AllPredsInOuter) {
          Outer.Blocks.push_back(PreheaderBB);
        }
      }
    }

    // Clone deferred expressions into PreheaderBB right before its final Br.
    size_t InsertPos = PreheaderBB->getNumStatements();
    if (InsertPos > 0 &&
        llvm::isa<BrInstruction>(PreheaderBB->begin()[InsertPos - 1])) {
      --InsertPos;
    }
    for (const DeferredAssign &DA : DeferredHoists) {
      llvm::DenseMap<const MInstruction *, MInstruction *> CloneMemo;
      auto lookupSnap = [&](uint32_t V) -> uint32_t {
        for (auto [OrigV, HoistV] : DA.VarSnapshot) {
          if (OrigV == V) {
            return HoistV;
          }
        }
        return V;
      };
      auto cloneForPreheader = [&](auto &&Self,
                                   const MInstruction *Orig) -> MInstruction * {
        if (!Orig) {
          return nullptr;
        }
        if (auto It = CloneMemo.find(Orig); It != CloneMemo.end()) {
          return It->second;
        }
        MInstruction *Res = nullptr;
        switch (Orig->getKind()) {
        case MInstruction::CONSTANT: {
          const auto *C = llvm::cast<ConstantInstruction>(Orig);
          Res = F.createInstruction<ConstantInstruction>(
              false, *PreheaderBB, Orig->getType(),
              const_cast<MConstant &>(C->getConstant()));
          break;
        }
        case MInstruction::DREAD: {
          const auto *Dr = llvm::cast<DreadInstruction>(Orig);
          Res = F.createInstruction<DreadInstruction>(
              false, *PreheaderBB, Orig->getType(),
              lookupSnap(Dr->getVarIdx()));
          break;
        }
        case MInstruction::UNARY: {
          MInstruction *Op0 = Self(Self, Orig->getOperand<0>());
          if (Orig->getOpcode() == OP_not) {
            Res = F.createInstruction<NotInstruction>(false, *PreheaderBB,
                                                      Orig->getType(), Op0);
          } else {
            Res = F.createInstruction<UnaryInstruction>(
                false, *PreheaderBB, Orig->getOpcode(), Orig->getType(), Op0);
          }
          break;
        }
        case MInstruction::BINARY: {
          MInstruction *Op0 = Self(Self, Orig->getOperand<0>());
          MInstruction *Op1 = Self(Self, Orig->getOperand<1>());
          Res = F.createInstruction<BinaryInstruction>(
              false, *PreheaderBB, Orig->getOpcode(), Orig->getType(), Op0,
              Op1);
          break;
        }
        case MInstruction::CONVERSION: {
          MInstruction *Op0 = Self(Self, Orig->getOperand<0>());
          Res = F.createInstruction<ConversionInstruction>(
              false, *PreheaderBB, Orig->getOpcode(), Orig->getType(), Op0);
          break;
        }
        case MInstruction::CMP: {
          const auto *Cmp = llvm::cast<CmpInstruction>(Orig);
          MInstruction *Op0 = Self(Self, Orig->getOperand<0>());
          MInstruction *Op1 = Self(Self, Orig->getOperand<1>());
          Res = F.createInstruction<CmpInstruction>(false, *PreheaderBB,
                                                    Cmp->getPredicate(),
                                                    Orig->getType(), Op0, Op1);
          break;
        }
        case MInstruction::SELECT: {
          MInstruction *Op0 = Self(Self, Orig->getOperand<0>());
          MInstruction *Op1 = Self(Self, Orig->getOperand<1>());
          MInstruction *Op2 = Self(Self, Orig->getOperand<2>());
          Res = F.createInstruction<SelectInstruction>(
              false, *PreheaderBB, Orig->getType(), Op0, Op1, Op2);
          break;
        }
        default:
          ZEN_UNREACHABLE();
        }
        CloneMemo[Orig] = Res;
        return Res;
      };

      MInstruction *ClonedRHS =
          cloneForPreheader(cloneForPreheader, DA.OrigExpr);
      MInstruction *NewDA = F.createInstruction<DassignInstruction>(
          false, *PreheaderBB, &Ctx.VoidType, ClonedRHS, DA.HoistVar);
      PreheaderBB->addStatement(InsertPos++, NewDA);
    }
  }

  return AnyChanged;
}

} // namespace

bool MIRLoopOpt::runOnMFunction(MFunction &Func) {
  llvm::SmallPtrSet<const MBasicBlock *, 8> VersionedSlowHeaders;
  bool Changed = runPartABoundsVersioning(Func, EnableGuardedLoadHoist,
                                          VersionedSlowHeaders);
  Changed |= runScalarLICM(Func, VersionedSlowHeaders);
  return Changed;
}
