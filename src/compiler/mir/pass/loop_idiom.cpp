// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "compiler/mir/pass/loop_idiom.h"
#include "compiler/context.h"
#include "compiler/mir/basic_block.h"
#include "compiler/mir/constants.h"
#include "compiler/mir/instruction.h"
#include "compiler/mir/instructions.h"
#include "compiler/mir/opcode.h"
#include "compiler/mir/pointer.h"
#include "compiler/mir/variable.h"
#include "runtime/instance.h"
#include "llvm/ADT/BitVector.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Support/Casting.h"
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>

using namespace COMPILER;

namespace {

// Minimum total bytes / scan length before dispatching to bulk C/runtime
// helpers instead of falling through to the scalar loop. Keeps short loops
// (e.g. 1..15 byte tails) on the inline scalar path without call overhead.
constexpr uint32_t kMinCopyBytes = 16;
constexpr uint32_t kMinFillBytes = 16;
constexpr uint32_t kMinScanBytes = 16;

// Minimum number of loop iterations for wide/unrolled copy/fill loops.
constexpr uint32_t kMinBulkIters = 4;

// Cap loop block size to keep compile-time cost strictly O(1) per small loop.
constexpr size_t kMaxLoopStmts = 128;

// Invoke Fn on every child expression of Inst, including out-of-band fields
// (Load::Index, Store::Index, WasmCheckMemoryAccess::Base, ICall::CalleeAddr).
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

// Canonical affine expression over loop-entry i32 variables modulo 2^32:
//   Const + sum_i (Coeff_i * Var_i)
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

enum class SymKind : uint8_t {
  Unknown,
  Affine,
  InvariantVar, // Unmodified variable of any type (i32/i64/f32/f64)
  InvariantConst,
  LoadedVal, // Result of linear-memory load (index into Loads[])
  TruncOfLoad,
};

struct SymVal {
  SymKind Kind = SymKind::Unknown;
  AffineI32 Affine;
  uint32_t VarIdx = ~0u;
  uint32_t LoadIdx = ~0u;
  uint64_t ConstBits = 0;
  MType *Type = nullptr;

  static SymVal makeUnknown() { return SymVal{}; }

  static SymVal makeAffine(const AffineI32 &A, MType *Ty) {
    SymVal V;
    V.Kind = SymKind::Affine;
    V.Affine = A;
    V.Type = Ty;
    return V;
  }

  static SymVal makeInvariantVar(uint32_t Var, MType *Ty) {
    SymVal V;
    V.Kind = SymKind::InvariantVar;
    V.VarIdx = Var;
    V.Type = Ty;
    return V;
  }

  static SymVal makeInvariantConst(uint64_t Bits, MType *Ty) {
    SymVal V;
    V.Kind = SymKind::InvariantConst;
    V.ConstBits = Bits;
    V.Type = Ty;
    return V;
  }

  static SymVal makeLoadedVal(uint32_t Idx, MType *Ty) {
    SymVal V;
    V.Kind = SymKind::LoadedVal;
    V.LoadIdx = Idx;
    V.Type = Ty;
    return V;
  }

  static SymVal makeTruncOfLoad(uint32_t Idx, MType *Ty) {
    SymVal V;
    V.Kind = SymKind::TruncOfLoad;
    V.LoadIdx = Idx;
    V.Type = Ty;
    return V;
  }
};

struct LoadRec {
  AffineI32 Addr;
  uint64_t MemArgOff = 0;
  uint32_t Width = 0;
  bool Sext = false;
  MType *SrcType = nullptr;
  MType *DestType = nullptr;
  uint32_t OrderIdx = 0;
  uint32_t BlockPos = 0;
};

struct StoreRec {
  AffineI32 Addr;
  uint64_t MemArgOff = 0;
  uint32_t Width = 0;
  MType *ValType = nullptr;
  SymVal Val;
  uint32_t OrderIdx = 0;
  uint32_t BlockPos = 0;
};

struct CheckRec {
  AffineI32 Base;
  uint64_t MemArgOff = 0;
  uint32_t Size = 0;
  uint32_t BlockPos = 0;
};

enum class LoopShape : uint8_t {
  PostTest1,      // 1 block: HeaderBB loops to self, exits to Exit1
  PreTest2,       // 2 blocks: HeaderBB exits to Exit1 or BodyBB -> HeaderBB
  TwoBlockScan,   // 2 blocks: HeaderBB exits to Exit1 or BodyBB -> Header/Exit2
  ThreeBlockScan, // 3 blocks: Header->Exit1/Body, Body->Exit2/Latch, Latch->H
};

struct LoopTopology {
  LoopShape Shape = LoopShape::PostTest1;
  MBasicBlock *HeaderBB = nullptr;
  MBasicBlock *BodyBB = nullptr;
  MBasicBlock *LatchBB = nullptr;
  llvm::SmallVector<MBasicBlock *, 3> LoopBlocks;
  MBasicBlock *Exit1 = nullptr;
  MBasicBlock *Exit2 = nullptr;
  const MInstruction *HCond = nullptr;
  bool HContinueOnTrue = false;
  const MInstruction *BCond = nullptr;
  bool BContinueOnTrue = false;

  bool contains(const MBasicBlock *BB) const {
    return std::find(LoopBlocks.begin(), LoopBlocks.end(), BB) !=
           LoopBlocks.end();
  }
};

struct WasmMemInfo {
  uint32_t MemBaseVarIdx = ~0u;
  uint64_t MemBaseOffset = 0;
  uint64_t MemSizeOffset = 0;
  bool UseSoftMemCheck = false;
};

// Check that Base is `inttoptr($MemBaseVar)` or
// `inttoptr(add($MemBaseVar, 0x80000000))`.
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

// Identify a Wasm function accessing linear memory purely from its Wasm entry
// prologue (stack check immediately followed by MemoryBase load from Instance
// param $0) so this pass works under -fno-rtti and never triggers on EVM or
// standalone text MIR.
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

  const MBasicBlock *StackExhaustedBB = nullptr;
  {
    const auto &ExMap = Func.getExceptionSetBBs();
    auto It = ExMap.find(ErrorCode::CallStackExhausted);
    if (It != ExMap.end()) {
      StackExhaustedBB = It->second;
    }
  }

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
          Out.UseSoftMemCheck = true;
        }
      }
    }
  }
  return true;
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

const MBasicBlock *getOOBExceptionBB(const MFunction &Func) {
  const auto &Map = Func.getExceptionSetBBs();
  auto It = Map.find(ErrorCode::OutOfBoundsMemory);
  return It == Map.end() ? nullptr : It->second;
}

// Verify block has no phis, no internal branches/returns/switches, and only
// allowed successors.
bool checkBlockControlFlow(const MBasicBlock *BB,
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

bool matchLoopTopology(const MFunction &Func, MBasicBlock *HeaderBB,
                       const MBasicBlock *AllowedOOBBB, LoopTopology &Out) {
  if (HeaderBB == Func.getEntryBasicBlock() || HeaderBB->empty() ||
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

  // Case 1: Single-block post-test loop.
  if (HTrue == HeaderBB || HFalse == HeaderBB) {
    MBasicBlock *Exit1 = (HTrue == HeaderBB) ? HFalse : HTrue;
    if (isExceptionBlock(Func, Exit1) || !Exit1->phis().empty()) {
      return false;
    }
    MBasicBlock *Allowed[2] = {HeaderBB, Exit1};
    if (!checkBlockControlFlow(HeaderBB, AllowedOOBBB, Allowed)) {
      return false;
    }
    Out.Shape = LoopShape::PostTest1;
    Out.HeaderBB = HeaderBB;
    Out.LoopBlocks = {HeaderBB};
    Out.Exit1 = Exit1;
    Out.HCond = HBrIf->getOperand<0>();
    Out.HContinueOnTrue = (HTrue == HeaderBB);
    return true;
  }

  // Case 2 / 3: Header branches to BodyBB or Exit1. Try both assignments.
  for (int Side = 0; Side < 2; ++Side) {
    MBasicBlock *BodyBB = (Side == 0) ? HTrue : HFalse;
    MBasicBlock *Exit1 = (Side == 0) ? HFalse : HTrue;
    if (isExceptionBlock(Func, BodyBB) || isExceptionBlock(Func, Exit1) ||
        BodyBB->empty() || !BodyBB->phis().empty() || !Exit1->phis().empty()) {
      continue;
    }
    // BodyBB must be entered exclusively from HeaderBB.
    auto BodyPreds = BodyBB->predecessors();
    if (std::distance(BodyPreds.begin(), BodyPreds.end()) != 1 ||
        *BodyPreds.begin() != HeaderBB) {
      continue;
    }
    MBasicBlock *HAllowed[2] = {BodyBB, Exit1};
    if (!checkBlockControlFlow(HeaderBB, AllowedOOBBB, HAllowed)) {
      continue;
    }

    const MInstruction *BTerm = BodyBB->begin()[BodyBB->getNumStatements() - 1];
    // Case 2A: PreTest2 (BodyBB ends with br HeaderBB).
    if (const auto *BBr = llvm::dyn_cast<BrInstruction>(BTerm)) {
      if (BBr->getTargetBlock() != HeaderBB) {
        continue;
      }
      MBasicBlock *BAllowed[1] = {HeaderBB};
      if (!checkBlockControlFlow(BodyBB, AllowedOOBBB, BAllowed)) {
        continue;
      }
      Out.Shape = LoopShape::PreTest2;
      Out.HeaderBB = HeaderBB;
      Out.BodyBB = BodyBB;
      Out.LoopBlocks = {HeaderBB, BodyBB};
      Out.Exit1 = Exit1;
      Out.HCond = HBrIf->getOperand<0>();
      Out.HContinueOnTrue = (Side == 0);
      return true;
    }

    const auto *BBrIf = llvm::dyn_cast<BrIfInstruction>(BTerm);
    if (!BBrIf || !BBrIf->hasFalseBlock()) {
      continue;
    }
    MBasicBlock *BTrue = BBrIf->getTrueBlock();
    MBasicBlock *BFalse = BBrIf->getFalseBlock();
    if (!BTrue || !BFalse || BTrue == BFalse) {
      continue;
    }

    // Case 2B: TwoBlockScan (BodyBB branches back to HeaderBB or exits Exit2).
    if (BTrue == HeaderBB || BFalse == HeaderBB) {
      MBasicBlock *Exit2 = (BTrue == HeaderBB) ? BFalse : BTrue;
      if (Exit2 == BodyBB || isExceptionBlock(Func, Exit2) ||
          !Exit2->phis().empty()) {
        continue;
      }
      MBasicBlock *BAllowed[2] = {HeaderBB, Exit2};
      if (!checkBlockControlFlow(BodyBB, AllowedOOBBB, BAllowed)) {
        continue;
      }
      Out.Shape = LoopShape::TwoBlockScan;
      Out.HeaderBB = HeaderBB;
      Out.BodyBB = BodyBB;
      Out.LoopBlocks = {HeaderBB, BodyBB};
      Out.Exit1 = Exit1;
      Out.Exit2 = Exit2;
      Out.HCond = HBrIf->getOperand<0>();
      Out.HContinueOnTrue = (Side == 0);
      Out.BCond = BBrIf->getOperand<0>();
      Out.BContinueOnTrue = (BTrue == HeaderBB);
      return true;
    }

    // Case 3: ThreeBlockScan (BodyBB -> LatchBB / Exit2, LatchBB -> HeaderBB).
    for (int BSide = 0; BSide < 2; ++BSide) {
      MBasicBlock *LatchBB = (BSide == 0) ? BTrue : BFalse;
      MBasicBlock *Exit2 = (BSide == 0) ? BFalse : BTrue;
      if (LatchBB == BodyBB || LatchBB == Exit1 || Exit2 == BodyBB ||
          isExceptionBlock(Func, LatchBB) || isExceptionBlock(Func, Exit2) ||
          LatchBB->empty() || !LatchBB->phis().empty() ||
          !Exit2->phis().empty()) {
        continue;
      }
      auto LatchPreds = LatchBB->predecessors();
      if (std::distance(LatchPreds.begin(), LatchPreds.end()) != 1 ||
          *LatchPreds.begin() != BodyBB) {
        continue;
      }
      const MInstruction *LTerm =
          LatchBB->begin()[LatchBB->getNumStatements() - 1];
      const auto *LBr = llvm::dyn_cast<BrInstruction>(LTerm);
      if (!LBr || LBr->getTargetBlock() != HeaderBB) {
        continue;
      }
      MBasicBlock *BAllowed[2] = {LatchBB, Exit2};
      MBasicBlock *LAllowed[1] = {HeaderBB};
      if (!checkBlockControlFlow(BodyBB, AllowedOOBBB, BAllowed) ||
          !checkBlockControlFlow(LatchBB, AllowedOOBBB, LAllowed)) {
        continue;
      }
      Out.Shape = LoopShape::ThreeBlockScan;
      Out.HeaderBB = HeaderBB;
      Out.BodyBB = BodyBB;
      Out.LatchBB = LatchBB;
      Out.LoopBlocks = {HeaderBB, BodyBB, LatchBB};
      Out.Exit1 = Exit1;
      Out.Exit2 = Exit2;
      Out.HCond = HBrIf->getOperand<0>();
      Out.HContinueOnTrue = (Side == 0);
      Out.BCond = BBrIf->getOperand<0>();
      Out.BContinueOnTrue = (BSide == 0);
      return true;
    }
  }
  return false;
}

// Verify HeaderBB has at least one external predecessor and every external
// predecessor can be cleanly redirected from HeaderBB to a new GuardBB.
bool collectExternalPredecessors(const LoopTopology &Topo,
                                 llvm::SmallVectorImpl<MBasicBlock *> &Preds) {
  Preds.clear();
  for (MBasicBlock *Pred : Topo.HeaderBB->predecessors()) {
    if (Topo.contains(Pred)) {
      continue;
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
            BrIf->getFalseBlock() == Topo.HeaderBB) {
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
  return !Preds.empty();
}

// Reject any expression tree containing calls, trapping ops, phis, or
// non-linear-memory checks.
bool isSafeExprInLoop(const MInstruction *Inst, uint32_t MemBaseVarIdx) {
  if (!Inst) {
    return true;
  }
  switch (Inst->getKind()) {
  case MInstruction::CALL:
  case MInstruction::PHI:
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
    if (!matchLinearMemBase(Ld->getBase(), MemBaseVarIdx, HighDelta) ||
        Ld->getScale() != 1 || Ld->getIndex() == nullptr ||
        Ld->getOffset() < 0) {
      return false;
    }
  } else if (const auto *St = llvm::dyn_cast<StoreInstruction>(Inst)) {
    uint64_t HighDelta = 0;
    if (!matchLinearMemBase(St->getBase(), MemBaseVarIdx, HighDelta) ||
        St->getScale() != 1 || St->getIndex() == nullptr ||
        St->getOffset() < 0) {
      return false;
    }
  }
  bool Ok = true;
  forEachChildExpr(Inst, [&](const MInstruction *Child) {
    if (Ok && !isSafeExprInLoop(Child, MemBaseVarIdx)) {
      Ok = false;
    }
  });
  return Ok;
}

struct LoopAnalysis {
  llvm::BitVector ModifiedVars;
  llvm::BitVector WrittenInHeader;
  llvm::BitVector ReadBeforeWrite;
  llvm::BitVector OutsideReadVars;
  llvm::SmallVector<SymVal, 16> HeaderExitEnv;
  llvm::SmallVector<SymVal, 16> BodyExitEnv;
  llvm::SmallVector<SymVal, 16> LatchEnv;
  llvm::SmallVector<const CmpInstruction *, 16> HeaderCmpDef;
  llvm::SmallVector<const CmpInstruction *, 16> BodyCmpDef;
  llvm::SmallVector<LoadRec, 8> Loads;
  llvm::SmallVector<StoreRec, 8> Stores;
  llvm::SmallVector<CheckRec, 8> Checks;
  llvm::SmallVector<int32_t, 16> IVSteps; // 0 if invariant, else step
  llvm::BitVector IsLinearIV;

  // Compute the per-iteration step of an AffineI32 using IVSteps.
  // Returns false if any referenced modified variable is not a Linear IV.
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
      // Step in i32 wrapping arithmetic: Coeff * IVStep.
      uint32_t DeltaU32 = T.Coeff * static_cast<uint32_t>(IVSteps[T.VarIdx]);
      Step += static_cast<int64_t>(static_cast<int32_t>(DeltaU32));
    }
    StepOut = Step;
    return true;
  }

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
};

// Symbolically execute the loop blocks and validate safety & linear-IV rules.
bool analyzeLoop(MFunction &Func, const LoopTopology &Topo,
                 uint32_t MemBaseVarIdx, LoopAnalysis &LA) {
  size_t TotalStmts = 0;
  for (const MBasicBlock *BB : Topo.LoopBlocks) {
    TotalStmts += BB->getNumStatements();
  }
  if (TotalStmts > kMaxLoopStmts) {
    return false;
  }

  const uint32_t NumVars = Func.getNumVariables();
  LA.ModifiedVars.resize(NumVars, false);
  LA.WrittenInHeader.resize(NumVars, false);
  LA.ReadBeforeWrite.resize(NumVars, false);
  LA.OutsideReadVars.resize(NumVars, false);
  LA.HeaderCmpDef.assign(NumVars, nullptr);
  LA.BodyCmpDef.assign(NumVars, nullptr);

  // Pass 1: validate every statement & expression and gather ModifiedVars.
  for (size_t BIdx = 0; BIdx < Topo.LoopBlocks.size(); ++BIdx) {
    const MBasicBlock *BB = Topo.LoopBlocks[BIdx];
    for (const MInstruction *Stmt : *BB) {
      if (!isSafeExprInLoop(Stmt, MemBaseVarIdx)) {
        return false;
      }
      if (const auto *DA = llvm::dyn_cast<DassignInstruction>(Stmt)) {
        LA.ModifiedVars.set(DA->getVarIdx());
        if (BIdx == 0) {
          LA.WrittenInHeader.set(DA->getVarIdx());
        }
      }
    }
  }
  if (LA.ModifiedVars[0] || LA.ModifiedVars[MemBaseVarIdx]) {
    return false;
  }

  // Pass 2: symbolic execution in exact statement order.
  llvm::SmallVector<SymVal, 16> Env(NumVars);
  llvm::BitVector WrittenYet(NumVars, false);
  for (uint32_t V = 0; V < NumVars; ++V) {
    MType *Ty = Func.getVariableType(V);
    if (Ty->isI32()) {
      Env[V] = SymVal::makeAffine(AffineI32::makeVar(V), Ty);
    } else if (!LA.ModifiedVars[V]) {
      Env[V] = SymVal::makeInvariantVar(V, Ty);
    } else {
      Env[V] = SymVal::makeUnknown();
    }
  }

  uint32_t MemOrder = 0;
  uint32_t CurBlockPos = 0;

  auto EvalExpr = [&](auto &&Self, const MInstruction *Inst) -> SymVal {
    if (!Inst) {
      return SymVal::makeUnknown();
    }
    switch (Inst->getKind()) {
    case MInstruction::CONSTANT: {
      const auto *CI = llvm::cast<ConstantInstruction>(Inst);
      if (const auto *IntC = llvm::dyn_cast<MConstantInt>(&CI->getConstant())) {
        uint64_t Bits = IntC->getValue().getZExtValue();
        if (CI->getType()->isI32()) {
          return SymVal::makeAffine(
              AffineI32::makeConst(static_cast<uint32_t>(Bits)), CI->getType());
        }
        return SymVal::makeInvariantConst(Bits, CI->getType());
      }
      if (const auto *FPC =
              llvm::dyn_cast<MConstantFloat>(&CI->getConstant())) {
        uint64_t Bits = FPC->getValue().bitcastToAPInt().getZExtValue();
        return SymVal::makeInvariantConst(Bits, CI->getType());
      }
      return SymVal::makeUnknown();
    }
    case MInstruction::DREAD: {
      uint32_t V = llvm::cast<DreadInstruction>(Inst)->getVarIdx();
      if (!WrittenYet[V]) {
        LA.ReadBeforeWrite.set(V);
      }
      return Env[V];
    }
    case MInstruction::BINARY: {
      SymVal L = Self(Self, Inst->getOperand(0));
      SymVal R = Self(Self, Inst->getOperand(1));
      if (!Inst->getType()->isI32() || L.Kind != SymKind::Affine ||
          R.Kind != SymKind::Affine) {
        return SymVal::makeUnknown();
      }
      switch (Inst->getOpcode()) {
      case OP_add:
        return SymVal::makeAffine(AffineI32::add(L.Affine, R.Affine),
                                  Inst->getType());
      case OP_sub:
        return SymVal::makeAffine(AffineI32::sub(L.Affine, R.Affine),
                                  Inst->getType());
      case OP_mul:
        if (R.Affine.isConst()) {
          return SymVal::makeAffine(
              AffineI32::mulConst(L.Affine, R.Affine.Const), Inst->getType());
        }
        if (L.Affine.isConst()) {
          return SymVal::makeAffine(
              AffineI32::mulConst(R.Affine, L.Affine.Const), Inst->getType());
        }
        return SymVal::makeUnknown();
      case OP_shl:
        if (R.Affine.isConst()) {
          uint32_t Sh = R.Affine.Const & 31u;
          return SymVal::makeAffine(AffineI32::mulConst(L.Affine, 1u << Sh),
                                    Inst->getType());
        }
        return SymVal::makeUnknown();
      default:
        return SymVal::makeUnknown();
      }
    }
    case MInstruction::CONVERSION: {
      SymVal Op = Self(Self, Inst->getOperand(0));
      if (Inst->getOpcode() == OP_trunc) {
        MType *DstTy = Inst->getType();
        if (Op.Kind == SymKind::LoadedVal) {
          const LoadRec &LR = LA.Loads[Op.LoadIdx];
          if (LR.Width == DstTy->getNumBytes()) {
            return SymVal::makeTruncOfLoad(Op.LoadIdx, DstTy);
          }
        }
        if (Op.Kind == SymKind::Affine && Op.Affine.isConst()) {
          return SymVal::makeInvariantConst(Op.Affine.Const, DstTy);
        }
        if (Op.Kind == SymKind::Affine) {
          uint32_t V = 0, Off = 0;
          if (Op.Affine.isSingleVarWithCoeffOne(V, Off) && Off == 0 &&
              !LA.ModifiedVars[V]) {
            return SymVal::makeInvariantVar(V, DstTy);
          }
        }
        if (Op.Kind == SymKind::InvariantVar) {
          return SymVal::makeInvariantVar(Op.VarIdx, DstTy);
        }
        if (Op.Kind == SymKind::InvariantConst) {
          return SymVal::makeInvariantConst(Op.ConstBits, DstTy);
        }
      }
      return SymVal::makeUnknown();
    }
    case MInstruction::LOAD: {
      const auto *Ld = llvm::cast<LoadInstruction>(Inst);
      uint64_t HighDelta = 0;
      if (!matchLinearMemBase(Ld->getBase(), MemBaseVarIdx, HighDelta)) {
        return SymVal::makeUnknown();
      }
      SymVal IdxVal = Self(Self, Ld->getIndex());
      if (IdxVal.Kind != SymKind::Affine || !IdxVal.Affine.Valid) {
        return SymVal::makeUnknown();
      }
      LoadRec Rec;
      Rec.Addr = IdxVal.Affine;
      Rec.MemArgOff = HighDelta + static_cast<uint32_t>(Ld->getOffset());
      Rec.Width = Ld->getSrcType()->getNumBytes();
      Rec.Sext = Ld->getSext();
      Rec.SrcType = Ld->getSrcType();
      Rec.DestType = Ld->getDestType();
      Rec.OrderIdx = MemOrder++;
      Rec.BlockPos = CurBlockPos;
      uint32_t LoadIdx = LA.Loads.size();
      LA.Loads.push_back(Rec);
      return SymVal::makeLoadedVal(LoadIdx, Ld->getDestType());
    }
    default: {
      // Visit children so any Dread / Load is still recorded properly.
      forEachChildExpr(Inst,
                       [&](const MInstruction *Child) { Self(Self, Child); });
      return SymVal::makeUnknown();
    }
    }
  };

  for (CurBlockPos = 0; CurBlockPos < Topo.LoopBlocks.size(); ++CurBlockPos) {
    const MBasicBlock *BB = Topo.LoopBlocks[CurBlockPos];
    const size_t NumStmts = BB->getNumStatements();
    auto &CurCmpDefs = (CurBlockPos == 0) ? LA.HeaderCmpDef : LA.BodyCmpDef;
    for (size_t I = 0; I < NumStmts; ++I) {
      const MInstruction *Stmt = BB->begin()[I];
      if (const auto *DA = llvm::dyn_cast<DassignInstruction>(Stmt)) {
        SymVal RHS = EvalExpr(EvalExpr, DA->getOperand<0>());
        Env[DA->getVarIdx()] = RHS;
        WrittenYet.set(DA->getVarIdx());
        if (CurBlockPos <= 1) {
          // Record direct cmp assignment only when operands cannot be mutated
          // before the block's branch; invalidate previous defs on any write.
          CurCmpDefs.assign(NumVars, nullptr);
          if (const auto *Cmp =
                  llvm::dyn_cast<CmpInstruction>(DA->getOperand<0>())) {
            CurCmpDefs[DA->getVarIdx()] = Cmp;
          }
        }
      } else if (const auto *St = llvm::dyn_cast<StoreInstruction>(Stmt)) {
        uint64_t HighDelta = 0;
        if (!matchLinearMemBase(St->getBase(), MemBaseVarIdx, HighDelta)) {
          return false;
        }
        SymVal ValSym = EvalExpr(EvalExpr, St->getValue());
        SymVal IdxSym = EvalExpr(EvalExpr, St->getIndex());
        if (IdxSym.Kind != SymKind::Affine || !IdxSym.Affine.Valid) {
          return false;
        }
        StoreRec Rec;
        Rec.Addr = IdxSym.Affine;
        Rec.MemArgOff = HighDelta + static_cast<uint32_t>(St->getOffset());
        Rec.Width = St->getValue()->getType()->getNumBytes();
        Rec.ValType = St->getValue()->getType();
        Rec.Val = ValSym;
        Rec.OrderIdx = MemOrder++;
        Rec.BlockPos = CurBlockPos;
        LA.Stores.push_back(Rec);
      } else if (const auto *Chk =
                     llvm::dyn_cast<WasmCheckMemoryAccessInstruction>(Stmt)) {
        if (!Chk->getBase()) {
          return false;
        }
        SymVal BaseSym = EvalExpr(EvalExpr, Chk->getBase());
        if (BaseSym.Kind != SymKind::Affine || !BaseSym.Affine.Valid) {
          return false;
        }
        CheckRec CRec;
        CRec.Base = BaseSym.Affine;
        CRec.MemArgOff = Chk->getOffset();
        CRec.Size = Chk->getSize();
        CRec.BlockPos = CurBlockPos;
        LA.Checks.push_back(CRec);
      } else if (const auto *BrIf = llvm::dyn_cast<BrIfInstruction>(Stmt)) {
        // Record any Loads/Reads inside the branch condition before snapping.
        EvalExpr(EvalExpr, BrIf->getOperand<0>());
        if (CurBlockPos == 0) {
          LA.HeaderExitEnv = Env;
        } else if (CurBlockPos == 1) {
          LA.BodyExitEnv = Env;
        }
      } else if (llvm::isa<BrInstruction>(Stmt)) {
        // Nothing to evaluate.
      } else {
        return false;
      }
    }
  }
  LA.LatchEnv = Env;

  // Verify every WasmCheckMemoryAccess matches a recognized Load or Store
  // in the exact same block with identical address, memarg offset, and width.
  for (const CheckRec &C : LA.Checks) {
    bool Matched = false;
    for (const LoadRec &L : LA.Loads) {
      if (L.BlockPos == C.BlockPos && L.Addr == C.Base &&
          L.MemArgOff == C.MemArgOff && L.Width == C.Size) {
        Matched = true;
        break;
      }
    }
    if (!Matched) {
      for (const StoreRec &S : LA.Stores) {
        if (S.BlockPos == C.BlockPos && S.Addr == C.Base &&
            S.MemArgOff == C.MemArgOff && S.Width == C.Size) {
          Matched = true;
          break;
        }
      }
    }
    if (!Matched) {
      return false;
    }
  }

  // Classify Linear IVs and enforce: every loop-carried modified variable
  // (ModifiedVars[v] && ReadBeforeWrite[v]) MUST be a pure Linear IV.
  LA.IVSteps.assign(NumVars, 0);
  LA.IsLinearIV.resize(NumVars, false);
  for (uint32_t V = 0; V < NumVars; ++V) {
    if (!LA.ModifiedVars[V]) {
      continue;
    }
    const SymVal &EndV = LA.LatchEnv[V];
    uint32_t BaseVar = ~0u;
    uint32_t Off = 0;
    if (EndV.Kind == SymKind::Affine &&
        EndV.Affine.isSingleVarWithCoeffOne(BaseVar, Off) && BaseVar == V) {
      LA.IsLinearIV.set(V);
      LA.IVSteps[V] = static_cast<int32_t>(Off);
    } else if (LA.ReadBeforeWrite[V]) {
      return false;
    }
  }

  // Collect all variables read on any path reachable from the loop's exit(s).
  // Starting from Exit1/Exit2 (rather than scanning EntryBB) avoids falsely
  // treating pre-loop reads (such as `if (n != 0)`) as live-out values, while
  // still capturing outer-loop re-entries if an exit can reach HeaderBB again.
  auto CollectReads = [&](auto &&Self, const MInstruction *Inst) -> void {
    if (!Inst) {
      return;
    }
    if (const auto *Dr = llvm::dyn_cast<DreadInstruction>(Inst)) {
      LA.OutsideReadVars.set(Dr->getVarIdx());
      return;
    }
    forEachChildExpr(Inst,
                     [&](const MInstruction *Child) { Self(Self, Child); });
  };
  llvm::BitVector VisitedBB(Func.getNumBasicBlocks(), false);
  llvm::SmallVector<const MBasicBlock *, 16> Worklist;
  auto Enqueue = [&](const MBasicBlock *BB) {
    if (BB && BB->getIdx() < VisitedBB.size() && !VisitedBB[BB->getIdx()]) {
      VisitedBB.set(BB->getIdx());
      Worklist.push_back(BB);
    }
  };
  Enqueue(Topo.Exit1);
  Enqueue(Topo.Exit2);
  while (!Worklist.empty()) {
    const MBasicBlock *BB = Worklist.pop_back_val();
    for (const MInstruction *Stmt : *BB) {
      CollectReads(CollectReads, Stmt);
    }
    for (const MBasicBlock *Succ : BB->successors()) {
      Enqueue(Succ);
    }
  }
  return true;
}

// Re-evaluate a loop condition expression against a saved symbolic environment
// (without side-effecting Loads[]).
SymVal evalPureWithEnv(const MInstruction *Inst,
                       const llvm::SmallVectorImpl<SymVal> &Env,
                       const llvm::BitVector &ModifiedVars,
                       const llvm::SmallVectorImpl<LoadRec> &Loads,
                       uint32_t MemBaseVarIdx) {
  if (!Inst) {
    return SymVal::makeUnknown();
  }
  switch (Inst->getKind()) {
  case MInstruction::CONSTANT: {
    const auto *CI = llvm::cast<ConstantInstruction>(Inst);
    if (const auto *IntC = llvm::dyn_cast<MConstantInt>(&CI->getConstant())) {
      uint64_t Bits = IntC->getValue().getZExtValue();
      if (CI->getType()->isI32()) {
        return SymVal::makeAffine(
            AffineI32::makeConst(static_cast<uint32_t>(Bits)), CI->getType());
      }
      return SymVal::makeInvariantConst(Bits, CI->getType());
    }
    return SymVal::makeUnknown();
  }
  case MInstruction::DREAD:
    return Env[llvm::cast<DreadInstruction>(Inst)->getVarIdx()];
  case MInstruction::BINARY: {
    SymVal L = evalPureWithEnv(Inst->getOperand(0), Env, ModifiedVars, Loads,
                               MemBaseVarIdx);
    SymVal R = evalPureWithEnv(Inst->getOperand(1), Env, ModifiedVars, Loads,
                               MemBaseVarIdx);
    if (!Inst->getType()->isI32() || L.Kind != SymKind::Affine ||
        R.Kind != SymKind::Affine) {
      return SymVal::makeUnknown();
    }
    switch (Inst->getOpcode()) {
    case OP_add:
      return SymVal::makeAffine(AffineI32::add(L.Affine, R.Affine),
                                Inst->getType());
    case OP_sub:
      return SymVal::makeAffine(AffineI32::sub(L.Affine, R.Affine),
                                Inst->getType());
    case OP_mul:
      if (R.Affine.isConst()) {
        return SymVal::makeAffine(AffineI32::mulConst(L.Affine, R.Affine.Const),
                                  Inst->getType());
      }
      if (L.Affine.isConst()) {
        return SymVal::makeAffine(AffineI32::mulConst(R.Affine, L.Affine.Const),
                                  Inst->getType());
      }
      return SymVal::makeUnknown();
    case OP_shl:
      if (R.Affine.isConst()) {
        uint32_t Sh = R.Affine.Const & 31u;
        return SymVal::makeAffine(AffineI32::mulConst(L.Affine, 1u << Sh),
                                  Inst->getType());
      }
      return SymVal::makeUnknown();
    default:
      return SymVal::makeUnknown();
    }
  }
  case MInstruction::LOAD: {
    const auto *Ld = llvm::cast<LoadInstruction>(Inst);
    uint64_t HighDelta = 0;
    if (!matchLinearMemBase(Ld->getBase(), MemBaseVarIdx, HighDelta)) {
      return SymVal::makeUnknown();
    }
    SymVal IdxVal = evalPureWithEnv(Ld->getIndex(), Env, ModifiedVars, Loads,
                                    MemBaseVarIdx);
    if (IdxVal.Kind != SymKind::Affine || !IdxVal.Affine.Valid) {
      return SymVal::makeUnknown();
    }
    uint64_t Off = HighDelta + static_cast<uint32_t>(Ld->getOffset());
    uint32_t W = Ld->getSrcType()->getNumBytes();
    for (uint32_t I = 0; I < Loads.size(); ++I) {
      if (Loads[I].Addr == IdxVal.Affine && Loads[I].MemArgOff == Off &&
          Loads[I].Width == W && Loads[I].Sext == Ld->getSext()) {
        return SymVal::makeLoadedVal(I, Ld->getDestType());
      }
    }
    return SymVal::makeUnknown();
  }
  default:
    return SymVal::makeUnknown();
  }
}

// Resolve a branch condition through an immediately-preceding cmp dassign
// or `cmp eq/ne (cmp_temp, 0)` inversion.
void unwrapCondCmp(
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

enum class CountKind : uint8_t {
  None,
  CountdownNeZero,   // IV -= D; continue while IV != 0
  CountdownUgtConst, // IV -= D; continue while IV >u K (with K >= D-1)
  CountdownSgtConst, // IV -= D; continue while IV >s K (with K >= D-1)
  CountupUlt,        // IV += D; continue while IV <u Bound
  CountupUle,        // IV += D; continue while IV <=u Bound
  CountupNe,         // IV += D; continue while IV != Bound
  CountupSlt,        // IV += D; continue while IV <s Bound
  CountupSle,        // IV += D; continue while IV <=s Bound
};

struct CountedExitInfo {
  CountKind Kind = CountKind::None;
  uint32_t IVVar = ~0u;
  uint32_t StepMag = 0; // positive power of 2 (1, 2, 4, 8, 16, 32, 64)
  bool BoundIsConst = false;
  uint32_t BoundConst = 0;
  uint32_t BoundVar = ~0u;
  bool IsPostTest = false;
};

bool canEmitCountGuard(const CountedExitInfo &CE, uint32_t MinIters) {
  const uint32_t D = CE.StepMag;
  switch (CE.Kind) {
  case CountKind::CountdownNeZero:
    return uint64_t(MinIters) * D <= 0xffffffffULL;
  case CountKind::CountdownUgtConst:
    return uint64_t(CE.BoundConst) + 1ULL + uint64_t(MinIters - 1u) * D <=
           0xffffffffULL;
  case CountKind::CountdownSgtConst:
    return static_cast<int64_t>(static_cast<int32_t>(CE.BoundConst)) + 1LL +
               static_cast<int64_t>(MinIters - 1u) * D <=
           INT32_MAX;
  case CountKind::CountupUlt:
  case CountKind::CountupUle:
  case CountKind::CountupNe:
  case CountKind::CountupSlt:
  case CountKind::CountupSle:
    return true;
  default:
    return false;
  }
}

// Parse a loop continuation condition into a CountedExitInfo.
bool matchCountedExit(
    const MInstruction *Cond, bool ContinueOnTrue, bool IsPostTest,
    const LoopAnalysis &LA, const llvm::SmallVectorImpl<SymVal> &CondEnv,
    const llvm::SmallVectorImpl<const CmpInstruction *> &CmpDefs,
    uint32_t MemBaseVarIdx, CountedExitInfo &Out) {
  unwrapCondCmp(Cond, ContinueOnTrue, CmpDefs);
  CmpInstruction::Predicate Pred = CmpInstruction::ICMP_NE;
  SymVal LHS, RHS;

  if (const auto *Cmp = llvm::dyn_cast<CmpInstruction>(Cond)) {
    if (!Cmp->getOperand<0>()->getType()->isI32()) {
      return false;
    }
    Pred = ContinueOnTrue ? Cmp->getPredicate()
                          : invertICmpPred(Cmp->getPredicate());
    LHS = evalPureWithEnv(Cmp->getOperand<0>(), CondEnv, LA.ModifiedVars,
                          LA.Loads, MemBaseVarIdx);
    RHS = evalPureWithEnv(Cmp->getOperand<1>(), CondEnv, LA.ModifiedVars,
                          LA.Loads, MemBaseVarIdx);
  } else if (Cond->getType()->isI32()) {
    // Bare i32 condition: true iff Cond != 0.
    Pred = ContinueOnTrue ? CmpInstruction::ICMP_NE : CmpInstruction::ICMP_EQ;
    LHS = evalPureWithEnv(Cond, CondEnv, LA.ModifiedVars, LA.Loads,
                          MemBaseVarIdx);
    RHS = SymVal::makeAffine(AffineI32::makeConst(0), Cond->getType());
  } else {
    return false;
  }

  if (LHS.Kind != SymKind::Affine || RHS.Kind != SymKind::Affine ||
      !LHS.Affine.Valid || !RHS.Affine.Valid) {
    return false;
  }

  auto TryExtractIVAndBound = [&](const AffineI32 &SideIV,
                                  const AffineI32 &SideBound,
                                  CmpInstruction::Predicate P) -> bool {
    uint32_t IV = ~0u, IVOff = 0;
    if (!SideIV.isSingleVarWithCoeffOne(IV, IVOff) || !LA.IsLinearIV[IV]) {
      return false;
    }
    const int32_t Step = LA.IVSteps[IV];
    if (Step == 0 || Step == INT32_MIN) {
      return false;
    }
    const uint32_t StepMag =
        Step > 0 ? static_cast<uint32_t>(Step) : static_cast<uint32_t>(-Step);
    if (!isPowerOf2U32(StepMag) || StepMag > 64) {
      return false;
    }

    // Check SideBound is loop-invariant (constant or unmodified single var).
    bool BoundIsConst = false;
    uint32_t BoundConst = 0;
    uint32_t BoundVar = ~0u;
    if (SideBound.isConst()) {
      BoundIsConst = true;
      BoundConst = SideBound.Const;
    } else {
      uint32_t BVar = ~0u, BOff = 0;
      if (!SideBound.isSingleVarWithCoeffOne(BVar, BOff) || BOff != 0 ||
          LA.ModifiedVars[BVar]) {
        return false;
      }
      BoundIsConst = false;
      BoundVar = BVar;
    }

    // Verify expected IV offset at the test point:
    // - Pre-test tests IV_0 (IVOff == 0).
    // - Post-test tests IV_after = IV_0 + Step (IVOff == Step), OR
    //   pre-update countdown with Step == -1 (IVOff == 0).
    bool PreUpdatePostCountdown = false;
    if (IsPostTest) {
      if (IVOff == static_cast<uint32_t>(Step)) {
        // Normal post-update test.
      } else if (IVOff == 0 && Step == -1 && BoundIsConst) {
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
    Out.BoundIsConst = BoundIsConst;
    Out.BoundConst = BoundConst;
    Out.BoundVar = BoundVar;
    Out.IsPostTest = IsPostTest;

    if (Step < 0) {
      if (!BoundIsConst) {
        return false;
      }
      if (PreUpdatePostCountdown) {
        if (P == CmpInstruction::ICMP_NE && BoundConst == 1) {
          Out.Kind = CountKind::CountdownNeZero;
          Out.BoundConst = 0;
          return true;
        }
        if (P == CmpInstruction::ICMP_UGT && BoundConst >= 1 &&
            BoundConst < 0xffffffffu) {
          Out.Kind = CountKind::CountdownUgtConst;
          Out.BoundConst = BoundConst - 1;
          return true;
        }
        if (P == CmpInstruction::ICMP_UGE && BoundConst >= 2) {
          Out.Kind = CountKind::CountdownUgtConst;
          Out.BoundConst = BoundConst - 2;
          return true;
        }
        if (P == CmpInstruction::ICMP_SGT &&
            static_cast<int32_t>(BoundConst) >= 1) {
          Out.Kind = CountKind::CountdownSgtConst;
          Out.BoundConst = BoundConst - 1;
          return true;
        }
        return false;
      }

      if (P == CmpInstruction::ICMP_NE && BoundConst == 0) {
        Out.Kind = CountKind::CountdownNeZero;
        return true;
      }
      if (P == CmpInstruction::ICMP_UGE && BoundConst >= 1) {
        P = CmpInstruction::ICMP_UGT;
        BoundConst -= 1;
        Out.BoundConst = BoundConst;
      }
      if (P == CmpInstruction::ICMP_UGT && BoundConst >= StepMag - 1 &&
          BoundConst <= 0xffffffffu - StepMag) {
        Out.Kind = CountKind::CountdownUgtConst;
        return true;
      }
      if (P == CmpInstruction::ICMP_SGE &&
          static_cast<int32_t>(BoundConst) > INT32_MIN) {
        P = CmpInstruction::ICMP_SGT;
        BoundConst =
            static_cast<uint32_t>(static_cast<int32_t>(BoundConst) - 1);
        Out.BoundConst = BoundConst;
      }
      if (P == CmpInstruction::ICMP_SGT &&
          static_cast<int32_t>(BoundConst) >=
              static_cast<int32_t>(StepMag - 1) &&
          static_cast<int32_t>(BoundConst) <=
              INT32_MAX - static_cast<int32_t>(StepMag)) {
        Out.Kind = CountKind::CountdownSgtConst;
        return true;
      }
      return false;
    }

    // Step > 0: Countup idioms.
    switch (P) {
    case CmpInstruction::ICMP_ULT:
      Out.Kind = CountKind::CountupUlt;
      return true;
    case CmpInstruction::ICMP_ULE:
      Out.Kind = CountKind::CountupUle;
      return true;
    case CmpInstruction::ICMP_NE:
      Out.Kind = CountKind::CountupNe;
      return true;
    case CmpInstruction::ICMP_SLT:
      Out.Kind = CountKind::CountupSlt;
      return true;
    case CmpInstruction::ICMP_SLE:
      Out.Kind = CountKind::CountupSle;
      return true;
    default:
      return false;
    }
  };

  if (TryExtractIVAndBound(LHS.Affine, RHS.Affine, Pred)) {
    return true;
  }
  return TryExtractIVAndBound(RHS.Affine, LHS.Affine, swapICmpPred(Pred));
}

// Helper to build MIR instructions cleanly inside a GuardBB / helper block.
struct MIRBuilder {
  MFunction &Func;
  CompileContext &Ctx;
  MBasicBlock *CurBB;

  MIRBuilder(MFunction &F, MBasicBlock *BB)
      : Func(F), Ctx(F.getContext()), CurBB(BB) {}

  void setBlock(MBasicBlock *BB) { CurBB = BB; }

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

  MInstruction *truncI64ToI32(MInstruction *V) {
    return Func.createInstruction<ConversionInstruction>(
        false, *CurBB, OP_trunc, &Ctx.I32Type, V);
  }

  MInstruction *intToVoidPtr(MInstruction *AddrI64) {
    MPointerType *VoidPtrTy = MPointerType::create(Ctx, Ctx.VoidType);
    return Func.createInstruction<ConversionInstruction>(
        false, *CurBB, OP_inttoptr, VoidPtrTy, AddrI64);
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

  void brIf(MInstruction *Cond, MBasicBlock *TrueBB, MBasicBlock *FalseBB) {
    Func.createInstruction<BrIfInstruction>(true, *CurBB, Ctx, Cond, TrueBB,
                                            FalseBB);
    addUniqueSucc(CurBB, TrueBB);
    addUniqueSucc(CurBB, FalseBB);
  }

  void br(MBasicBlock *TargetBB) {
    Func.createInstruction<BrInstruction>(true, *CurBB, Ctx, TargetBB);
    addUniqueSucc(CurBB, TargetBB);
  }

  void icallVoid(uintptr_t TargetFn, llvm::ArrayRef<MInstruction *> Args) {
    MInstruction *Addr = constI64(static_cast<uint64_t>(TargetFn));
    Func.createInstruction<ICallInstruction>(true, *CurBB, &Ctx.VoidType, Addr,
                                             Args);
  }

  uint32_t icallI64(uintptr_t TargetFn, llvm::ArrayRef<MInstruction *> Args) {
    MInstruction *Addr = constI64(static_cast<uint64_t>(TargetFn));
    MInstruction *Call = Func.createInstruction<ICallInstruction>(
        false, *CurBB, &Ctx.I64Type, Addr, Args);
    return makeTemp(&Ctx.I64Type, Call);
  }

  // Materialize an AffineI32 using loop-entry variables directly (safe because
  // GuardBB/FoundBB/MissBB never overwrite any loop variable until the final
  // commit loop after all expressions are evaluated).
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

  // Emit exact iteration count (i64 temp) and branch to FallbackBB if the
  // loop would execute < MinIters iterations or wrap its counter.
  // If SkipMinCheck is true, the caller already branched on the initial
  // threshold guard before entering GuardBB.
  uint32_t emitCountGuardAndIters(const CountedExitInfo &CE, uint32_t MinIters,
                                  MBasicBlock *FallbackBB,
                                  bool SkipMinCheck = false) {
    ZEN_ASSERT(canEmitCountGuard(CE, MinIters));
    const uint32_t D = CE.StepMag;
    const uint32_t Shift = log2U32(D);
    auto GetBoundI32 = [&]() -> MInstruction * {
      return CE.BoundIsConst ? constI32(CE.BoundConst) : dread(CE.BoundVar);
    };

    switch (CE.Kind) {
    case CountKind::CountdownNeZero: {
      if (!SkipMinCheck) {
        const uint64_t MinIV = uint64_t(MinIters) * D;
        brIfFallthrough(
            cmp(CmpInstruction::ICMP_ULT, dread(CE.IVVar), constI32(MinIV)),
            FallbackBB);
      }
      if (D > 1) {
        MInstruction *Rem =
            bin(OP_and, &Ctx.I32Type, dread(CE.IVVar), constI32(D - 1u));
        brIfFallthrough(cmp(CmpInstruction::ICMP_NE, Rem, constI32(0)),
                        FallbackBB);
      }
      MInstruction *IV64 = uextI32ToI64(dread(CE.IVVar));
      if (Shift > 0) {
        IV64 = bin(OP_ushr, &Ctx.I64Type, IV64, constI64(Shift));
      }
      return makeTemp(&Ctx.I64Type, IV64);
    }

    case CountKind::CountdownUgtConst: {
      if (!SkipMinCheck) {
        const uint64_t MinIV =
            uint64_t(CE.BoundConst) + 1ULL + uint64_t(MinIters - 1u) * D;
        brIfFallthrough(
            cmp(CmpInstruction::ICMP_ULT, dread(CE.IVVar), constI32(MinIV)),
            FallbackBB);
      }
      MInstruction *IV64 = uextI32ToI64(dread(CE.IVVar));
      const int64_t Bias =
          static_cast<int64_t>(D - 1u) - static_cast<int64_t>(CE.BoundConst);
      if (Bias < 0) {
        IV64 = bin(OP_sub, &Ctx.I64Type, IV64,
                   constI64(static_cast<uint64_t>(-Bias)));
      } else if (Bias > 0) {
        IV64 = bin(OP_add, &Ctx.I64Type, IV64,
                   constI64(static_cast<uint64_t>(Bias)));
      }
      if (Shift > 0) {
        IV64 = bin(OP_ushr, &Ctx.I64Type, IV64, constI64(Shift));
      }
      return makeTemp(&Ctx.I64Type, IV64);
    }

    case CountKind::CountdownSgtConst: {
      if (!SkipMinCheck) {
        const int64_t MinIV =
            static_cast<int64_t>(static_cast<int32_t>(CE.BoundConst)) + 1LL +
            static_cast<int64_t>(MinIters - 1u) * D;
        brIfFallthrough(cmp(CmpInstruction::ICMP_SLT, dread(CE.IVVar),
                            constI32(static_cast<uint32_t>(MinIV))),
                        FallbackBB);
      }
      MInstruction *IV64 = uextI32ToI64(dread(CE.IVVar));
      const int64_t Bias =
          static_cast<int64_t>(D - 1u) - static_cast<int64_t>(CE.BoundConst);
      if (Bias < 0) {
        IV64 = bin(OP_sub, &Ctx.I64Type, IV64,
                   constI64(static_cast<uint64_t>(-Bias)));
      } else if (Bias > 0) {
        IV64 = bin(OP_add, &Ctx.I64Type, IV64,
                   constI64(static_cast<uint64_t>(Bias)));
      }
      if (Shift > 0) {
        IV64 = bin(OP_ushr, &Ctx.I64Type, IV64, constI64(Shift));
      }
      return makeTemp(&Ctx.I64Type, IV64);
    }

    case CountKind::CountupUlt:
    case CountKind::CountupUle: {
      if (CE.Kind == CountKind::CountupUle) {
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
      MInstruction *DiffI32 =
          bin(OP_sub, &Ctx.I32Type, GetBoundI32(), dread(CE.IVVar));
      MInstruction *Diff64 = uextI32ToI64(DiffI32);
      if (CE.Kind == CountKind::CountupUle) {
        Diff64 = bin(OP_add, &Ctx.I64Type, Diff64, constI64(1));
      }
      MInstruction *Iters64 = Diff64;
      if (D > 1) {
        Iters64 = bin(OP_ushr, &Ctx.I64Type,
                      bin(OP_add, &Ctx.I64Type, Diff64, constI64(D - 1u)),
                      constI64(Shift));
      }
      uint32_t ItersVar = makeTemp(&Ctx.I64Type, Iters64);
      brIfFallthrough(
          cmp(CmpInstruction::ICMP_ULT, dread(ItersVar), constI64(MinIters)),
          FallbackBB);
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

    case CountKind::CountupNe: {
      brIfFallthrough(
          cmp(CmpInstruction::ICMP_UGE, dread(CE.IVVar), GetBoundI32()),
          FallbackBB);
      uint32_t DiffVar =
          makeTemp(&Ctx.I32Type,
                   bin(OP_sub, &Ctx.I32Type, GetBoundI32(), dread(CE.IVVar)));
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
      uint32_t ItersVar = makeTemp(&Ctx.I64Type, Iters64);
      brIfFallthrough(
          cmp(CmpInstruction::ICMP_ULT, dread(ItersVar), constI64(MinIters)),
          FallbackBB);
      return ItersVar;
    }

    case CountKind::CountupSlt:
    case CountKind::CountupSle: {
      if (CE.Kind == CountKind::CountupSle) {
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
      MInstruction *DiffI32 =
          bin(OP_sub, &Ctx.I32Type, GetBoundI32(), dread(CE.IVVar));
      MInstruction *Diff64 = uextI32ToI64(DiffI32);
      if (CE.Kind == CountKind::CountupSle) {
        Diff64 = bin(OP_add, &Ctx.I64Type, Diff64, constI64(1));
      }
      MInstruction *Iters64 = Diff64;
      if (D > 1) {
        Iters64 = bin(OP_ushr, &Ctx.I64Type,
                      bin(OP_add, &Ctx.I64Type, Diff64, constI64(D - 1u)),
                      constI64(Shift));
      }
      uint32_t ItersVar = makeTemp(&Ctx.I64Type, Iters64);
      brIfFallthrough(
          cmp(CmpInstruction::ICMP_ULT, dread(ItersVar), constI64(MinIters)),
          FallbackBB);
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

    default:
      ZEN_UNREACHABLE();
    }
  }

  MInstruction *emitAffineAtIter(const LoopAnalysis &LA, const AffineI32 &A,
                                 uint32_t IterIdxVar) {
    MInstruction *BaseVal = emitAffineI32(A);
    int64_t Step = 0;
    bool Ok = LA.computeAffineStep(A, Step);
    ZEN_ASSERT(Ok);
    if (Step == 0) {
      return BaseVal;
    }
    MInstruction *Iter32 = truncI64ToI32(dread(IterIdxVar));
    MInstruction *Delta = nullptr;
    uint32_t StepU32 = static_cast<uint32_t>(static_cast<int32_t>(Step));
    if (Step == 1) {
      Delta = Iter32;
    } else if (Step == -1) {
      Delta = bin(OP_sub, &Ctx.I32Type, constI32(0), Iter32);
    } else if (Step > 0 && isPowerOf2U32(StepU32)) {
      Delta = bin(OP_shl, &Ctx.I32Type, Iter32, constI32(log2U32(StepU32)));
    } else {
      Delta = bin(OP_mul, &Ctx.I32Type, Iter32, constI32(StepU32));
    }
    return bin(OP_add, &Ctx.I32Type, BaseVal, Delta);
  }

  // Emit exact post-loop updates for a single exit snapshot at ExitIterIdxVar.
  void emitLiveOutUpdates(const LoopAnalysis &LA,
                          const llvm::SmallVectorImpl<SymVal> &ExitEnv,
                          uint32_t ExitIterIdxVar,
                          const llvm::SmallVectorImpl<uint32_t> &LiveVars,
                          int32_t LoadedByteLoadIdx = -1,
                          uint32_t LoadedByteValueVar = ~0u) {
    if (LiveVars.empty()) {
      return;
    }
    llvm::SmallVector<std::pair<uint32_t, uint32_t>, 8> PendingAssigns;
    for (uint32_t V : LiveVars) {
      const SymVal &SV = ExitEnv[V];
      if (SV.Kind == SymKind::Affine) {
        uint32_t Tmp = makeTemp(
            &Ctx.I32Type, emitAffineAtIter(LA, SV.Affine, ExitIterIdxVar));
        PendingAssigns.push_back({V, Tmp});
      } else if (LoadedByteLoadIdx >= 0 && SV.Kind == SymKind::LoadedVal &&
                 static_cast<int32_t>(SV.LoadIdx) == LoadedByteLoadIdx &&
                 LoadedByteValueVar != ~0u) {
        PendingAssigns.push_back({V, LoadedByteValueVar});
      } else {
        ZEN_UNREACHABLE();
      }
    }
    for (auto [DstVar, SrcTmp] : PendingAssigns) {
      dassign(DstVar, dread(SrcTmp));
    }
  }

  // Emit exact post-loop updates for a header exit taken after Iters >= 1 full
  // iterations: header-written vars come from HeaderExitEnv at iter Iters, and
  // body/latch-written vars come from LatchEnv at iter (Iters - 1).
  void emitPreTestExitUpdates(const LoopAnalysis &LA, uint32_t ItersVar,
                              const llvm::SmallVectorImpl<uint32_t> &LiveVars,
                              int32_t LoadedByteLoadIdx = -1,
                              uint32_t LoadedByteValueVar = ~0u) {
    if (LiveVars.empty()) {
      return;
    }
    uint32_t LastIterVar = ~0u;
    auto GetLastIterVar = [&]() -> uint32_t {
      if (LastIterVar == ~0u) {
        LastIterVar = makeTemp(&Ctx.I64Type, bin(OP_sub, &Ctx.I64Type,
                                                 dread(ItersVar), constI64(1)));
      }
      return LastIterVar;
    };
    llvm::SmallVector<std::pair<uint32_t, uint32_t>, 8> PendingAssigns;
    for (uint32_t V : LiveVars) {
      const bool InHeader = LA.WrittenInHeader[V];
      const SymVal &SV = InHeader ? LA.HeaderExitEnv[V] : LA.LatchEnv[V];
      if (SV.Kind == SymKind::Affine) {
        uint32_t IterVar = InHeader ? ItersVar : GetLastIterVar();
        uint32_t Tmp =
            makeTemp(&Ctx.I32Type, emitAffineAtIter(LA, SV.Affine, IterVar));
        PendingAssigns.push_back({V, Tmp});
      } else if (LoadedByteLoadIdx >= 0 && SV.Kind == SymKind::LoadedVal &&
                 static_cast<int32_t>(SV.LoadIdx) == LoadedByteLoadIdx &&
                 LoadedByteValueVar != ~0u) {
        PendingAssigns.push_back({V, LoadedByteValueVar});
      } else {
        ZEN_UNREACHABLE();
      }
    }
    for (auto [DstVar, SrcTmp] : PendingAssigns) {
      dassign(DstVar, dread(SrcTmp));
    }
  }
};

// When there is a single external predecessor ending in `br @HeaderBB` and the
// threshold guard is a single countdown compare, inline `br_if (iv >= MinIV),
// @GuardBB, @HeaderBB` directly in that predecessor so short buffers fall
// straight through into HeaderBB with zero taken jumps.
bool tryInlineSinglePredThreshold(MFunction &Func, MBasicBlock *HeaderBB,
                                  MBasicBlock *GuardBB,
                                  llvm::ArrayRef<MBasicBlock *> ExternalPreds,
                                  const CountedExitInfo &CE,
                                  uint32_t MinIters) {
  if (ExternalPreds.size() != 1) {
    return false;
  }
  MBasicBlock *Pred = ExternalPreds[0];
  if (Pred->empty()) {
    return false;
  }
  // Ensure Pred has only its final unconditional `br @HeaderBB` targeting
  // HeaderBB.
  const size_t NumStmts = Pred->getNumStatements();
  for (size_t I = 0; I + 1 < NumStmts; ++I) {
    const MInstruction *Stmt = Pred->begin()[I];
    if (const auto *BrIf = llvm::dyn_cast<BrIfInstruction>(Stmt)) {
      if (BrIf->getTrueBlock() == HeaderBB ||
          BrIf->getFalseBlock() == HeaderBB) {
        return false;
      }
    }
  }
  MInstruction *LastStmt = Pred->begin()[NumStmts - 1];
  auto *LastBr = llvm::dyn_cast<BrInstruction>(LastStmt);
  if (!LastBr || LastBr->getTargetBlock() != HeaderBB) {
    return false;
  }

  CmpInstruction::Predicate FastPred;
  uint32_t MinIV = 0;
  const uint32_t D = CE.StepMag;
  if (CE.Kind == CountKind::CountdownNeZero) {
    FastPred = CmpInstruction::ICMP_UGE;
    MinIV = static_cast<uint32_t>(uint64_t(MinIters) * D);
  } else if (CE.Kind == CountKind::CountdownUgtConst) {
    FastPred = CmpInstruction::ICMP_UGE;
    MinIV = static_cast<uint32_t>(uint64_t(CE.BoundConst) + 1ULL +
                                  uint64_t(MinIters - 1u) * D);
  } else if (CE.Kind == CountKind::CountdownSgtConst) {
    FastPred = CmpInstruction::ICMP_SGE;
    MinIV = static_cast<uint32_t>(
        static_cast<int64_t>(static_cast<int32_t>(CE.BoundConst)) + 1LL +
        static_cast<int64_t>(MinIters - 1u) * D);
  } else {
    return false;
  }

  MIRBuilder PB(Func, Pred);
  MInstruction *Cond = PB.cmp(FastPred, PB.dread(CE.IVVar), PB.constI32(MinIV));
  MInstruction *NewBrIf = Func.createInstruction<BrIfInstruction>(
      false, *Pred, PB.Ctx, Cond, GuardBB, HeaderBB);
  Pred->replaceStatement(LastStmt, NewBrIf);
  MIRBuilder::addUniqueSucc(Pred, GuardBB);
  return true;
}

// Redirect all external predecessors of HeaderBB to GuardBB.
void redirectExternalPredecessors(MFunction &Func, MBasicBlock *HeaderBB,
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
        MBasicBlock *F = BrIf->getFalseBlock();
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

// Validate a set of contiguous accesses (1, 2, 4, or 8 elements of width W)
// forming a chunk of size N * W with per-iteration stride +Chunk or -Chunk.
struct ContiguousRange {
  AffineI32 BaseAddr;
  uint64_t BaseMemArg = 0;
  uint32_t ElemWidth = 0;
  uint32_t UnrollCount = 0;
  uint32_t ChunkBytes = 0;
  bool IsForward = true;
};

template <typename RecT>
bool extractContiguousRange(llvm::ArrayRef<RecT> Recs, const LoopAnalysis &LA,
                            ContiguousRange &Out,
                            llvm::SmallVectorImpl<uint32_t> &OrderPerm) {
  const uint32_t N = Recs.size();
  if (N != 1 && N != 2 && N != 4 && N != 8) {
    return false;
  }
  const uint32_t W = Recs[0].Width;
  if (W != 1 && W != 2 && W != 4 && W != 8) {
    return false;
  }
  const uint32_t Chunk = N * W;
  int64_t Stride = 0;
  if (!LA.computeAffineStep(Recs[0].Addr, Stride)) {
    return false;
  }
  if (Stride != static_cast<int64_t>(Chunk) &&
      Stride != -static_cast<int64_t>(Chunk)) {
    return false;
  }
  const bool IsForward = (Stride > 0);
  if (!IsForward && N != 1) {
    return false;
  }

  for (uint32_t I = 0; I < N; ++I) {
    if (Recs[I].Width != W) {
      return false;
    }
    int64_t S = 0;
    if (!LA.computeAffineStep(Recs[I].Addr, S) || S != Stride) {
      return false;
    }
  }

  if (N == 1) {
    Out.BaseAddr = Recs[0].Addr;
    Out.BaseMemArg = Recs[0].MemArgOff;
    Out.ElemWidth = W;
    Out.UnrollCount = 1;
    Out.ChunkBytes = W;
    Out.IsForward = IsForward;
    OrderPerm.assign(1, 0);
    return true;
  }

  bool SameMemArg = true;
  bool SameAffine = true;
  for (uint32_t I = 1; I < N; ++I) {
    if (Recs[I].MemArgOff != Recs[0].MemArgOff) {
      SameMemArg = false;
    }
    if (!(Recs[I].Addr == Recs[0].Addr)) {
      SameAffine = false;
    }
  }

  if (SameMemArg) {
    for (uint32_t I = 1; I < N; ++I) {
      if (!Recs[I].Addr.sameTerms(Recs[0].Addr)) {
        return false;
      }
    }
    for (uint32_t BaseIdx = 0; BaseIdx < N; ++BaseIdx) {
      llvm::SmallVector<uint32_t, 8> Perm(N, ~0u);
      bool Ok = true;
      for (uint32_t I = 0; I < N; ++I) {
        uint32_t Rel = Recs[I].Addr.Const - Recs[BaseIdx].Addr.Const;
        if ((Rel % W) != 0 || (Rel / W) >= N || Perm[Rel / W] != ~0u) {
          Ok = false;
          break;
        }
        Perm[Rel / W] = I;
      }
      if (Ok) {
        Out.BaseAddr = Recs[BaseIdx].Addr;
        Out.BaseMemArg = Recs[BaseIdx].MemArgOff;
        Out.ElemWidth = W;
        Out.UnrollCount = N;
        Out.ChunkBytes = Chunk;
        Out.IsForward = true;
        OrderPerm = Perm;
        return true;
      }
    }
    return false;
  }

  if (SameAffine) {
    uint64_t MinOff = Recs[0].MemArgOff;
    for (uint32_t I = 1; I < N; ++I) {
      MinOff = std::min(MinOff, Recs[I].MemArgOff);
    }
    llvm::SmallVector<uint32_t, 8> Perm(N, ~0u);
    for (uint32_t I = 0; I < N; ++I) {
      uint64_t Rel = Recs[I].MemArgOff - MinOff;
      if ((Rel % W) != 0 || (Rel / W) >= N || Perm[Rel / W] != ~0u) {
        return false;
      }
      Perm[Rel / W] = I;
    }
    Out.BaseAddr = Recs[0].Addr;
    Out.BaseMemArg = MinOff;
    Out.ElemWidth = W;
    Out.UnrollCount = N;
    Out.ChunkBytes = Chunk;
    Out.IsForward = true;
    OrderPerm = Perm;
    return true;
  }

  return false;
}

uint32_t emitRangeGuard(MIRBuilder &B, const ContiguousRange &Range,
                        uint32_t TotalBytesVar, uint32_t MemSizeVar,
                        MBasicBlock *FallbackBB) {
  MInstruction *Addr0I32 = B.emitAffineI32(Range.BaseAddr);
  uint32_t Addr0Var = B.makeTemp(&B.Ctx.I64Type, B.uextI32ToI64(Addr0I32));

  if (Range.IsForward) {
    uint32_t EndRawVar = B.makeTemp(
        &B.Ctx.I64Type, B.bin(OP_add, &B.Ctx.I64Type, B.dread(Addr0Var),
                              B.dread(TotalBytesVar)));
    if (Range.BaseMemArg != 0) {
      B.brIfFallthrough(B.cmp(CmpInstruction::ICMP_UGT, B.dread(EndRawVar),
                              B.constI64(0x100000000ULL)),
                        FallbackBB);
      MInstruction *EndEff = B.bin(OP_add, &B.Ctx.I64Type, B.dread(EndRawVar),
                                   B.constI64(Range.BaseMemArg));
      B.brIfFallthrough(
          B.cmp(CmpInstruction::ICMP_UGT, EndEff, B.dread(MemSizeVar)),
          FallbackBB);
      return B.makeTemp(&B.Ctx.I64Type,
                        B.bin(OP_add, &B.Ctx.I64Type, B.dread(Addr0Var),
                              B.constI64(Range.BaseMemArg)));
    }
    B.brIfFallthrough(B.cmp(CmpInstruction::ICMP_UGT, B.dread(EndRawVar),
                            B.dread(MemSizeVar)),
                      FallbackBB);
    return Addr0Var;
  }

  MInstruction *Span = B.bin(OP_sub, &B.Ctx.I64Type, B.dread(TotalBytesVar),
                             B.constI64(Range.ElemWidth));
  uint32_t SpanVar = B.makeTemp(&B.Ctx.I64Type, Span);
  B.brIfFallthrough(
      B.cmp(CmpInstruction::ICMP_ULT, B.dread(Addr0Var), B.dread(SpanVar)),
      FallbackBB);
  MInstruction *HighEnd =
      B.bin(OP_add, &B.Ctx.I64Type, B.dread(Addr0Var),
            B.constI64(uint64_t(Range.ElemWidth) + Range.BaseMemArg));
  B.brIfFallthrough(
      B.cmp(CmpInstruction::ICMP_UGT, HighEnd, B.dread(MemSizeVar)),
      FallbackBB);
  MInstruction *StartLo =
      B.bin(OP_sub, &B.Ctx.I64Type, B.dread(Addr0Var), B.dread(SpanVar));
  if (Range.BaseMemArg != 0) {
    StartLo =
        B.bin(OP_add, &B.Ctx.I64Type, StartLo, B.constI64(Range.BaseMemArg));
  }
  return B.makeTemp(&B.Ctx.I64Type, StartLo);
}

bool collectLiveOutVars(const LoopAnalysis &LA,
                        const llvm::SmallVectorImpl<SymVal> &ExitEnv,
                        llvm::SmallVectorImpl<uint32_t> &LiveVars,
                        int32_t AllowLoadByteIdx = -1) {
  LiveVars.clear();
  for (uint32_t V = 0; V < LA.ModifiedVars.size(); ++V) {
    if (!LA.ModifiedVars[V] || !LA.OutsideReadVars[V]) {
      continue;
    }
    const SymVal &SV = ExitEnv[V];
    if (SV.Kind == SymKind::Affine &&
        LA.affineDependsOnlyOnIVsAndInvariants(SV.Affine)) {
      LiveVars.push_back(V);
      continue;
    }
    if (AllowLoadByteIdx >= 0 && SV.Kind == SymKind::LoadedVal &&
        static_cast<int32_t>(SV.LoadIdx) == AllowLoadByteIdx) {
      LiveVars.push_back(V);
      continue;
    }
    return false;
  }
  return true;
}

bool collectPreTestExitLiveOutVars(const LoopAnalysis &LA,
                                   llvm::SmallVectorImpl<uint32_t> &LiveVars,
                                   bool &NeedsLastByte,
                                   int32_t AllowLoadByteIdx = -1) {
  LiveVars.clear();
  NeedsLastByte = false;
  for (uint32_t V = 0; V < LA.ModifiedVars.size(); ++V) {
    if (!LA.ModifiedVars[V] || !LA.OutsideReadVars[V]) {
      continue;
    }
    const SymVal &SV =
        LA.WrittenInHeader[V] ? LA.HeaderExitEnv[V] : LA.LatchEnv[V];
    if (SV.Kind == SymKind::Affine &&
        LA.affineDependsOnlyOnIVsAndInvariants(SV.Affine)) {
      LiveVars.push_back(V);
      continue;
    }
    if (AllowLoadByteIdx >= 0 && SV.Kind == SymKind::LoadedVal &&
        static_cast<int32_t>(SV.LoadIdx) == AllowLoadByteIdx) {
      LiveVars.push_back(V);
      NeedsLastByte = true;
      continue;
    }
    return false;
  }
  return true;
}

bool tryTransformCopy(MFunction &Func, const WasmMemInfo &MemInfo,
                      const LoopTopology &Topo, const LoopAnalysis &LA,
                      llvm::ArrayRef<MBasicBlock *> ExternalPreds) {
  const uint32_t MemBaseVarIdx = MemInfo.MemBaseVarIdx;
  if (Topo.Shape != LoopShape::PostTest1 && Topo.Shape != LoopShape::PreTest2) {
    return false;
  }
  if (LA.Loads.empty() || LA.Loads.size() != LA.Stores.size()) {
    return false;
  }
  const uint32_t N = LA.Stores.size();
  if (N != 1 && N != 2 && N != 4 && N != 8) {
    return false;
  }
  // In PreTest2, HeaderBB (BlockPos 0) runs Iters+1 times (before exit check),
  // whereas BodyBB (BlockPos 1) runs exactly Iters times. Require all memory
  // accesses (and their matched WasmCheckMemoryAccess) to live in BodyBB.
  const uint32_t ExpectedMemBlockPos =
      (Topo.Shape == LoopShape::PreTest2) ? 1u : 0u;
  for (const LoadRec &L : LA.Loads) {
    if (L.BlockPos != ExpectedMemBlockPos) {
      return false;
    }
  }
  for (const StoreRec &S : LA.Stores) {
    if (S.BlockPos != ExpectedMemBlockPos) {
      return false;
    }
  }
  llvm::SmallVector<uint32_t, 8> StoreToLoad(N, ~0u);
  llvm::SmallVector<bool, 8> LoadUsed(N, false);
  for (uint32_t I = 0; I < N; ++I) {
    const StoreRec &S = LA.Stores[I];
    uint32_t LoadIdx = ~0u;
    if (S.Val.Kind == SymKind::LoadedVal ||
        S.Val.Kind == SymKind::TruncOfLoad) {
      LoadIdx = S.Val.LoadIdx;
    } else {
      return false;
    }
    if (LoadIdx >= N || LoadUsed[LoadIdx]) {
      return false;
    }
    const LoadRec &L = LA.Loads[LoadIdx];
    if (L.Width != S.Width || L.OrderIdx >= S.OrderIdx) {
      return false;
    }
    if (S.Val.Kind == SymKind::LoadedVal &&
        L.SrcType->getKind() != S.ValType->getKind()) {
      return false;
    }
    LoadUsed[LoadIdx] = true;
    StoreToLoad[I] = LoadIdx;
  }

  ContiguousRange DstRange, SrcRange;
  llvm::SmallVector<uint32_t, 8> DstPerm, SrcPerm;
  if (!extractContiguousRange(llvm::makeArrayRef(LA.Stores), LA, DstRange,
                              DstPerm) ||
      !extractContiguousRange(llvm::makeArrayRef(LA.Loads), LA, SrcRange,
                              SrcPerm)) {
    return false;
  }
  if (DstRange.IsForward != SrcRange.IsForward ||
      DstRange.ElemWidth != SrcRange.ElemWidth ||
      DstRange.ChunkBytes != SrcRange.ChunkBytes) {
    return false;
  }
  for (uint32_t Pos = 0; Pos < N; ++Pos) {
    if (StoreToLoad[DstPerm[Pos]] != SrcPerm[Pos]) {
      return false;
    }
  }
  for (uint32_t R1 = 0; R1 < N; ++R1) {
    const StoreRec &St = LA.Stores[DstPerm[R1]];
    for (uint32_t R2 = 0; R2 < N; ++R2) {
      const LoadRec &Ld = LA.Loads[SrcPerm[R2]];
      if (St.OrderIdx < Ld.OrderIdx) {
        if (DstRange.IsForward && R1 >= R2) {
          return false;
        }
        if (!DstRange.IsForward && R1 <= R2) {
          return false;
        }
      }
    }
  }

  const bool IsPostTest = (Topo.Shape == LoopShape::PostTest1);
  CountedExitInfo CE;
  if (!matchCountedExit(Topo.HCond, Topo.HContinueOnTrue, IsPostTest, LA,
                        LA.HeaderExitEnv, LA.HeaderCmpDef, MemBaseVarIdx, CE)) {
    return false;
  }

  const uint32_t MinIters =
      std::max(kMinBulkIters, (kMinCopyBytes + DstRange.ChunkBytes - 1u) /
                                  DstRange.ChunkBytes);
  if (!canEmitCountGuard(CE, MinIters)) {
    return false;
  }

  llvm::SmallVector<uint32_t, 8> LiveVars;
  bool DummyLastByte = false;
  if (IsPostTest) {
    if (!collectLiveOutVars(LA, LA.LatchEnv, LiveVars)) {
      return false;
    }
  } else {
    if (!collectPreTestExitLiveOutVars(LA, LiveVars, DummyLastByte)) {
      return false;
    }
  }

  MBasicBlock *GuardBB = Func.createBasicBlock();
  Func.appendBlock(GuardBB);
  const bool InlinedMinCheck = tryInlineSinglePredThreshold(
      Func, Topo.HeaderBB, GuardBB, ExternalPreds, CE, MinIters);
  if (!InlinedMinCheck) {
    redirectExternalPredecessors(Func, Topo.HeaderBB, GuardBB, ExternalPreds);
  }

  MIRBuilder B(Func, GuardBB);
  uint32_t ItersVar =
      B.emitCountGuardAndIters(CE, MinIters, Topo.HeaderBB, InlinedMinCheck);

  uint32_t TotalBytesVar = ItersVar;
  if (DstRange.ChunkBytes > 1) {
    MInstruction *BytesExpr =
        isPowerOf2U32(DstRange.ChunkBytes)
            ? B.bin(OP_shl, &B.Ctx.I64Type, B.dread(ItersVar),
                    B.constI64(log2U32(DstRange.ChunkBytes)))
            : B.bin(OP_mul, &B.Ctx.I64Type, B.dread(ItersVar),
                    B.constI64(DstRange.ChunkBytes));
    TotalBytesVar = B.makeTemp(&B.Ctx.I64Type, BytesExpr);
  }

  uint32_t MemSizeVar =
      B.makeTemp(&B.Ctx.I64Type, B.loadInstanceI64(MemInfo.MemSizeOffset));

  uint32_t DstStartVar =
      emitRangeGuard(B, DstRange, TotalBytesVar, MemSizeVar, Topo.HeaderBB);
  uint32_t SrcStartVar =
      emitRangeGuard(B, SrcRange, TotalBytesVar, MemSizeVar, Topo.HeaderBB);

  // Exact overlap/direction guard:
  // - Forward copy is equivalent to std::memmove iff NOT (Src < Dst < Src + N),
  //   which is (Dst - Src - 1) <u (N - 1) -> scalar!
  // - Backward copy is equivalent to std::memmove iff NOT (Dst < Src < Dst +
  // N),
  //   which is (Src - Dst - 1) <u (N - 1) -> scalar!
  MInstruction *First =
      DstRange.IsForward ? B.dread(DstStartVar) : B.dread(SrcStartVar);
  MInstruction *Second =
      DstRange.IsForward ? B.dread(SrcStartVar) : B.dread(DstStartVar);
  MInstruction *DiffM1 =
      B.bin(OP_sub, &B.Ctx.I64Type,
            B.bin(OP_sub, &B.Ctx.I64Type, First, Second), B.constI64(1));
  MInstruction *LenM1 =
      B.bin(OP_sub, &B.Ctx.I64Type, B.dread(TotalBytesVar), B.constI64(1));
  B.brIfFallthrough(B.cmp(CmpInstruction::ICMP_ULT, DiffM1, LenM1),
                    Topo.HeaderBB);

  MInstruction *DstPtr = B.intToVoidPtr(B.bin(
      OP_add, &B.Ctx.I64Type, B.dread(MemBaseVarIdx), B.dread(DstStartVar)));
  MInstruction *SrcPtr = B.intToVoidPtr(B.bin(
      OP_add, &B.Ctx.I64Type, B.dread(MemBaseVarIdx), B.dread(SrcStartVar)));
  MInstruction *LenArg = B.dread(TotalBytesVar);
  MInstruction *Args[3] = {DstPtr, SrcPtr, LenArg};
  auto MemmoveFn =
      static_cast<void *(*)(void *, const void *, size_t)>(&std::memmove);
  B.icallVoid(reinterpret_cast<uintptr_t>(MemmoveFn), Args);

  if (!LiveVars.empty()) {
    if (IsPostTest) {
      uint32_t LastIterVar =
          B.makeTemp(&B.Ctx.I64Type, B.bin(OP_sub, &B.Ctx.I64Type,
                                           B.dread(ItersVar), B.constI64(1)));
      B.emitLiveOutUpdates(LA, LA.LatchEnv, LastIterVar, LiveVars);
    } else {
      B.emitPreTestExitUpdates(LA, ItersVar, LiveVars);
    }
  }
  B.br(Topo.Exit1);
  return true;
}

bool extractInvariantStoreVal(const StoreRec &S, const LoopAnalysis &LA,
                              bool &IsConst, uint64_t &ConstBits,
                              uint32_t &VarIdx) {
  if (S.Val.Kind == SymKind::InvariantConst) {
    IsConst = true;
    ConstBits = S.Val.ConstBits;
    return true;
  }
  if (S.Val.Kind == SymKind::InvariantVar && !LA.ModifiedVars[S.Val.VarIdx]) {
    IsConst = false;
    VarIdx = S.Val.VarIdx;
    return true;
  }
  if (S.Val.Kind == SymKind::Affine) {
    if (S.Val.Affine.isConst()) {
      IsConst = true;
      ConstBits = S.Val.Affine.Const;
      return true;
    }
    uint32_t V = ~0u, Off = 0;
    if (S.Val.Affine.isSingleVarWithCoeffOne(V, Off) && Off == 0 &&
        !LA.ModifiedVars[V]) {
      IsConst = false;
      VarIdx = V;
      return true;
    }
  }
  return false;
}

bool tryTransformFill(MFunction &Func, const WasmMemInfo &MemInfo,
                      const LoopTopology &Topo, const LoopAnalysis &LA,
                      llvm::ArrayRef<MBasicBlock *> ExternalPreds) {
  const uint32_t MemBaseVarIdx = MemInfo.MemBaseVarIdx;
  if (Topo.Shape != LoopShape::PostTest1 && Topo.Shape != LoopShape::PreTest2) {
    return false;
  }
  if (!LA.Loads.empty() || LA.Stores.empty()) {
    return false;
  }
  const uint32_t N = LA.Stores.size();
  if (N != 1 && N != 2 && N != 4 && N != 8) {
    return false;
  }
  // In PreTest2, require all stores (and matched memory checks) in BodyBB.
  const uint32_t ExpectedMemBlockPos =
      (Topo.Shape == LoopShape::PreTest2) ? 1u : 0u;
  for (const StoreRec &S : LA.Stores) {
    if (S.BlockPos != ExpectedMemBlockPos) {
      return false;
    }
  }

  bool FillIsConst = false;
  uint64_t FillConstBits = 0;
  uint32_t FillVarIdx = ~0u;
  if (!extractInvariantStoreVal(LA.Stores[0], LA, FillIsConst, FillConstBits,
                                FillVarIdx)) {
    return false;
  }
  MType *ValType = LA.Stores[0].ValType;
  for (uint32_t I = 1; I < N; ++I) {
    bool C = false;
    uint64_t Bits = 0;
    uint32_t V = ~0u;
    if (LA.Stores[I].ValType->getKind() != ValType->getKind() ||
        !extractInvariantStoreVal(LA.Stores[I], LA, C, Bits, V) ||
        C != FillIsConst || (C ? Bits != FillConstBits : V != FillVarIdx)) {
      return false;
    }
  }

  ContiguousRange DstRange;
  llvm::SmallVector<uint32_t, 8> DstPerm;
  if (!extractContiguousRange(llvm::makeArrayRef(LA.Stores), LA, DstRange,
                              DstPerm)) {
    return false;
  }

  const bool IsPostTest = (Topo.Shape == LoopShape::PostTest1);
  CountedExitInfo CE;
  if (!matchCountedExit(Topo.HCond, Topo.HContinueOnTrue, IsPostTest, LA,
                        LA.HeaderExitEnv, LA.HeaderCmpDef, MemBaseVarIdx, CE)) {
    return false;
  }

  const uint32_t MinIters =
      std::max(kMinBulkIters, (kMinFillBytes + DstRange.ChunkBytes - 1u) /
                                  DstRange.ChunkBytes);
  if (!canEmitCountGuard(CE, MinIters)) {
    return false;
  }

  llvm::SmallVector<uint32_t, 8> LiveVars;
  bool DummyLastByte = false;
  if (IsPostTest) {
    if (!collectLiveOutVars(LA, LA.LatchEnv, LiveVars)) {
      return false;
    }
  } else {
    if (!collectPreTestExitLiveOutVars(LA, LiveVars, DummyLastByte)) {
      return false;
    }
  }

  MBasicBlock *GuardBB = Func.createBasicBlock();
  Func.appendBlock(GuardBB);
  const bool InlinedMinCheck = tryInlineSinglePredThreshold(
      Func, Topo.HeaderBB, GuardBB, ExternalPreds, CE, MinIters);
  if (!InlinedMinCheck) {
    redirectExternalPredecessors(Func, Topo.HeaderBB, GuardBB, ExternalPreds);
  }

  MIRBuilder B(Func, GuardBB);
  uint32_t ItersVar =
      B.emitCountGuardAndIters(CE, MinIters, Topo.HeaderBB, InlinedMinCheck);

  uint32_t TotalBytesVar = ItersVar;
  if (DstRange.ChunkBytes > 1) {
    MInstruction *BytesExpr =
        isPowerOf2U32(DstRange.ChunkBytes)
            ? B.bin(OP_shl, &B.Ctx.I64Type, B.dread(ItersVar),
                    B.constI64(log2U32(DstRange.ChunkBytes)))
            : B.bin(OP_mul, &B.Ctx.I64Type, B.dread(ItersVar),
                    B.constI64(DstRange.ChunkBytes));
    TotalBytesVar = B.makeTemp(&B.Ctx.I64Type, BytesExpr);
  }

  uint32_t MemSizeVar =
      B.makeTemp(&B.Ctx.I64Type, B.loadInstanceI64(MemInfo.MemSizeOffset));
  uint32_t DstStartVar =
      emitRangeGuard(B, DstRange, TotalBytesVar, MemSizeVar, Topo.HeaderBB);

  MInstruction *DstPtr = B.intToVoidPtr(B.bin(
      OP_add, &B.Ctx.I64Type, B.dread(MemBaseVarIdx), B.dread(DstStartVar)));

  auto EmitFillValInt = [&](MType *IntTy) -> MInstruction * {
    if (FillIsConst) {
      return B.constInt(IntTy, FillConstBits);
    }
    MInstruction *Raw = B.dread(FillVarIdx);
    MType *SrcTy = Raw->getType();
    if (SrcTy->getKind() == IntTy->getKind()) {
      return Raw;
    }
    if (SrcTy->isFloat()) {
      return Func.createInstruction<ConversionInstruction>(
          false, *GuardBB, OP_bitcast, IntTy, Raw);
    }
    if (SrcTy->isI64() && IntTy->isI32()) {
      return B.truncI64ToI32(Raw);
    }
    if (SrcTy->isI32() && IntTy->isI64()) {
      return B.uextI32ToI64(Raw);
    }
    return Raw;
  };

  if (DstRange.ElemWidth == 1) {
    MInstruction *ByteVal =
        B.bin(OP_and, &B.Ctx.I32Type, EmitFillValInt(&B.Ctx.I32Type),
              B.constI32(0xffu));
    MInstruction *Args[3] = {DstPtr, ByteVal, B.dread(TotalBytesVar)};
    auto MemsetFn = static_cast<void *(*)(void *, int, size_t)>(&std::memset);
    B.icallVoid(reinterpret_cast<uintptr_t>(MemsetFn), Args);
  } else {
    MInstruction *ElemCount = B.dread(ItersVar);
    if (DstRange.UnrollCount > 1) {
      ElemCount = B.bin(OP_shl, &B.Ctx.I64Type, ElemCount,
                        B.constI64(log2U32(DstRange.UnrollCount)));
    }
    if (DstRange.ElemWidth == 2) {
      MInstruction *Args[3] = {DstPtr, EmitFillValInt(&B.Ctx.I32Type),
                               ElemCount};
      B.icallVoid(
          reinterpret_cast<uintptr_t>(&runtime::Instance::memSetI16OnJIT),
          Args);
    } else if (DstRange.ElemWidth == 4) {
      MInstruction *Args[3] = {DstPtr, EmitFillValInt(&B.Ctx.I32Type),
                               ElemCount};
      B.icallVoid(
          reinterpret_cast<uintptr_t>(&runtime::Instance::memSetI32OnJIT),
          Args);
    } else {
      ZEN_ASSERT(DstRange.ElemWidth == 8);
      MInstruction *Args[3] = {DstPtr, EmitFillValInt(&B.Ctx.I64Type),
                               ElemCount};
      B.icallVoid(
          reinterpret_cast<uintptr_t>(&runtime::Instance::memSetI64OnJIT),
          Args);
    }
  }

  if (!LiveVars.empty()) {
    if (IsPostTest) {
      uint32_t LastIterVar =
          B.makeTemp(&B.Ctx.I64Type, B.bin(OP_sub, &B.Ctx.I64Type,
                                           B.dread(ItersVar), B.constI64(1)));
      B.emitLiveOutUpdates(LA, LA.LatchEnv, LastIterVar, LiveVars);
    } else {
      B.emitPreTestExitUpdates(LA, ItersVar, LiveVars);
    }
  }
  B.br(Topo.Exit1);
  return true;
}

struct ByteMatchInfo {
  bool TargetIsConst = false;
  uint32_t TargetConst = 0;
  uint32_t TargetVar = ~0u;
};

// Match a continue condition equivalent to `Loads[0] != Target`.
bool matchByteScanContinueCond(
    const MInstruction *Cond, bool ContinueOnTrue, const LoopAnalysis &LA,
    const llvm::SmallVectorImpl<SymVal> &CondEnv,
    const llvm::SmallVectorImpl<const CmpInstruction *> &CmpDefs,
    uint32_t MemBaseVarIdx, ByteMatchInfo &Out) {
  unwrapCondCmp(Cond, ContinueOnTrue, CmpDefs);
  CmpInstruction::Predicate Pred = CmpInstruction::ICMP_NE;
  SymVal LHS, RHS;

  if (const auto *Cmp = llvm::dyn_cast<CmpInstruction>(Cond)) {
    if (!Cmp->getOperand<0>()->getType()->isI32()) {
      return false;
    }
    Pred = ContinueOnTrue ? Cmp->getPredicate()
                          : invertICmpPred(Cmp->getPredicate());
    LHS = evalPureWithEnv(Cmp->getOperand<0>(), CondEnv, LA.ModifiedVars,
                          LA.Loads, MemBaseVarIdx);
    RHS = evalPureWithEnv(Cmp->getOperand<1>(), CondEnv, LA.ModifiedVars,
                          LA.Loads, MemBaseVarIdx);
  } else if (Cond->getType()->isI32()) {
    Pred = ContinueOnTrue ? CmpInstruction::ICMP_NE : CmpInstruction::ICMP_EQ;
    LHS = evalPureWithEnv(Cond, CondEnv, LA.ModifiedVars, LA.Loads,
                          MemBaseVarIdx);
    RHS = SymVal::makeAffine(AffineI32::makeConst(0), Cond->getType());
  } else {
    return false;
  }

  if (Pred != CmpInstruction::ICMP_NE) {
    return false;
  }

  const SymVal *TargetSym = nullptr;
  if (LHS.Kind == SymKind::LoadedVal && LHS.LoadIdx == 0) {
    TargetSym = &RHS;
  } else if (RHS.Kind == SymKind::LoadedVal && RHS.LoadIdx == 0) {
    TargetSym = &LHS;
  } else {
    return false;
  }

  if (TargetSym->Kind == SymKind::Affine && TargetSym->Affine.isConst()) {
    Out.TargetIsConst = true;
    Out.TargetConst = TargetSym->Affine.Const;
    return true;
  }
  if (TargetSym->Kind == SymKind::Affine) {
    uint32_t V = ~0u, Off = 0;
    if (TargetSym->Affine.isSingleVarWithCoeffOne(V, Off) && Off == 0 &&
        !LA.ModifiedVars[V]) {
      Out.TargetIsConst = false;
      Out.TargetVar = V;
      return true;
    }
  }
  return false;
}

bool tryTransformByteScan(MFunction &Func, const WasmMemInfo &MemInfo,
                          const LoopTopology &Topo, const LoopAnalysis &LA,
                          llvm::ArrayRef<MBasicBlock *> ExternalPreds) {
  const uint32_t MemBaseVarIdx = MemInfo.MemBaseVarIdx;
  if (!LA.Stores.empty() || LA.Loads.size() != 1) {
    return false;
  }
  const LoadRec &Ld = LA.Loads[0];
  if (Ld.Width != 1 || !Ld.SrcType->isI8() || !Ld.DestType->isI32()) {
    return false;
  }
  int64_t Step = 0;
  if (!LA.computeAffineStep(Ld.Addr, Step) || Step != 1) {
    return false;
  }

  const bool IsBounded = (Topo.Shape == LoopShape::TwoBlockScan ||
                          Topo.Shape == LoopShape::ThreeBlockScan);
  // Bounded scans must perform their byte load in BodyBB (after HeaderBB's
  // count exit check); unbounded scans must perform it in HeaderBB (before the
  // match exit check).
  const uint32_t ExpectedLoadBlockPos = IsBounded ? 1u : 0u;
  if (Ld.BlockPos != ExpectedLoadBlockPos) {
    return false;
  }

  CountedExitInfo CE;
  ByteMatchInfo BM;
  MBasicBlock *ExitFound = nullptr;
  MBasicBlock *ExitNotFound = nullptr;
  const llvm::SmallVectorImpl<SymVal> *FoundEnv = nullptr;

  if (IsBounded) {
    if (!matchCountedExit(Topo.HCond, Topo.HContinueOnTrue,
                          /*IsPostTest=*/false, LA, LA.HeaderExitEnv,
                          LA.HeaderCmpDef, MemBaseVarIdx, CE)) {
      return false;
    }
    if (!canEmitCountGuard(CE, kMinScanBytes)) {
      return false;
    }
    if (!matchByteScanContinueCond(Topo.BCond, Topo.BContinueOnTrue, LA,
                                   LA.BodyExitEnv, LA.BodyCmpDef, MemBaseVarIdx,
                                   BM)) {
      return false;
    }
    ExitNotFound = Topo.Exit1;
    ExitFound = Topo.Exit2;
    FoundEnv = &LA.BodyExitEnv;
  } else {
    if (!matchByteScanContinueCond(Topo.HCond, Topo.HContinueOnTrue, LA,
                                   LA.HeaderExitEnv, LA.HeaderCmpDef,
                                   MemBaseVarIdx, BM)) {
      return false;
    }
    ExitFound = Topo.Exit1;
    FoundEnv = &LA.HeaderExitEnv;
  }

  if (BM.TargetIsConst) {
    if (!Ld.Sext && BM.TargetConst > 255u) {
      return false;
    }
    if (Ld.Sext && (static_cast<int32_t>(BM.TargetConst) < -128 ||
                    static_cast<int32_t>(BM.TargetConst) > 127)) {
      return false;
    }
  }

  llvm::SmallVector<uint32_t, 8> FoundLiveVars;
  if (!collectLiveOutVars(LA, *FoundEnv, FoundLiveVars,
                          /*AllowLoadByteIdx=*/0)) {
    return false;
  }
  llvm::SmallVector<uint32_t, 8> NotFoundLiveVars;
  bool NotFoundNeedsLastByte = false;
  if (IsBounded) {
    if (!collectPreTestExitLiveOutVars(LA, NotFoundLiveVars,
                                       NotFoundNeedsLastByte,
                                       /*AllowLoadByteIdx=*/0)) {
      return false;
    }
  }

  MBasicBlock *GuardBB = Func.createBasicBlock();
  MBasicBlock *FoundBB = Func.createBasicBlock();
  MBasicBlock *MissBB = Func.createBasicBlock();
  Func.appendBlock(GuardBB);
  Func.appendBlock(FoundBB);
  Func.appendBlock(MissBB);

  const bool InlinedMinCheck =
      IsBounded &&
      tryInlineSinglePredThreshold(Func, Topo.HeaderBB, GuardBB, ExternalPreds,
                                   CE, kMinScanBytes);
  if (!InlinedMinCheck) {
    redirectExternalPredecessors(Func, Topo.HeaderBB, GuardBB, ExternalPreds);
  }

  MIRBuilder B(Func, GuardBB);

  auto GetTargetI32 = [&]() -> MInstruction * {
    return BM.TargetIsConst ? B.constI32(BM.TargetConst)
                            : B.dread(BM.TargetVar);
  };

  if (!BM.TargetIsConst) {
    if (!Ld.Sext) {
      B.brIfFallthrough(
          B.cmp(CmpInstruction::ICMP_UGT, GetTargetI32(), B.constI32(255u)),
          Topo.HeaderBB);
    } else {
      MInstruction *Shifted =
          B.bin(OP_add, &B.Ctx.I32Type, GetTargetI32(), B.constI32(128u));
      B.brIfFallthrough(
          B.cmp(CmpInstruction::ICMP_UGT, Shifted, B.constI32(255u)),
          Topo.HeaderBB);
    }
  }

  uint32_t ScanLenVar = ~0u;
  uint32_t StartOffVar = ~0u;

  if (IsBounded) {
    uint32_t ItersVar = B.emitCountGuardAndIters(
        CE, kMinScanBytes, Topo.HeaderBB, InlinedMinCheck);
    uint32_t MemSizeVar =
        B.makeTemp(&B.Ctx.I64Type, B.loadInstanceI64(MemInfo.MemSizeOffset));
    ContiguousRange ScanRange;
    ScanRange.BaseAddr = Ld.Addr;
    ScanRange.BaseMemArg = Ld.MemArgOff;
    ScanRange.ElemWidth = 1;
    ScanRange.UnrollCount = 1;
    ScanRange.ChunkBytes = 1;
    ScanRange.IsForward = true;
    StartOffVar =
        emitRangeGuard(B, ScanRange, ItersVar, MemSizeVar, Topo.HeaderBB);
    ScanLenVar = ItersVar;
  } else {
    uint32_t MemSizeVar =
        B.makeTemp(&B.Ctx.I64Type, B.loadInstanceI64(MemInfo.MemSizeOffset));
    MInstruction *Addr0I32 = B.emitAffineI32(Ld.Addr);
    uint32_t Addr0Var = B.makeTemp(&B.Ctx.I64Type, B.uextI32ToI64(Addr0I32));
    StartOffVar =
        Ld.MemArgOff == 0
            ? Addr0Var
            : B.makeTemp(&B.Ctx.I64Type,
                         B.bin(OP_add, &B.Ctx.I64Type, B.dread(Addr0Var),
                               B.constI64(Ld.MemArgOff)));
    B.brIfFallthrough(B.cmp(CmpInstruction::ICMP_UGE, B.dread(StartOffVar),
                            B.dread(MemSizeVar)),
                      Topo.HeaderBB);
    uint32_t AvailMemVar = B.makeTemp(
        &B.Ctx.I64Type, B.bin(OP_sub, &B.Ctx.I64Type, B.dread(MemSizeVar),
                              B.dread(StartOffVar)));
    if (Ld.MemArgOff != 0) {
      uint32_t AvailWrapVar = B.makeTemp(
          &B.Ctx.I64Type, B.bin(OP_sub, &B.Ctx.I64Type,
                                B.constI64(0x100000000ULL), B.dread(Addr0Var)));
      MInstruction *UseMem = B.cmp(CmpInstruction::ICMP_ULT,
                                   B.dread(AvailMemVar), B.dread(AvailWrapVar));
      ScanLenVar = B.makeTemp(&B.Ctx.I64Type,
                              Func.createInstruction<SelectInstruction>(
                                  false, *GuardBB, &B.Ctx.I64Type, UseMem,
                                  B.dread(AvailMemVar), B.dread(AvailWrapVar)));
    } else {
      ScanLenVar = AvailMemVar;
    }
    B.brIfFallthrough(B.cmp(CmpInstruction::ICMP_ULT, B.dread(ScanLenVar),
                            B.constI64(kMinScanBytes)),
                      Topo.HeaderBB);
  }

  MInstruction *ScanPtr = B.intToVoidPtr(B.bin(
      OP_add, &B.Ctx.I64Type, B.dread(MemBaseVarIdx), B.dread(StartOffVar)));
  MInstruction *Args[3] = {ScanPtr, B.dread(ScanLenVar), GetTargetI32()};
  uint32_t FoundOffVar = B.icallI64(
      reinterpret_cast<uintptr_t>(&runtime::Instance::memScanByteOnJIT), Args);

  B.brIf(B.cmp(CmpInstruction::ICMP_ULT, B.dread(FoundOffVar),
               B.dread(ScanLenVar)),
         FoundBB, MissBB);

  B.setBlock(FoundBB);
  if (!FoundLiveVars.empty()) {
    uint32_t FoundByteTmp = B.makeTemp(&B.Ctx.I32Type, GetTargetI32());
    B.emitLiveOutUpdates(LA, *FoundEnv, FoundOffVar, FoundLiveVars,
                         /*LoadedByteLoadIdx=*/0, FoundByteTmp);
  }
  B.br(ExitFound);

  B.setBlock(MissBB);
  if (IsBounded) {
    if (!NotFoundLiveVars.empty()) {
      uint32_t LastByteTmp = ~0u;
      if (NotFoundNeedsLastByte) {
        MInstruction *LastOff =
            B.bin(OP_sub, &B.Ctx.I64Type,
                  B.bin(OP_add, &B.Ctx.I64Type, B.dread(StartOffVar),
                        B.dread(ScanLenVar)),
                  B.constI64(1));
        MInstruction *LastAddr =
            B.bin(OP_add, &B.Ctx.I64Type, B.dread(MemBaseVarIdx), LastOff);
        MPointerType *I8PtrTy = MPointerType::create(B.Ctx, B.Ctx.I8Type);
        MInstruction *LastPtr = Func.createInstruction<ConversionInstruction>(
            false, *MissBB, OP_inttoptr, I8PtrTy, LastAddr);
        MInstruction *LastLd = Func.createInstruction<LoadInstruction>(
            false, *MissBB, &B.Ctx.I32Type, &B.Ctx.I8Type, LastPtr, 1u, nullptr,
            0, Ld.Sext);
        LastByteTmp = B.makeTemp(&B.Ctx.I32Type, LastLd);
      }
      B.emitPreTestExitUpdates(LA, ScanLenVar, NotFoundLiveVars,
                               /*LoadedByteLoadIdx=*/0, LastByteTmp);
    }
    B.br(ExitNotFound);
  } else {
    llvm::SmallVector<std::pair<uint32_t, uint32_t>, 8> PendingIVs;
    for (uint32_t V = 0; V < LA.ModifiedVars.size(); ++V) {
      if (!LA.IsLinearIV[V] || LA.IVSteps[V] == 0) {
        continue;
      }
      MInstruction *Iter32 = B.truncI64ToI32(B.dread(ScanLenVar));
      int32_t S = LA.IVSteps[V];
      MInstruction *Delta = nullptr;
      if (S == 1) {
        Delta = Iter32;
      } else if (S == -1) {
        Delta = B.bin(OP_sub, &B.Ctx.I32Type, B.constI32(0), Iter32);
      } else {
        Delta = B.bin(OP_mul, &B.Ctx.I32Type, Iter32,
                      B.constI32(static_cast<uint32_t>(S)));
      }
      uint32_t Tmp = B.makeTemp(
          &B.Ctx.I32Type, B.bin(OP_add, &B.Ctx.I32Type, B.dread(V), Delta));
      PendingIVs.push_back({V, Tmp});
    }
    for (auto [DstVar, SrcTmp] : PendingIVs) {
      B.dassign(DstVar, B.dread(SrcTmp));
    }
    B.br(Topo.HeaderBB);
  }
  return true;
}

} // namespace

void MIRLoopIdiom::runOnMFunction(MFunction &Func) {
  if (Func.getNumBasicBlocks() < 2) {
    return;
  }

  WasmMemInfo MemInfo;
  if (!findWasmLinearMemoryInfo(Func, MemInfo)) {
    return;
  }

  const MBasicBlock *AllowedOOBBB =
      MemInfo.UseSoftMemCheck ? getOOBExceptionBB(Func) : nullptr;
  const uint32_t OrigNumBBs = Func.getNumBasicBlocks();

  for (uint32_t BBIdx = 1; BBIdx < OrigNumBBs; ++BBIdx) {
    MBasicBlock *HeaderBB = Func.getBasicBlock(BBIdx);
    LoopTopology Topo;
    if (!matchLoopTopology(Func, HeaderBB, AllowedOOBBB, Topo)) {
      continue;
    }
    llvm::SmallVector<MBasicBlock *, 4> ExternalPreds;
    if (!collectExternalPredecessors(Topo, ExternalPreds)) {
      continue;
    }
    LoopAnalysis LA;
    if (!analyzeLoop(Func, Topo, MemInfo.MemBaseVarIdx, LA)) {
      continue;
    }
    if (tryTransformCopy(Func, MemInfo, Topo, LA, ExternalPreds)) {
      continue;
    }
    if (tryTransformFill(Func, MemInfo, Topo, LA, ExternalPreds)) {
      continue;
    }
    tryTransformByteScan(Func, MemInfo, Topo, LA, ExternalPreds);
  }
}
