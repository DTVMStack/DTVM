// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "compiler/mir/pass/value_opt.h"
#include "compiler/context.h"
#include "compiler/mir/basic_block.h"
#include "compiler/mir/constants.h"
#include "compiler/mir/instruction.h"
#include "compiler/mir/instructions.h"
#include "compiler/mir/opcode.h"
#include "compiler/mir/type.h"
#include "compiler/mir/variable.h"
#include "llvm/ADT/APInt.h"
#include "llvm/ADT/BitVector.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/Hashing.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Support/Casting.h"
#include <algorithm>
#include <cstdint>
#include <limits>
#include <utility>

using namespace COMPILER;

namespace {

constexpr uint32_t kNoVar = ~0u;
constexpr size_t kMaxBetweenBlocks = 64;
constexpr uint64_t kMaxSafeMemEndOff = (1ULL << 40);
constexpr size_t kMaxDataflowWork = 2000000;
constexpr unsigned kMaxDataflowIters = 128;
constexpr size_t kMaxBlockMemEntries = 64;
// Bound non-constant variable load/store reuse distance to avoid extending
// live ranges past x86-64 GPR capacity (e.g. Keccak-f[1600] 25-lane state).
constexpr uint32_t kMaxVarMemReuseDist = 4;

struct ExprKey {
  uint16_t Kind = 0;
  uint16_t Opcode = 0;
  uint32_t Aux = 0;
  uint32_t Ops[3] = {0, 0, 0};
  uint64_t ConstVal = 0;

  bool operator==(const ExprKey &Other) const {
    return Kind == Other.Kind && Opcode == Other.Opcode && Aux == Other.Aux &&
           Ops[0] == Other.Ops[0] && Ops[1] == Other.Ops[1] &&
           Ops[2] == Other.Ops[2] && ConstVal == Other.ConstVal;
  }
};

struct MemCheckKey {
  uint32_t BaseVN = 0;
  uint32_t BoundaryVN = 0;

  bool operator==(const MemCheckKey &Other) const {
    return BaseVN == Other.BaseVN && BoundaryVN == Other.BoundaryVN;
  }
};

} // namespace

namespace llvm {

template <> struct DenseMapInfo<ExprKey> {
  static inline ExprKey getEmptyKey() {
    return ExprKey{0xFFFFu, 0xFFFFu, 0xFFFFFFFFu, {0, 0, 0}, 0};
  }
  static inline ExprKey getTombstoneKey() {
    return ExprKey{0xFFFEu, 0xFFFFu, 0xFFFFFFFFu, {0, 0, 0}, 0};
  }
  static unsigned getHashValue(const ExprKey &K) {
    return static_cast<unsigned>(hash_combine(K.Kind, K.Opcode, K.Aux, K.Ops[0],
                                              K.Ops[1], K.Ops[2], K.ConstVal));
  }
  static bool isEqual(const ExprKey &LHS, const ExprKey &RHS) {
    return LHS == RHS;
  }
};

template <> struct DenseMapInfo<MemCheckKey> {
  static inline MemCheckKey getEmptyKey() {
    return MemCheckKey{0xFFFFFFFFu, 0xFFFFFFFFu};
  }
  static inline MemCheckKey getTombstoneKey() {
    return MemCheckKey{0xFFFFFFFEu, 0xFFFFFFFEu};
  }
  static unsigned getHashValue(const MemCheckKey &K) {
    return static_cast<unsigned>(hash_combine(K.BaseVN, K.BoundaryVN));
  }
  static bool isEqual(const MemCheckKey &LHS, const MemCheckKey &RHS) {
    return LHS == RHS;
  }
};

} // namespace llvm

namespace {

bool isPureNontrappingKindAndOpcode(const MInstruction *Inst) {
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
    return true;
  }
  case MInstruction::CONVERSION: {
    const Opcode Opc = Inst->getOpcode();
    return Opc != OP_wasm_fptosi && Opc != OP_wasm_fptoui;
  }
  default:
    return false;
  }
}

bool isPureNontrappingTree(const MInstruction *Inst) {
  if (!Inst) {
    return true;
  }
  if (!isPureNontrappingKindAndOpcode(Inst)) {
    return false;
  }
  for (OperandNum I = 0, E = Inst->getNumOperands(); I != E; ++I) {
    if (!isPureNontrappingTree(Inst->getOperand(I))) {
      return false;
    }
  }
  return true;
}

bool exprMayTrap(const MInstruction *Inst) {
  if (!Inst) {
    return false;
  }
  const Opcode Opc = Inst->getOpcode();
  if (Opc == OP_udiv || Opc == OP_urem || Opc == OP_sdiv || Opc == OP_srem ||
      Opc == OP_wasm_fptosi || Opc == OP_wasm_fptoui) {
    return true;
  }
  if (Opc >= OP_OVERFLOW_BIN_EXPR_START && Opc <= OP_OVERFLOW_BIN_EXPR_END) {
    return true;
  }
  if (Inst->getKind() == MInstruction::OVERFLOW_I128_BINARY ||
      Inst->getKind() == MInstruction::EVM_UDIV128_BY64 ||
      Inst->getKind() == MInstruction::WASM_CHECK) {
    return true;
  }
  for (OperandNum I = 0, E = Inst->getNumOperands(); I != E; ++I) {
    if (exprMayTrap(Inst->getOperand(I))) {
      return true;
    }
  }
  if (const auto *Ld = llvm::dyn_cast<LoadInstruction>(Inst)) {
    if (exprMayTrap(Ld->getIndex())) {
      return true;
    }
  } else if (const auto *St = llvm::dyn_cast<StoreInstruction>(Inst)) {
    if (exprMayTrap(St->getIndex())) {
      return true;
    }
  } else if (const auto *IC = llvm::dyn_cast<ICallInstruction>(Inst)) {
    if (exprMayTrap(IC->getCalleeAddr())) {
      return true;
    }
  }
  return false;
}

bool containsOpcode(const MInstruction *Inst, Opcode TargetOpc) {
  if (!Inst) {
    return false;
  }
  if (Inst->getOpcode() == TargetOpc) {
    return true;
  }
  for (OperandNum I = 0, E = Inst->getNumOperands(); I != E; ++I) {
    if (containsOpcode(Inst->getOperand(I), TargetOpc)) {
      return true;
    }
  }
  if (const auto *Ld = llvm::dyn_cast<LoadInstruction>(Inst)) {
    return containsOpcode(Ld->getIndex(), TargetOpc);
  }
  if (const auto *St = llvm::dyn_cast<StoreInstruction>(Inst)) {
    return containsOpcode(St->getIndex(), TargetOpc);
  }
  if (const auto *Chk =
          llvm::dyn_cast<WasmCheckMemoryAccessInstruction>(Inst)) {
    return containsOpcode(Chk->getBase(), TargetOpc);
  }
  if (const auto *IC = llvm::dyn_cast<ICallInstruction>(Inst)) {
    return containsOpcode(IC->getCalleeAddr(), TargetOpc);
  }
  return false;
}

bool containsCall(const MInstruction *Inst) {
  if (!Inst) {
    return false;
  }
  if (Inst->getKind() == MInstruction::CALL) {
    return true;
  }
  for (OperandNum I = 0, E = Inst->getNumOperands(); I != E; ++I) {
    if (containsCall(Inst->getOperand(I))) {
      return true;
    }
  }
  if (const auto *Ld = llvm::dyn_cast<LoadInstruction>(Inst)) {
    return containsCall(Ld->getIndex());
  }
  if (const auto *St = llvm::dyn_cast<StoreInstruction>(Inst)) {
    return containsCall(St->getIndex());
  }
  if (const auto *Chk =
          llvm::dyn_cast<WasmCheckMemoryAccessInstruction>(Inst)) {
    return containsCall(Chk->getBase());
  }
  return false;
}

bool containsAddOrSub(const MInstruction *Inst) {
  if (!Inst) {
    return false;
  }
  if (Inst->getOpcode() == OP_add || Inst->getOpcode() == OP_sub) {
    return true;
  }
  for (OperandNum I = 0, E = Inst->getNumOperands(); I != E; ++I) {
    if (containsAddOrSub(Inst->getOperand(I))) {
      return true;
    }
  }
  return false;
}

bool isSafeToDropRHS(
    const MInstruction *RHS, bool BlockHasCarryChain,
    const llvm::SmallPtrSetImpl<const MInstruction *> &PinnedSharedExprs) {
  if (!RHS) {
    return false;
  }
  if (PinnedSharedExprs.contains(RHS)) {
    return false;
  }
  if (!isPureNontrappingTree(RHS)) {
    return false;
  }
  if (BlockHasCarryChain && containsAddOrSub(RHS)) {
    return false;
  }
  return true;
}

template <typename Fn>
void collectDreadsInExpr(const MInstruction *Inst, Fn &&OnVar) {
  if (!Inst || Inst->getKind() == MInstruction::PHI) {
    return;
  }
  if (const auto *Dr = llvm::dyn_cast<DreadInstruction>(Inst)) {
    OnVar(Dr->getVarIdx());
    return;
  }
  for (OperandNum I = 0, E = Inst->getNumOperands(); I != E; ++I) {
    collectDreadsInExpr(Inst->getOperand(I), OnVar);
  }
  if (const auto *Ld = llvm::dyn_cast<LoadInstruction>(Inst)) {
    collectDreadsInExpr(Ld->getIndex(), OnVar);
  } else if (const auto *St = llvm::dyn_cast<StoreInstruction>(Inst)) {
    collectDreadsInExpr(St->getIndex(), OnVar);
  } else if (const auto *Chk =
                 llvm::dyn_cast<WasmCheckMemoryAccessInstruction>(Inst)) {
    collectDreadsInExpr(Chk->getBase(), OnVar);
  } else if (const auto *IC = llvm::dyn_cast<ICallInstruction>(Inst)) {
    collectDreadsInExpr(IC->getCalleeAddr(), OnVar);
  }
}

bool matchIntConst(const MInstruction *Inst, llvm::APInt &Val) {
  const auto *C = llvm::dyn_cast_or_null<ConstantInstruction>(Inst);
  if (!C || !C->getType()->isInteger()) {
    return false;
  }
  const auto *CI = llvm::dyn_cast<MConstantInt>(&C->getConstant());
  if (!CI) {
    return false;
  }
  Val = CI->getValue();
  return true;
}

bool evalICmp(CmpInstruction::Predicate Pred, const llvm::APInt &LHS,
              const llvm::APInt &RHS) {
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
    return false;
  }
}

unsigned exprCost(const MInstruction *Inst, unsigned Depth = 0) {
  if (!Inst || Depth > 6) {
    return 0;
  }
  switch (Inst->getKind()) {
  case MInstruction::CONSTANT:
  case MInstruction::DREAD:
    return 0;
  case MInstruction::CONVERSION: {
    const Opcode Opc = Inst->getOpcode();
    if (Opc == OP_inttoptr || Opc == OP_ptrtoint) {
      return exprCost(Inst->getOperand<0>(), Depth + 1);
    }
    unsigned Cost = (Opc == OP_sitofp || Opc == OP_uitofp) ? 2 : 1;
    return Cost + exprCost(Inst->getOperand<0>(), Depth + 1);
  }
  case MInstruction::UNARY: {
    const Opcode Opc = Inst->getOpcode();
    unsigned Cost = (Opc == OP_clz || Opc == OP_ctz || Opc == OP_popcnt ||
                     Opc == OP_fpsqrt || Opc == OP_fpround_ceil ||
                     Opc == OP_fpround_floor || Opc == OP_fpround_trunc ||
                     Opc == OP_fpround_nearest)
                        ? 2
                        : 1;
    return Cost + exprCost(Inst->getOperand<0>(), Depth + 1);
  }
  case MInstruction::BINARY: {
    const Opcode Opc = Inst->getOpcode();
    unsigned Cost = (Opc == OP_mul || Opc == OP_fpdiv || Opc == OP_fpmin ||
                     Opc == OP_fpmax || Opc == OP_fpcopysign)
                        ? 2
                        : 1;
    return Cost + exprCost(Inst->getOperand<0>(), Depth + 1) +
           exprCost(Inst->getOperand<1>(), Depth + 1);
  }
  case MInstruction::CMP:
    return 1 + exprCost(Inst->getOperand<0>(), Depth + 1) +
           exprCost(Inst->getOperand<1>(), Depth + 1);
  case MInstruction::SELECT:
    return 2 + exprCost(Inst->getOperand<0>(), Depth + 1) +
           exprCost(Inst->getOperand<1>(), Depth + 1) +
           exprCost(Inst->getOperand<2>(), Depth + 1);
  default:
    return 0;
  }
}

bool typesMatchForVarReplace(const MType *VarTy, const MType *ExprTy) {
  if (!VarTy || !ExprTy) {
    return false;
  }
  if (VarTy->getKind() != ExprTy->getKind()) {
    return false;
  }
  if (VarTy->isPointer()) {
    return VarTy == ExprTy;
  }
  return true;
}

void removeEdgeAndPhiIncomings(MBasicBlock &From, MBasicBlock *To) {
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

class ValueOptImpl {
public:
  explicit ValueOptImpl(MFunction &Func)
      : F(Func), Ctx(Func.getContext()), NumVars(Func.getNumVariables()) {
#ifdef ZEN_ENABLE_EVM_GAS_REGISTER
    ProtectedVar = Func.getGasRegisterVarIdx();
#endif
  }

  void run() {
    if (F.getNumBasicBlocks() == 0) {
      return;
    }
    computeCFGAndRPO();
    if (RPOBlocks.empty()) {
      return;
    }
    computeDominators();
    runDomTreeValueOpt();
    if (foldConstBranches()) {
      computeCFGAndRPO();
    }
    runDeadDassignElim();
    for (MBasicBlock *BB : FoldedBlocks)
      selectFoldedDiamond(BB);
  }

private:
  llvm::SmallVector<MBasicBlock *, 4> FoldedBlocks;
  MFunction &F;
  CompileContext &Ctx;
  uint32_t NumVars = 0;
  uint32_t ProtectedVar = kNoVar;

  llvm::SmallVector<MBasicBlock *, 32> RPOBlocks;
  llvm::SmallVector<int32_t, 32> RPOIdxByBB;
  llvm::SmallVector<llvm::SmallVector<uint32_t, 4>, 32> TrueSuccs;
  llvm::SmallVector<llvm::SmallVector<uint32_t, 4>, 32> TruePreds;
  llvm::SmallVector<uint8_t, 32> BlockHasCarryChain;
  llvm::SmallVector<uint8_t, 32> BlockHasCall;
  llvm::SmallVector<llvm::SmallVector<uint32_t, 8>, 32> BlockModVars;
  llvm::SmallVector<llvm::SmallVector<uint32_t, 4>, 32> BlockNonTermTargets;
  llvm::SmallVector<llvm::SmallVector<uint32_t, 8>, 32>
      BlockPostMidBranchModVars;
  llvm::SmallVector<uint8_t, 32> BlockPostMidBranchHasCall;
  llvm::SmallVector<uint8_t, 64> VarModifiedAnywhere;

  llvm::SmallVector<int32_t, 32> IDom;
  llvm::SmallVector<llvm::SmallVector<uint32_t, 4>, 32> DomChildren;

  // Scoped VN state
  uint32_t NextVN = 1;
  llvm::SmallVector<uint32_t, 64> CurVarVN;
  llvm::SmallVector<const ConstantInstruction *, 64> CurVarConst;

  struct VarPair {
    uint32_t Primary = kNoVar;
    uint32_t Backup = kNoVar;
  };
  llvm::DenseMap<uint32_t, VarPair> VNToVar;

  struct ExprEntry {
    uint32_t VN = 0;
    uint32_t DefRPO = 0;
  };
  llvm::DenseMap<ExprKey, ExprEntry> ExprTable;

  struct MemCheckEntry {
    uint64_t MaxEndOff = 0;
    uint32_t DefRPO = 0;
    size_t StmtIdx = 0;
    WasmCheckMemoryAccessInstruction *DefChk = nullptr;
  };
  llvm::DenseMap<MemCheckKey, MemCheckEntry> MemCheckTable;

  struct SharedExprInfo {
    uint32_t AssignVar = kNoVar;
    uint32_t AssignVN = 0;
    uint32_t ExprVN = 0;
  };
  llvm::DenseMap<const MInstruction *, SharedExprInfo> FuncSeenExprs;
  llvm::SmallPtrSet<const MInstruction *, 16> PinnedSharedExprs;
  llvm::SmallPtrSet<const MInstruction *, 16> PinnedPhiExprs;
  llvm::SmallPtrSet<const MInstruction *, 16> SharedTrees;

  // Undo logs for dominator tree scoping
  struct VarUndo {
    uint32_t VarIdx;
    uint32_t OldVN;
    const ConstantInstruction *OldConst;
  };
  struct VNToVarUndo {
    uint32_t VN;
    bool HadOld;
    VarPair OldPair;
  };
  struct ExprUndo {
    ExprKey Key;
    bool HadOld;
    ExprEntry OldEntry;
  };
  struct MemCheckUndo {
    MemCheckKey Key;
    bool HadOld;
    MemCheckEntry OldEntry;
  };
  struct SeenExprUndo {
    const MInstruction *Inst;
    bool HadOld;
    SharedExprInfo OldInfo;
  };

  llvm::SmallVector<VarUndo, 64> VarUndoStack;
  llvm::SmallVector<VNToVarUndo, 64> VNToVarUndoStack;
  llvm::SmallVector<ExprUndo, 64> ExprUndoStack;
  llvm::SmallVector<MemCheckUndo, 32> MemCheckUndoStack;
  llvm::SmallVector<SeenExprUndo, 64> SeenExprUndoStack;

  // Per-statement and per-block state
  llvm::DenseMap<const MInstruction *, uint32_t> PhiVNs;
  llvm::DenseMap<const MInstruction *, uint32_t> StmtVisitedVN;

  struct SubexprDef {
    MInstruction *ParentStmt = nullptr;
    MInstruction *ParentInst = nullptr;
    OperandNum Slot = 0;
    MInstruction *Expr = nullptr;
  };
  llvm::DenseMap<uint32_t, SubexprDef> BlockSubexprDefs;
  llvm::SmallVector<std::pair<MInstruction *, MInstruction *>, 8>
      PendingInserts;

  // Deterministic intra-block memory-value reuse table (LLVM
  // EarlyCSE-inspired). Constants forward unconditionally (zero register
  // pressure); live-variable reuse is bounded by kMaxVarMemReuseDist statements
  // to avoid spilling.
  struct MemLocEntry {
    uint32_t BaseVN = 0;
    uint32_t IndexVN = 0;
    uint32_t Scale = 1;
    uint32_t IndexTyKind = 0;
    int64_t Off = 0;
    uint8_t Width = 0;
    uint8_t SrcTyKind = 0;
    uint8_t DestTyKind = 0;
    bool BaseIsIntToPtr = false;
    bool IsStore = false;
    bool Sext = false;

    uint32_t ValVN = 0;
    const ConstantInstruction *ConstInst = nullptr;
    uint32_t StmtSeq = 0;
  };
  llvm::SmallVector<MemLocEntry, 16> MemEntries;
  uint32_t CurStmtSeq = 0;
  const MInstruction *PendingDassignLoadInst = nullptr;
  size_t PendingDassignLoadIdx = ~size_t(0);

  static void collectTrueSuccs(MBasicBlock *BB,
                               llvm::SmallVectorImpl<MBasicBlock *> &Out,
                               bool RepairMissingEdges = false) {
    Out.clear();
    auto addUnique = [&](MBasicBlock *T, bool FromInst) {
      if (T && std::find(Out.begin(), Out.end(), T) == Out.end()) {
        if (FromInst && RepairMissingEdges) {
          BB->addSuccessor(T);
        }
        Out.push_back(T);
      }
    };
    for (MBasicBlock *Succ : BB->successors()) {
      addUnique(Succ, false);
    }
    for (const MInstruction *S : *BB) {
      if (const auto *Br = llvm::dyn_cast<BrInstruction>(S)) {
        addUnique(const_cast<MBasicBlock *>(Br->getTargetBlock()), true);
      } else if (const auto *BI = llvm::dyn_cast<BrIfInstruction>(S)) {
        addUnique(const_cast<MBasicBlock *>(BI->getTrueBlock()), true);
        if (BI->hasFalseBlock()) {
          addUnique(const_cast<MBasicBlock *>(BI->getFalseBlock()), true);
        }
      } else if (const auto *Sw = llvm::dyn_cast<SwitchInstruction>(S)) {
        addUnique(const_cast<MBasicBlock *>(Sw->getDefaultBlock()), true);
        for (uint32_t K = 0; K < Sw->getNumCases(); ++K) {
          addUnique(const_cast<MBasicBlock *>(Sw->getCaseBlock(K)), true);
        }
      }
    }
  }

  void computeCFGAndRPO() {
    const uint32_t NumBBs = F.getNumBasicBlocks();
    RPOBlocks.clear();
    RPOIdxByBB.assign(NumBBs, -1);
    BlockHasCarryChain.assign(NumBBs, 0);

    MBasicBlock *EntryBB = F.getEntryBasicBlock();
    llvm::SmallVector<uint8_t, 32> Visited(NumBBs, 0);
    llvm::SmallVector<MBasicBlock *, 32> PostOrder;

    struct Frame {
      MBasicBlock *BB;
      llvm::SmallVector<MBasicBlock *, 4> Succs;
      size_t NextIdx = 0;
    };
    llvm::SmallVector<Frame, 32> Stack;
    Visited[EntryBB->getIdx()] = 1;
    Frame EntryFrame;
    EntryFrame.BB = EntryBB;
    collectTrueSuccs(EntryBB, EntryFrame.Succs, true);
    Stack.push_back(std::move(EntryFrame));

    while (!Stack.empty()) {
      auto &Top = Stack.back();
      if (Top.NextIdx < Top.Succs.size()) {
        MBasicBlock *Succ = Top.Succs[Top.NextIdx++];
        if (Succ && !Visited[Succ->getIdx()]) {
          Visited[Succ->getIdx()] = 1;
          Frame NextFrame;
          NextFrame.BB = Succ;
          collectTrueSuccs(Succ, NextFrame.Succs, true);
          Stack.push_back(std::move(NextFrame));
        }
      } else {
        PostOrder.push_back(Top.BB);
        Stack.pop_back();
      }
    }

    const uint32_t NumReach = static_cast<uint32_t>(PostOrder.size());
    RPOBlocks.reserve(NumReach);
    for (uint32_t I = NumReach; I > 0; --I) {
      MBasicBlock *BB = PostOrder[I - 1];
      RPOIdxByBB[BB->getIdx()] = static_cast<int32_t>(RPOBlocks.size());
      RPOBlocks.push_back(BB);
    }

    TrueSuccs.assign(NumReach, {});
    TruePreds.assign(NumReach, {});
    llvm::SmallVector<MBasicBlock *, 8> TmpSuccs;
    for (uint32_t R = 0; R < NumReach; ++R) {
      collectTrueSuccs(RPOBlocks[R], TmpSuccs);
      for (MBasicBlock *Succ : TmpSuccs) {
        const int32_t SR = RPOIdxByBB[Succ->getIdx()];
        if (SR >= 0) {
          TrueSuccs[R].push_back(static_cast<uint32_t>(SR));
          if (std::find(TruePreds[SR].begin(), TruePreds[SR].end(), R) ==
              TruePreds[SR].end()) {
            TruePreds[SR].push_back(R);
          }
        }
      }
    }

    BlockHasCall.assign(NumReach, 0);
    BlockModVars.assign(NumReach, {});
    BlockNonTermTargets.assign(NumReach, {});
    BlockPostMidBranchModVars.assign(NumReach, {});
    BlockPostMidBranchHasCall.assign(NumReach, 0);
    VarModifiedAnywhere.assign(NumVars, 0);
    llvm::SmallVector<uint8_t, 64> ModSeen(NumVars, 0);
    llvm::SmallVector<uint8_t, 64> PostMidModSeen(NumVars, 0);
    llvm::SmallVector<uint32_t, 16> ModResetList;
    llvm::SmallVector<uint32_t, 16> PostMidResetList;

    for (uint32_t R = 0; R < NumReach; ++R) {
      MBasicBlock *BB = RPOBlocks[R];
      const uint32_t BBIdx = BB->getIdx();
      const size_t NStmts = BB->getNumStatements();
      bool SeenMidBranch = false;

      for (size_t SI = 0; SI < NStmts; ++SI) {
        const MInstruction *Stmt = BB->begin()[SI];
        if (containsOpcode(Stmt, OP_adc) || containsOpcode(Stmt, OP_sbb)) {
          BlockHasCarryChain[BBIdx] = 1;
        }
        if (containsCall(Stmt)) {
          BlockHasCall[R] = 1;
          if (SeenMidBranch) {
            BlockPostMidBranchHasCall[R] = 1;
          }
        }
        if (const auto *DA = llvm::dyn_cast<DassignInstruction>(Stmt)) {
          const uint32_t V = DA->getVarIdx();
          VarModifiedAnywhere[V] = 1;
          if (!ModSeen[V]) {
            ModSeen[V] = 1;
            ModResetList.push_back(V);
            BlockModVars[R].push_back(V);
          }
          if (SeenMidBranch && !PostMidModSeen[V]) {
            PostMidModSeen[V] = 1;
            PostMidResetList.push_back(V);
            BlockPostMidBranchModVars[R].push_back(V);
          }
        }
        if (SI + 1 < NStmts) {
          auto addNonTermTarget = [&](const MBasicBlock *T) {
            if (!T) {
              return;
            }
            const int32_t TR = RPOIdxByBB[T->getIdx()];
            if (TR >= 0 && std::find(BlockNonTermTargets[R].begin(),
                                     BlockNonTermTargets[R].end(),
                                     static_cast<uint32_t>(TR)) ==
                               BlockNonTermTargets[R].end()) {
              BlockNonTermTargets[R].push_back(static_cast<uint32_t>(TR));
            }
          };
          if (const auto *Br = llvm::dyn_cast<BrInstruction>(Stmt)) {
            SeenMidBranch = true;
            addNonTermTarget(Br->getTargetBlock());
          } else if (const auto *BI = llvm::dyn_cast<BrIfInstruction>(Stmt)) {
            SeenMidBranch = true;
            addNonTermTarget(BI->getTrueBlock());
            if (BI->hasFalseBlock()) {
              addNonTermTarget(BI->getFalseBlock());
            }
          } else if (const auto *Sw = llvm::dyn_cast<SwitchInstruction>(Stmt)) {
            SeenMidBranch = true;
            addNonTermTarget(Sw->getDefaultBlock());
            for (uint32_t K = 0; K < Sw->getNumCases(); ++K) {
              addNonTermTarget(Sw->getCaseBlock(K));
            }
          }
        }
      }
      for (uint32_t V : ModResetList) {
        ModSeen[V] = 0;
      }
      ModResetList.clear();
      for (uint32_t V : PostMidResetList) {
        PostMidModSeen[V] = 0;
      }
      PostMidResetList.clear();
    }
  }

  void computeDominators() {
    const uint32_t N = static_cast<uint32_t>(RPOBlocks.size());
    IDom.assign(N, -1);
    DomChildren.assign(N, {});
    IDom[0] = 0;
    if (N <= 1) {
      return;
    }

    auto Intersect = [&](int32_t B1, int32_t B2) {
      int32_t F1 = B1;
      int32_t F2 = B2;
      while (F1 != F2) {
        while (F1 > F2) {
          F1 = IDom[F1];
        }
        while (F2 > F1) {
          F2 = IDom[F2];
        }
      }
      return F1;
    };

    bool Changed = true;
    while (Changed) {
      Changed = false;
      for (uint32_t B = 1; B < N; ++B) {
        int32_t NewIDom = -1;
        for (uint32_t P : TruePreds[B]) {
          if (IDom[P] < 0) {
            continue;
          }
          if (NewIDom < 0) {
            NewIDom = static_cast<int32_t>(P);
          } else {
            NewIDom = Intersect(static_cast<int32_t>(P), NewIDom);
          }
        }
        if (NewIDom >= 0 && IDom[B] != NewIDom) {
          IDom[B] = NewIDom;
          Changed = true;
        }
      }
    }

    for (uint32_t B = 1; B < N; ++B) {
      if (IDom[B] >= 0) {
        DomChildren[IDom[B]].push_back(B);
      }
    }
  }

  struct ScopeMark {
    size_t VarMark;
    size_t VNToVarMark;
    size_t ExprMark;
    size_t MemCheckMark;
    size_t SeenExprMark;
  };

  ScopeMark pushScope() const {
    return {VarUndoStack.size(), VNToVarUndoStack.size(), ExprUndoStack.size(),
            MemCheckUndoStack.size(), SeenExprUndoStack.size()};
  }

  void popScope(const ScopeMark &M) {
    while (VarUndoStack.size() > M.VarMark) {
      const VarUndo &U = VarUndoStack.back();
      CurVarVN[U.VarIdx] = U.OldVN;
      CurVarConst[U.VarIdx] = U.OldConst;
      VarUndoStack.pop_back();
    }
    while (VNToVarUndoStack.size() > M.VNToVarMark) {
      const VNToVarUndo &U = VNToVarUndoStack.back();
      if (U.HadOld) {
        VNToVar[U.VN] = U.OldPair;
      } else {
        VNToVar.erase(U.VN);
      }
      VNToVarUndoStack.pop_back();
    }
    while (ExprUndoStack.size() > M.ExprMark) {
      const ExprUndo &U = ExprUndoStack.back();
      if (U.HadOld) {
        ExprTable[U.Key] = U.OldEntry;
      } else {
        ExprTable.erase(U.Key);
      }
      ExprUndoStack.pop_back();
    }
    while (MemCheckUndoStack.size() > M.MemCheckMark) {
      const MemCheckUndo &U = MemCheckUndoStack.back();
      if (U.HadOld) {
        MemCheckTable[U.Key] = U.OldEntry;
      } else {
        MemCheckTable.erase(U.Key);
      }
      MemCheckUndoStack.pop_back();
    }
    while (SeenExprUndoStack.size() > M.SeenExprMark) {
      const SeenExprUndo &U = SeenExprUndoStack.back();
      if (U.HadOld) {
        FuncSeenExprs[U.Inst] = U.OldInfo;
      } else {
        FuncSeenExprs.erase(U.Inst);
      }
      SeenExprUndoStack.pop_back();
    }
  }

  void setVarState(uint32_t VarIdx, uint32_t NewVN,
                   const ConstantInstruction *NewConst) {
    if (CurVarVN[VarIdx] == NewVN && CurVarConst[VarIdx] == NewConst) {
      return;
    }
    VarUndoStack.push_back({VarIdx, CurVarVN[VarIdx], CurVarConst[VarIdx]});
    CurVarVN[VarIdx] = NewVN;
    CurVarConst[VarIdx] = NewConst;
  }

  void bindVNToVar(uint32_t VN, uint32_t VarIdx) {
    if (VN == 0 || VarIdx == ProtectedVar) {
      return;
    }
    auto It = VNToVar.find(VN);
    if (It == VNToVar.end()) {
      VNToVarUndoStack.push_back({VN, false, {}});
      VNToVar[VN] = {VarIdx, kNoVar};
      return;
    }
    const VarPair Old = It->second;
    const bool PrimaryValid =
        Old.Primary != kNoVar && CurVarVN[Old.Primary] == VN;
    const bool BackupValid = Old.Backup != kNoVar && CurVarVN[Old.Backup] == VN;
    if (Old.Primary == VarIdx || Old.Backup == VarIdx) {
      return;
    }
    if (!PrimaryValid) {
      VNToVarUndoStack.push_back({VN, true, Old});
      It->second.Primary = VarIdx;
      if (!BackupValid) {
        It->second.Backup = kNoVar;
      }
    } else if (!BackupValid) {
      VNToVarUndoStack.push_back({VN, true, Old});
      It->second.Backup = VarIdx;
    }
  }

  uint32_t getValidVarForVN(uint32_t VN, const MType *ExpectedTy) const {
    if (VN == 0) {
      return kNoVar;
    }
    auto It = VNToVar.find(VN);
    if (It == VNToVar.end()) {
      return kNoVar;
    }
    auto checkVar = [&](uint32_t V) -> bool {
      if (V == kNoVar || V == ProtectedVar || CurVarVN[V] != VN) {
        return false;
      }
      return typesMatchForVarReplace(F.getVariableType(V), ExpectedTy);
    };
    if (checkVar(It->second.Primary)) {
      return It->second.Primary;
    }
    if (checkVar(It->second.Backup)) {
      return It->second.Backup;
    }
    return kNoVar;
  }

  void setExprEntry(const ExprKey &K, const ExprEntry &E) {
    auto It = ExprTable.find(K);
    if (It == ExprTable.end()) {
      ExprUndoStack.push_back({K, false, {}});
      ExprTable[K] = E;
    } else {
      ExprUndoStack.push_back({K, true, It->second});
      It->second = E;
    }
  }

  void setMemCheckEntry(const MemCheckKey &K, const MemCheckEntry &E) {
    auto It = MemCheckTable.find(K);
    if (It == MemCheckTable.end()) {
      MemCheckUndoStack.push_back({K, false, {}});
      MemCheckTable[K] = E;
    } else {
      MemCheckUndoStack.push_back({K, true, It->second});
      It->second = E;
    }
  }

  void clearMemChecksScoped() {
    if (MemCheckTable.empty()) {
      return;
    }
    // Sort keys deterministically before erasing (not required for semantics,
    // keeps undo stack deterministic).
    llvm::SmallVector<MemCheckKey, 8> Keys;
    Keys.reserve(MemCheckTable.size());
    for (const auto &KV : MemCheckTable) {
      Keys.push_back(KV.first);
    }
    std::sort(Keys.begin(), Keys.end(),
              [](const MemCheckKey &A, const MemCheckKey &B) {
                return std::tie(A.BaseVN, A.BoundaryVN) <
                       std::tie(B.BaseVN, B.BoundaryVN);
              });
    for (const MemCheckKey &K : Keys) {
      auto It = MemCheckTable.find(K);
      MemCheckUndoStack.push_back({K, true, It->second});
      MemCheckTable.erase(It);
    }
  }

  void recordFuncSeenExpr(const MInstruction *Inst,
                          const SharedExprInfo &Info) {
    auto It = FuncSeenExprs.find(Inst);
    if (It == FuncSeenExprs.end()) {
      SeenExprUndoStack.push_back({Inst, false, {}});
      FuncSeenExprs[Inst] = Info;
    } else {
      SeenExprUndoStack.push_back({Inst, true, It->second});
      It->second = Info;
    }
  }

  void invalidateOnMergeEntry(uint32_t ChildRPO, uint32_t IDomRPO) {
    const bool IDomHasMidBranch = !BlockNonTermTargets[IDomRPO].empty();
    const bool IsSinglePredFromIDom =
        (ChildRPO != 0 && TruePreds[ChildRPO].size() == 1 &&
         TruePreds[ChildRPO][0] == IDomRPO);
    const bool IsDirectNonTermTarget =
        (std::find(BlockNonTermTargets[IDomRPO].begin(),
                   BlockNonTermTargets[IDomRPO].end(),
                   ChildRPO) != BlockNonTermTargets[IDomRPO].end());

    // If single predecessor == IDom and not targeted by a mid-block branch in
    // IDom, zero invalidation needed.
    if (IsSinglePredFromIDom && !IsDirectNonTermTarget) {
      return;
    }

    // Collect blocks reachable backwards from ChildRPO's predecessors stopping
    // at IDomRPO.
    llvm::SmallVector<uint32_t, 16> BetweenRPOs;
    llvm::SmallVector<uint8_t, 32> Visited(RPOBlocks.size(), 0);
    llvm::SmallVector<uint32_t, 16> Work;
    bool BudgetExceeded = (ChildRPO == 0);

    if (!BudgetExceeded && !IsSinglePredFromIDom) {
      Visited[IDomRPO] = 1;
      for (uint32_t P : TruePreds[ChildRPO]) {
        if (P != IDomRPO && !Visited[P]) {
          Visited[P] = 1;
          Work.push_back(P);
        }
      }
      while (!Work.empty()) {
        const uint32_t R = Work.pop_back_val();
        BetweenRPOs.push_back(R);
        if (BetweenRPOs.size() > kMaxBetweenBlocks) {
          BudgetExceeded = true;
          break;
        }
        for (uint32_t P : TruePreds[R]) {
          if (P != IDomRPO && !Visited[P]) {
            Visited[P] = 1;
            Work.push_back(P);
          }
        }
      }
    }

    if (BudgetExceeded) {
      for (uint32_t V = 0; V < NumVars; ++V) {
        if (VarModifiedAnywhere[V]) {
          setVarState(V, ++NextVN, nullptr);
        }
      }
      clearMemChecksScoped();
      return;
    }

    std::sort(BetweenRPOs.begin(), BetweenRPOs.end());
    llvm::SmallVector<uint32_t, 16> ClobberedVars;
    llvm::SmallVector<uint8_t, 64> ClobberedSeen(NumVars, 0);
    bool SawCall = false;

    for (uint32_t R : BetweenRPOs) {
      if (BlockHasCall[R]) {
        SawCall = true;
      }
      for (uint32_t V : BlockModVars[R]) {
        if (!ClobberedSeen[V]) {
          ClobberedSeen[V] = 1;
          ClobberedVars.push_back(V);
        }
      }
    }
    if (IDomHasMidBranch) {
      if (BlockPostMidBranchHasCall[IDomRPO]) {
        SawCall = true;
      }
      for (uint32_t V : BlockPostMidBranchModVars[IDomRPO]) {
        if (!ClobberedSeen[V]) {
          ClobberedSeen[V] = 1;
          ClobberedVars.push_back(V);
        }
      }
    }
    std::sort(ClobberedVars.begin(), ClobberedVars.end());
    for (uint32_t V : ClobberedVars) {
      setVarState(V, ++NextVN, nullptr);
    }
    if (SawCall) {
      clearMemChecksScoped();
    }
  }

  void growNumVars(uint32_t NewNumVars, bool MarkNewModified = true) {
    if (NewNumVars <= NumVars) {
      return;
    }
    CurVarVN.resize(NewNumVars, 0);
    CurVarConst.resize(NewNumVars, nullptr);
    VarModifiedAnywhere.resize(NewNumVars, MarkNewModified ? 1 : 0);
    NumVars = NewNumVars;
  }

  // The first use of a shared expression may replace its operands with
  // equivalent locals. Those locals need not remain equivalent at a later
  // statement (for example, a deferred local.tee result). Discover sharing
  // before any in-place rewrite, including descendants of a shared root.
  using ExprOwners = llvm::DenseMap<const MInstruction *, const MInstruction *>;

  void collectPinnedExprs(const MInstruction *Inst, const MInstruction *Owner,
                          ExprOwners &Owners, bool Shared = false) {
    if (!Inst || Inst->getKind() == MInstruction::CONSTANT ||
        Inst->getKind() == MInstruction::DREAD ||
        Inst->getKind() == MInstruction::PHI) {
      return;
    }
    if (!Owner) {
      if (!PinnedPhiExprs.insert(Inst).second)
        return;
    } else if (Inst != Owner) {
      if (!Shared) {
        auto Entry = Owners.try_emplace(Inst, Owner);
        if (!Entry.second) {
          if (Entry.first->second == Owner)
            return;
          Shared = true;
        }
      }
      if (Shared && !SharedTrees.insert(Inst).second)
        return;
    }
    auto Visit = [&](const MInstruction *Child) {
      collectPinnedExprs(Child, Owner, Owners, Shared);
    };
    for (OperandNum I = 0, E = Inst->getNumOperands(); I != E; ++I) {
      Visit(Inst->getOperand(I));
    }
    if (const auto *Ld = llvm::dyn_cast<LoadInstruction>(Inst)) {
      Visit(Ld->getIndex());
    } else if (const auto *St = llvm::dyn_cast<StoreInstruction>(Inst)) {
      Visit(St->getIndex());
    } else if (const auto *Chk =
                   llvm::dyn_cast<WasmCheckMemoryAccessInstruction>(Inst)) {
      Visit(Chk->getBase());
    } else if (const auto *IC = llvm::dyn_cast<ICallInstruction>(Inst)) {
      Visit(IC->getCalleeAddr());
    }
  }

  void runDomTreeValueOpt() {
    CurVarVN.assign(NumVars, 0);
    CurVarConst.assign(NumVars, nullptr);
    VNToVar.clear();
    ExprTable.clear();
    MemCheckTable.clear();
    MemEntries.clear();
    PendingDassignLoadInst = nullptr;
    FuncSeenExprs.clear();
    PinnedSharedExprs.clear();
    PinnedPhiExprs.clear();
    PhiVNs.clear();
    SharedTrees.clear();

    ExprOwners Owners;
    for (MBasicBlock *BB : RPOBlocks) {
      for (const MInstruction *Stmt : *BB) {
        if (const auto *Phi = llvm::dyn_cast<PhiInstruction>(Stmt)) {
          for (size_t J = 0; J < Phi->getNumIncoming(); ++J) {
            collectPinnedExprs(Phi->getIncomingValue(J), nullptr, Owners);
          }
        } else {
          collectPinnedExprs(Stmt, Stmt, Owners);
        }
      }
    }

    const uint32_t NumParams = F.getNumParams();
    for (uint32_t P = 0; P < NumParams; ++P) {
      CurVarVN[P] = ++NextVN;
      bindVNToVar(CurVarVN[P], P);
    }

    visitDomNode(0);
  }

  // A pair of bit vectors can be equal, ordered alike in both domains,
  // or ordered oppositely when only one operand has its sign bit set.
  // Each bit denotes one possible (signed, unsigned) ordering.
  enum : unsigned {
    Equal = 1,
    LL = 2,
    GG = 4,
    LG = 8,
    GL = 16,
    AllOrders = Equal | LL | GG | LG | GL
  };
  static unsigned orderMask(CmpInstruction::Predicate P, bool Swap) {
    using C = CmpInstruction;
    const unsigned SL = Swap ? GG | GL : LL | LG;
    const unsigned SG = Swap ? LL | LG : GG | GL;
    const unsigned UL = Swap ? GG | LG : LL | GL;
    const unsigned UG = Swap ? LL | GL : GG | LG;
    switch (P) {
    case C::ICMP_EQ:
      return Equal;
    case C::ICMP_NE:
      return AllOrders ^ Equal;
    case C::ICMP_SLT:
      return SL;
    case C::ICMP_SLE:
      return SL | Equal;
    case C::ICMP_SGT:
      return SG;
    case C::ICMP_SGE:
      return SG | Equal;
    case C::ICMP_ULT:
      return UL;
    case C::ICMP_ULE:
      return UL | Equal;
    case C::ICMP_UGT:
      return UG;
    case C::ICMP_UGE:
      return UG | Equal;
    default:
      return 0;
    }
  }

  struct EdgeFact {
    uint32_t LHS, RHS;
    MType::Kind Kind;
    unsigned Orders;
  };
  llvm::SmallVector<EdgeFact, 4> EdgeFacts;

  // Read the terminal statement's VNs before recursing into any child.
  // Earlier exits, duplicate edges and loop headers cannot certify a fact.
  const BrIfInstruction *getEdgeFact(uint32_t RPO, EdgeFact &Fact) const {
    const auto &BB = *RPOBlocks[RPO];
    if (!BB.getNumStatements() || !BlockNonTermTargets[RPO].empty() ||
        BlockHasCarryChain[BB.getIdx()] || EdgeFacts.size() >= 4)
      return nullptr;
    const auto *Br =
        llvm::dyn_cast<BrIfInstruction>(BB.begin()[BB.getNumStatements() - 1]);
    if (!Br || !Br->hasFalseBlock() ||
        Br->getTrueBlock() == Br->getFalseBlock())
      return nullptr;
    const auto *Cmp = llvm::dyn_cast<CmpInstruction>(Br->getOperand<0>());
    if (!Cmp || !StmtVisitedVN.lookup(Cmp))
      return nullptr;
    const auto *L = Cmp->getOperand<0>();
    const auto *R = Cmp->getOperand<1>();
    if (!L->getType()->isInteger())
      return nullptr;
    Fact = {getSimpleExprVN(L), getSimpleExprVN(R), L->getType()->getKind(), 0};
    Fact.Orders = orderMask(Cmp->getPredicate(), Fact.LHS > Fact.RHS);
    if (Fact.LHS > Fact.RHS)
      std::swap(Fact.LHS, Fact.RHS);
    return Fact.LHS && Fact.Orders ? Br : nullptr;
  }

  void visitDomNode(uint32_t RPO) {
    MemEntries.clear();
    processBlock(RPO);
    EdgeFact Fact{};
    const auto *Br = getEdgeFact(RPO, Fact);
    for (uint32_t ChildRPO : DomChildren[RPO]) {
      const ScopeMark M = pushScope();
      invalidateOnMergeEntry(ChildRPO, RPO);
      const auto *Child = RPOBlocks[ChildRPO];
      const bool Push =
          Br && TruePreds[ChildRPO].size() == 1 &&
          (Child == Br->getTrueBlock() || Child == Br->getFalseBlock());
      if (Push) {
        EdgeFacts.push_back(Fact);
        if (Child == Br->getFalseBlock())
          EdgeFacts.back().Orders ^= AllOrders;
      }
      visitDomNode(ChildRPO);
      if (Push)
        EdgeFacts.pop_back();
      popScope(M);
    }
  }

  static bool tryFoldConstMemIndex(const MInstruction *Idx, uint32_t Scale,
                                   int32_t CurOff, int32_t &NewOff) {
    if (!Idx || CurOff < 0) {
      return false;
    }
    if (Scale != 1 && Scale != 2 && Scale != 4 && Scale != 8) {
      return false;
    }
    llvm::APInt IdxVal;
    if (!matchIntConst(Idx, IdxVal) || IdxVal.getBitWidth() != 32) {
      return false;
    }
    const uint64_t U = IdxVal.getZExtValue();
    if (U > static_cast<uint64_t>(std::numeric_limits<int32_t>::max())) {
      return false;
    }
    const uint64_t Sum = static_cast<uint64_t>(CurOff) + U * uint64_t(Scale);
    if (Sum > static_cast<uint64_t>(std::numeric_limits<int32_t>::max())) {
      return false;
    }
    NewOff = static_cast<int32_t>(Sum);
    return true;
  }

  static bool isPureNontrappingMemAddr(const MInstruction *Base,
                                       const MInstruction *Idx) {
    if (!Base) {
      return false;
    }
    if (Base->getOpcode() == OP_inttoptr && Base->getNumOperands() == 1) {
      if (!isPureNontrappingTree(Base->getOperand<0>())) {
        return false;
      }
    } else if (!isPureNontrappingTree(Base)) {
      return false;
    }
    return !Idx || isPureNontrappingTree(Idx);
  }

  bool extractMemBase(const MInstruction *Base, uint32_t &BaseVN,
                      bool &BaseIsIntToPtr) const {
    BaseVN = 0;
    BaseIsIntToPtr = false;
    if (!Base) {
      return false;
    }
    if (const auto *Dr = llvm::dyn_cast<DreadInstruction>(Base)) {
      if (Dr->getVarIdx() == ProtectedVar) {
        return false;
      }
      BaseVN = CurVarVN[Dr->getVarIdx()];
      return BaseVN != 0;
    }
    if (Base->getOpcode() == OP_inttoptr && Base->getNumOperands() == 1) {
      BaseVN = getSimpleExprVN(Base->getOperand<0>());
      BaseIsIntToPtr = true;
      return BaseVN != 0;
    }
    return false;
  }

  bool buildMemLoc(const MInstruction *Base, const MInstruction *Idx,
                   uint32_t Scale, int32_t Offset, const MType *SrcTy,
                   const MType *DestTy, bool Sext, bool IsStore,
                   MemLocEntry &Out) const {
    Out = MemLocEntry{};
    if (!SrcTy || !DestTy || (!SrcTy->isInteger() && !SrcTy->isFloat()) ||
        (!DestTy->isInteger() && !DestTy->isFloat())) {
      return false;
    }
    const size_t W = SrcTy->getNumBytes();
    if (W != 1 && W != 2 && W != 4 && W != 8 && W != 16) {
      return false;
    }
    if (!extractMemBase(Base, Out.BaseVN, Out.BaseIsIntToPtr)) {
      return false;
    }
    if (Idx) {
      const uint32_t IVN = getSimpleExprVN(Idx);
      if (IVN == 0 || !Idx->getType()) {
        return false;
      }
      Out.IndexVN = IVN;
      Out.Scale = Scale;
      Out.IndexTyKind = static_cast<uint32_t>(Idx->getType()->getKind());
    } else {
      Out.IndexVN = 0;
      Out.Scale = 1;
      Out.IndexTyKind = 0;
    }
    Out.Off = static_cast<int64_t>(Offset);
    Out.Width = static_cast<uint8_t>(W);
    Out.SrcTyKind = static_cast<uint8_t>(SrcTy->getKind());
    Out.DestTyKind = static_cast<uint8_t>(DestTy->getKind());
    Out.Sext = Sext;
    Out.IsStore = IsStore;
    return true;
  }

  static bool sameMemAddress(const MemLocEntry &A, const MemLocEntry &B) {
    return A.BaseIsIntToPtr == B.BaseIsIntToPtr && A.BaseVN == B.BaseVN &&
           A.IndexVN == B.IndexVN && A.Scale == B.Scale &&
           A.IndexTyKind == B.IndexTyKind && A.Off == B.Off &&
           A.Width == B.Width;
  }

  static bool sameMemLocationForLoad(const MemLocEntry &Entry,
                                     const MemLocEntry &Ld) {
    return sameMemAddress(Entry, Ld) && Entry.SrcTyKind == Ld.SrcTyKind &&
           Entry.DestTyKind == Ld.DestTyKind &&
           (Entry.IsStore || Entry.Sext == Ld.Sext);
  }

  void invalidateMemEntriesOnStore(const MemLocEntry &StLoc, bool ValidLoc) {
    if (!ValidLoc) {
      MemEntries.clear();
      return;
    }
    const int64_t StEnd = StLoc.Off + int64_t(StLoc.Width);
    size_t WriteIdx = 0;
    for (size_t I = 0; I < MemEntries.size(); ++I) {
      const MemLocEntry &E = MemEntries[I];
      const bool SameSpace =
          E.BaseIsIntToPtr == StLoc.BaseIsIntToPtr &&
          E.BaseVN == StLoc.BaseVN && E.IndexVN == StLoc.IndexVN &&
          E.Scale == StLoc.Scale && E.IndexTyKind == StLoc.IndexTyKind;
      const int64_t EEnd = E.Off + int64_t(E.Width);
      const bool ProvablyDisjoint =
          SameSpace && (StEnd <= E.Off || EEnd <= StLoc.Off);
      if (ProvablyDisjoint) {
        if (WriteIdx != I) {
          MemEntries[WriteIdx] = E;
        }
        ++WriteIdx;
      }
    }
    MemEntries.truncate(WriteIdx);
  }

  size_t recordMemEntry(const MemLocEntry &Entry) {
    for (size_t I = 0; I < MemEntries.size(); ++I) {
      if (sameMemAddress(MemEntries[I], Entry) &&
          MemEntries[I].SrcTyKind == Entry.SrcTyKind &&
          MemEntries[I].DestTyKind == Entry.DestTyKind &&
          MemEntries[I].Sext == Entry.Sext) {
        MemEntries[I] = Entry;
        return I;
      }
    }
    if (MemEntries.size() >= kMaxBlockMemEntries) {
      MemEntries.erase(MemEntries.begin());
    }
    MemEntries.push_back(Entry);
    return MemEntries.size() - 1;
  }

  MInstruction *cloneConstForType(MBasicBlock &BB,
                                  const ConstantInstruction *CI, MType *DstTy) {
    if (!CI || !DstTy || CI->getType()->getKind() != DstTy->getKind()) {
      return nullptr;
    }
    if (const auto *IntC = llvm::dyn_cast<MConstantInt>(&CI->getConstant())) {
      return makeIntConst(BB, DstTy, IntC->getValue().getZExtValue());
    }
    if (llvm::isa<MConstantFloat>(&CI->getConstant())) {
      return F.createInstruction<ConstantInstruction>(
          false, BB, DstTy, const_cast<MConstant &>(CI->getConstant()));
    }
    return nullptr;
  }

  bool tryForwardLoad(MBasicBlock &BB, LoadInstruction *Ld,
                      const MemLocEntry &LdLoc, bool IsCarryConsumer,
                      MInstruction *&OutInst, uint32_t &OutVN) {
    for (size_t I = MemEntries.size(); I > 0; --I) {
      const MemLocEntry &E = MemEntries[I - 1];
      if (!sameMemLocationForLoad(E, LdLoc)) {
        continue;
      }
      if (E.ConstInst != nullptr && !IsCarryConsumer) {
        if (MInstruction *C =
                cloneConstForType(BB, E.ConstInst, Ld->getDestType())) {
          OutInst = C;
          OutVN = E.ValVN;
          return true;
        }
      }
      if (E.ValVN != 0 && CurStmtSeq >= E.StmtSeq &&
          (CurStmtSeq - E.StmtSeq) <= kMaxVarMemReuseDist) {
        const uint32_t Rep = getValidVarForVN(E.ValVN, Ld->getDestType());
        if (Rep != kNoVar) {
          OutInst = makeFreshDread(BB, Ld->getDestType(), Rep);
          OutVN = E.ValVN;
          return true;
        }
      }
    }
    return false;
  }

  MInstruction *makeIntConst(MBasicBlock &BB, MType *Ty, uint64_t Val) {
    MConstantInt *C = MConstantInt::get(Ctx, *Ty, Val);
    return F.createInstruction<ConstantInstruction>(false, BB, Ty, *C);
  }

  MInstruction *makeFreshDread(MBasicBlock &BB, MType *Ty, uint32_t VarIdx) {
    return F.createInstruction<DreadInstruction>(false, BB, Ty, VarIdx);
  }

  MInstruction *makeBin(MBasicBlock &BB, Opcode Opc, MType *Ty,
                        MInstruction *LHS, MInstruction *RHS) {
    return F.createInstruction<BinaryInstruction>(false, BB, Opc, Ty, LHS, RHS);
  }

  bool makeExprKey(const MInstruction *Inst, llvm::ArrayRef<uint32_t> OpVNs,
                   ExprKey &Out) const {
    if (!Inst || !isPureNontrappingKindAndOpcode(Inst)) {
      return false;
    }
    Out = ExprKey{};
    Out.Kind = static_cast<uint16_t>(Inst->getKind());
    Out.Opcode = static_cast<uint16_t>(Inst->getOpcode());
    MType *Ty = Inst->getType();
    if (!Ty) {
      return false;
    }
    switch (Inst->getKind()) {
    case MInstruction::CONSTANT: {
      const auto *CI = llvm::cast<ConstantInstruction>(Inst);
      Out.Aux = static_cast<uint32_t>(Ty->getKind());
      if (const auto *IntC = llvm::dyn_cast<MConstantInt>(&CI->getConstant())) {
        Out.ConstVal = IntC->getValue().getZExtValue();
        return true;
      }
      if (const auto *FltC =
              llvm::dyn_cast<MConstantFloat>(&CI->getConstant())) {
        Out.ConstVal = FltC->getValue().bitcastToAPInt().getZExtValue();
        return true;
      }
      return false;
    }
    case MInstruction::UNARY:
      if (OpVNs.size() != 1 || OpVNs[0] == 0) {
        return false;
      }
      Out.Aux = static_cast<uint32_t>(Ty->getKind());
      Out.Ops[0] = OpVNs[0];
      return true;
    case MInstruction::BINARY: {
      if (OpVNs.size() != 2 || OpVNs[0] == 0 || OpVNs[1] == 0) {
        return false;
      }
      Out.Aux = static_cast<uint32_t>(Ty->getKind());
      uint32_t L = OpVNs[0];
      uint32_t R = OpVNs[1];
      if (Ty->isInteger() && Inst->isCommutative() && L > R) {
        std::swap(L, R);
      }
      Out.Ops[0] = L;
      Out.Ops[1] = R;
      return true;
    }
    case MInstruction::CONVERSION: {
      const Opcode Opc = Inst->getOpcode();
      if (Opc == OP_inttoptr || Opc == OP_ptrtoint) {
        return false;
      }
      if (OpVNs.size() != 1 || OpVNs[0] == 0) {
        return false;
      }
      const MType *SrcTy = Inst->getOperand<0>()->getType();
      Out.Aux = (static_cast<uint32_t>(Ty->getKind()) << 8) |
                static_cast<uint32_t>(SrcTy->getKind());
      Out.Ops[0] = OpVNs[0];
      return true;
    }
    case MInstruction::CMP: {
      if (OpVNs.size() != 2 || OpVNs[0] == 0 || OpVNs[1] == 0) {
        return false;
      }
      const auto *Cmp = llvm::cast<CmpInstruction>(Inst);
      const MType *SrcTy = Inst->getOperand<0>()->getType();
      uint32_t L = OpVNs[0];
      uint32_t R = OpVNs[1];
      if ((Cmp->getPredicate() == CmpInstruction::ICMP_EQ ||
           Cmp->getPredicate() == CmpInstruction::ICMP_NE) &&
          L > R) {
        std::swap(L, R);
      }
      Out.Aux = static_cast<uint32_t>(Ty->getKind()) |
                (static_cast<uint32_t>(SrcTy->getKind()) << 8) |
                (static_cast<uint32_t>(Cmp->getPredicate()) << 16);
      Out.Ops[0] = L;
      Out.Ops[1] = R;
      return true;
    }
    case MInstruction::SELECT:
      if (OpVNs.size() != 3 || OpVNs[0] == 0 || OpVNs[1] == 0 ||
          OpVNs[2] == 0) {
        return false;
      }
      Out.Aux = static_cast<uint32_t>(Ty->getKind());
      Out.Ops[0] = OpVNs[0];
      Out.Ops[1] = OpVNs[1];
      Out.Ops[2] = OpVNs[2];
      return true;
    default:
      return false;
    }
  }

  MInstruction *tryLocalFold(MBasicBlock &BB, MInstruction *Inst,
                             llvm::ArrayRef<uint32_t> OpVNs) {
    if (!Inst || !isPureNontrappingKindAndOpcode(Inst)) {
      return Inst;
    }
    MType *Ty = Inst->getType();
    if (Inst->getKind() == MInstruction::UNARY && Inst->getOpcode() == OP_not) {
      llvm::APInt V;
      if (matchIntConst(Inst->getOperand<0>(), V)) {
        return makeIntConst(BB, Ty, (~V).getZExtValue());
      }
      if (Inst->getOperand<0>()->getOpcode() == OP_not) {
        return Inst->getOperand<0>()->getOperand<0>();
      }
      return Inst;
    }
    if (Inst->getKind() == MInstruction::CONVERSION) {
      MInstruction *Op = Inst->getOperand<0>();
      const Opcode Opc = Inst->getOpcode();
      if (Opc == OP_trunc &&
          (Op->getOpcode() == OP_uext || Op->getOpcode() == OP_sext) &&
          Op->getOperand<0>()->getType()->getKind() == Ty->getKind()) {
        return Op->getOperand<0>();
      }
      llvm::APInt V;
      if (Ty->isInteger() && Op->getType()->isInteger() &&
          matchIntConst(Op, V)) {
        const unsigned DstW = Ty->getBitWidth();
        if (Opc == OP_uext) {
          return makeIntConst(BB, Ty, V.zext(DstW).getZExtValue());
        }
        if (Opc == OP_sext) {
          return makeIntConst(BB, Ty, V.sext(DstW).getZExtValue());
        }
        if (Opc == OP_trunc) {
          return makeIntConst(BB, Ty, V.trunc(DstW).getZExtValue());
        }
      }
      return Inst;
    }
    if (Inst->getKind() == MInstruction::CMP) {
      MInstruction *LHS = Inst->getOperand<0>();
      MInstruction *RHS = Inst->getOperand<1>();
      if (!LHS->getType()->isInteger()) {
        return Inst;
      }
      const auto Pred = llvm::cast<CmpInstruction>(Inst)->getPredicate();
      if (!EdgeFacts.empty() && OpVNs.size() == 2 && OpVNs[0] && OpVNs[1]) {
        auto [L, R] = std::minmax(OpVNs[0], OpVNs[1]);
        unsigned Possible = AllOrders;
        for (const auto &Fact : EdgeFacts)
          if (Fact.LHS == L && Fact.RHS == R &&
              Fact.Kind == LHS->getType()->getKind())
            Possible &= Fact.Orders;
        if (Possible && Possible != AllOrders) {
          const unsigned Truth = orderMask(Pred, OpVNs[0] > OpVNs[1]);
          if (Truth && (!(Possible & Truth) || (Possible & Truth) == Possible))
            return makeIntConst(BB, Ty, (Possible & Truth) != 0);
        }
      }
      if (OpVNs.size() == 2 && OpVNs[0] != 0 && OpVNs[0] == OpVNs[1]) {
        switch (Pred) {
        case CmpInstruction::ICMP_EQ:
        case CmpInstruction::ICMP_UGE:
        case CmpInstruction::ICMP_ULE:
        case CmpInstruction::ICMP_SGE:
        case CmpInstruction::ICMP_SLE:
          return makeIntConst(BB, Ty, 1);
        case CmpInstruction::ICMP_NE:
        case CmpInstruction::ICMP_UGT:
        case CmpInstruction::ICMP_ULT:
        case CmpInstruction::ICMP_SGT:
        case CmpInstruction::ICMP_SLT:
          return makeIntConst(BB, Ty, 0);
        default:
          break;
        }
      }
      llvm::APInt LV, RV;
      if (matchIntConst(LHS, LV) && matchIntConst(RHS, RV) &&
          LV.getBitWidth() == RV.getBitWidth()) {
        return makeIntConst(BB, Ty, evalICmp(Pred, LV, RV) ? 1 : 0);
      }
      return Inst;
    }
    if (Inst->getKind() == MInstruction::SELECT) {
      MInstruction *Cond = Inst->getOperand<0>();
      MInstruction *TV = Inst->getOperand<1>();
      MInstruction *FV = Inst->getOperand<2>();
      if (OpVNs.size() == 3 && OpVNs[1] != 0 && OpVNs[1] == OpVNs[2] &&
          isPureNontrappingTree(Cond)) {
        return TV;
      }
      llvm::APInt CV;
      if (matchIntConst(Cond, CV)) {
        MInstruction *Keep = CV.isZero() ? FV : TV;
        MInstruction *Drop = CV.isZero() ? TV : FV;
        if (isPureNontrappingTree(Drop)) {
          return Keep;
        }
      }
      return Inst;
    }
    if (Inst->getKind() != MInstruction::BINARY || !Ty->isInteger()) {
      return Inst;
    }

    MInstruction *LHS = Inst->getOperand<0>();
    MInstruction *RHS = Inst->getOperand<1>();
    const Opcode Opc = Inst->getOpcode();
    llvm::APInt LV, RV;
    const bool LC = matchIntConst(LHS, LV);
    const bool RC = matchIntConst(RHS, RV);
    if (LC && RC && LV.getBitWidth() == RV.getBitWidth()) {
      const unsigned ShiftMask = LV.getBitWidth() - 1;
      switch (Opc) {
      case OP_add:
        return makeIntConst(BB, Ty, (LV + RV).getZExtValue());
      case OP_sub:
        return makeIntConst(BB, Ty, (LV - RV).getZExtValue());
      case OP_mul:
        return makeIntConst(BB, Ty, (LV * RV).getZExtValue());
      case OP_and:
        return makeIntConst(BB, Ty, (LV & RV).getZExtValue());
      case OP_or:
        return makeIntConst(BB, Ty, (LV | RV).getZExtValue());
      case OP_xor:
        return makeIntConst(BB, Ty, (LV ^ RV).getZExtValue());
      case OP_shl:
        return makeIntConst(
            BB, Ty, LV.shl(RV.getZExtValue() & ShiftMask).getZExtValue());
      case OP_ushr:
        return makeIntConst(
            BB, Ty, LV.lshr(RV.getZExtValue() & ShiftMask).getZExtValue());
      case OP_sshr:
        return makeIntConst(
            BB, Ty, LV.ashr(RV.getZExtValue() & ShiftMask).getZExtValue());
      case OP_rotl:
        return makeIntConst(
            BB, Ty,
            LV.rotl(static_cast<unsigned>(RV.getZExtValue() & ShiftMask))
                .getZExtValue());
      case OP_rotr:
        return makeIntConst(
            BB, Ty,
            LV.rotr(static_cast<unsigned>(RV.getZExtValue() & ShiftMask))
                .getZExtValue());
      default:
        break;
      }
    }

    auto tryBitwiseAssoc = [&](Opcode TargetOpc) -> MInstruction * {
      auto attempt = [&](MInstruction *Inner,
                         const llvm::APInt &C2) -> MInstruction * {
        if (!Inner || Inner->getOpcode() != TargetOpc) {
          return nullptr;
        }
        llvm::APInt C1;
        MInstruction *X = nullptr;
        if (matchIntConst(Inner->getOperand<1>(), C1)) {
          X = Inner->getOperand<0>();
        } else if (matchIntConst(Inner->getOperand<0>(), C1)) {
          X = Inner->getOperand<1>();
        } else {
          return nullptr;
        }
        if (C1.getBitWidth() != C2.getBitWidth() ||
            C1.getBitWidth() != Ty->getBitWidth()) {
          return nullptr;
        }
        if (TargetOpc == OP_and) {
          llvm::APInt Comb = C1 & C2;
          if (Comb.isZero()) {
            return isPureNontrappingTree(X)
                       ? makeIntConst(BB, Ty, 0)
                       : makeBin(BB, OP_and, Ty, X, makeIntConst(BB, Ty, 0));
          }
          if (Comb == C1) {
            return Inner;
          }
          return makeBin(BB, OP_and, Ty, X,
                         makeIntConst(BB, Ty, Comb.getZExtValue()));
        }
        if (TargetOpc == OP_or) {
          llvm::APInt Comb = C1 | C2;
          if (Comb.isAllOnes()) {
            MInstruction *AllOnes = makeIntConst(BB, Ty, Comb.getZExtValue());
            return isPureNontrappingTree(X)
                       ? AllOnes
                       : makeBin(BB, OP_or, Ty, X, AllOnes);
          }
          if (Comb == C1) {
            return Inner;
          }
          return makeBin(BB, OP_or, Ty, X,
                         makeIntConst(BB, Ty, Comb.getZExtValue()));
        }
        llvm::APInt Comb = C1 ^ C2;
        if (Comb.isZero()) {
          return X;
        }
        return makeBin(BB, OP_xor, Ty, X,
                       makeIntConst(BB, Ty, Comb.getZExtValue()));
      };
      if (RC) {
        if (MInstruction *New = attempt(LHS, RV)) {
          return New;
        }
      }
      if (LC) {
        if (MInstruction *New = attempt(RHS, LV)) {
          return New;
        }
      }
      return nullptr;
    };

    const bool SameVN =
        OpVNs.size() == 2 && OpVNs[0] != 0 && OpVNs[0] == OpVNs[1];
    switch (Opc) {
    case OP_add:
      if (RC && RV.isZero()) {
        return LHS;
      }
      if (LC && LV.isZero()) {
        return RHS;
      }
      if (Ty->isI32()) {
        auto tryReassoc = [&](MInstruction *A,
                              const llvm::APInt &C2) -> MInstruction * {
          if (A->getOpcode() != OP_add) {
            return nullptr;
          }
          llvm::APInt C1;
          MInstruction *Dyn = nullptr;
          if (matchIntConst(A->getOperand<1>(), C1)) {
            Dyn = A->getOperand<0>();
          } else if (matchIntConst(A->getOperand<0>(), C1)) {
            Dyn = A->getOperand<1>();
          } else {
            return nullptr;
          }
          if (C1.getBitWidth() != C2.getBitWidth()) {
            return nullptr;
          }
          llvm::APInt Sum = C1 + C2;
          if (Sum.isZero()) {
            return Dyn;
          }
          return makeBin(BB, OP_add, Ty, Dyn,
                         makeIntConst(BB, Ty, Sum.getZExtValue()));
        };
        if (RC) {
          if (MInstruction *New = tryReassoc(LHS, RV)) {
            return New;
          }
        }
        if (LC) {
          if (MInstruction *New = tryReassoc(RHS, LV)) {
            return New;
          }
        }
      }
      break;
    case OP_sub:
      if (RC && RV.isZero()) {
        return LHS;
      }
      if (SameVN) {
        return makeIntConst(BB, Ty, 0);
      }
      if (Ty->isI32() && RC && !RV.isZero()) {
        return makeBin(BB, OP_add, Ty, LHS,
                       makeIntConst(BB, Ty, (-RV).getZExtValue()));
      }
      break;
    case OP_mul:
      if (LC && LV.isZero() && isPureNontrappingTree(RHS)) {
        return makeIntConst(BB, Ty, 0);
      }
      if (RC && RV.isZero() && isPureNontrappingTree(LHS)) {
        return makeIntConst(BB, Ty, 0);
      }
      if (RC && RV.isOne()) {
        return LHS;
      }
      if (LC && LV.isOne()) {
        return RHS;
      }
      if (RC && RV.isPowerOf2()) {
        const unsigned Sh = RV.logBase2();
        if (Sh > 0 && Sh < Ty->getBitWidth()) {
          return makeBin(BB, OP_shl, Ty, LHS, makeIntConst(BB, Ty, Sh));
        }
      }
      if (LC && LV.isPowerOf2()) {
        const unsigned Sh = LV.logBase2();
        if (Sh > 0 && Sh < Ty->getBitWidth()) {
          return makeBin(BB, OP_shl, Ty, RHS, makeIntConst(BB, Ty, Sh));
        }
      }
      break;
    case OP_and:
      if (LC && LV.isZero() && isPureNontrappingTree(RHS)) {
        return makeIntConst(BB, Ty, 0);
      }
      if (RC && RV.isZero() && isPureNontrappingTree(LHS)) {
        return makeIntConst(BB, Ty, 0);
      }
      if (RC && RV.isAllOnes()) {
        return LHS;
      }
      if (LC && LV.isAllOnes()) {
        return RHS;
      }
      if (SameVN) {
        return LHS;
      }
      if (MInstruction *New = tryBitwiseAssoc(OP_and)) {
        return New;
      }
      break;
    case OP_or:
      if (RC && RV.isZero()) {
        return LHS;
      }
      if (LC && LV.isZero()) {
        return RHS;
      }
      if (LC && LV.isAllOnes() && isPureNontrappingTree(RHS)) {
        return makeIntConst(
            BB, Ty, llvm::APInt::getAllOnes(Ty->getBitWidth()).getZExtValue());
      }
      if (RC && RV.isAllOnes() && isPureNontrappingTree(LHS)) {
        return makeIntConst(
            BB, Ty, llvm::APInt::getAllOnes(Ty->getBitWidth()).getZExtValue());
      }
      if (SameVN) {
        return LHS;
      }
      if (MInstruction *New = tryBitwiseAssoc(OP_or)) {
        return New;
      }
      break;
    case OP_xor:
      if (RC && RV.isZero()) {
        return LHS;
      }
      if (LC && LV.isZero()) {
        return RHS;
      }
      if (SameVN) {
        return makeIntConst(BB, Ty, 0);
      }
      if (MInstruction *New = tryBitwiseAssoc(OP_xor)) {
        return New;
      }
      break;
    case OP_shl:
    case OP_ushr:
    case OP_sshr:
    case OP_rotl:
    case OP_rotr:
      if (RC && RV.isZero()) {
        return LHS;
      }
      break;
    default:
      break;
    }
    return Inst;
  }

  // Rewrites Inst's children (and possibly simplifies / CSEs Inst itself).
  // Returns {FinalInst, VN} (VN == 0 means unknown/impure/untracked).
  std::pair<MInstruction *, uint32_t> rewriteAndValueNumberExpr(
      MBasicBlock &BB, uint32_t CurRPO, MInstruction *CurStmt,
      MInstruction *ParentInst, OperandNum ParentSlot, MInstruction *Inst,
      bool AllowConstReplace, bool IsCarryConsumer, bool AllowSubexprCSE) {
    if (!Inst) {
      return {nullptr, 0};
    }

    // 1. Leaf: DREAD
    if (auto *Dr = llvm::dyn_cast<DreadInstruction>(Inst)) {
      const uint32_t V = Dr->getVarIdx();
      if (V == ProtectedVar) {
        return {Inst, 0};
      }
      if (CurVarVN[V] == 0) {
        CurVarVN[V] = ++NextVN;
        bindVNToVar(CurVarVN[V], V);
      }
      const uint32_t VN = CurVarVN[V];

      if (AllowConstReplace && !IsCarryConsumer && CurVarConst[V] != nullptr) {
        const ConstantInstruction *CI = CurVarConst[V];
        if (const auto *IntC =
                llvm::dyn_cast<MConstantInt>(&CI->getConstant())) {
          if (Dr->getType()->getKind() == CI->getType()->getKind()) {
            MInstruction *NewC = makeIntConst(BB, Dr->getType(),
                                              IntC->getValue().getZExtValue());
            return {NewC, VN};
          }
        }
      }

      uint32_t Rep = getValidVarForVN(VN, Dr->getType());
      if (Rep != kNoVar && Rep != V) {
        return {makeFreshDread(BB, Dr->getType(), Rep), VN};
      }
      if (Rep == kNoVar) {
        bindVNToVar(VN, V);
      }
      return {Inst, VN};
    }

    // 2. Leaf: CONSTANT
    if (auto *CI = llvm::dyn_cast<ConstantInstruction>(Inst)) {
      ExprKey K;
      uint32_t VN = 0;
      if (makeExprKey(CI, {}, K)) {
        auto It = ExprTable.find(K);
        if (It != ExprTable.end()) {
          VN = It->second.VN;
        } else {
          VN = ++NextVN;
          setExprEntry(K, {VN, CurRPO});
        }
      }
      return {Inst, VN};
    }

    // 3. PHI used as expression (EVM): never touch incoming operands.
    if (Inst->getKind() == MInstruction::PHI) {
      auto It = PhiVNs.find(Inst);
      uint32_t VN = 0;
      if (It != PhiVNs.end()) {
        VN = It->second;
      } else {
        VN = ++NextVN;
        PhiVNs[Inst] = VN;
      }
      return {Inst, VN};
    }

    // 4. EVM high/result extractors that depend on pointer identity of op0.
    if (Inst->getKind() == MInstruction::EVM_UMUL128_HI ||
        Inst->getKind() == MInstruction::EVM_U256_MUL_RESULT ||
        Inst->getKind() == MInstruction::EVM_UREM128_BY64) {
      return {Inst, 0};
    }

    // 5. Check Phi-pinned or intra-statement / cross-statement pointer sharing.
    if (PinnedPhiExprs.contains(Inst)) {
      return {Inst, 0};
    }
    const bool CarryBlock = (BlockHasCarryChain[BB.getIdx()] != 0);
    const bool PreserveCarryOp =
        CarryBlock &&
        (Inst->getOpcode() == OP_add || Inst->getOpcode() == OP_sub ||
         Inst->getKind() == MInstruction::ADC ||
         Inst->getKind() == MInstruction::SBB);

    if (auto StmtIt = StmtVisitedVN.find(Inst); StmtIt != StmtVisitedVN.end()) {
      return {Inst, StmtIt->second};
    }
    if (auto FuncIt = FuncSeenExprs.find(Inst); FuncIt != FuncSeenExprs.end()) {
      const SharedExprInfo &Info = FuncIt->second;
      if (!PreserveCarryOp && Info.AssignVar != kNoVar &&
          CurVarVN[Info.AssignVar] == Info.AssignVN &&
          Info.AssignVar != ProtectedVar &&
          typesMatchForVarReplace(F.getVariableType(Info.AssignVar),
                                  Inst->getType())) {
        return {makeFreshDread(BB, Inst->getType(), Info.AssignVar),
                Info.AssignVN};
      }
      PinnedSharedExprs.insert(Inst);
      return {Inst, 0};
    }

    // An earlier assignment with a valid VN may replace the whole tree
    // above. Otherwise leave its original snapshot reads intact.
    if (SharedTrees.contains(Inst))
      return {Inst, 0};

    // 6. Recursively rewrite children.
    const bool ChildIsCarry = (Inst->getKind() == MInstruction::ADC ||
                               Inst->getKind() == MInstruction::SBB);
    const bool ChildAllowConst = !ChildIsCarry && !PreserveCarryOp;
    const bool ChildAllowSubexprCSE =
        AllowSubexprCSE && !ChildIsCarry && !CarryBlock;

    llvm::SmallVector<uint32_t, 4> OpVNs;
    OpVNs.reserve(Inst->getNumOperands());
    for (OperandNum I = 0, E = Inst->getNumOperands(); I != E; ++I) {
      MInstruction *Op = Inst->getOperand(I);
      if (!Op) {
        OpVNs.push_back(0);
        continue;
      }
      // Note: for Load::Base / Store::Base (`inttoptr`), allow const/copy
      // inside it normally.
      auto [NewOp, OpVN] = rewriteAndValueNumberExpr(
          BB, CurRPO, CurStmt, Inst, I, Op, ChildAllowConst, ChildIsCarry,
          ChildAllowSubexprCSE);
      if (NewOp != Op) {
        Inst->setOperand(I, NewOp);
      }
      OpVNs.push_back(OpVN);
    }

    // Out-of-band children for LOAD / ICALL when used as expression.
    if (auto *Ld = llvm::dyn_cast<LoadInstruction>(Inst)) {
      MInstruction *OldIdx = const_cast<MInstruction *>(Ld->getIndex());
      MInstruction *NewIdx = OldIdx;
      if (OldIdx) {
        auto [RewrittenIdx, IdxVN] = rewriteAndValueNumberExpr(
            BB, CurRPO, CurStmt, nullptr, 0, OldIdx, true, false, false);
        (void)IdxVN;
        NewIdx = RewrittenIdx;
      }
      int32_t NewOff = Ld->getOffset();
      if (NewIdx &&
          tryFoldConstMemIndex(NewIdx, Ld->getScale(), NewOff, NewOff)) {
        NewIdx = nullptr;
      }

      MemLocEntry LdLoc;
      const bool ValidLoc =
          !containsCall(Ld->getBase()) && !containsCall(NewIdx) &&
          isPureNontrappingMemAddr(Ld->getBase(), NewIdx) &&
          buildMemLoc(Ld->getBase(), NewIdx, Ld->getScale(), NewOff,
                      Ld->getSrcType(), Ld->getDestType(), Ld->getSext(),
                      /*IsStore=*/false, LdLoc);
      if (ValidLoc) {
        MInstruction *FwdInst = nullptr;
        uint32_t FwdVN = 0;
        if (tryForwardLoad(BB, Ld, LdLoc, IsCarryConsumer, FwdInst, FwdVN)) {
          return {FwdInst, FwdVN};
        }
      }

      LoadInstruction *FinalLd = Ld;
      if (NewIdx != OldIdx || NewOff != Ld->getOffset()) {
        FinalLd = F.createInstruction<LoadInstruction>(
            false, BB, Ld->getDestType(), Ld->getSrcType(),
            const_cast<MInstruction *>(Ld->getBase()), Ld->getScale(), NewIdx,
            NewOff, Ld->getSext());
      }
      if (ValidLoc) {
        const bool IsDassignRoot =
            CurStmt->getKind() == MInstruction::DASSIGN &&
            ParentInst == CurStmt && ParentSlot == 0;
        if (IsDassignRoot) {
          PendingDassignLoadInst = FinalLd;
        }
        LdLoc.StmtSeq = CurStmtSeq;
        const size_t EntryIdx = recordMemEntry(LdLoc);
        if (IsDassignRoot) {
          PendingDassignLoadIdx = EntryIdx;
        }
      }
      StmtVisitedVN[FinalLd] = 0;
      return {FinalLd, 0};
    }

    if (auto *IC = llvm::dyn_cast<ICallInstruction>(Inst)) {
      if (MInstruction *OldCallee = IC->getCalleeAddr()) {
        auto [NewCallee, CalleeVN] = rewriteAndValueNumberExpr(
            BB, CurRPO, CurStmt, nullptr, 0, OldCallee, true, false, false);
        (void)CalleeVN;
        if (NewCallee != OldCallee) {
          CompileVector<MInstruction *> Args(Ctx.MemPool);
          Args.reserve(IC->getNumOperands());
          for (OperandNum I = 0, E = IC->getNumOperands(); I != E; ++I) {
            Args.push_back(IC->getOperand(I));
          }
          auto *NewIC = F.createInstruction<ICallInstruction>(
              false, BB, IC->getType(), NewCallee, Args);
          if (IC->isPreserveAll()) {
            NewIC->setPreserveAll();
          }
          MemEntries.clear();
          StmtVisitedVN[NewIC] = 0;
          return {NewIC, 0};
        }
      }
      MemEntries.clear();
      StmtVisitedVN[Inst] = 0;
      return {Inst, 0};
    }

    if (Inst->getKind() == MInstruction::CALL) {
      MemEntries.clear();
      StmtVisitedVN[Inst] = 0;
      return {Inst, 0};
    }

    if (PreserveCarryOp) {
      StmtVisitedVN[Inst] = 0;
      return {Inst, 0};
    }

    // 7. Try local constant / identity fold when pure.
    MInstruction *Simplified = tryLocalFold(BB, Inst, OpVNs);
    if (Simplified != Inst) {
      // Re-evaluate Simplified (it may be a Dread, Constant, or new Binary).
      if (Simplified->getKind() == MInstruction::DREAD ||
          Simplified->getKind() == MInstruction::CONSTANT) {
        return rewriteAndValueNumberExpr(
            BB, CurRPO, CurStmt, ParentInst, ParentSlot, Simplified,
            AllowConstReplace, IsCarryConsumer, AllowSubexprCSE);
      }
      // Simplified is a freshly constructed Binary (e.g. mul->shl or add
      // reassoc)
      llvm::SmallVector<uint32_t, 2> SimpOpVNs;
      for (OperandNum I = 0, E = Simplified->getNumOperands(); I != E; ++I) {
        SimpOpVNs.push_back(getSimpleExprVN(Simplified->getOperand(I)));
      }
      Inst = Simplified;
      OpVNs = std::move(SimpOpVNs);
    }

    // 8. Pure non-trapping GVN / CSE lookup.
    ExprKey K;
    if (!makeExprKey(Inst, OpVNs, K)) {
      StmtVisitedVN[Inst] = 0;
      return {Inst, 0};
    }

    const unsigned Cost = exprCost(Inst);
    auto It = ExprTable.find(K);
    if (It != ExprTable.end()) {
      const uint32_t VN = It->second.VN;
      const uint32_t DefRPO = It->second.DefRPO;
      const uint32_t RepVar = getValidVarForVN(VN, Inst->getType());
      if (RepVar != kNoVar) {
        const bool SameBlock = (DefRPO == CurRPO);
        const bool SinglePredNonEntry =
            (CurRPO != 0 && TruePreds[CurRPO].size() == 1);
        if (Cost >= 1 && (SameBlock || SinglePredNonEntry || Cost >= 2)) {
          return {makeFreshDread(BB, Inst->getType(), RepVar), VN};
        }
      } else if (AllowSubexprCSE && DefRPO == CurRPO && Cost >= 2 &&
                 ParentInst != nullptr && !CarryBlock) {
        // Materialize an earlier same-block embedded subexpression (cost >= 2)
        // into a fresh CSE temporary so we don't recompute it.
        auto SubIt = BlockSubexprDefs.find(VN);
        if (SubIt != BlockSubexprDefs.end()) {
          SubexprDef Def = SubIt->second;
          BlockSubexprDefs.erase(SubIt);
          if (Def.ParentStmt && Def.ParentInst &&
              Def.ParentInst->getOperand(Def.Slot) == Def.Expr &&
              !PinnedSharedExprs.contains(Def.Expr) &&
              !PinnedPhiExprs.contains(Def.Expr)) {
            Variable *CseVar = F.createVariable(Def.Expr->getType());
            const uint32_t CseVarIdx = CseVar->getVarIdx();
            MInstruction *Assign = F.createInstruction<DassignInstruction>(
                false, BB, &Ctx.VoidType, Def.Expr, CseVarIdx);
            Def.ParentInst->setOperand(
                Def.Slot, makeFreshDread(BB, Def.Expr->getType(), CseVarIdx));
            PendingInserts.emplace_back(Def.ParentStmt, Assign);
            growNumVars(F.getNumVariables(), /*MarkNewModified=*/true);
            setVarState(CseVarIdx, VN, nullptr);
            bindVNToVar(VN, CseVarIdx);
            // Update FuncSeenExprs for Def.Expr so it isn't misidentified.
            recordFuncSeenExpr(Def.Expr, {CseVarIdx, VN, VN});
            return {makeFreshDread(BB, Inst->getType(), CseVarIdx), VN};
          }
        }
      }
      StmtVisitedVN[Inst] = VN;
      return {Inst, VN};
    }

    const uint32_t NewVN = ++NextVN;
    setExprEntry(K, {NewVN, CurRPO});
    StmtVisitedVN[Inst] = NewVN;
    if (AllowSubexprCSE && Cost >= 2 && ParentInst != nullptr &&
        !BlockHasCarryChain[BB.getIdx()] &&
        !(CurStmt->getKind() == MInstruction::DASSIGN &&
          ParentInst == CurStmt)) {
      BlockSubexprDefs.try_emplace(
          NewVN, SubexprDef{CurStmt, ParentInst, ParentSlot, Inst});
    }
    return {Inst, NewVN};
  }

  uint32_t getSimpleExprVN(const MInstruction *Inst) const {
    if (!Inst) {
      return 0;
    }
    if (const auto *Dr = llvm::dyn_cast<DreadInstruction>(Inst)) {
      return CurVarVN[Dr->getVarIdx()];
    }
    if (const auto *CI = llvm::dyn_cast<ConstantInstruction>(Inst)) {
      ExprKey K;
      if (makeExprKey(CI, {}, K)) {
        auto It = ExprTable.find(K);
        if (It != ExprTable.end()) {
          return It->second.VN;
        }
      }
      return 0;
    }
    auto SIt = StmtVisitedVN.find(Inst);
    if (SIt != StmtVisitedVN.end()) {
      return SIt->second;
    }
    return 0;
  }

  void registerSeenInTree(const MInstruction *Inst, uint32_t AssignVar,
                          uint32_t AssignVN, bool IsRoot) {
    if (!Inst || Inst->getKind() == MInstruction::CONSTANT ||
        Inst->getKind() == MInstruction::DREAD ||
        Inst->getKind() == MInstruction::PHI) {
      return;
    }
    auto VIt = StmtVisitedVN.find(Inst);
    const uint32_t ExprVN = (VIt != StmtVisitedVN.end()) ? VIt->second : 0;
    if (FuncSeenExprs.count(Inst) == 0) {
      recordFuncSeenExpr(Inst, SharedExprInfo{IsRoot ? AssignVar : kNoVar,
                                              IsRoot ? AssignVN : 0, ExprVN});
    }
    for (OperandNum I = 0, E = Inst->getNumOperands(); I != E; ++I) {
      registerSeenInTree(Inst->getOperand(I), kNoVar, 0, false);
    }
    if (const auto *Ld = llvm::dyn_cast<LoadInstruction>(Inst)) {
      registerSeenInTree(Ld->getIndex(), kNoVar, 0, false);
    } else if (const auto *IC = llvm::dyn_cast<ICallInstruction>(Inst)) {
      registerSeenInTree(IC->getCalleeAddr(), kNoVar, 0, false);
    }
  }

  bool canWidenMemCheckAcross(const MInstruction *Stmt, uint32_t BaseVN) const {
    if (!Stmt) {
      return false;
    }
    switch (Stmt->getKind()) {
    case MInstruction::STORE:
    case MInstruction::CALL:
    case MInstruction::WASM_CHECK:
    case MInstruction::BR:
    case MInstruction::BR_IF:
    case MInstruction::SWITCH:
    case MInstruction::RETURN:
    case MInstruction::PHI:
      return false;
    default:
      break;
    }
    if (exprMayTrap(Stmt)) {
      return false;
    }
    if (const auto *DA = llvm::dyn_cast<DassignInstruction>(Stmt)) {
      const MInstruction *RHS = DA->getOperand<0>();
      if (const auto *Ld = llvm::dyn_cast<LoadInstruction>(RHS)) {
        // Allow Instance* field loads ($0) or loads on the same BaseVN.
        if (const auto *BaseDr =
                llvm::dyn_cast<DreadInstruction>(Ld->getBase())) {
          if (BaseDr->getVarIdx() == 0) {
            return true;
          }
        }
        const MInstruction *Idx = Ld->getIndex();
        if (!Idx && BaseVN == 0) {
          return true;
        }
        if (Idx && BaseVN != 0 && getSimpleExprVN(Idx) == BaseVN) {
          return true;
        }
        return false;
      }
      return isPureNontrappingTree(RHS);
    }
    return false;
  }

  // Returns true if Chk was subsumed/erased.
  bool handleWasmCheckMemoryAccess(MBasicBlock &BB, uint32_t CurRPO,
                                   size_t StmtIdx,
                                   WasmCheckMemoryAccessInstruction *Chk) {
    // Rewrite Boundary (operand 0) and Base (out-of-band).
    MInstruction *OldBoundary = Chk->getOperand<0>();
    auto [NewBoundary, BoundaryVN] = rewriteAndValueNumberExpr(
        BB, CurRPO, Chk, Chk, 0, OldBoundary, true, false, false);
    MInstruction *OldBase = const_cast<MInstruction *>(Chk->getBase());
    MInstruction *NewBase = OldBase;
    uint32_t BaseVN = 0;
    if (OldBase) {
      auto [RewrittenBase, BVN] = rewriteAndValueNumberExpr(
          BB, CurRPO, Chk, nullptr, 0, OldBase, true, false, false);
      NewBase = RewrittenBase;
      BaseVN = BVN;
    }

    uint64_t Off = Chk->getOffset();
    const uint32_t Size = Chk->getSize();
    // Fold constant i32 Base into Offset when no uint64 overflow.
    llvm::APInt BaseConstVal;
    if (NewBase && matchIntConst(NewBase, BaseConstVal)) {
      const uint64_t U32Base = BaseConstVal.getZExtValue() & 0xFFFFFFFFULL;
      if (Off <= std::numeric_limits<uint64_t>::max() - U32Base) {
        Off += U32Base;
        NewBase = nullptr;
        BaseVN = 0;
      }
    }

    if (NewBoundary != OldBoundary || NewBase != OldBase ||
        Off != Chk->getOffset()) {
      auto *NewChk = F.createInstruction<WasmCheckMemoryAccessInstruction>(
          false, BB, Ctx, NewBase, Off, Size, NewBoundary);
      BB.replaceStatement(Chk, NewChk);
      Chk = NewChk;
    }

    if (Size == 0 || Off > std::numeric_limits<uint64_t>::max() - Size) {
      return false;
    }
    const uint64_t EndOff = Off + uint64_t(Size);
    if (EndOff > kMaxSafeMemEndOff || BoundaryVN == 0) {
      return false;
    }
    if (NewBase != nullptr && BaseVN == 0) {
      return false;
    }

    const MemCheckKey Key{BaseVN, BoundaryVN};
    auto It = MemCheckTable.find(Key);
    if (It != MemCheckTable.end()) {
      const MemCheckEntry &Prev = It->second;
      if (EndOff <= Prev.MaxEndOff) {
        // Dominated check is strictly subsumed.
        BB.eraseStatement(Chk);
        return true;
      }
      // Try straight-line same-block widening when no intervening side-effects.
      if (Prev.DefRPO == CurRPO && Prev.DefChk != nullptr) {
        size_t PrevIdx = StmtIdx;
        for (size_t K = 0; K < StmtIdx; ++K) {
          if (BB.begin()[K] == Prev.DefChk) {
            PrevIdx = K;
            break;
          }
        }
        bool CanWiden = (PrevIdx < StmtIdx);
        for (size_t K = PrevIdx + 1; K < StmtIdx; ++K) {
          if (!canWidenMemCheckAcross(BB.begin()[K], BaseVN)) {
            CanWiden = false;
            break;
          }
        }
        if (CanWiden) {
          auto *Widened = F.createInstruction<WasmCheckMemoryAccessInstruction>(
              false, BB, Ctx,
              const_cast<MInstruction *>(Prev.DefChk->getBase()), Off, Size,
              const_cast<MInstruction *>(Prev.DefChk->getBoundary()));
          BB.replaceStatement(Prev.DefChk, Widened);
          setMemCheckEntry(Key, {EndOff, CurRPO, PrevIdx, Widened});
          BB.eraseStatement(Chk);
          return true;
        }
      }
    }

    setMemCheckEntry(Key, {EndOff, CurRPO, StmtIdx, Chk});
    return false;
  }

  void replaceTrackedStmt(MInstruction *OldStmt, MInstruction *NewStmt) {
    for (auto &P : PendingInserts) {
      if (P.first == OldStmt) {
        P.first = NewStmt;
      }
    }
    for (auto &KV : BlockSubexprDefs) {
      if (KV.second.ParentStmt == OldStmt) {
        KV.second.ParentStmt = NewStmt;
      }
      if (KV.second.ParentInst == OldStmt) {
        KV.second.ParentInst = NewStmt;
      }
    }
  }

  void processBlock(uint32_t CurRPO) {
    MBasicBlock &BB = *RPOBlocks[CurRPO];
    BlockSubexprDefs.clear();
    PendingInserts.clear();
    CurStmtSeq = 0;
    const bool CarryBlock = (BlockHasCarryChain[BB.getIdx()] != 0);

    for (size_t StmtIdx = 0; StmtIdx < BB.getNumStatements();) {
      MInstruction *Stmt = BB.begin()[StmtIdx];
      CurStmtSeq = static_cast<uint32_t>(StmtIdx);
      StmtVisitedVN.clear();
      PendingDassignLoadInst = nullptr;
      PendingDassignLoadIdx = ~size_t(0);

      if (auto *Phi = llvm::dyn_cast<PhiInstruction>(Stmt)) {
        if (PhiVNs.count(Phi) == 0) {
          PhiVNs[Phi] = ++NextVN;
        }
        ++StmtIdx;
        continue;
      }

      if (auto *Chk = llvm::dyn_cast<WasmCheckMemoryAccessInstruction>(Stmt)) {
        if (handleWasmCheckMemoryAccess(BB, CurRPO, StmtIdx, Chk)) {
          continue; // Stmt erased; next stmt slid into StmtIdx.
        }
        ++StmtIdx;
        continue;
      }

      if (auto *DA = llvm::dyn_cast<DassignInstruction>(Stmt)) {
        const uint32_t VarIdx = DA->getVarIdx();
        MInstruction *OldRHS = DA->getOperand<0>();
        auto [NewRHS, RHS_VN] = rewriteAndValueNumberExpr(
            BB, CurRPO, DA, DA, 0, OldRHS, true, false, !CarryBlock);
        if (NewRHS != OldRHS) {
          DA->setOperand<0>(NewRHS);
        }

        if (containsCall(DA)) {
          clearMemChecksScoped();
          MemEntries.clear();
        }

        // Compute new VN & Const for VarIdx.
        uint32_t NewVarVN = RHS_VN;
        const ConstantInstruction *NewVarConst = nullptr;
        if (NewVarVN == 0) {
          NewVarVN = ++NextVN;
        }
        if (auto *CI = llvm::dyn_cast<ConstantInstruction>(NewRHS);
            CI && CI->getType()->isInteger()) {
          NewVarConst = CI;
        } else if (auto *Dr = llvm::dyn_cast<DreadInstruction>(NewRHS)) {
          if (Dr->getVarIdx() != ProtectedVar) {
            NewVarConst = CurVarConst[Dr->getVarIdx()];
          }
        }

        if (VarIdx != ProtectedVar) {
          setVarState(VarIdx, NewVarVN, NewVarConst);
          bindVNToVar(NewVarVN, VarIdx);
          if (PendingDassignLoadInst != nullptr &&
              PendingDassignLoadInst == NewRHS &&
              PendingDassignLoadIdx < MemEntries.size()) {
            MemEntries[PendingDassignLoadIdx].ValVN = NewVarVN;
          }
        }
        PendingDassignLoadInst = nullptr;
        PendingDassignLoadIdx = ~size_t(0);
        registerSeenInTree(NewRHS, VarIdx, NewVarVN, true);
        ++StmtIdx;
        continue;
      }

      if (auto *St = llvm::dyn_cast<StoreInstruction>(Stmt)) {
        MInstruction *OldVal = St->getOperand<0>();
        auto [NewVal, ValVN] = rewriteAndValueNumberExpr(
            BB, CurRPO, St, St, 0, OldVal, true, false, !CarryBlock);
        if (NewVal != OldVal) {
          St->setOperand<0>(NewVal);
        }
        MInstruction *OldBase = St->getOperand<1>();
        auto [NewBase, BaseVN] = rewriteAndValueNumberExpr(
            BB, CurRPO, St, St, 1, OldBase, true, false, false);
        (void)BaseVN;
        if (NewBase != OldBase) {
          St->setOperand<1>(NewBase);
        }
        MInstruction *OldIdx = const_cast<MInstruction *>(St->getIndex());
        MInstruction *NewIdx = OldIdx;
        if (OldIdx) {
          auto [RewrittenIdx, IdxVN] = rewriteAndValueNumberExpr(
              BB, CurRPO, St, nullptr, 0, OldIdx, true, false, false);
          (void)IdxVN;
          NewIdx = RewrittenIdx;
        }
        int32_t NewOff = St->getOffset();
        if (NewIdx &&
            tryFoldConstMemIndex(NewIdx, St->getScale(), NewOff, NewOff)) {
          NewIdx = nullptr;
        }
        if (NewIdx != OldIdx || NewOff != St->getOffset()) {
          auto *NewSt = F.createInstruction<StoreInstruction>(
              false, BB, St->getType(), St->getOperand<0>(),
              St->getOperand<1>(), St->getScale(), NewIdx, NewOff);
          BB.replaceStatement(St, NewSt);
          replaceTrackedStmt(St, NewSt);
          Stmt = NewSt;
          St = NewSt;
        }
        if (containsCall(St)) {
          clearMemChecksScoped();
          MemEntries.clear();
        } else {
          MemLocEntry StLoc;
          MType *ValTy = NewVal ? NewVal->getType() : nullptr;
          const bool ValidLoc =
              isPureNontrappingMemAddr(St->getOperand<1>(), St->getIndex()) &&
              buildMemLoc(St->getOperand<1>(), St->getIndex(), St->getScale(),
                          St->getOffset(), ValTy, ValTy,
                          /*Sext=*/false, /*IsStore=*/true, StLoc);
          invalidateMemEntriesOnStore(StLoc, ValidLoc);
          const bool IsProtectedDread =
              NewVal && llvm::isa<DreadInstruction>(NewVal) &&
              llvm::cast<DreadInstruction>(NewVal)->getVarIdx() == ProtectedVar;
          if (ValidLoc && !IsProtectedDread) {
            StLoc.ValVN = ValVN;
            StLoc.StmtSeq = CurStmtSeq;
            if (auto *CI = llvm::dyn_cast<ConstantInstruction>(NewVal)) {
              StLoc.ConstInst = CI;
            } else if (auto *Dr = llvm::dyn_cast<DreadInstruction>(NewVal)) {
              if (CurVarConst[Dr->getVarIdx()] != nullptr) {
                StLoc.ConstInst = CurVarConst[Dr->getVarIdx()];
              }
            }
            recordMemEntry(StLoc);
          }
        }
        registerSeenInTree(Stmt->getOperand<0>(), kNoVar, 0, false);
        registerSeenInTree(Stmt->getOperand<1>(), kNoVar, 0, false);
        registerSeenInTree(NewIdx, kNoVar, 0, false);
        ++StmtIdx;
        continue;
      }

      if (auto *IC = llvm::dyn_cast<ICallInstruction>(Stmt)) {
        for (OperandNum I = 0, E = IC->getNumOperands(); I != E; ++I) {
          MInstruction *OldOp = IC->getOperand(I);
          auto [NewOp, OpVN] = rewriteAndValueNumberExpr(
              BB, CurRPO, IC, IC, I, OldOp, true, false, false);
          (void)OpVN;
          if (NewOp != OldOp) {
            IC->setOperand(I, NewOp);
          }
        }
        MInstruction *OldCallee = IC->getCalleeAddr();
        if (OldCallee) {
          auto [NewCallee, CalleeVN] = rewriteAndValueNumberExpr(
              BB, CurRPO, IC, nullptr, 0, OldCallee, true, false, false);
          (void)CalleeVN;
          if (NewCallee != OldCallee) {
            CompileVector<MInstruction *> Args(Ctx.MemPool);
            Args.reserve(IC->getNumOperands());
            for (OperandNum I = 0, E = IC->getNumOperands(); I != E; ++I) {
              Args.push_back(IC->getOperand(I));
            }
            auto *NewIC = F.createInstruction<ICallInstruction>(
                false, BB, IC->getType(), NewCallee, Args);
            if (IC->isPreserveAll()) {
              NewIC->setPreserveAll();
            }
            BB.replaceStatement(IC, NewIC);
            replaceTrackedStmt(IC, NewIC);
            Stmt = NewIC;
          }
        }
        clearMemChecksScoped();
        MemEntries.clear();
        for (OperandNum I = 0, E = Stmt->getNumOperands(); I != E; ++I) {
          registerSeenInTree(Stmt->getOperand(I), kNoVar, 0, false);
        }
        registerSeenInTree(llvm::cast<ICallInstruction>(Stmt)->getCalleeAddr(),
                           kNoVar, 0, false);
        ++StmtIdx;
        continue;
      }

      // Generic statements: CALL, BR, BR_IF, SWITCH, RETURN,
      // WASM_CHECK_STACK_BOUNDARY, WASM_VISIT_STACK_GUARD.
      for (OperandNum I = 0, E = Stmt->getNumOperands(); I != E; ++I) {
        MInstruction *OldOp = Stmt->getOperand(I);
        if (!OldOp) {
          continue;
        }
        auto [NewOp, OpVN] = rewriteAndValueNumberExpr(
            BB, CurRPO, Stmt, Stmt, I, OldOp, true, false, !CarryBlock);
        (void)OpVN;
        if (NewOp != OldOp) {
          Stmt->setOperand(I, NewOp);
        }
      }
      if (containsCall(Stmt)) {
        clearMemChecksScoped();
        MemEntries.clear();
      } else if (Stmt->getKind() == MInstruction::RETURN ||
                 (StmtIdx + 1 < BB.getNumStatements() &&
                  (Stmt->getKind() == MInstruction::BR ||
                   Stmt->getKind() == MInstruction::SWITCH ||
                   (Stmt->getKind() == MInstruction::BR_IF &&
                    llvm::cast<BrIfInstruction>(Stmt)->hasFalseBlock())))) {
        MemEntries.clear();
      }
      for (OperandNum I = 0, E = Stmt->getNumOperands(); I != E; ++I) {
        registerSeenInTree(Stmt->getOperand(I), kNoVar, 0, false);
      }
      ++StmtIdx;
    }

    // Splice any lazy subexpression CSE materializations right before their
    // target statements.
    if (!PendingInserts.empty()) {
      for (auto [BeforeStmt, NewAssign] : PendingInserts) {
        for (size_t Idx = 0; Idx < BB.getNumStatements(); ++Idx) {
          if (BB.begin()[Idx] == BeforeStmt) {
            BB.addStatement(Idx, NewAssign);
            break;
          }
        }
      }
      PendingInserts.clear();
    }
  }

  static bool blockStillTargets(const MBasicBlock &BB,
                                const MBasicBlock *Target) {
    for (const MInstruction *S : BB) {
      if (const auto *Br = llvm::dyn_cast<BrInstruction>(S)) {
        if (Br->getTargetBlock() == Target) {
          return true;
        }
      } else if (const auto *BI = llvm::dyn_cast<BrIfInstruction>(S)) {
        if (BI->getTrueBlock() == Target ||
            (BI->hasFalseBlock() && BI->getFalseBlock() == Target)) {
          return true;
        }
      } else if (const auto *Sw = llvm::dyn_cast<SwitchInstruction>(S)) {
        if (Sw->getDefaultBlock() == Target) {
          return true;
        }
        for (uint32_t K = 0; K < Sw->getNumCases(); ++K) {
          if (Sw->getCaseBlock(K) == Target) {
            return true;
          }
        }
      }
    }
    return false;
  }

  bool foldConstBranches() {
    bool ChangedCFG = false;
    for (MBasicBlock *BB : RPOBlocks) {
      for (size_t I = 0; I < BB->getNumStatements();) {
        auto *BrIf = llvm::dyn_cast<BrIfInstruction>(BB->begin()[I]);
        if (!BrIf) {
          ++I;
          continue;
        }
        llvm::APInt CondVal;
        if (!matchIntConst(BrIf->getOperand<0>(), CondVal)) {
          ++I;
          continue;
        }
        MBasicBlock *TrueBB = BrIf->getTrueBlock();
        MBasicBlock *FalseBB =
            BrIf->hasFalseBlock() ? BrIf->getFalseBlock() : nullptr;
        const bool Taken = !CondVal.isZero();
        MBasicBlock *Keep = Taken ? TrueBB : FalseBB;
        MBasicBlock *Drop = Taken ? FalseBB : TrueBB;

        if (Keep == nullptr) {
          BB->eraseStatement(BrIf);
          if (Drop && !blockStillTargets(*BB, Drop)) {
            removeEdgeAndPhiIncomings(*BB, Drop);
            ChangedCFG = true;
          }
          continue;
        }
        const bool HadFalse = BrIf->hasFalseBlock();
        if (HadFalse)
          FoldedBlocks.push_back(BB);
        BrInstruction *NewBr =
            F.createInstruction<BrInstruction>(false, *BB, Ctx, Keep);
        BB->replaceStatement(BrIf, NewBr);

        llvm::SmallVector<MBasicBlock *, 4> MaybeDrop;
        if (Drop && Drop != Keep) {
          MaybeDrop.push_back(Drop);
        }
        if (!HadFalse) {
          // Statements after an unconditional br inside BB are unreachable.
          while (BB->getNumStatements() > I + 1) {
            MInstruction *Tail = BB->begin()[BB->getNumStatements() - 1];
            if (const auto *TBr = llvm::dyn_cast<BrInstruction>(Tail)) {
              MaybeDrop.push_back(TBr->getTargetBlock());
            } else if (const auto *TBI =
                           llvm::dyn_cast<BrIfInstruction>(Tail)) {
              MaybeDrop.push_back(TBI->getTrueBlock());
              if (TBI->hasFalseBlock()) {
                MaybeDrop.push_back(TBI->getFalseBlock());
              }
            } else if (const auto *TSw =
                           llvm::dyn_cast<SwitchInstruction>(Tail)) {
              MaybeDrop.push_back(
                  const_cast<MBasicBlock *>(TSw->getDefaultBlock()));
              for (uint32_t K = 0; K < TSw->getNumCases(); ++K) {
                MaybeDrop.push_back(
                    const_cast<MBasicBlock *>(TSw->getCaseBlock(K)));
              }
            }
            BB->eraseStatement(Tail);
          }
        }
        for (MBasicBlock *Cand : MaybeDrop) {
          if (Cand && !blockStillTargets(*BB, Cand)) {
            removeEdgeAndPhiIncomings(*BB, Cand);
            ChangedCFG = true;
          }
        }
        ++I;
      }
    }
    return ChangedCFG;
  }

  // A folded inner branch can expose a tiny diamond. Restrict speculation
  // to single integer ALU operations on the two locals already read by the
  // comparison. Neither arm can trap, touch memory or increase input liveness.
  void selectFoldedDiamond(MBasicBlock *Folded) {
    if (!llvm::hasSingleElement(Folded->predecessors()))
      return;
    auto *Head = *Folded->predecessors().begin();
    if (Head->empty() || BlockHasCarryChain[Head->getIdx()] ||
        std::distance(Head->successors().begin(), Head->successors().end()) !=
            2)
      return;
    auto *Br = llvm::dyn_cast<BrIfInstruction>(Head->end()[-1]);
    if (!Br || !Br->hasFalseBlock() ||
        Br->getTrueBlock() == Br->getFalseBlock() ||
        (Br->getTrueBlock() != Folded && Br->getFalseBlock() != Folded))
      return;
    const int32_t RPO = RPOIdxByBB[Head->getIdx()];
    if (RPO < 0 || !BlockNonTermTargets[RPO].empty())
      return;
    auto *Cond = llvm::dyn_cast<CmpInstruction>(Br->getOperand<0>());
    if (!Cond || !orderMask(Cond->getPredicate(), false))
      return;
    auto *L = llvm::dyn_cast<DreadInstruction>(Cond->getOperand<0>());
    auto *R = llvm::dyn_cast<DreadInstruction>(Cond->getOperand<1>());
    if (!L || !R || L->getVarIdx() == ProtectedVar ||
        R->getVarIdx() == ProtectedVar)
      return;
    auto *Ty = L->getType();
    if ((!Ty->isI32() && !Ty->isI64()) || R->getType() != Ty)
      return;

    auto UniqueEdge = [&](MBasicBlock *From, MBasicBlock *To) {
#ifdef ZEN_ENABLE_EVM
      if (To->isJumpDestBB())
        return false;
#endif
      return To != F.getEntryBasicBlock() && To != Head &&
             llvm::hasSingleElement(To->predecessors()) &&
             *To->predecessors().begin() == From &&
             llvm::hasSingleElement(To->successors()) &&
             !BlockHasCarryChain[To->getIdx()];
    };
    MBasicBlock *Join = nullptr;
    uint32_t Var = kNoVar;
    llvm::SmallVector<MBasicBlock *, 4> Arms;
    auto Match = [&](MBasicBlock *BB) -> MInstruction * {
      if (!UniqueEdge(Head, BB))
        return nullptr;
      Arms.push_back(BB);
      // Folding may have left a single forwarding edge.
      if (BB->getNumStatements() == 1) {
        auto *Jump = llvm::dyn_cast<BrInstruction>(*BB->begin());
        if (!Jump || !UniqueEdge(BB, Jump->getTargetBlock()))
          return nullptr;
        BB = Jump->getTargetBlock();
        Arms.push_back(BB);
      }
      if (BB->getNumStatements() != 2)
        return nullptr;
      auto *Assign = llvm::dyn_cast<DassignInstruction>(*BB->begin());
      auto *Exit = llvm::dyn_cast<BrInstruction>(BB->end()[-1]);
      if (!Assign || !Exit || (Join && Exit->getTargetBlock() != Join) ||
          (Var != kNoVar && Var != Assign->getVarIdx()) ||
          Assign->getVarIdx() == ProtectedVar)
        return nullptr;
      Join = Exit->getTargetBlock();
      Var = Assign->getVarIdx();
      auto *Expr = Assign->getOperand<0>();
      if (Expr->getKind() != MInstruction::BINARY || Expr->getType() != Ty ||
          SharedTrees.contains(Expr) || PinnedPhiExprs.contains(Expr) ||
          PinnedSharedExprs.contains(Expr))
        return nullptr;
      switch (Expr->getOpcode()) {
      case OP_add:
      case OP_sub:
      case OP_xor:
      case OP_and:
      case OP_or:
        break;
      default:
        return nullptr;
      }
      for (unsigned I : {0u, 1u}) {
        auto *D = llvm::dyn_cast<DreadInstruction>(Expr->getOperand(I));
        if (!D || D->getType() != Ty ||
            (D->getVarIdx() != L->getVarIdx() &&
             D->getVarIdx() != R->getVarIdx()))
          return nullptr;
      }
      return Expr;
    };

    auto *Yes = Match(Br->getTrueBlock());
    if (!Yes)
      return;
    auto *No = Match(Br->getFalseBlock());
    if (!No || !Join || Join == Head || !Join->phis().empty() ||
        llvm::is_contained(Arms, Join))
      return;
    auto Copy = [&](MInstruction *E) {
      auto Read = [&](unsigned I) {
        return makeFreshDread(
            *Head, Ty,
            llvm::cast<DreadInstruction>(E->getOperand(I))->getVarIdx());
      };
      return makeBin(*Head, E->getOpcode(), Ty, Read(0), Read(1));
    };
    auto *Left = Copy(Yes);
    auto *Right = Copy(No);
    auto *Sel = F.createInstruction<SelectInstruction>(false, *Head, Ty, Cond,
                                                       Left, Right);
    auto *Store = F.createInstruction<DassignInstruction>(
        false, *Head, &Ctx.VoidType, Sel, Var);
    Head->replaceStatement(Br, Store);
    Head->removeSuccessor(Br->getTrueBlock());
    Head->removeSuccessor(Br->getFalseBlock());
    for (auto *BB : Arms) {
      BB->removeSuccessor(*BB->successors().begin());
      BB->clear();
    }
    F.createInstruction<BrInstruction>(true, *Head, Ctx, Join);
    Head->addSuccessor(Join);
  }

  void runDeadDassignElim() {
    const uint32_t NumReach = static_cast<uint32_t>(RPOBlocks.size());
    if (NumReach == 0 || NumVars == 0) {
      return;
    }
    const bool UseGlobalLiveness =
        static_cast<size_t>(NumReach) * static_cast<size_t>(NumVars) <=
        kMaxDataflowWork;

    llvm::DenseMap<uint64_t, llvm::SmallVector<uint32_t, 4>> EdgePhiUses;
    auto makeEdgeKey = [](uint32_t PredRPO, uint32_t SuccRPO) -> uint64_t {
      return (static_cast<uint64_t>(PredRPO) << 32) |
             static_cast<uint64_t>(SuccRPO);
    };
    if (UseGlobalLiveness) {
      for (uint32_t SuccRPO = 0; SuccRPO < NumReach; ++SuccRPO) {
        MBasicBlock *BB = RPOBlocks[SuccRPO];
        for (const MInstruction *Stmt : *BB) {
          if (const auto *Phi = llvm::dyn_cast<PhiInstruction>(Stmt)) {
            for (size_t J = 0; J < Phi->getNumIncoming(); ++J) {
              MBasicBlock *PredBB = Phi->getIncomingBlock(J);
              const MInstruction *Val = Phi->getIncomingValue(J);
              if (!PredBB || !Val) {
                continue;
              }
              const int32_t PredRPO = RPOIdxByBB[PredBB->getIdx()];
              if (PredRPO >= 0) {
                auto &Vec = EdgePhiUses[makeEdgeKey(
                    static_cast<uint32_t>(PredRPO), SuccRPO)];
                collectDreadsInExpr(Val, [&](uint32_t V) { Vec.push_back(V); });
              }
            }
          }
        }
      }
      for (auto &KV : EdgePhiUses) {
        auto &Vec = KV.second;
        std::sort(Vec.begin(), Vec.end());
        Vec.erase(std::unique(Vec.begin(), Vec.end()), Vec.end());
      }
    }

    auto unionEdgeRPO = [&](uint32_t PredRPO, uint32_t SuccRPO,
                            llvm::BitVector &LV,
                            llvm::ArrayRef<llvm::BitVector> LiveIn) {
      LV |= LiveIn[static_cast<size_t>(SuccRPO)];
      auto It = EdgePhiUses.find(makeEdgeKey(PredRPO, SuccRPO));
      if (It != EdgePhiUses.end()) {
        for (uint32_t V : It->second) {
          LV.set(V);
        }
      }
    };

    auto unionBlockRPO = [&](uint32_t PredRPO, const MBasicBlock *T,
                             llvm::BitVector &LV,
                             llvm::ArrayRef<llvm::BitVector> LiveIn) {
      if (!T) {
        return;
      }
      const int32_t TR = RPOIdxByBB[T->getIdx()];
      if (TR >= 0) {
        unionEdgeRPO(PredRPO, static_cast<uint32_t>(TR), LV, LiveIn);
      }
    };

    auto hasFullTerminator = [](const MBasicBlock &BB) {
      if (BB.getNumStatements() == 0) {
        return false;
      }
      const MInstruction *Last = BB.begin()[BB.getNumStatements() - 1];
      switch (Last->getKind()) {
      case MInstruction::BR:
      case MInstruction::SWITCH:
      case MInstruction::RETURN:
        return true;
      case MInstruction::BR_IF:
        return llvm::cast<BrIfInstruction>(Last)->hasFalseBlock();
      default:
        return false;
      }
    };

    // Up to 2 passes to catch cross-block dead assignment cascades cleanly.
    for (int Pass = 0; Pass < 2; ++Pass) {
      llvm::SmallVector<llvm::BitVector, 32> LiveIn(
          NumReach, llvm::BitVector(NumVars, false));
      llvm::SmallVector<llvm::BitVector, 32> LiveOut(
          NumReach, llvm::BitVector(NumVars, false));

      auto stepStmtBackward = [&](uint32_t CurRPO, const MInstruction *Stmt,
                                  llvm::BitVector &LV) {
        if (Stmt->getKind() == MInstruction::PHI) {
          return;
        }
        if (const auto *DA = llvm::dyn_cast<DassignInstruction>(Stmt)) {
          LV.reset(DA->getVarIdx());
          collectDreadsInExpr(DA->getOperand<0>(),
                              [&](uint32_t V) { LV.set(V); });
          return;
        }
        if (const auto *Br = llvm::dyn_cast<BrInstruction>(Stmt)) {
          unionBlockRPO(CurRPO, Br->getTargetBlock(), LV, LiveIn);
          return;
        }
        if (const auto *BI = llvm::dyn_cast<BrIfInstruction>(Stmt)) {
          unionBlockRPO(CurRPO, BI->getTrueBlock(), LV, LiveIn);
          if (BI->hasFalseBlock()) {
            unionBlockRPO(CurRPO, BI->getFalseBlock(), LV, LiveIn);
          }
          collectDreadsInExpr(BI->getOperand<0>(),
                              [&](uint32_t V) { LV.set(V); });
          return;
        }
        if (const auto *Sw = llvm::dyn_cast<SwitchInstruction>(Stmt)) {
          unionBlockRPO(CurRPO, Sw->getDefaultBlock(), LV, LiveIn);
          for (uint32_t K = 0; K < Sw->getNumCases(); ++K) {
            unionBlockRPO(CurRPO, Sw->getCaseBlock(K), LV, LiveIn);
          }
          collectDreadsInExpr(Sw->getOperand<0>(),
                              [&](uint32_t V) { LV.set(V); });
          return;
        }
        if (Stmt->getKind() == MInstruction::RETURN && ProtectedVar != kNoVar) {
          LV.set(ProtectedVar);
        }
        collectDreadsInExpr(Stmt, [&](uint32_t V) { LV.set(V); });
      };

      bool Converged = false;
      if (UseGlobalLiveness) {
        llvm::BitVector TmpOut(NumVars, false);
        llvm::BitVector TmpIn(NumVars, false);
        for (unsigned Iter = 0; Iter < kMaxDataflowIters; ++Iter) {
          bool Changed = false;
          for (uint32_t I = NumReach; I > 0; --I) {
            const uint32_t R = I - 1;
            const MBasicBlock &BB = *RPOBlocks[R];
            TmpOut.reset();
            if (!hasFullTerminator(BB)) {
              for (uint32_t SR : TrueSuccs[R]) {
                unionEdgeRPO(R, SR, TmpOut, LiveIn);
              }
            }
            if (TmpOut != LiveOut[R]) {
              LiveOut[R] = TmpOut;
              Changed = true;
            }
            TmpIn = TmpOut;
            for (size_t K = BB.getNumStatements(); K > 0; --K) {
              stepStmtBackward(R, BB.begin()[K - 1], TmpIn);
            }
            if (TmpIn != LiveIn[R]) {
              LiveIn[R] = TmpIn;
              Changed = true;
            }
          }
          if (!Changed) {
            Converged = true;
            break;
          }
        }
      }
      if (!UseGlobalLiveness || !Converged) {
        for (uint32_t R = 0; R < NumReach; ++R) {
          LiveOut[R].set(0, NumVars);
          LiveIn[R].set(0, NumVars);
        }
      }

      size_t TotalErased = 0;
      llvm::BitVector LiveVars(NumVars, false);
      llvm::SmallVector<uint8_t, 64> DeadMask;
      llvm::SmallVector<MInstruction *, 64> KeptStmts;

      for (uint32_t R = 0; R < NumReach; ++R) {
        MBasicBlock &BB = *RPOBlocks[R];
        const size_t NStmts = BB.getNumStatements();
        if (NStmts == 0) {
          continue;
        }
        const bool CarryBlock = (BlockHasCarryChain[BB.getIdx()] != 0);
        LiveVars = LiveOut[R];
        DeadMask.assign(NStmts, 0);
        size_t DeadInBB = 0;

        for (size_t I = NStmts; I > 0; --I) {
          MInstruction *Stmt = BB.begin()[I - 1];
          if (Stmt->getKind() == MInstruction::PHI) {
            continue;
          }
          if (auto *DA = llvm::dyn_cast<DassignInstruction>(Stmt)) {
            const uint32_t V = DA->getVarIdx();
            const MInstruction *RHS = DA->getOperand<0>();
            if (!LiveVars[V] && V != ProtectedVar &&
                isSafeToDropRHS(RHS, CarryBlock, PinnedSharedExprs)) {
              DeadMask[I - 1] = 1;
              ++DeadInBB;
              continue;
            }
            LiveVars.reset(V);
            collectDreadsInExpr(RHS,
                                [&](uint32_t ReadV) { LiveVars.set(ReadV); });
            continue;
          }
          stepStmtBackward(R, Stmt, LiveVars);
        }

        if (DeadInBB == 0) {
          continue;
        }
        TotalErased += DeadInBB;
        if (DeadInBB <= 4) {
          for (size_t I = NStmts; I > 0; --I) {
            if (DeadMask[I - 1]) {
              BB.eraseStatement(BB.begin()[I - 1]);
            }
          }
        } else {
          KeptStmts.clear();
          KeptStmts.reserve(NStmts - DeadInBB);
          for (size_t I = 0; I < NStmts; ++I) {
            if (!DeadMask[I]) {
              KeptStmts.push_back(BB.begin()[I]);
            }
          }
          BB.clear();
          for (MInstruction *K : KeptStmts) {
            BB.addStatement(K);
          }
        }
      }

      if (TotalErased == 0 || !UseGlobalLiveness) {
        break;
      }
    }
  }
};

} // namespace

void MIRValueOpt::runOnMFunction(MFunction &Func) {
  ValueOptImpl Impl(Func);
  Impl.run();
}
