// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "compiler/context.h"
#include "compiler/mir/basic_block.h"
#include "compiler/mir/constants.h"
#include "compiler/mir/function.h"
#include "compiler/mir/instruction.h"
#include "compiler/mir/instructions.h"
#include "compiler/mir/opcode.h"
#include "compiler/mir/pointer.h"
#include "compiler/mir/type.h"
#include "llvm/ADT/BitVector.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Support/Casting.h"
#include "llvm/Support/Debug.h"
#include <algorithm>
#include <climits>
#include <cstdint>
#include <limits>

namespace COMPILER {

// Design reference:
//   Wasmtime/Cranelift tracks fuel via a buffered accumulator flushed at
//   control-flow boundaries. Because dWasm requires exact gas accounting and
//   exact trap/partial-write ordering across every loop iteration, this pass
//   instead proves an entry guard for K safe iterations (sufficient fuel,
//   non-overflowing affine memory bounds, no early exit/trap) and falls back
//   to the unmodified step-by-step metered loop otherwise.

// Exact gas-metering loop batching pass for dWasm / gas-instrumented Wasm
// functions.
//
// For provably trap-free, call-free counted single-block (bottom-tested) or
// two-block (top-tested) loops with constant per-iteration gas cost C > 0:
//   - Wraps loop entry with a batch dispatcher that proves at batch entry:
//       (1) >= K iterations remain without wraparound / early exit,
//       (2) remaining Instance::Gas >= K * C (checked without u64 overflow),
//       (3) every linear-memory access across all K iterations is strictly
//           in-bounds (< Instance::Memories[0].MemSize) and never wraps the
//           32-bit Wasm address space.
//   - Fast batch path deducts K * C once directly on Instance::Gas before
//     entering a tight K-iteration inner loop (with zero per-iteration gas
//     checks, zero per-iteration software memory bounds checks, and zero extra
//     Gas/MemSize live registers across the inner loop).
//   - Whenever any precondition fails (Rem < K, Gas < K * C, or OOB imminent),
//     control branches directly to the unmodified original per-iteration scalar
//     loop, preserving bit-exact return values, trap priority, remaining gas,
//     globals, and linear memory.
class DwasmGasBatch {
public:
  static constexpr uint32_t kDefaultBatchFactor = 64;

  struct Config {
    uint64_t GasOffset = 0;
    uint64_t GlobalVarBaseOffset = 0;
    uint64_t GlobalVarSize = 0;
    uint64_t MemorySizeOffset = 0;
    uint64_t MemoryPagesOffset = 0;
    uint32_t NumWasmVars = 0;
    VariableIdx MemoryBaseIdx = VariableIdx(-1);
    VariableIdx MemorySizeIdx = VariableIdx(-1);
    uint32_t BatchFactor = kDefaultBatchFactor;
  };

  explicit DwasmGasBatch(const Config &Cfg) : Cfg(Cfg) {}

  __attribute__((noinline)) uint32_t runOnMFunction(MFunction &F) {
    if (Cfg.BatchFactor < 2 || Cfg.GasOffset > INT32_MAX ||
        Cfg.MemorySizeOffset > INT32_MAX) {
      return 0;
    }

    const uint32_t OrigNumBBs = F.getNumBasicBlocks();
    if (OrigNumBBs < 2) {
      return 0;
    }

    const auto &ExceptionSetBBs = F.getExceptionSetBBs();
    auto GasIt = ExceptionSetBBs.find(zen::common::ErrorCode::GasLimitExceeded);
    if (GasIt == ExceptionSetBBs.end() || GasIt->second == nullptr) {
      return 0;
    }
    MBasicBlock *GasExceedBB = GasIt->second;

    llvm::SmallPtrSet<const MBasicBlock *, 16> ExceptionBBs;
    if (F.getExceptionHandlingBB()) {
      ExceptionBBs.insert(F.getExceptionHandlingBB());
    }
    if (F.getExceptionReturnBB()) {
      ExceptionBBs.insert(F.getExceptionReturnBB());
    }
    for (const auto &[Err, EBB] : ExceptionSetBBs) {
      (void)Err;
      if (EBB) {
        ExceptionBBs.insert(EBB);
      }
    }

    llvm::BitVector Processed(OrigNumBBs, false);
    uint32_t NumBatched = 0;

    // Deterministic order by original block index; newly appended blocks have
    // indices >= OrigNumBBs and are never revisited.
    for (uint32_t BBIdx = 1; BBIdx < OrigNumBBs; ++BBIdx) {
      if (Processed[BBIdx]) {
        continue;
      }
      MBasicBlock *HeaderBB = F.getBasicBlock(BBIdx);
      if (tryBatchLoopAtHeader(F, HeaderBB, OrigNumBBs, GasExceedBB,
                               ExceptionBBs, Processed)) {
        ++NumBatched;
      }
    }

#ifdef ZEN_ENABLE_MULTIPASS_JIT_LOGGING
    if (NumBatched > 0) {
      llvm::dbgs() << "\n########## MIR Dump After dWasm Gas Batching ("
                   << NumBatched << " loops) ##########\n\n";
      F.dump();
    }
#endif
    return NumBatched;
  }

private:
  static constexpr uint32_t kNoVar = ~0u;
  static constexpr uint32_t kMaxBodyStmts = 256;
  static constexpr uint32_t kMaxExprNodes = 1024;
  static constexpr uint32_t kMaxMemAccesses = 16;
  static constexpr int64_t kMaxAffineScale = 65536;
  static constexpr uint32_t kMaxDefDepth = 16;

  // Represents an integer expression at a point in the loop as:
  //   (Scale * Entry(Var) + InvScale * Entry(InvVar) + Const) mod 2^W
  // where:
  //   - Var (if != kNoVar) is a loop-written integer variable
  //   - TruncVarToI32 means Type is I32 while Var has type I64 (trunc32)
  //   - InvVar (if != kNoVar) is guaranteed NOT written in the loop
  struct SymVal {
    bool Valid = false;
    MType *Type = nullptr;
    uint32_t Var = kNoVar;
    bool TruncVarToI32 = false;
    int64_t Scale = 0;
    uint32_t InvVar = kNoVar;
    int64_t InvScale = 0;
    int64_t Const = 0;

    static SymVal invalid() { return SymVal{}; }

    static SymVal makeConst(MType *Ty, int64_t V) {
      SymVal S;
      S.Valid = true;
      S.Type = Ty;
      S.Const = normalizeConst(Ty, V);
      return S;
    }

    static SymVal makeLoopVar(MType *Ty, uint32_t VarIdx) {
      SymVal S;
      S.Valid = true;
      S.Type = Ty;
      S.Var = VarIdx;
      S.Scale = 1;
      return S;
    }

    static SymVal makeInvVar(MType *Ty, uint32_t VarIdx) {
      SymVal S;
      S.Valid = true;
      S.Type = Ty;
      S.InvVar = VarIdx;
      S.InvScale = 1;
      return S;
    }

    static int64_t normalizeConst(const MType *Ty, int64_t V) {
      if (Ty && Ty->isI32()) {
        return static_cast<int64_t>(static_cast<int32_t>(V));
      }
      return V;
    }

    bool sameAddrKey(const SymVal &O) const {
      return Valid == O.Valid && Type == O.Type && Var == O.Var &&
             TruncVarToI32 == O.TruncVarToI32 && Scale == O.Scale &&
             InvVar == O.InvVar && InvScale == O.InvScale && Const == O.Const;
    }
  };

  struct MemAccessInfo {
    SymVal AddrSym;
    uint64_t EndOffset = 0; // MemargOffset + AccessSize
    int64_t Stride = 0;     // Per-iteration i32 byte stride (filled post-walk)
  };

  struct LoopShape {
    MBasicBlock *HeaderBB = nullptr;
    MBasicBlock *BodyBB = nullptr; // nullptr for 1-block bottom-tested loops
    MBasicBlock *LatchBB = nullptr;
    MBasicBlock *ExitBB = nullptr;
    bool ContinueOnTrue = true;
    llvm::SmallVector<MBasicBlock *, 4> ExtPreds;
  };

  Config Cfg;

  static bool addI64Checked(int64_t A, int64_t B, int64_t &Out) {
    return !__builtin_add_overflow(A, B, &Out);
  }

  static bool mulI64Checked(int64_t A, int64_t B, int64_t &Out) {
    return !__builtin_mul_overflow(A, B, &Out);
  }

  static bool matchConstI64(const MInstruction *Inst, uint64_t &Out) {
    const auto *C = llvm::dyn_cast_or_null<ConstantInstruction>(Inst);
    if (!C || !C->getType()->isI64()) {
      return false;
    }
    const auto *CI = llvm::dyn_cast<MConstantInt>(&C->getConstant());
    if (!CI) {
      return false;
    }
    Out = CI->getValue().getZExtValue();
    return true;
  }

  static bool matchConstIntSExt(const MInstruction *Inst, int64_t &Out) {
    const auto *C = llvm::dyn_cast_or_null<ConstantInstruction>(Inst);
    if (!C || !C->getType()->isInteger()) {
      return false;
    }
    const auto *CI = llvm::dyn_cast<MConstantInt>(&C->getConstant());
    if (!CI) {
      return false;
    }
    Out = CI->getValue().getSExtValue();
    return true;
  }

  static bool isInstancePtrDread(const MInstruction *Inst) {
    const auto *Dr = llvm::dyn_cast_or_null<DreadInstruction>(Inst);
    return Dr != nullptr && Dr->getVarIdx() == 0 && Dr->getType()->isPointer();
  }

  bool isGasLoad(const MInstruction *Inst) const {
    const auto *L = llvm::dyn_cast_or_null<LoadInstruction>(Inst);
    if (!L) {
      return false;
    }
    return L->getSrcType()->isI64() && L->getDestType()->isI64() &&
           !L->getSext() && L->getIndex() == nullptr && L->getScale() == 1 &&
           L->getOffset() == static_cast<int32_t>(Cfg.GasOffset) &&
           isInstancePtrDread(L->getBase());
  }

  bool isGasStore(const MInstruction *Inst) const {
    const auto *S = llvm::dyn_cast_or_null<StoreInstruction>(Inst);
    if (!S) {
      return false;
    }
    return S->getValue()->getType()->isI64() && S->getIndex() == nullptr &&
           S->getScale() == 1 &&
           S->getOffset() == static_cast<int32_t>(Cfg.GasOffset) &&
           isInstancePtrDread(S->getBase());
  }

  bool isGlobalAccess(const MInstruction *Base, const MInstruction *Index,
                      uint32_t Scale, int32_t Offset,
                      uint32_t AccessBytes) const {
    if (!isInstancePtrDread(Base) || Index != nullptr || Scale != 1 ||
        Offset < 0 || Cfg.GlobalVarSize == 0) {
      return false;
    }
    const uint64_t Off = static_cast<uint64_t>(Offset);
    return Off >= Cfg.GlobalVarBaseOffset &&
           Off + AccessBytes <= Cfg.GlobalVarBaseOffset + Cfg.GlobalVarSize;
  }

  bool isMemoryPagesLoad(const LoadInstruction &L) const {
    return L.getSrcType()->isI32() && L.getDestType()->isI32() &&
           !L.getSext() && L.getIndex() == nullptr && L.getScale() == 1 &&
           L.getOffset() >= 0 &&
           static_cast<uint64_t>(L.getOffset()) == Cfg.MemoryPagesOffset &&
           isInstancePtrDread(L.getBase());
  }

  bool matchLinearMemoryBase(const MInstruction *Base,
                             uint64_t &HighOffset) const {
    if (Cfg.MemoryBaseIdx == VariableIdx(-1) || Base == nullptr ||
        Base->getKind() != MInstruction::CONVERSION ||
        Base->getOpcode() != OP_inttoptr) {
      return false;
    }
    const MInstruction *Addr = Base->getOperand<0>();
    if (!Addr || !Addr->getType()->isI64()) {
      return false;
    }
    if (const auto *Dr = llvm::dyn_cast<DreadInstruction>(Addr)) {
      if (Dr->getVarIdx() == Cfg.MemoryBaseIdx) {
        HighOffset = 0;
        return true;
      }
      return false;
    }
    if (Addr->getKind() == MInstruction::BINARY &&
        Addr->getOpcode() == OP_add) {
      const MInstruction *L = Addr->getOperand<0>();
      const MInstruction *R = Addr->getOperand<1>();
      uint64_t C = 0;
      if (const auto *Dr = llvm::dyn_cast<DreadInstruction>(L);
          Dr && Dr->getVarIdx() == Cfg.MemoryBaseIdx && matchConstI64(R, C) &&
          C == (uint64_t(INT32_MAX) + 1)) {
        HighOffset = C;
        return true;
      }
    }
    return false;
  }

  static CmpInstruction::Predicate invertICmp(CmpInstruction::Predicate Pred,
                                              bool &Ok) {
    Ok = true;
    switch (Pred) {
    case CmpInstruction::ICMP_EQ:
      return CmpInstruction::ICMP_NE;
    case CmpInstruction::ICMP_NE:
      return CmpInstruction::ICMP_EQ;
    case CmpInstruction::ICMP_ULT:
      return CmpInstruction::ICMP_UGE;
    case CmpInstruction::ICMP_ULE:
      return CmpInstruction::ICMP_UGT;
    case CmpInstruction::ICMP_UGT:
      return CmpInstruction::ICMP_ULE;
    case CmpInstruction::ICMP_UGE:
      return CmpInstruction::ICMP_ULT;
    case CmpInstruction::ICMP_SLT:
      return CmpInstruction::ICMP_SGE;
    case CmpInstruction::ICMP_SLE:
      return CmpInstruction::ICMP_SGT;
    case CmpInstruction::ICMP_SGT:
      return CmpInstruction::ICMP_SLE;
    case CmpInstruction::ICMP_SGE:
      return CmpInstruction::ICMP_SLT;
    default:
      Ok = false;
      return Pred;
    }
  }

  static CmpInstruction::Predicate swapICmp(CmpInstruction::Predicate Pred,
                                            bool &Ok) {
    Ok = true;
    switch (Pred) {
    case CmpInstruction::ICMP_EQ:
    case CmpInstruction::ICMP_NE:
      return Pred;
    case CmpInstruction::ICMP_ULT:
      return CmpInstruction::ICMP_UGT;
    case CmpInstruction::ICMP_ULE:
      return CmpInstruction::ICMP_UGE;
    case CmpInstruction::ICMP_UGT:
      return CmpInstruction::ICMP_ULT;
    case CmpInstruction::ICMP_UGE:
      return CmpInstruction::ICMP_ULE;
    case CmpInstruction::ICMP_SLT:
      return CmpInstruction::ICMP_SGT;
    case CmpInstruction::ICMP_SLE:
      return CmpInstruction::ICMP_SGE;
    case CmpInstruction::ICMP_SGT:
      return CmpInstruction::ICMP_SLT;
    case CmpInstruction::ICMP_SGE:
      return CmpInstruction::ICMP_SLE;
    default:
      Ok = false;
      return Pred;
    }
  }

  static bool isNonTrappingUnary(Opcode Opc) {
    switch (Opc) {
    case OP_clz:
    case OP_ctz:
    case OP_not:
    case OP_popcnt:
    case OP_bswap:
    case OP_fpabs:
    case OP_fpneg:
    case OP_fpsqrt:
    case OP_fpround_ceil:
    case OP_fpround_floor:
    case OP_fpround_trunc:
    case OP_fpround_nearest:
      return true;
    default:
      return false;
    }
  }

  static bool isNonTrappingBinary(Opcode Opc) {
    switch (Opc) {
    case OP_add:
    case OP_sub:
    case OP_mul:
    case OP_and:
    case OP_or:
    case OP_xor:
    case OP_shl:
    case OP_sshr:
    case OP_ushr:
    case OP_rotl:
    case OP_rotr:
    case OP_fpdiv:
    case OP_fpmin:
    case OP_fpmax:
    case OP_fpcopysign:
      return true;
    default:
      return false;
    }
  }

  static bool isNonTrappingConversion(Opcode Opc) {
    switch (Opc) {
    case OP_inttoptr:
    case OP_ptrtoint:
    case OP_trunc:
    case OP_sext:
    case OP_uext:
    case OP_fptrunc:
    case OP_fpext:
    case OP_sitofp:
    case OP_uitofp:
    case OP_bitcast:
      return true;
    default:
      return false;
    }
  }

  static SymVal addSym(const SymVal &A, const SymVal &B) {
    if (!A.Valid || !B.Valid || A.Type != B.Type ||
        (!A.Type->isI32() && !A.Type->isI64())) {
      return SymVal::invalid();
    }
    SymVal Out;
    Out.Valid = true;
    Out.Type = A.Type;

    // Combine loop-varying term (at most one Var).
    if (A.Var == kNoVar) {
      Out.Var = B.Var;
      Out.TruncVarToI32 = B.TruncVarToI32;
      Out.Scale = B.Scale;
    } else if (B.Var == kNoVar) {
      Out.Var = A.Var;
      Out.TruncVarToI32 = A.TruncVarToI32;
      Out.Scale = A.Scale;
    } else if (A.Var == B.Var && A.TruncVarToI32 == B.TruncVarToI32) {
      int64_t S = 0;
      if (!addI64Checked(A.Scale, B.Scale, S) || S > kMaxAffineScale ||
          S < -kMaxAffineScale) {
        return SymVal::invalid();
      }
      if (S != 0) {
        Out.Var = A.Var;
        Out.TruncVarToI32 = A.TruncVarToI32;
        Out.Scale = S;
      }
    } else {
      return SymVal::invalid();
    }

    // Combine loop-invariant term (at most one InvVar).
    if (A.InvVar == kNoVar) {
      Out.InvVar = B.InvVar;
      Out.InvScale = B.InvScale;
    } else if (B.InvVar == kNoVar) {
      Out.InvVar = A.InvVar;
      Out.InvScale = A.InvScale;
    } else if (A.InvVar == B.InvVar) {
      int64_t S = 0;
      if (!addI64Checked(A.InvScale, B.InvScale, S) || S > kMaxAffineScale ||
          S < -kMaxAffineScale) {
        return SymVal::invalid();
      }
      if (S != 0) {
        Out.InvVar = A.InvVar;
        Out.InvScale = S;
      }
    } else {
      return SymVal::invalid();
    }

    int64_t C = 0;
    if (!addI64Checked(A.Const, B.Const, C)) {
      if (A.Type->isI32()) {
        C = static_cast<int64_t>(static_cast<int32_t>(
            static_cast<uint32_t>(A.Const) + static_cast<uint32_t>(B.Const)));
      } else {
        return SymVal::invalid();
      }
    }
    Out.Const = SymVal::normalizeConst(A.Type, C);
    return Out;
  }

  static SymVal scaleSym(const SymVal &A, int64_t Factor) {
    if (!A.Valid || (!A.Type->isI32() && !A.Type->isI64())) {
      return SymVal::invalid();
    }
    if (Factor == 0) {
      return SymVal::makeConst(A.Type, 0);
    }
    if (Factor > kMaxAffineScale || Factor < -kMaxAffineScale) {
      return SymVal::invalid();
    }
    SymVal Out = A;
    if (Out.Var != kNoVar) {
      if (!mulI64Checked(Out.Scale, Factor, Out.Scale) ||
          Out.Scale > kMaxAffineScale || Out.Scale < -kMaxAffineScale) {
        return SymVal::invalid();
      }
    }
    if (Out.InvVar != kNoVar) {
      if (!mulI64Checked(Out.InvScale, Factor, Out.InvScale) ||
          Out.InvScale > kMaxAffineScale || Out.InvScale < -kMaxAffineScale) {
        return SymVal::invalid();
      }
    }
    int64_t C = 0;
    if (!mulI64Checked(Out.Const, Factor, C)) {
      if (Out.Type->isI32()) {
        C = static_cast<int64_t>(static_cast<int32_t>(
            static_cast<uint32_t>(Out.Const) * static_cast<uint32_t>(Factor)));
      } else {
        return SymVal::invalid();
      }
    }
    Out.Const = SymVal::normalizeConst(Out.Type, C);
    return Out;
  }

  static SymVal evalSymExpr(const MInstruction *Inst,
                            const llvm::SmallVectorImpl<SymVal> &CurVals,
                            uint32_t Depth = 0) {
    if (!Inst || Depth > kMaxDefDepth || !Inst->getType()->isInteger()) {
      return SymVal::invalid();
    }
    MType *Ty = Inst->getType();
    if (!Ty->isI32() && !Ty->isI64()) {
      return SymVal::invalid();
    }
    switch (Inst->getKind()) {
    case MInstruction::CONSTANT: {
      int64_t V = 0;
      return matchConstIntSExt(Inst, V) ? SymVal::makeConst(Ty, V)
                                        : SymVal::invalid();
    }
    case MInstruction::DREAD: {
      uint32_t Idx = llvm::cast<DreadInstruction>(Inst)->getVarIdx();
      if (Idx >= CurVals.size() || !CurVals[Idx].Valid ||
          CurVals[Idx].Type != Ty) {
        return SymVal::invalid();
      }
      return CurVals[Idx];
    }
    case MInstruction::BINARY: {
      Opcode Opc = Inst->getOpcode();
      if (Opc == OP_add) {
        return addSym(evalSymExpr(Inst->getOperand<0>(), CurVals, Depth + 1),
                      evalSymExpr(Inst->getOperand<1>(), CurVals, Depth + 1));
      }
      if (Opc == OP_sub) {
        SymVal L = evalSymExpr(Inst->getOperand<0>(), CurVals, Depth + 1);
        SymVal R = evalSymExpr(Inst->getOperand<1>(), CurVals, Depth + 1);
        return addSym(L, scaleSym(R, -1));
      }
      if (Opc == OP_mul) {
        int64_t C = 0;
        if (matchConstIntSExt(Inst->getOperand<1>(), C)) {
          return scaleSym(
              evalSymExpr(Inst->getOperand<0>(), CurVals, Depth + 1), C);
        }
        if (matchConstIntSExt(Inst->getOperand<0>(), C)) {
          return scaleSym(
              evalSymExpr(Inst->getOperand<1>(), CurVals, Depth + 1), C);
        }
        return SymVal::invalid();
      }
      if (Opc == OP_shl) {
        int64_t ShiftRaw = 0;
        if (matchConstIntSExt(Inst->getOperand<1>(), ShiftRaw)) {
          uint64_t Mask = Ty->isI32() ? 31u : 63u;
          uint64_t Amt = static_cast<uint64_t>(ShiftRaw) & Mask;
          if (Amt <= 16) {
            return scaleSym(
                evalSymExpr(Inst->getOperand<0>(), CurVals, Depth + 1),
                int64_t(1) << Amt);
          }
        }
        return SymVal::invalid();
      }
      return SymVal::invalid();
    }
    case MInstruction::CONVERSION: {
      if (Inst->getOpcode() == OP_trunc && Ty->isI32()) {
        SymVal Src = evalSymExpr(Inst->getOperand<0>(), CurVals, Depth + 1);
        if (Src.Valid && Src.Type->isI64() && Src.InvVar == kNoVar) {
          SymVal Out;
          Out.Valid = true;
          Out.Type = Ty;
          Out.Var = Src.Var;
          Out.TruncVarToI32 = (Src.Var != kNoVar);
          Out.Scale = Src.Scale;
          Out.Const = SymVal::normalizeConst(Ty, Src.Const);
          return Out;
        }
      }
      return SymVal::invalid();
    }
    default:
      return SymVal::invalid();
    }
  }

  static bool
  matchLoopShape(MBasicBlock *HeaderBB, uint32_t OrigNumBBs,
                 const llvm::SmallPtrSetImpl<const MBasicBlock *> &ExceptionBBs,
                 const llvm::BitVector &Processed, LoopShape &Shape) {
    if (!HeaderBB || HeaderBB->empty() || !HeaderBB->phis().empty() ||
        ExceptionBBs.contains(HeaderBB)) {
      return false;
    }

    auto *HeaderBrIf = llvm::dyn_cast<BrIfInstruction>(*(HeaderBB->end() - 1));
    if (!HeaderBrIf || !HeaderBrIf->hasFalseBlock()) {
      return false;
    }

    MBasicBlock *TrueBB = HeaderBrIf->getTrueBlock();
    MBasicBlock *FalseBB = HeaderBrIf->getFalseBlock();
    if (!TrueBB || !FalseBB || TrueBB == FalseBB) {
      return false;
    }

    Shape = LoopShape{};
    Shape.HeaderBB = HeaderBB;

    // Shape 1: single-block self-loop (@L -> @L / @Exit).
    if (TrueBB == HeaderBB) {
      Shape.BodyBB = nullptr;
      Shape.LatchBB = HeaderBB;
      Shape.ExitBB = FalseBB;
      Shape.ContinueOnTrue = true;
    } else if (FalseBB == HeaderBB) {
      Shape.BodyBB = nullptr;
      Shape.LatchBB = HeaderBB;
      Shape.ExitBB = TrueBB;
      Shape.ContinueOnTrue = false;
    } else {
      // Shape 2: two-block loop (@H -> @B -> @H, @H -> @Exit).
      auto isValidBody = [&](MBasicBlock *Cand, MBasicBlock *Other) -> bool {
        if (!Cand || Cand->getIdx() == 0 || Cand->getIdx() >= OrigNumBBs ||
            Processed[Cand->getIdx()] || ExceptionBBs.contains(Cand) ||
            Cand->empty() || !Cand->phis().empty() || Other == HeaderBB ||
            Other == Cand) {
          return false;
        }
        auto Preds = Cand->predecessors();
        if (std::distance(Preds.begin(), Preds.end()) != 1 ||
            *Preds.begin() != HeaderBB) {
          return false;
        }
        auto *BodyBr = llvm::dyn_cast<BrInstruction>(*(Cand->end() - 1));
        return BodyBr != nullptr && BodyBr->getTargetBlock() == HeaderBB;
      };

      if (isValidBody(TrueBB, FalseBB)) {
        Shape.BodyBB = TrueBB;
        Shape.LatchBB = TrueBB;
        Shape.ExitBB = FalseBB;
        Shape.ContinueOnTrue = true;
      } else if (isValidBody(FalseBB, TrueBB)) {
        Shape.BodyBB = FalseBB;
        Shape.LatchBB = FalseBB;
        Shape.ExitBB = TrueBB;
        Shape.ContinueOnTrue = false;
      } else {
        return false;
      }
    }

    // Collect external predecessors of HeaderBB; reject unexpected backedges.
    uint32_t LatchPredCount = 0;
    for (MBasicBlock *Pred : HeaderBB->predecessors()) {
      if (Pred == Shape.LatchBB) {
        ++LatchPredCount;
        continue;
      }
      if (Pred == HeaderBB || Pred == Shape.BodyBB ||
          ExceptionBBs.contains(Pred)) {
        return false;
      }
      if (llvm::find(Shape.ExtPreds, Pred) == Shape.ExtPreds.end()) {
        Shape.ExtPreds.push_back(Pred);
      }
    }
    if (LatchPredCount != 1 || Shape.ExtPreds.empty()) {
      return false;
    }

    // Ensure every external predecessor's branch(es) to HeaderBB can be
    // cleanly rewritten without touching SwitchInstruction.
    for (MBasicBlock *Pred : Shape.ExtPreds) {
      if (Pred->empty()) {
        return false;
      }
      bool FoundRef = false;
      for (const MInstruction *Stmt : *Pred) {
        if (const auto *Br = llvm::dyn_cast<BrInstruction>(Stmt)) {
          if (Br->getTargetBlock() == HeaderBB) {
            FoundRef = true;
          }
        } else if (const auto *BrIf = llvm::dyn_cast<BrIfInstruction>(Stmt)) {
          if (BrIf->getTrueBlock() == HeaderBB ||
              (BrIf->hasFalseBlock() && BrIf->getFalseBlock() == HeaderBB)) {
            FoundRef = true;
          }
        } else if (const auto *Sw = llvm::dyn_cast<SwitchInstruction>(Stmt)) {
          if (Sw->getDefaultBlock() == HeaderBB) {
            return false;
          }
          for (uint32_t I = 0; I < Sw->getNumCases(); ++I) {
            if (Sw->getCaseBlock(I) == HeaderBB) {
              return false;
            }
          }
        }
      }
      if (!FoundRef) {
        return false;
      }
    }

    return true;
  }

  bool matchSameBlockConstI64(const MInstruction *Expr, const MBasicBlock &BB,
                              size_t BeforeIdx, uint64_t &Out) const {
    if (matchConstI64(Expr, Out)) {
      return true;
    }
    const auto *Dr = llvm::dyn_cast_or_null<DreadInstruction>(Expr);
    if (!Dr || !Dr->getType()->isI64()) {
      return false;
    }
    const uint32_t VarIdx = Dr->getVarIdx();
    for (size_t I = BeforeIdx; I > 0; --I) {
      const auto *DA = llvm::dyn_cast<DassignInstruction>(BB.begin()[I - 1]);
      if (DA && DA->getVarIdx() == VarIdx) {
        return matchConstI64(DA->getOperand<0>(), Out);
      }
    }
    return false;
  }

  bool matchGasTriple(const MBasicBlock &BB, size_t Idx, size_t Limit,
                      MBasicBlock *GasExceedBB, uint64_t &CostOut,
                      uint32_t &TempVarOut) const {
    if (Idx + 2 >= Limit) {
      return false;
    }
    const auto *DA = llvm::dyn_cast<DassignInstruction>(BB.begin()[Idx]);
    const auto *BrIf = llvm::dyn_cast<BrIfInstruction>(BB.begin()[Idx + 1]);
    const auto *St = llvm::dyn_cast<StoreInstruction>(BB.begin()[Idx + 2]);
    if (!DA || !BrIf || !St) {
      return false;
    }

    // Must be a compiler temporary (strictly past Wasm params + locals).
    const uint32_t TempVar = DA->getVarIdx();
    if (TempVar <= Cfg.NumWasmVars) {
      return false;
    }
    uint64_t Cost1 = 0;
    if (!matchSameBlockConstI64(DA->getOperand<0>(), BB, Idx, Cost1)) {
      return false;
    }

    if (BrIf->hasFalseBlock() || BrIf->getTrueBlock() != GasExceedBB) {
      return false;
    }
    const auto *Cmp = llvm::dyn_cast<CmpInstruction>(BrIf->getOperand<0>());
    if (!Cmp || Cmp->getPredicate() != CmpInstruction::ICMP_ULT ||
        !isGasLoad(Cmp->getOperand<0>())) {
      return false;
    }
    const auto *CmpRHS = llvm::dyn_cast<DreadInstruction>(Cmp->getOperand<1>());
    if (!CmpRHS || CmpRHS->getVarIdx() != TempVar) {
      return false;
    }

    if (!isGasStore(St)) {
      return false;
    }
    const MInstruction *Sub = St->getValue();
    if (!Sub || Sub->getKind() != MInstruction::BINARY ||
        Sub->getOpcode() != OP_sub || !isGasLoad(Sub->getOperand<0>())) {
      return false;
    }
    uint64_t Cost2 = 0;
    if (!matchSameBlockConstI64(Sub->getOperand<1>(), BB, Idx, Cost2) ||
        Cost1 != Cost2) {
      return false;
    }

    CostOut = Cost1;
    TempVarOut = TempVar;
    return true;
  }

  // Walks a statement's expression DAG to verify trap-freedom, confirm no gas
  // temp var is read, and collect any linear memory loads. Intra-block DAG
  // sharing (e.g. from Wasm local.tee) is preserved identically via BlockMemo
  // when cloning into FastBodyBB.
  bool validateAndCollectExpr(
      const MInstruction *Inst,
      llvm::SmallPtrSetImpl<const MInstruction *> &VisitedExprs,
      const llvm::BitVector &GasTempVars, uint32_t &NodesLeft,
      llvm::SmallVectorImpl<const LoadInstruction *> &LinearLoads) const {
    if (!Inst) {
      return true;
    }
    if (!VisitedExprs.insert(Inst).second) {
      return true;
    }
    if (NodesLeft == 0) {
      return false;
    }
    --NodesLeft;

    switch (Inst->getKind()) {
    case MInstruction::CONSTANT:
      return true;
    case MInstruction::DREAD: {
      const uint32_t VarIdx = llvm::cast<DreadInstruction>(Inst)->getVarIdx();
      if (VarIdx == 0) {
        // Raw Instance pointer only allowed as direct base of a validated
        // global or memory.size load (handled in LOAD case below).
        return false;
      }
      return VarIdx >= GasTempVars.size() || !GasTempVars[VarIdx];
    }
    case MInstruction::UNARY:
      return isNonTrappingUnary(Inst->getOpcode()) &&
             validateAndCollectExpr(Inst->getOperand<0>(), VisitedExprs,
                                    GasTempVars, NodesLeft, LinearLoads);
    case MInstruction::BINARY:
      return isNonTrappingBinary(Inst->getOpcode()) &&
             validateAndCollectExpr(Inst->getOperand<0>(), VisitedExprs,
                                    GasTempVars, NodesLeft, LinearLoads) &&
             validateAndCollectExpr(Inst->getOperand<1>(), VisitedExprs,
                                    GasTempVars, NodesLeft, LinearLoads);
    case MInstruction::CONVERSION:
      return isNonTrappingConversion(Inst->getOpcode()) &&
             validateAndCollectExpr(Inst->getOperand<0>(), VisitedExprs,
                                    GasTempVars, NodesLeft, LinearLoads);
    case MInstruction::CMP:
      return validateAndCollectExpr(Inst->getOperand<0>(), VisitedExprs,
                                    GasTempVars, NodesLeft, LinearLoads) &&
             validateAndCollectExpr(Inst->getOperand<1>(), VisitedExprs,
                                    GasTempVars, NodesLeft, LinearLoads);
    case MInstruction::SELECT:
      return validateAndCollectExpr(Inst->getOperand<0>(), VisitedExprs,
                                    GasTempVars, NodesLeft, LinearLoads) &&
             validateAndCollectExpr(Inst->getOperand<1>(), VisitedExprs,
                                    GasTempVars, NodesLeft, LinearLoads) &&
             validateAndCollectExpr(Inst->getOperand<2>(), VisitedExprs,
                                    GasTempVars, NodesLeft, LinearLoads);
    case MInstruction::LOAD: {
      const auto &L = *llvm::cast<LoadInstruction>(Inst);
      const uint32_t AccessBytes = L.getSrcType()->getNumBytes();
      if (isGlobalAccess(L.getBase(), L.getIndex(), L.getScale(), L.getOffset(),
                         AccessBytes) ||
          isMemoryPagesLoad(L)) {
        return true;
      }
      uint64_t HighOffset = 0;
      if (L.getScale() != 1 || L.getOffset() < 0 ||
          !matchLinearMemoryBase(L.getBase(), HighOffset)) {
        return false;
      }
      if (L.getIndex()) {
        if (!L.getIndex()->getType()->isI32()) {
          return false;
        }
        if (!validateAndCollectExpr(L.getIndex(), VisitedExprs, GasTempVars,
                                    NodesLeft, LinearLoads)) {
          return false;
        }
      }
      LinearLoads.push_back(&L);
      return true;
    }
    default:
      return false;
    }
  }

  static bool isLoopInvariantExpr(
      const MInstruction *Inst, const llvm::BitVector &WrittenInLoop,
      const llvm::SmallVectorImpl<uint32_t> &WriteCount,
      const llvm::SmallVectorImpl<const MInstruction *> &DefAtBrIf,
      const llvm::SmallVectorImpl<uint32_t> &DefOrderAtBrIf,
      uint32_t BeforeOrder, uint32_t Depth = 0) {
    if (!Inst || Depth > kMaxDefDepth) {
      return false;
    }
    switch (Inst->getKind()) {
    case MInstruction::CONSTANT:
      return true;
    case MInstruction::DREAD: {
      const uint32_t V = llvm::cast<DreadInstruction>(Inst)->getVarIdx();
      if (V == 0 || V >= WrittenInLoop.size()) {
        return false;
      }
      if (!WrittenInLoop[V]) {
        return true;
      }
      if (WriteCount[V] == 1 && DefAtBrIf[V] != nullptr &&
          DefOrderAtBrIf[V] < BeforeOrder) {
        return isLoopInvariantExpr(DefAtBrIf[V], WrittenInLoop, WriteCount,
                                   DefAtBrIf, DefOrderAtBrIf, DefOrderAtBrIf[V],
                                   Depth + 1);
      }
      return false;
    }
    case MInstruction::UNARY:
      return isNonTrappingUnary(Inst->getOpcode()) &&
             isLoopInvariantExpr(Inst->getOperand<0>(), WrittenInLoop,
                                 WriteCount, DefAtBrIf, DefOrderAtBrIf,
                                 BeforeOrder, Depth + 1);
    case MInstruction::BINARY:
      return isNonTrappingBinary(Inst->getOpcode()) &&
             isLoopInvariantExpr(Inst->getOperand<0>(), WrittenInLoop,
                                 WriteCount, DefAtBrIf, DefOrderAtBrIf,
                                 BeforeOrder, Depth + 1) &&
             isLoopInvariantExpr(Inst->getOperand<1>(), WrittenInLoop,
                                 WriteCount, DefAtBrIf, DefOrderAtBrIf,
                                 BeforeOrder, Depth + 1);
    case MInstruction::CONVERSION:
      return isNonTrappingConversion(Inst->getOpcode()) &&
             isLoopInvariantExpr(Inst->getOperand<0>(), WrittenInLoop,
                                 WriteCount, DefAtBrIf, DefOrderAtBrIf,
                                 BeforeOrder, Depth + 1);
    case MInstruction::CMP:
      return isLoopInvariantExpr(Inst->getOperand<0>(), WrittenInLoop,
                                 WriteCount, DefAtBrIf, DefOrderAtBrIf,
                                 BeforeOrder, Depth + 1) &&
             isLoopInvariantExpr(Inst->getOperand<1>(), WrittenInLoop,
                                 WriteCount, DefAtBrIf, DefOrderAtBrIf,
                                 BeforeOrder, Depth + 1);
    case MInstruction::SELECT:
      return isLoopInvariantExpr(Inst->getOperand<0>(), WrittenInLoop,
                                 WriteCount, DefAtBrIf, DefOrderAtBrIf,
                                 BeforeOrder, Depth + 1) &&
             isLoopInvariantExpr(Inst->getOperand<1>(), WrittenInLoop,
                                 WriteCount, DefAtBrIf, DefOrderAtBrIf,
                                 BeforeOrder, Depth + 1) &&
             isLoopInvariantExpr(Inst->getOperand<2>(), WrittenInLoop,
                                 WriteCount, DefAtBrIf, DefOrderAtBrIf,
                                 BeforeOrder, Depth + 1);
    default:
      return false;
    }
  }

  static MInstruction *cloneInvariantExpr(
      MFunction &F, MBasicBlock &DestBB, const MInstruction *Inst,
      const llvm::BitVector &WrittenInLoop,
      const llvm::SmallVectorImpl<const MInstruction *> &DefAtBrIf) {
    ZEN_ASSERT(Inst);
    switch (Inst->getKind()) {
    case MInstruction::CONSTANT: {
      const auto *C = llvm::cast<ConstantInstruction>(Inst);
      return F.createInstruction<ConstantInstruction>(
          false, DestBB, Inst->getType(),
          const_cast<MConstant &>(C->getConstant()));
    }
    case MInstruction::DREAD: {
      const uint32_t V = llvm::cast<DreadInstruction>(Inst)->getVarIdx();
      if (!WrittenInLoop[V]) {
        return F.createInstruction<DreadInstruction>(false, DestBB,
                                                     Inst->getType(), V);
      }
      ZEN_ASSERT(DefAtBrIf[V] != nullptr);
      return cloneInvariantExpr(F, DestBB, DefAtBrIf[V], WrittenInLoop,
                                DefAtBrIf);
    }
    case MInstruction::UNARY: {
      MInstruction *Op0 = cloneInvariantExpr(F, DestBB, Inst->getOperand<0>(),
                                             WrittenInLoop, DefAtBrIf);
      if (Inst->getOpcode() == OP_not) {
        return F.createInstruction<NotInstruction>(false, DestBB,
                                                   Inst->getType(), Op0);
      }
      return F.createInstruction<UnaryInstruction>(
          false, DestBB, Inst->getOpcode(), Inst->getType(), Op0);
    }
    case MInstruction::BINARY:
      return F.createInstruction<BinaryInstruction>(
          false, DestBB, Inst->getOpcode(), Inst->getType(),
          cloneInvariantExpr(F, DestBB, Inst->getOperand<0>(), WrittenInLoop,
                             DefAtBrIf),
          cloneInvariantExpr(F, DestBB, Inst->getOperand<1>(), WrittenInLoop,
                             DefAtBrIf));
    case MInstruction::CONVERSION:
      return F.createInstruction<ConversionInstruction>(
          false, DestBB, Inst->getOpcode(), Inst->getType(),
          cloneInvariantExpr(F, DestBB, Inst->getOperand<0>(), WrittenInLoop,
                             DefAtBrIf));
    case MInstruction::CMP: {
      const auto *Cmp = llvm::cast<CmpInstruction>(Inst);
      return F.createInstruction<CmpInstruction>(
          false, DestBB, Cmp->getPredicate(), Inst->getType(),
          cloneInvariantExpr(F, DestBB, Inst->getOperand<0>(), WrittenInLoop,
                             DefAtBrIf),
          cloneInvariantExpr(F, DestBB, Inst->getOperand<1>(), WrittenInLoop,
                             DefAtBrIf));
    }
    case MInstruction::SELECT:
      return F.createInstruction<SelectInstruction>(
          false, DestBB, Inst->getType(),
          cloneInvariantExpr(F, DestBB, Inst->getOperand<0>(), WrittenInLoop,
                             DefAtBrIf),
          cloneInvariantExpr(F, DestBB, Inst->getOperand<1>(), WrittenInLoop,
                             DefAtBrIf),
          cloneInvariantExpr(F, DestBB, Inst->getOperand<2>(), WrittenInLoop,
                             DefAtBrIf));
    default:
      ZEN_UNREACHABLE();
    }
  }

  static MInstruction *
  cloneBodyExpr(MFunction &F, MBasicBlock &DestBB, const MInstruction *Orig,
                llvm::DenseMap<const MInstruction *, MInstruction *> &Memo) {
    ZEN_ASSERT(Orig);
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
      Res = F.createInstruction<DreadInstruction>(
          false, DestBB, Orig->getType(), Dr->getVarIdx());
      break;
    }
    case MInstruction::UNARY: {
      MInstruction *Op0 = cloneBodyExpr(F, DestBB, Orig->getOperand<0>(), Memo);
      if (Orig->getOpcode() == OP_not) {
        Res = F.createInstruction<NotInstruction>(false, DestBB,
                                                  Orig->getType(), Op0);
      } else {
        Res = F.createInstruction<UnaryInstruction>(
            false, DestBB, Orig->getOpcode(), Orig->getType(), Op0);
      }
      break;
    }
    case MInstruction::BINARY: {
      MInstruction *Op0 = cloneBodyExpr(F, DestBB, Orig->getOperand<0>(), Memo);
      MInstruction *Op1 = cloneBodyExpr(F, DestBB, Orig->getOperand<1>(), Memo);
      Res = F.createInstruction<BinaryInstruction>(
          false, DestBB, Orig->getOpcode(), Orig->getType(), Op0, Op1);
      break;
    }
    case MInstruction::CONVERSION: {
      MInstruction *Op0 = cloneBodyExpr(F, DestBB, Orig->getOperand<0>(), Memo);
      Res = F.createInstruction<ConversionInstruction>(
          false, DestBB, Orig->getOpcode(), Orig->getType(), Op0);
      break;
    }
    case MInstruction::CMP: {
      const auto *Cmp = llvm::cast<CmpInstruction>(Orig);
      MInstruction *Op0 = cloneBodyExpr(F, DestBB, Orig->getOperand<0>(), Memo);
      MInstruction *Op1 = cloneBodyExpr(F, DestBB, Orig->getOperand<1>(), Memo);
      Res = F.createInstruction<CmpInstruction>(
          false, DestBB, Cmp->getPredicate(), Orig->getType(), Op0, Op1);
      break;
    }
    case MInstruction::SELECT: {
      MInstruction *Op0 = cloneBodyExpr(F, DestBB, Orig->getOperand<0>(), Memo);
      MInstruction *Op1 = cloneBodyExpr(F, DestBB, Orig->getOperand<1>(), Memo);
      MInstruction *Op2 = cloneBodyExpr(F, DestBB, Orig->getOperand<2>(), Memo);
      Res = F.createInstruction<SelectInstruction>(
          false, DestBB, Orig->getType(), Op0, Op1, Op2);
      break;
    }
    case MInstruction::LOAD: {
      const auto *L = llvm::cast<LoadInstruction>(Orig);
      MInstruction *Base = cloneBodyExpr(F, DestBB, L->getBase(), Memo);
      MInstruction *Idx = L->getIndex()
                              ? cloneBodyExpr(F, DestBB, L->getIndex(), Memo)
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

  static ConstantInstruction *makeIntConst(MFunction &F, MBasicBlock &BB,
                                           MType *Ty, uint64_t Val) {
    MConstantInt *C = MConstantInt::get(F.getContext(), *Ty, Val);
    return F.createInstruction<ConstantInstruction>(false, BB, Ty, *C);
  }

  static MInstruction *emitScaledTermI32(MFunction &F, MBasicBlock &BB,
                                         MInstruction *Val, int64_t Scale) {
    CompileContext &Ctx = F.getContext();
    MType *I32 = &Ctx.I32Type;
    if (Scale == 1) {
      return Val;
    }
    if (Scale == -1) {
      return F.createInstruction<BinaryInstruction>(
          false, BB, OP_sub, I32, makeIntConst(F, BB, I32, 0), Val);
    }
    if (Scale > 0 && (Scale & (Scale - 1)) == 0) {
      unsigned Shift = 0;
      int64_t T = Scale;
      while (T > 1) {
        T >>= 1;
        ++Shift;
      }
      return F.createInstruction<BinaryInstruction>(
          false, BB, OP_shl, I32, Val, makeIntConst(F, BB, I32, Shift));
    }
    return F.createInstruction<BinaryInstruction>(
        false, BB, OP_mul, I32, Val,
        makeIntConst(F, BB, I32, static_cast<uint32_t>(Scale)));
  }

  // Emits exact Wasm i32 base address at batch entry (t = 0) and zero-extends
  // it to i64.
  static MInstruction *emitAddr0U64(MFunction &F, MBasicBlock &BB,
                                    const SymVal &AddrSym) {
    CompileContext &Ctx = F.getContext();
    MType *I32 = &Ctx.I32Type;
    MType *I64 = &Ctx.I64Type;

    MInstruction *Acc = nullptr;
    if (AddrSym.Var != kNoVar && AddrSym.Scale != 0) {
      MInstruction *V = nullptr;
      if (AddrSym.TruncVarToI32) {
        MInstruction *V64 =
            F.createInstruction<DreadInstruction>(false, BB, I64, AddrSym.Var);
        V = F.createInstruction<ConversionInstruction>(false, BB, OP_trunc, I32,
                                                       V64);
      } else {
        V = F.createInstruction<DreadInstruction>(false, BB, I32, AddrSym.Var);
      }
      Acc = emitScaledTermI32(F, BB, V, AddrSym.Scale);
    }

    if (AddrSym.InvVar != kNoVar && AddrSym.InvScale != 0) {
      MInstruction *IV =
          F.createInstruction<DreadInstruction>(false, BB, I32, AddrSym.InvVar);
      MInstruction *Term = emitScaledTermI32(F, BB, IV, AddrSym.InvScale);
      if (Acc) {
        Acc = F.createInstruction<BinaryInstruction>(false, BB, OP_add, I32,
                                                     Acc, Term);
      } else {
        Acc = Term;
      }
    }

    const uint32_t ConstU32 = static_cast<uint32_t>(AddrSym.Const);
    if (!Acc) {
      return makeIntConst(F, BB, I64, static_cast<uint64_t>(ConstU32));
    }
    if (ConstU32 != 0) {
      Acc = F.createInstruction<BinaryInstruction>(
          false, BB, OP_add, I32, Acc, makeIntConst(F, BB, I32, ConstU32));
    }
    return F.createInstruction<ConversionInstruction>(false, BB, OP_uext, I64,
                                                      Acc);
  }

  static void redirectPredecessorEdge(MFunction &F, MBasicBlock *Pred,
                                      MBasicBlock *OldTarget,
                                      MBasicBlock *NewTarget) {
    CompileContext &Ctx = F.getContext();
    for (size_t I = 0; I < Pred->getNumStatements(); ++I) {
      MInstruction *Stmt = Pred->begin()[I];
      if (auto *Br = llvm::dyn_cast<BrInstruction>(Stmt)) {
        if (Br->getTargetBlock() == OldTarget) {
          auto *NewBr =
              F.createInstruction<BrInstruction>(false, *Pred, Ctx, NewTarget);
          Pred->replaceStatement(Br, NewBr);
        }
      } else if (auto *BrIf = llvm::dyn_cast<BrIfInstruction>(Stmt)) {
        MBasicBlock *T = BrIf->getTrueBlock();
        MBasicBlock *Fl =
            BrIf->hasFalseBlock() ? BrIf->getFalseBlock() : nullptr;
        if (T == OldTarget || Fl == OldTarget) {
          MBasicBlock *NewT = (T == OldTarget) ? NewTarget : T;
          MBasicBlock *NewFl = (Fl == OldTarget) ? NewTarget : Fl;
          MInstruction *Cond = BrIf->getOperand<0>();
          auto *NewBrIf = F.createInstruction<BrIfInstruction>(
              false, *Pred, Ctx, Cond, NewT, NewFl);
          Pred->replaceStatement(BrIf, NewBrIf);
        }
      }
    }
    Pred->replaceSuccessor(OldTarget, NewTarget);
  }

  bool tryBatchLoopAtHeader(
      MFunction &F, MBasicBlock *HeaderBB, uint32_t OrigNumBBs,
      MBasicBlock *GasExceedBB,
      const llvm::SmallPtrSetImpl<const MBasicBlock *> &ExceptionBBs,
      llvm::BitVector &Processed) {
    LoopShape Shape;
    if (!matchLoopShape(HeaderBB, OrigNumBBs, ExceptionBBs, Processed, Shape)) {
      return false;
    }

    llvm::SmallVector<MBasicBlock *, 2> LoopBlocks;
    LoopBlocks.push_back(Shape.HeaderBB);
    if (Shape.BodyBB) {
      LoopBlocks.push_back(Shape.BodyBB);
    }

    const uint32_t NumVars = F.getNumVariables();
    llvm::SmallVector<llvm::BitVector, 2> GasStmtMasks;
    llvm::BitVector GasTempVars(NumVars, false);
    uint64_t PerIterGas = 0;
    uint32_t NumGasCalls = 0;
    uint32_t TotalBodyStmts = 0;

    // Step 1: Identify exact constant gas-charge triples and verify no
    // unexpected control-flow statements exist inside the loop.
    for (MBasicBlock *BB : LoopBlocks) {
      const size_t NumStmts = BB->getNumStatements();
      if (NumStmts < 1) {
        return false;
      }
      const size_t Limit = NumStmts - 1; // Exclude final terminator.
      llvm::BitVector GasMask(NumStmts, false);
      for (size_t I = 0; I < Limit;) {
        uint64_t Cost = 0;
        uint32_t TempVar = kNoVar;
        if (matchGasTriple(*BB, I, Limit, GasExceedBB, Cost, TempVar)) {
          if (__builtin_add_overflow(PerIterGas, Cost, &PerIterGas)) {
            return false;
          }
          GasMask.set(I);
          GasMask.set(I + 1);
          GasMask.set(I + 2);
          GasTempVars.set(TempVar);
          ++NumGasCalls;
          I += 3;
          continue;
        }
        const MInstruction *Stmt = BB->begin()[I];
        const auto K = Stmt->getKind();
        if (K != MInstruction::DASSIGN && K != MInstruction::STORE &&
            Stmt->getOpcode() != OP_wasm_check_memory_access) {
          return false;
        }
        if (Stmt->getOpcode() != OP_wasm_check_memory_access) {
          ++TotalBodyStmts;
          if (TotalBodyStmts > kMaxBodyStmts) {
            return false;
          }
        }
        ++I;
      }
      GasStmtMasks.push_back(std::move(GasMask));
    }

    if (NumGasCalls == 0 || PerIterGas == 0) {
      return false;
    }
    uint64_t BatchGasCost = 0;
    if (__builtin_mul_overflow(uint64_t(Cfg.BatchFactor), PerIterGas,
                               &BatchGasCost)) {
      return false;
    }

    // Step 2: Collect written variables and validate every kept statement and
    // expression for strict trap-freedom & absence of cross-statement sharing.
    llvm::BitVector WrittenInLoop(NumVars, false);
    llvm::SmallVector<uint32_t, 64> WriteCount(NumVars, 0);
    llvm::SmallPtrSet<const MInstruction *, 32> VisitedExprs;
    uint32_t NodesLeft = kMaxExprNodes;

    for (size_t BIdx = 0; BIdx < LoopBlocks.size(); ++BIdx) {
      MBasicBlock *BB = LoopBlocks[BIdx];
      const auto &GasMask = GasStmtMasks[BIdx];
      const size_t Limit = BB->getNumStatements() - 1;
      for (size_t I = 0; I < Limit; ++I) {
        if (GasMask[I]) {
          continue;
        }
        const MInstruction *Stmt = BB->begin()[I];
        if (Stmt->getOpcode() == OP_wasm_check_memory_access) {
          // Omitted in FastBodyBB; validated symbolically in Step 3.
          continue;
        }
        llvm::SmallVector<const LoadInstruction *, 4> UnusedLoads;
        if (const auto *DA = llvm::dyn_cast<DassignInstruction>(Stmt)) {
          const uint32_t VarIdx = DA->getVarIdx();
          if (VarIdx == 0 || VarIdx == Cfg.MemoryBaseIdx ||
              VarIdx == Cfg.MemorySizeIdx || VarIdx >= NumVars ||
              GasTempVars[VarIdx]) {
            return false;
          }
          if (!validateAndCollectExpr(DA->getOperand<0>(), VisitedExprs,
                                      GasTempVars, NodesLeft, UnusedLoads)) {
            return false;
          }
          WrittenInLoop.set(VarIdx);
          ++WriteCount[VarIdx];
        } else if (const auto *St = llvm::dyn_cast<StoreInstruction>(Stmt)) {
          const uint32_t AccessBytes = St->getValue()->getType()->getNumBytes();
          const bool IsGlobal =
              isGlobalAccess(St->getBase(), St->getIndex(), St->getScale(),
                             St->getOffset(), AccessBytes);
          uint64_t HighOffset = 0;
          const bool IsLinear =
              !IsGlobal && St->getScale() == 1 && St->getOffset() >= 0 &&
              matchLinearMemoryBase(St->getBase(), HighOffset);
          if (!IsGlobal && !IsLinear) {
            return false;
          }
          if (!validateAndCollectExpr(St->getValue(), VisitedExprs, GasTempVars,
                                      NodesLeft, UnusedLoads)) {
            return false;
          }
          if (IsLinear && St->getIndex()) {
            if (!St->getIndex()->getType()->isI32() ||
                !validateAndCollectExpr(St->getIndex(), VisitedExprs,
                                        GasTempVars, NodesLeft, UnusedLoads)) {
              return false;
            }
          }
        } else {
          return false;
        }
      }
    }

    // Validate the loop header's exit/latch BrIf condition expression too.
    const auto *HeaderBrIf =
        llvm::cast<BrIfInstruction>(*(Shape.HeaderBB->end() - 1));
    {
      llvm::SmallPtrSet<const MInstruction *, 16> CondVisited;
      llvm::SmallVector<const LoadInstruction *, 4> CondLoads;
      if (!validateAndCollectExpr(HeaderBrIf->getOperand<0>(), CondVisited,
                                  GasTempVars, NodesLeft, CondLoads) ||
          !CondLoads.empty()) {
        return false;
      }
    }

    // Step 3: Sequential symbolic execution over LoopBlocks to infer:
    //   - constant-stepped variables (IV + stepped pointers),
    //   - affine linear memory access specifications at exact program points,
    //   - exit/latch condition symbolic operands at HeaderBB's BrIf.
    llvm::SmallVector<SymVal, 64> CurVals(NumVars);
    for (uint32_t V = 1; V < NumVars; ++V) {
      MType *Ty = F.getVariableType(V);
      if (Ty && (Ty->isI32() || Ty->isI64())) {
        CurVals[V] = WrittenInLoop[V] ? SymVal::makeLoopVar(Ty, V)
                                      : SymVal::makeInvVar(Ty, V);
      }
    }
    llvm::SmallVector<const MInstruction *, 64> LastDefExpr(NumVars, nullptr);
    llvm::SmallVector<uint32_t, 64> LastDefOrder(NumVars, ~0u);
    llvm::SmallVector<const MInstruction *, 64> DefAtBrIf;
    llvm::SmallVector<uint32_t, 64> DefOrderAtBrIf;
    uint32_t BrIfOrder = 0;
    llvm::SmallVector<SymVal, 64> ValsAtBrIf;
    llvm::SmallVector<MemAccessInfo, 8> RawMemAccesses;

    auto recordMemAccess = [&](const MInstruction *IndexExpr,
                               uint64_t MemargOffset,
                               uint32_t AccessSize) -> bool {
      if (AccessSize < 1 || AccessSize > 8 || MemargOffset > 0x1FFFFFFFEULL) {
        return false;
      }
      SymVal AddrSym;
      if (!IndexExpr) {
        AddrSym = SymVal::makeConst(&F.getContext().I32Type, 0);
      } else {
        AddrSym = evalSymExpr(IndexExpr, CurVals);
        if (!AddrSym.Valid || !AddrSym.Type->isI32()) {
          return false;
        }
      }
      if (RawMemAccesses.size() >= kMaxMemAccesses) {
        return false;
      }
      RawMemAccesses.push_back(
          MemAccessInfo{AddrSym, MemargOffset + AccessSize, 0});
      return true;
    };

    auto collectLoadsInExpr = [&](auto &&Self, const MInstruction *E) -> bool {
      if (!E) {
        return true;
      }
      if (const auto *L = llvm::dyn_cast<LoadInstruction>(E)) {
        uint64_t HighOffset = 0;
        if (matchLinearMemoryBase(L->getBase(), HighOffset)) {
          if (L->getIndex() && !Self(Self, L->getIndex())) {
            return false;
          }
          const uint64_t MemargOffset =
              HighOffset +
              static_cast<uint64_t>(static_cast<uint32_t>(L->getOffset()));
          return recordMemAccess(L->getIndex(), MemargOffset,
                                 L->getSrcType()->getNumBytes());
        }
        return true;
      }
      for (OperandNum I = 0, N = E->getNumOperands(); I < N; ++I) {
        if (!Self(Self, E->getOperand(I))) {
          return false;
        }
      }
      return true;
    };

    uint32_t StmtSeq = 0;
    for (size_t BIdx = 0; BIdx < LoopBlocks.size(); ++BIdx) {
      MBasicBlock *BB = LoopBlocks[BIdx];
      const auto &GasMask = GasStmtMasks[BIdx];
      const size_t Limit = BB->getNumStatements() - 1;
      for (size_t I = 0; I < Limit; ++I) {
        ++StmtSeq;
        if (GasMask[I]) {
          continue;
        }
        const MInstruction *Stmt = BB->begin()[I];
        if (const auto *Check =
                llvm::dyn_cast<WasmCheckMemoryAccessInstruction>(Stmt)) {
          if (!recordMemAccess(Check->getBase(), Check->getOffset(),
                               Check->getSize())) {
            return false;
          }
          continue;
        }
        if (const auto *DA = llvm::dyn_cast<DassignInstruction>(Stmt)) {
          if (!collectLoadsInExpr(collectLoadsInExpr, DA->getOperand<0>())) {
            return false;
          }
          const uint32_t V = DA->getVarIdx();
          CurVals[V] = evalSymExpr(DA->getOperand<0>(), CurVals);
          LastDefExpr[V] = DA->getOperand<0>();
          LastDefOrder[V] = StmtSeq;
        } else if (const auto *St = llvm::dyn_cast<StoreInstruction>(Stmt)) {
          if (!collectLoadsInExpr(collectLoadsInExpr, St->getValue())) {
            return false;
          }
          uint64_t HighOffset = 0;
          if (matchLinearMemoryBase(St->getBase(), HighOffset)) {
            if (St->getIndex() &&
                !collectLoadsInExpr(collectLoadsInExpr, St->getIndex())) {
              return false;
            }
            const uint64_t MemargOffset =
                HighOffset +
                static_cast<uint64_t>(static_cast<uint32_t>(St->getOffset()));
            if (!recordMemAccess(St->getIndex(), MemargOffset,
                                 St->getValue()->getType()->getNumBytes())) {
              return false;
            }
          }
        }
      }
      if (BB == Shape.HeaderBB) {
        ++StmtSeq;
        DefAtBrIf = LastDefExpr;
        DefOrderAtBrIf = LastDefOrder;
        BrIfOrder = StmtSeq;
        ValsAtBrIf = CurVals;
      }
    }

    // Step 4: Extract stepped recurrences v_{t+1} = v_t + S_v (S_v != 0).
    llvm::BitVector IsStepped(NumVars, false);
    llvm::SmallVector<int64_t, 64> StepOf(NumVars, 0);
    for (uint32_t V = 1; V < NumVars; ++V) {
      if (!WrittenInLoop[V]) {
        continue;
      }
      const SymVal &SV = CurVals[V];
      if (SV.Valid && SV.Var == V && !SV.TruncVarToI32 && SV.Scale == 1 &&
          SV.InvVar == kNoVar && SV.Const != 0) {
        IsStepped.set(V);
        StepOf[V] = SV.Const;
      }
    }

    // Step 5: Match HeaderBB's BrIf condition against a stepped IV and a
    // loop-invariant bound.
    CmpInstruction::Predicate ContinuePred = CmpInstruction::ICMP_NE;
    const MInstruction *CondLHS = nullptr;
    const MInstruction *CondRHS = nullptr;
    bool ImplicitNeZero = false;

    const MInstruction *CondExpr = HeaderBrIf->getOperand<0>();
    uint32_t CondOrder = BrIfOrder;
    // Unwrap single-def temp copies of the condition expression in strictly
    // decreasing statement order.
    for (uint32_t Unwrap = 0; Unwrap < 4; ++Unwrap) {
      if (const auto *Dr = llvm::dyn_cast<DreadInstruction>(CondExpr)) {
        uint32_t V = Dr->getVarIdx();
        if (V < NumVars && WriteCount[V] == 1 && DefAtBrIf[V] != nullptr &&
            DefOrderAtBrIf[V] < CondOrder) {
          CondOrder = DefOrderAtBrIf[V];
          CondExpr = DefAtBrIf[V];
          continue;
        }
      }
      break;
    }

    bool InvertSense = !Shape.ContinueOnTrue;
    // Unwrap eqz(cmp) / ne(cmp, 0) wrappers.
    for (uint32_t Unwrap = 0; Unwrap < 4; ++Unwrap) {
      const auto *Cmp = llvm::dyn_cast<CmpInstruction>(CondExpr);
      if (!Cmp) {
        break;
      }
      const auto P = Cmp->getPredicate();
      if (P != CmpInstruction::ICMP_EQ && P != CmpInstruction::ICMP_NE) {
        break;
      }
      int64_t Zero = 0;
      const MInstruction *Inner = nullptr;
      if (matchConstIntSExt(Cmp->getOperand<1>(), Zero) && Zero == 0) {
        Inner = Cmp->getOperand<0>();
      } else if (matchConstIntSExt(Cmp->getOperand<0>(), Zero) && Zero == 0) {
        Inner = Cmp->getOperand<1>();
      } else {
        break;
      }
      uint32_t InnerOrder = CondOrder;
      for (uint32_t D = 0; D < 4; ++D) {
        if (const auto *Dr = llvm::dyn_cast<DreadInstruction>(Inner)) {
          uint32_t V = Dr->getVarIdx();
          if (V < NumVars && WriteCount[V] == 1 && DefAtBrIf[V] != nullptr &&
              DefOrderAtBrIf[V] < InnerOrder) {
            InnerOrder = DefOrderAtBrIf[V];
            Inner = DefAtBrIf[V];
            continue;
          }
        }
        break;
      }
      if (llvm::isa<CmpInstruction>(Inner)) {
        if (P == CmpInstruction::ICMP_EQ) {
          InvertSense = !InvertSense;
        }
        CondOrder = InnerOrder;
        CondExpr = Inner;
        continue;
      }
      break;
    }

    if (const auto *Cmp = llvm::dyn_cast<CmpInstruction>(CondExpr)) {
      if (!Cmp->getOperand<0>()->getType()->isInteger()) {
        return false;
      }
      ContinuePred = Cmp->getPredicate();
      CondLHS = Cmp->getOperand<0>();
      CondRHS = Cmp->getOperand<1>();
    } else if (CondExpr->getType()->isI32() || CondExpr->getType()->isI64()) {
      ContinuePred = CmpInstruction::ICMP_NE;
      CondLHS = CondExpr;
      CondRHS = nullptr; // Implicit 0
      ImplicitNeZero = true;
    } else {
      return false;
    }

    if (InvertSense) {
      bool Ok = false;
      ContinuePred = invertICmp(ContinuePred, Ok);
      if (!Ok) {
        return false;
      }
    }

    auto matchIVSide = [&](const MInstruction *Side, uint32_t &IVOut,
                           int64_t &BiasOut) -> bool {
      SymVal S = evalSymExpr(Side, ValsAtBrIf);
      if (!S.Valid || S.Var == kNoVar || S.TruncVarToI32 || S.Scale != 1 ||
          S.InvVar != kNoVar || !IsStepped[S.Var]) {
        return false;
      }
      IVOut = S.Var;
      BiasOut = S.Const;
      return true;
    };

    uint32_t IV = kNoVar;
    int64_t IVBias = 0;
    const MInstruction *BoundExpr = nullptr;
    bool BoundIsZero = false;

    if (ImplicitNeZero) {
      if (!matchIVSide(CondLHS, IV, IVBias)) {
        return false;
      }
      BoundIsZero = true;
    } else if (matchIVSide(CondLHS, IV, IVBias) &&
               isLoopInvariantExpr(CondRHS, WrittenInLoop, WriteCount,
                                   DefAtBrIf, DefOrderAtBrIf, CondOrder)) {
      BoundExpr = CondRHS;
    } else if (matchIVSide(CondRHS, IV, IVBias) &&
               isLoopInvariantExpr(CondLHS, WrittenInLoop, WriteCount,
                                   DefAtBrIf, DefOrderAtBrIf, CondOrder)) {
      bool Ok = false;
      ContinuePred = swapICmp(ContinuePred, Ok);
      if (!Ok) {
        return false;
      }
      BoundExpr = CondLHS;
    } else {
      return false;
    }

    MType *IVType = F.getVariableType(IV);
    if (!IVType || (!IVType->isI32() && !IVType->isI64())) {
      return false;
    }
    const uint32_t IVBitWidth = IVType->getBitWidth();
    const int64_t IVStep = StepOf[IV];
    if (IVStep == 0 || IVStep == INT64_MIN) {
      return false;
    }

    // Must test either pre-update value (IVBias == 0) or post-update value
    // (IVBias == IVStep).
    bool NeedBottomFormula = false;
    if (IVBias == 0) {
      NeedBottomFormula = false;
    } else if (IVBias == IVStep) {
      NeedBottomFormula = true;
    } else {
      return false;
    }

    const bool StepPos = IVStep > 0;
    const uint64_t StepMag = StepPos ? static_cast<uint64_t>(IVStep)
                                     : static_cast<uint64_t>(-IVStep);
    uint64_t StepSpan = 0;
    const uint64_t MaxSafeSpan = uint64_t(1) << (IVBitWidth - 2);
    if (__builtin_mul_overflow(uint64_t(Cfg.BatchFactor), StepMag, &StepSpan) ||
        StepSpan == 0 || StepSpan >= MaxSafeSpan) {
      return false;
    }

    // Validate (ContinuePred, StepPos) pairing.
    if (StepPos) {
      switch (ContinuePred) {
      case CmpInstruction::ICMP_ULT:
      case CmpInstruction::ICMP_ULE:
      case CmpInstruction::ICMP_SLT:
      case CmpInstruction::ICMP_SLE:
      case CmpInstruction::ICMP_NE:
        break;
      default:
        return false;
      }
    } else {
      switch (ContinuePred) {
      case CmpInstruction::ICMP_UGT:
      case CmpInstruction::ICMP_UGE:
      case CmpInstruction::ICMP_SGT:
      case CmpInstruction::ICMP_SGE:
      case CmpInstruction::ICMP_NE:
        break;
      default:
        return false;
      }
    }

    // Step 6: Validate and deduplicate all linear-memory accesses for the
    // batch range proof.
    llvm::SmallVector<MemAccessInfo, 8> MemChecks;
    for (MemAccessInfo Access : RawMemAccesses) {
      if (Access.AddrSym.InvVar != kNoVar &&
          (WrittenInLoop[Access.AddrSym.InvVar] ||
           !F.getVariableType(Access.AddrSym.InvVar)->isI32())) {
        return false;
      }
      if (Access.AddrSym.Var != kNoVar) {
        if (!IsStepped[Access.AddrSym.Var]) {
          return false;
        }
        int64_t Stride = 0;
        if (!mulI64Checked(Access.AddrSym.Scale, StepOf[Access.AddrSym.Var],
                           Stride) ||
            Stride == INT64_MIN) {
          return false;
        }
        const uint64_t AbsStride = Stride >= 0 ? static_cast<uint64_t>(Stride)
                                               : static_cast<uint64_t>(-Stride);
        uint64_t MemSpan = 0;
        if (__builtin_mul_overflow(uint64_t(Cfg.BatchFactor - 1), AbsStride,
                                   &MemSpan) ||
            MemSpan > 0x7FFFFFFFULL) {
          return false;
        }
        Access.Stride = Stride;
      } else {
        Access.Stride = 0;
      }

      // Deduplicate identical (AddrSym, Stride) accesses using max EndOffset.
      bool Merged = false;
      for (auto &Existing : MemChecks) {
        if (Existing.Stride == Access.Stride &&
            Existing.AddrSym.sameAddrKey(Access.AddrSym)) {
          Existing.EndOffset = std::max(Existing.EndOffset, Access.EndOffset);
          Merged = true;
          break;
        }
      }
      if (!Merged) {
        MemChecks.push_back(Access);
      }
    }

    // Step 7: Emit exact batching CFG and redirect external loop entries.
    emitBatchedLoop(F, Shape, LoopBlocks, GasStmtMasks, IV, IVType, IVStep,
                    StepSpan, ContinuePred, NeedBottomFormula, BoundExpr,
                    BoundIsZero, WrittenInLoop, DefAtBrIf, BatchGasCost,
                    MemChecks);

    Processed.set(Shape.HeaderBB->getIdx());
    if (Shape.BodyBB) {
      Processed.set(Shape.BodyBB->getIdx());
    }
    return true;
  }

  void
  emitBatchedLoop(MFunction &F, const LoopShape &Shape,
                  const llvm::SmallVectorImpl<MBasicBlock *> &LoopBlocks,
                  const llvm::SmallVectorImpl<llvm::BitVector> &GasStmtMasks,
                  uint32_t IV, MType *IVType, int64_t IVStep, uint64_t StepSpan,
                  CmpInstruction::Predicate ContinuePred,
                  bool NeedBottomFormula, const MInstruction *BoundExpr,
                  bool BoundIsZero, const llvm::BitVector &WrittenInLoop,
                  const llvm::SmallVectorImpl<const MInstruction *> &DefAtBrIf,
                  uint64_t BatchGasCost,
                  const llvm::SmallVectorImpl<MemAccessInfo> &MemChecks) {
    CompileContext &Ctx = F.getContext();
    MType *I8 = &Ctx.I8Type;
    MType *I64 = &Ctx.I64Type;
    MPointerType *I64PtrTy = MPointerType::create(Ctx, *I64);

    const uint32_t GasTmpVar = F.createVariable(I64)->getVarIdx();
    const uint32_t MemSizeTmpVar =
        MemChecks.empty() ? kNoVar : F.createVariable(I64)->getVarIdx();
    const uint32_t VEndVar = F.createVariable(IVType)->getVarIdx();

    // Unwrap single-def temp copies of BoundExpr so a plain unmodified Wasm
    // variable or constant can be read directly without allocating an extra
    // cross-loop register.
    const MInstruction *UnwrappedBound = BoundExpr;
    if (!BoundIsZero) {
      for (uint32_t D = 0; D < kMaxDefDepth && UnwrappedBound; ++D) {
        const auto *Dr = llvm::dyn_cast<DreadInstruction>(UnwrappedBound);
        if (!Dr) {
          break;
        }
        const uint32_t V = Dr->getVarIdx();
        if (V < WrittenInLoop.size() && WrittenInLoop[V] &&
            DefAtBrIf[V] != nullptr) {
          UnwrappedBound = DefAtBrIf[V];
          continue;
        }
        break;
      }
    }

    bool HasConstBound = BoundIsZero;
    uint64_t ConstBoundVal = 0;
    uint32_t DirectBoundVar = kNoVar;
    if (!BoundIsZero && UnwrappedBound) {
      if (const auto *C = llvm::dyn_cast<ConstantInstruction>(UnwrappedBound)) {
        if (const auto *CI = llvm::dyn_cast<MConstantInt>(&C->getConstant())) {
          HasConstBound = true;
          ConstBoundVal = CI->getValue().getZExtValue();
        }
      } else if (const auto *Dr =
                     llvm::dyn_cast<DreadInstruction>(UnwrappedBound)) {
        const uint32_t V = Dr->getVarIdx();
        if (V < WrittenInLoop.size() && !WrittenInLoop[V] &&
            F.getVariableType(V) == IVType) {
          DirectBoundVar = V;
        }
      }
    }
    const uint32_t BoundVar = (HasConstBound || DirectBoundVar != kNoVar)
                                  ? kNoVar
                                  : F.createVariable(IVType)->getVarIdx();

    auto makeBoundVal = [&](MBasicBlock &BB) -> MInstruction * {
      if (HasConstBound) {
        return makeIntConst(F, BB, IVType, ConstBoundVal);
      }
      const uint32_t V = (DirectBoundVar != kNoVar) ? DirectBoundVar : BoundVar;
      return F.createInstruction<DreadInstruction>(false, BB, IVType, V);
    };

    // Build blocks in hot-fallthrough layout order. PreDispatchBB is only
    // needed when BoundExpr is a compound loop-invariant expression; otherwise
    // external entries jump directly into DispatchBB with zero extra blocks.
    MBasicBlock *PreDispatchBB =
        (BoundVar != kNoVar) ? F.createBasicBlock() : nullptr;
    MBasicBlock *DispatchBB = F.createBasicBlock();
    MBasicBlock *FastPrepBB = F.createBasicBlock();
    MBasicBlock *FastBodyBB = F.createBasicBlock();
    MBasicBlock *EntryTargetBB = PreDispatchBB ? PreDispatchBB : DispatchBB;

    // Pre-allocate check blocks so each check has a clean 2-target BrIf.
    const bool NeedOrderCheck = (ContinuePred != CmpInstruction::ICMP_NE);
    llvm::SmallVector<MBasicBlock *, 8> CheckBBs;
    CheckBBs.push_back(DispatchBB);
    // Order check (optional) + distance check + gas check + memory checks.
    size_t NumChecks = (NeedOrderCheck ? 1 : 0) + 1 + 1;
    for (const auto &MC : MemChecks) {
      NumChecks += (MC.Stride < 0) ? 2 : 1;
    }
    for (size_t I = 1; I < NumChecks; ++I) {
      CheckBBs.push_back(F.createBasicBlock());
    }

    if (PreDispatchBB) {
      F.appendBlock(PreDispatchBB);
    }
    for (MBasicBlock *CBB : CheckBBs) {
      F.appendBlock(CBB);
    }
    F.appendBlock(FastPrepBB);
    F.appendBlock(FastBodyBB);

    // 1. Optional PreDispatchBB: materialize compound invariant Bound once.
    if (PreDispatchBB) {
      MInstruction *ClonedBound = cloneInvariantExpr(
          F, *PreDispatchBB, BoundExpr, WrittenInLoop, DefAtBrIf);
      F.createInstruction<DassignInstruction>(
          true, *PreDispatchBB, &Ctx.VoidType, ClonedBound, BoundVar);
      F.createInstruction<BrInstruction>(true, *PreDispatchBB, Ctx, DispatchBB);
      PreDispatchBB->addSuccessor(DispatchBB);
    }

    // 2. Check chain: each CheckBB branches directly to unmodified
    // Shape.HeaderBB on failure (leaving Instance::Gas untouched) and falls
    // through to the next CheckBB (or FastPrepBB).
    size_t CurCheckIdx = 0;
    auto emitCheck = [&](MInstruction *FailCmp) {
      MBasicBlock *CurBB = CheckBBs[CurCheckIdx];
      MBasicBlock *NextBB = (CurCheckIdx + 1 < CheckBBs.size())
                                ? CheckBBs[CurCheckIdx + 1]
                                : FastPrepBB;
      F.createInstruction<BrIfInstruction>(true, *CurBB, Ctx, FailCmp,
                                           Shape.HeaderBB, NextBB);
      CurBB->addSuccessor(Shape.HeaderBB);
      CurBB->addSuccessor(NextBB);
      ++CurCheckIdx;
    };

    const bool StepPos = IVStep > 0;

    // 2a. Order check (when ContinuePred != ICMP_NE): fail if !ContinuePred(v,
    // N).
    if (NeedOrderCheck) {
      MBasicBlock &BB = *CheckBBs[CurCheckIdx];
      bool Ok = false;
      CmpInstruction::Predicate FailPred = invertICmp(ContinuePred, Ok);
      ZEN_ASSERT(Ok);
      MInstruction *V =
          F.createInstruction<DreadInstruction>(false, BB, IVType, IV);
      MInstruction *N = makeBoundVal(BB);
      MInstruction *Cmp =
          F.createInstruction<CmpInstruction>(false, BB, FailPred, I8, V, N);
      emitCheck(Cmp);
    }

    // 2b. Distance check: fail if unsigned distance < StepSpan (or <= StepSpan
    // for strict bottom-tested predicates).
    {
      MBasicBlock &BB = *CheckBBs[CurCheckIdx];
      MInstruction *V =
          F.createInstruction<DreadInstruction>(false, BB, IVType, IV);
      MInstruction *N = makeBoundVal(BB);
      MInstruction *Diff = StepPos ? F.createInstruction<BinaryInstruction>(
                                         false, BB, OP_sub, IVType, N, V)
                                   : F.createInstruction<BinaryInstruction>(
                                         false, BB, OP_sub, IVType, V, N);
      const bool StrictGt =
          NeedBottomFormula && (ContinuePred == CmpInstruction::ICMP_ULT ||
                                ContinuePred == CmpInstruction::ICMP_SLT ||
                                ContinuePred == CmpInstruction::ICMP_UGT ||
                                ContinuePred == CmpInstruction::ICMP_SGT ||
                                ContinuePred == CmpInstruction::ICMP_NE);
      CmpInstruction::Predicate FailPred =
          StrictGt ? CmpInstruction::ICMP_ULE : CmpInstruction::ICMP_ULT;
      MInstruction *Cmp = F.createInstruction<CmpInstruction>(
          false, BB, FailPred, I8, Diff, makeIntConst(F, BB, IVType, StepSpan));
      emitCheck(Cmp);
    }

    // 2c. Gas check: load Instance::Gas transiently (dead inside FastBodyBB)
    // and fail if Gas <u BatchGasCost.
    {
      MBasicBlock &BB = *CheckBBs[CurCheckIdx];
      MInstruction *InstPtr =
          F.createInstruction<DreadInstruction>(false, BB, I64PtrTy, 0);
      MInstruction *GasLoad = F.createInstruction<LoadInstruction>(
          false, BB, I64, I64, InstPtr, 1, nullptr,
          static_cast<int32_t>(Cfg.GasOffset), false);
      F.createInstruction<DassignInstruction>(true, BB, &Ctx.VoidType, GasLoad,
                                              GasTmpVar);
      MInstruction *Gas =
          F.createInstruction<DreadInstruction>(false, BB, I64, GasTmpVar);
      MInstruction *Cmp = F.createInstruction<CmpInstruction>(
          false, BB, CmpInstruction::ICMP_ULT, I8, Gas,
          makeIntConst(F, BB, I64, BatchGasCost));
      emitCheck(Cmp);
    }

    // 2d. Memory range proofs (u64 non-wrapping & <= MemSize). MemSize is
    // loaded once in the first memory check block and dead inside FastBodyBB.
    bool LoadedMemSize = false;
    auto ensureMemSizeLoaded = [&](MBasicBlock &BB) {
      if (!LoadedMemSize) {
        MInstruction *InstPtr =
            F.createInstruction<DreadInstruction>(false, BB, I64PtrTy, 0);
        MInstruction *MemSizeLoad = F.createInstruction<LoadInstruction>(
            false, BB, I64, I64, InstPtr, 1, nullptr,
            static_cast<int32_t>(Cfg.MemorySizeOffset), false);
        F.createInstruction<DassignInstruction>(true, BB, &Ctx.VoidType,
                                                MemSizeLoad, MemSizeTmpVar);
        LoadedMemSize = true;
      }
    };

    for (const auto &MC : MemChecks) {
      if (MC.Stride >= 0) {
        MBasicBlock &BB = *CheckBBs[CurCheckIdx];
        ensureMemSizeLoaded(BB);
        MInstruction *Addr0 = emitAddr0U64(F, BB, MC.AddrSym);
        const uint64_t TotalAdd =
            uint64_t(Cfg.BatchFactor - 1) * static_cast<uint64_t>(MC.Stride) +
            MC.EndOffset;
        MInstruction *EndAddr = F.createInstruction<BinaryInstruction>(
            false, BB, OP_add, I64, Addr0, makeIntConst(F, BB, I64, TotalAdd));
        MInstruction *MemSz = F.createInstruction<DreadInstruction>(
            false, BB, I64, MemSizeTmpVar);
        MInstruction *Cmp = F.createInstruction<CmpInstruction>(
            false, BB, CmpInstruction::ICMP_UGT, I8, EndAddr, MemSz);
        emitCheck(Cmp);
      } else {
        // Negative stride: check (1) Addr0 >=u Span (no 32-bit underflow) and
        // (2) Addr0 + EndOffset <=u MemSize (highest access in bounds).
        const uint64_t AbsStride = static_cast<uint64_t>(-MC.Stride);
        const uint64_t Span = uint64_t(Cfg.BatchFactor - 1) * AbsStride;
        const uint32_t AddrTmpVar = F.createVariable(I64)->getVarIdx();

        {
          MBasicBlock &BB = *CheckBBs[CurCheckIdx];
          ensureMemSizeLoaded(BB);
          MInstruction *Addr0 = emitAddr0U64(F, BB, MC.AddrSym);
          F.createInstruction<DassignInstruction>(true, BB, &Ctx.VoidType,
                                                  Addr0, AddrTmpVar);
          MInstruction *AddrRd =
              F.createInstruction<DreadInstruction>(false, BB, I64, AddrTmpVar);
          MInstruction *Cmp = F.createInstruction<CmpInstruction>(
              false, BB, CmpInstruction::ICMP_ULT, I8, AddrRd,
              makeIntConst(F, BB, I64, Span));
          emitCheck(Cmp);
        }
        {
          MBasicBlock &BB = *CheckBBs[CurCheckIdx];
          MInstruction *AddrRd =
              F.createInstruction<DreadInstruction>(false, BB, I64, AddrTmpVar);
          MInstruction *EndAddr = F.createInstruction<BinaryInstruction>(
              false, BB, OP_add, I64, AddrRd,
              makeIntConst(F, BB, I64, MC.EndOffset));
          MInstruction *MemSz = F.createInstruction<DreadInstruction>(
              false, BB, I64, MemSizeTmpVar);
          MInstruction *Cmp = F.createInstruction<CmpInstruction>(
              false, BB, CmpInstruction::ICMP_UGT, I8, EndAddr, MemSz);
          emitCheck(Cmp);
        }
      }
    }
    ZEN_ASSERT(CurCheckIdx == CheckBBs.size());

    // 3. FastPrepBB: commit K * C gas deduction to Instance::Gas and compute
    // IV batch target VEnd. GasTmpVar and MemSizeTmpVar are dead after here.
    {
      MInstruction *Gas = F.createInstruction<DreadInstruction>(
          false, *FastPrepBB, I64, GasTmpVar);
      MInstruction *NewGas = F.createInstruction<BinaryInstruction>(
          false, *FastPrepBB, OP_sub, I64, Gas,
          makeIntConst(F, *FastPrepBB, I64, BatchGasCost));
      MInstruction *InstPtr = F.createInstruction<DreadInstruction>(
          false, *FastPrepBB, I64PtrTy, 0);
      F.createInstruction<StoreInstruction>(
          true, *FastPrepBB, &Ctx.VoidType, NewGas, InstPtr, 1, nullptr,
          static_cast<int32_t>(Cfg.GasOffset));

      MInstruction *V =
          F.createInstruction<DreadInstruction>(false, *FastPrepBB, IVType, IV);
      const uint64_t BatchDelta = StepPos ? StepSpan : (~StepSpan + 1u);
      MInstruction *VEnd = F.createInstruction<BinaryInstruction>(
          false, *FastPrepBB, OP_add, IVType, V,
          makeIntConst(F, *FastPrepBB, IVType, BatchDelta));
      F.createInstruction<DassignInstruction>(true, *FastPrepBB, &Ctx.VoidType,
                                              VEnd, VEndVar);

      F.createInstruction<BrInstruction>(true, *FastPrepBB, Ctx, FastBodyBB);
      FastPrepBB->addSuccessor(FastBodyBB);
    }

    // 4. FastBodyBB: cloned gas-free, memcheck-free loop body executing
    // exactly K iterations (until IV == VEnd). Skip pure compiler-temp
    // assignments (e.g. local.get copies created solely for the original
    // header exit br_if) that are never read by any kept statement.
    {
      llvm::BitVector ReadInKept(F.getNumVariables(), false);
      auto markReads = [&](auto &&Self, const MInstruction *E) -> void {
        if (!E) {
          return;
        }
        if (const auto *Dr = llvm::dyn_cast<DreadInstruction>(E)) {
          if (Dr->getVarIdx() < ReadInKept.size()) {
            ReadInKept.set(Dr->getVarIdx());
          }
          return;
        }
        if (const auto *L = llvm::dyn_cast<LoadInstruction>(E)) {
          Self(Self, L->getIndex());
        }
        for (OperandNum I = 0, N = E->getNumOperands(); I < N; ++I) {
          Self(Self, E->getOperand(I));
        }
      };
      auto exprHasLoad = [&](auto &&Self, const MInstruction *E) -> bool {
        if (!E) {
          return false;
        }
        if (E->getKind() == MInstruction::LOAD) {
          return true;
        }
        for (OperandNum I = 0, N = E->getNumOperands(); I < N; ++I) {
          if (Self(Self, E->getOperand(I))) {
            return true;
          }
        }
        return false;
      };
      for (size_t BIdx = 0; BIdx < LoopBlocks.size(); ++BIdx) {
        MBasicBlock *OrigBB = LoopBlocks[BIdx];
        const auto &GasMask = GasStmtMasks[BIdx];
        const size_t Limit = OrigBB->getNumStatements() - 1;
        for (size_t I = 0; I < Limit; ++I) {
          if (GasMask[I]) {
            continue;
          }
          const MInstruction *Stmt = OrigBB->begin()[I];
          if (Stmt->getOpcode() == OP_wasm_check_memory_access) {
            continue;
          }
          if (const auto *DA = llvm::dyn_cast<DassignInstruction>(Stmt)) {
            markReads(markReads, DA->getOperand<0>());
          } else if (const auto *St = llvm::dyn_cast<StoreInstruction>(Stmt)) {
            markReads(markReads, St->getValue());
            markReads(markReads, St->getBase());
            markReads(markReads, St->getIndex());
          }
        }
      }

      llvm::DenseMap<const MInstruction *, MInstruction *> BlockMemo;
      for (size_t BIdx = 0; BIdx < LoopBlocks.size(); ++BIdx) {
        MBasicBlock *OrigBB = LoopBlocks[BIdx];
        const auto &GasMask = GasStmtMasks[BIdx];
        const size_t Limit = OrigBB->getNumStatements() - 1;
        for (size_t I = 0; I < Limit; ++I) {
          if (GasMask[I]) {
            continue;
          }
          const MInstruction *Stmt = OrigBB->begin()[I];
          if (Stmt->getOpcode() == OP_wasm_check_memory_access) {
            continue;
          }
          if (const auto *DA = llvm::dyn_cast<DassignInstruction>(Stmt)) {
            const uint32_t VarIdx = DA->getVarIdx();
            // Skip pure compiler temps (e.g. HeaderBB br_if condition operand
            // copies) never read by any kept statement in FastBodyBB.
            if (VarIdx > Cfg.NumWasmVars && VarIdx < ReadInKept.size() &&
                !ReadInKept[VarIdx] &&
                !exprHasLoad(exprHasLoad, DA->getOperand<0>())) {
              continue;
            }
            MInstruction *Val =
                cloneBodyExpr(F, *FastBodyBB, DA->getOperand<0>(), BlockMemo);
            F.createInstruction<DassignInstruction>(true, *FastBodyBB,
                                                    &Ctx.VoidType, Val, VarIdx);
          } else if (const auto *St = llvm::dyn_cast<StoreInstruction>(Stmt)) {
            MInstruction *Val =
                cloneBodyExpr(F, *FastBodyBB, St->getValue(), BlockMemo);
            MInstruction *Base =
                cloneBodyExpr(F, *FastBodyBB, St->getBase(), BlockMemo);
            MInstruction *Idx =
                St->getIndex()
                    ? cloneBodyExpr(F, *FastBodyBB, St->getIndex(), BlockMemo)
                    : nullptr;
            F.createInstruction<StoreInstruction>(
                true, *FastBodyBB, &Ctx.VoidType, Val, Base, St->getScale(),
                Idx, St->getOffset());
          } else {
            ZEN_UNREACHABLE();
          }
        }
      }

      MInstruction *V =
          F.createInstruction<DreadInstruction>(false, *FastBodyBB, IVType, IV);
      MInstruction *VEnd = F.createInstruction<DreadInstruction>(
          false, *FastBodyBB, IVType, VEndVar);
      MInstruction *NotDone = F.createInstruction<CmpInstruction>(
          false, *FastBodyBB, CmpInstruction::ICMP_NE, I8, V, VEnd);
      // Emit a 1-target br_if backedge followed by br @DispatchBB so
      // X86CgLowering places the hot JNE as the sole terminator of the inner
      // CgBasicBlock, enabling X86CgLoopOpt backedge alignment.
      F.createInstruction<BrIfInstruction>(true, *FastBodyBB, Ctx, NotDone,
                                           FastBodyBB);
      F.createInstruction<BrInstruction>(true, *FastBodyBB, Ctx, DispatchBB);
      FastBodyBB->addSuccessor(FastBodyBB);
      FastBodyBB->addSuccessor(DispatchBB);
    }

    // 5. Redirect all external loop entries from HeaderBB to EntryTargetBB.
    for (MBasicBlock *Pred : Shape.ExtPreds) {
      redirectPredecessorEdge(F, Pred, Shape.HeaderBB, EntryTargetBB);
    }
  }
};

} // namespace COMPILER
