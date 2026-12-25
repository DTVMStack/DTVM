// Copyright (C) 2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
#include "compiler/mir/function.h"
#include "compiler/mir/instructions.h"
#include "compiler/target/llvm/backend.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/Transforms/Utils/PromoteMemToReg.h"
#include <cmath>

namespace COMPILER::native {
namespace {
using llvm::BasicBlock;
using llvm::Type;
using llvm::Value;
namespace Intrinsic = llvm::Intrinsic;

Type *type(llvm::LLVMContext &C, const MType *T) {
  if (T->isVoid())
    return Type::getVoidTy(C);
  if (T->isF32())
    return Type::getFloatTy(C);
  if (T->isF64())
    return Type::getDoubleTy(C);
  // dMIR represents addresses as both pointers and 64-bit integers.
  return Type::getIntNTy(C, T->getNumBytes() * 8);
}

std::string name(unsigned Index) { return "dtvm_" + std::to_string(Index); }

class Lowering {
  llvm::Module &IR;
  MFunction &M;
  llvm::Function *F;
  const Entries &Stubs;
  llvm::IRBuilder<> B;
  llvm::DenseMap<const MBasicBlock *, BasicBlock *> Blocks;
  llvm::DenseMap<const MInstruction *, Value *> Values, Wide;
  llvm::SmallVector<llvm::AllocaInst *> Locals;
  Value *Carry = nullptr;

  BasicBlock *block() { return BasicBlock::Create(B.getContext(), "", F); }
  Type *ty(const MType *T) { return type(B.getContext(), T); }
  Value *ptr(Value *V) { return B.CreateIntToPtr(V, B.getPtrTy()); }
  Value *word(Value *V) { return B.CreateZExtOrTrunc(V, B.getInt64Ty()); }
  Value *truth(Value *V) { return B.CreateIsNotNull(V); }
  Value *value(const MInstruction *I) {
    if (auto *V = Values.lookup(I))
      return V;
    auto *V = emit(*I);
    // Arithmetic quiets signaling NaNs even for identities like x - 0.
    // Keep the payload intact for bitwise operations, including neg and abs.
    if (V && V->getType()->isFloatingPointTy()) {
      switch (I->getOpcode()) {
      case OP_add:
      case OP_sub:
      case OP_mul:
      case OP_fpdiv:
      case OP_fpmin:
      case OP_fpmax:
      case OP_fpsqrt:
      case OP_fpround_ceil:
      case OP_fpround_floor:
      case OP_fpround_trunc:
      case OP_fpround_nearest:
      case OP_fptrunc:
      case OP_fpext:
        V = B.CreateSelect(B.CreateFCmpUNO(V, V),
                           llvm::ConstantFP::getNaN(V->getType()), V);
        break;
      default:
        break;
      }
    }
    Values[I] = V;
    return V;
  }

  template <typename Access> Value *address(const Access &I) {
    auto *A = word(value(I.getBase()));
    if (auto *Index = I.getIndex())
      A = B.CreateAdd(
          A, B.CreateMul(word(value(Index)), B.getInt64(I.getScale())));
    return ptr(B.CreateAdd(A, B.getInt64(I.getOffset())));
  }

  void trapIf(Value *Cond, ErrorCode Code) {
    auto *Continue = block();
    auto *Trap = Blocks.lookup(M.getOrCreateExceptionSetBB(Code));
    if (!Trap)
      throw getError(ErrorCode::MIRVerifyingFailed);
    B.CreateCondBr(Cond, Trap, Continue);
    B.SetInsertPoint(Continue);
  }

  Value *call(const MInstruction &I) {
    llvm::SmallVector<Value *> Args;
    llvm::SmallVector<Type *> Types;
    for (unsigned N = 0; N < I.getNumOperands(); ++N) {
      auto *Arg = value(I.getOperand(N));
      Args.push_back(Arg);
      Types.push_back(Arg->getType());
    }
    Value *Addr;
    if (I.getOpcode() == OP_call) {
      unsigned Index = llvm::cast<CallInstruction>(I).getCalleeIdx();
      if (Stubs.empty())
        return B.CreateCall(IR.getFunction(name(Index)), Args);
      Addr = B.getInt64(uintptr_t(Stubs.at(Index)));
    } else {
      Addr = value(llvm::cast<ICallInstruction>(I).getCalleeAddr());
    }
    return B.CreateCall(llvm::FunctionType::get(ty(I.getType()), Types, false),
                        ptr(Addr), Args);
  }

  Value *limbs(const MInstruction &I, unsigned Start, unsigned Count) {
    Type *T = B.getIntNTy(Count * 64);
    Value *R = llvm::ConstantInt::get(T, 0);
    for (unsigned N = 0; N < Count; ++N) {
      auto *Part = B.CreateZExt(value(I.getOperand(Start + N)), T);
      R = B.CreateOr(R, B.CreateShl(Part, N * 64));
    }
    return R;
  }

  Value *checked(const MInstruction &I, Intrinsic::ID Op) {
    bool Wide = I.getNumOperands() == 4;
    auto *L = Wide ? limbs(I, 0, 2) : value(I.getOperand(0));
    auto *R = Wide ? limbs(I, 2, 2) : value(I.getOperand(1));
    auto *Pair = B.CreateBinaryIntrinsic(Op, L, R);
    trapIf(B.CreateExtractValue(Pair, 1), ErrorCode::IntegerOverflow);
    auto *Result = B.CreateExtractValue(Pair, 0);
    return Wide ? word(B.CreateLShr(Result, 64)) : Result;
  }

  Value *convertFP(Value *X, Type *Dest, bool Signed) {
    trapIf(B.CreateFCmpUNO(X, X), ErrorCode::InvalidConversionToInteger);
    auto *Rounded = B.CreateUnaryIntrinsic(Intrinsic::trunc, X);
    double Limit =
        std::ldexp(1.0, Dest->getIntegerBitWidth() - unsigned(Signed));
    auto *Lo = llvm::ConstantFP::get(X->getType(), Signed ? -Limit : 0.);
    auto *Hi = llvm::ConstantFP::get(X->getType(), Limit);
    trapIf(
        B.CreateOr(B.CreateFCmpOLT(Rounded, Lo), B.CreateFCmpOGE(Rounded, Hi)),
        ErrorCode::IntegerOverflow);
    return Signed ? B.CreateFPToSI(Rounded, Dest)
                  : B.CreateFPToUI(Rounded, Dest);
  }

  Value *emit(const MInstruction &I);

public:
  Lowering(llvm::Module &IR, MFunction &M, const Entries &Stubs)
      : IR(IR), M(M), F(IR.getFunction(name(M.getFuncIdx()))), Stubs(Stubs),
        B(IR.getContext()) {}
  void run();
};

Value *Lowering::emit(const MInstruction &I) {
  auto Op = I.getOpcode();
  auto *T = ty(I.getType());
  auto arg = [&](unsigned N) { return value(I.getOperand(N)); };
  switch (Op) {
  case OP_const: {
    auto &C = llvm::cast<ConstantInstruction>(I).getConstant();
    if (auto *Int = llvm::dyn_cast<MConstantInt>(&C))
      return llvm::ConstantInt::get(T, Int->getValue().getZExtValue());
    return llvm::ConstantFP::get(B.getContext(),
                                 llvm::cast<MConstantFloat>(C).getValue());
  }
  case OP_dread: {
    auto *Slot = Locals[llvm::cast<DreadInstruction>(I).getVarIdx()];
    return B.CreateLoad(T, Slot);
  }
  case OP_dassign:
    return B.CreateStore(arg(0),
                         Locals[llvm::cast<DassignInstruction>(I).getVarIdx()]);
  case OP_load: {
    auto &L = llvm::cast<LoadInstruction>(I);
    auto *V =
        B.CreateAlignedLoad(ty(L.getSrcType()), address(L), llvm::Align(1));
    return V->getType() == T ? V : B.CreateIntCast(V, T, L.getSext());
  }
  case OP_store: {
    auto *V = arg(0);
    return B.CreateAlignedStore(V, address(llvm::cast<StoreInstruction>(I)),
                                llvm::Align(1));
  }
  case OP_br:
    return B.CreateBr(
        Blocks.lookup(llvm::cast<BrInstruction>(I).getTargetBlock()));
  case OP_br_if: {
    auto &Branch = llvm::cast<BrIfInstruction>(I);
    auto *Else = Branch.hasFalseBlock() ? Blocks.lookup(Branch.getFalseBlock())
                                        : block();
    auto *Result = B.CreateCondBr(truth(arg(0)),
                                  Blocks.lookup(Branch.getTrueBlock()), Else);
    if (!Branch.hasFalseBlock())
      B.SetInsertPoint(Else);
    return Result;
  }
  case OP_switch: {
    auto &S = llvm::cast<SwitchInstruction>(I);
    auto *Switch = B.CreateSwitch(arg(0), Blocks.lookup(S.getDefaultBlock()),
                                  S.getNumCases());
    for (unsigned N = 0; N < S.getNumCases(); ++N)
      Switch->addCase(S.hasDenseCaseValues() ? B.getInt32(N)
                                             : llvm::cast<llvm::ConstantInt>(
                                                   value(S.getCaseValue(N))),
                      Blocks.lookup(S.getCaseBlock(N)));
    return Switch;
  }
  case OP_call:
  case OP_icall:
    return call(I);
  case OP_return:
    return I.getNumOperands() ? B.CreateRet(arg(0)) : B.CreateRetVoid();
  case OP_wasm_check_memory_access: {
    auto &Check = llvm::cast<WasmCheckMemoryAccessInstruction>(I);
    Value *End = B.getInt64(Check.getOffset() + Check.getSize());
    if (Check.getBase())
      End = B.CreateAdd(End, word(value(Check.getBase())));
    trapIf(B.CreateICmpUGT(End, word(arg(0))), ErrorCode::OutOfBoundsMemory);
    return nullptr;
  }
  case OP_wasm_check_stack_boundary: {
    auto *SP = B.CreatePtrToInt(B.CreateIntrinsic(Intrinsic::stacksave, {}, {}),
                                B.getInt64Ty());
    trapIf(B.CreateICmpULE(SP, arg(0)), ErrorCode::CallStackExhausted);
    return nullptr;
  }
  case OP_wasm_sadd_overflow:
  case OP_wasm_sadd128_overflow:
    return checked(I, Intrinsic::sadd_with_overflow);
  case OP_wasm_uadd_overflow:
  case OP_wasm_uadd128_overflow:
    return checked(I, Intrinsic::uadd_with_overflow);
  case OP_wasm_ssub_overflow:
  case OP_wasm_ssub128_overflow:
    return checked(I, Intrinsic::ssub_with_overflow);
  case OP_wasm_usub_overflow:
  case OP_wasm_usub128_overflow:
    return checked(I, Intrinsic::usub_with_overflow);
  case OP_wasm_smul_overflow:
    return checked(I, Intrinsic::smul_with_overflow);
  case OP_wasm_umul_overflow:
    return checked(I, Intrinsic::umul_with_overflow);
  case OP_evm_u256_mul: {
    auto *L = limbs(I, 0, 4);
    auto *R = limbs(I, 4, 4);
    return word(Wide[&I] = B.CreateMul(L, R));
  }
  default:
    break;
  }

  auto *L = arg(0);
  switch (Op) {
  case OP_not:
    return B.CreateNot(L);
  case OP_clz:
  case OP_ctz:
    return B.CreateIntrinsic(Op == OP_clz ? Intrinsic::ctlz : Intrinsic::cttz,
                             {T}, {L, B.getFalse()});
  case OP_popcnt:
    return B.CreateUnaryIntrinsic(Intrinsic::ctpop, L);
  case OP_bswap:
    return B.CreateUnaryIntrinsic(Intrinsic::bswap, L);
  case OP_fpneg:
    return B.CreateFNeg(L);
  case OP_fpabs:
    return B.CreateUnaryIntrinsic(Intrinsic::fabs, L);
  case OP_fpsqrt:
    return B.CreateUnaryIntrinsic(Intrinsic::sqrt, L);
  case OP_fpround_ceil:
    return B.CreateUnaryIntrinsic(Intrinsic::ceil, L);
  case OP_fpround_floor:
    return B.CreateUnaryIntrinsic(Intrinsic::floor, L);
  case OP_fpround_trunc:
    return B.CreateUnaryIntrinsic(Intrinsic::trunc, L);
  case OP_fpround_nearest:
    return B.CreateUnaryIntrinsic(Intrinsic::roundeven, L);
  case OP_inttoptr:
  case OP_ptrtoint:
  case OP_uext:
  case OP_trunc:
    return B.CreateZExtOrTrunc(L, T);
  case OP_sext:
    return B.CreateSExt(L, T);
  case OP_fptrunc:
    return B.CreateFPTrunc(L, T);
  case OP_fpext:
    return B.CreateFPExt(L, T);
  case OP_sitofp:
    return B.CreateSIToFP(L, T);
  case OP_uitofp:
    return B.CreateUIToFP(L, T);
  case OP_bitcast:
    return B.CreateBitCast(L, T);
  case OP_wasm_trunc_sat_s:
  case OP_wasm_trunc_sat_u:
    return B.CreateIntrinsic(Op == OP_wasm_trunc_sat_s ? Intrinsic::fptosi_sat
                                                       : Intrinsic::fptoui_sat,
                             {T, L->getType()}, {L});
  case OP_wasm_fptosi:
  case OP_wasm_fptoui:
    return convertFP(L, T, Op == OP_wasm_fptosi);
  case OP_evm_umul128_hi:
    return word(B.CreateLShr(Wide.lookup(I.getOperand(0)), 64));
  case OP_evm_u256_mul_result:
    return word(B.CreateLShr(
        Wide.lookup(I.getOperand(0)),
        64 * llvm::cast<EvmU256MulResultInstruction>(I).getResultIdx()));
  case OP_evm_urem128_by64:
    return Wide.lookup(I.getOperand(0));
  default:
    break;
  }

  auto *R = arg(1);
  switch (Op) {
  case OP_evm_umul128_lo:
    return word(Wide[&I] = B.CreateMul(B.CreateZExt(L, B.getInt128Ty()),
                                       B.CreateZExt(R, B.getInt128Ty())));
  case OP_evm_udiv128_by64: {
    auto *N = B.CreateOr(B.CreateShl(B.CreateZExt(L, B.getInt128Ty()), 64),
                         B.CreateZExt(R, B.getInt128Ty()));
    auto *D = B.CreateZExt(arg(2), B.getInt128Ty());
    Wide[&I] = word(B.CreateURem(N, D));
    return word(B.CreateUDiv(N, D));
  }
  case OP_cmp: {
    unsigned P = llvm::cast<CmpInstruction>(I).getPredicate();
    if (P >= CmpInstruction::ICMP_EQ)
      P += llvm::CmpInst::ICMP_EQ - CmpInstruction::ICMP_EQ;
    return B.CreateZExt(B.CreateCmp(llvm::CmpInst::Predicate(P), L, R), T);
  }
  case OP_select:
    return B.CreateSelect(truth(L), R, arg(2));
  case OP_add:
  case OP_sub:
  case OP_adc:
  case OP_sbb: {
    bool Add = Op == OP_add || Op == OP_adc;
    if (T->isFloatingPointTy())
      return Add ? B.CreateFAdd(L, R) : B.CreateFSub(L, R);
    // dMIR ADC/SBB have a zero placeholder; the preceding limb produces CF.
    auto *Result = Add ? B.CreateAdd(L, R) : B.CreateSub(L, R);
    auto *Flag = Add ? B.CreateICmpULT(Result, L) : B.CreateICmpULT(L, R);
    if (Op == OP_adc || Op == OP_sbb) {
      if (!Carry)
        throw getError(ErrorCode::MIRVerifyingFailed);
      auto *In = B.CreateZExt(Carry, T);
      auto *Next = Add ? B.CreateAdd(Result, In) : B.CreateSub(Result, In);
      Flag = B.CreateOr(Flag, Add ? B.CreateICmpULT(Next, Result)
                                  : B.CreateICmpULT(Result, In));
      Result = Next;
    }
    Carry = Flag;
    return Result;
  }
  case OP_mul:
    return T->isFloatingPointTy() ? B.CreateFMul(L, R) : B.CreateMul(L, R);
  case OP_sdiv:
    return B.CreateSDiv(L, R);
  case OP_udiv:
    return B.CreateUDiv(L, R);
  case OP_srem:
    // Wasm defines INT_MIN % -1 as zero; LLVM would produce poison.
    R = B.CreateSelect(B.CreateICmpEQ(R, llvm::ConstantInt::getSigned(T, -1)),
                       llvm::ConstantInt::get(T, 1), R);
    return B.CreateSRem(L, R);
  case OP_urem:
    return B.CreateURem(L, R);
  case OP_and:
    return B.CreateAnd(L, R);
  case OP_or:
    return B.CreateOr(L, R);
  case OP_xor:
    return B.CreateXor(L, R);
  case OP_shl:
  case OP_sshr:
  case OP_ushr:
    R = B.CreateAnd(B.CreateZExtOrTrunc(R, T), T->getIntegerBitWidth() - 1);
    if (Op == OP_shl)
      return B.CreateShl(L, R);
    return Op == OP_sshr ? B.CreateAShr(L, R) : B.CreateLShr(L, R);
  case OP_rotl:
  case OP_rotr:
    return B.CreateIntrinsic(Op == OP_rotl ? Intrinsic::fshl : Intrinsic::fshr,
                             {T}, {L, L, B.CreateZExtOrTrunc(R, T)});
  case OP_fpdiv:
    return B.CreateFDiv(L, R);
  case OP_fpmin:
  case OP_fpmax: {
    // Propagate NaNs and choose -0 for min, +0 for max on equal operands.
    bool Min = Op == OP_fpmin;
    auto *Bits = B.getIntNTy(T->getPrimitiveSizeInBits());
    auto *X = B.CreateBitCast(L, Bits);
    auto *Y = B.CreateBitCast(R, Bits);
    auto *Equal =
        B.CreateBitCast(Min ? B.CreateOr(X, Y) : B.CreateAnd(X, Y), T);
    auto *Ordered = B.CreateSelect(
        Min ? B.CreateFCmpOLT(L, R) : B.CreateFCmpOGT(L, R), L, R);
    return B.CreateSelect(
        B.CreateFCmpUNO(L, R), B.CreateFAdd(L, R),
        B.CreateSelect(B.CreateFCmpOEQ(L, R), Equal, Ordered));
  }
  case OP_fpcopysign:
    return B.CreateBinaryIntrinsic(Intrinsic::copysign, L, R);
  default:
    throw getError(ErrorCode::NoMatchedInstruction);
  }
}

void Lowering::run() {
  F->addFnAttr("disable-tail-calls", "true");
  B.SetInsertPoint(block());
  for (unsigned I = 0; I < M.getNumVariables(); ++I) {
    auto *Slot = B.CreateAlloca(ty(M.getVariableType(I)));
    Locals.push_back(Slot);
    if (I < M.getNumParams())
      B.CreateStore(F->getArg(I), Slot);
  }
  for (auto *BB : M)
    Blocks[BB] = block();
  B.CreateBr(Blocks.lookup(M.getEntryBasicBlock()));
  llvm::DenseMap<const MBasicBlock *, BasicBlock *> Exits;
  for (auto *BB : M) {
    B.SetInsertPoint(Blocks.lookup(BB));
    Carry = nullptr;
    for (auto *I : *BB) {
      if (I->getOpcode() == OP_phi)
        Values[I] = B.CreatePHI(ty(I->getType()), I->getNumOperands());
      else
        value(I);
    }
    Exits[BB] = B.GetInsertBlock();
    if (!B.GetInsertBlock()->getTerminator())
      B.CreateUnreachable();
  }
  for (auto *BB : M) {
    for (auto *I : BB->phis()) {
      auto *P = llvm::cast<PhiInstruction>(I);
      auto *Node = llvm::cast<llvm::PHINode>(Values.lookup(I));
      for (unsigned N = 0; N < P->getNumIncoming(); ++N) {
        auto *From = Exits.lookup(P->getIncomingBlock(N));
        B.SetInsertPoint(From->getTerminator());
        Node->addIncoming(value(P->getIncomingValue(N)), From);
      }
    }
  }
  llvm::DominatorTree DT(*F);
  llvm::PromoteMemToReg(Locals, DT);
}
} // namespace

llvm::Function *declare(llvm::Module &IR, MFunctionType *Signature,
                        unsigned Index) {
  llvm::SmallVector<Type *> Args;
  for (auto *T : Signature->getParamTypes())
    Args.push_back(type(IR.getContext(), T));
  auto *FT = llvm::FunctionType::get(
      type(IR.getContext(), Signature->getReturnType()), Args, false);
  auto *F = llvm::Function::Create(FT, llvm::Function::ExternalLinkage,
                                   name(Index), IR);

  return F;
}

void lower(llvm::Module &IR, MFunction &Func, const Entries &Stubs) {
  Lowering(IR, Func, Stubs).run();
}
} // namespace COMPILER::native
