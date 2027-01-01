// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "compiler/cgir/cg_basic_block.h"
#include "compiler/cgir/cg_function.h"
#include "compiler/cgir/pass/cg_dominators.h"
#include "compiler/cgir/pass/cg_loop_info.h"
#include "compiler/context.h"
#include "compiler/mir/basic_block.h"
#include "compiler/mir/constants.h"
#include "compiler/mir/function.h"
#include "compiler/mir/instructions.h"
#include "compiler/mir/pass/peephole.h"
#include "compiler/mir/pointer.h"
#include "compiler/mir/variable.h"
#include "compiler/target/x86/scalar_avx_policy.h"
#include "compiler/target/x86/walk_proof_policy.h"
#include "compiler/target/x86/x86_cg_loop_opt.h"
#include "compiler/target/x86/x86_cg_peephole.h"
#include "compiler/target/x86/x86_mc_lowering.h"
#include "compiler/target/x86/x86lowering.h"

#include "llvm/ADT/APFloat.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringMap.h"
#include "llvm/CodeGen/TargetOpcodes.h"
#include "llvm/Support/Endian.h"
#include "llvm/Support/Host.h"
#include "llvm/Support/raw_ostream.h"

#include <algorithm>
#include <cstring>
#include <gtest/gtest.h>
#include <string>
#include <utility>
#include <vector>

using namespace COMPILER;
using namespace llvm;

namespace {

void finishLitmus(MFunction &F) {
#ifdef NDEBUG
  F.detachFromPool();
#else
  (void)F;
#endif
}

std::string dumpCg(const CgFunction &MF) {
  std::string S;
  llvm::raw_string_ostream OS(S);
  MF.print(OS);
  return OS.str();
}

struct Jcc {
  unsigned CC;
  unsigned Target;
};

std::vector<Jcc> collectJcc(const CgFunction &MF) {
  std::vector<Jcc> Out;
  for (CgBasicBlock *BB : MF) {
    for (auto &MI : *BB) {
      if (MI.getOpcode() == X86::JCC_1) {
        Out.push_back({static_cast<unsigned>(MI.getOperand(1).getImm()),
                       MI.getOperand(0).getMBB()->getNumber()});
      }
    }
  }
  return Out;
}

unsigned countOpcode(const CgFunction &MF, unsigned Opc) {
  unsigned N = 0;
  for (CgBasicBlock *BB : MF) {
    for (auto &MI : *BB) {
      if (MI.getOpcode() == Opc) {
        ++N;
      }
    }
  }
  return N;
}

MInstruction *makeInt(MFunction &F, MBasicBlock &BB, MType *Ty, uint64_t V) {
  return F.createInstruction<COMPILER::ConstantInstruction>(
      false, BB, Ty, *MConstantInt::get(F.getContext(), *Ty, V));
}

MInstruction *makeFP(MFunction &F, MBasicBlock &BB, MType *Ty,
                     const APFloat &V) {
  return F.createInstruction<COMPILER::ConstantInstruction>(
      false, BB, Ty, *MConstantFloat::get(F.getContext(), *Ty, V));
}

void retImm(MFunction &F, MBasicBlock &BB, MType *Ty, uint64_t V) {
  F.createInstruction<COMPILER::ReturnInstruction>(true, BB, Ty,
                                                   makeInt(F, BB, Ty, V));
}

// Short diamond: result starts at 3, true arm stores 7, rejoin/false returns
// it. True's terminator targets False, which is what
// isShortDiamondTrueFallthrough requires (not a two-arm if-else).
void buildFpShortDiamond37(MFunction &F, CompileContext &Ctx, MType *I32,
                           CmpInstruction::Predicate Pred, MInstruction *LHS,
                           MInstruction *RHS, MBasicBlock *Entry,
                           MBasicBlock *TrueBB, MBasicBlock *FalseBB) {
  COMPILER::Variable *Res = F.createVariable(I32);
  F.createInstruction<COMPILER::DassignInstruction>(true, *Entry, &Ctx.VoidType,
                                                    makeInt(F, *Entry, I32, 3),
                                                    Res->getVarIdx());
  auto *Cmp = F.createInstruction<COMPILER::CmpInstruction>(false, *Entry, Pred,
                                                            I32, LHS, RHS);
  F.createInstruction<COMPILER::BrIfInstruction>(true, *Entry, Ctx, Cmp, TrueBB,
                                                 FalseBB);
  Entry->addSuccessor(TrueBB);
  Entry->addSuccessor(FalseBB);
  F.createInstruction<COMPILER::DassignInstruction>(
      true, *TrueBB, &Ctx.VoidType, makeInt(F, *TrueBB, I32, 7),
      Res->getVarIdx());
  F.createInstruction<COMPILER::BrInstruction>(true, *TrueBB, Ctx, FalseBB);
  TrueBB->addSuccessor(FalseBB);
  auto *Ret = F.createInstruction<COMPILER::DreadInstruction>(
      false, *FalseBB, I32, Res->getVarIdx());
  F.createInstruction<COMPILER::ReturnInstruction>(true, *FalseBB, I32, Ret);
}

// br_if cmp, Taken  (no false block). After lowering the JCC target is the
// Taken CgBB, typically numbered 2 because startNewBlockAfterBranch inserts
// a fallthrough block as 1.
void lowerDirectBrIf(MFunction &F, MType *RetTy, CmpInstruction::Predicate Pred,
                     MInstruction *LHS, MInstruction *RHS, MBasicBlock *Entry,
                     MBasicBlock *Taken) {
  auto *Cmp = F.createInstruction<COMPILER::CmpInstruction>(false, *Entry, Pred,
                                                            RetTy, LHS, RHS);
  F.createInstruction<COMPILER::BrIfInstruction>(true, *Entry, F.getContext(),
                                                 Cmp, Taken);
  Entry->addSuccessor(Taken);
  retImm(F, *Entry, RetTy, 1);
  retImm(F, *Taken, RetTy, 0);
}

void expectOneJcc(const CgFunction &MF, unsigned CC, unsigned Target,
                  const std::string &Dump) {
  const auto Jccs = collectJcc(MF);
  ASSERT_EQ(Jccs.size(), 1u) << Dump;
  EXPECT_EQ(Jccs[0].CC, CC) << Dump;
  EXPECT_EQ(Jccs[0].Target, Target) << Dump;
}

bool findUcomi(const CgFunction &MF, unsigned &Opc, CgRegister &Op0,
               CgRegister &Op1, const std::string &Dump) {
  for (CgBasicBlock *BB : MF) {
    for (auto &MI : *BB) {
      if (MI.getOpcode() == X86::UCOMISDrr ||
          MI.getOpcode() == X86::UCOMISSrr) {
        Opc = MI.getOpcode();
        Op0 = MI.getOperand(0).getReg();
        Op1 = MI.getOperand(1).getReg();
        return true;
      }
    }
  }
  ADD_FAILURE() << "no UCOMI\n" << Dump;
  return false;
}

CgRegister copyDestFromPhys(const CgFunction &MF, unsigned Phys) {
  for (CgBasicBlock *BB : MF) {
    for (auto &MI : *BB) {
      if (!MI.isCopy() || MI.getNumOperands() < 2) {
        continue;
      }
      const CgOperand &Dst = MI.getOperand(0);
      const CgOperand &Src = MI.getOperand(1);
      if (Dst.isReg() && Src.isReg() && Src.getReg() == Phys) {
        return Dst.getReg();
      }
    }
  }
  return CgRegister();
}

void addCopyUse(CgFunction &MF, CgBasicBlock &BB, CgRegister Src,
                const TargetRegisterClass *RC) {
  CgRegister Dst = MF.getRegInfo().createVirtualRegister(RC);
  MF.createCgInstruction(BB, MF.getTargetInstrInfo().get(TargetOpcode::COPY),
                         Src, Dst);
}

} // namespace

TEST(X86CgLowering, SmallStateSwitchRequiresDistinctTransitionsAndAlias) {
  auto Check = [](unsigned Size, bool Alias, bool Distinct, bool ExpectChain) {
    CompileContext Ctx;
    Ctx.initialize();
    MType *I32 = &CompileContext::I32Type;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32}));
    MBasicBlock *Entry = F.createBasicBlock();
    MBasicBlock *A = F.createBasicBlock();
    MBasicBlock *B = F.createBasicBlock();
    MBasicBlock *Exit = F.createBasicBlock();
    for (auto *BB : {Entry, A, B, Exit})
      F.appendBlock(BB);

    auto *Selector =
        F.createInstruction<COMPILER::DreadInstruction>(false, *Entry, I32, 0);
    SmallVector<MBasicBlock *, 9> Cases(Size, A);
    Cases[1] = Alias ? Exit : A;
    Cases.back() = B;
    F.createInstruction<COMPILER::SwitchInstruction>(
        true, *Entry, Ctx, Selector, Exit, ArrayRef<MBasicBlock *>(Cases));
    for (auto *BB : {A, B, Exit})
      Entry->addSuccessor(BB);
    for (auto *BB : {A, B}) {
      F.createInstruction<COMPILER::DassignInstruction>(
          true, *BB, &Ctx.VoidType, makeInt(F, *BB, I32, Distinct && BB == B),
          0);
      F.createInstruction<COMPILER::BrInstruction>(true, *BB, Ctx, Exit);
      BB->addSuccessor(Exit);
    }
    auto *Result =
        F.createInstruction<COMPILER::DreadInstruction>(false, *Exit, I32, 0);
    F.createInstruction<COMPILER::ReturnInstruction>(true, *Exit, I32, Result);

    CgFunction MF(Ctx, F);
    X86CgLowering Lowering(MF);
    EXPECT_EQ(MF.getJumpTables().empty(), ExpectChain) << dumpCg(MF);
    if (ExpectChain) {
      EXPECT_EQ(countOpcode(MF, X86::CMP32ri8), Size - 1) << dumpCg(MF);
    }
    finishLitmus(F);
  };
  Check(5, true, false, true);
  Check(6, true, true, true);
  Check(8, true, true, true);
  Check(8, true, false, false);
  Check(8, false, true, false);
  Check(9, true, true, false);
}

TEST(X86CgLowering, BrIfCmpEmitsDirectJccWithoutSetcc) {
  CompileContext Ctx;
  Ctx.initialize();
  MType *I32 = &CompileContext::I32Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32}));
  MBasicBlock *Entry = F.createBasicBlock();
  MBasicBlock *Taken = F.createBasicBlock();
  F.appendBlock(Entry);
  F.appendBlock(Taken);

  auto *Param =
      F.createInstruction<COMPILER::DreadInstruction>(false, *Entry, I32, 0);
  lowerDirectBrIf(F, I32, CmpInstruction::ICMP_SLT, Param,
                  makeInt(F, *Entry, I32, 10), Entry, Taken);

  CgFunction MF(Ctx, F);
  X86CgLowering Lowering(MF);

  // Snapshot before peephole: the old path emitted SETCC+TEST+JCC, which the
  // peep can also collapse. Direct cmp+jcc must already be present here.
  const std::string Dump = dumpCg(MF);
  EXPECT_EQ(countOpcode(MF, X86::SETCCr), 0u) << Dump;
  EXPECT_EQ(countOpcode(MF, X86::TEST32rr), 0u) << Dump;
  expectOneJcc(MF, X86::COND_L, /*Taken after fallthrough*/ 2, Dump);
  finishLitmus(F);
}

TEST(X86CgLowering, DirectJccSignedUnsignedI32I64Boundaries) {
  struct Case {
    bool I64;
    CmpInstruction::Predicate Pred;
    uint64_t RHS;
    unsigned CC;
  };
  const Case Cases[] = {
      {false, CmpInstruction::ICMP_SLT, 0, X86::COND_L},
      {false, CmpInstruction::ICMP_SLT, 0x80000000ull, X86::COND_L},
      {false, CmpInstruction::ICMP_ULT, 0x80000000ull, X86::COND_B},
      {false, CmpInstruction::ICMP_SGT, static_cast<uint64_t>(-1), X86::COND_G},
      {false, CmpInstruction::ICMP_UGT, static_cast<uint64_t>(-1), X86::COND_A},
      {true, CmpInstruction::ICMP_SLT, 0, X86::COND_L},
      {true, CmpInstruction::ICMP_SLT, 0x8000000000000000ull, X86::COND_L},
      {true, CmpInstruction::ICMP_ULT, 0x8000000000000000ull, X86::COND_B},
      {true, CmpInstruction::ICMP_SGE, static_cast<uint64_t>(-1), X86::COND_GE},
      {true, CmpInstruction::ICMP_UGE, static_cast<uint64_t>(-1), X86::COND_AE},
  };
  for (const Case &C : Cases) {
    CompileContext Ctx;
    Ctx.initialize();
    MType *RetTy = &CompileContext::I32Type;
    MType *CmpTy = C.I64 ? &CompileContext::I64Type : &CompileContext::I32Type;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *RetTy, {CmpTy}));
    MBasicBlock *Entry = F.createBasicBlock();
    MBasicBlock *Taken = F.createBasicBlock();
    F.appendBlock(Entry);
    F.appendBlock(Taken);

    auto *Param = F.createInstruction<COMPILER::DreadInstruction>(false, *Entry,
                                                                  CmpTy, 0);
    lowerDirectBrIf(F, RetTy, C.Pred, Param, makeInt(F, *Entry, CmpTy, C.RHS),
                    Entry, Taken);

    CgFunction MF(Ctx, F);
    X86CgLowering Lowering(MF);
    const std::string Dump = dumpCg(MF);
    EXPECT_EQ(countOpcode(MF, X86::SETCCr), 0u) << Dump;
    expectOneJcc(MF, C.CC, 2, Dump);
    finishLitmus(F);
  }
}

TEST(X86CgLowering, BrIfOfCachedCmpUsesSetcc) {
  // dassign of the same CmpInstruction runs first and fills _expr_reg_map;
  // the later br_if must take the boolean TEST+JCC path.
  CompileContext Ctx;
  Ctx.initialize();
  MType *I32 = &CompileContext::I32Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32}));
  MBasicBlock *Entry = F.createBasicBlock();
  MBasicBlock *Taken = F.createBasicBlock();
  F.appendBlock(Entry);
  F.appendBlock(Taken);

  COMPILER::Variable *Var = F.createVariable(I32);
  auto *Param =
      F.createInstruction<COMPILER::DreadInstruction>(false, *Entry, I32, 0);
  auto *Cmp = F.createInstruction<COMPILER::CmpInstruction>(
      false, *Entry, CmpInstruction::ICMP_SLT, I32, Param,
      makeInt(F, *Entry, I32, 10));
  F.createInstruction<COMPILER::DassignInstruction>(true, *Entry, &Ctx.VoidType,
                                                    Cmp, Var->getVarIdx());
  F.createInstruction<COMPILER::BrIfInstruction>(true, *Entry, Ctx, Cmp, Taken);
  Entry->addSuccessor(Taken);
  retImm(F, *Entry, I32, 1);
  retImm(F, *Taken, I32, 0);

  CgFunction MF(Ctx, F);
  X86CgLowering Lowering(MF);

  const std::string Dump = dumpCg(MF);
  EXPECT_GE(countOpcode(MF, X86::SETCCr), 1u) << Dump;
  EXPECT_GE(countOpcode(MF, X86::TEST32rr) + countOpcode(MF, X86::TEST8rr), 1u)
      << Dump;
  expectOneJcc(MF, X86::COND_NE, 2, Dump);
  finishLitmus(F);
}

TEST(X86CgLowering, BrIfOfCmpValueStillUsesSetcc) {
  CompileContext Ctx;
  Ctx.initialize();
  MType *I32 = &CompileContext::I32Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32}));
  MBasicBlock *Entry = F.createBasicBlock();
  MBasicBlock *Taken = F.createBasicBlock();
  F.appendBlock(Entry);
  F.appendBlock(Taken);

  COMPILER::Variable *Var = F.createVariable(I32);
  auto *Param =
      F.createInstruction<COMPILER::DreadInstruction>(false, *Entry, I32, 0);
  auto *Cmp = F.createInstruction<COMPILER::CmpInstruction>(
      false, *Entry, CmpInstruction::ICMP_SLT, I32, Param,
      makeInt(F, *Entry, I32, 10));
  F.createInstruction<COMPILER::DassignInstruction>(true, *Entry, &Ctx.VoidType,
                                                    Cmp, Var->getVarIdx());
  auto *Cond = F.createInstruction<COMPILER::DreadInstruction>(
      false, *Entry, I32, Var->getVarIdx());
  F.createInstruction<COMPILER::BrIfInstruction>(true, *Entry, Ctx, Cond,
                                                 Taken);
  Entry->addSuccessor(Taken);
  retImm(F, *Entry, I32, 1);
  retImm(F, *Taken, I32, 0);

  CgFunction MF(Ctx, F);
  X86CgLowering Lowering(MF);

  const std::string Dump = dumpCg(MF);
  EXPECT_GE(countOpcode(MF, X86::SETCCr), 1u) << Dump;
  finishLitmus(F);
}

TEST(X86CgLowering, MaskedLocalDiamondOnlyFoldsForWasmLoops) {
  for (bool Enable : {false, true}) {
    CompileContext Ctx;
    Ctx.initialize();
    MType *I32 = &CompileContext::I32Type;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32}));
    auto *Entry = F.createBasicBlock();
    auto *T = F.createBasicBlock();
    auto *B = F.createBasicBlock();
    auto *Join = F.createBasicBlock();
    for (auto *BB : {Entry, T, B, Join})
      F.appendBlock(BB);
    auto *X = F.createInstruction<DreadInstruction>(false, *Entry, I32, 0);
    auto *Mask = F.createInstruction<BinaryInstruction>(
        false, *Entry, OP_and, I32, X, makeInt(F, *Entry, I32, 4));
    F.createInstruction<BrIfInstruction>(true, *Entry, Ctx, Mask, T, B);
    auto *Result = F.createVariable(I32);
    for (auto *Arm : {T, B}) {
      Entry->addSuccessor(Arm);
      F.createInstruction<DassignInstruction>(
          true, *Arm, &Ctx.VoidType, makeInt(F, *Arm, I32, Arm == T ? 7 : 3),
          Result->getVarIdx());
      F.createInstruction<COMPILER::BrInstruction>(true, *Arm, Ctx, Join);
      Arm->addSuccessor(Join);
    }
    auto *Value = F.createInstruction<DreadInstruction>(false, *Join, I32,
                                                        Result->getVarIdx());
    F.createInstruction<COMPILER::ReturnInstruction>(true, *Join, I32, Value);
    CgFunction MF(Ctx, F);
    X86CgLowering Lowering(MF, false, Enable);
    EXPECT_EQ(countOpcode(MF, X86::CMOV32rr), Enable ? 1u : 0u) << dumpCg(MF);
    EXPECT_EQ(countOpcode(MF, X86::JCC_1), Enable ? 0u : 1u) << dumpCg(MF);
    EXPECT_EQ(F.getNumBasicBlocks(), 4u);
    finishLitmus(F);
  }
}

TEST(X86CgLowering, ShortDiamondInvertsCCToFalseEdge) {
  CompileContext Ctx;
  Ctx.initialize();
  MType *I32 = &CompileContext::I32Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32}));
  MBasicBlock *Entry = F.createBasicBlock();
  MBasicBlock *TrueBB = F.createBasicBlock();
  MBasicBlock *FalseBB = F.createBasicBlock();
  F.appendBlock(Entry);
  F.appendBlock(TrueBB);
  F.appendBlock(FalseBB);

  auto *Param =
      F.createInstruction<COMPILER::DreadInstruction>(false, *Entry, I32, 0);
  auto *Cmp = F.createInstruction<COMPILER::CmpInstruction>(
      false, *Entry, CmpInstruction::ICMP_SLT, I32, Param,
      makeInt(F, *Entry, I32, 0));
  F.createInstruction<COMPILER::BrIfInstruction>(true, *Entry, Ctx, Cmp, TrueBB,
                                                 FalseBB);
  Entry->addSuccessor(TrueBB);
  Entry->addSuccessor(FalseBB);
  F.createInstruction<COMPILER::BrInstruction>(true, *TrueBB, Ctx, FalseBB);
  TrueBB->addSuccessor(FalseBB);
  retImm(F, *FalseBB, I32, 0);

  CgFunction MF(Ctx, F);
  X86CgLowering Lowering(MF);
  const std::string Dump = dumpCg(MF);
  EXPECT_EQ(countOpcode(MF, X86::SETCCr), 0u) << Dump;
  expectOneJcc(MF, X86::COND_GE, /*FalseBB*/ 2, Dump);
  finishLitmus(F);
}

TEST(X86CgLowering, FpDirectJccNanInfSignedZero) {
  struct Case {
    CmpInstruction::Predicate Pred;
    APFloat RHS;
    unsigned CC;
  };
  const fltSemantics &Dbl = APFloat::IEEEdouble();
  const fltSemantics &Flt = APFloat::IEEEsingle();
  const Case Cases[] = {
      {CmpInstruction::FCMP_OGT, APFloat::getNaN(Dbl), X86::COND_A},
      {CmpInstruction::FCMP_OLT, APFloat::getNaN(Dbl), X86::COND_A},
      {CmpInstruction::FCMP_OGE, APFloat::getNaN(Dbl), X86::COND_AE},
      {CmpInstruction::FCMP_OLE, APFloat::getNaN(Dbl), X86::COND_AE},
      {CmpInstruction::FCMP_OGT, APFloat::getInf(Dbl), X86::COND_A},
      {CmpInstruction::FCMP_OGT, APFloat::getInf(Dbl, true), X86::COND_A},
      {CmpInstruction::FCMP_OGT, APFloat::getZero(Dbl, true), X86::COND_A},
      {CmpInstruction::FCMP_UNO, APFloat::getNaN(Dbl), X86::COND_P},
      {CmpInstruction::FCMP_ORD, APFloat::getZero(Dbl), X86::COND_NP},
  };
  for (int Width = 0; Width < 2; ++Width) {
    MType *FPTy = Width ? &CompileContext::F32Type : &CompileContext::F64Type;
    const fltSemantics &Sem = Width ? Flt : Dbl;
    for (const Case &C : Cases) {
      CompileContext Ctx;
      Ctx.initialize();
      MType *I32 = &CompileContext::I32Type;
      MFunction F(Ctx, 0);
      F.setFunctionType(MFunctionType::create(Ctx, *I32, {FPTy}));
      MBasicBlock *Entry = F.createBasicBlock();
      MBasicBlock *Taken = F.createBasicBlock();
      F.appendBlock(Entry);
      F.appendBlock(Taken);

      APFloat RHS = C.RHS;
      if (&C.RHS.getSemantics() != &Sem) {
        bool Unused = false;
        RHS.convert(Sem, APFloat::rmNearestTiesToEven, &Unused);
      }
      auto *Param = F.createInstruction<COMPILER::DreadInstruction>(
          false, *Entry, FPTy, 0);
      lowerDirectBrIf(F, I32, C.Pred, Param, makeFP(F, *Entry, FPTy, RHS),
                      Entry, Taken);

      CgFunction MF(Ctx, F);
      X86CgLowering Lowering(MF);
      const std::string Dump = dumpCg(MF);
      EXPECT_EQ(countOpcode(MF, X86::SETCCr), 0u) << Dump;
      expectOneJcc(MF, C.CC, 2, Dump);
      unsigned UcomiOpc = 0;
      CgRegister U0, U1, ParamV = copyDestFromPhys(MF, X86::XMM0);
      ASSERT_TRUE(findUcomi(MF, UcomiOpc, U0, U1, Dump));
      EXPECT_EQ(UcomiOpc, Width ? X86::UCOMISSrr : X86::UCOMISDrr) << Dump;
      ASSERT_TRUE(ParamV.isVirtual()) << Dump;
      // OLT/OLE swap UCOMI operands so COND_A/AE still means "param ? const".
      const bool Swapped = C.Pred == CmpInstruction::FCMP_OLT ||
                           C.Pred == CmpInstruction::FCMP_OLE;
      if (Swapped) {
        EXPECT_EQ(U1, ParamV) << Dump;
        EXPECT_NE(U0, ParamV) << Dump;
      } else {
        EXPECT_EQ(U0, ParamV) << Dump;
        EXPECT_NE(U1, ParamV) << Dump;
      }
      finishLitmus(F);
    }
  }
}

TEST(X86CgLowering, FpDirectJccSwapsOltOleOperands) {
  struct Case {
    CmpInstruction::Predicate Pred;
    unsigned CC;
    bool Swap;
  };
  const Case Cases[] = {
      {CmpInstruction::FCMP_OLT, X86::COND_A, true},
      {CmpInstruction::FCMP_OLE, X86::COND_AE, true},
      {CmpInstruction::FCMP_OGT, X86::COND_A, false},
      {CmpInstruction::FCMP_OGE, X86::COND_AE, false},
  };
  for (int Width = 0; Width < 2; ++Width) {
    MType *FPTy = Width ? &CompileContext::F32Type : &CompileContext::F64Type;
    for (const Case &C : Cases) {
      CompileContext Ctx;
      Ctx.initialize();
      MType *I32 = &CompileContext::I32Type;
      MFunction F(Ctx, 0);
      F.setFunctionType(MFunctionType::create(Ctx, *I32, {FPTy, FPTy}));
      MBasicBlock *Entry = F.createBasicBlock();
      MBasicBlock *Taken = F.createBasicBlock();
      F.appendBlock(Entry);
      F.appendBlock(Taken);

      auto *P0 = F.createInstruction<COMPILER::DreadInstruction>(false, *Entry,
                                                                 FPTy, 0);
      auto *P1 = F.createInstruction<COMPILER::DreadInstruction>(false, *Entry,
                                                                 FPTy, 1);
      lowerDirectBrIf(F, I32, C.Pred, P0, P1, Entry, Taken);

      CgFunction MF(Ctx, F);
      X86CgLowering Lowering(MF);
      const std::string Dump = dumpCg(MF);
      EXPECT_EQ(countOpcode(MF, X86::SETCCr), 0u) << Dump;
      expectOneJcc(MF, C.CC, 2, Dump);
      unsigned UcomiOpc = 0;
      CgRegister U0, U1;
      ASSERT_TRUE(findUcomi(MF, UcomiOpc, U0, U1, Dump));
      EXPECT_EQ(UcomiOpc, Width ? X86::UCOMISSrr : X86::UCOMISDrr) << Dump;
      CgRegister V0 = copyDestFromPhys(MF, X86::XMM0);
      CgRegister V1 = copyDestFromPhys(MF, X86::XMM1);
      ASSERT_TRUE(V0.isVirtual() && V1.isVirtual()) << Dump;
      if (C.Swap) {
        EXPECT_EQ(U0, V1) << Dump;
        EXPECT_EQ(U1, V0) << Dump;
      } else {
        EXPECT_EQ(U0, V0) << Dump;
        EXPECT_EQ(U1, V1) << Dump;
      }
      finishLitmus(F);
    }
  }
}

TEST(X86CgLowering, FpDirectJccNanOnEitherOperand) {
  struct Case {
    bool NanLHS;
    CmpInstruction::Predicate Pred;
    bool ExpectParamAsOp0;
  };
  const Case Cases[] = {
      {false, CmpInstruction::FCMP_OGT, true},  // param, nan
      {true, CmpInstruction::FCMP_OGT, false},  // nan, param
      {false, CmpInstruction::FCMP_OLT, false}, // swap: nan, param
      {true, CmpInstruction::FCMP_OLT, true},   // swap: param, nan
  };
  for (const Case &C : Cases) {
    CompileContext Ctx;
    Ctx.initialize();
    MType *I32 = &CompileContext::I32Type;
    MType *F64 = &CompileContext::F64Type;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *I32, {F64}));
    MBasicBlock *Entry = F.createBasicBlock();
    MBasicBlock *Taken = F.createBasicBlock();
    F.appendBlock(Entry);
    F.appendBlock(Taken);

    auto *Param =
        F.createInstruction<COMPILER::DreadInstruction>(false, *Entry, F64, 0);
    auto *Nan = makeFP(F, *Entry, F64, APFloat::getNaN(APFloat::IEEEdouble()));
    if (C.NanLHS) {
      lowerDirectBrIf(F, I32, C.Pred, Nan, Param, Entry, Taken);
    } else {
      lowerDirectBrIf(F, I32, C.Pred, Param, Nan, Entry, Taken);
    }

    CgFunction MF(Ctx, F);
    X86CgLowering Lowering(MF);
    const std::string Dump = dumpCg(MF);
    EXPECT_EQ(countOpcode(MF, X86::SETCCr), 0u) << Dump;
    expectOneJcc(MF, X86::COND_A, 2, Dump);
    unsigned UcomiOpc = 0;
    CgRegister U0, U1, ParamV = copyDestFromPhys(MF, X86::XMM0);
    ASSERT_TRUE(findUcomi(MF, UcomiOpc, U0, U1, Dump));
    ASSERT_TRUE(ParamV.isVirtual()) << Dump;
    if (C.ExpectParamAsOp0) {
      EXPECT_EQ(U0, ParamV) << Dump;
      EXPECT_NE(U1, ParamV) << Dump;
    } else {
      EXPECT_NE(U0, ParamV) << Dump;
      EXPECT_EQ(U1, ParamV) << Dump;
    }
    finishLitmus(F);
  }
}

TEST(X86CgLowering, FpShortDiamondInvertsFalseEdge) {
  CompileContext Ctx;
  Ctx.initialize();
  MType *I32 = &CompileContext::I32Type;
  MType *F64 = &CompileContext::F64Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *I32, {F64}));
  MBasicBlock *Entry = F.createBasicBlock();
  MBasicBlock *TrueBB = F.createBasicBlock();
  MBasicBlock *FalseBB = F.createBasicBlock();
  F.appendBlock(Entry);
  F.appendBlock(TrueBB);
  F.appendBlock(FalseBB);

  auto *Param =
      F.createInstruction<COMPILER::DreadInstruction>(false, *Entry, F64, 0);
  auto *Nan = makeFP(F, *Entry, F64, APFloat::getNaN(APFloat::IEEEdouble()));
  auto *Cmp = F.createInstruction<COMPILER::CmpInstruction>(
      false, *Entry, CmpInstruction::FCMP_OGT, I32, Param, Nan);
  F.createInstruction<COMPILER::BrIfInstruction>(true, *Entry, Ctx, Cmp, TrueBB,
                                                 FalseBB);
  Entry->addSuccessor(TrueBB);
  Entry->addSuccessor(FalseBB);
  F.createInstruction<COMPILER::BrInstruction>(true, *TrueBB, Ctx, FalseBB);
  TrueBB->addSuccessor(FalseBB);
  retImm(F, *FalseBB, I32, 0);

  CgFunction MF(Ctx, F);
  X86CgLowering Lowering(MF);
  const std::string Dump = dumpCg(MF);
  EXPECT_EQ(countOpcode(MF, X86::SETCCr), 0u) << Dump;
  expectOneJcc(MF, X86::COND_BE, 2, Dump);
  unsigned UcomiOpc = 0;
  CgRegister U0, U1, ParamV = copyDestFromPhys(MF, X86::XMM0);
  ASSERT_TRUE(findUcomi(MF, UcomiOpc, U0, U1, Dump));
  ASSERT_TRUE(ParamV.isVirtual()) << Dump;
  EXPECT_EQ(U0, ParamV) << Dump;
  EXPECT_NE(U1, ParamV) << Dump;
  finishLitmus(F);
}

TEST(X86CgLowering, FpShortDiamondOltSwapsAndInverts) {
  struct Case {
    CmpInstruction::Predicate Pred;
    bool NanRHS;
    bool ExpectParamAsUcomiOp0;
    const char *Name;
  };
  const Case Cases[] = {
      {CmpInstruction::FCMP_OGT, false, true, "OGT finite"},
      {CmpInstruction::FCMP_OLT, false, false, "OLT finite swap"},
      {CmpInstruction::FCMP_OGT, true, true, "OGT nan rhs"},
      {CmpInstruction::FCMP_OLT, true, false, "OLT nan rhs swap"},
  };
  for (const Case &C : Cases) {
    CompileContext Ctx;
    Ctx.initialize();
    MType *I32 = &CompileContext::I32Type;
    MType *F64 = &CompileContext::F64Type;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *I32, {F64}));
    MBasicBlock *Entry = F.createBasicBlock();
    MBasicBlock *TrueBB = F.createBasicBlock();
    MBasicBlock *FalseBB = F.createBasicBlock();
    F.appendBlock(Entry);
    F.appendBlock(TrueBB);
    F.appendBlock(FalseBB);

    auto *Param =
        F.createInstruction<COMPILER::DreadInstruction>(false, *Entry, F64, 0);
    auto *RHS = C.NanRHS ? makeFP(F, *Entry, F64,
                                  APFloat::getNaN(APFloat::IEEEdouble()))
                         : makeFP(F, *Entry, F64, APFloat(2.0));
    buildFpShortDiamond37(F, Ctx, I32, C.Pred, Param, RHS, Entry, TrueBB,
                          FalseBB);

    CgFunction MF(Ctx, F);
    X86CgLowering Lowering(MF);
    const std::string Dump = std::string(C.Name) + "\n" + dumpCg(MF);
    EXPECT_EQ(countOpcode(MF, X86::SETCCr), 0u) << Dump;
    // OGT/OLT both use COND_A; the diamond inverts to COND_BE on the false
    // edge.
    expectOneJcc(MF, X86::COND_BE, 2, Dump);
    unsigned UcomiOpc = 0;
    CgRegister U0, U1, ParamV = copyDestFromPhys(MF, X86::XMM0);
    ASSERT_TRUE(findUcomi(MF, UcomiOpc, U0, U1, Dump));
    ASSERT_TRUE(ParamV.isVirtual()) << Dump;
    if (C.ExpectParamAsUcomiOp0) {
      EXPECT_EQ(U0, ParamV) << Dump;
      EXPECT_NE(U1, ParamV) << Dump;
    } else {
      EXPECT_EQ(U1, ParamV) << Dump;
      EXPECT_NE(U0, ParamV) << Dump;
    }
    finishLitmus(F);
  }
}

TEST(X86CgLowering, FcmpOeqUneStayOnTwoTestFallback) {
  for (auto Pred : {CmpInstruction::FCMP_OEQ, CmpInstruction::FCMP_UNE}) {
    CompileContext Ctx;
    Ctx.initialize();
    MType *I32 = &CompileContext::I32Type;
    MType *F64 = &CompileContext::F64Type;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *I32, {F64}));
    MBasicBlock *Entry = F.createBasicBlock();
    MBasicBlock *Taken = F.createBasicBlock();
    F.appendBlock(Entry);
    F.appendBlock(Taken);

    auto *Param =
        F.createInstruction<COMPILER::DreadInstruction>(false, *Entry, F64, 0);
    lowerDirectBrIf(
        F, I32, Pred, Param,
        makeFP(F, *Entry, F64, APFloat::getNaN(APFloat::IEEEdouble())), Entry,
        Taken);

    CgFunction MF(Ctx, F);
    X86CgLowering Lowering(MF);
    const std::string Dump = dumpCg(MF);
    EXPECT_GE(countOpcode(MF, X86::SETCCr), 2u) << Dump;
    EXPECT_GE(countOpcode(MF, X86::TEST32rr) + countOpcode(MF, X86::TEST8rr) +
                  countOpcode(MF, X86::AND8rr) + countOpcode(MF, X86::OR8rr),
              1u)
        << Dump;
    expectOneJcc(MF, X86::COND_NE, 2, Dump);
    finishLitmus(F);
  }
}

namespace {

struct SetccChainRegs {
  CgRegister Setcc;
  CgRegister Wide;
};

enum class PeepTestKind {
  RrSame,  // TEST r,r — the foldable form
  RrOther, // TEST r,other — must not fold
  RiMask,  // TEST ri with mask 2 — not a boolean nonzero test
};

// CMP; SETCC; [MOVZX]; TEST; JE — keep this chain contiguous so
// optimizeCmp reaches the TEST/one-use guards. Extra live consumers belong
// in a successor, not between these instructions.
SetccChainRegs buildSetccTestJe(CgFunction &MF, CgBasicBlock &BB,
                                CgBasicBlock &Dest, bool WithMovzx,
                                PeepTestKind Kind = PeepTestKind::RrSame) {
  auto &MRI = MF.getRegInfo();
  const auto &TII = MF.getTargetInstrInfo();
  CgRegister LHS = MRI.createVirtualRegister(&X86::GR32RegClass);
  CgRegister RHS = MRI.createVirtualRegister(&X86::GR32RegClass);
  CgRegister Setcc = MRI.createVirtualRegister(&X86::GR8RegClass);
  CgRegister Wide = MRI.createVirtualRegister(&X86::GR32RegClass);

  SmallVector<CgOperand, 2> CmpOps{
      CgOperand::createRegOperand(LHS, false),
      CgOperand::createRegOperand(RHS, false),
  };
  MF.createCgInstruction(BB, TII.get(X86::CMP32rr), CmpOps);

  SmallVector<CgOperand, 2> SetOps{
      CgOperand::createRegOperand(Setcc, true),
      CgOperand::createImmOperand(X86::COND_L),
  };
  MF.createCgInstruction(BB, TII.get(X86::SETCCr), SetOps);

  CgRegister TestReg = Setcc;
  unsigned TestOpc = X86::TEST8rr;
  const TargetRegisterClass *TestRC = &X86::GR8RegClass;
  if (WithMovzx) {
    MF.createCgInstruction(BB, TII.get(X86::MOVZX32rr8), Setcc, Wide);
    TestReg = Wide;
    TestOpc = X86::TEST32rr;
    TestRC = &X86::GR32RegClass;
  }

  SmallVector<CgOperand, 2> TestOps;
  if (Kind == PeepTestKind::RiMask) {
    TestOpc = WithMovzx ? X86::TEST32ri : X86::TEST8ri;
    TestOps = {CgOperand::createRegOperand(TestReg, false),
               CgOperand::createImmOperand(0x2)};
  } else if (Kind == PeepTestKind::RrOther) {
    CgRegister Other = MRI.createVirtualRegister(TestRC);
    TestOps = {CgOperand::createRegOperand(TestReg, false),
               CgOperand::createRegOperand(Other, false)};
  } else {
    TestOps = {CgOperand::createRegOperand(TestReg, false),
               CgOperand::createRegOperand(TestReg, false)};
  }
  MF.createCgInstruction(BB, TII.get(TestOpc), TestOps);

  SmallVector<CgOperand, 2> JccOps{
      CgOperand::createMBB(&Dest),
      CgOperand::createImmOperand(X86::COND_E),
  };
  MF.createCgInstruction(BB, TII.get(X86::JCC_1), JccOps);
  return {Setcc, WithMovzx ? Wide : CgRegister()};
}

} // namespace

TEST(X86CgPeephole, OptimizeCmpSetccMovzxTestJe) {
  CompileContext Ctx;
  Ctx.initialize();
  MType *I32 = &CompileContext::I32Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32}));
  MBasicBlock *Entry = F.createBasicBlock();
  F.appendBlock(Entry);
  retImm(F, *Entry, I32, 0);

  CgFunction MF(Ctx, F);
  CgBasicBlock *BB0 = MF.createCgBasicBlock();
  CgBasicBlock *BB1 = MF.createCgBasicBlock();
  MF.appendCgBasicBlock(BB0);
  MF.appendCgBasicBlock(BB1);
  buildSetccTestJe(MF, *BB0, *BB1, /*WithMovzx=*/true);

  X86CgPeephole Peep(MF);
  (void)Peep;
  const std::string Dump = dumpCg(MF);
  EXPECT_EQ(countOpcode(MF, X86::SETCCr), 0u) << Dump;
  EXPECT_EQ(countOpcode(MF, X86::MOVZX32rr8), 0u) << Dump;
  EXPECT_EQ(countOpcode(MF, X86::TEST32rr), 0u) << Dump;
  expectOneJcc(MF, X86::COND_GE, 1, Dump);
  finishLitmus(F);
}

TEST(X86CgPeephole, OptimizeCmpSetccTestJe) {
  CompileContext Ctx;
  Ctx.initialize();
  MType *I32 = &CompileContext::I32Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32}));
  MBasicBlock *Entry = F.createBasicBlock();
  F.appendBlock(Entry);
  retImm(F, *Entry, I32, 0);

  CgFunction MF(Ctx, F);
  CgBasicBlock *BB0 = MF.createCgBasicBlock();
  CgBasicBlock *BB1 = MF.createCgBasicBlock();
  MF.appendCgBasicBlock(BB0);
  MF.appendCgBasicBlock(BB1);
  buildSetccTestJe(MF, *BB0, *BB1, /*WithMovzx=*/false);

  X86CgPeephole Peep(MF);
  (void)Peep;
  const std::string Dump = dumpCg(MF);
  EXPECT_EQ(countOpcode(MF, X86::SETCCr), 0u) << Dump;
  EXPECT_EQ(countOpcode(MF, X86::TEST8rr), 0u) << Dump;
  expectOneJcc(MF, X86::COND_GE, 1, Dump);
  finishLitmus(F);
}

TEST(X86CgPeephole, OptimizeCmpKeepsLiveBooleanConsumer) {
  struct Case {
    bool WithMovzx;
    bool ExtraSetcc;
    bool ExtraWide;
    const char *Name;
  };
  // Extra COPY lives in the JE successor so SETCC[+MOVZX]+TEST+JE stay
  // adjacent and the one-use guards are the only reason the peep bails.
  const Case Cases[] = {
      {true, true, false, "extra SETCC use with MOVZX"},
      {true, false, true, "extra MOVZX dest use"},
      {false, true, false, "extra SETCC use without MOVZX"},
  };
  for (const Case &C : Cases) {
    CompileContext Ctx;
    Ctx.initialize();
    MType *I32 = &CompileContext::I32Type;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    retImm(F, *Entry, I32, 0);

    CgFunction MF(Ctx, F);
    CgBasicBlock *BB0 = MF.createCgBasicBlock();
    CgBasicBlock *BB1 = MF.createCgBasicBlock();
    MF.appendCgBasicBlock(BB0);
    MF.appendCgBasicBlock(BB1);
    SetccChainRegs R = buildSetccTestJe(MF, *BB0, *BB1, C.WithMovzx);
    if (C.ExtraSetcc) {
      addCopyUse(MF, *BB1, R.Setcc, &X86::GR8RegClass);
    }
    if (C.ExtraWide) {
      addCopyUse(MF, *BB1, R.Wide, &X86::GR32RegClass);
    }

    X86CgPeephole Peep(MF);
    (void)Peep;
    const std::string Dump = std::string(C.Name) + "\n" + dumpCg(MF);
    EXPECT_EQ(countOpcode(MF, X86::SETCCr), 1u) << Dump;
    EXPECT_GE(countOpcode(MF, TargetOpcode::COPY), 1u) << Dump;
    if (C.WithMovzx) {
      EXPECT_EQ(countOpcode(MF, X86::MOVZX32rr8), 1u) << Dump;
      EXPECT_EQ(countOpcode(MF, X86::TEST32rr), 1u) << Dump;
    } else {
      EXPECT_EQ(countOpcode(MF, X86::TEST8rr), 1u) << Dump;
    }
    expectOneJcc(MF, X86::COND_E, 1, Dump);
    finishLitmus(F);
  }
}

TEST(X86CgPeephole, OptimizeCmpDoesNotFoldMismatchedTest) {
  struct Case {
    bool WithMovzx;
    PeepTestKind Kind;
    unsigned TestOpc;
    const char *Name;
  };
  const Case Cases[] = {
      {true, PeepTestKind::RrOther, X86::TEST32rr, "TEST32rr r,other"},
      {false, PeepTestKind::RrOther, X86::TEST8rr, "TEST8rr r,other"},
      {true, PeepTestKind::RiMask, X86::TEST32ri, "TEST32ri mask 2"},
      {false, PeepTestKind::RiMask, X86::TEST8ri, "TEST8ri mask 2"},
  };
  for (const Case &C : Cases) {
    CompileContext Ctx;
    Ctx.initialize();
    MType *I32 = &CompileContext::I32Type;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    retImm(F, *Entry, I32, 0);

    CgFunction MF(Ctx, F);
    CgBasicBlock *BB0 = MF.createCgBasicBlock();
    CgBasicBlock *BB1 = MF.createCgBasicBlock();
    MF.appendCgBasicBlock(BB0);
    MF.appendCgBasicBlock(BB1);
    buildSetccTestJe(MF, *BB0, *BB1, C.WithMovzx, C.Kind);

    X86CgPeephole Peep(MF);
    (void)Peep;
    const std::string Dump = std::string(C.Name) + "\n" + dumpCg(MF);
    EXPECT_EQ(countOpcode(MF, X86::SETCCr), 1u) << Dump;
    EXPECT_EQ(countOpcode(MF, C.TestOpc), 1u) << Dump;
    if (C.WithMovzx) {
      EXPECT_EQ(countOpcode(MF, X86::MOVZX32rr8), 1u) << Dump;
    }
    expectOneJcc(MF, X86::COND_E, 1, Dump);
    finishLitmus(F);
  }
}

namespace {
std::string dumpLeaOpcodes(const CgFunction &MF) {
  std::string S;
  const auto &TII = MF.getTargetInstrInfo();
  for (const CgBasicBlock *BB : MF) {
    for (const CgInstruction &I : *BB) {
      S += TII.getName(I.getOpcode()).str();
      S += '\n';
    }
  }
  return S;
}

struct LeaLoweringFixture {
  CompileContext Ctx;
  MType *I32;
  MType *I64;
  MFunction F;
  MBasicBlock *Entry;

  LeaLoweringFixture()
      : I32(&CompileContext::I32Type), I64(&CompileContext::I64Type), F(Ctx, 0),
        Entry(F.createBasicBlock()) {
    Ctx.initialize();
    F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32, I64}));
    F.appendBlock(Entry);
  }

  ~LeaLoweringFixture() { finishLitmus(F); }

  MInstruction *paramI32() {
    return F.createInstruction<DreadInstruction>(false, *Entry, I32, 0);
  }
  MInstruction *paramI64() {
    return F.createInstruction<DreadInstruction>(false, *Entry, I64, 1);
  }
  MInstruction *iconst32(uint64_t V) {
    return F.createInstruction<COMPILER::ConstantInstruction>(
        false, *Entry, I32, *MConstantInt::get(Ctx, *I32, V));
  }
  MInstruction *iconst64(uint64_t V) {
    return F.createInstruction<COMPILER::ConstantInstruction>(
        false, *Entry, I64, *MConstantInt::get(Ctx, *I64, V));
  }

  std::string lowerRet(MInstruction *V, bool Optimize = false) {
    F.setFunctionType(MFunctionType::create(Ctx, *V->getType(), {I32, I64}));
    F.createInstruction<COMPILER::ReturnInstruction>(true, *Entry, V->getType(),
                                                     V);
    if (Optimize) {
      MIRPeephole Peep;
      Peep.runOnMFunction(F);
    }
    std::string Dump;
    {
      CgFunction MF(Ctx, F);
      X86CgLowering Lowering(MF);
      Dump = dumpLeaOpcodes(MF);
    }
    return Dump;
  }
};

} // namespace

TEST(X86CgLowering, AddImmI32EmitsLEA64_32r) {
  LeaLoweringFixture B;
  auto *Add = B.F.createInstruction<BinaryInstruction>(
      false, *B.Entry, OP_add, B.I32, B.paramI32(), B.iconst32(10408));
  const std::string Dump = B.lowerRet(Add);
  EXPECT_NE(Dump.find("LEA64_32r"), std::string::npos) << Dump;
  EXPECT_EQ(Dump.find("ADD32ri"), std::string::npos) << Dump;
}

TEST(X86CgLowering, AddImmI64StaysAddNotLEA) {
  // LEA does not write CF; i64 add-imm must stay ADD for EVM ADC chains.
  LeaLoweringFixture B;
  auto *Add = B.F.createInstruction<BinaryInstruction>(
      false, *B.Entry, OP_add, B.I64, B.paramI64(), B.iconst64(10408));
  const std::string Dump = B.lowerRet(Add);
  EXPECT_EQ(Dump.find("LEA64r"), std::string::npos) << Dump;
}

TEST(X86CgLowering, SubImmI32EmitsLEA64_32r) {
  LeaLoweringFixture B;
  auto *Sub = B.F.createInstruction<BinaryInstruction>(
      false, *B.Entry, OP_sub, B.I32, B.paramI32(), B.iconst32(8));
  const std::string Dump = B.lowerRet(Sub);
  EXPECT_NE(Dump.find("LEA64_32r"), std::string::npos) << Dump;
}

TEST(X86CgLowering, SubImmI64StaysSubAfterPeephole) {
  LeaLoweringFixture B;
  auto *Sub = B.F.createInstruction<BinaryInstruction>(
      false, *B.Entry, OP_sub, B.I64, B.paramI64(), B.iconst64(1));
  const std::string Dump = B.lowerRet(Sub, true);
  EXPECT_NE(Dump.find("SUB64ri"), std::string::npos) << Dump;
  EXPECT_EQ(Dump.find("ADD64ri"), std::string::npos) << Dump;
  EXPECT_EQ(Dump.find("LEA64r"), std::string::npos) << Dump;
}

TEST(X86CgLowering, ConstantMinusI32DoesNotBecomeLEA) {
  LeaLoweringFixture B;
  auto *Sub = B.F.createInstruction<BinaryInstruction>(
      false, *B.Entry, OP_sub, B.I32, B.iconst32(8), B.paramI32());
  EXPECT_EQ(B.lowerRet(Sub).find("LEA64_32r"), std::string::npos);
}

TEST(X86CgLowering, WrapAddImmStillLEANotDispFold) {
  // 0xfffffff0 + 0x10 wraps to 0 as i32. LEA64_32r preserves wrap;
  // folding into a 64-bit load disp would not.
  LeaLoweringFixture B;
  auto *Add = B.F.createInstruction<BinaryInstruction>(
      false, *B.Entry, OP_add, B.I32, B.paramI32(), B.iconst32(0x10));
  const std::string Dump = B.lowerRet(Add);
  EXPECT_NE(Dump.find("LEA64_32r"), std::string::npos) << Dump;
}

TEST(X86CgLowering, I64AddImmTooWideStaysAdd) {
  LeaLoweringFixture B;
  auto *Add = B.F.createInstruction<BinaryInstruction>(
      false, *B.Entry, OP_add, B.I64, B.paramI64(), B.iconst64(0x100000000ull));
  const std::string Dump = B.lowerRet(Add);
  EXPECT_EQ(Dump.find("LEA64r"), std::string::npos) << Dump;
}

namespace {
struct ScalarFoldShape {
  unsigned Load, RR, RM;
  const TargetRegisterClass *RC;
};
const ScalarFoldShape ScalarFoldShapes[] = {
    {X86::MOVSDrm, X86::ADDSDrr, X86::ADDSDrm, &X86::FR64RegClass},
    {X86::MOVSDrm, X86::SUBSDrr, X86::SUBSDrm, &X86::FR64RegClass},
    {X86::MOVSDrm, X86::MULSDrr, X86::MULSDrm, &X86::FR64RegClass},
    {X86::MOVSDrm, X86::DIVSDrr, X86::DIVSDrm, &X86::FR64RegClass},
    {X86::MOVSSrm, X86::ADDSSrr, X86::ADDSSrm, &X86::FR32RegClass},
    {X86::MOVSSrm, X86::SUBSSrr, X86::SUBSSrm, &X86::FR32RegClass},
    {X86::MOVSSrm, X86::MULSSrr, X86::MULSSrm, &X86::FR32RegClass},
    {X86::MOVSSrm, X86::DIVSSrr, X86::DIVSSrm, &X86::FR32RegClass},
};
CgInstruction *scalarFoldLoad(CgFunction &MF, CgBasicBlock &BB,
                              const ScalarFoldShape &S, CgRegister Reg,
                              CgRegister Base) {
  SmallVector<CgOperand, 6> Ops{CgOperand::createRegOperand(Reg, true),
                                CgOperand::createRegOperand(Base, false),
                                CgOperand::createImmOperand(1),
                                CgOperand::createRegOperand(0, false),
                                CgOperand::createImmOperand(16),
                                CgOperand::createRegOperand(0, false)};
  return MF.createCgInstruction(BB, MF.getTargetInstrInfo().get(S.Load), Ops);
}
} // namespace

TEST(X86CgPeephole, ScalarLoadFoldsRHSAndKeepsTiedCopyAndFlags) {
  for (const auto &S : ScalarFoldShapes) {
    for (bool Copy : {false, true}) {
      CompileContext Ctx;
      Ctx.initialize();
      MFunction F(Ctx, 0);
      F.setFunctionType(MFunctionType::create(Ctx, Ctx.I32Type, {}));
      CgFunction MF(Ctx, F);
      auto *BB = MF.createCgBasicBlock();
      MF.appendCgBasicBlock(BB);
      auto &MRI = MF.getRegInfo();
      auto Loaded = MRI.createVirtualRegister(S.RC);
      auto LHS = MRI.createVirtualRegister(S.RC);
      auto Result = Copy ? MRI.createVirtualRegister(S.RC) : LHS;
      auto Base = MRI.createVirtualRegister(&X86::GR64RegClass);
      auto *Load = scalarFoldLoad(MF, *BB, S, Loaded, Base);
      auto DetachedBase = Load->getOperand(1).detachedCopy();
      EXPECT_TRUE(Load->getOperand(1).isOnRegUseList());
      EXPECT_FALSE(DetachedBase.isOnRegUseList());
      EXPECT_EQ(DetachedBase.getParent(), nullptr);
      EXPECT_EQ(DetachedBase.getReg(), Base);
      SmallVector<CgOperand, 3> Ops{CgOperand::createRegOperand(Result, true),
                                    CgOperand::createRegOperand(LHS, false),
                                    CgOperand::createRegOperand(Loaded, false)};
      auto *Arith =
          MF.createCgInstruction(*BB, MF.getTargetInstrInfo().get(S.RR), Ops);
      ASSERT_TRUE(Arith->getOperand(1).isTied());
      const auto DetachedTied = Arith->getOperand(1).detachedCopy();
      EXPECT_FALSE(DetachedTied.isTied());
      EXPECT_FALSE(DetachedTied.isOnRegUseList());
      Arith->setFlag(CgInstruction::NoFPExcept);
      X86CgPeephole Peep(MF);
      EXPECT_EQ(countOpcode(MF, S.Load), 0u) << dumpCg(MF);
      EXPECT_EQ(countOpcode(MF, S.RR), 0u);
      EXPECT_EQ(countOpcode(MF, S.RM), 1u);
      EXPECT_EQ(countOpcode(MF, TargetOpcode::COPY), Copy ? 1u : 0u);
      const auto &Folded = BB->back();
      EXPECT_EQ(Folded.getOperand(0).getReg(), Result);
      EXPECT_EQ(Folded.getOperand(1).getReg(), Result);
      EXPECT_EQ(Folded.getOperand(2).getReg(), Base);
      EXPECT_EQ(Folded.getOperand(5).getImm(), 16);
      EXPECT_TRUE(Folded.getFlag(CgInstruction::NoFPExcept));
      EXPECT_TRUE(MRI.use_nodbg_empty(Loaded));
      EXPECT_TRUE(MRI.def_empty(Loaded));
      finishLitmus(F);
    }
  }
}

TEST(X86CgPeephole, ScalarLoadKeepsSharedLHSAndOrderedEffects) {
  enum Kind {
    Shared,
    BothOperands,
    LeftOnly,
    Store,
    AnotherLoad,
    LoadNoMerge,
    ArithNoMerge,
    MismatchedWidth,
    AddressClobber,
    Redefined,
    KillCopy
  };
  for (Kind K :
       {Shared, BothOperands, LeftOnly, Store, AnotherLoad, LoadNoMerge,
        ArithNoMerge, MismatchedWidth, AddressClobber, Redefined, KillCopy}) {
    CompileContext Ctx;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, Ctx.I32Type, {}));
    CgFunction MF(Ctx, F);
    auto *BB = MF.createCgBasicBlock();
    MF.appendCgBasicBlock(BB);
    auto &MRI = MF.getRegInfo();
    const auto &TII = MF.getTargetInstrInfo();
    const auto &S = ScalarFoldShapes[2];
    auto Loaded = MRI.createVirtualRegister(S.RC);
    auto Other = MRI.createVirtualRegister(S.RC);
    auto Base = MRI.createVirtualRegister(&X86::GR64RegClass);
    auto *Load = scalarFoldLoad(MF, *BB, S, Loaded, Base);
    if (K == LoadNoMerge)
      Load->setFlag(CgInstruction::NoMerge);
    if (K == Store) {
      SmallVector<CgOperand, 6> StoreOps{
          CgOperand::createRegOperand(Base, false),
          CgOperand::createImmOperand(1),
          CgOperand::createRegOperand(0, false),
          CgOperand::createImmOperand(16),
          CgOperand::createRegOperand(0, false),
          CgOperand::createRegOperand(Other, false)};
      MF.createCgInstruction(*BB, TII.get(X86::MOVSDmr), StoreOps);
    }
    if (K == AnotherLoad)
      scalarFoldLoad(MF, *BB, S, MRI.createVirtualRegister(S.RC), Base);
    if (K == AddressClobber)
      MF.createCgInstruction(*BB, TII.get(TargetOpcode::COPY),
                             MRI.createVirtualRegister(&X86::GR64RegClass),
                             Base);
    if (K == KillCopy) {
      auto *Copy =
          MF.createCgInstruction(*BB, TII.get(TargetOpcode::COPY), Base,
                                 MRI.createVirtualRegister(&X86::GR64RegClass));
      Copy->getOperand(1).setIsKill(true);
    }
    if (K == Redefined)
      MF.createCgInstruction(*BB, TII.get(TargetOpcode::COPY), Other, Loaded);
    const auto LHS = (K == BothOperands || K == LeftOnly) ? Loaded : Other;
    const auto RHS = K == LeftOnly ? Other : Loaded;
    SmallVector<CgOperand, 3> Ops{CgOperand::createRegOperand(LHS, true),
                                  CgOperand::createRegOperand(LHS, false),
                                  CgOperand::createRegOperand(RHS, false)};
    auto *Arith = MF.createCgInstruction(
        *BB, TII.get(K == MismatchedWidth ? unsigned(X86::MULSSrr) : S.RR),
        Ops);
    if (K == ArithNoMerge)
      Arith->setFlag(CgInstruction::NoMerge);
    if (K == Shared)
      MF.createCgInstruction(*BB, TII.get(TargetOpcode::COPY), Loaded,
                             MRI.createVirtualRegister(S.RC));
    X86CgPeephole Peep(MF);
    EXPECT_GE(countOpcode(MF, S.Load), 1u) << int(K) << '\n' << dumpCg(MF);
    EXPECT_EQ(countOpcode(MF, S.RM), 0u) << int(K);
    finishLitmus(F);
  }
}

TEST(X86CgLowering,
     HighMultiplyPresenceIsConservativeAndResetsWithInstructions) {
  CompileContext Ctx;
  Ctx.initialize();
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, Ctx.I64Type, {}));
  auto *BB = F.createBasicBlock();
  F.appendBlock(BB);
  auto *A = makeInt(F, *BB, &Ctx.I64Type, 3);
  auto *B = makeInt(F, *BB, &Ctx.I64Type, 7);
  EXPECT_FALSE(F.mayHaveEvmUmul128Hi());
  auto *Lo = F.createInstruction<EvmUmul128Instruction>(
      false, *BB, OP_evm_umul128_lo, &Ctx.I64Type, A, B);
  EXPECT_FALSE(F.mayHaveEvmUmul128Hi());
  auto *Hi = F.createInstruction<EvmUmul128HiInstruction>(false, *BB,
                                                          &Ctx.I64Type, Lo);
  EXPECT_TRUE(F.mayHaveEvmUmul128Hi());
  F.deleteInstruction(Hi);
  EXPECT_TRUE(F.mayHaveEvmUmul128Hi());
  F.clearInstructions();
  EXPECT_FALSE(F.mayHaveEvmUmul128Hi());
  finishLitmus(F);
}

TEST(X86CgLowering, HighMultiplyDemandWalkStillCapturesHighResult) {
  for (bool High : {false, true}) {
    CompileContext Ctx;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, Ctx.I64Type, {}));
    auto *BB = F.createBasicBlock();
    F.appendBlock(BB);
    auto *A = makeInt(F, *BB, &Ctx.I64Type, UINT64_MAX);
    auto *B = makeInt(F, *BB, &Ctx.I64Type, 2);
    auto *Lo = F.createInstruction<EvmUmul128Instruction>(
        false, *BB, OP_evm_umul128_lo, &Ctx.I64Type, A, B);
    MInstruction *Value = Lo;
    if (High)
      Value = F.createInstruction<EvmUmul128HiInstruction>(false, *BB,
                                                           &Ctx.I64Type, Lo);
    F.createInstruction<COMPILER::ReturnInstruction>(true, *BB, &Ctx.I64Type,
                                                     Value);
    CgFunction MF(Ctx, F);
    X86CgLowering Lower(MF);
    EXPECT_EQ(countOpcode(MF, X86::MUL64r), 1u) << dumpCg(MF);
    EXPECT_EQ(bool(copyDestFromPhys(MF, X86::RDX)), High) << dumpCg(MF);
    finishLitmus(F);
  }
}

TEST(X86CgPeephole, ScalarLoadFollowsUniqueValueCopiesWithinBoundedWindow) {
  for (unsigned Copies : {1u, 2u, 3u, 4u, 5u}) {
    for (bool ForwardAll : {false, true}) {
      CompileContext Ctx;
      Ctx.initialize();
      MFunction F(Ctx, 0);
      F.setFunctionType(MFunctionType::create(Ctx, Ctx.I32Type, {}));
      CgFunction MF(Ctx, F);
      auto *BB = MF.createCgBasicBlock();
      MF.appendCgBasicBlock(BB);
      auto &MRI = MF.getRegInfo();
      const auto &TII = MF.getTargetInstrInfo();
      const auto &S = ScalarFoldShapes[2];
      auto Loaded = MRI.createVirtualRegister(S.RC);
      auto Base = MRI.createVirtualRegister(&X86::GR64RegClass);
      auto LHS = MRI.createVirtualRegister(S.RC);
      scalarFoldLoad(MF, *BB, S, Loaded, Base);
      auto Value = MRI.createVirtualRegister(S.RC);
      MF.createCgInstruction(*BB, TII.get(TargetOpcode::COPY), Loaded, Value);
      // Preserve independent copies, including an address value needed later.
      for (unsigned I = 1; I < Copies; ++I) {
        auto Src = ForwardAll ? Value : Base;
        auto Dst =
            MRI.createVirtualRegister(ForwardAll ? S.RC : &X86::GR64RegClass);
        MF.createCgInstruction(*BB, TII.get(TargetOpcode::COPY), Src, Dst);
        if (ForwardAll)
          Value = Dst;
      }
      SmallVector<CgOperand, 3> Ops{CgOperand::createRegOperand(LHS, true),
                                    CgOperand::createRegOperand(LHS, false),
                                    CgOperand::createRegOperand(Value, false)};
      MF.createCgInstruction(*BB, TII.get(S.RR), Ops);
      X86CgPeephole Peep(MF);
      EXPECT_EQ(countOpcode(MF, S.RM), Copies <= 4 ? 1u : 0u) << dumpCg(MF);
      EXPECT_EQ(countOpcode(MF, S.Load), Copies <= 4 ? 0u : 1u);
      EXPECT_EQ(countOpcode(MF, TargetOpcode::COPY),
                Copies <= 4 ? (ForwardAll ? 0u : Copies - 1) : Copies);
      if (Copies <= 4) {
        EXPECT_TRUE(MRI.reg_empty(Loaded));
        EXPECT_TRUE(MRI.reg_empty(Value));
      }
      finishLitmus(F);
    }
  }
}

TEST(X86CgPeephole,
     ScalarLoadDoesNotPartiallyEraseSharedForwardingOrCrossStore) {
  for (bool Store : {false, true}) {
    CompileContext Ctx;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, Ctx.I32Type, {}));
    CgFunction MF(Ctx, F);
    auto *BB = MF.createCgBasicBlock();
    MF.appendCgBasicBlock(BB);
    auto &MRI = MF.getRegInfo();
    const auto &TII = MF.getTargetInstrInfo();
    const auto &S = ScalarFoldShapes[2];
    auto Loaded = MRI.createVirtualRegister(S.RC);
    auto Base = MRI.createVirtualRegister(&X86::GR64RegClass);
    auto LHS = MRI.createVirtualRegister(S.RC);
    auto Value = MRI.createVirtualRegister(S.RC);
    scalarFoldLoad(MF, *BB, S, Loaded, Base);
    MF.createCgInstruction(*BB, TII.get(TargetOpcode::COPY), Loaded, Value);
    if (Store) {
      SmallVector<CgOperand, 6> Ops{CgOperand::createRegOperand(Base, false),
                                    CgOperand::createImmOperand(1),
                                    CgOperand::createRegOperand(0, false),
                                    CgOperand::createImmOperand(16),
                                    CgOperand::createRegOperand(0, false),
                                    CgOperand::createRegOperand(LHS, false)};
      MF.createCgInstruction(*BB, TII.get(X86::MOVSDmr), Ops);
    }
    SmallVector<CgOperand, 3> Ops{CgOperand::createRegOperand(LHS, true),
                                  CgOperand::createRegOperand(LHS, false),
                                  CgOperand::createRegOperand(Value, false)};
    MF.createCgInstruction(*BB, TII.get(S.RR), Ops);
    if (!Store)
      MF.createCgInstruction(*BB, TII.get(TargetOpcode::COPY), Value,
                             MRI.createVirtualRegister(S.RC));
    X86CgPeephole Peep(MF);
    EXPECT_EQ(countOpcode(MF, S.Load), 1u) << dumpCg(MF);
    EXPECT_EQ(countOpcode(MF, S.RM), 0u);
    EXPECT_FALSE(MRI.use_nodbg_empty(Loaded));
    EXPECT_FALSE(MRI.def_empty(Value));
    finishLitmus(F);
  }
}

TEST(X86ScalarAVX, PolicyRespectsHostAllocationAndControls) {
  for (bool Forced : {false, true})
    for (bool AutoEnabled : {false, true})
      for (bool HostAVX : {false, true})
        for (bool Greedy : {false, true})
          for (bool Loop : {false, true})
            EXPECT_EQ(ScalarAVXPolicy::enabled(Forced, AutoEnabled, HostAVX,
                                               Greedy, Loop),
                      HostAVX && Greedy && (Forced || (AutoEnabled && Loop)));
}

TEST(X86ScalarAVX, PreservesScalarOpcodeAndFeatureGate) {
  struct Shape {
    Opcode Op;
    bool Double;
    const char *AVX;
    const char *SSE;
  };
  const Shape Shapes[] = {
      {OP_add, true, "VADDSDrr", "ADDSDrr"},
      {OP_sub, true, "VSUBSDrr", "SUBSDrr"},
      {OP_mul, true, "VMULSDrr", "MULSDrr"},
      {OP_fpdiv, true, "VDIVSDrr", "DIVSDrr"},
      {OP_add, false, "VADDSSrr", "ADDSSrr"},
      {OP_sub, false, "VSUBSSrr", "SUBSSrr"},
      {OP_mul, false, "VMULSSrr", "MULSSrr"},
      {OP_fpdiv, false, "VDIVSSrr", "DIVSSrr"},
  };
  for (const auto &S : Shapes) {
    for (bool Enabled : {false, true}) {
      LeaLoweringFixture B;
      B.Ctx.EnableGreedyScalarAVX = Enabled;
      MType *Ty =
          S.Double ? &CompileContext::F64Type : &CompileContext::F32Type;
      auto L = S.Double ? APFloat(3.0) : APFloat(3.0f);
      auto R = S.Double ? APFloat(2.0) : APFloat(2.0f);
      auto *Expr = B.F.createInstruction<BinaryInstruction>(
          false, *B.Entry, S.Op, Ty, makeFP(B.F, *B.Entry, Ty, L),
          makeFP(B.F, *B.Entry, Ty, R));
      const std::string Dump = B.lowerRet(Expr);
      EXPECT_NE(Dump.find(Enabled ? S.AVX : S.SSE), std::string::npos) << Dump;
      if (!Enabled)
        EXPECT_EQ(Dump.find(S.AVX), std::string::npos) << Dump;
    }
  }
}

TEST(X86ScalarAVX, PreservesArithmeticOperandOrder) {
  struct Shape {
    Opcode Op;
    bool Double;
    unsigned MachineOp;
  };
  const Shape Shapes[] = {
      {OP_add, true, X86::VADDSDrr},  {OP_sub, true, X86::VSUBSDrr},
      {OP_mul, true, X86::VMULSDrr},  {OP_fpdiv, true, X86::VDIVSDrr},
      {OP_add, false, X86::VADDSSrr}, {OP_sub, false, X86::VSUBSSrr},
      {OP_mul, false, X86::VMULSSrr}, {OP_fpdiv, false, X86::VDIVSSrr},
  };
  for (const auto &S : Shapes) {
    CompileContext Ctx;
    Ctx.initialize();
    Ctx.EnableGreedyScalarAVX = true;
    MType *Ty = S.Double ? &CompileContext::F64Type : &CompileContext::F32Type;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *Ty, {Ty, Ty}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    auto *L = F.createInstruction<DreadInstruction>(false, *Entry, Ty, 0);
    auto *R = F.createInstruction<DreadInstruction>(false, *Entry, Ty, 1);
    auto *Expr =
        F.createInstruction<BinaryInstruction>(false, *Entry, S.Op, Ty, L, R);
    F.createInstruction<ReturnInstruction>(true, *Entry, Ty, Expr);
    {
      CgFunction MF(Ctx, F);
      X86CgLowering Lowering(MF);
      const std::string Dump = dumpCg(MF);
      const CgRegister LReg = copyDestFromPhys(MF, X86::XMM0);
      const CgRegister RReg = copyDestFromPhys(MF, X86::XMM1);
      ASSERT_TRUE(LReg.isVirtual() && RReg.isVirtual()) << Dump;
      unsigned Found = 0;
      for (CgBasicBlock *BB : MF) {
        for (auto &MI : *BB) {
          if (MI.getOpcode() != S.MachineOp)
            continue;
          ASSERT_GE(MI.getNumOperands(), 3u) << Dump;
          EXPECT_EQ(MI.getOperand(1).getReg(), LReg) << Dump;
          EXPECT_EQ(MI.getOperand(2).getReg(), RReg) << Dump;
          ++Found;
        }
      }
      EXPECT_EQ(Found, 1u) << Dump;
    }
    finishLitmus(F);
  }
}

namespace {
std::pair<unsigned, std::string>
lowerWideComparison(CmpInstruction::Predicate LowPred,
                    CmpInstruction::Predicate HighPred, bool NotEqual,
                    bool SwapEquality, unsigned Negative = 0) {
  CompileContext Ctx;
  Ctx.initialize();
  MFunction F(Ctx, 0);
  auto *I64 = &CompileContext::I64Type;
  auto *I32 = &CompileContext::I32Type;
  F.setFunctionType(MFunctionType::create(Ctx, *I32, {I64, I64, I64, I64}));
  auto *BB = F.createBasicBlock();
  F.appendBlock(BB);
  auto Read = [&](unsigned Index) -> MInstruction * {
    return F.createInstruction<DreadInstruction>(false, *BB, I64, Index);
  };
  auto Assign = [&](unsigned Index, MInstruction *Value) {
    F.createInstruction<DassignInstruction>(true, *BB, I64, Value, Index);
  };
  unsigned HighA = 2, EqualA = 2;
  if (Negative == 4 || Negative == 5) {
    HighA = F.createVariable(I64)->getVarIdx();
    auto Snapshot = F.createVariable(I64)->getVarIdx();
    Assign(HighA, Read(2));
    Assign(Snapshot, Read(2));
    Assign(2, makeInt(F, *BB, I64, 1));
    EqualA = Negative == 4 ? 2 : Snapshot;
  }
  if (Negative == 6)
    for (unsigned I = 0; I < 160; ++I)
      Assign(F.createVariable(I64)->getVarIdx(), makeInt(F, *BB, I64, I));
  MInstruction *LowA = Read(0);
  if (Negative == 3)
    LowA = F.createInstruction<BinaryInstruction>(false, *BB, OP_add, I64, LowA,
                                                  makeInt(F, *BB, I64, 1));
  auto *Low = F.createInstruction<CmpInstruction>(
      false, *BB, Negative == 1 ? CmpInstruction::ICMP_SLT : LowPred, I32, LowA,
      Read(1));
  auto *High = F.createInstruction<CmpInstruction>(false, *BB, HighPred, I32,
                                                   Read(HighA), Read(3));
  auto *EA = Read(EqualA);
  auto *EB = Read(Negative == 2 ? 0 : 3);
  if (SwapEquality)
    std::swap(EA, EB);
  auto *Eq = F.createInstruction<CmpInstruction>(
      false, *BB, NotEqual ? CmpInstruction::ICMP_NE : CmpInstruction::ICMP_EQ,
      I32, EA, EB);
  if (Negative >= 8) {
    auto *Saved = Negative == 8 ? Low : (Negative == 9 ? High : Eq);
    F.createInstruction<DassignInstruction>(true, *BB, I32, Saved,
                                            F.createVariable(I32)->getVarIdx());
    Assign(Negative == 8 ? 0 : 2, makeInt(F, *BB, I64, 1));
  }
  auto *Select = F.createInstruction<SelectInstruction>(
      false, *BB, I32, Eq, NotEqual ? High : Low, NotEqual ? Low : High);
  MInstruction *Value = Select;
  if (Negative == 7)
    for (unsigned I = 0; I < 40; ++I)
      Value = F.createInstruction<BinaryInstruction>(
          false, *BB, OP_add, I32, Value, makeInt(F, *BB, I32, 1));
  F.createInstruction<COMPILER::ReturnInstruction>(true, *BB, I32, Value);
  std::pair<unsigned, std::string> Result;
  {
    CgFunction MF(Ctx, F);
    X86CgLowering Lowering(MF);
    Result = {countOpcode(MF, X86::SBB64rr), dumpCg(MF)};
  }
  finishLitmus(F);
  return Result;
}
} // namespace

TEST(X86CgLowering, WideComparisonSupportsRelationalAndEqualityDirections) {
  using C = CmpInstruction;
  const std::pair<C::Predicate, C::Predicate> Cases[] = {
      {C::ICMP_ULT, C::ICMP_ULT}, {C::ICMP_ULE, C::ICMP_ULE},
      {C::ICMP_UGT, C::ICMP_UGT}, {C::ICMP_UGE, C::ICMP_UGE},
      {C::ICMP_ULT, C::ICMP_SLT}, {C::ICMP_ULE, C::ICMP_SLE},
      {C::ICMP_UGT, C::ICMP_SGT}, {C::ICMP_UGE, C::ICMP_SGE}};
  for (auto P : Cases)
    for (bool NE : {false, true})
      for (bool SwapEq : {false, true}) {
        auto Result = lowerWideComparison(P.first, P.second, NE, SwapEq);
        EXPECT_EQ(Result.first, 1u) << Result.second;
        EXPECT_EQ(Result.second.find("CMOV32"), std::string::npos)
            << Result.second;
      }
}

TEST(X86CgLowering, WideComparisonRejectsUnprovenOrNonLeafValues) {
  for (unsigned Negative : {1u, 2u, 3u, 4u, 6u, 7u, 8u, 9u, 10u}) {
    auto Result =
        lowerWideComparison(CmpInstruction::ICMP_ULT, CmpInstruction::ICMP_ULT,
                            false, false, Negative);
    EXPECT_EQ(Result.first, 0u) << Negative << '\n' << Result.second;
  }
  auto WrongDirection = lowerWideComparison(
      CmpInstruction::ICMP_ULT, CmpInstruction::ICMP_UGT, false, false);
  EXPECT_EQ(WrongDirection.first, 0u) << WrongDirection.second;
}

TEST(X86CgLowering, WideComparisonKeepsSnapshotsBeforeSourceOverwrite) {
  auto Result = lowerWideComparison(CmpInstruction::ICMP_ULT,
                                    CmpInstruction::ICMP_ULT, false, false, 5);
  EXPECT_EQ(Result.first, 1u) << Result.second;
}

TEST(X86CgLowering, DefersWideIntegerLiteralsToRegisterAndStackArguments) {
  for (unsigned ArgumentCount : {15U, 16U}) {
    CompileContext Ctx;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    MType *I64 = &CompileContext::I64Type;
    MType *Void = &CompileContext::VoidType;
    F.setFunctionType(MFunctionType::create(Ctx, *Void, {I64}));
    MBasicBlock *BB = F.createBasicBlock();
    F.appendBlock(BB);

    constexpr uint64_t RegisterLiteral = 0x123456789abcdef0;
    constexpr uint64_t StackLiteral = 0xfedcba9876543210;
    llvm::SmallVector<MInstruction *, 16> Args;
    for (unsigned I = 0; I < ArgumentCount; ++I) {
      if (I == 1 || I + 1 == ArgumentCount) {
        Args.push_back(
            makeInt(F, *BB, I64, I == 1 ? RegisterLiteral : StackLiteral));
      } else {
        Args.push_back(
            F.createInstruction<DreadInstruction>(false, *BB, I64, 0));
      }
    }
    F.createInstruction<COMPILER::CallInstruction>(
        true, *BB, Void, 1U, llvm::ArrayRef<MInstruction *>(Args));
    F.createInstruction<COMPILER::ReturnInstruction>(true, *BB, Void, nullptr);

    {
      CgFunction MF(Ctx, F);
      X86CgLowering Lowering(MF);
      const std::string Dump = dumpCg(MF);
      bool FrameReady = false;
      unsigned Literals = 0;
      for (const auto *CgBB : MF) {
        for (auto It = CgBB->begin(); It != CgBB->end(); ++It) {
          const CgInstruction &MI = *It;
          if (MI.getOpcode() ==
              MF.getTargetInstrInfo().getCallFrameSetupOpcode())
            FrameReady = true;
          if (MI.getOpcode() != X86::MOV64ri)
            continue;
          const auto Imm = static_cast<uint64_t>(MI.getOperand(1).getImm());
          if (Imm != RegisterLiteral && Imm != StackLiteral)
            continue;
          ++Literals;
          const bool IsWide = ArgumentCount == 16;
          EXPECT_EQ(FrameReady, IsWide) << ArgumentCount << '\n' << Dump;
          if (!IsWide)
            continue;
          auto Next = std::next(It);
          if (Next == CgBB->end()) {
            ADD_FAILURE() << "Missing argument placement after literal\n"
                          << Dump;
            continue;
          }
          const unsigned Op =
              Imm == RegisterLiteral ? TargetOpcode::COPY : X86::MOV64mr;
          EXPECT_EQ(Next->getOpcode(), Op) << Dump;
          if (Next->getOpcode() == Op)
            EXPECT_EQ(Next->getOperand(Imm == RegisterLiteral ? 1 : 5).getReg(),
                      MI.getOperand(0).getReg())
                << Dump;
        }
      }
      EXPECT_EQ(Literals, 2U) << Dump;
    }
    finishLitmus(F);
  }
}

namespace {

bool blockContainsMov64ri(const CgBasicBlock &BB, uint64_t Imm) {
  for (const CgInstruction &MI : BB) {
    if (MI.getOpcode() == X86::MOV64ri && MI.getNumOperands() >= 2 &&
        MI.getOperand(1).isImm() &&
        static_cast<uint64_t>(MI.getOperand(1).getImm()) == Imm) {
      return true;
    }
  }
  return false;
}

CgRegister emitMov64riWithUse(CgFunction &MF, CgBasicBlock &BB, uint64_t Imm) {
  const auto &TII = MF.getTargetInstrInfo();
  CgRegister R = MF.getRegInfo().createVirtualRegister(&X86::GR64RegClass);
  SmallVector<CgOperand, 2> Ops{
      CgOperand::createRegOperand(R, true),
      CgOperand::createImmOperand(static_cast<int64_t>(Imm)),
  };
  MF.createCgInstruction(BB, TII.get(X86::MOV64ri), Ops);
  CgRegister UseR = MF.getRegInfo().createVirtualRegister(&X86::GR64RegClass);
  MF.createCgInstruction(BB, TII.get(TargetOpcode::COPY), R, UseR);
  return R;
}

void emitCondBr(CgFunction &MF, CgBasicBlock &BB, CgBasicBlock *Target,
                X86::CondCode CC) {
  const auto &TII = MF.getTargetInstrInfo();
  SmallVector<CgOperand, 2> Ops{
      CgOperand::createMBB(Target),
      CgOperand::createImmOperand(CC),
  };
  MF.createCgInstruction(BB, TII.get(X86::JCC_1), Ops);
  BB.addSuccessorWithoutProb(Target);
}

void emitUncondBr(CgFunction &MF, CgBasicBlock &BB, CgBasicBlock *Target) {
  const auto &TII = MF.getTargetInstrInfo();
  SmallVector<CgOperand, 1> Ops{CgOperand::createMBB(Target)};
  MF.createCgInstruction(BB, TII.get(X86::JMP_1), Ops);
  BB.addSuccessorWithoutProb(Target);
}

void emitRet(CgFunction &MF, CgBasicBlock &BB) {
  const auto &TII = MF.getTargetInstrInfo();
  SmallVector<CgOperand, 0> Ops;
  MF.createCgInstruction(BB, TII.get(X86::RET64), Ops);
}

void runCgLoopOpt(CgFunction &MF) {
  CgDominatorTree DomTree(MF);
  CgLoopInfo Loops(MF);
  X86CgLoopOpt LoopOpt(MF);
}

} // namespace

#if defined(ZEN_BUILD_TARGET_X86_64) && defined(ZEN_BUILD_PLATFORM_LINUX) &&   \
    !defined(ZEN_ENABLE_LINUX_PERF) &&                                         \
    !defined(ZEN_ENABLE_MULTIPASS_JIT_LOGGING)
#ifndef ZEN_ENABLE_DWASM
TEST(X86CgLowering, PairPointerWalkKeepsBothEarlyExits) {
  enum Variant { Fallthrough, ExplicitMiss, OtherCursor, OtherTest, Inverted };
  for (Variant V :
       {Fallthrough, ExplicitMiss, OtherCursor, OtherTest, Inverted}) {
    SCOPED_TRACE(V);
    CompileContext Ctx;
    Ctx.Lazy = true;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, Ctx.VoidType, {}));
    F.appendBlock(F.createBasicBlock());
    CgFunction MF(Ctx, F);
    auto *Header = MF.createCgBasicBlock();
    auto *Latch = MF.createCgBasicBlock();
    auto *Miss = MF.createCgBasicBlock();
    auto *Hit = MF.createCgBasicBlock();
    MF.appendCgBasicBlock(Header);
    MF.appendCgBasicBlock(Latch);
    MF.appendCgBasicBlock(V == ExplicitMiss ? Hit : Miss);
    MF.appendCgBasicBlock(V == ExplicitMiss ? Miss : Hit);
    auto Reg = [](unsigned R) { return CgOperand::createRegOperand(R, false); };
    auto Def = [](unsigned R) { return CgOperand::createRegOperand(R, true); };
    auto Imm = [](int I) { return CgOperand::createImmOperand(I); };
    auto Emit = [&](CgBasicBlock *BB, unsigned Op,
                    SmallVector<CgOperand, 6> Ops) {
      MF.createCgInstruction(*BB, MF.getTargetInstrInfo().get(Op), Ops);
    };
    Emit(Header, X86::MOV32rm,
         {Def(X86::ESI), Reg(X86::RAX), Imm(1), Reg(X86::RBX), Imm(4), Reg(0)});
    Emit(Header, X86::MOVZX32rm16,
         {Def(X86::ESI), Reg(X86::RAX), Imm(1), Reg(X86::RSI), Imm(0), Reg(0)});
    Emit(Header, X86::CMP32rr, {Reg(X86::ESI), Reg(X86::EDX)});
    emitCondBr(MF, *Header, Hit, X86::COND_E);
    Header->addSuccessorWithoutProb(Latch);
    Emit(Latch, X86::MOV32rm,
         {Def(X86::EBX), Reg(X86::RAX), Imm(1),
          Reg(V == OtherCursor ? X86::RCX : X86::RBX), Imm(0), Reg(0)});
    Emit(Latch, X86::TEST32rr,
         {Reg(X86::EBX), Reg(V == OtherTest ? X86::ECX : X86::EBX)});
    emitCondBr(MF, *Latch, Header, V == Inverted ? X86::COND_E : X86::COND_NE);
    if (V == ExplicitMiss)
      emitUncondBr(MF, *Latch, Miss);
    else
      Latch->addSuccessorWithoutProb(Miss);
    emitRet(MF, *Miss);
    emitRet(MF, *Hit);
    auto &MC = Ctx.getMCLowering();
    MC.runOnCgFunction(MF, 1);
    ASSERT_TRUE(MC.hasDirectText());
    const auto &Bytes = Ctx.getObjBuffer();
    auto Dest = [&](int Pos) { return Pos + 2 + int8_t(Bytes[Pos + 1]); };
    // Each iteration has a 10-byte key check, JE, 5-byte latch and Jcc.
    if (V == Fallthrough || V == ExplicitMiss) {
      ASSERT_EQ(Bytes.size(), V == ExplicitMiss ? 42u : 40u);
      EXPECT_EQ(uint8_t(Bytes[10]), 0x74);
      EXPECT_EQ(uint8_t(Bytes[17]), 0x74);
      EXPECT_EQ(Dest(10), V == ExplicitMiss ? 40 : 39);
      EXPECT_EQ(Dest(17), V == ExplicitMiss ? 41 : 38);
      EXPECT_EQ(Dest(29), Dest(10));
      EXPECT_EQ(uint8_t(Bytes[36]), 0x75);
      EXPECT_EQ(Dest(36), 0);
    } else {
      ASSERT_EQ(Bytes.size(), 21u);
      EXPECT_EQ(Dest(17), 0);
    }
    Ctx.finalize();
    finishLitmus(F);
  }
}

TEST(X86CgLowering, CheckpointNeedsPrivateEntryAndDeadRegisters) {
  enum Variant {
    Valid,
    Wide,
    SingleResult,
    HighRegs,
    Live,
    Reload,
    ReadBeforeReload,
    SideExit,
    ExtraEntry,
    OtherBase
  };
  for (auto V : {Valid, Wide, SingleResult, HighRegs, Live, Reload,
                 ReadBeforeReload, SideExit, ExtraEntry, OtherBase}) {
    SCOPED_TRACE(V);
    CompileContext Ctx;
    Ctx.Lazy = true;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, Ctx.VoidType, {}));
    F.appendBlock(F.createBasicBlock());
    CgFunction MF(Ctx, F);
    auto Block = [&]() {
      auto *B = MF.createCgBasicBlock();
      MF.appendCgBasicBlock(B);
      return B;
    };
    auto *Entry = Block(), *Head = Block(), *Latch = Block(), *Init = Block(),
         *Loop = Block(), *Exit = Block();
    auto Reg = [](unsigned R) { return CgOperand::createRegOperand(R, false); };
    auto Def = [](unsigned R) { return CgOperand::createRegOperand(R, true); };
    auto Imm = [](int I) { return CgOperand::createImmOperand(I); };
    auto Emit = [&](CgBasicBlock *BB, unsigned Op,
                    SmallVector<CgOperand, 6> Ops) {
      MF.createCgInstruction(*BB, MF.getTargetInstrInfo().get(Op), Ops);
    };
    Emit(Entry, X86::MOV32rr, {Def(X86::EBX), Reg(X86::R13D)});
    if (V == ExtraEntry)
      emitCondBr(MF, *Entry, Init, X86::COND_E);
    Entry->addSuccessorWithoutProb(Head);
    Emit(Head, X86::MOV32rm,
         {Def(X86::ESI), Reg(X86::R10), Imm(1), Reg(X86::RBX),
          Imm(V == Wide ? 4096 : 4), Reg(0)});
    Emit(Head, X86::MOVZX32rm8,
         {Def(X86::ESI), Reg(X86::R10), Imm(1), Reg(X86::RSI),
          Imm(V == Wide ? 1024 : 0), Reg(0)});
    Emit(Head, X86::CMP32rr, {Reg(X86::ESI), Reg(X86::EDX)});
    emitCondBr(MF, *Head, Init, X86::COND_E);
    Head->addSuccessorWithoutProb(Latch);
    Emit(Latch, X86::MOV32rm,
         {Def(X86::EBX), Reg(X86::R10), Imm(1), Reg(X86::RBX), Imm(0), Reg(0)});
    Emit(Latch, X86::TEST32rr, {Reg(X86::EBX), Reg(X86::EBX)});
    emitCondBr(MF, *Latch, Head, X86::COND_NE);
    Latch->addSuccessorWithoutProb(Init);
    Emit(Init, X86::XOR32rr, {Def(X86::R9D), Reg(X86::R9D), Reg(X86::R9D)});
    Init->addSuccessorWithoutProb(Loop);
    const auto Base = V == OtherBase ? X86::RDI : X86::R10;
    const bool Single = V == SingleResult || V == HighRegs;
    const auto Saved = V == HighRegs ? X86::R15D : X86::EDX;
    Emit(Loop, X86::MOV32rr, {Def(Saved), Reg(X86::R13D)});
    if (!Single)
      Emit(Loop, X86::MOV32rr, {Def(X86::R14D), Reg(X86::R13D)});
    Emit(Loop, X86::MOV32rm,
         {Def(X86::R13D), Reg(Base), Imm(1), Reg(X86::R13), Imm(0), Reg(0)});
    Emit(Loop, X86::MOV32mr,
         {Reg(Base), Imm(1), Reg(V == HighRegs ? X86::R15 : X86::RDX), Imm(0),
          Reg(0), Reg(X86::R9D)});
    Emit(Loop, X86::MOV32rr, {Def(X86::R9D), Reg(Saved)});
    Emit(Loop, X86::TEST32rr, {Reg(X86::R13D), Reg(X86::R13D)});
    emitCondBr(MF, *Loop, Loop, X86::COND_NE);
    Loop->addSuccessorWithoutProb(Exit);
    if (!Single)
      Emit(Exit, X86::MOV32rr, {Def(X86::EAX), Reg(X86::R8D)});
    if (V == Reload || V == ReadBeforeReload)
      Emit(Exit, X86::MOV64rm,
           {Def(X86::R11), Reg(V == Reload ? X86::RBP : X86::R11), Imm(1),
            Reg(0), Imm(-8), Reg(0)});
    if (V == SideExit) {
      auto *Taken = Block();
      emitCondBr(MF, *Exit, Taken, X86::COND_E);
      Emit(Taken, X86::MOV32rr, {Def(X86::EAX), Reg(X86::R11D)});
      emitRet(MF, *Taken);
    }
    if (V == Live || V == Reload || V == ReadBeforeReload)
      Emit(Exit, X86::MOV32rr, {Def(X86::EAX), Reg(X86::R11D)});
    emitRet(MF, *Exit);
    auto &MC = Ctx.getMCLowering();
    MC.runOnCgFunction(MF, 1);
    ASSERT_TRUE(MC.hasDirectText());
    const auto &Bytes = Ctx.getObjBuffer();
    // cmp r13d,r11d / jne +3 / mov r13d,r11d
    const unsigned char Guard[] = {0x45, 0x39, 0xdd, 0x75, 3, 0x45, 0x89, 0xdd};
    const auto *Begin = reinterpret_cast<const unsigned char *>(Bytes.data());
    const auto *End = Begin + Bytes.size();
    const bool Expected = V == Valid || V == Wide || Single || V == Reload;
    auto Find = [&](const auto &Pattern) {
      return std::search(Begin, End, std::begin(Pattern), std::end(Pattern));
    };
    EXPECT_EQ(Find(Guard) != End, Expected);
    // The first four hops save the cursor above the byte countdown.
    const unsigned char Pack[] = {0x49, 0xc1, 0xe3, 0x20, 0x41, 0xc6, 0xc3, 4};
    const unsigned char Unpack[] = {0x49, 0xc1, 0xeb, 0x20};
    EXPECT_EQ(Find(Pack) != End, Expected);
    EXPECT_EQ(Find(Unpack) != End, Expected);
    if (Single) {
      // TEST r13d / MOV r9d,saved / JE. With only extended registers
      // the direct return is too far, so keep the normal exit copy.
      const unsigned char Peel[] = {
          0x45, 0x85,
          0xed, static_cast<unsigned char>(V == HighRegs ? 0x45 : 0x41),
          0x89, static_cast<unsigned char>(V == HighRegs ? 0xf9 : 0xd1),
          0x74};
      const auto *At = Find(Peel);
      ASSERT_GT(End - At, 7);
      ASSERT_GT(End - At, 8 + At[7]);
      EXPECT_EQ(At[8 + At[7]], V == HighRegs ? 0x45 : 0xc3);
    }
    if (Expected) {
      // Both local backedges must reach the same load after widening
      // every hit and miss in the shared triple.
      const unsigned char Dec[] = {0x41, 0xfe, 0xcb, 0x75};
      const auto *Short = Find(Dec);
      ASSERT_GE(End - Short, 5);
      ASSERT_GE(End - Find(Pack), 13);
      const auto *Restart = Find(Pack) + sizeof(Pack);
      const auto Width = V == Wide ? 5 : 2;
      ASSERT_EQ(*Restart, V == Wide ? 0xe9 : 0xeb);
      int32_t Disp = int8_t(Restart[1]);
      if (V == Wide)
        Disp = llvm::support::endian::read32le(Restart + 1);
      const auto Target = Short - Begin + 5 + int8_t(Short[4]);
      ASSERT_GE(Target, 0);
      ASSERT_LT(Target, Short - Begin);
      EXPECT_EQ(Target, Restart - Begin + Width + Disp);
      EXPECT_EQ(Begin[Target], 0x41);
      EXPECT_EQ(Begin[Target + 1], 0x8b);
    }
    Ctx.finalize();
    finishLitmus(F);
  }
}

TEST(X86CgLowering, CrossLoopProofTransitions) {
  constexpr auto Positions = LoopProofPolicy::positions();
  constexpr auto Summaries = LoopProofPolicy::summaries();
  EXPECT_EQ(Positions.Price.usesToRepay(), 1u);
  EXPECT_EQ(Summaries.Price.usesToRepay(), 2u);
  EXPECT_EQ(Summaries.Price.usesToRepay(true), 1u);
  EXPECT_EQ(Positions.Price.usesToRepay(true), 1u);

  // A check on the final probe includes the in-flight request.
  EXPECT_FALSE(Positions.expire(true).accepts(30));
  EXPECT_TRUE(Positions.expire(true).accepts(31));
  EXPECT_FALSE(Positions.expire(false).accepts(31));
  EXPECT_TRUE(Positions.expire(false).accepts(32));
  EXPECT_FALSE(Positions.renew(4).accepts(11));
  EXPECT_TRUE(Positions.renew(4).accepts(12));
  EXPECT_FALSE(Positions.suffix(4).accepts(31));
  EXPECT_TRUE(Positions.suffix(4).accepts(32));
  EXPECT_EQ(Positions.resumeDepth(), 5u);
  EXPECT_EQ(Positions.sampleMask(), 60u);

  EXPECT_TRUE(Summaries.admit().accepts(7));
  EXPECT_FALSE(Summaries.admit().accepts(8));
  EXPECT_FALSE(Summaries.relearnForeign().accepts(2));
  EXPECT_TRUE(Summaries.relearnForeign().accepts(3));
  EXPECT_TRUE(Summaries.protect(true).accepts(7));
  EXPECT_FALSE(Summaries.protect(true).accepts(8));
  EXPECT_TRUE(Summaries.protect().accepts(47));
  EXPECT_FALSE(Summaries.protect().accepts(48));
  // An uninitialized stamp is old even for the largest signed countdown.
  EXPECT_FALSE(Summaries.protect().accepts(0u - 1u));
  EXPECT_FALSE(Summaries.protect().accepts(0u - 0x7fffffffu));
}

TEST(X86CgLowering, CrossLoopProofSavedLinks) {
  constexpr auto Plan = LoopProofPolicy::summaries();
  for (unsigned Saved = 0; Saved <= 40; ++Saved) {
    for (unsigned Uses = 0; Uses <= 6; ++Uses) {
      for (bool Reduced : {false, true}) {
        EXPECT_EQ(Plan.repaid(Saved, Uses, Reduced),
                  Saved >= 8 &&
                      (Uses >= 2 || (Uses == 1 && Reduced && Saved >= 16)));
      }
    }
  }
  EXPECT_FALSE(WalkProofPolicy::sharedExpiry().accepts(126));
  EXPECT_TRUE(WalkProofPolicy::sharedExpiry().accepts(127));
  EXPECT_EQ(WalkProofPolicy::ReplayHorizon, 8u);
  EXPECT_FALSE(WalkProofPolicy::skipReplay().accepts(118));
  EXPECT_TRUE(WalkProofPolicy::skipReplay().accepts(119));
  EXPECT_FALSE(Plan.repaid(0, UINT32_MAX, true));
  EXPECT_FALSE(Plan.repaid(UINT32_MAX, 1, false));
  EXPECT_TRUE(Plan.repaid(UINT32_MAX, 2, false));
}

TEST(X86CgLowering, LoopProofMaintenancePrices) {
  using Action = LoopProofPolicy::Action;
  constexpr auto S = LoopProofPolicy::summaries();
  constexpr auto P = LoopProofPolicy::positions();
  EXPECT_EQ(S.Price.debit(Action::Retain), 0u);
  EXPECT_EQ(S.Price.debit(Action::Replace), 16u);
  EXPECT_EQ(P.Price.debit(Action::Replace), 3u);
  EXPECT_FALSE(P.protect().accepts(0));
  EXPECT_FALSE(S.stampSpare().accepts(1));
  EXPECT_TRUE(S.stampSpare().accepts(2));
  EXPECT_FALSE(S.reconsider().accepts(3));
  EXPECT_TRUE(S.reconsider().accepts(4));
  EXPECT_TRUE(S.reconsider().accepts(0u - 1u));
  for (auto A : {Action::Repair, Action::Invalidate}) {
    EXPECT_FALSE(S.maintain(A, true).accepts(30));
    EXPECT_TRUE(S.maintain(A, true).accepts(31));
    EXPECT_FALSE(S.maintain(A, false).accepts(31));
    EXPECT_TRUE(S.maintain(A, false).accepts(32));
  }
  EXPECT_EQ(S.maintain(Action::Retain, false).Threshold, S.Trial);
  EXPECT_EQ(P.maintain(Action::Retain, false).Threshold, P.Trial);
  EXPECT_EQ(S.maintain(Action::Replace, false).Threshold, 21u);
}

TEST(X86CgLowering, ClassifyLoopProofWrites) {
  using Effect = LoopProofFields::Effect;
  // Exhaust all byte starts, including a wrapping record and layouts
  // where the key overlaps the link. The oracle compares single bytes.
  for (unsigned Shift : {3u, 4u, 5u, 6u}) {
    const unsigned Stride = 1u << Shift;
    for (unsigned Link : {0u, Stride - 2}) {
      for (unsigned Key = 0; Key < Stride; ++Key) {
        const LoopProofFields Fields{Link, Key};
        for (unsigned I = 0; I < Stride; ++I) {
          auto Overlaps = [&](unsigned Start) {
            for (unsigned A = 0; A < 4; ++A)
              for (unsigned B = 0; B < 4; ++B)
                if ((I + A) % Stride == (Start + B) % Stride)
                  return true;
            return false;
          };
          auto Expected = Effect::Invalidate;
          if (!Overlaps(Link))
            Expected = I == Key        ? Effect::ReplaceKey
                       : Overlaps(Key) ? Effect::Invalidate
                                       : Effect::Preserve;
          EXPECT_EQ(Fields.classify(I, Shift), Expected);
          EXPECT_EQ(Fields.classify(I - Stride, Shift), Expected);
          // The 32-bit BT projection may conservatively discard a proof.
          if (Fields.classify(I, std::min(Shift, 5u)) == Effect::Preserve)
            EXPECT_EQ(Expected, Effect::Preserve);
        }
      }
    }
  }
  const LoopProofFields Fields{0, 4};
  EXPECT_EQ(Fields.classify(4, 32), Effect::Invalidate);
  EXPECT_EQ(Fields.classify(0x80000004u, 31), Effect::ReplaceKey);
}

TEST(X86CgLowering, ScopeWalkProofBudget) {
  for (bool Retain : {false, true})
    for (bool Derived : {false, true})
      for (bool Carry : {false, true}) {
        const auto Policy = WalkProofPolicy::select(Retain, Derived, Carry);
        EXPECT_EQ(Policy.CrossRoot, Retain && !Derived);
        EXPECT_EQ(Policy.KeepPosition, Retain && !Derived && Carry);
        const auto ReadOnly = Policy.admission(false);
        EXPECT_EQ(ReadOnly.deferred(), Policy.KeepPosition);
        EXPECT_EQ(ReadOnly.positionsFirst(true), Policy.KeepPosition);
        EXPECT_FALSE(ReadOnly.positionsFirst(false));
        EXPECT_FALSE(Policy.admission(true).deferred());
        EXPECT_FALSE(Policy.admission(true).positionsFirst(true));
        EXPECT_FALSE(Policy.sampleOutput(false));
        EXPECT_EQ(Policy.sampleOutput(true), Retain && !Derived && Carry);
        EXPECT_EQ(Policy.historyLimit(),
                  Policy.KeepPosition ? 1856u : Policy.byteLimit());
        EXPECT_EQ(Policy.byteLimit(), !Retain || Derived ? 1536u
                                      : Carry            ? 1744u
                                                         : 1552u);
      }
}

TEST(X86CgLowering, ReuseOnlyCompletedImmutableLinearProbes) {
  enum Variant {
    Array,
    Wrapped,
    FoldedStop,
    LiveUpper,
    RingBeyond,
    SparseMask,
    LiveHistory,
    BeyondInitial,
    Displaced,
    NonUnit,
    AliasStore,
    LiveVector,
    WrongIndex,
    ReadFlags,
    ChangedLimit,
    CursorAlias,
    NoMemory
  };
  for (auto V :
       {Array, Wrapped, FoldedStop, LiveUpper, RingBeyond, SparseMask,
        LiveHistory, BeyondInitial, Displaced, NonUnit, AliasStore, LiveVector,
        WrongIndex, ReadFlags, ChangedLimit, CursorAlias, NoMemory}) {
    SCOPED_TRACE(V);
    CompileContext Ctx;
    Ctx.Lazy = true;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, Ctx.VoidType, {}));
    F.appendBlock(F.createBasicBlock());
    CgFunction MF(Ctx, F);
    auto Block = [&]() {
      auto *B = MF.createCgBasicBlock();
      MF.appendCgBasicBlock(B);
      return B;
    };
    auto *Entry = Block(), *Outer = Block(), *Scan = Block(),
         *Empty = (V >= Wrapped && V <= SparseMask) ? Block() : nullptr,
         *Step = Block(), *Tail = Block(), *End = Block();
    auto Reg = [](unsigned R) { return CgOperand::createRegOperand(R, false); };
    auto Def = [](unsigned R) { return CgOperand::createRegOperand(R, true); };
    auto Imm = [](int I) { return CgOperand::createImmOperand(I); };
    auto Emit = [&](CgBasicBlock *B, unsigned Op,
                    SmallVector<CgOperand, 6> Ops) {
      MF.createCgInstruction(*B, MF.getTargetInstrInfo().get(Op), Ops);
    };
    Emit(Entry, X86::MOV64rm,
         {Def(X86::RAX), Reg(X86::RDI), Imm(1), Reg(0), Imm(320), Reg(0)});
    Entry->addSuccessorWithoutProb(Outer);
    Emit(Outer, X86::MOV32rm,
         {Def(X86::EDI), Reg(X86::RAX), Imm(1), Reg(X86::RSI), Imm(8), Reg(0)});
    Emit(Outer, X86::MOV32rm,
         {Def(X86::EDX), Reg(X86::RAX), Imm(1), Reg(X86::RSI), Imm(4), Reg(0)});
    Outer->addSuccessorWithoutProb(Scan);
    Emit(Scan, X86::MOV32rm,
         {Def(X86::ECX), Reg(X86::RAX), Imm(1),
          Reg(V == WrongIndex ? X86::R8 : X86::RDX),
          Imm(V == Displaced || V == RingBeyond ? 65535 : 0), Reg(0)});
    Emit(Scan, X86::CMP32rr,
         {Reg(X86::ECX), Reg(V == CursorAlias ? X86::EDX : X86::EDI)});
    emitCondBr(MF, *Scan, Tail, X86::COND_E);
    Scan->addSuccessorWithoutProb(Empty ? Empty : Step);
    if (Empty) {
      Emit(Empty, X86::TEST32rr, {Reg(X86::ECX), Reg(X86::ECX)});
      emitCondBr(MF, *Empty, Tail, X86::COND_E);
      Empty->addSuccessorWithoutProb(Step);
    }
    Emit(Step, X86::LEA64_32r,
         {Def(X86::EDX), Reg(X86::RDX), Imm(1), Reg(0),
          Imm(V == NonUnit ? 8 : 4), Reg(0)});
    if (Empty)
      Emit(Step, X86::AND32ri,
           {Def(X86::EDX), Reg(X86::EDX), Imm(V == SparseMask ? 1015 : 1023)});
    if (V == ChangedLimit)
      Emit(Step, X86::CMP32rr, {Reg(X86::EDX), Reg(X86::ESI)});
    else if (V != FoldedStop)
      Emit(Step, X86::CMP32ri,
           {Reg(X86::EDX), Imm(V == BeyondInitial ? 65540 : 512)});
    emitCondBr(MF, *Step, Scan, X86::COND_NE);
    Step->addSuccessorWithoutProb(Tail);
    if (V == AliasStore)
      Emit(Tail, X86::MOV32mr,
           {Reg(X86::RAX), Imm(1), Reg(X86::RDX), Imm(0), Reg(0),
            Reg(X86::EDI)});
    if (V == ReadFlags)
      Emit(Tail, X86::SETCCr, {Def(X86::CL), Imm(X86::COND_E)});
    Emit(Tail, X86::LEA64_32r,
         {Def(X86::ESI), Reg(X86::RSI), Imm(1), Reg(0), Imm(-1), Reg(0)});
    Emit(Tail, X86::TEST32rr, {Reg(X86::ESI), Reg(X86::ESI)});
    emitCondBr(MF, *Tail, Outer, X86::COND_NE);
    Tail->addSuccessorWithoutProb(End);
    if (V == LiveVector)
      Emit(End, X86::MOVPQI2QIrr, {Def(X86::RAX), Reg(X86::XMM4)});
    if (V == LiveUpper)
      Emit(End, X86::MOVPQI2QIrr, {Def(X86::RAX), Reg(X86::XMM9)});
    if (V == LiveHistory)
      Emit(End, X86::MOVPQI2QIrr, {Def(X86::RAX), Reg(X86::XMM8)});
    emitRet(MF, *End);
    auto &MC = Ctx.getMCLowering();
    MC.runOnCgFunction(MF, 1, {320u, V == NoMemory ? 0u : 1u});
    ASSERT_TRUE(MC.hasDirectText());
    const auto &Bytes = Ctx.getObjBuffer();
    const auto *Begin = reinterpret_cast<const unsigned char *>(Bytes.data());
    const auto *Finish = Begin + Bytes.size();
    auto Contains = [&](const auto &Pattern) {
      return std::search(Begin, Finish, std::begin(Pattern),
                         std::end(Pattern)) != Finish;
    };
    // Save both inputs. Restore both the cursor and the last loaded word.
    const unsigned char Inputs[] = {0x66, 0x0f, 0x6e, 0xc2,
                                    0x66, 0x0f, 0x6e, 0xcf};
    const unsigned char LastWord[] = {0x66, 0x0f, 0x7e, 0xd9};
    const unsigned char Distance[] = {0x81, 0xe1, 0xff, 0x03, 0, 0};
    // A busy extra register preserves the compact adjacent-only plan.
    EXPECT_EQ(Contains(Inputs), V == LiveHistory);
    EXPECT_EQ(Contains(LastWord), V == LiveHistory);
    const bool Wide = V == Array || Empty || V == BeyondInitial ||
                      V == Displaced || V == NonUnit;
    const unsigned char PushTag[] = {0x66, 0x0f, 0x73, 0xf8, 0x04};
    const unsigned char Output[] = {0x66, 0x0f, 0x7e, 0xe9};
    const unsigned char Sample[] = {0xf7, 0xc6, 0x3c, 0, 0, 0};
    EXPECT_EQ(Contains(PushTag), Wide);
    EXPECT_EQ(Contains(Output), Wide);
    EXPECT_EQ(Contains(Sample), Wide);
    // The ring needs an extra temporary and a gap-free wrap mask.
    const bool Ring = V == Wrapped || V == FoldedStop;
    const unsigned char Group[] = {0xf3, 0x0f, 0x6f, 0x3c, 0x10};
    const unsigned char Pack[] = {0x66, 0x41, 0x0f, 0x6b, 0xf9};
    EXPECT_EQ(Contains(Group), V == Array || Ring);
    EXPECT_EQ(Contains(Pack), Ring);
    const unsigned char Aligned[] = {0xf7, 0xc1, 3, 0, 0, 0, 0x0f, 0x85};
    const unsigned char Pay[] = {0x83, 0xf9, 31, 0x0f, 0x86};
    // A full renewal skips the SHR/SUB used for shorter intervals.
    const unsigned char Full[] = {0x83, 0xf9, 127, 0x0f, 0x87};
    const unsigned char Partial[] = {0xc1, 0xe9, 0x02, 0x83, 0xe9, 0x20};
    const unsigned char InRing[] = {0x81, 0xfa, 0xff, 3, 0, 0, 0x0f, 0x87};
    EXPECT_EQ(Contains(Aligned), V == Array || Ring);
    EXPECT_EQ(Contains(Pay), V == Array || Ring);
    EXPECT_EQ(Contains(Full), V == Array || Ring);
    EXPECT_EQ(Contains(Partial), V == Array || Ring);
    EXPECT_EQ(Contains(InRing), Ring);
    const unsigned char KeepAnchor[] = {0x66, 0x0f, 0x70, 0xc0, 0xe1,
                                        0x66, 0x0f, 0x70, 0xc9, 0x90};
    EXPECT_EQ(Contains(KeepAnchor), V == Array || Ring);
    const unsigned char FirstByte[] = {0x0f, 0xbc, 0xc9};
    EXPECT_EQ(Contains(FirstByte), V == Array || Ring);
    EXPECT_EQ(Contains(Distance), Empty && V != SparseMask);
  }
}

TEST(X86CgLowering, SharedLookupRequiresDeadProbeOutputs) {
  enum Variant {
    Eligible,
    PatchKey,
    PatchLink,
    PartialKey,
    LivePatch,
    ChangedKey,
    DisjointStore,
    ReadBeforeStore,
    LiveR10,
    LiveBoth,
    RedefineAddress,
    LatchAddress,
    LatchValue,
    PrefixAddress,
    PrefixValue,
    ExitAddress,
    ExitValue,
    PreservedAddress
  };
  for (auto V : {Eligible, PatchKey, PatchLink, PartialKey, LivePatch,
                 ChangedKey, DisjointStore, ReadBeforeStore, LiveR10, LiveBoth,
                 RedefineAddress, LatchAddress, LatchValue, PrefixAddress,
                 PrefixValue, ExitAddress, ExitValue, PreservedAddress}) {
    SCOPED_TRACE(V);
    const bool Patch = V >= PatchKey && V <= ChangedKey;
    const bool Output = Patch || V == DisjointStore || V == ReadBeforeStore;
    const bool FullBank = V == Eligible || V == DisjointStore;
    CompileContext Ctx;
    Ctx.Lazy = true;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, Ctx.VoidType, {}));
    F.appendBlock(F.createBasicBlock());
    CgFunction MF(Ctx, F);
    auto Block = [&]() {
      auto *B = MF.createCgBasicBlock();
      MF.appendCgBasicBlock(B);
      return B;
    };
    auto *Entry = Block(), *Pre = Block(), *Outer = Block(), *Scan = Block(),
         *Step = Block(), *Latch = Block(), *Exit = Block();
    auto Reg = [](unsigned R) { return CgOperand::createRegOperand(R, false); };
    auto Def = [](unsigned R) { return CgOperand::createRegOperand(R, true); };
    auto Imm = [](int I) { return CgOperand::createImmOperand(I); };
    auto Emit = [&](CgBasicBlock *B, unsigned Op,
                    SmallVector<CgOperand, 6> Ops) {
      MF.createCgInstruction(*B, MF.getTargetInstrInfo().get(Op), Ops);
    };
    Emit(Entry, X86::MOV64rm,
         {Def(X86::RAX), Reg(X86::RDI), Imm(1), Reg(0), Imm(320), Reg(0)});
    Entry->addSuccessorWithoutProb(Pre);
    Emit(Pre, X86::MOV32rr, {Def(X86::R9D), Reg(X86::EDX)});
    Pre->addSuccessorWithoutProb(Outer);
    // Load an independent root and key. A full-width definition before
    // the first prefix read kills the previous scan's address.
    if (V == RedefineAddress)
      Emit(Outer, X86::MOV32rr, {Def(X86::ECX), Reg(X86::R10D)});
    const unsigned Index = V == PrefixValue ? X86::RSI
                           : (V == PrefixAddress || V == RedefineAddress)
                               ? X86::RCX
                               : X86::R8;
    Emit(Outer, X86::MOV32rm,
         {Def(X86::EDI), Reg(X86::RAX), Imm(1), Reg(Index), Imm(0), Reg(0)});
    Emit(Outer, X86::MOV32rm,
         {Def(X86::EDX), Reg(X86::RAX), Imm(1), Reg(Index), Imm(4), Reg(0)});
    Outer->addSuccessorWithoutProb(Scan);
    const unsigned Addr = V == PreservedAddress ? X86::EBX : X86::ECX;
    const unsigned Scaled = V == PreservedAddress ? X86::RBX : X86::RCX;
    Emit(Scan, X86::MOV32rr, {Def(Addr), Reg(X86::EDI)});
    Emit(Scan, X86::SHL32ri, {Def(Addr), Reg(Addr), Imm(Output ? 4 : 3)});
    Emit(Scan, X86::MOV32rm,
         {Def(X86::ESI), Reg(X86::RAX), Imm(1), Reg(Scaled), Imm(4), Reg(0)});
    Emit(Scan, X86::CMP32rr, {Reg(X86::ESI), Reg(X86::EDX)});
    emitCondBr(MF, *Scan, Latch, X86::COND_E);
    Scan->addSuccessorWithoutProb(Step);
    Emit(Step, X86::MOV32rm,
         {Def(X86::EDI), Reg(X86::RAX), Imm(1), Reg(Scaled), Imm(0), Reg(0)});
    Emit(Step, X86::TEST32rr, {Reg(X86::EDI), Reg(X86::EDI)});
    emitCondBr(MF, *Step, Scan, X86::COND_NE);
    Step->addSuccessorWithoutProb(Latch);
    if (Output) {
      if (V == ReadBeforeStore || V == LivePatch)
        Emit(Latch, X86::MOV32rr, {Def(X86::R8D), Reg(Addr)});
      Emit(Latch, X86::MOV32rr, {Def(Addr), Reg(X86::EDI)});
      Emit(Latch, X86::SHL32ri, {Def(Addr), Reg(Addr), Imm(4)});
      if (V == ChangedKey)
        Emit(Latch, X86::MOV32rr, {Def(X86::EDX), Reg(X86::R9D)});
      const int Offset = V == PatchLink    ? 0
                         : V == PartialKey ? 5
                         : Patch           ? 4
                                           : 8;
      Emit(Latch, X86::MOV32mr,
           {Reg(X86::RAX), Imm(1), Reg(Scaled), Imm(Offset), Reg(0),
            Reg(Patch ? X86::EDX : X86::R9D)});
    }
    if (V == LatchAddress || V == LatchValue)
      Emit(Latch, X86::MOV32rr,
           {Def(X86::R8D), Reg(V == LatchAddress ? X86::ECX : X86::ESI)});
    Emit(Latch, X86::LEA64_32r,
         {Def(X86::R9D), Reg(X86::R9), Imm(1), Reg(0), Imm(-1), Reg(0)});
    Emit(Latch, X86::TEST32rr, {Reg(X86::R9D), Reg(X86::R9D)});
    emitCondBr(MF, *Latch, Outer, X86::COND_NE);
    Latch->addSuccessorWithoutProb(Exit);
    if (V == ExitAddress || V == ExitValue)
      Emit(Exit, X86::MOV32rr,
           {Def(X86::R8D), Reg(V == ExitAddress ? X86::ECX : X86::ESI)});
    if (V == LiveR10 || V == LiveBoth)
      Emit(Exit, X86::MOV32rr, {Def(X86::EAX), Reg(X86::R10D)});
    if (V == LiveBoth)
      Emit(Exit, X86::MOV32rr, {Def(X86::EDX), Reg(X86::R11D)});
    emitRet(MF, *Exit);
    auto &MC = Ctx.getMCLowering();
    MC.runOnCgFunction(MF, 1, {320u, 1u});
    ASSERT_TRUE(MC.hasDirectText());
    const auto &Bytes = Ctx.getObjBuffer();
    const auto *Begin = reinterpret_cast<const unsigned char *>(Bytes.data());
    const auto *Finish = Begin + Bytes.size();
    auto Contains = [&](const auto &Pattern) {
      return std::search(Begin, Finish, std::begin(Pattern),
                         std::end(Pattern)) != Finish;
    };
    // All variants must retain the baseline multiplicative filter.
    // Only the shared tier scales the result with imul esi,esi,3 and a shift.
    const unsigned char Filter[] = {0x69, 0xf6, 0xb9, 0x79, 0x37, 0x9e};
    const unsigned char Bank[] = {0x6b, 0xf6, 0x03, 0xc1, 0xee, 0x06};
    const unsigned char WideBank[] = {0x6b, 0xf6, 0x03, 0xc1, 0xee, 0x05};
    const unsigned char InsertHigh[] = {0xc4, 0x43, 0x2d, 0x46, 0xd2, 8};
    const unsigned char ReadHigh[] = {0xc4, 0x43, 0x7d, 0x39, 0xd2, 1};
    // Rotate bits 10..15 into the word index, then restore the key.
    const unsigned char InsertSecond[] = {0xc1, 0xce, 10,   0x48, 0x0f,
                                          0xab, 0xf7, 0xc1, 0xc6, 10};
    // Mask the word by the primary carry and test the same second bit.
    const unsigned char TestSecond[] = {0x48, 0x19, 0xf6, 0x48, 0x21,
                                        0xf1, 0x89, 0xd6, 0xc1, 0xee,
                                        10,   0x48, 0x0f, 0xa3, 0xf1};
    const unsigned char Clean[] = {0xc5, 0xf8, 0x77};
    llvm::StringMap<bool> Features;
    const bool Wide = (FullBank || V == PatchKey) &&
                      llvm::sys::getHostCPUFeatures(Features) &&
                      Features.lookup("avx") && Features.lookup("avx2");
    EXPECT_EQ(Contains(WideBank), Wide);
    EXPECT_EQ(Contains(InsertHigh), Wide);
    EXPECT_EQ(Contains(ReadHigh), Wide);
    EXPECT_EQ(Contains(InsertSecond), Wide);
    EXPECT_EQ(Contains(TestSecond), Wide);
    EXPECT_EQ(Contains(Clean), Wide);
    if (Patch) {
      EXPECT_FALSE(Contains(Bank));
      continue;
    }
    EXPECT_FALSE(Contains(WideBank) && Contains(Bank));
    const bool Shared = Contains(Bank) || Contains(WideBank);
    EXPECT_EQ(Contains(Filter), V != ReadBeforeStore);
    // The coarse projection uses SHR ESI,16 and a register BTS.
    // Never discard live terminal outputs to make this tier fit.
    const unsigned char Prefix[] = {0xc1, 0xee, 0x10};
    // PANDN XMM10,XMM15 clears the observed prefix in the complement.
    const unsigned char ClearPrefix[] = {0x66, 0x45, 0x0f, 0xdf, 0xd7};
    EXPECT_EQ(Shared, FullBank || V == RedefineAddress || V == LiveBoth ||
                          V == LiveR10);
    EXPECT_EQ(Contains(Prefix), Shared);
    // With two dead GPRs, BTR and BT must use the same 64-bit
    // projection. Never place it in a live register on fallback.
    const unsigned char WideClear[] = {0x49, 0x0f, 0xb3, 0xf3};
    const unsigned char WideTest[] = {0x49, 0x0f, 0xa3, 0xf3};
    EXPECT_EQ(Contains(WideClear), FullBank);
    EXPECT_EQ(Contains(WideTest), FullBank);
    EXPECT_EQ(Contains(ClearPrefix), Contains(Bank) && !FullBank);
    // MOVHLPS XMM10,XMM15 followed by MOVQ RSI,XMM10 reads the pair.
    const unsigned char MissPair[] = {0x45, 0x0f, 0x12, 0xd7, 0x66,
                                      0x4c, 0x0f, 0x7e, 0xd6};
    EXPECT_EQ(Contains(MissPair), Contains(Bank));
    // PSHUFD duplicates the low fingerprint half of XMM12. The
    // high half stores only the exact trial, read via MOVHLPS.
    const unsigned char Fold[] = {0x66, 0x45, 0x0f, 0x70, 0xd4, 0x44};
    const unsigned char Trial[] = {0x45, 0x0f, 0x12, 0xd4};
    EXPECT_EQ(Contains(Fold), V == LiveBoth);
    EXPECT_EQ(Contains(Trial), V == LiveBoth);
    const unsigned char Hot10[] = {0x45, 0x31, 0xd2};
    const unsigned char Hot11[] = {0x45, 0x31, 0xdb};
    EXPECT_EQ(Contains(Hot10), FullBank);
    EXPECT_EQ(Contains(Hot11), V == LiveR10 || V == RedefineAddress);
    Ctx.finalize();
    finishLitmus(F);
  }
}

TEST(X86CgLowering, ScopeLookupFactsByRootAndField) {
  enum Variant {
    Inline,
    Indirect,
    Indexed,
    IndexedIndirect,
    AddressAlias,
    WrongCursor,
    WrongLink,
    GuardedWrite,
    GuardedIndexed,
    GuardedCursor,
    WrongBase,
    ChangedCounter,
    UpdateJump,
    Writes,
    RootChange,
    LoadedRoot,
    IndexedRoot,
    OutputLatch,
    ComputedQuery,
    LoadedQuery,
    TwoBuckets,
    KeyBucket,
    OtherBucket,
    OverwriteValue,
    FullPrefix,
    CompactPrefix,
    WidePrefix,
    LiveTag,
    LivePending,
    LiveCredit,
    LiveCost,
    LiveHitKey,
    LiveHitCursor,
    LiveSavedTag,
    LiveSavedMask,
    LiveSavedTail,
    LiveSavedBound,
    LiveBound,
    Promote,
    WrongSuccessor,
    WrongHead,
    KeyStore,
    ClobberNode,
    Adjacent,
    OverlapKey,
    OverlapNext,
    Unaligned,
    DynamicField,
    LiveRepairXMM7,
    LiveRepairXMM9,
    LiveRepairXMM10,
    TwoUnknown,
    ScaledStore,
    LatchFlags,
    IndirectWrite,
    KeyAlias,
    LiveVector,
    WrongStep,
    NoMemory
  };
  for (auto V :
       {Inline,         Indirect,       Indexed,        IndexedIndirect,
        AddressAlias,   WrongCursor,    WrongLink,      GuardedWrite,
        GuardedIndexed, GuardedCursor,  WrongBase,      ChangedCounter,
        UpdateJump,     Writes,         RootChange,     LoadedRoot,
        IndexedRoot,    OutputLatch,    ComputedQuery,  LoadedQuery,
        KeyBucket,      OtherBucket,    OverwriteValue, FullPrefix,
        CompactPrefix,  WidePrefix,     LiveTag,        LivePending,
        LiveCredit,     LiveCost,       LiveHitKey,     LiveHitCursor,
        LiveSavedTag,   LiveSavedMask,  LiveSavedTail,  LiveSavedBound,
        LiveBound,      Promote,        WrongSuccessor, WrongHead,
        KeyStore,       ClobberNode,    Adjacent,       OverlapKey,
        OverlapNext,    Unaligned,      DynamicField,   TwoUnknown,
        ScaledStore,    LatchFlags,     IndirectWrite,  KeyAlias,
        LiveVector,     WrongStep,      NoMemory,       TwoBuckets,
        LiveRepairXMM7, LiveRepairXMM9, LiveRepairXMM10}) {
    SCOPED_TRACE(V);
    const bool Move = V == Promote || V == WrongSuccessor || V == WrongHead ||
                      V == KeyStore || V == ClobberNode;
    const bool IndexedWrite = V == GuardedIndexed || V == GuardedCursor;
    const bool ScratchCase =
        V == LiveRepairXMM7 || V == LiveRepairXMM9 || V == LiveRepairXMM10;
    const bool RuntimeIndex = ScratchCase || V == Unaligned ||
                              V == DynamicField || V == TwoUnknown ||
                              V == ScaledStore || V == LatchFlags;
    const bool Field = V == Adjacent || V == OverlapKey || V == OverlapNext ||
                       RuntimeIndex || V == IndirectWrite;
    const bool LiveBackup = V >= LiveSavedTag && V <= LiveBound;
    const bool Derived = V == KeyBucket || V == TwoBuckets;
    const bool Bucket = Derived || V == OtherBucket;
    const bool IndexedRootCase =
        Bucket || V == IndexedRoot || V == OutputLatch || V == ComputedQuery ||
        V == LoadedQuery || V == OverwriteValue || V == FullPrefix ||
        V == CompactPrefix || V == WidePrefix;
    const bool Retained =
        V == LoadedRoot || V == RootChange || IndexedRootCase || V == Adjacent;
    const bool Loaded = IndexedRootCase || LiveBackup || V == LoadedRoot ||
                        V == LiveTag || V == LivePending || V == LiveCredit ||
                        V == LiveCost || V == LiveHitKey || V == LiveHitCursor;
    const int Offset = V == OverlapKey     ? 7
                       : V == OverlapNext  ? 13
                       : V == DynamicField ? 16
                                           : 8;
    const bool Scaled = IndexedRootCase || Move || Field || V == Indexed ||
                        V == IndexedIndirect || V == AddressAlias ||
                        V == WrongCursor || V == WrongLink || IndexedWrite;
    const bool Guarded = Move || Field || V == GuardedWrite || IndexedWrite ||
                         V == WrongBase || V == ChangedCounter ||
                         V == UpdateJump;
    CompileContext Ctx;
    Ctx.Lazy = true;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, Ctx.VoidType, {}));
    F.appendBlock(F.createBasicBlock());
    CgFunction MF(Ctx, F);
    auto Block = [&]() {
      auto *B = MF.createCgBasicBlock();
      MF.appendCgBasicBlock(B);
      return B;
    };
    auto *Entry = Block(), *Pre = Block(), *Outer = Block(), *Scan = Block(),
         *Step = Block(), *Guard = Guarded ? Block() : nullptr,
         *Update = Guarded ? Block() : nullptr, *Tail = Block(), *End = Block();
    auto *Join = Guarded ? Guard : Tail;
    auto Reg = [](unsigned R) { return CgOperand::createRegOperand(R, false); };
    auto Def = [](unsigned R) { return CgOperand::createRegOperand(R, true); };
    auto Imm = [](int I) { return CgOperand::createImmOperand(I); };
    auto Emit = [&](CgBasicBlock *B, unsigned Op,
                    SmallVector<CgOperand, 6> Ops) {
      MF.createCgInstruction(*B, MF.getTargetInstrInfo().get(Op), Ops);
    };
    Emit(Entry, X86::MOV64rm,
         {Def(X86::RCX), Reg(X86::RDI), Imm(1), Reg(0), Imm(320), Reg(0)});
    Entry->addSuccessorWithoutProb(Pre);
    Emit(Pre, X86::MOV32rr, {Def(X86::R9D), Reg(X86::EDX)});
    Pre->addSuccessorWithoutProb(Outer);
    // Only a table indexed entirely by the current key makes a
    // same-key, different-root transition unreachable.
    if (Bucket) {
      Emit(Outer, X86::MOV32rr, {Def(X86::ESI), Reg(X86::R9D)});
      Emit(Outer, X86::AND32ri8,
           {Def(X86::ESI), Reg(X86::ESI), Imm(V == TwoBuckets ? 1 : 3)});
      if (V == OtherBucket)
        Emit(Outer, X86::MOV32rr, {Def(X86::ESI), Reg(X86::R8D)});
      Emit(Outer, X86::SHL32ri, {Def(X86::ESI), Reg(X86::ESI), Imm(2)});
    }
    if (Loaded)
      Emit(Outer, X86::MOV32rm,
           {Def(X86::EAX), Reg(X86::RCX), Imm(1), Reg(X86::RSI), Imm(0),
            Reg(0)});
    else
      Emit(Outer, X86::MOV32rr, {Def(X86::EAX), Reg(X86::ESI)});
    if (V == ComputedQuery)
      Emit(Outer, X86::LEA64_32r,
           {Def(X86::R8D), Reg(X86::RSI), Imm(1), Reg(0), Imm(20), Reg(0)});
    if (V == LoadedQuery)
      Emit(Outer, X86::MOV32rm,
           {Def(X86::R8D), Reg(X86::RCX), Imm(1), Reg(X86::RSI), Imm(16),
            Reg(0)});
    if (V == OverwriteValue)
      Emit(Outer, X86::MOV32rr, {Def(X86::EDX), Reg(X86::ESI)});
    // Grow the prefix until the entry can only fit compact history,
    // then until it must fall back to the proof without history.
    if (V == FullPrefix || V == WidePrefix || V == CompactPrefix)
      for (unsigned I = 0; I < (V == WidePrefix      ? 11u
                                : V == CompactPrefix ? 6u
                                                     : 4u);
           ++I)
        Emit(Outer, X86::LEA64_32r,
             {Def(X86::R8D), Reg(X86::RSI), Imm(1), Reg(0), Imm(1024), Reg(0)});
    Outer->addSuccessorWithoutProb(Scan);
    // A separate i32 address temporary must index both fields without
    // overwriting the logical cursor, comparison value or query.
    const unsigned Addr = V == AddressAlias ? X86::EDX : X86::EDI;
    const unsigned Index = !Scaled             ? X86::RAX
                           : V == AddressAlias ? X86::RDX
                                               : X86::RDI;
    if (Scaled) {
      Emit(Scan, X86::MOV32rr,
           {Def(Addr), Reg(V == WrongCursor ? X86::ESI : X86::EAX)});
      Emit(Scan, X86::SHL32ri,
           {Def(Addr), Reg(Addr),
            Imm(Field || Move || V == OutputLatch ? 4 : 3)});
    }
    Emit(Scan, X86::MOV32rm,
         {Def(X86::EDX), Reg(X86::RCX), Imm(1), Reg(Index), Imm(4), Reg(0)});
    if (V == Indirect || V == IndexedIndirect || V == IndirectWrite)
      Emit(Scan, X86::MOVZX32rm8,
           {Def(X86::EDX), Reg(X86::RCX), Imm(1), Reg(X86::RDX), Imm(0),
            Reg(0)});
    Emit(Scan, X86::CMP32rr,
         {Reg(X86::EDX),
          Reg(V == KeyAlias                            ? X86::EAX
              : V == ComputedQuery || V == LoadedQuery ? X86::R8D
                                                       : X86::R9D)});
    emitCondBr(MF, *Scan, Join, X86::COND_E);
    Scan->addSuccessorWithoutProb(Step);
    Emit(Step, X86::MOV32rm,
         {Def(X86::EAX), Reg(X86::RCX), Imm(1),
          Reg(V == WrongLink ? unsigned(X86::RAX) : Index), Imm(0), Reg(0)});
    Emit(Step, X86::TEST32rr, {Reg(X86::EAX), Reg(X86::EAX)});
    emitCondBr(MF, *Step, Scan, X86::COND_NE);
    Step->addSuccessorWithoutProb(Join);
    if (Guarded) {
      if (V == ClobberNode)
        Emit(Guard, X86::MOV32rr, {Def(X86::EAX), Reg(X86::EDX)});
      Emit(Guard, X86::TEST32rr, {Reg(X86::EAX), Reg(X86::EAX)});
      emitCondBr(MF, *Guard, Tail,
                 V == GuardedWrite || Move ? X86::COND_E : X86::COND_NE);
      Guard->addSuccessorWithoutProb(Update);
      if (Move) {
        Emit(Update, X86::MOV32rr, {Def(X86::EDI), Reg(X86::EAX)});
        Emit(Update, X86::SHL32ri, {Def(X86::EDI), Reg(X86::EDI), Imm(4)});
        Emit(Update, X86::MOV32rm,
             {Def(X86::EDX), Reg(X86::RCX), Imm(1), Reg(X86::RDI),
              Imm(V == WrongSuccessor ? 8 : 0), Reg(0)});
        Emit(Update, X86::SHL32ri, {Def(X86::R8D), Reg(X86::R8D), Imm(4)});
        Emit(Update, X86::MOV32mr,
             {Reg(X86::RCX), Imm(1), Reg(X86::R8), Imm(0), Reg(0),
              Reg(X86::EDX)});
        Emit(Update, X86::MOV32mr,
             {Reg(X86::RCX), Imm(1), Reg(X86::RDI), Imm(V == KeyStore ? 4 : 0),
              Reg(0), Reg(X86::ESI)});
        Emit(Update, X86::MOV32rr,
             {Def(X86::ESI), Reg(V == WrongHead ? X86::EDX : X86::EAX)});
      } else {
        if (V == TwoUnknown)
          Emit(Update, X86::MOV32mr,
               {Reg(X86::RCX), Imm(1), Reg(X86::RSI), Imm(4), Reg(0),
                Reg(X86::EDX)});
        if (Field && !RuntimeIndex)
          Emit(Update, X86::SHL32ri, {Def(X86::ESI), Reg(X86::ESI), Imm(4)});
        Emit(Update, X86::MOV32mr,
             {Reg(V == WrongBase ? X86::RDI : X86::RCX),
              Imm(V == ScaledStore ? 2 : 1),
              Reg(V == GuardedCursor ? X86::RAX : X86::RSI),
              Imm(Field ? Offset : 4), Reg(0), Reg(X86::EDX)});
      }
      if (V == ChangedCounter)
        Emit(Update, X86::MOV32rr, {Def(X86::R9D), Reg(X86::EAX)});
      if (V == UpdateJump)
        emitUncondBr(MF, *Update, End);
      else
        Update->addSuccessorWithoutProb(Tail);
    }
    if (V == Writes)
      Emit(Tail, X86::MOV32mr,
           {Reg(X86::RCX), Imm(1), Reg(X86::RSI), Imm(4), Reg(0),
            Reg(X86::EDX)});
    if (V == OutputLatch)
      Emit(Tail, X86::MOV32mr,
           {Reg(X86::RCX), Imm(1), Reg(0), Imm(8), Reg(0), Reg(X86::EDX)});
    if (V == LatchFlags)
      Emit(Tail, X86::SETCCr, {Def(X86::AL), Imm(X86::COND_E)});
    if (V == RootChange)
      Emit(Tail, X86::MOV32rr, {Def(X86::ESI), Reg(X86::EAX)});
    Emit(Tail, X86::LEA64_32r,
         {Def(X86::R9D), Reg(X86::R9), Imm(1), Reg(0),
          Imm(V == WrongStep ? -2 : -1), Reg(0)});
    Emit(Tail, X86::TEST32rr, {Reg(X86::R9D), Reg(X86::R9D)});
    emitCondBr(MF, *Tail, Outer, X86::COND_NE);
    Tail->addSuccessorWithoutProb(End);
    if (ScratchCase)
      Emit(End, X86::MOVPQI2QIrr,
           {Def(X86::RAX), Reg(V == LiveRepairXMM7   ? X86::XMM7
                               : V == LiveRepairXMM9 ? X86::XMM9
                                                     : X86::XMM10)});
    if (V == LiveVector)
      Emit(End, X86::MOVPQI2QIrr, {Def(X86::RAX), Reg(X86::XMM4)});
    if (Loaded && V != LoadedRoot && !IndexedRootCase) {
      const unsigned X = V == LiveSavedTag     ? X86::XMM11
                         : V == LiveSavedMask  ? X86::XMM12
                         : V == LiveSavedTail  ? X86::XMM13
                         : V == LiveSavedBound ? X86::XMM14
                         : V == LiveBound      ? X86::XMM15
                         : V == LiveHitCursor  ? X86::XMM10
                         : V == LiveHitKey     ? X86::XMM9
                         : V == LiveCost       ? X86::XMM8
                         : V == LiveTag        ? X86::XMM5
                         : V == LivePending    ? X86::XMM6
                                               : X86::XMM7;
      Emit(End, X86::MOVPQI2QIrr, {Def(X86::RAX), Reg(X)});
    }
    emitRet(MF, *End);
    auto &MC = Ctx.getMCLowering();
    MC.runOnCgFunction(MF, 1, {320u, V == NoMemory ? 0u : 1u});
    ASSERT_TRUE(MC.hasDirectText());
    const auto &Bytes = Ctx.getObjBuffer();
    const auto *Begin = reinterpret_cast<const unsigned char *>(Bytes.data());
    const auto *Finish = Begin + Bytes.size();
    // pxor xmm3,xmm0 then por xmm2,xmm3 collects the varying key bits.
    const unsigned char Reduce[] = {0x66, 0x0f, 0xef, 0xd8,
                                    0x66, 0x0f, 0xeb, 0xd3};
    EXPECT_EQ(std::search(Begin, Finish, std::begin(Reduce),
                          std::end(Reduce)) != Finish,
              V == Inline || V == Indirect || V == Indexed ||
                  V == IndexedIndirect || V == GuardedWrite || IndexedWrite ||
                  Retained || LiveBackup || Field || Move || V == LiveCost ||
                  V == LiveHitKey || V == LiveHitCursor);
    // Keep XMM10 intact across proven misses only if the full root and
    // key can be captured and the repeat latch preserves the key.
    const bool Keep = (IndexedRootCase || V == Adjacent) && !Derived &&
                      V != OverwriteValue && V != ComputedQuery;
    const bool Output = V == OutputLatch || V == Adjacent;
    const bool Filter = Keep && !Output;
    // Only aligned summaries use a byte per probe to measure sixteen
    // saved links. A word suffices for other eight-probe paths.
    // Only the single-root fallback projects this to four probes.
    // Keep counting dwords if either hit register is live.
    auto HasShift = [&](unsigned char Amount) {
      const unsigned char Shift[] = {0x66, 0x0f, 0x73, 0xde, Amount};
      return std::search(Begin, Finish, std::begin(Shift), std::end(Shift)) !=
             Finish;
    };
    EXPECT_EQ(HasShift(1), Filter && Scaled);
    EXPECT_EQ(HasShift(2), LiveBackup || (Retained && !(Filter && Scaled)));
    EXPECT_EQ(HasShift(8), LiveBackup);
    EXPECT_EQ(HasShift(4), V == LiveHitKey || V == LiveHitCursor);
    // A preserved indexed key stays in EDX. Clobbering EDX in the
    // prefix requires the original save alongside the hit cursor.
    const unsigned char Hit[] = {0x66, 0x44, 0x0f, 0x6e, 0xca,
                                 0x66, 0x44, 0x0f, 0x6e, 0xd0};
    EXPECT_EQ(std::search(Begin, Finish, std::begin(Hit), std::end(Hit)) !=
                  Finish,
              LiveBackup || (Retained && ((!IndexedRootCase && V != Adjacent) ||
                                          V == OverwriteValue)));
    // The bitmap takes over XMM15 and moves PMAXSW to XMM9.
    const unsigned char Bounds[] = {
        0x66, 0x44, 0x0f, 0xee,
        static_cast<unsigned char>(Filter ? 0xcb : 0xfb)};
    EXPECT_EQ(std::search(Begin, Finish, std::begin(Bounds),
                          std::end(Bounds)) != Finish,
              Retained);
    // The second hit must escape before any reduction state is seeded.
    const unsigned char Start[] = {
        0x44, 0x0f, 0x28, static_cast<unsigned char>(Filter ? 0xc8 : 0xf8)};
    // Only two key-derived buckets justify the extra signed lower
    // bounds. MOVQ must inspect both pairs of PCMPGTW results.
    const unsigned char Both[] = {0x66, 0x4c, 0x0f, 0x7e,
                                  0xca, 0x48, 0x85, 0xd2};
    EXPECT_EQ(std::search(Begin, Finish, std::begin(Both), std::end(Both)) !=
                  Finish,
              V == TwoBuckets);
    auto *Init = std::search(Begin, Finish, std::begin(Start), std::end(Start));
    EXPECT_EQ(Init != Finish, Retained);
    if (Init != Finish) {
      // On a filtered walk the second mismatch starts observation.
      // The spare tag holds the countdown until we own a spare.
      if (Filter) {
        // Pack the head and second cursor without disturbing the spare
        // bitmap. Clear only the new small map. EDX must retain the
        // second key for a sparse null exit.
        const unsigned char SaveSecond[] = {
            0x66, 0x0f, 0x6e, 0xc8, 0x66, 0x0f, 0x62, 0xd9, 0xf2,
            0x0f, 0x10, 0xc3, 0x66, 0x0f, 0xef, 0xc9, 0x66, 0x4c,
            0x0f, 0x7e, 0xe0, 0x48, 0x0f, 0xba, 0xe0, 0x20};
        auto *Observe = std::search(Begin, Init, std::begin(SaveSecond),
                                    std::end(SaveSecond));
        ASSERT_NE(Observe, Init);
        const unsigned char Interval[] = {0x83, 0xf8,
                                          WalkProofPolicy::MissInterval};
        EXPECT_NE(std::search(Observe, Init, std::begin(Interval),
                              std::end(Interval)),
                  Init);
        Init = Observe;
      }
      ASSERT_GE(Init - Begin, 6);
      EXPECT_EQ(Init[-6], 0x0f);
      EXPECT_EQ(Init[-5], 0x84);
    }
    const unsigned char Remember[] = {0x66, 0x44, 0x0f, 0x6c, 0xd6};
    const unsigned char Recall[] = {0x41, 0x0f, 0x50, 0xd1, 0x83, 0xfa, 0x0e};
    const unsigned char Invalidate[] = {0x66, 0x45, 0x0f, 0xef, 0xd2};
    auto Contains = [&](const auto &Pattern) {
      return std::search(Begin, Finish, std::begin(Pattern),
                         std::end(Pattern)) != Finish;
    };
    // The aligned path saves three prefix bytes to keep the steady
    // scan and miss exits in place with the new depth encoding.
    const unsigned char RememberPair[] = {0x44, 0x0f, 0x16, 0xd6};
    const unsigned char PublishPair[] = {0x66, 0x45, 0x0f, 0x62, 0xca,
                                         0x41, 0x0f, 0x16, 0xe9};
    const unsigned char RestoreTag[] = {0x0f, 0x28, 0xf5};
    const bool Tiered = Filter && Scaled;
    EXPECT_EQ(Contains(Remember), Keep && !Tiered);
    EXPECT_EQ(Contains(RememberPair), Tiered);
    EXPECT_EQ(Contains(PublishPair), Tiered);
    EXPECT_EQ(Contains(RestoreTag), Tiered);
    EXPECT_EQ(Contains(Recall), Keep);
    EXPECT_EQ(Contains(Invalidate), Keep);
    // A completed scan publishes the exact missing key in Max[1] or Tag[3].
    // Both resident roots must consult their own lane.
    const unsigned char Publish[] = {0x66, 0x45, 0x0f, 0x62, 0xf9};
    const unsigned char Active[] = {0x66, 0x45, 0x0f, 0x70, 0xcf, 0x55};
    const unsigned char Spare[] = {0x66, 0x45, 0x0f, 0x70, 0xce, 0x55};
    EXPECT_EQ(Contains(Publish), Keep && !Filter);
    EXPECT_EQ(Contains(Active), Keep && !Filter);
    EXPECT_EQ(Contains(Spare), Keep && !Filter);
    const unsigned char ActiveTag[] = {0x66, 0x44, 0x0f, 0x70, 0xcd, 0xff};
    const unsigned char SpareTag[] = {0x66, 0x45, 0x0f, 0x70, 0xcb, 0xff};
    const unsigned char Multiplier[] = {0xb9, 0x79, 0x37, 0x9e};
    EXPECT_EQ(Contains(ActiveTag), Filter);
    EXPECT_EQ(Contains(SpareTag), Filter);
    EXPECT_EQ(Contains(Multiplier), Filter);
    const unsigned char PayReduction[] = {0x66, 0x0f, 0x70, 0xd2, 0xf8,
                                          0x66, 0x0f, 0x70, 0xd2, 0xf8};
    EXPECT_EQ(Contains(PayReduction), Filter && !Scaled);
    const unsigned char PayWords[] = {0xf3, 0x0f, 0x70, 0xd2, 0xf9,
                                      0xf3, 0x0f, 0x70, 0xd2, 0xfd};
    const unsigned char Project[] = {0x66, 0x0f, 0x69, 0xf6};
    EXPECT_EQ(Contains(PayWords), Filter && Scaled);
    EXPECT_EQ(Contains(Project), Filter && Scaled);
    // Only deferred indexed summaries stamp the spare on a delayed use.
    const unsigned char Gap[] = {0x83, 0xfa, 0x02, 0x72};
    EXPECT_EQ(Contains(Gap), Filter);
    const unsigned char Defer[] = {0x83, 0xfa, 4, 0x72};
    EXPECT_EQ(Contains(Defer), Filter);
    // Only the aligned encoding tests the first high word.
    const unsigned char Debt[] = {0x66, 0x0f, 0xc5, 0xd2, 4};
    EXPECT_EQ(Contains(Debt), Filter && Scaled);
    const unsigned char Prior[] = {0x66, 0x0f, 0x76, 0xf5, 0x0f, 0x16, 0xfe};
    EXPECT_EQ(Contains(Prior), Filter);
    const unsigned char Lease[] = {0x83, 0xfa, 48, 0x0f, 0x82};
    EXPECT_EQ(Contains(Lease), Filter);
    const unsigned char Bias[] = {0x83, 0xc2, 40};
    EXPECT_EQ(Contains(Bias), Filter);
    // A transfer preserves the spare mask/address in XMM12 and the
    // head/second pair in XMM0. The second hash slice is seven bits.
    const unsigned char MoveMap[] = {0x44, 0x0f, 0x16, 0xe1, 0x44, 0x0f,
                                     0x12, 0xc9, 0x41, 0x0f, 0x16, 0xc1};
    const unsigned char InsertSmall[] = {0x66, 0x41, 0x0f, 0xeb,
                                         0xca, 0xc1, 0xea, 0x07};
    EXPECT_EQ(Contains(MoveMap), Filter);
    EXPECT_EQ(Contains(InsertSmall), Filter);
    // The warm depth counter borrows XMM9 when XMM10 holds the tuple.
    const unsigned char Seed[] = {
        0x66, 0x45, 0x0f, 0x6f, static_cast<unsigned char>(Keep ? 0xc8 : 0xd0)};
    const unsigned char Shift[] = {
        0x66, 0x41, 0x0f, 0x72, static_cast<unsigned char>(Keep ? 0xf1 : 0xf2),
        0x05};
    const unsigned char Clear[] = {0x66, 0x45, 0x0f, 0xef, 0xc0};
    auto *Group =
        std::search(Begin, Finish, std::begin(Shift), std::end(Shift));
    EXPECT_EQ(Group != Finish, Retained);
    if (Group != Finish) {
      EXPECT_NE(std::search(Begin, Group, std::begin(Seed), std::end(Seed)),
                Group);
      EXPECT_NE(std::search(Group, Finish, std::begin(Clear), std::end(Clear)),
                Finish);
    }
    // pslldq xmm4, 4 advances the exact cursor history. It must
    // never overwrite live vectors or appear on a mutating walk.
    const bool HasHistory = Retained && V != WidePrefix && !Derived;
    const unsigned char History[] = {0x66, 0x0f, 0x73, 0xfc, 0x04};
    EXPECT_EQ(std::search(Begin, Finish, std::begin(History),
                          std::end(History)) != Finish,
              HasHistory);
    // A whole-position hit uses MOV. Only the peeled-first tier needs
    // XCHG to preserve the next logical cursor for grading.
    const unsigned char Transfer = Filter ? 0x89 : 0x87;
    const unsigned char Grade[] = {0x66, 0x0f, 0x76, 0xff,     0x66, 0x0f,
                                   0x73, 0xd7, 0x01, Transfer, 0xd0};
    EXPECT_EQ(std::search(Begin, Finish, std::begin(Grade), std::end(Grade)) !=
                  Finish,
              HasHistory && V != CompactPrefix);
    // An immutable position is checked immediately, even for a full
    // bank. The loaded-query case carries R8D rather than R9D.
    const unsigned char QueryReg =
        V == LoadedQuery || V == ComputedQuery ? 0xf0 : 0xf1;
    const unsigned char EarlyMatch[] = {0x66, 0x41, 0x0f, 0x6e, QueryReg,
                                        0x66, 0x0f, 0x70, 0xeb, 0x00};
    EXPECT_EQ(std::search(Begin, Finish, std::begin(EarlyMatch),
                          std::end(EarlyMatch)) != Finish,
              V == CompactPrefix || (Filter && HasHistory));
    // PSRLQ xmm7, 1 charges a failed history check, never a guest
    // iteration. Short direct exits must skip this shift and the FIFO.
    const unsigned char Charge[] = {0x66, 0x0f, 0x73, 0xd7, 0x01};
    EXPECT_EQ(std::search(Begin, Finish, std::begin(Charge),
                          std::end(Charge)) != Finish,
              HasHistory);
    // Only the cross-root tier folds the validated LEA/TEST into SUB r9d,1.
    const unsigned char Countdown[] = {0x41, 0x83, 0xe9, 0x01};
    EXPECT_EQ(std::search(Begin, Finish, std::begin(Countdown),
                          std::end(Countdown)) != Finish,
              Retained && !Derived);
    // PSRLDQ consumes a cold switch independently of renewals. Only
    // peeled history keeps the key mask and extracts admission bits.
    const unsigned char Switch[] = {0x66, 0x41, 0x0f, 0x73, 0xd8, 0x04};
    // Only the peeled history distinguishes short-lived protection
    // after productive reuse from the later cyclic pressure interval.
    const unsigned char Pressure[] = {0x66, 0x41, 0x0f, 0x73, 0xf5, 0x01, 0x66,
                                      0x41, 0x0f, 0xd7, 0xd5, 0x80, 0xfa, 0xff,
                                      0x74, 0x03, 0x80, 0xfa, 0x3f};
    EXPECT_EQ(std::search(Begin, Finish, std::begin(Switch),
                          std::end(Switch)) != Finish,
              HasHistory);
    EXPECT_EQ(std::search(Begin, Finish, std::begin(Pressure),
                          std::end(Pressure)) != Finish,
              HasHistory && V != CompactPrefix);
    // A history scan ending at null charges four bits in xmm8. The
    // next failed check caps xmm7 before testing the remaining budget.
    const unsigned char ChargeScan[] = {0x66, 0x41, 0x0f, 0x73, 0xd0, 0x04};
    const unsigned char Cap[] = {0x66, 0x41, 0x0f, 0xdb, 0xf8};
    const unsigned char ExtraCost[] = {0x66, 0x41, 0x0f, 0x73, 0xd0, 0x02};
    EXPECT_EQ(Contains(ChargeScan), HasHistory);
    const bool Extended = HasHistory && Keep && V != CompactPrefix;
    EXPECT_EQ(Contains(ExtraCost), Extended);
    // Clear evicted cursors on admission. The secondary comparison
    // belongs after the primary hit path and the insertion backedge.
    const unsigned char ResetEvicted[] = {0x66, 0x0f, 0xef, 0xe4, 0x66,
                                          0x45, 0x0f, 0xef, 0xe4};
    const unsigned char MatchEvicted[] = {0x66, 0x41, 0x0f, 0xdb, 0xec};
    const unsigned char SpillCursor[] = {0x66, 0x41, 0x0f, 0x73, 0xfc, 0x04,
                                         0x66, 0x44, 0x0f, 0xeb, 0xe5};
    EXPECT_EQ(Contains(ResetEvicted), HasHistory && Keep);
    EXPECT_EQ(Contains(MatchEvicted), Extended);
    EXPECT_EQ(Contains(SpillCursor), Extended);
    if (Extended) {
      const auto *Spill = std::search(Begin, Finish, std::begin(SpillCursor),
                                      std::end(SpillCursor));
      const auto *Retry = std::search(Begin, Finish, std::begin(MatchEvicted),
                                      std::end(MatchEvicted));
      EXPECT_LT(Spill, Retry);
    }
    // A disjoint output adds the age check and periodic resampling.
    const unsigned char CheckAge[] = {0x83, 0xfa, 0x20, 0x0f, 0x83};
    const unsigned char Sample[] = {0x41, 0xf7, 0xc1, 0x3f, 0, 0, 0};
    EXPECT_EQ(Contains(CheckAge), Output);
    EXPECT_EQ(Contains(Sample), Output);
    auto *Limit = std::search(Begin, Finish, std::begin(Cap), std::end(Cap));
    EXPECT_EQ(Limit != Finish, HasHistory);
    // Start without reserve (movq clears the high qword). Only the
    // exhausted path can shift a previously earned reserve into place.
    const unsigned char StartBudget[] = {0xf3, 0x44, 0x0f, 0x7e, 0xc7};
    const unsigned char Consume[] = {0x66, 0x41, 0x0f, 0x73, 0xd8, 0x08};
    const unsigned char Newest[] = {0x66, 0x44, 0x0f, 0x6f, 0xcd};
    EXPECT_EQ(std::search(Begin, Finish, std::begin(StartBudget),
                          std::end(StartBudget)) != Finish,
              HasHistory);
    auto *At =
        std::search(Begin, Finish, std::begin(Consume), std::end(Consume));
    EXPECT_EQ(At != Finish, HasHistory);
    if (At != Finish) {
      // After MOVD and TEST, JE goes out of line. The funded case
      // falls through to the same probe that the refill JNE resumes.
      constexpr int Gate = sizeof(Cap) + 4 + 2;
      constexpr int Resume = sizeof(Consume) + 5 + 4 + 2;
      ASSERT_GE(At - Limit, Gate + 2);
      ASSERT_GE(Finish - At, Resume + 2);
      EXPECT_EQ(Limit[Gate], 0x74);
      EXPECT_EQ(Limit[Gate + 1], At - Limit - Gate - 2);
      EXPECT_EQ(At[Resume], 0x75);
      EXPECT_EQ(static_cast<int8_t>(At[Resume + 1]),
                Limit + Gate + 2 - (At + Resume + 2));
    }
    EXPECT_EQ(std::search(Begin, Finish, std::begin(Newest),
                          std::end(Newest)) != Finish,
              HasHistory && V != CompactPrefix);
    // The two predecessor copies repair the miss result on a tail move.
    const unsigned char Repair[] = {0x66, 0x0f, 0x6f, 0xd9,
                                    0x66, 0x0f, 0x6f, 0xe6};
    EXPECT_EQ(std::search(Begin, Finish, std::begin(Repair),
                          std::end(Repair)) != Finish,
              V == Promote);
    // Repair needs XMM9, but a live XMM10 still permits it.
    // GuardedIndexed has no spare bytes but can replace a complete key.
    const bool RepairKey = V == LiveRepairXMM7 || V == LiveRepairXMM10 ||
                           V == GuardedIndexed || V == Unaligned ||
                           V == DynamicField || V == OverlapKey ||
                           V == OverlapNext;
    const unsigned char Weaken[] = {0x66, 0x44, 0x0f, 0xdf, 0xca};
    const unsigned char Head[] = {0x0f, 0x44, 0xc2, 0x66, 0x0f, 0x6e, 0xc0};
    const unsigned char Terminal[] = {0x0f, 0x44, 0xc2, 0x66, 0x0f, 0x6e, 0xe0};
    // If the index and value occupy EAX and EDX, borrow the address
    // register and restore all 64 bits on both exits.
    const unsigned char RestoreAddress[] = {0x66, 0x4c, 0x0f, 0x7e, 0xc7};
    if (V == GuardedCursor) {
      const unsigned char StopOnAddress[] = {0x83, 0xff, 31, 0x0f, 0x83};
      EXPECT_TRUE(Contains(StopOnAddress));
      EXPECT_TRUE(Contains(Weaken));
      const auto *At = std::search(Begin, Finish, std::begin(RestoreAddress),
                                   std::end(RestoreAddress));
      ASSERT_NE(At, Finish);
      EXPECT_NE(std::search(At + 1, Finish, std::begin(RestoreAddress),
                            std::end(RestoreAddress)),
                Finish);
    } else {
      EXPECT_EQ(Contains(Weaken), RepairKey);
    }
    // Only metered repairs have an early exit after the committed store.
    // An unavailable XMM7 keeps the existing unmetered repair.
    const bool Capped = RepairKey && V != LiveRepairXMM7;
    const unsigned char StopRepair[] = {0x83, 0xf8, 31, 0x0f, 0x83};
    EXPECT_EQ(Contains(StopRepair), Capped);
    // A mutable exact negative uses the query in R9D and the value
    // stored from EDX. XMM10 pressure suppresses only this extra proof.
    const unsigned char SaveAbsent[] = {0x66, 0x45, 0x0f, 0x6e, 0xd1};
    const unsigned char ProbeAbsent[] = {0x66, 0x44, 0x0f, 0x7e, 0xd2,
                                         0x44, 0x39, 0xca, 0x0f, 0x84};
    const unsigned char MayInsert[] = {0x66, 0x44, 0x0f, 0x7e, 0xd0,
                                       0x39, 0xd0, 0x0f, 0x84};
    if (RepairKey) {
      const bool Extra = Capped && V != LiveRepairXMM10;
      EXPECT_EQ(Contains(SaveAbsent), Extra);
      EXPECT_EQ(Contains(ProbeAbsent), Extra);
      // A store using the root register as a shifted index changes
      // the root. Those variants cannot learn from all warm misses.
      const bool Rolling = Extra && V != OverlapKey && V != OverlapNext;
      const unsigned char Push[] = {0x66, 0x41, 0x0f, 0x73, 0xfa, 0x04,
                                    0xf3, 0x45, 0x0f, 0x10, 0xd1};
      const unsigned char Keep[] = {0x66, 0x45, 0x0f, 0x70, 0xd2, 0x39};
      EXPECT_EQ(Contains(Push), Rolling);
      EXPECT_EQ(Contains(Keep), Rolling);
      EXPECT_EQ(Contains(MayInsert), Extra && !Rolling);
    }
    EXPECT_EQ(Contains(Head), RepairKey);
    EXPECT_EQ(Contains(Terminal), RepairKey);
    if (Field) {
      // A static or guarded separation has a hot store copy.
      const bool GuardIndex = RepairKey || ScratchCase;
      const unsigned char Store[] = {
          0x89, 0x54,
          static_cast<unsigned char>(V == ScaledStore ? 0x71 : 0x31),
          static_cast<unsigned char>(Offset)};
      unsigned Copies = 0;
      for (auto *It = Begin; (It = std::search(It, Finish, std::begin(Store),
                                               std::end(Store))) != Finish;
           ++It)
        ++Copies;
      if (V == Adjacent)
        EXPECT_GT(Copies,
                  3u); // Conditional outputs also execute on history hits.
      else
        EXPECT_EQ(Copies, Capped ? 4u : GuardIndex ? 3u : 2u);
      // MOV EAX, mask / BT EAX, ESI / MOVQ RAX, XMM8 / JNC.
      // Verify each bit independently by enumerating the four written
      // bytes, even when the first byte has an unaligned displacement.
      const unsigned char Test[] = {0x0f, 0xa3, 0xf0, 0x66, 0x4c,
                                    0x0f, 0x7e, 0xc0, 0x0f, 0x83};
      EXPECT_EQ(Contains(Test), GuardIndex);
      if (GuardIndex) {
        const auto *At =
            std::search(Begin, Finish, std::begin(Test), std::end(Test));
        ASSERT_NE(At, Finish);
        ASSERT_GE(At - Begin, 6);
        EXPECT_EQ(At[-6], 0xc7);
        EXPECT_EQ(At[-5], 0xc0);
        uint32_t Mask;
        std::memcpy(&Mask, At - 4, sizeof(Mask));
        for (unsigned J = 0; J < 32; ++J) {
          bool Safe = true;
          for (unsigned Byte = 0; Byte < 4; ++Byte)
            Safe &= ((J + Offset + Byte) % 16) >= 8;
          EXPECT_EQ((Mask >> J) & 1, unsigned(Safe)) << J;
        }
      }
    }
    Ctx.finalize();
    finishLitmus(F);
  }
}

TEST(X86CgLowering, VersionOnlyClosedPointerWalks) {
  enum Variant {
    Valid,
    Splice,
    MaskByte,
    MaskWord,
    HighBit,
    FullWord,
    WrongBase,
    Reentry,
    ExtraStore,
    NewRoot,
    WideKey,
    NoMemory,
    VectorLive,
    DifferentStart
  };
  for (Variant V : {Valid, Splice, MaskByte, MaskWord, HighBit, FullWord,
                    WrongBase, Reentry, ExtraStore, NewRoot, WideKey, NoMemory,
                    VectorLive, DifferentStart}) {
    SCOPED_TRACE(V);
    CompileContext Ctx;
    Ctx.Lazy = true;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, Ctx.VoidType, {}));
    F.appendBlock(F.createBasicBlock());
    CgFunction MF(Ctx, F);
    auto Block = [&]() {
      auto *B = MF.createCgBasicBlock();
      MF.appendCgBasicBlock(B);
      return B;
    };
    auto *Entry = Block(), *Pre = Block(), *Outer = Block(), *Scan = Block(),
         *Step = Block(), *Miss = Block(), *Init = Block(), *Reverse = Block(),
         *After = V == Splice ? Block() : nullptr,
         *Found = V == Splice ? Block() : nullptr,
         *Move = V == Splice ? Block() : nullptr, *Tail = Block(),
         *End = Block();
    auto Reg = [](unsigned R) { return CgOperand::createRegOperand(R, false); };
    auto Def = [](unsigned R) { return CgOperand::createRegOperand(R, true); };
    auto Imm = [](int I) { return CgOperand::createImmOperand(I); };
    auto Emit = [&](CgBasicBlock *B, unsigned Op,
                    SmallVector<CgOperand, 6> Ops) {
      MF.createCgInstruction(*B, MF.getTargetInstrInfo().get(Op), Ops);
    };
    Emit(Entry, X86::MOV64rm,
         {Def(X86::RCX), Reg(X86::RDI), Imm(1), Reg(0), Imm(320), Reg(0)});
    Entry->addSuccessorWithoutProb(Pre);
    Emit(Pre, X86::MOV32rr, {Def(X86::R9D), Reg(X86::EDX)});
    Pre->addSuccessorWithoutProb(Outer);
    Emit(Outer, X86::MOV32rr,
         {Def(X86::EAX), Reg(V == DifferentStart ? X86::R8D : X86::ESI)});
    const bool Masked =
        V == Splice || V == MaskByte || V == MaskWord || V == HighBit;
    if (Masked) {
      Emit(Outer, X86::MOV32rr, {Def(X86::R8D), Reg(X86::R9D)});
      Emit(Outer, X86::AND32ri,
           {Def(X86::R8D), Reg(X86::R8D),
            Imm(V == MaskByte  ? 255
                : V == HighBit ? 65536
                               : 65535)});
    }
    Outer->addSuccessorWithoutProb(Scan);
    Emit(Scan, X86::MOV32rm,
         {Def(X86::EDX), Reg(X86::RCX), Imm(1), Reg(X86::RAX), Imm(4), Reg(0)});
    Emit(Scan,
         V == MaskByte   ? X86::MOVZX32rm8
         : V == FullWord ? X86::MOV32rm
                         : X86::MOVZX32rm16,
         {Def(X86::EDX), Reg(X86::RCX), Imm(1), Reg(X86::RDX),
          Imm(V == WideKey    ? 3
              : V == FullWord ? 0
                              : 2),
          Reg(0)});
    Emit(Scan, X86::CMP32rr,
         {Reg(X86::EDX), Reg(Masked ? X86::R8D : X86::R9D)});
    emitCondBr(MF, *Scan, Init, X86::COND_E);
    Scan->addSuccessorWithoutProb(Step);
    Emit(Step, X86::MOV32rm,
         {Def(X86::EAX), Reg(X86::RCX), Imm(1), Reg(X86::RAX), Imm(0), Reg(0)});
    Emit(Step, X86::TEST32rr, {Reg(X86::EAX), Reg(X86::EAX)});
    emitCondBr(MF, *Step, Scan, X86::COND_NE);
    Step->addSuccessorWithoutProb(Miss);
    Miss->addSuccessorWithoutProb(Init);
    Emit(Init, X86::XOR32rr, {Def(X86::EDX), Reg(X86::EDX), Reg(X86::EDX)});
    Init->addSuccessorWithoutProb(Reverse);
    Emit(Reverse, X86::MOV32rr, {Def(X86::EDI), Reg(X86::ESI)});
    Emit(Reverse, X86::MOV32rm,
         {Def(X86::ESI), Reg(X86::RCX), Imm(1), Reg(X86::RSI), Imm(0), Reg(0)});
    Emit(Reverse, X86::MOV32mr,
         {Reg(X86::RCX), Imm(1), Reg(X86::RDI), Imm(0), Reg(0), Reg(X86::EDX)});
    Emit(Reverse, X86::MOV32rr, {Def(X86::EDX), Reg(X86::EDI)});
    Emit(Reverse, X86::TEST32rr, {Reg(X86::ESI), Reg(X86::ESI)});
    emitCondBr(MF, *Reverse, Reverse, X86::COND_NE);
    if (V == Splice) {
      auto LoadLink = [&](CgBasicBlock *B, unsigned Dest, unsigned Index) {
        Emit(B, X86::MOV32rm,
             {Def(Dest), Reg(X86::RCX), Imm(1), Reg(Index), Imm(0), Reg(0)});
      };
      auto StoreLink = [&](unsigned Index, unsigned Value) {
        Emit(Move, X86::MOV32mr,
             {Reg(X86::RCX), Imm(1), Reg(Index), Imm(0), Reg(0), Reg(Value)});
      };
      Reverse->addSuccessorWithoutProb(After);
      LoadLink(After, X86::EDX, X86::RDI);
      Emit(After, X86::TEST32rr, {Reg(X86::EAX), Reg(X86::EAX)});
      emitCondBr(MF, *After, Tail, X86::COND_E);
      After->addSuccessorWithoutProb(Found);
      LoadLink(Found, X86::EDX, X86::RAX);
      Emit(Found, X86::TEST32rr, {Reg(X86::EDX), Reg(X86::EDX)});
      emitCondBr(MF, *Found, Tail, X86::COND_E);
      Found->addSuccessorWithoutProb(Move);
      LoadLink(Move, X86::ESI, X86::RDX);
      StoreLink(X86::RAX, X86::ESI);
      LoadLink(Move, X86::ESI, X86::RDI);
      StoreLink(X86::RDX, X86::ESI);
      StoreLink(X86::RDI, X86::EDX);
      Move->addSuccessorWithoutProb(Tail);
    } else {
      Reverse->addSuccessorWithoutProb(Tail);
    }
    if (V == ExtraStore)
      Emit(Tail, X86::MOV32mr,
           {Reg(X86::RCX), Imm(1), Reg(X86::RDI), Imm(4), Reg(0),
            Reg(X86::EDX)});
    Emit(Tail, X86::MOV32rr,
         {Def(X86::ESI), Reg(V == NewRoot ? X86::EAX : X86::EDI)});
    Emit(Tail, X86::LEA64_32r,
         {Def(X86::R9D), Reg(X86::R9), Imm(1), Reg(0), Imm(-1), Reg(0)});
    Emit(Tail, X86::TEST32rr, {Reg(X86::R9D), Reg(X86::R9D)});
    emitCondBr(MF, *Tail, Outer, X86::COND_NE);
    Tail->addSuccessorWithoutProb(End);
    if (V == VectorLive)
      Emit(End, X86::MOVPQI2QIrr, {Def(X86::RAX), Reg(X86::XMM0)});
    if (V == Reentry)
      emitUncondBr(MF, *End, Pre);
    else
      emitRet(MF, *End);
    auto &MC = Ctx.getMCLowering();
    MC.runOnCgFunction(MF, 1,
                       {V == WrongBase ? 328u : 320u, V == NoMemory ? 0u : 1u});
    ASSERT_TRUE(MC.hasDirectText());
    const auto &Bytes = Ctx.getObjBuffer();
    const auto *Begin = reinterpret_cast<const unsigned char *>(Bytes.data());
    const auto *Finish = Begin + Bytes.size();
    // cmp eax, 65536-8 checks the last possible aligned record.
    const unsigned char Guard[] = {0x81, 0xf8, 0xf8, 0xff, 0x00, 0x00};
    EXPECT_EQ(std::search(Begin, Finish, std::begin(Guard), std::end(Guard)) !=
                  Finish,
              V == Valid || Masked || V == FullWord);
    // cmp [rcx+rdx+2], r8[b/w] requires the right REX and size prefix.
    // A high comparison bit must survive the original zero-extended load.
    auto Has = [&](std::initializer_list<unsigned char> Seq) {
      return std::search(Begin, Finish, Seq.begin(), Seq.end()) != Finish;
    };
    EXPECT_EQ(Has({0x44, 0x38, 0x44, 0x11, 0x02}), V == MaskByte);
    EXPECT_EQ(Has({0x66, 0x44, 0x39, 0x44, 0x11, 0x02}),
              V == MaskWord || V == Splice);
    EXPECT_EQ(Has({0x44, 0x39, 0x0c, 0x11}), V == FullWord);
    // Only a splice carries [rcx+rsi] into the next search. Check
    // the pre-detach forwarded load and final store plus XMM update.
    EXPECT_EQ(Has({0x66, 0x0f, 0x6e, 0x04, 0x31}), V == Splice);
    EXPECT_EQ(Has({0x66, 0x0f, 0x7e, 0xc2}), V == Splice);
    EXPECT_EQ(Has({0x89, 0x14, 0x39, 0x66, 0x0f, 0x6e, 0xc2}), V == Splice);
    // The peeled prefix branches to the same hit exits as the loop.
    EXPECT_EQ(Has({0x66, 0x44, 0x39, 0x44, 0x11, 0x02, 0x0f, 0x84}),
              V == Splice);
    if (V == Splice) {
      // [match] = after, then read [root] even when match == root.
      // Require the load in the version as well as the fallback.
      const unsigned char Reload[] = {0x89, 0x34, 0x01, 0x8b, 0x34, 0x39};
      auto *First =
          std::search(Begin, Finish, std::begin(Reload), std::end(Reload));
      ASSERT_NE(First, Finish);
      EXPECT_NE(
          std::search(First + 1, Finish, std::begin(Reload), std::end(Reload)),
          Finish);
    }
    Ctx.finalize();
    finishLitmus(F);
  }
}

TEST(X86CgLowering, SinkOnlyExitCopiesWithAnIntactSource) {
  enum Scenario { Valid, Read, Write, Clobber, Different, Carried };
  for (auto Case : {Valid, Read, Write, Clobber, Different, Carried}) {
    SCOPED_TRACE(Case);
    CompileContext Ctx;
    Ctx.Lazy = true;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, Ctx.VoidType, {}));
    F.appendBlock(F.createBasicBlock());
    CgFunction MF(Ctx, F);
    auto *Loop = MF.createCgBasicBlock();
    auto *Exit = MF.createCgBasicBlock();
    MF.appendCgBasicBlock(Loop);
    MF.appendCgBasicBlock(Exit);
    auto Reg = [](unsigned R) { return CgOperand::createRegOperand(R, false); };
    auto Def = [](unsigned R) { return CgOperand::createRegOperand(R, true); };
    auto Imm = [](int I) { return CgOperand::createImmOperand(I); };
    auto Emit = [&](unsigned Op, SmallVector<CgOperand, 6> Args) {
      MF.createCgInstruction(*Loop, MF.getTargetInstrInfo().get(Op), Args);
    };

    auto Source = Case == Carried ? X86::EDX : X86::ECX;
    Emit(X86::MOV32rr, {Def(X86::EAX), Reg(Source)});
    Emit(X86::MOV32rr,
         {Def(X86::EDX), Reg(Case == Different ? X86::EBX : Source)});
    Emit(X86::MOV32rm,
         {Def(X86::ECX), Reg(X86::RBX), Imm(1),
          Reg(Case == Read ? X86::RDX : X86::RAX), Imm(0), Reg(0)});
    if (Case == Clobber || Case == Write)
      Emit(X86::MOV64rr,
           {Def(Case == Write ? X86::RDX : X86::RAX), Reg(X86::RSI)});
    Emit(X86::TEST32rr, {Reg(X86::ECX), Reg(X86::ECX)});
    emitCondBr(MF, *Loop, Loop, X86::COND_NE);
    Loop->addSuccessorWithoutProb(Exit);
    emitRet(MF, *Exit);
    auto &MC = Ctx.getMCLowering();
    MC.runOnCgFunction(MF, 1);
    ASSERT_TRUE(MC.hasDirectText());
    const auto &Bytes = Ctx.getObjBuffer();
    ASSERT_GE(Bytes.size(), 10u);
    const int Branch = int(Bytes.size()) - (Case == Valid ? 5 : 3);
    ASSERT_EQ(uint8_t(Bytes[Branch]), 0x75);
    EXPECT_EQ(Branch + 2 + int8_t(Bytes[Branch + 1]), 0);
    if (Case == Valid) {
      EXPECT_EQ(uint8_t(Bytes[Branch + 2]), 0x89);
      EXPECT_EQ(uint8_t(Bytes[Branch + 3]), 0xc2); // mov edx, eax
    }
    Ctx.finalize();
    finishLitmus(F);
  }
}

TEST(X86CgLowering, CompactGuardWhenFlagsDieOnBothEdges) {
  enum Scenario {
    Low,
    Rex,
    High,
    Signed,
    Large,
    WrongMask,
    TakenRead,
    FallRead,
    Cycle,
    Zero,
    ZeroRead,
    ZeroPrefix,
    ZeroAligned
  };
  for (Scenario V :
       {Low, Rex, High, Signed, Large, WrongMask, TakenRead, FallRead, Cycle,
        Zero, ZeroRead, ZeroPrefix, ZeroAligned}) {
    SCOPED_TRACE(V);
    CompileContext Ctx;
    Ctx.Lazy = true;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, Ctx.VoidType, {}));
    F.appendBlock(F.createBasicBlock());
    CgFunction MF(Ctx, F);
    const auto &TII = MF.getTargetInstrInfo();
    auto Block = [&]() {
      auto *BB = MF.createCgBasicBlock();
      MF.appendCgBasicBlock(BB);
      return BB;
    };
    auto *Guard = Block(), *Fall = Block(), *Taken = Block(), *Join = Block(),
         *Exit = Block();
    unsigned R = V == Rex ? X86::EDI : V == High ? X86::R13D : X86::ECX;
    auto Reg = [](unsigned R, bool Def = false) {
      return CgOperand::createRegOperand(R, Def);
    };
    SmallVector<CgOperand, 3> Mask{
        Reg(R, true), Reg(R),
        CgOperand::createImmOperand(V == WrongMask ? 1023 : 255)};
    const bool ZeroCompare =
        V == Zero || V == ZeroRead || V == ZeroPrefix || V == ZeroAligned;
    if (!ZeroCompare || V == ZeroPrefix)
      MF.createCgInstruction(*Guard, TII.get(X86::AND32ri), Mask);
    SmallVector<CgOperand, 2> Cmp{
        Reg(R), CgOperand::createImmOperand(ZeroCompare  ? 0
                                            : V == Large ? 256
                                                         : 246)};
    MF.createCgInstruction(
        *Guard, TII.get(ZeroCompare ? X86::CMP32ri8 : X86::CMP32ri), Cmp);
    if (V == ZeroAligned)
      Guard->setAlignBackedge(true);
    emitCondBr(MF, *Guard, V == ZeroAligned ? Guard : Taken,
               ZeroCompare   ? X86::COND_E
               : V == Signed ? X86::COND_L
                             : X86::COND_B);
    Guard->addSuccessorWithoutProb(Fall);

    // Both paths observe the masked value. Signed consumers in a
    // successor must also retain the wide flags of the comparison.
    for (auto *BB : {Fall, Taken}) {
      SmallVector<CgOperand, 2> Copy{Reg(X86::EAX, true), Reg(R)};
      MF.createCgInstruction(*BB, TII.get(X86::MOV32rr), Copy);
      if (BB == Fall && V == FallRead)
        emitCondBr(MF, *BB, Taken, X86::COND_S);
      emitUncondBr(MF, *BB, BB == Taken ? Join : Exit);
    }
    if (V == Cycle) {
      emitUncondBr(MF, *Join, Join);
    } else if (V == TakenRead || V == ZeroRead) {
      emitCondBr(MF, *Join, Guard, X86::COND_O);
      Join->addSuccessorWithoutProb(Exit);
    } else {
      SmallVector<CgOperand, 2> Test{Reg(R), Reg(R)};
      MF.createCgInstruction(*Join, TII.get(X86::TEST32rr), Test);
      Join->addSuccessorWithoutProb(Exit);
    }
    emitRet(MF, *Exit);
    auto &MC = Ctx.getMCLowering();
    MC.runOnCgFunction(MF, 1);
    ASSERT_TRUE(MC.hasDirectText());
    const auto &Bytes = Ctx.getObjBuffer();
    ASSERT_GE(Bytes.size(), 9u);
    if (V == Zero) {
      EXPECT_EQ(std::memcmp(Bytes.data(), "\x85\xc9\x74", 3), 0);
    } else if (V == ZeroAligned || V == ZeroRead) {
      EXPECT_EQ(uint8_t(Bytes[0]), 0x83);
    } else if (V == ZeroPrefix) {
      EXPECT_EQ(uint8_t(Bytes[6]), 0x83);
    } else if (V == Low) {
      EXPECT_EQ(std::memcmp(Bytes.data(), "\x0f\xb6\xc9\x80\xf9\xf6\x72", 7),
                0);
    } else if (V == Rex) {
      EXPECT_EQ(
          std::memcmp(Bytes.data(), "\x40\x0f\xb6\xff\x40\x80\xff\xf6\x72", 9),
          0);
    } else if (V == High) {
      EXPECT_EQ(
          std::memcmp(Bytes.data(), "\x45\x0f\xb6\xed\x41\x80\xfd\xf6\x72", 9),
          0);
    } else {
      EXPECT_EQ(uint8_t(Bytes[0]), 0x81);
    }
    Ctx.finalize();
    finishLitmus(F);
  }
}

TEST(X86CgLowering, CarryAddressRequiresInvariantBaseAndUnusedCounter) {
  enum Case {
    Forward,
    Reverse,
    Scaled,
    ReadIV,
    WriteAddr,
    WriteBase,
    Ordered,
    SingleLoad,
    ZeroStep
  };
  for (Case V : {Forward, Reverse, Scaled, ReadIV, WriteAddr, WriteBase,
                 Ordered, SingleLoad, ZeroStep}) {
    SCOPED_TRACE(V);
    CompileContext Ctx;
    Ctx.Lazy = true;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, Ctx.VoidType, {}));
    F.appendBlock(F.createBasicBlock());
    CgFunction MF(Ctx, F);
    auto *Loop = MF.createCgBasicBlock();
    auto *Exit = MF.createCgBasicBlock();
    MF.appendCgBasicBlock(Loop);
    MF.appendCgBasicBlock(Exit);
    auto Reg = [](unsigned R) { return CgOperand::createRegOperand(R, false); };
    auto Def = [](unsigned R) { return CgOperand::createRegOperand(R, true); };
    auto Imm = [](int I) { return CgOperand::createImmOperand(I); };
    auto Emit = [&](unsigned Op, SmallVector<CgOperand, 6> Args) {
      MF.createCgInstruction(*Loop, MF.getTargetInstrInfo().get(Op), Args);
    };
    Emit(X86::LEA64_32r,
         {Def(X86::R12D), Reg(V == Reverse ? X86::R13 : X86::R8),
          Imm(V == Scaled ? 2 : 1), Reg(V == Reverse ? X86::R8 : X86::R13),
          Imm(8), Reg(0)});
    Emit(X86::MOVSDrm, {Def(X86::XMM0), Reg(V == ReadIV ? X86::R13 : X86::RAX),
                        Imm(1), Reg(X86::R12), Imm(0), Reg(0)});
    if (V != SingleLoad)
      Emit(X86::MOVSDrm,
           {Def(X86::XMM1), Reg(X86::RSI), Imm(1), Reg(0), Imm(0), Reg(0)});
    if (V == WriteBase || V == WriteAddr)
      Emit(X86::LEA64_32r, {Def(V == WriteBase ? X86::R8D : X86::R12D),
                            Reg(X86::RAX), Imm(1), Reg(0), Imm(4), Reg(0)});
    Emit(X86::LEA64_32r, {Def(X86::R13D), Reg(X86::R13), Imm(1), Reg(0),
                          Imm(V == ZeroStep  ? 0
                              : V == Reverse ? -4
                                             : 4),
                          Reg(0)});
    const int Limit = V == Reverse ? 8196 : 8192;
    Emit(X86::CMP32ri, {Reg(X86::R13D), Imm(Limit)});
    emitCondBr(MF, *Loop, Loop, V == Ordered ? X86::COND_B : X86::COND_NE);
    Loop->addSuccessorWithoutProb(Exit);
    emitRet(MF, *Exit);
    auto &MC = Ctx.getMCLowering();
    MC.runOnCgFunction(MF, 1);
    ASSERT_TRUE(MC.hasDirectText());
    const auto &Bytes = Ctx.getObjBuffer();
    ASSERT_GE(Bytes.size(), 14u);
    const int N = Bytes.size();
    if (V == Forward || V == Reverse) {
      // The parity branch skips exactly two loads and one ADD. The paired
      // backedge returns to the first copy, bypassing setup.
      ASSERT_GE(N, 48);
      const int Start = N - 12 - 5 - 2 * 14;
      EXPECT_EQ(uint8_t(Bytes[Start - 2]), V == Reverse ? 0x74 : 0x75);
      EXPECT_EQ(uint8_t(Bytes[Start - 1]), 14);
      EXPECT_EQ(uint8_t(Bytes[N - 14]), 0x75);
      EXPECT_EQ(N - 12 + int8_t(Bytes[N - 13]), Start);
      // lea r12d,[r12-step] (including SIB), mov r13d,Limit.
      EXPECT_EQ(uint8_t(Bytes[N - 9]), 0x24);
      EXPECT_EQ(int8_t(Bytes[N - 8]), V == Reverse ? 4 : -4);
      EXPECT_EQ(uint8_t(Bytes[N - 6]), 0xbd);
      EXPECT_EQ(llvm::support::endian::read32le(Bytes.data() + N - 5),
                uint32_t(Limit));
    } else {
      EXPECT_EQ(N - 1 + int8_t(Bytes[N - 2]), 0);
    }
    Ctx.finalize();
    finishLitmus(F);
  }
}

TEST(X86CgLowering, RotateLinksOnlyWithStableAddressAndBackedge) {
  enum Scenario {
    Valid,
    WithResult,
    Alias,
    WrongBase,
    WrongIndex,
    WrongDisp,
    WrongMove,
    WrongTest,
    WrongBranch
  };
  for (auto Case : {Valid, WithResult, Alias, WrongBase, WrongIndex, WrongDisp,
                    WrongMove, WrongTest, WrongBranch}) {
    SCOPED_TRACE(Case);
    CompileContext Ctx;
    Ctx.Lazy = true;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, Ctx.VoidType, {}));
    F.appendBlock(F.createBasicBlock());
    CgFunction MF(Ctx, F);
    auto *Loop = MF.createCgBasicBlock();
    auto *Exit = MF.createCgBasicBlock();
    MF.appendCgBasicBlock(Loop);
    MF.appendCgBasicBlock(Exit);
    auto Reg = [](unsigned R) { return CgOperand::createRegOperand(R, false); };
    auto Def = [](unsigned R) { return CgOperand::createRegOperand(R, true); };
    auto Imm = [](int I) { return CgOperand::createImmOperand(I); };
    auto Emit = [&](unsigned Op, SmallVector<CgOperand, 6> Args) {
      MF.createCgInstruction(*Loop, MF.getTargetInstrInfo().get(Op), Args);
    };
    auto Base = Case == Alias ? X86::R9 : X86::R10;
    Emit(X86::MOV32rr, {Def(X86::EDX), Reg(X86::R13D)});
    if (Case == WithResult)
      Emit(X86::MOV32rr, {Def(X86::R14D), Reg(X86::R13D)});
    Emit(X86::MOV32rm,
         {Def(X86::R13D), Reg(Base), Imm(1), Reg(X86::R13), Imm(0), Reg(0)});
    Emit(X86::MOV32mr, {Reg(Case == WrongBase ? X86::RBX : Base), Imm(1),
                        Reg(Case == WrongIndex ? X86::R13 : X86::RDX),
                        Imm(Case == WrongDisp ? 4 : 0), Reg(0), Reg(X86::R9D)});
    Emit(X86::MOV32rr,
         {Def(X86::R9D), Reg(Case == WrongMove ? X86::ECX : X86::EDX)});
    Emit(X86::TEST32rr,
         {Reg(X86::R13D), Reg(Case == WrongTest ? X86::EDX : X86::R13D)});
    emitCondBr(MF, *Loop, Loop,
               Case == WrongBranch ? X86::COND_E : X86::COND_NE);
    Loop->addSuccessorWithoutProb(Exit);
    emitRet(MF, *Exit);
    auto &MC = Ctx.getMCLowering();
    MC.runOnCgFunction(MF, 1);
    ASSERT_TRUE(MC.hasDirectText());
    const auto &Bytes = Ctx.getObjBuffer();
    auto Dest = [&](int I) { return I + 2 + int8_t(Bytes[I + 1]); };
    if (Case == Valid || Case == WithResult) {
      const int Extra = Case == WithResult ? 3 : 0;
      ASSERT_EQ(Bytes.size(), 69u + 2 * Extra);
      // The peel must use R13 for the load and the saved EDX for the store.
      EXPECT_EQ(uint8_t(Bytes[6]), 0x2a);
      EXPECT_EQ(uint8_t(Bytes[10]), 0x12);
      EXPECT_EQ(Dest(14), 54);
      EXPECT_EQ(Dest(27), 59 + Extra);
      EXPECT_EQ(Dest(39), 62 + Extra);
      EXPECT_EQ(Dest(52), 16);
      EXPECT_EQ(Dest(57 + Extra), 68 + 2 * Extra);
    } else {
      ASSERT_GE(Bytes.size(), 3u);
      EXPECT_EQ(Dest(int(Bytes.size()) - 3), 0);
    }
    Ctx.finalize();
    finishLitmus(F);
  }
}

TEST(X86CgLowering, FoldOnlyProvenCountdownReductions) {
  enum Scenario {
    Wide,
    Narrow,
    SumCounter,
    SubCounter,
    WideCounter,
    InvariantReg,
    WideInvariantReg,
    DoubleAcc,
    WideAlias,
    WrongCopy,
    ClobberAcc,
    ClobberCounter,
    BaseWrite,
    IndexWrite,
    WrongStep,
    WrongTest,
    WrongBranch,
    ExtraStore
  };
  for (auto Case :
       {Wide, Narrow, SumCounter, SubCounter, WideCounter, InvariantReg,
        WideInvariantReg, DoubleAcc, WideAlias, WrongCopy, ClobberAcc,
        ClobberCounter, BaseWrite, IndexWrite, WrongStep, WrongTest,
        WrongBranch, ExtraStore}) {
    SCOPED_TRACE(Case);
    CompileContext Ctx;
    Ctx.Lazy = true;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, Ctx.VoidType, {}));
    F.appendBlock(F.createBasicBlock());
    CgFunction MF(Ctx, F);
    auto *Loop = MF.createCgBasicBlock();
    auto *Exit = MF.createCgBasicBlock();
    MF.appendCgBasicBlock(Loop);
    MF.appendCgBasicBlock(Exit);
    auto Reg = [](unsigned R) { return CgOperand::createRegOperand(R, false); };
    auto Def = [](unsigned R) { return CgOperand::createRegOperand(R, true); };
    auto Imm = [](int I) { return CgOperand::createImmOperand(I); };
    auto Emit = [&](unsigned Op, SmallVector<CgOperand, 6> Args) {
      MF.createCgInstruction(*Loop, MF.getTargetInstrInfo().get(Op), Args);
    };
    if (Case == SumCounter || Case == SubCounter || Case == InvariantReg) {
      Emit(Case == SubCounter ? X86::SUB32rr : X86::ADD32rr,
           {Def(X86::EAX), Reg(X86::EAX),
            Reg(Case == InvariantReg ? X86::EDX : X86::ECX)});
    } else if (Case == WideCounter || Case == WrongCopy || Case == ClobberAcc ||
               Case == ClobberCounter) {
      const auto Tmp = Case == ClobberAcc       ? X86::EAX
                       : Case == ClobberCounter ? X86::ECX
                                                : X86::EDX;
      Emit(X86::MOV32rr,
           {Def(Tmp), Reg(Case == WrongCopy ? X86::EBX : X86::ECX)});
      Emit(X86::ADD64rr, {Def(X86::RAX), Reg(X86::RAX),
                          Reg(Case == ClobberAcc       ? X86::RAX
                              : Case == ClobberCounter ? X86::RCX
                                                       : X86::RDX)});
    } else if (Case == WideInvariantReg || Case == WideAlias ||
               Case == DoubleAcc) {
      Emit(X86::SUB64rr, {Def(X86::RAX), Reg(X86::RAX),
                          Reg(Case == WideAlias   ? X86::RCX
                              : Case == DoubleAcc ? X86::RAX
                                                  : X86::RDX)});
    } else {
      unsigned Acc = Case == Narrow ? X86::EAX : X86::RAX;
      Emit(Case == Narrow ? X86::ADD32rm : X86::ADD64rm,
           {Def(Acc), Reg(Acc), Reg(Case == BaseWrite ? X86::RAX : X86::RBX),
            Imm(1), Reg(Case == IndexWrite ? X86::RCX : X86::RSI), Imm(0),
            Reg(0)});
    }
    if (Case == ExtraStore)
      Emit(X86::MOV64mr,
           {Reg(X86::RBX), Imm(1), Reg(0), Imm(0), Reg(0), Reg(X86::RAX)});
    Emit(X86::LEA64_32r, {Def(X86::ECX), Reg(X86::RCX), Imm(1), Reg(0),
                          Imm(Case == WrongStep ? -2 : -1), Reg(0)});
    Emit(X86::TEST32rr,
         {Reg(X86::ECX), Reg(Case == WrongTest ? X86::EAX : X86::ECX)});
    emitCondBr(MF, *Loop, Loop,
               Case == WrongBranch ? X86::COND_E : X86::COND_NE);
    Loop->addSuccessorWithoutProb(Exit);
    emitRet(MF, *Exit);
    auto &MC = Ctx.getMCLowering();
    MC.runOnCgFunction(MF, 1);
    ASSERT_TRUE(MC.hasDirectText());
    const auto &Bytes = Ctx.getObjBuffer();
    SmallVector<uint8_t, 36> Expected;
    if (Case == Wide || Case == Narrow) {
      if (Case == Wide)
        Expected.append({0x83, 0xe9, 1, 0x48, 0x83, 0xc1, 1, 0x48});
      Expected.append({0x0f, 0xaf, 0x0c, 0x33});
    } else if (Case == SumCounter || Case == SubCounter) {
      Expected.append({0x83, 0xe9, 1, 0x48, 0x01, 0xc9, 0x48, 0x83, 0xc1, 3,
                       0x48, 0x0f, 0xaf, 0xc9, 0x48, 0xc1, 0xe9, 3});
    } else if (Case == WideCounter) {
      Expected.append({0x89, 0xca, 0x48, 0x01, 0xd0, 0x83, 0xe9, 1,    0x89,
                       0xca, 0x48, 0x83, 0xc2, 1,    0x48, 0x0f, 0xaf, 0xca,
                       0x48, 0xd1, 0xe9, 0x31, 0xd2, 0x83, 0xc2, 1});
    } else if (Case == InvariantReg || Case == WideInvariantReg) {
      if (Case == WideInvariantReg)
        Expected.append({0x83, 0xe9, 1, 0x48, 0x83, 0xc1, 1, 0x48});
      Expected.append({0x0f, 0xaf, 0xca});
    }
    if (!Expected.empty()) {
      if (Case == Wide || Case == WideCounter || Case == WideInvariantReg)
        Expected.push_back(0x48);
      Expected.push_back(Case == SubCounter || Case == WideInvariantReg ? 0x29
                                                                        : 0x01);
      Expected.append({0xc8, 0x31, 0xc9, 0xc3});
      ASSERT_EQ(Expected.size(), Bytes.size());
      for (size_t I = 0; I < Expected.size(); ++I)
        EXPECT_EQ(Expected[I], uint8_t(Bytes[I]));
    } else {
      ASSERT_GE(Bytes.size(), 3u);
      EXPECT_EQ(uint8_t(Bytes[Bytes.size() - 3]),
                Case == WrongBranch ? 0x74 : 0x75);
    }
    Ctx.finalize();
    finishLitmus(F);
  }
}

TEST(X86CgLowering, ForwardNarrowAccumulatorReextendsOnlyOnTheBackedge) {
  enum Scenario {
    Byte,
    SignedByte,
    Word,
    SignedWord,
    OtherSource,
    SourceClobbered,
    Prefix,
    PrefixReadsAcc,
    PrefixWritesAcc,
    WrongWidth,
    PartialOverlap,
    Adjacent,
    Clobbered
  };
  for (auto Case : {Byte, SignedByte, Word, SignedWord, OtherSource,
                    SourceClobbered, Prefix, PrefixReadsAcc, PrefixWritesAcc,
                    WrongWidth, PartialOverlap, Adjacent, Clobbered}) {
    SCOPED_TRACE(Case);
    CompileContext Ctx;
    Ctx.Lazy = true;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, Ctx.VoidType, {}));
    F.appendBlock(F.createBasicBlock());
    CgFunction MF(Ctx, F);
    auto *Loop = MF.createCgBasicBlock();
    auto *Exit = MF.createCgBasicBlock();
    MF.appendCgBasicBlock(Loop);
    MF.appendCgBasicBlock(Exit);
    auto Reg = [](unsigned R) { return CgOperand::createRegOperand(R, false); };
    auto Def = [](unsigned R) { return CgOperand::createRegOperand(R, true); };
    auto Imm = [](int I) { return CgOperand::createImmOperand(I); };
    auto Emit = [&](unsigned Op, SmallVector<CgOperand, 6> Args) {
      MF.createCgInstruction(*Loop, MF.getTargetInstrInfo().get(Op), Args);
    };
    const bool IsByte = Case == Byte || Case == SignedByte;
    const bool Signed = Case == SignedByte || Case == SignedWord;
    const auto Acc = IsByte ? X86::EDI : X86::R9D;
    const bool Different = Case == OtherSource || Case == SourceClobbered ||
                           Case == Prefix || Case == PrefixReadsAcc ||
                           Case == PrefixWritesAcc;
    if (Case == Prefix || Case == PrefixReadsAcc || Case == PrefixWritesAcc)
      Emit(X86::MOVZX32rm8,
           {Def(Case == PrefixWritesAcc ? Acc : X86::EDX), Reg(X86::RBX),
            Imm(1), Reg(Case == PrefixReadsAcc ? X86::R9 : X86::RSI), Imm(4),
            Reg(0)});
    Emit(IsByte ? (Signed ? X86::MOVSX32rm8 : X86::MOVZX32rm8)
                : (Signed ? X86::MOVSX32rm16 : X86::MOVZX32rm16),
         {Def(Acc), Reg(X86::RBX), Imm(1), Reg(X86::RSI), Imm(0), Reg(0)});
    Emit(X86::ADD32rr, {Def(Acc), Reg(Acc), Reg(X86::ECX)});
    auto Src = IsByte               ? X86::DIL
               : Case == WrongWidth ? X86::R9B
               : Different          ? X86::DX
                                    : X86::R9W;
    Emit(IsByte || Case == WrongWidth ? X86::MOV8mr : X86::MOV16mr,
         {Reg(X86::RBX), Imm(1), Reg(X86::RSI), Imm(0), Reg(0), Reg(Src)});
    if (Case == PartialOverlap || Case == Adjacent)
      Emit(X86::MOV16mr, {Reg(X86::RBX), Imm(1), Reg(X86::RSI),
                          Imm(Case == Adjacent ? 2 : 1), Reg(0), Reg(X86::DX)});
    if (Case == SourceClobbered)
      Emit(X86::MOV32rr, {Def(X86::EDX), Reg(X86::ECX)});
    if (Case == Clobbered)
      Emit(X86::MOV32rr, {Def(Acc), Reg(X86::ECX)});
    Emit(X86::TEST32rr, {Reg(X86::ECX), Reg(X86::ECX)});
    emitCondBr(MF, *Loop, Loop, X86::COND_NE);
    Loop->addSuccessorWithoutProb(Exit);
    emitRet(MF, *Exit);
    auto &MC = Ctx.getMCLowering();
    MC.runOnCgFunction(MF, 1);
    ASSERT_TRUE(MC.hasDirectText());
    const auto &Bytes = Ctx.getObjBuffer();
    ASSERT_GE(Bytes.size(), 12u);
    const int Branch = int(Bytes.size()) - 3;
    ASSERT_EQ(uint8_t(Bytes[Branch]), 0x75);
    const int Target = Branch + 2 + int8_t(Bytes[Branch + 1]);
    if (IsByte || Case == Word || Case == SignedWord || Case == Adjacent) {
      ASSERT_EQ(Target, IsByte ? 4 : 5);
      EXPECT_EQ(uint8_t(Bytes[Target]), IsByte ? 0x40 : 0x45);
      EXPECT_EQ(uint8_t(Bytes[Target + 1]), 0x0f);
      EXPECT_EQ(uint8_t(Bytes[Target + 2]), (Signed ? 0xbe : 0xb6) + !IsByte);
      EXPECT_EQ(uint8_t(Bytes[Target + 3]), IsByte ? 0xff : 0xc9);
    } else if (Case == OtherSource || Case == Prefix) {
      // The first entry skips MOVZX r9d,dx and the optional replay of the
      // preceding load into EDX, which clobbers the stored value.
      const int PrefixBytes = Case == Prefix ? 5 : 0;
      ASSERT_EQ(Target, 7 + PrefixBytes);
      ASSERT_GT(Branch, Target + 4 + PrefixBytes);
      EXPECT_EQ(uint8_t(Bytes[Target - 2]), 0xeb);
      EXPECT_EQ(uint8_t(Bytes[Target - 1]), 4 + PrefixBytes);
      EXPECT_EQ(uint8_t(Bytes[Target]), 0x44);
      EXPECT_EQ(uint8_t(Bytes[Target + 1]), 0x0f);
      EXPECT_EQ(uint8_t(Bytes[Target + 2]), 0xb7);
      EXPECT_EQ(uint8_t(Bytes[Target + 3]), 0xca);
      for (int J = 0; J < PrefixBytes; ++J)
        EXPECT_EQ(Bytes[J], Bytes[Target + 4 + J]);
    } else {
      EXPECT_EQ(Target, 0);
    }
    Ctx.finalize();
    finishLitmus(F);
  }
}

TEST(X86CgLowering, ForwardOnlyStableLoopAccumulator) {
  enum Scenario {
    Valid,
    Offset,
    Scale,
    AddressWrite,
    AliasWrite,
    SecondStore,
    Adjacent,
    Partial,
    LowNeighbor,
    LowOverlap,
    UnknownBase,
    UnknownIndex,
    Wide,
    WideOverlap,
    WideClobber
  };
  for (auto Case : {Valid, Offset, Scale, AddressWrite, AliasWrite, SecondStore,
                    Adjacent, Partial, LowNeighbor, LowOverlap, UnknownBase,
                    UnknownIndex, Wide, WideOverlap, WideClobber}) {
    SCOPED_TRACE(Case);
    CompileContext Ctx;
    Ctx.Lazy = true;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, Ctx.VoidType, {}));
    F.appendBlock(F.createBasicBlock());
    CgFunction MF(Ctx, F);
    auto *Loop = MF.createCgBasicBlock();
    auto *Exit = MF.createCgBasicBlock();
    MF.appendCgBasicBlock(Loop);
    MF.appendCgBasicBlock(Exit);
    auto Reg = [](unsigned R) { return CgOperand::createRegOperand(R, false); };
    auto Def = [](unsigned R) { return CgOperand::createRegOperand(R, true); };
    auto Imm = [](int I) { return CgOperand::createImmOperand(I); };
    auto Emit = [&](unsigned Op, SmallVector<CgOperand, 6> Args) {
      MF.createCgInstruction(*Loop, MF.getTargetInstrInfo().get(Op), Args);
    };

    const bool IsWide =
        Case == Wide || Case == WideOverlap || Case == WideClobber;
    const unsigned Acc = IsWide ? X86::RAX : X86::EAX;
    Emit(IsWide ? X86::MOV64rm : X86::MOV32rm,
         {Def(Acc), Reg(X86::RBX), Imm(1), Reg(X86::RSI), Imm(0), Reg(0)});
    if (IsWide)
      Emit(X86::ADD64rm,
           {Def(Acc), Reg(Acc), Reg(X86::RDX), Imm(1), Reg(0), Imm(0), Reg(0)});
    else
      Emit(X86::ADD32rr, {Def(Acc), Reg(Acc), Reg(X86::ECX)});
    auto Store = [&]() {
      Emit(IsWide ? X86::MOV64mr : X86::MOV32mr,
           {Reg(X86::RBX), Imm(Case == Scale ? 2 : 1), Reg(X86::RSI),
            Imm(Case == Offset ? 4 : 0), Reg(0), Reg(Acc)});
    };
    if (Case == LowNeighbor || Case == LowOverlap)
      Emit(X86::MOV64mr,
           {Reg(X86::RBX), Imm(1), Reg(X86::RSI),
            Imm(Case == LowNeighbor ? -8 : -7), Reg(0), Reg(X86::RDX)});
    Store();
    if (Case == SecondStore)
      Store();
    if (Case == Adjacent || Case == Partial || IsWide || Case == UnknownBase ||
        Case == UnknownIndex)
      Emit(X86::MOV8mr,
           {Reg(Case == UnknownBase ? X86::RDI : X86::RBX), Imm(1),
            Reg(Case == UnknownIndex ? X86::RDI : X86::RSI),
            Imm((IsWide ? 8 : 4) - (Case == Partial || Case == WideOverlap)),
            Reg(0), Reg(X86::CL)});
    if (Case == WideClobber)
      Emit(X86::MOV32rr, {Def(X86::EAX), Reg(X86::ECX)});
    if (Case == AddressWrite || Case == AliasWrite)
      Emit(X86::MOV32rr,
           {Def(Case == AddressWrite ? X86::ESI : X86::EAX), Reg(X86::ECX)});
    Emit(X86::TEST32rr, {Reg(X86::ECX), Reg(X86::ECX)});
    emitCondBr(MF, *Loop, Loop, X86::COND_NE);
    Loop->addSuccessorWithoutProb(Exit);
    emitRet(MF, *Exit);
    auto &MC = Ctx.getMCLowering();
    MC.runOnCgFunction(MF, 1);
    ASSERT_TRUE(MC.hasDirectText());
    const auto &Bytes = Ctx.getObjBuffer();
    ASSERT_GE(Bytes.size(), 10u);
    EXPECT_EQ(uint8_t(Bytes[IsWide ? 1 : 0]), 0x8b);
    if (Case == Wide) {
      // add rax, qword ptr [rdx]
      EXPECT_EQ(uint8_t(Bytes[4]), 0x48);
      EXPECT_EQ(uint8_t(Bytes[5]), 0x03);
      EXPECT_EQ(uint8_t(Bytes[6]), 0x02);
    }
    const int Branch = int(Bytes.size()) - 3;
    ASSERT_EQ(uint8_t(Bytes[Branch]), 0x75);
    const bool Skip = Case == Valid || Case == Adjacent ||
                      Case == LowNeighbor || Case == Wide;
    EXPECT_EQ(Branch + 2 + int8_t(Bytes[Branch + 1]),
              Skip ? (IsWide ? 4 : 3) : 0);
    Ctx.finalize();
    finishLitmus(F);
  }
}
#endif

TEST(X86CgLowering, PairedReductionPreservesOddEntryAndExitFlags) {
  enum Scenario { Valid, HighReg, Alias, CounterUse, Store, WrongStep };
  for (auto Case : {Valid, HighReg, Alias, CounterUse, Store, WrongStep}) {
    SCOPED_TRACE(Case);
    CompileContext Ctx;
    Ctx.Lazy = true;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, Ctx.VoidType, {}));
    F.appendBlock(F.createBasicBlock());
    CgFunction MF(Ctx, F);
    auto *Loop = MF.createCgBasicBlock();
    auto *Exit = MF.createCgBasicBlock();
    MF.appendCgBasicBlock(Loop);
    MF.appendCgBasicBlock(Exit);
    auto Reg = [](unsigned R) { return CgOperand::createRegOperand(R, false); };
    auto Def = [](unsigned R) { return CgOperand::createRegOperand(R, true); };
    auto Imm = [](int I) { return CgOperand::createImmOperand(I); };
    auto Emit = [&](unsigned Op, SmallVector<CgOperand, 6> Args) {
      MF.createCgInstruction(*Loop, MF.getTargetInstrInfo().get(Op), Args);
    };
    const auto IV = Case == HighReg ? X86::R9D : X86::EDI;
    const auto Wide = Case == HighReg ? X86::R9 : X86::RDI;
    Emit(X86::MOV32rm, {Def(X86::EAX), Reg(X86::RBX), Imm(1),
                        Reg(Case == Alias ? Wide : X86::RSI), Imm(0), Reg(0)});
    Emit(X86::MOV32rm,
         {Def(X86::ECX), Reg(X86::RBX), Imm(1), Reg(X86::RSI), Imm(4), Reg(0)});
    Emit(X86::IMUL32rr, {Def(X86::EAX), Reg(X86::EAX), Reg(X86::ECX)});
    Emit(X86::ADD32rr, {Def(X86::EDX), Reg(X86::EDX),
                        Reg(Case == CounterUse ? IV : X86::EAX)});
    if (Case == Store)
      Emit(X86::MOV32mr, {Reg(X86::RBX), Imm(1), Reg(X86::RSI), Imm(0), Reg(0),
                          Reg(X86::EDX)});
    Emit(X86::LEA64_32r,
         {Def(X86::ESI), Reg(X86::RSI), Imm(1), Reg(0), Imm(8), Reg(0)});
    Emit(X86::LEA64_32r, {Def(IV), Reg(Wide), Imm(1), Reg(0),
                          Imm(Case == WrongStep ? -2 : -1), Reg(0)});
    Emit(X86::TEST32rr, {Reg(IV), Reg(IV)});
    emitCondBr(MF, *Loop, Loop, X86::COND_NE);
    Loop->addSuccessorWithoutProb(Exit);
    emitRet(MF, *Exit);
    auto &MC = Ctx.getMCLowering();
    MC.runOnCgFunction(MF, 1);
    ASSERT_TRUE(MC.hasDirectText());
    const auto &Bytes = Ctx.getObjBuffer();
    ASSERT_GE(Bytes.size(), 8u);
    if (Case == Valid || Case == HighReg) {
      // TEST low byte,1 / JE first / ADD counter,1 / JMP second.
      const auto High = Case == HighReg ? 1u : 0u;
      ASSERT_GE(Bytes.size(), 49u + High * 3);
      EXPECT_EQ(uint8_t(Bytes[0]), 0x40u + High);
      EXPECT_EQ(uint8_t(Bytes[1]), 0xf6);
      EXPECT_EQ(uint8_t(Bytes[4]), 0x74);
      const unsigned First = 6 + uint8_t(Bytes[5]);
      ASSERT_EQ(First, 11u + High);
      ASSERT_EQ(uint8_t(Bytes[First - 2]), 0xeb);
      const unsigned Length = uint8_t(Bytes[First - 1]);
      ASSERT_EQ(Length, 15u);
      for (unsigned I = 0; I < Length; ++I)
        EXPECT_EQ(Bytes[First + I], Bytes[First + Length + I]);
      const unsigned Jump = First + 2 * Length + 3 + High;
      EXPECT_EQ(uint8_t(Bytes[Jump]), 0x75);
      EXPECT_EQ(int(Jump) + 2 + int8_t(Bytes[Jump + 1]), int(First));
      EXPECT_EQ(uint8_t(Bytes[Jump + 2 + High]), 0x85);
    } else {
      EXPECT_EQ(uint8_t(Bytes[Bytes.size() - 3]), 0x75);
    }
    Ctx.finalize();
    finishLitmus(F);
  }
}

TEST(X86CgLowering, CountedAffineLoopPreservesAddressWrapAndExit) {
  enum Scenario { Valid, Large, ExtraUse, NonzeroStart, WrongStep };
  for (auto Case : {Valid, Large, ExtraUse, NonzeroStart, WrongStep}) {
    SCOPED_TRACE(Case);
    CompileContext Ctx;
    Ctx.Lazy = true;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, Ctx.VoidType, {}));
    F.appendBlock(F.createBasicBlock());
    CgFunction MF(Ctx, F);
    auto *Pre = MF.createCgBasicBlock();
    auto *Loop = MF.createCgBasicBlock();
    auto *Exit = MF.createCgBasicBlock();
    for (auto *BB : {Pre, Loop, Exit})
      MF.appendCgBasicBlock(BB);
    auto Reg = [](unsigned R) { return CgOperand::createRegOperand(R, false); };
    auto Def = [](unsigned R) { return CgOperand::createRegOperand(R, true); };
    auto Imm = [](int I) { return CgOperand::createImmOperand(I); };
    auto Emit = [&](CgBasicBlock *BB, unsigned Op,
                    SmallVector<CgOperand, 6> Args) {
      MF.createCgInstruction(*BB, MF.getTargetInstrInfo().get(Op), Args);
    };
    if (Case == NonzeroStart)
      Emit(Pre, X86::MOV32ri, {Def(X86::ECX), Imm(1)});
    else
      Emit(Pre, X86::XOR32rr, {Def(X86::ECX), Reg(X86::ECX), Reg(X86::ECX)});
    Pre->addSuccessorWithoutProb(Loop);
    Emit(Loop, X86::MOV32rr, {Def(X86::EAX), Reg(X86::ECX)});
    Emit(Loop, X86::SHL32ri, {Def(X86::EAX), Reg(X86::EAX), Imm(2)});
    Emit(Loop, X86::LEA64_32r,
         {Def(X86::EAX), Reg(X86::RAX), Imm(1), Reg(X86::RDI), Imm(0), Reg(0)});
    Emit(Loop, X86::LEA64_32r,
         {Def(X86::EAX), Reg(0), Imm(4), Reg(X86::RAX), Imm(-16), Reg(0)});
    Emit(Loop, X86::MOV32rm,
         {Def(X86::EAX), Reg(X86::RDX), Imm(1), Reg(X86::RAX), Imm(0), Reg(0)});
    Emit(Loop, X86::ADD32rr,
         {Def(X86::ESI), Reg(X86::ESI),
          Reg(Case == ExtraUse ? X86::ECX : X86::EAX)});
    Emit(Loop, X86::LEA64_32r,
         {Def(X86::ECX), Reg(X86::RCX), Imm(1), Reg(0),
          Imm(Case == WrongStep ? 2 : 1), Reg(0)});
    Emit(Loop, X86::CMP32ri8, {Reg(X86::ECX), Imm(Case == Large ? 17 : 4)});
    emitCondBr(MF, *Loop, Loop, X86::COND_B);
    Loop->addSuccessorWithoutProb(Exit);
    emitRet(MF, *Exit);
    auto &MC = Ctx.getMCLowering();
    MC.runOnCgFunction(MF, 1);
    ASSERT_TRUE(MC.hasDirectText());
    const auto &Bytes = Ctx.getObjBuffer();
    if (Case == Valid) {
      // XOR, four copies of LEA/MOV/ADD, MOV ECX,4, CMP ECX,4, RET.
      ASSERT_EQ(Bytes.size(), 2 + 4 * 12 + 5 + 3 + 1u);
      for (unsigned I = 0; I < 4; ++I) {
        const unsigned Off = 2 + 12 * I;
        EXPECT_EQ(uint8_t(Bytes[Off]), 0x8d);
        EXPECT_EQ(support::endian::read32le(Bytes.data() + Off + 3),
                  16u * I - 16u);
      }
      EXPECT_EQ(uint8_t(Bytes[50]), 0xb9);
      EXPECT_EQ(support::endian::read32le(Bytes.data() + 51), 4u);
      EXPECT_EQ(uint8_t(Bytes[55]), 0x83);
      EXPECT_EQ(uint8_t(Bytes[57]), 4u);
    } else {
      ASSERT_GE(Bytes.size(), 3u);
      EXPECT_EQ(uint8_t(Bytes[Bytes.size() - 3]), 0x72);
    }
    EXPECT_EQ(Loop->back().getOperand(0).getMBB(), Loop);
    Ctx.finalize();
    finishLitmus(F);
  }
}

TEST(X86CgLowering, DirectDispatchOnlyBypassesSharedEmptyBackedges) {
  for (bool Table : {false, true}) {
    for (bool StoreValue : {false, true}) {
      CompileContext Ctx;
      Ctx.Lazy = true;
      Ctx.initialize();
      MFunction F(Ctx, 0);
      F.setFunctionType(MFunctionType::create(Ctx, Ctx.VoidType, {}));
      F.appendBlock(F.createBasicBlock());
      CgFunction MF(Ctx, F);
      auto *Header = MF.createCgBasicBlock();
      auto *Other = MF.createCgBasicBlock();
      auto *Latch = MF.createCgBasicBlock();
      for (auto *BB : {Header, Other, Latch})
        MF.appendCgBasicBlock(BB);
      emitCondBr(MF, *Header, Latch, X86::COND_E);
      Header->addSuccessorWithoutProb(Other);
      emitUncondBr(MF, *Other, Latch);
      if (StoreValue) {
        SmallVector<CgOperand, 2> Ops{
            CgOperand::createRegOperand(X86::EAX, true),
            CgOperand::createImmOperand(7)};
        MF.createCgInstruction(*Latch,
                               MF.getTargetInstrInfo().get(X86::MOV32ri), Ops);
      }
      emitUncondBr(MF, *Latch, Header);
      Latch->setAlignBackedge(true);
      if (Table) {
        CompileVector<CgBasicBlock *> Entries(Ctx.MemPool);
        Entries.push_back(Latch);
        MF.createJumpTableIndex(Entries);
      }
      auto &MC = Ctx.getMCLowering();
      MC.runOnCgFunction(MF, 1);
      ASSERT_TRUE(MC.hasDirectText());
      const auto &Bytes = Ctx.getObjBuffer();
      ASSERT_GE(Bytes.size(), 6u);
      // Two short branches, then the latch. Only the fixups should change.
      const int Dest = Table && !StoreValue ? 0 : 4;
      EXPECT_EQ(uint8_t(Bytes[0]), 0x74);
      EXPECT_EQ(2 + int8_t(Bytes[1]), Dest);
      EXPECT_EQ(uint8_t(Bytes[2]), 0xeb);
      EXPECT_EQ(4 + int8_t(Bytes[3]), Dest);
      EXPECT_EQ(Other->front().getOperand(0).getMBB(), Latch);
      if (Table) {
        const auto Base = Bytes.size() - 4;
        EXPECT_EQ(int64_t(Base) +
                      int32_t(support::endian::read32le(Bytes.data() + Base)),
                  4);
      }
      Ctx.finalize();
      finishLitmus(F);
    }
  }
}

TEST(X86CgLowering, ThreadGuardedStateThroughSharedLoopLatch) {
  enum Scenario {
    Known,
    Conditional,
    SideTransition,
    SidePair,
    SideRead,
    SideAlias,
    Memory,
    Clobber,
    Unknown,
    Overwrite,
    Stop,
    Early,
    WrongCC
  };
  for (auto Case :
       {Known, Conditional, SideTransition, SidePair, SideRead, SideAlias,
        Memory, Clobber, Unknown, Overwrite, Stop, Early, WrongCC}) {
    SCOPED_TRACE(Case);
    const bool SideEdge = Case == SideTransition || Case == SidePair ||
                          Case == SideRead || Case == SideAlias;
    CompileContext Ctx;
    Ctx.Lazy = true;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, Ctx.VoidType, {}));
    F.appendBlock(F.createBasicBlock());
    CgFunction MF(Ctx, F);
    const auto &TII = MF.getTargetInstrInfo();
    auto Block = [&]() {
      auto *BB = MF.createCgBasicBlock();
      MF.appendCgBasicBlock(BB);
      return BB;
    };
    auto *Header = Block(), *First = Block(), *Second = Block(),
         *Third = Block();
    auto *Default = Block(), *From = Block(), *Other = Block();
    auto *Fall = SideEdge ? Block() : nullptr;
    auto *Latch = Block();
    auto *Back = Block(), *Exit = Block();
    auto Guard = [&](CgBasicBlock *BB, unsigned Reg, int Value,
                     CgBasicBlock *Taken, CgBasicBlock *Fall,
                     X86::CondCode CC = X86::COND_E) {
      SmallVector<CgOperand, 2> Ops{CgOperand::createRegOperand(Reg, false),
                                    CgOperand::createImmOperand(Value)};
      MF.createCgInstruction(*BB, TII.get(X86::CMP32ri8), Ops);
      emitCondBr(MF, *BB, Taken, CC);
      BB->addSuccessorWithoutProb(Fall);
    };
    Guard(Header, X86::EDI, 9, Exit, First);
    Guard(First, X86::EDX, 0, From, Second);
    Guard(Second, X86::EDX, 1, Other, Third,
          Case == WrongCC ? X86::COND_NE : X86::COND_E);
    Guard(Third, X86::EDX, 2, From, Default);
    emitRet(MF, *Default);
    if (Case != Unknown) {
      SmallVector<CgOperand, 2> Set{CgOperand::createRegOperand(X86::EDX, true),
                                    CgOperand::createImmOperand(Case == Stop ? 3
                                                                : Case == Early
                                                                    ? 1
                                                                    : 2)};
      MF.createCgInstruction(*From, TII.get(X86::MOV32ri), Set);
    }
    if (Case == SidePair) {
      SmallVector<CgOperand, 2> Copy{
          CgOperand::createRegOperand(X86::EAX, true),
          CgOperand::createRegOperand(X86::ESI, false)};
      MF.createCgInstruction(*From, TII.get(X86::MOV32rr), Copy);
    }
    if (SideEdge)
      Guard(From, Case == SideRead ? X86::EDX : X86::ECX, 6, Latch, Other);
    else if (Case == Conditional)
      Guard(From, X86::ECX, 6, Latch, Other, X86::COND_NE);
    else
      emitUncondBr(MF, *From, Latch);
    if (SideEdge) {
      if (Case == SideAlias || Case == SidePair) {
        // A full-width address input can observe the moved 32-bit write.
        SmallVector<CgOperand, 6> Ops{
            CgOperand::createRegOperand(X86::EAX, true),
            CgOperand::createRegOperand(Case == SideAlias ? X86::RDX : X86::RSI,
                                        false),
            CgOperand::createImmOperand(1),
            CgOperand::createRegOperand(0, false),
            CgOperand::createImmOperand(1),
            CgOperand::createRegOperand(0, false)};
        MF.createCgInstruction(*Other, TII.get(X86::LEA64_32r), Ops);
      }
      SmallVector<CgOperand, 2> Set{CgOperand::createRegOperand(X86::EDX, true),
                                    CgOperand::createImmOperand(2)};
      MF.createCgInstruction(*Other, TII.get(X86::MOV32ri), Set);
      Guard(Other, X86::ECX, 7, Latch, Fall, X86::COND_NE);
      emitRet(MF, *Fall);
    } else
      emitUncondBr(MF, *Other, Latch);
    if (Case == Overwrite) {
      SmallVector<CgOperand, 6> Ops{
          CgOperand::createRegOperand(X86::RDX, true),
          CgOperand::createRegOperand(X86::RSI, false),
          CgOperand::createImmOperand(1),
          CgOperand::createRegOperand(0, false),
          CgOperand::createImmOperand(1),
          CgOperand::createRegOperand(0, false)};
      MF.createCgInstruction(*Latch, TII.get(X86::LEA64r), Ops);
    }
    if (Case == Memory || Case == Clobber) {
      // Store the known state, then reload through a potentially aliasing
      // pointer. Writing the state register must abort the staged copy.
      SmallVector<CgOperand, 6> Store{
          CgOperand::createRegOperand(X86::RDI, false),
          CgOperand::createImmOperand(1),
          CgOperand::createRegOperand(0, false),
          CgOperand::createImmOperand(0),
          CgOperand::createRegOperand(0, false),
          CgOperand::createRegOperand(X86::EDX, false)};
      MF.createCgInstruction(*Latch, TII.get(X86::MOV32mr), Store);
      SmallVector<CgOperand, 6> Load{
          CgOperand::createRegOperand(Case == Memory ? X86::ESI : X86::EDX,
                                      true),
          CgOperand::createRegOperand(X86::RAX, false),
          CgOperand::createImmOperand(1),
          CgOperand::createRegOperand(0, false),
          CgOperand::createImmOperand(0),
          CgOperand::createRegOperand(0, false)};
      MF.createCgInstruction(*Latch, TII.get(X86::MOV32rm), Load);
    }
    Guard(Latch, X86::ESI, 7, Exit, Back);
    Guard(Back, X86::EDX, 3, Header, Exit, X86::COND_NE);
    // Force relaxation of both the branch to the private copy and its exits.
    if (SideEdge) {
      for (unsigned N = 0; N < 32; ++N) {
        SmallVector<CgOperand, 2> Set{
            CgOperand::createRegOperand(X86::EAX, true),
            CgOperand::createImmOperand(N)};
        MF.createCgInstruction(*Exit, TII.get(X86::MOV32ri), Set);
      }
    }
    emitRet(MF, *Exit);

    auto &MC = Ctx.getMCLowering();
    MC.runOnCgFunction(MF, 1);
    ASSERT_TRUE(MC.hasDirectText());
    const auto &Bytes = Ctx.getObjBuffer();
    auto Dest = [&](int P) { return P + 2 + int8_t(Bytes[P + 1]); };
    ASSERT_GT(Bytes.size(), 22u);
    // The first selector compares against zero. Overwrite has a
    // wide LEA outside the supported flag-lifetime proof.
    int FirstBranch = 8;
#ifndef ZEN_ENABLE_DWASM
    if (Case != Overwrite)
      --FirstBranch;
#endif
    ASSERT_EQ(uint8_t(Bytes[FirstBranch]), 0x74);
    const int Source = Dest(FirstBranch);
    ASSERT_EQ(Source, FirstBranch + 13);
    int Moved = 0;
#ifndef ZEN_ENABLE_DWASM
    if (Case == SideTransition || Case == SidePair)
      Moved = Case == SidePair ? 7 : 5;
#endif
    const int Branch = Source + (Case == Unknown ? 0 : 5) +
                       (Case == SidePair ? 2 : 0) - Moved +
                       (Case == Conditional || SideEdge ? 3 : 0);
    ASSERT_GE(Bytes.size(), size_t(Branch + 2));
    if (SideEdge) {
      ASSERT_GE(Bytes.size(), size_t(Branch + 6));
      ASSERT_EQ(uint8_t(Bytes[Branch]), 0x0f);
      ASSERT_EQ(uint8_t(Bytes[Branch + 1]), 0x84);
      auto Rel32 = [&](int P) {
        return P + 4 +
               int32_t(llvm::support::endian::read32le(Bytes.data() + P));
      };
      int Side = Rel32(Branch + 2);
      ASSERT_GT(Side, Dest(3) + 128);
      ASSERT_GE(Bytes.size(), size_t(Side + 23));
      EXPECT_EQ(uint8_t(Bytes[Side - 1]), 0xc3);
      if (Moved) {
        EXPECT_EQ(uint8_t(Bytes[Side]), 0xba);
        EXPECT_EQ(uint8_t(Bytes[Side + 1]), 2);
        if (Case == SidePair) {
          EXPECT_EQ(uint8_t(Bytes[Side + 5]), 0x89);
          EXPECT_EQ(uint8_t(Bytes[Side + 6]), 0xf0);
        }
        Side += Moved;
        ASSERT_GE(Bytes.size(), size_t(Side + 23));
      } else {
        EXPECT_EQ(uint8_t(Bytes[Source]), 0xba);
      }
      EXPECT_EQ(Rel32(Side + 5), Dest(3));
      EXPECT_EQ(uint8_t(Bytes[Side + 13]), 0x85);
      EXPECT_EQ(Rel32(Side + 14), Source);
      EXPECT_EQ(Rel32(Side + 19), Dest(3));
      // The recurring path starts immediately after the outlined transition.
      EXPECT_EQ(uint8_t(Bytes[Branch + 6]),
                Case == SidePair || Case == SideAlias ? 0x8d : 0xba);
    } else if (Case == Conditional) {
      // The arm defines fresh flags, so the header can branch to it directly.
      const int Copy = Branch + 2;
      ASSERT_GE(Bytes.size(), size_t(Copy + 12));
      EXPECT_EQ(uint8_t(Bytes[Branch]), 0x74);
      EXPECT_EQ(Dest(Branch), Copy + 12);
      EXPECT_EQ(Dest(Copy + 3), Dest(3));
      EXPECT_EQ(uint8_t(Bytes[Copy + 8]), 0x75);
      EXPECT_EQ(Dest(Copy + 8), Source);
      EXPECT_EQ(Dest(Copy + 10), Dest(3));
    } else if (Case == Known || Case == Memory) {
      // Latch exit, header exit, selected compare and jump to its body.
      int Copy = Branch;
      if (Case == Memory) {
        ASSERT_GE(Bytes.size(), size_t(Copy + 4));
        // mov [rdi], edx followed by mov esi, [rax].
        EXPECT_EQ(uint8_t(Bytes[Copy]), 0x89);
        EXPECT_EQ(uint8_t(Bytes[Copy + 1]), 0x17);
        EXPECT_EQ(uint8_t(Bytes[Copy + 2]), 0x8b);
        EXPECT_EQ(uint8_t(Bytes[Copy + 3]), 0x30);
        Copy += 4;
      }
      ASSERT_GE(Bytes.size(), size_t(Copy + 15));
      EXPECT_EQ(Dest(Copy + 3), Dest(3));
      EXPECT_EQ(Dest(Copy + 8), Dest(3));
      EXPECT_EQ(uint8_t(Bytes[Copy + 12]), 2);
      EXPECT_EQ(Dest(Copy + 13), Source);
    } else {
      EXPECT_EQ(uint8_t(Bytes[Branch]), 0xeb);
      EXPECT_EQ(Dest(Branch), Dest(FirstBranch + 5) + 2);
    }
    EXPECT_EQ(From->back().getOperand(0).getMBB(), Latch);
    Ctx.finalize();
    finishLitmus(F);
  }
}

TEST(X86CgLowering, DirectDispatchRequiresKnownStateAcrossLoopPrefix) {
  enum Scenario {
    Unchanged,
    Assigned,
    BodyClobber,
    PrefixClobber,
    Merged,
    Duplicate
  };
  for (auto Case :
       {Unchanged, Assigned, BodyClobber, PrefixClobber, Merged, Duplicate}) {
    SCOPED_TRACE(Case);
    CompileContext Ctx;
    Ctx.Lazy = true;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, Ctx.VoidType, {}));
    F.appendBlock(F.createBasicBlock());
    CgFunction MF(Ctx, F);
    const auto &TII = MF.getTargetInstrInfo();
    auto Block = [&]() {
      auto *BB = MF.createCgBasicBlock();
      MF.appendCgBasicBlock(BB);
      return BB;
    };
    auto *Header = Block(), *First = Block(), *Second = Block(),
         *Third = Block();
    auto *Default = Block(), *Body = Block(), *Other = Block();
    auto *Latch = Block(), *Exit = Block();
    auto Cmp = [&](CgBasicBlock *BB, unsigned Reg, int Value) {
      SmallVector<CgOperand, 2> Ops{CgOperand::createRegOperand(Reg, false),
                                    CgOperand::createImmOperand(Value)};
      MF.createCgInstruction(*BB, TII.get(X86::CMP32ri8), Ops);
    };
    // An RDX write invalidates the EDX proof even though the registers differ.
    auto Lea = [&](CgBasicBlock *BB, unsigned Dst) {
      SmallVector<CgOperand, 6> Ops{
          CgOperand::createRegOperand(Dst, true),
          CgOperand::createRegOperand(X86::RDI, false),
          CgOperand::createImmOperand(1),
          CgOperand::createRegOperand(0, false),
          CgOperand::createImmOperand(1),
          CgOperand::createRegOperand(0, false)};
      MF.createCgInstruction(*BB, TII.get(X86::LEA64r), Ops);
    };
    Cmp(Header, X86::EDI, 8);
    emitCondBr(MF, *Header, Exit, X86::COND_AE);
    Header->addSuccessorWithoutProb(First);
    Lea(First, Case == PrefixClobber ? X86::RDX : X86::RDI);
    Cmp(First, X86::EDX, 1);
    emitCondBr(MF, *First, Body, X86::COND_E);
    First->addSuccessorWithoutProb(Second);
    Cmp(Second, X86::EDX, 2);
    emitCondBr(MF, *Second, Case == Merged ? Body : Other, X86::COND_E);
    Second->addSuccessorWithoutProb(Third);
    Cmp(Third, X86::EDX, Case == Duplicate ? 1 : 3);
    emitCondBr(MF, *Third, Other, X86::COND_E);
    Third->addSuccessorWithoutProb(Default);
    emitRet(MF, *Default);
    Cmp(Body, X86::ECX, 7);
    if (Case == BodyClobber)
      Lea(Body, X86::RDX);
    if (Case == Assigned) {
      SmallVector<CgOperand, 2> Ops{CgOperand::createRegOperand(X86::EDX, true),
                                    CgOperand::createImmOperand(2)};
      MF.createCgInstruction(*Body, TII.get(X86::MOV32ri), Ops);
    }
    emitCondBr(MF, *Body, Latch, X86::COND_NE);
    Body->addSuccessorWithoutProb(Other);
    Cmp(Other, X86::ECX, 6);
    emitUncondBr(MF, *Other, Latch);
    emitUncondBr(MF, *Latch, Header);
    Latch->setAlignBackedge(true);
    emitRet(MF, *Exit);
    CompileVector<CgBasicBlock *> Entries(Ctx.MemPool);
    Entries.push_back(Latch);
    MF.createJumpTableIndex(Entries);

    auto &MC = Ctx.getMCLowering();
    MC.runOnCgFunction(MF, 1);
    ASSERT_TRUE(MC.hasDirectText());
    const auto &Bytes = Ctx.getObjBuffer();
    // Resolve the short branches in the original dispatch to check the
    // specialized targets independently of the size of the copied prefix.
    auto Dest = [&](int Offset) {
      return Offset + 2 + int8_t(Bytes[Offset + 1]);
    };
    ASSERT_GE(Bytes.size(), 20u);
    const int BodyStart = Dest(12);
    ASSERT_EQ(BodyStart, 25);
    const int Branch = BodyStart + 3 +
                       (Case == BodyClobber ? 4
                        : Case == Assigned  ? 5
                                            : 0);
    ASSERT_GE(Bytes.size(), size_t(Branch + 2));
    if (Case == Unchanged || Case == Assigned) {
      const int Copy = Branch + 2;
      ASSERT_GE(Bytes.size(), size_t(Copy + 11));
      EXPECT_EQ(uint8_t(Bytes[Branch]), 0x74); // inverted JNE
      EXPECT_EQ(Dest(Branch), Dest(17));
      // cmp + jae to the original exit, then lea, then jump to the proven arm.
      for (int I = 0; I < 9; ++I)
        if (I != 4) {
          EXPECT_EQ(Bytes[Copy + I], Bytes[I]);
        }
      EXPECT_EQ(Dest(Copy + 3), Dest(3));
      EXPECT_EQ(uint8_t(Bytes[Copy + 9]), 0xeb);
      EXPECT_EQ(Dest(Copy + 9), Case == Assigned ? Dest(17) : BodyStart);
    } else {
      EXPECT_EQ(uint8_t(Bytes[Branch]), 0x75);
      EXPECT_EQ(Dest(Branch), 0);
    }
    EXPECT_EQ(Body->back().getOperand(0).getMBB(), Latch);
    Ctx.finalize();
    finishLitmus(F);
  }
}
#endif

// Design reference: CVE-2026-156171 (Wasmtime before 51.0.1 fuel metering
// bypass via Cranelift LICM).
TEST(X86CgLowering, CgLoopOptSkipsNeverTakenAndGasMeteredLoops) {
  // (a1) Loop containing a never-taken conditional branch (diamond):
  //      Preheader -> Header -> {NeverTaken, Latch}, NeverTaken -> Latch,
  //      Latch -> Header, Header -> Exit.
  {
    CompileContext Ctx;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    MType *Void = &CompileContext::VoidType;
    F.setFunctionType(MFunctionType::create(Ctx, *Void, {}));
    MBasicBlock *MIRBB = F.createBasicBlock();
    F.appendBlock(MIRBB);

    CgFunction MF(Ctx, F);
    CgBasicBlock *Preheader = MF.createCgBasicBlock();
    CgBasicBlock *Header = MF.createCgBasicBlock();
    CgBasicBlock *NeverTaken = MF.createCgBasicBlock();
    CgBasicBlock *Latch = MF.createCgBasicBlock();
    CgBasicBlock *Exit = MF.createCgBasicBlock();
    MF.appendCgBasicBlock(Preheader);
    MF.appendCgBasicBlock(Header);
    MF.appendCgBasicBlock(NeverTaken);
    MF.appendCgBasicBlock(Latch);
    MF.appendCgBasicBlock(Exit);

    constexpr uint64_t NeverTakenImm = 0x123456789abcdef1ULL;
    constexpr uint64_t HeaderImm = 0x1122334455667788ULL;

    emitUncondBr(MF, *Preheader, Header);
    emitMov64riWithUse(MF, *Header, HeaderImm);
    emitCondBr(MF, *Header, Exit, X86::COND_E);
    emitCondBr(MF, *Header, NeverTaken, X86::COND_NE);
    emitUncondBr(MF, *Header, Latch);
    emitMov64riWithUse(MF, *NeverTaken, NeverTakenImm);
    emitUncondBr(MF, *NeverTaken, Latch);
    emitUncondBr(MF, *Latch, Header);
    emitRet(MF, *Exit);

    runCgLoopOpt(MF);
    const std::string Dump = dumpCg(MF);
    EXPECT_FALSE(blockContainsMov64ri(*Preheader, NeverTakenImm)) << Dump;
    EXPECT_TRUE(blockContainsMov64ri(*NeverTaken, NeverTakenImm)) << Dump;
    EXPECT_TRUE(blockContainsMov64ri(*Preheader, HeaderImm)) << Dump;
    finishLitmus(F);
  }

  // (a2) Two-latch loop: neither latch dominates the other, so neither may
  //      hoist its invariant MOV64ri into Preheader.
  {
    CompileContext Ctx;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    MType *Void = &CompileContext::VoidType;
    F.setFunctionType(MFunctionType::create(Ctx, *Void, {}));
    MBasicBlock *MIRBB = F.createBasicBlock();
    F.appendBlock(MIRBB);

    CgFunction MF(Ctx, F);
    CgBasicBlock *Preheader = MF.createCgBasicBlock();
    CgBasicBlock *Header = MF.createCgBasicBlock();
    CgBasicBlock *LatchA = MF.createCgBasicBlock();
    CgBasicBlock *LatchB = MF.createCgBasicBlock();
    CgBasicBlock *Exit = MF.createCgBasicBlock();
    MF.appendCgBasicBlock(Preheader);
    MF.appendCgBasicBlock(Header);
    MF.appendCgBasicBlock(LatchA);
    MF.appendCgBasicBlock(LatchB);
    MF.appendCgBasicBlock(Exit);

    constexpr uint64_t LatchAImm = 0xaaaa1111bbbb2222ULL;
    constexpr uint64_t LatchBImm = 0xcccc3333dddd4444ULL;

    emitUncondBr(MF, *Preheader, Header);
    emitCondBr(MF, *Header, Exit, X86::COND_E);
    emitCondBr(MF, *Header, LatchA, X86::COND_NE);
    emitUncondBr(MF, *Header, LatchB);
    emitMov64riWithUse(MF, *LatchA, LatchAImm);
    emitUncondBr(MF, *LatchA, Header);
    emitMov64riWithUse(MF, *LatchB, LatchBImm);
    emitUncondBr(MF, *LatchB, Header);
    emitRet(MF, *Exit);

    runCgLoopOpt(MF);
    const std::string Dump = dumpCg(MF);
    EXPECT_FALSE(blockContainsMov64ri(*Preheader, LatchAImm)) << Dump;
    EXPECT_FALSE(blockContainsMov64ri(*Preheader, LatchBImm)) << Dump;
    EXPECT_TRUE(blockContainsMov64ri(*LatchA, LatchAImm)) << Dump;
    EXPECT_TRUE(blockContainsMov64ri(*LatchB, LatchBImm)) << Dump;
    finishLitmus(F);
  }

  // (b1) Gas-metered loop: hoisting from Header and Body must be completely
  //      suppressed when any block in the loop branches to GasExceedMBB.
  {
    CompileContext Ctx;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    MType *Void = &CompileContext::VoidType;
    F.setFunctionType(MFunctionType::create(Ctx, *Void, {}));
    MBasicBlock *MIRBB = F.createBasicBlock();
    F.appendBlock(MIRBB);

    CgFunction MF(Ctx, F);
    CgBasicBlock *Preheader = MF.createCgBasicBlock();
    CgBasicBlock *Header = MF.createCgBasicBlock();
    CgBasicBlock *Body = MF.createCgBasicBlock();
    CgBasicBlock *Exit = MF.createCgBasicBlock();
    CgBasicBlock *GasExceed = MF.createCgBasicBlock();
    MF.appendCgBasicBlock(Preheader);
    MF.appendCgBasicBlock(Header);
    MF.appendCgBasicBlock(Body);
    MF.appendCgBasicBlock(Exit);
    MF.appendCgBasicBlock(GasExceed);
    MF.setGasExceedMBB(GasExceed);

    constexpr uint64_t GasHeaderImm = 0x2468ace13579bdf0ULL;
    constexpr uint64_t GasBodyImm = 0x9988776655443322ULL;

    emitUncondBr(MF, *Preheader, Header);
    emitMov64riWithUse(MF, *Header, GasHeaderImm);
    emitCondBr(MF, *Header, GasExceed, X86::COND_B);
    emitCondBr(MF, *Header, Exit, X86::COND_E);
    emitUncondBr(MF, *Header, Body);
    emitMov64riWithUse(MF, *Body, GasBodyImm);
    emitUncondBr(MF, *Body, Header);
    emitRet(MF, *Exit);
    emitRet(MF, *GasExceed);

    runCgLoopOpt(MF);
    const std::string Dump = dumpCg(MF);
    EXPECT_FALSE(blockContainsMov64ri(*Preheader, GasHeaderImm)) << Dump;
    EXPECT_FALSE(blockContainsMov64ri(*Preheader, GasBodyImm)) << Dump;
    EXPECT_TRUE(blockContainsMov64ri(*Header, GasHeaderImm)) << Dump;
    EXPECT_TRUE(blockContainsMov64ri(*Body, GasBodyImm)) << Dump;
    finishLitmus(F);
  }

  // (b2) Inner loop nested inside an outer loop whose latch checks gas:
  //      enclosing loop gas check suppresses inner-loop hoisting too.
  {
    CompileContext Ctx;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    MType *Void = &CompileContext::VoidType;
    F.setFunctionType(MFunctionType::create(Ctx, *Void, {}));
    MBasicBlock *MIRBB = F.createBasicBlock();
    F.appendBlock(MIRBB);

    CgFunction MF(Ctx, F);
    CgBasicBlock *OuterPre = MF.createCgBasicBlock();
    CgBasicBlock *OuterHdr = MF.createCgBasicBlock();
    CgBasicBlock *InnerPre = MF.createCgBasicBlock();
    CgBasicBlock *InnerHdr = MF.createCgBasicBlock();
    CgBasicBlock *OuterLatch = MF.createCgBasicBlock();
    CgBasicBlock *Exit = MF.createCgBasicBlock();
    CgBasicBlock *GasExceed = MF.createCgBasicBlock();
    MF.appendCgBasicBlock(OuterPre);
    MF.appendCgBasicBlock(OuterHdr);
    MF.appendCgBasicBlock(InnerPre);
    MF.appendCgBasicBlock(InnerHdr);
    MF.appendCgBasicBlock(OuterLatch);
    MF.appendCgBasicBlock(Exit);
    MF.appendCgBasicBlock(GasExceed);
    MF.setGasExceedMBB(GasExceed);

    constexpr uint64_t InnerImm = 0x55aa55aa12341234ULL;

    emitUncondBr(MF, *OuterPre, OuterHdr);
    emitCondBr(MF, *OuterHdr, Exit, X86::COND_E);
    emitUncondBr(MF, *OuterHdr, InnerPre);
    emitUncondBr(MF, *InnerPre, InnerHdr);
    emitMov64riWithUse(MF, *InnerHdr, InnerImm);
    emitCondBr(MF, *InnerHdr, InnerHdr, X86::COND_NE);
    emitUncondBr(MF, *InnerHdr, OuterLatch);
    emitCondBr(MF, *OuterLatch, GasExceed, X86::COND_B);
    emitUncondBr(MF, *OuterLatch, OuterHdr);
    emitRet(MF, *Exit);
    emitRet(MF, *GasExceed);

    runCgLoopOpt(MF);
    const std::string Dump = dumpCg(MF);
    EXPECT_FALSE(blockContainsMov64ri(*InnerPre, InnerImm)) << Dump;
    EXPECT_FALSE(blockContainsMov64ri(*OuterPre, InnerImm)) << Dump;
    EXPECT_TRUE(blockContainsMov64ri(*InnerHdr, InnerImm)) << Dump;
    finishLitmus(F);
  }

  // (c) Unconditional non-gas loop: hoisting from both Header and sole latch
  //     Body MUST still succeed.
  {
    CompileContext Ctx;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    MType *Void = &CompileContext::VoidType;
    F.setFunctionType(MFunctionType::create(Ctx, *Void, {}));
    MBasicBlock *MIRBB = F.createBasicBlock();
    F.appendBlock(MIRBB);

    CgFunction MF(Ctx, F);
    CgBasicBlock *Preheader = MF.createCgBasicBlock();
    CgBasicBlock *Header = MF.createCgBasicBlock();
    CgBasicBlock *Body = MF.createCgBasicBlock();
    CgBasicBlock *Exit = MF.createCgBasicBlock();
    MF.appendCgBasicBlock(Preheader);
    MF.appendCgBasicBlock(Header);
    MF.appendCgBasicBlock(Body);
    MF.appendCgBasicBlock(Exit);

    constexpr uint64_t HeaderImm = 0x0fedcba987654321ULL;
    constexpr uint64_t BodyImm = 0x0123456789abcdefULL;

    emitUncondBr(MF, *Preheader, Header);
    emitMov64riWithUse(MF, *Header, HeaderImm);
    emitCondBr(MF, *Header, Exit, X86::COND_E);
    emitUncondBr(MF, *Header, Body);
    emitMov64riWithUse(MF, *Body, BodyImm);
    emitUncondBr(MF, *Body, Header);
    emitRet(MF, *Exit);

    runCgLoopOpt(MF);
    const std::string Dump = dumpCg(MF);
    EXPECT_TRUE(blockContainsMov64ri(*Preheader, HeaderImm)) << Dump;
    EXPECT_TRUE(blockContainsMov64ri(*Preheader, BodyImm)) << Dump;
    EXPECT_FALSE(blockContainsMov64ri(*Header, HeaderImm)) << Dump;
    EXPECT_FALSE(blockContainsMov64ri(*Body, BodyImm)) << Dump;
    finishLitmus(F);
  }
}

TEST(X86CgLowering, X86CgLoweringPopulatesGasExceedMBBFromMIR) {
  CompileContext Ctx;
  Ctx.initialize();
  MFunction F(Ctx, 0);
  MType *I32 = &CompileContext::I32Type;
  F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32}));
  MBasicBlock *Entry = F.createBasicBlock();
  MBasicBlock *GasExceed =
      F.getOrCreateExceptionSetBB(ErrorCode::GasLimitExceeded);
  F.appendBlock(Entry);
  F.appendBlock(GasExceed);

  auto *Param = F.createInstruction<DreadInstruction>(false, *Entry, I32, 0);
  auto *Cmp = F.createInstruction<CmpInstruction>(
      false, *Entry, CmpInstruction::ICMP_ULT, I32, Param,
      makeInt(F, *Entry, I32, 17));
  F.createInstruction<BrIfInstruction>(true, *Entry, Ctx, Cmp, GasExceed);
  Entry->addSuccessor(GasExceed);
  retImm(F, *Entry, I32, 1);
  retImm(F, *GasExceed, I32, 0);

  CgFunction MF(Ctx, F);
  X86CgLowering Lowering(MF);
  EXPECT_NE(MF.getGasExceedMBB(), nullptr);
  finishLitmus(F);
}

TEST(X86CgLowering, SoftMemCheckDynamicBaseSmallOffsetUsesLea64r) {
  for (uint64_t Offset : {uint64_t(65532), uint64_t(INT32_MAX) - 4}) {
    CompileContext Ctx;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    MType *I32 = &CompileContext::I32Type;
    MType *Void = &CompileContext::VoidType;
    F.setFunctionType(MFunctionType::create(Ctx, *Void, {I32, I32}));
    MBasicBlock *Entry = F.createBasicBlock();
    MBasicBlock *OobBB =
        F.getOrCreateExceptionSetBB(ErrorCode::OutOfBoundsMemory);
    F.appendBlock(Entry);
    F.appendBlock(OobBB);
    Entry->addSuccessor(OobBB);

    auto *Base = F.createInstruction<DreadInstruction>(false, *Entry, I32, 0);
    auto *Boundary =
        F.createInstruction<DreadInstruction>(false, *Entry, I32, 1);
    F.createInstruction<WasmCheckMemoryAccessInstruction>(
        true, *Entry, Ctx, Base, Offset, 4u, Boundary);
    F.createInstruction<ReturnInstruction>(true, *Entry, Void, nullptr);
    F.createInstruction<ReturnInstruction>(true, *OobBB, Void, nullptr);

    CgFunction MF(Ctx, F);
    X86CgLowering Lowering(MF);
    const std::string Dump = dumpCg(MF);
    EXPECT_EQ(countOpcode(MF, X86::LEA64r), 1u) << Dump;
    EXPECT_EQ(countOpcode(MF, X86::MOV64ri), 0u) << Dump;
    EXPECT_EQ(countOpcode(MF, X86::ADD64rr), 0u) << Dump;
    EXPECT_EQ(countOpcode(MF, X86::CMP64rr), 1u) << Dump;
    const auto Jccs = collectJcc(MF);
    ASSERT_EQ(Jccs.size(), 1u) << Dump;
    EXPECT_EQ(Jccs[0].CC, X86::COND_A) << Dump;

    bool FoundLea = false;
    for (CgBasicBlock *BB : MF) {
      for (auto &MI : *BB) {
        if (MI.getOpcode() == X86::LEA64r) {
          FoundLea = true;
          ASSERT_GE(MI.getNumOperands(), 6u) << Dump;
          EXPECT_EQ(MI.getOperand(2).getImm(), 1) << Dump;
          EXPECT_EQ(MI.getOperand(3).getReg(), X86::NoRegister) << Dump;
          EXPECT_EQ(MI.getOperand(4).getImm(), static_cast<int64_t>(Offset + 4))
              << Dump;
          EXPECT_EQ(MI.getOperand(5).getReg(), X86::NoRegister) << Dump;
        }
      }
    }
    EXPECT_TRUE(FoundLea) << Dump;
    finishLitmus(F);
  }
}

TEST(X86CgLowering, SoftMemCheckDynamicBaseLargeOffsetUsesMovAdd) {
  CompileContext Ctx;
  Ctx.initialize();
  MFunction F(Ctx, 0);
  MType *I32 = &CompileContext::I32Type;
  MType *Void = &CompileContext::VoidType;
  F.setFunctionType(MFunctionType::create(Ctx, *Void, {I32, I32}));
  MBasicBlock *Entry = F.createBasicBlock();
  MBasicBlock *OobBB =
      F.getOrCreateExceptionSetBB(ErrorCode::OutOfBoundsMemory);
  F.appendBlock(Entry);
  F.appendBlock(OobBB);
  Entry->addSuccessor(OobBB);

  auto *Base = F.createInstruction<DreadInstruction>(false, *Entry, I32, 0);
  auto *Boundary = F.createInstruction<DreadInstruction>(false, *Entry, I32, 1);
  F.createInstruction<WasmCheckMemoryAccessInstruction>(
      true, *Entry, Ctx, Base, static_cast<uint64_t>(INT32_MAX), 1u, Boundary);
  F.createInstruction<ReturnInstruction>(true, *Entry, Void, nullptr);
  F.createInstruction<ReturnInstruction>(true, *OobBB, Void, nullptr);

  CgFunction MF(Ctx, F);
  X86CgLowering Lowering(MF);
  const std::string Dump = dumpCg(MF);
  EXPECT_EQ(countOpcode(MF, X86::LEA64r), 0u) << Dump;
  EXPECT_EQ(countOpcode(MF, X86::ADD64rr), 1u) << Dump;
  EXPECT_EQ(countOpcode(MF, X86::CMP64rr), 1u) << Dump;
  const auto Jccs = collectJcc(MF);
  ASSERT_EQ(Jccs.size(), 1u) << Dump;
  EXPECT_EQ(Jccs[0].CC, X86::COND_A) << Dump;
  finishLitmus(F);
}

TEST(X86CgLowering, SoftMemCheckConstBaseSmallOffsetUsesCmp64ri32CondB) {
  for (uint64_t Offset : {uint64_t(65532), uint64_t(INT32_MAX) - 4}) {
    CompileContext Ctx;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    MType *I32 = &CompileContext::I32Type;
    MType *Void = &CompileContext::VoidType;
    F.setFunctionType(MFunctionType::create(Ctx, *Void, {I32}));
    MBasicBlock *Entry = F.createBasicBlock();
    MBasicBlock *OobBB =
        F.getOrCreateExceptionSetBB(ErrorCode::OutOfBoundsMemory);
    F.appendBlock(Entry);
    F.appendBlock(OobBB);
    Entry->addSuccessor(OobBB);

    auto *Boundary =
        F.createInstruction<DreadInstruction>(false, *Entry, I32, 0);
    F.createInstruction<WasmCheckMemoryAccessInstruction>(
        true, *Entry, Ctx, nullptr, Offset, 4u, Boundary);
    F.createInstruction<ReturnInstruction>(true, *Entry, Void, nullptr);
    F.createInstruction<ReturnInstruction>(true, *OobBB, Void, nullptr);

    CgFunction MF(Ctx, F);
    X86CgLowering Lowering(MF);
    const std::string Dump = dumpCg(MF);
    EXPECT_EQ(countOpcode(MF, X86::CMP64ri32), 1u) << Dump;
    EXPECT_EQ(countOpcode(MF, X86::MOV64ri), 0u) << Dump;
    EXPECT_EQ(countOpcode(MF, X86::CMP64rr), 0u) << Dump;
    const auto Jccs = collectJcc(MF);
    ASSERT_EQ(Jccs.size(), 1u) << Dump;
    EXPECT_EQ(Jccs[0].CC, X86::COND_B) << Dump;

    bool FoundCmp = false;
    for (CgBasicBlock *BB : MF) {
      for (auto &MI : *BB) {
        if (MI.getOpcode() == X86::CMP64ri32) {
          FoundCmp = true;
          EXPECT_EQ(MI.getOperand(1).getImm(), static_cast<int64_t>(Offset + 4))
              << Dump;
        }
      }
    }
    EXPECT_TRUE(FoundCmp) << Dump;
    finishLitmus(F);
  }
}

TEST(X86CgLowering, SoftMemCheckConstBaseLargeOffsetUsesMovCmpCondA) {
  CompileContext Ctx;
  Ctx.initialize();
  MFunction F(Ctx, 0);
  MType *I32 = &CompileContext::I32Type;
  MType *Void = &CompileContext::VoidType;
  F.setFunctionType(MFunctionType::create(Ctx, *Void, {I32}));
  MBasicBlock *Entry = F.createBasicBlock();
  MBasicBlock *OobBB =
      F.getOrCreateExceptionSetBB(ErrorCode::OutOfBoundsMemory);
  F.appendBlock(Entry);
  F.appendBlock(OobBB);
  Entry->addSuccessor(OobBB);

  auto *Boundary = F.createInstruction<DreadInstruction>(false, *Entry, I32, 0);
  F.createInstruction<WasmCheckMemoryAccessInstruction>(
      true, *Entry, Ctx, nullptr, static_cast<uint64_t>(INT32_MAX), 1u,
      Boundary);
  F.createInstruction<ReturnInstruction>(true, *Entry, Void, nullptr);
  F.createInstruction<ReturnInstruction>(true, *OobBB, Void, nullptr);

  CgFunction MF(Ctx, F);
  X86CgLowering Lowering(MF);
  const std::string Dump = dumpCg(MF);
  EXPECT_EQ(countOpcode(MF, X86::CMP64ri32), 0u) << Dump;
  EXPECT_EQ(countOpcode(MF, X86::CMP64rr), 1u) << Dump;
  const auto Jccs = collectJcc(MF);
  ASSERT_EQ(Jccs.size(), 1u) << Dump;
  EXPECT_EQ(Jccs[0].CC, X86::COND_A) << Dump;
  finishLitmus(F);
}

TEST(X86CgLowering, SoftMemCheckOffsetSizeOverflowBranchesToOob) {
  CompileContext Ctx;
  Ctx.initialize();
  MFunction F(Ctx, 0);
  MType *I32 = &CompileContext::I32Type;
  MType *Void = &CompileContext::VoidType;
  F.setFunctionType(MFunctionType::create(Ctx, *Void, {I32}));
  MBasicBlock *Entry = F.createBasicBlock();
  MBasicBlock *OobBB =
      F.getOrCreateExceptionSetBB(ErrorCode::OutOfBoundsMemory);
  F.appendBlock(Entry);
  F.appendBlock(OobBB);
  Entry->addSuccessor(OobBB);

  auto *Boundary = F.createInstruction<DreadInstruction>(false, *Entry, I32, 0);
  F.createInstruction<WasmCheckMemoryAccessInstruction>(
      true, *Entry, Ctx, nullptr, UINT64_MAX - 2u, 4u, Boundary);
  F.createInstruction<ReturnInstruction>(true, *Entry, Void, nullptr);
  F.createInstruction<ReturnInstruction>(true, *OobBB, Void, nullptr);

  CgFunction MF(Ctx, F);
  X86CgLowering Lowering(MF);
  const std::string Dump = dumpCg(MF);
  EXPECT_EQ(countOpcode(MF, X86::CMP64ri32), 0u) << Dump;
  EXPECT_EQ(countOpcode(MF, X86::CMP64rr), 0u) << Dump;
  EXPECT_EQ(countOpcode(MF, X86::LEA64r), 0u) << Dump;
  EXPECT_GE(countOpcode(MF, X86::JMP_1), 1u) << Dump;
  EXPECT_EQ(collectJcc(MF).size(), 0u) << Dump;
  finishLitmus(F);
}

TEST(X86CgLowering, LoadConstIndexFoldsIntoDisp32) {
  struct Case {
    bool I64Idx;
    uint32_t Scale;
    int32_t Offset;
    uint64_t Idx;
    int64_t ExpectedDisp;
  };
  const Case Cases[] = {
      {false, 1, 8, 16, 24},
      {false, 4, 8, 10, 48},
      {false, 8, -16, 2, 0},
      {false, 1, 0, 0, 0},
      {false, 1, -1, 0x80000000ull, INT32_MAX},
      {false, 4, 3, 0x1fffffffull, INT32_MAX},
      {true, 4, 0, static_cast<uint64_t>(-16), -64},
      {true, 8, -2147483640, static_cast<uint64_t>(-1), INT32_MIN},
      {true, 1, 0, static_cast<uint64_t>(-1), -1},
  };
  for (const Case &C : Cases) {
    CompileContext Ctx;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    MType *I32 = &CompileContext::I32Type;
    MType *I64 = &CompileContext::I64Type;
    MType *Ptr = MPointerType::create(Ctx, *I32);
    MType *IdxTy = C.I64Idx ? I64 : I32;
    F.setFunctionType(MFunctionType::create(Ctx, *I32, {I64}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);

    auto *BaseInt =
        F.createInstruction<DreadInstruction>(false, *Entry, I64, 0);
    auto *Base = F.createInstruction<ConversionInstruction>(
        false, *Entry, OP_inttoptr, Ptr, BaseInt);
    MInstruction *Idx = makeInt(F, *Entry, IdxTy, C.Idx);
    auto *Ld = F.createInstruction<LoadInstruction>(false, *Entry, I32, Base,
                                                    C.Scale, Idx, C.Offset);
    F.createInstruction<ReturnInstruction>(true, *Entry, I32, Ld);

    CgFunction MF(Ctx, F);
    X86CgLowering Lowering(MF);
    const std::string Dump = dumpCg(MF);
    EXPECT_EQ(countOpcode(MF, X86::MOV32ri), 0u) << Dump;
    EXPECT_EQ(countOpcode(MF, X86::MOV64ri), 0u) << Dump;
    EXPECT_EQ(countOpcode(MF, TargetOpcode::SUBREG_TO_REG), 0u) << Dump;

    bool FoundLoad = false;
    for (CgBasicBlock *BB : MF) {
      for (auto &MI : *BB) {
        if (MI.getOpcode() == X86::MOV32rm) {
          FoundLoad = true;
          ASSERT_GE(MI.getNumOperands(), 6u) << Dump;
          EXPECT_EQ(MI.getOperand(2).getImm(), 1) << Dump;
          EXPECT_EQ(MI.getOperand(3).getReg(), X86::NoRegister) << Dump;
          EXPECT_EQ(MI.getOperand(4).getImm(), C.ExpectedDisp) << Dump;
          EXPECT_EQ(MI.getOperand(5).getReg(), X86::NoRegister) << Dump;
        }
      }
    }
    EXPECT_TRUE(FoundLoad) << Dump;
    finishLitmus(F);
  }
}

TEST(X86CgLowering, LoadConstIndexOutOfDisp32DoesNotFold) {
  struct Case {
    bool I64Idx;
    uint32_t Scale;
    int32_t Offset;
    uint64_t Idx;
  };
  const Case Cases[] = {
      {false, 1, 0, 0x80000000ull},
      {false, 1, 0, 0xffffffffull},
      {false, 4, 0, 0x20000000ull},
      {true, 1, -1, static_cast<uint64_t>(INT32_MIN)},
      {true, 4, 0, 0x4000000000000000ull},
      {true, 1, 0, 0x8000000000000000ull},
  };
  for (const Case &C : Cases) {
    CompileContext Ctx;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    MType *I32 = &CompileContext::I32Type;
    MType *I64 = &CompileContext::I64Type;
    MType *Ptr = MPointerType::create(Ctx, *I32);
    MType *IdxTy = C.I64Idx ? I64 : I32;
    F.setFunctionType(MFunctionType::create(Ctx, *I32, {I64}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);

    auto *BaseInt =
        F.createInstruction<DreadInstruction>(false, *Entry, I64, 0);
    auto *Base = F.createInstruction<ConversionInstruction>(
        false, *Entry, OP_inttoptr, Ptr, BaseInt);
    MInstruction *Idx = makeInt(F, *Entry, IdxTy, C.Idx);
    auto *Ld = F.createInstruction<LoadInstruction>(false, *Entry, I32, Base,
                                                    C.Scale, Idx, C.Offset);
    F.createInstruction<ReturnInstruction>(true, *Entry, I32, Ld);

    CgFunction MF(Ctx, F);
    X86CgLowering Lowering(MF);
    const std::string Dump = dumpCg(MF);
    if (!C.I64Idx) {
      EXPECT_GE(countOpcode(MF, TargetOpcode::SUBREG_TO_REG), 1u) << Dump;
    }

    bool FoundLoad = false;
    for (CgBasicBlock *BB : MF) {
      for (auto &MI : *BB) {
        if (MI.getOpcode() == X86::MOV32rm) {
          FoundLoad = true;
          ASSERT_GE(MI.getNumOperands(), 6u) << Dump;
          EXPECT_EQ(MI.getOperand(2).getImm(), static_cast<int64_t>(C.Scale))
              << Dump;
          EXPECT_NE(MI.getOperand(3).getReg(), X86::NoRegister) << Dump;
          EXPECT_EQ(MI.getOperand(4).getImm(), static_cast<int64_t>(C.Offset))
              << Dump;
        }
      }
    }
    EXPECT_TRUE(FoundLoad) << Dump;
    finishLitmus(F);
  }
}

TEST(X86CgLowering, StoreConstIndexFoldsAndKeepsDynAddSeparate) {
  struct Case {
    bool I64Idx;
    uint32_t Scale;
    int32_t Offset;
    uint64_t Idx;
    bool ExpectFold;
    int64_t ExpectedDisp;
  };
  const Case Cases[] = {
      {false, 4, 12, 5, true, 32},
      {true, 8, 0, static_cast<uint64_t>(-4), true, -32},
      {false, 1, 0, 0xffffffffull, false, 0},
  };
  for (const Case &C : Cases) {
    CompileContext Ctx;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    MType *I32 = &CompileContext::I32Type;
    MType *I64 = &CompileContext::I64Type;
    MType *Void = &CompileContext::VoidType;
    MType *Ptr = MPointerType::create(Ctx, *I32);
    MType *IdxTy = C.I64Idx ? I64 : I32;
    F.setFunctionType(MFunctionType::create(Ctx, *Void, {I64, I32}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);

    auto *BaseInt =
        F.createInstruction<DreadInstruction>(false, *Entry, I64, 0);
    auto *Val = F.createInstruction<DreadInstruction>(false, *Entry, I32, 1);
    auto *Base = F.createInstruction<ConversionInstruction>(
        false, *Entry, OP_inttoptr, Ptr, BaseInt);
    MInstruction *Idx = makeInt(F, *Entry, IdxTy, C.Idx);
    F.createInstruction<StoreInstruction>(true, *Entry, Void, Val, Base,
                                          C.Scale, Idx, C.Offset);
    F.createInstruction<ReturnInstruction>(true, *Entry, Void, nullptr);

    CgFunction MF(Ctx, F);
    X86CgLowering Lowering(MF);
    const std::string Dump = dumpCg(MF);
    if (C.ExpectFold) {
      EXPECT_EQ(countOpcode(MF, X86::MOV32ri), 0u) << Dump;
      EXPECT_EQ(countOpcode(MF, X86::MOV64ri), 0u) << Dump;
      EXPECT_EQ(countOpcode(MF, TargetOpcode::SUBREG_TO_REG), 0u) << Dump;
    } else {
      EXPECT_GE(countOpcode(MF, TargetOpcode::SUBREG_TO_REG), 1u) << Dump;
    }

    bool FoundStore = false;
    for (CgBasicBlock *BB : MF) {
      for (auto &MI : *BB) {
        if (MI.getOpcode() == X86::MOV32mr) {
          FoundStore = true;
          ASSERT_GE(MI.getNumOperands(), 6u) << Dump;
          if (C.ExpectFold) {
            EXPECT_EQ(MI.getOperand(1).getImm(), 1) << Dump;
            EXPECT_EQ(MI.getOperand(2).getReg(), X86::NoRegister) << Dump;
            EXPECT_EQ(MI.getOperand(3).getImm(), C.ExpectedDisp) << Dump;
          } else {
            EXPECT_EQ(MI.getOperand(1).getImm(), static_cast<int64_t>(C.Scale))
                << Dump;
            EXPECT_NE(MI.getOperand(2).getReg(), X86::NoRegister) << Dump;
            EXPECT_EQ(MI.getOperand(3).getImm(), static_cast<int64_t>(C.Offset))
                << Dump;
          }
        }
      }
    }
    EXPECT_TRUE(FoundStore) << Dump;
    finishLitmus(F);
  }

  // Non-constant Add(dyn, imm) must NOT fold into Displacement (wrap32).
  {
    CompileContext Ctx;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    MType *I32 = &CompileContext::I32Type;
    MType *I64 = &CompileContext::I64Type;
    MType *Ptr = MPointerType::create(Ctx, *I32);
    F.setFunctionType(MFunctionType::create(Ctx, *I32, {I64, I32}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);

    auto *BaseInt =
        F.createInstruction<DreadInstruction>(false, *Entry, I64, 0);
    auto *Dyn = F.createInstruction<DreadInstruction>(false, *Entry, I32, 1);
    auto *Base = F.createInstruction<ConversionInstruction>(
        false, *Entry, OP_inttoptr, Ptr, BaseInt);
    auto *AddIdx = F.createInstruction<BinaryInstruction>(
        false, *Entry, OP_add, I32, Dyn, makeInt(F, *Entry, I32, 16));
    auto *Ld = F.createInstruction<LoadInstruction>(false, *Entry, I32, Base,
                                                    1u, AddIdx, 4);
    F.createInstruction<ReturnInstruction>(true, *Entry, I32, Ld);

    CgFunction MF(Ctx, F);
    X86CgLowering Lowering(MF);
    const std::string Dump = dumpCg(MF);
    bool FoundLoad = false;
    for (CgBasicBlock *BB : MF) {
      for (auto &MI : *BB) {
        if (MI.getOpcode() == X86::MOV32rm) {
          FoundLoad = true;
          ASSERT_GE(MI.getNumOperands(), 6u) << Dump;
          EXPECT_NE(MI.getOperand(3).getReg(), X86::NoRegister) << Dump;
          EXPECT_EQ(MI.getOperand(4).getImm(), 4) << Dump;
        }
      }
    }
    EXPECT_TRUE(FoundLoad) << Dump;
    finishLitmus(F);
  }
}

TEST(X86CgLowering, SoftMemCheckPostOptConstBaseFoldsIntoBaseOffset) {
  // Small combined offset folds to CMP64ri32 + COND_B.
  for (const std::pair<uint64_t, uint64_t> &P :
       {std::pair<uint64_t, uint64_t>{0x100u, 0x200u},
        std::pair<uint64_t, uint64_t>{0x7ffffffbu, 0u}}) {
    CompileContext Ctx;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    MType *I32 = &CompileContext::I32Type;
    MType *Void = &CompileContext::VoidType;
    F.setFunctionType(MFunctionType::create(Ctx, *Void, {I32}));
    MBasicBlock *Entry = F.createBasicBlock();
    MBasicBlock *OobBB =
        F.getOrCreateExceptionSetBB(ErrorCode::OutOfBoundsMemory);
    F.appendBlock(Entry);
    F.appendBlock(OobBB);
    Entry->addSuccessor(OobBB);

    MInstruction *Base = makeInt(F, *Entry, I32, P.first);
    auto *Boundary =
        F.createInstruction<DreadInstruction>(false, *Entry, I32, 0);
    F.createInstruction<WasmCheckMemoryAccessInstruction>(
        true, *Entry, Ctx, Base, P.second, 4u, Boundary);
    F.createInstruction<ReturnInstruction>(true, *Entry, Void, nullptr);
    F.createInstruction<ReturnInstruction>(true, *OobBB, Void, nullptr);

    CgFunction MF(Ctx, F);
    X86CgLowering Lowering(MF);
    const std::string Dump = dumpCg(MF);
    EXPECT_EQ(countOpcode(MF, X86::CMP64ri32), 1u) << Dump;
    EXPECT_EQ(countOpcode(MF, X86::LEA64r), 0u) << Dump;
    EXPECT_EQ(countOpcode(MF, X86::ADD64rr), 0u) << Dump;
    EXPECT_EQ(countOpcode(MF, X86::MOV32ri), 0u) << Dump;
    EXPECT_EQ(countOpcode(MF, X86::MOV64ri), 0u) << Dump;
    const auto Jccs = collectJcc(MF);
    ASSERT_EQ(Jccs.size(), 1u) << Dump;
    EXPECT_EQ(Jccs[0].CC, X86::COND_B) << Dump;

    bool FoundCmp = false;
    for (CgBasicBlock *BB : MF) {
      for (auto &MI : *BB) {
        if (MI.getOpcode() == X86::CMP64ri32) {
          FoundCmp = true;
          EXPECT_EQ(MI.getOperand(1).getImm(),
                    static_cast<int64_t>(P.first + P.second + 4u))
              << Dump;
        }
      }
    }
    EXPECT_TRUE(FoundCmp) << Dump;
    finishLitmus(F);
  }

  // Combined offset > INT32_MAX folds into materialized CMP64rr + COND_A.
  for (uint64_t BaseVal : {uint64_t(0x7ffffffcu), uint64_t(0xffffffffu)}) {
    CompileContext Ctx;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    MType *I32 = &CompileContext::I32Type;
    MType *Void = &CompileContext::VoidType;
    F.setFunctionType(MFunctionType::create(Ctx, *Void, {I32}));
    MBasicBlock *Entry = F.createBasicBlock();
    MBasicBlock *OobBB =
        F.getOrCreateExceptionSetBB(ErrorCode::OutOfBoundsMemory);
    F.appendBlock(Entry);
    F.appendBlock(OobBB);
    Entry->addSuccessor(OobBB);

    MInstruction *Base = makeInt(F, *Entry, I32, BaseVal);
    auto *Boundary =
        F.createInstruction<DreadInstruction>(false, *Entry, I32, 0);
    F.createInstruction<WasmCheckMemoryAccessInstruction>(
        true, *Entry, Ctx, Base, 0u, 4u, Boundary);
    F.createInstruction<ReturnInstruction>(true, *Entry, Void, nullptr);
    F.createInstruction<ReturnInstruction>(true, *OobBB, Void, nullptr);

    CgFunction MF(Ctx, F);
    X86CgLowering Lowering(MF);
    const std::string Dump = dumpCg(MF);
    EXPECT_EQ(countOpcode(MF, X86::CMP64ri32), 0u) << Dump;
    EXPECT_EQ(countOpcode(MF, X86::LEA64r), 0u) << Dump;
    EXPECT_EQ(countOpcode(MF, X86::ADD64rr), 0u) << Dump;
    EXPECT_EQ(countOpcode(MF, X86::CMP64rr), 1u) << Dump;
    const auto Jccs = collectJcc(MF);
    ASSERT_EQ(Jccs.size(), 1u) << Dump;
    EXPECT_EQ(Jccs[0].CC, X86::COND_A) << Dump;
    finishLitmus(F);
  }

  // Overflow on BaseVal + BaseOffset or (BaseVal + BaseOffset) + Size -> JMP_1.
  for (const std::pair<uint64_t, uint64_t> &P :
       {std::pair<uint64_t, uint64_t>{16u, UINT64_MAX - 8u},
        std::pair<uint64_t, uint64_t>{4u, UINT64_MAX - 6u}}) {
    CompileContext Ctx;
    Ctx.initialize();
    MFunction F(Ctx, 0);
    MType *I32 = &CompileContext::I32Type;
    MType *Void = &CompileContext::VoidType;
    F.setFunctionType(MFunctionType::create(Ctx, *Void, {I32}));
    MBasicBlock *Entry = F.createBasicBlock();
    MBasicBlock *OobBB =
        F.getOrCreateExceptionSetBB(ErrorCode::OutOfBoundsMemory);
    F.appendBlock(Entry);
    F.appendBlock(OobBB);
    Entry->addSuccessor(OobBB);

    MInstruction *Base = makeInt(F, *Entry, I32, P.first);
    auto *Boundary =
        F.createInstruction<DreadInstruction>(false, *Entry, I32, 0);
    F.createInstruction<WasmCheckMemoryAccessInstruction>(
        true, *Entry, Ctx, Base, P.second, 4u, Boundary);
    F.createInstruction<ReturnInstruction>(true, *Entry, Void, nullptr);
    F.createInstruction<ReturnInstruction>(true, *OobBB, Void, nullptr);

    CgFunction MF(Ctx, F);
    X86CgLowering Lowering(MF);
    const std::string Dump = dumpCg(MF);
    EXPECT_EQ(countOpcode(MF, X86::CMP64ri32), 0u) << Dump;
    EXPECT_EQ(countOpcode(MF, X86::CMP64rr), 0u) << Dump;
    EXPECT_EQ(countOpcode(MF, X86::LEA64r), 0u) << Dump;
    EXPECT_GE(countOpcode(MF, X86::JMP_1), 1u) << Dump;
    EXPECT_EQ(collectJcc(MF).size(), 0u) << Dump;
    finishLitmus(F);
  }
}

namespace {

CgRegister emitSyntheticDef(CgFunction &MF, CgBasicBlock &BB, unsigned Opc,
                            const TargetRegisterClass *RC) {
  auto &MRI = MF.getRegInfo();
  const auto &TII = MF.getTargetInstrInfo();
  CgRegister Def = MRI.createVirtualRegister(RC);
  CgRegister G32A = MRI.createVirtualRegister(&X86::GR32RegClass);
  CgRegister G32B = MRI.createVirtualRegister(&X86::GR32RegClass);
  CgRegister G64A = MRI.createVirtualRegister(&X86::GR64RegClass);
  switch (Opc) {
  case X86::MOV32r0: {
    SmallVector<CgOperand, 1> Ops{CgOperand::createRegOperand(Def, true)};
    MF.createCgInstruction(BB, TII.get(Opc), Ops);
    break;
  }
  case X86::MOV32ri: {
    SmallVector<CgOperand, 2> Ops{CgOperand::createRegOperand(Def, true),
                                  CgOperand::createImmOperand(7)};
    MF.createCgInstruction(BB, TII.get(Opc), Ops);
    break;
  }
  case X86::MOV32rm: {
    SmallVector<CgOperand, 6> Ops{
        CgOperand::createRegOperand(Def, true),
        CgOperand::createRegOperand(G64A, false),
        CgOperand::createImmOperand(1),
        CgOperand::createRegOperand(0, false),
        CgOperand::createImmOperand(0),
        CgOperand::createRegOperand(0, false),
    };
    MF.createCgInstruction(BB, TII.get(Opc), Ops);
    break;
  }
  case X86::LEA64_32r: {
    SmallVector<CgOperand, 6> Ops{
        CgOperand::createRegOperand(Def, true),
        CgOperand::createRegOperand(G64A, false),
        CgOperand::createImmOperand(1),
        CgOperand::createRegOperand(0, false),
        CgOperand::createImmOperand(4),
        CgOperand::createRegOperand(0, false),
    };
    MF.createCgInstruction(BB, TII.get(Opc), Ops);
    break;
  }
  case X86::ADD32rr:
  case X86::SUB32rr:
  case X86::AND32rr:
  case X86::OR32rr:
  case X86::XOR32rr:
  case X86::IMUL32rr: {
    SmallVector<CgOperand, 3> Ops{CgOperand::createRegOperand(Def, true),
                                  CgOperand::createRegOperand(Def, false),
                                  CgOperand::createRegOperand(G32B, false)};
    MF.createCgInstruction(BB, TII.get(Opc), Ops);
    break;
  }
  case X86::SHLX32rr:
  case X86::SHRX32rr:
  case X86::SARX32rr: {
    SmallVector<CgOperand, 3> Ops{CgOperand::createRegOperand(Def, true),
                                  CgOperand::createRegOperand(G32A, false),
                                  CgOperand::createRegOperand(G32B, false)};
    MF.createCgInstruction(BB, TII.get(Opc), Ops);
    break;
  }
  case X86::SHL32ri:
  case X86::SHR32ri:
  case X86::SAR32ri:
  case X86::ROL32ri:
  case X86::ROR32ri: {
    SmallVector<CgOperand, 3> Ops{CgOperand::createRegOperand(Def, true),
                                  CgOperand::createRegOperand(Def, false),
                                  CgOperand::createImmOperand(3)};
    MF.createCgInstruction(BB, TII.get(Opc), Ops);
    break;
  }
  case X86::RORX32ri: {
    SmallVector<CgOperand, 3> Ops{CgOperand::createRegOperand(Def, true),
                                  CgOperand::createRegOperand(G32A, false),
                                  CgOperand::createImmOperand(3)};
    MF.createCgInstruction(BB, TII.get(Opc), Ops);
    break;
  }
  case X86::CMOV32rr: {
    SmallVector<CgOperand, 4> Ops{
        CgOperand::createRegOperand(Def, true),
        CgOperand::createRegOperand(Def, false),
        CgOperand::createRegOperand(G32B, false),
        CgOperand::createImmOperand(X86::COND_E),
    };
    MF.createCgInstruction(BB, TII.get(Opc), Ops);
    break;
  }
  case X86::BSWAP32r: {
    SmallVector<CgOperand, 2> Ops{CgOperand::createRegOperand(Def, true),
                                  CgOperand::createRegOperand(Def, false)};
    MF.createCgInstruction(BB, TII.get(Opc), Ops);
    break;
  }
  case X86::POPCNT32rr:
  case X86::TZCNT32rr:
  case X86::LZCNT32rr:
  case X86::MOV32rr: {
    SmallVector<CgOperand, 2> Ops{CgOperand::createRegOperand(Def, true),
                                  CgOperand::createRegOperand(G32A, false)};
    MF.createCgInstruction(BB, TII.get(Opc), Ops);
    break;
  }
  case X86::MOVZX32rr8:
  case X86::MOVSX32rr8: {
    CgRegister G8 = MRI.createVirtualRegister(&X86::GR8RegClass);
    SmallVector<CgOperand, 2> Ops{CgOperand::createRegOperand(Def, true),
                                  CgOperand::createRegOperand(G8, false)};
    MF.createCgInstruction(BB, TII.get(Opc), Ops);
    break;
  }
  case X86::MOVZX32rr16:
  case X86::MOVSX32rr16: {
    CgRegister G16 = MRI.createVirtualRegister(&X86::GR16RegClass);
    SmallVector<CgOperand, 2> Ops{CgOperand::createRegOperand(Def, true),
                                  CgOperand::createRegOperand(G16, false)};
    MF.createCgInstruction(BB, TII.get(Opc), Ops);
    break;
  }
  case TargetOpcode::COPY: {
    SmallVector<CgOperand, 2> Ops{CgOperand::createRegOperand(Def, true),
                                  CgOperand::createRegOperand(G32A, false)};
    MF.createCgInstruction(BB, TII.get(Opc), Ops);
    break;
  }
  case TargetOpcode::EXTRACT_SUBREG: {
    SmallVector<CgOperand, 3> Ops{CgOperand::createRegOperand(Def, true),
                                  CgOperand::createRegOperand(G64A, false),
                                  CgOperand::createImmOperand(X86::sub_32bit)};
    MF.createCgInstruction(BB, TII.get(Opc), Ops);
    break;
  }
  case TargetOpcode::SUBREG_TO_REG: {
    SmallVector<CgOperand, 4> Ops{CgOperand::createRegOperand(Def, true),
                                  CgOperand::createImmOperand(0),
                                  CgOperand::createRegOperand(G32A, false),
                                  CgOperand::createImmOperand(X86::sub_32bit)};
    MF.createCgInstruction(BB, TII.get(Opc), Ops);
    break;
  }
  case TargetOpcode::PHI: {
    SmallVector<CgOperand, 3> Ops{CgOperand::createRegOperand(Def, true),
                                  CgOperand::createRegOperand(G32A, false),
                                  CgOperand::createMBB(&BB)};
    MF.createCgInstruction(BB, TII.get(Opc), Ops);
    break;
  }
  case TargetOpcode::IMPLICIT_DEF: {
    SmallVector<CgOperand, 1> Ops{CgOperand::createRegOperand(Def, true)};
    MF.createCgInstruction(BB, TII.get(Opc), Ops);
    break;
  }
  default:
    ADD_FAILURE() << "Unhandled opcode " << Opc;
    break;
  }
  return Def;
}

unsigned countSubregToReg(const CgBasicBlock &BB) {
  unsigned N = 0;
  for (const auto &MI : BB)
    if (MI.getOpcode() == TargetOpcode::SUBREG_TO_REG)
      ++N;
  return N;
}

unsigned countMov32rr(const CgBasicBlock &BB) {
  unsigned N = 0;
  for (const auto &MI : BB)
    if (MI.getOpcode() == X86::MOV32rr)
      ++N;
  return N;
}

CgInstruction *emitTestOrCmpZero(CgFunction &MF, CgBasicBlock &BB, bool Is64,
                                 bool UseCmp0, CgRegister Reg) {
  const auto &TII = MF.getTargetInstrInfo();
  if (UseCmp0) {
    SmallVector<CgOperand, 2> Ops{CgOperand::createRegOperand(Reg, false),
                                  CgOperand::createImmOperand(0)};
    return MF.createCgInstruction(
        BB, TII.get(Is64 ? X86::CMP64ri8 : X86::CMP32ri8), Ops);
  }
  SmallVector<CgOperand, 2> Ops{CgOperand::createRegOperand(Reg, false),
                                CgOperand::createRegOperand(Reg, false)};
  return MF.createCgInstruction(
      BB, TII.get(Is64 ? X86::TEST64rr : X86::TEST32rr), Ops);
}

CgInstruction *emitFlagConsumer(CgFunction &MF, CgBasicBlock &BB,
                                CgBasicBlock &Dest, unsigned Kind,
                                unsigned CC) {
  auto &MRI = MF.getRegInfo();
  const auto &TII = MF.getTargetInstrInfo();
  if (Kind == 0) {
    SmallVector<CgOperand, 2> Ops{CgOperand::createMBB(&Dest),
                                  CgOperand::createImmOperand(CC)};
    return MF.createCgInstruction(BB, TII.get(X86::JCC_1), Ops);
  }
  if (Kind == 1) {
    CgRegister Out = MRI.createVirtualRegister(&X86::GR8RegClass);
    SmallVector<CgOperand, 2> Ops{CgOperand::createRegOperand(Out, true),
                                  CgOperand::createImmOperand(CC)};
    return MF.createCgInstruction(BB, TII.get(X86::SETCCr), Ops);
  }
  CgRegister Dst = MRI.createVirtualRegister(&X86::GR32RegClass);
  CgRegister Alt = MRI.createVirtualRegister(&X86::GR32RegClass);
  if (Kind == 2) {
    SmallVector<CgOperand, 4> Ops{CgOperand::createRegOperand(Dst, true),
                                  CgOperand::createRegOperand(Dst, false),
                                  CgOperand::createRegOperand(Alt, false),
                                  CgOperand::createImmOperand(CC)};
    return MF.createCgInstruction(BB, TII.get(X86::CMOV32rr), Ops);
  }
  CgRegister Base = MRI.createVirtualRegister(&X86::GR64RegClass);
  SmallVector<CgOperand, 8> Ops{CgOperand::createRegOperand(Dst, true),
                                CgOperand::createRegOperand(Dst, false),
                                CgOperand::createRegOperand(Base, false),
                                CgOperand::createImmOperand(1),
                                CgOperand::createRegOperand(0, false),
                                CgOperand::createImmOperand(0),
                                CgOperand::createRegOperand(0, false),
                                CgOperand::createImmOperand(CC)};
  return MF.createCgInstruction(BB, TII.get(X86::CMOV32rm), Ops);
}

CgInstruction *emitIntALU(CgFunction &MF, CgBasicBlock &BB, unsigned Opc,
                          bool Is64, CgRegister &DefOut) {
  auto &MRI = MF.getRegInfo();
  const auto &TII = MF.getTargetInstrInfo();
  const auto *RC = Is64 ? &X86::GR64RegClass : &X86::GR32RegClass;
  DefOut = MRI.createVirtualRegister(RC);
  CgRegister Src = MRI.createVirtualRegister(RC);
  const auto &Desc = TII.get(Opc);
  if (Opc == X86::MOV32ri) {
    SmallVector<CgOperand, 2> Ops{CgOperand::createRegOperand(DefOut, true),
                                  CgOperand::createImmOperand(5)};
    return MF.createCgInstruction(BB, Desc, Ops);
  }
  if (Opc == X86::LEA64_32r) {
    CgRegister Base = MRI.createVirtualRegister(&X86::GR64RegClass);
    SmallVector<CgOperand, 6> Ops{CgOperand::createRegOperand(DefOut, true),
                                  CgOperand::createRegOperand(Base, false),
                                  CgOperand::createImmOperand(1),
                                  CgOperand::createRegOperand(0, false),
                                  CgOperand::createImmOperand(4),
                                  CgOperand::createRegOperand(0, false)};
    return MF.createCgInstruction(BB, Desc, Ops);
  }
  if (Desc.getNumOperands() == 3 &&
      Desc.OpInfo[2].OperandType == MCOI::OPERAND_IMMEDIATE) {
    SmallVector<CgOperand, 3> Ops{CgOperand::createRegOperand(DefOut, true),
                                  CgOperand::createRegOperand(DefOut, false),
                                  CgOperand::createImmOperand(3)};
    return MF.createCgInstruction(BB, Desc, Ops);
  }
  if (Desc.getNumOperands() == 7) {
    CgRegister Base = MRI.createVirtualRegister(&X86::GR64RegClass);
    SmallVector<CgOperand, 7> Ops{CgOperand::createRegOperand(DefOut, true),
                                  CgOperand::createRegOperand(DefOut, false),
                                  CgOperand::createRegOperand(Base, false),
                                  CgOperand::createImmOperand(1),
                                  CgOperand::createRegOperand(0, false),
                                  CgOperand::createImmOperand(8),
                                  CgOperand::createRegOperand(0, false)};
    return MF.createCgInstruction(BB, Desc, Ops);
  }
  SmallVector<CgOperand, 3> Ops{CgOperand::createRegOperand(DefOut, true),
                                CgOperand::createRegOperand(DefOut, false),
                                CgOperand::createRegOperand(Src, false)};
  return MF.createCgInstruction(BB, Desc, Ops);
}

struct TestX86CgLowering : X86CgLowering {
  using X86CgLowering::setInsertBlock;
  using X86CgLowering::X86CgLowering;
};

} // namespace

TEST(X86CgLowering, UExt32To64ElidesMovForZeroExtendingDefs) {
  const unsigned Opcs[] = {
      X86::ADD32rr,    X86::SUB32rr,     X86::AND32rr,    X86::OR32rr,
      X86::XOR32rr,    X86::SHL32ri,     X86::SHR32ri,    X86::SAR32ri,
      X86::ROL32ri,    X86::ROR32ri,     X86::RORX32ri,   X86::SHLX32rr,
      X86::SHRX32rr,   X86::SARX32rr,    X86::IMUL32rr,   X86::MOV32rm,
      X86::MOV32ri,    X86::MOV32r0,     X86::LEA64_32r,  X86::CMOV32rr,
      X86::BSWAP32r,   X86::POPCNT32rr,  X86::TZCNT32rr,  X86::LZCNT32rr,
      X86::MOVZX32rr8, X86::MOVZX32rr16, X86::MOVSX32rr8, X86::MOVSX32rr16,
  };
  for (unsigned Opc : Opcs) {
    CompileContext Ctx;
    Ctx.initialize();
    MType *Void = &CompileContext::VoidType;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *Void, {}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    F.createInstruction<ReturnInstruction>(true, *Entry, Void, nullptr);

    CgFunction MF(Ctx, F);
    TestX86CgLowering Lowering(MF);
    CgBasicBlock *TestBB = MF.createCgBasicBlock();
    Lowering.setInsertBlock(TestBB);
    CgRegister Def = emitSyntheticDef(MF, *TestBB, Opc, &X86::GR32RegClass);
    CgRegister Ext = Lowering.lowerUExtExpr(MVT::i32, MVT::i64, Def);
    EXPECT_TRUE(Ext.isVirtual());
    EXPECT_EQ(countSubregToReg(*TestBB), 1u) << "Opc=" << Opc << "\n"
                                             << dumpCg(MF);
    EXPECT_EQ(countMov32rr(*TestBB), 0u) << "Opc=" << Opc << "\n" << dumpCg(MF);
    finishLitmus(F);
  }
}

TEST(X86CgLowering, UExt32To64KeepsMovForDirtyOrUnsafeDefs) {
  // End-to-end i64 -> i32.wrap -> i64.extend_i32_u must still zero upper bits
  // with MOV32rr rather than skipping the truncation via SUBREG_TO_REG.
  {
    CompileContext Ctx;
    Ctx.initialize();
    MType *I32 = &CompileContext::I32Type;
    MType *I64 = &CompileContext::I64Type;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *I64, {I64}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    auto *Param = F.createInstruction<DreadInstruction>(false, *Entry, I64, 0);
    auto *Wrapped = F.createInstruction<ConversionInstruction>(
        false, *Entry, OP_trunc, I32, Param);
    auto *Extended = F.createInstruction<ConversionInstruction>(
        false, *Entry, OP_uext, I64, Wrapped);
    F.createInstruction<ReturnInstruction>(true, *Entry, I64, Extended);

    CgFunction MF(Ctx, F);
    X86CgLowering Lowering(MF);
    const std::string Dump = dumpCg(MF);
    EXPECT_GE(countOpcode(MF, X86::MOV32rr), 2u) << Dump;
    finishLitmus(F);
  }

  // Unsafe defining opcodes must never skip MOV32rr.
  const unsigned UnsafeOpcs[] = {
      TargetOpcode::COPY,           TargetOpcode::PHI,
      TargetOpcode::EXTRACT_SUBREG, TargetOpcode::SUBREG_TO_REG,
      TargetOpcode::IMPLICIT_DEF,   X86::MOV32rr,
  };
  for (unsigned Opc : UnsafeOpcs) {
    CompileContext Ctx;
    Ctx.initialize();
    MType *Void = &CompileContext::VoidType;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *Void, {}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    F.createInstruction<ReturnInstruction>(true, *Entry, Void, nullptr);

    CgFunction MF(Ctx, F);
    TestX86CgLowering Lowering(MF);
    CgBasicBlock *TestBB = MF.createCgBasicBlock();
    Lowering.setInsertBlock(TestBB);
    CgRegister Def = emitSyntheticDef(MF, *TestBB, Opc, &X86::GR32RegClass);
    (void)Lowering.lowerUExtExpr(MVT::i32, MVT::i64, Def);
    const unsigned ExpectedMovs = (Opc == X86::MOV32rr) ? 2u : 1u;
    EXPECT_EQ(countMov32rr(*TestBB), ExpectedMovs)
        << "UnsafeOpc=" << Opc << "\n"
        << dumpCg(MF);
    bool SawMovFromDef = false;
    bool SawSubregFromDef = false;
    for (const auto &MI : *TestBB) {
      if (MI.getOpcode() == X86::MOV32rr && MI.getOperand(1).getReg() == Def)
        SawMovFromDef = true;
      if (MI.getOpcode() == TargetOpcode::SUBREG_TO_REG &&
          MI.getOperand(2).getReg() == Def)
        SawSubregFromDef = true;
    }
    EXPECT_TRUE(SawMovFromDef) << "UnsafeOpc=" << Opc << "\n" << dumpCg(MF);
    EXPECT_FALSE(SawSubregFromDef) << "UnsafeOpc=" << Opc << "\n" << dumpCg(MF);
    finishLitmus(F);
  }

  // Multi-def virtual register must also emit MOV32rr.
  {
    CompileContext Ctx;
    Ctx.initialize();
    MType *Void = &CompileContext::VoidType;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *Void, {}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    F.createInstruction<ReturnInstruction>(true, *Entry, Void, nullptr);

    CgFunction MF(Ctx, F);
    TestX86CgLowering Lowering(MF);
    CgBasicBlock *TestBB = MF.createCgBasicBlock();
    Lowering.setInsertBlock(TestBB);
    CgRegister Def =
        emitSyntheticDef(MF, *TestBB, X86::ADD32rr, &X86::GR32RegClass);
    SmallVector<CgOperand, 2> Dup{CgOperand::createRegOperand(Def, true),
                                  CgOperand::createImmOperand(1)};
    MF.createCgInstruction(*TestBB, MF.getTargetInstrInfo().get(X86::MOV32ri),
                           Dup);
    (void)Lowering.lowerUExtExpr(MVT::i32, MVT::i64, Def);
    EXPECT_EQ(countMov32rr(*TestBB), 1u) << dumpCg(MF);
    bool SawSubregFromDef = false;
    for (const auto &MI : *TestBB) {
      if (MI.getOpcode() == TargetOpcode::SUBREG_TO_REG &&
          MI.getOperand(2).getReg() == Def)
        SawSubregFromDef = true;
    }
    EXPECT_FALSE(SawSubregFromDef) << dumpCg(MF);
    finishLitmus(F);
  }
}

TEST(X86CgPeephole, EliminatesRedundantTestAndCmpZeroAfterAddSubAnd) {
  struct AluCase {
    unsigned Opc;
    bool Is64;
  };
  const AluCase AluCases[] = {
      {X86::ADD32rr, false},  {X86::SUB32rr, false},  {X86::AND32rr, false},
      {X86::ADD32ri, false},  {X86::SUB32ri8, false}, {X86::AND32rm, false},
      {X86::ADD64rr, true},   {X86::SUB64rr, true},   {X86::AND64rr, true},
      {X86::ADD64ri32, true}, {X86::SUB64ri8, true},  {X86::AND64rm, true},
  };
  const unsigned SafeCCs[] = {X86::COND_E, X86::COND_NE, X86::COND_S,
                              X86::COND_NS};
  for (const auto &AC : AluCases) {
    for (bool UseCmp0 : {false, true}) {
      for (unsigned ConsumerKind : {0u, 1u, 2u, 3u}) {
        for (unsigned CC : SafeCCs) {
          CompileContext Ctx;
          Ctx.initialize();
          MType *Void = &CompileContext::VoidType;
          MFunction F(Ctx, 0);
          F.setFunctionType(MFunctionType::create(Ctx, *Void, {}));
          MBasicBlock *Entry = F.createBasicBlock();
          F.appendBlock(Entry);
          F.createInstruction<ReturnInstruction>(true, *Entry, Void, nullptr);

          CgFunction MF(Ctx, F);
          CgBasicBlock *BB0 = MF.createCgBasicBlock();
          CgBasicBlock *BB1 = MF.createCgBasicBlock();
          MF.appendCgBasicBlock(BB0);
          MF.appendCgBasicBlock(BB1);
          BB0->addSuccessorWithoutProb(BB1);

          CgRegister Def;
          CgInstruction *ALU = emitIntALU(MF, *BB0, AC.Opc, AC.Is64, Def);
          for (CgOperand &MO : ALU->operands())
            if (MO.isReg() && MO.isDef() && MO.getReg() == X86::EFLAGS)
              MO.setIsDead(true);

          const auto *RC = AC.Is64 ? &X86::GR64RegClass : &X86::GR32RegClass;
          CgRegister Fwd = MF.getRegInfo().createVirtualRegister(RC);
          MF.createCgInstruction(
              *BB0, MF.getTargetInstrInfo().get(TargetOpcode::COPY), Def, Fwd);
          emitTestOrCmpZero(MF, *BB0, AC.Is64, UseCmp0, Fwd);
          emitFlagConsumer(MF, *BB0, *BB1, ConsumerKind, CC);

          X86CgPeephole Peep(MF);
          (void)Peep;
          const unsigned TestOpc =
              UseCmp0 ? (AC.Is64 ? X86::CMP64ri8 : X86::CMP32ri8)
                      : (AC.Is64 ? X86::TEST64rr : X86::TEST32rr);
          EXPECT_EQ(countOpcode(MF, TestOpc), 0u) << dumpCg(MF);
          bool FoundLiveEFlags = false;
          for (const CgOperand &MO : ALU->operands())
            if (MO.isReg() && MO.isDef() && MO.getReg() == X86::EFLAGS)
              FoundLiveEFlags = !MO.isDead();
          EXPECT_TRUE(FoundLiveEFlags) << dumpCg(MF);
          finishLitmus(F);
        }
      }
    }
  }
}

TEST(X86CgPeephole, FoldsOnlyDeadXorEqualityBranches) {
  auto Check = [](bool Is64, unsigned CC, bool Used, bool FlagsLive,
                  bool Fold) {
    CompileContext Ctx;
    Ctx.initialize();
    MType *Void = &CompileContext::VoidType;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *Void, {}));
    auto *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    F.createInstruction<ReturnInstruction>(true, *Entry, Void, nullptr);

    CgFunction MF(Ctx, F);
    auto *BB = MF.createCgBasicBlock();
    auto *Exit = MF.createCgBasicBlock();
    MF.appendCgBasicBlock(BB);
    MF.appendCgBasicBlock(Exit);
    BB->addSuccessorWithoutProb(Exit);
    if (FlagsLive)
      Exit->addLiveIn(X86::EFLAGS);
    auto &MRI = MF.getRegInfo();
    const auto *RC = Is64 ? &X86::GR64RegClass : &X86::GR32RegClass;
    auto LHS = MRI.createVirtualRegister(RC);
    auto RHS = MRI.createVirtualRegister(RC);
    auto Tmp = MRI.createVirtualRegister(RC);
    const auto Xor = Is64 ? X86::XOR64rr : X86::XOR32rr;
    MF.createCgInstruction(*BB, MF.getTargetInstrInfo().get(Xor), LHS, RHS,
                           Tmp);
    emitTestOrCmpZero(MF, *BB, Is64, false, Tmp);
    emitFlagConsumer(MF, *BB, *Exit, 0, CC);
    if (Used)
      addCopyUse(MF, *Exit, Tmp, RC);

    X86CgPeephole Peep(MF);
    EXPECT_EQ(countOpcode(MF, Xor), Fold ? 0u : 1u) << dumpCg(MF);
    EXPECT_EQ(countOpcode(MF, Is64 ? X86::TEST64rr : X86::TEST32rr),
              Fold ? 0u : 1u)
        << dumpCg(MF);
    if (Fold) {
      ASSERT_EQ(BB->front().getOpcode(), Is64 ? X86::CMP64rr : X86::CMP32rr);
      EXPECT_EQ(BB->front().getOperand(0).getReg(), LHS);
      EXPECT_EQ(BB->front().getOperand(1).getReg(), RHS);
    }
    finishLitmus(F);
  };
  for (bool Is64 : {false, true}) {
    Check(Is64, X86::COND_E, false, false, true);
    Check(Is64, X86::COND_NE, false, false, true);
    Check(Is64, X86::COND_L, false, false, false);
    Check(Is64, X86::COND_E, true, false, false);
    Check(Is64, X86::COND_NE, false, true, false);
  }
}

TEST(X86CgPeephole, KeepsTestAfterOrXorLeaMovOrUnsafeCondOrMultiUse) {
  auto RunCase = [](unsigned AluOpc, bool Is64, unsigned CC, bool UseCmp0,
                    bool ExtraConsumer, bool NoConsumer, bool InterveningMov,
                    bool WidthMismatch, bool SuccLiveIn, bool ReassignCopy) {
    CompileContext Ctx;
    Ctx.initialize();
    MType *Void = &CompileContext::VoidType;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *Void, {}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    F.createInstruction<ReturnInstruction>(true, *Entry, Void, nullptr);

    CgFunction MF(Ctx, F);
    CgBasicBlock *BB0 = MF.createCgBasicBlock();
    CgBasicBlock *BB1 = MF.createCgBasicBlock();
    MF.appendCgBasicBlock(BB0);
    MF.appendCgBasicBlock(BB1);
    BB0->addSuccessorWithoutProb(BB1);
    if (SuccLiveIn)
      BB1->addLiveIn(X86::EFLAGS);

    CgRegister Def;
    emitIntALU(MF, *BB0, AluOpc, Is64, Def);
    const auto &TII = MF.getTargetInstrInfo();
    auto &MRI = MF.getRegInfo();
    if (InterveningMov) {
      CgRegister Tmp = MRI.createVirtualRegister(&X86::GR32RegClass);
      SmallVector<CgOperand, 2> Ops{CgOperand::createRegOperand(Tmp, true),
                                    CgOperand::createImmOperand(1)};
      MF.createCgInstruction(*BB0, TII.get(X86::MOV32ri), Ops);
    }
    if (ReassignCopy) {
      CgRegister Other = MRI.createVirtualRegister(Is64 ? &X86::GR64RegClass
                                                        : &X86::GR32RegClass);
      MF.createCgInstruction(*BB0, TII.get(TargetOpcode::COPY), Other, Def);
    }
    const bool TestIs64 = WidthMismatch ? !Is64 : Is64;
    CgRegister TestReg = Def;
    if (WidthMismatch)
      TestReg = MRI.createVirtualRegister(TestIs64 ? &X86::GR64RegClass
                                                   : &X86::GR32RegClass);
    const unsigned TestOpc = UseCmp0
                                 ? (TestIs64 ? X86::CMP64ri8 : X86::CMP32ri8)
                                 : (TestIs64 ? X86::TEST64rr : X86::TEST32rr);
    emitTestOrCmpZero(MF, *BB0, TestIs64, UseCmp0, TestReg);
    if (!NoConsumer)
      emitFlagConsumer(MF, *BB0, *BB1, 0u, CC);
    if (ExtraConsumer)
      emitFlagConsumer(MF, *BB0, *BB1, 1u, X86::COND_E);

    X86CgPeephole Peep(MF);
    (void)Peep;
    EXPECT_EQ(countOpcode(MF, TestOpc), 1u)
        << "AluOpc=" << AluOpc << " CC=" << CC << "\n"
        << dumpCg(MF);
    finishLitmus(F);
  };

  // OR/XOR (non-macro-fusible on Intel), LEA, MOV, and shifts must keep TEST.
  for (unsigned Opc : {X86::OR32rr, X86::OR64rr, X86::XOR32rr, X86::XOR64rr,
                       X86::LEA64_32r, X86::MOV32ri, X86::SHL32ri}) {
    const bool Is64 = (Opc == X86::OR64rr || Opc == X86::XOR64rr);
    RunCase(Opc, Is64, X86::COND_E, false, false, false, false, false, false,
            false);
  }
  // Conditions reading OF/CF/PF must NEVER drop TEST after ADD/SUB.
  for (unsigned CC : {X86::COND_L, X86::COND_G, X86::COND_LE, X86::COND_GE,
                      X86::COND_B, X86::COND_AE, X86::COND_BE, X86::COND_A,
                      X86::COND_O, X86::COND_NO, X86::COND_P, X86::COND_NP}) {
    RunCase(X86::ADD32rr, false, CC, false, false, false, false, false, false,
            false);
    RunCase(X86::SUB64rr, true, CC, true, false, false, false, false, false,
            false);
  }
  // Structural safety guards.
  RunCase(X86::ADD32rr, false, X86::COND_E, false, true, false, false, false,
          false, false);
  RunCase(X86::ADD32rr, false, X86::COND_E, false, false, true, false, false,
          false, false);
  RunCase(X86::ADD32rr, false, X86::COND_E, false, false, false, true, false,
          false, false);
  RunCase(X86::ADD32rr, false, X86::COND_E, false, false, false, false, true,
          false, false);
  RunCase(X86::ADD32rr, false, X86::COND_E, false, false, false, false, false,
          true, false);
  RunCase(X86::ADD32rr, false, X86::COND_E, false, false, false, false, false,
          false, true);
}

TEST(X86CgPeephole, IntegerScalarLoadFoldsRHSAndCmp) {
  struct IntFoldShape {
    unsigned Load, RR, RM;
    const TargetRegisterClass *RC;
    bool IsCmp;
  };
  const IntFoldShape Shapes[] = {
      {X86::MOV32rm, X86::ADD32rr, X86::ADD32rm, &X86::GR32RegClass, false},
      {X86::MOV32rm, X86::SUB32rr, X86::SUB32rm, &X86::GR32RegClass, false},
      {X86::MOV32rm, X86::AND32rr, X86::AND32rm, &X86::GR32RegClass, false},
      {X86::MOV32rm, X86::OR32rr, X86::OR32rm, &X86::GR32RegClass, false},
      {X86::MOV32rm, X86::XOR32rr, X86::XOR32rm, &X86::GR32RegClass, false},
      {X86::MOV32rm, X86::CMP32rr, X86::CMP32rm, &X86::GR32RegClass, true},
      {X86::MOV64rm, X86::ADD64rr, X86::ADD64rm, &X86::GR64RegClass, false},
      {X86::MOV64rm, X86::SUB64rr, X86::SUB64rm, &X86::GR64RegClass, false},
      {X86::MOV64rm, X86::AND64rr, X86::AND64rm, &X86::GR64RegClass, false},
      {X86::MOV64rm, X86::OR64rr, X86::OR64rm, &X86::GR64RegClass, false},
      {X86::MOV64rm, X86::XOR64rr, X86::XOR64rm, &X86::GR64RegClass, false},
      {X86::MOV64rm, X86::CMP64rr, X86::CMP64rm, &X86::GR64RegClass, true},
  };
  for (const auto &S : Shapes) {
    // RHS fold (and CMP operand 1 fold).
    for (unsigned NumCopies : {0u, 4u, 5u}) {
      CompileContext Ctx;
      Ctx.initialize();
      MType *Void = &CompileContext::VoidType;
      MFunction F(Ctx, 0);
      F.setFunctionType(MFunctionType::create(Ctx, *Void, {}));
      MBasicBlock *Entry = F.createBasicBlock();
      F.appendBlock(Entry);
      F.createInstruction<ReturnInstruction>(true, *Entry, Void, nullptr);

      CgFunction MF(Ctx, F);
      auto *BB = MF.createCgBasicBlock();
      MF.appendCgBasicBlock(BB);
      auto &MRI = MF.getRegInfo();
      const auto &TII = MF.getTargetInstrInfo();
      CgRegister Loaded = MRI.createVirtualRegister(S.RC);
      CgRegister Other = MRI.createVirtualRegister(S.RC);
      CgRegister Base = MRI.createVirtualRegister(&X86::GR64RegClass);
      SmallVector<CgOperand, 6> LOps{
          CgOperand::createRegOperand(Loaded, true),
          CgOperand::createRegOperand(Base, false),
          CgOperand::createImmOperand(1),
          CgOperand::createRegOperand(0, false),
          CgOperand::createImmOperand(12),
          CgOperand::createRegOperand(0, false),
      };
      MF.createCgInstruction(*BB, TII.get(S.Load), LOps);
      CgRegister Val = Loaded;
      for (unsigned I = 0; I < NumCopies; ++I) {
        CgRegister Nxt = MRI.createVirtualRegister(S.RC);
        MF.createCgInstruction(*BB, TII.get(TargetOpcode::COPY), Val, Nxt);
        Val = Nxt;
      }
      if (S.IsCmp) {
        SmallVector<CgOperand, 2> Ops{CgOperand::createRegOperand(Other, false),
                                      CgOperand::createRegOperand(Val, false)};
        MF.createCgInstruction(*BB, TII.get(S.RR), Ops);
      } else {
        SmallVector<CgOperand, 3> Ops{CgOperand::createRegOperand(Other, true),
                                      CgOperand::createRegOperand(Other, false),
                                      CgOperand::createRegOperand(Val, false)};
        MF.createCgInstruction(*BB, TII.get(S.RR), Ops);
      }

      X86CgPeephole Peep(MF);
      (void)Peep;
      const bool ExpectFold = (NumCopies <= 4u);
      EXPECT_EQ(countOpcode(MF, S.RM), ExpectFold ? 1u : 0u) << dumpCg(MF);
      EXPECT_EQ(countOpcode(MF, S.Load), ExpectFold ? 0u : 1u) << dumpCg(MF);
      if (ExpectFold && S.IsCmp) {
        EXPECT_EQ(BB->back().getNumExplicitOperands(), 6u) << dumpCg(MF);
      }
      finishLitmus(F);
    }

    // Operand-1 (LHS) must NOT fold: CMP is non-symmetric, SUB is non-
    // commutable, and 2-address tied ALU defs always stay RHS-only.
    {
      CompileContext Ctx;
      Ctx.initialize();
      MType *Void = &CompileContext::VoidType;
      MFunction F(Ctx, 0);
      F.setFunctionType(MFunctionType::create(Ctx, *Void, {}));
      MBasicBlock *Entry = F.createBasicBlock();
      F.appendBlock(Entry);
      F.createInstruction<ReturnInstruction>(true, *Entry, Void, nullptr);

      CgFunction MF(Ctx, F);
      auto *BB = MF.createCgBasicBlock();
      MF.appendCgBasicBlock(BB);
      auto &MRI = MF.getRegInfo();
      const auto &TII = MF.getTargetInstrInfo();
      CgRegister Loaded = MRI.createVirtualRegister(S.RC);
      CgRegister Other = MRI.createVirtualRegister(S.RC);
      CgRegister Base = MRI.createVirtualRegister(&X86::GR64RegClass);
      SmallVector<CgOperand, 6> LOps{
          CgOperand::createRegOperand(Loaded, true),
          CgOperand::createRegOperand(Base, false),
          CgOperand::createImmOperand(1),
          CgOperand::createRegOperand(0, false),
          CgOperand::createImmOperand(24),
          CgOperand::createRegOperand(0, false),
      };
      MF.createCgInstruction(*BB, TII.get(S.Load), LOps);
      if (S.IsCmp) {
        SmallVector<CgOperand, 2> Ops{
            CgOperand::createRegOperand(Loaded, false),
            CgOperand::createRegOperand(Other, false)};
        MF.createCgInstruction(*BB, TII.get(S.RR), Ops);
      } else {
        SmallVector<CgOperand, 3> Ops{
            CgOperand::createRegOperand(Loaded, true),
            CgOperand::createRegOperand(Loaded, false),
            CgOperand::createRegOperand(Other, false)};
        MF.createCgInstruction(*BB, TII.get(S.RR), Ops);
      }
      SmallVector<CgOperand, 0> RetOps;
      MF.createCgInstruction(*BB, TII.get(X86::RET64), RetOps);

      X86CgPeephole Peep(MF);
      (void)Peep;
      EXPECT_EQ(countOpcode(MF, S.RM), 0u) << dumpCg(MF);
      EXPECT_EQ(countOpcode(MF, S.Load), 1u) << dumpCg(MF);
      EXPECT_EQ(BB->back().getOpcode(), X86::RET64) << dumpCg(MF);
      finishLitmus(F);
    }
  }

  // Chained fold + redundant TEST elimination: MOV32rm + AND32rr + TEST32rr +
  // JCC COND_NE -> AND32rm + JCC COND_NE.
  {
    CompileContext Ctx;
    Ctx.initialize();
    MType *Void = &CompileContext::VoidType;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *Void, {}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    F.createInstruction<ReturnInstruction>(true, *Entry, Void, nullptr);

    CgFunction MF(Ctx, F);
    auto *BB0 = MF.createCgBasicBlock();
    auto *BB1 = MF.createCgBasicBlock();
    MF.appendCgBasicBlock(BB0);
    MF.appendCgBasicBlock(BB1);
    BB0->addSuccessorWithoutProb(BB1);
    auto &MRI = MF.getRegInfo();
    const auto &TII = MF.getTargetInstrInfo();
    CgRegister Loaded = MRI.createVirtualRegister(&X86::GR32RegClass);
    CgRegister Mask = MRI.createVirtualRegister(&X86::GR32RegClass);
    CgRegister Base = MRI.createVirtualRegister(&X86::GR64RegClass);
    SmallVector<CgOperand, 6> LOps{
        CgOperand::createRegOperand(Loaded, true),
        CgOperand::createRegOperand(Base, false),
        CgOperand::createImmOperand(1),
        CgOperand::createRegOperand(0, false),
        CgOperand::createImmOperand(16),
        CgOperand::createRegOperand(0, false),
    };
    MF.createCgInstruction(*BB0, TII.get(X86::MOV32rm), LOps);
    SmallVector<CgOperand, 3> Ops{CgOperand::createRegOperand(Mask, true),
                                  CgOperand::createRegOperand(Mask, false),
                                  CgOperand::createRegOperand(Loaded, false)};
    MF.createCgInstruction(*BB0, TII.get(X86::AND32rr), Ops);
    emitTestOrCmpZero(MF, *BB0, false, false, Mask);
    emitFlagConsumer(MF, *BB0, *BB1, 0u, X86::COND_NE);

    X86CgPeephole Peep(MF);
    (void)Peep;
    EXPECT_EQ(countOpcode(MF, X86::MOV32rm), 0u) << dumpCg(MF);
    EXPECT_EQ(countOpcode(MF, X86::AND32rm), 1u) << dumpCg(MF);
    EXPECT_EQ(countOpcode(MF, X86::TEST32rr), 0u) << dumpCg(MF);
    finishLitmus(F);
  }
}

TEST(X86CgPeephole, IntegerScalarLoadSafetyGuards) {
  enum Kind {
    Shared,
    Store,
    Call,
    Branch,
    AddressClobber,
    MismatchedWidth,
    PendingTiedLocal
  };
  for (Kind K : {Shared, Store, Call, Branch, AddressClobber, MismatchedWidth,
                 PendingTiedLocal}) {
    CompileContext Ctx;
    Ctx.initialize();
    MType *Void = &CompileContext::VoidType;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *Void, {}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    F.createInstruction<ReturnInstruction>(true, *Entry, Void, nullptr);

    CgFunction MF(Ctx, F);
    auto *BB0 = MF.createCgBasicBlock();
    auto *BB1 = MF.createCgBasicBlock();
    MF.appendCgBasicBlock(BB0);
    MF.appendCgBasicBlock(BB1);
    auto &MRI = MF.getRegInfo();
    const auto &TII = MF.getTargetInstrInfo();
    CgRegister Loaded = MRI.createVirtualRegister(&X86::GR32RegClass);
    CgRegister Other = MRI.createVirtualRegister(&X86::GR32RegClass);
    CgRegister Base = MRI.createVirtualRegister(&X86::GR64RegClass);
    SmallVector<CgOperand, 6> LOps{
        CgOperand::createRegOperand(Loaded, true),
        CgOperand::createRegOperand(Base, false),
        CgOperand::createImmOperand(1),
        CgOperand::createRegOperand(0, false),
        CgOperand::createImmOperand(8),
        CgOperand::createRegOperand(0, false),
    };
    MF.createCgInstruction(*BB0, TII.get(X86::MOV32rm), LOps);
    if (K == Store) {
      SmallVector<CgOperand, 6> SOps{CgOperand::createRegOperand(Base, false),
                                     CgOperand::createImmOperand(1),
                                     CgOperand::createRegOperand(0, false),
                                     CgOperand::createImmOperand(8),
                                     CgOperand::createRegOperand(0, false),
                                     CgOperand::createRegOperand(Other, false)};
      MF.createCgInstruction(*BB0, TII.get(X86::MOV32mr), SOps);
    } else if (K == Call) {
      SmallVector<CgOperand, 1> COps{CgOperand::createRegOperand(Base, false)};
      MF.createCgInstruction(*BB0, TII.get(X86::CALL64r), COps);
    } else if (K == Branch) {
      SmallVector<CgOperand, 1> BOps{CgOperand::createMBB(BB1)};
      MF.createCgInstruction(*BB0, TII.get(X86::JMP_1), BOps);
    } else if (K == AddressClobber) {
      MF.createCgInstruction(*BB0, TII.get(TargetOpcode::COPY),
                             MRI.createVirtualRegister(&X86::GR64RegClass),
                             Base);
    }
    if (K == PendingTiedLocal) {
      MF.createCgInstruction(*BB0, TII.get(TargetOpcode::COPY), Loaded, Other);
      CgRegister RHS = MRI.createVirtualRegister(&X86::GR32RegClass);
      SmallVector<CgOperand, 3> Ops{CgOperand::createRegOperand(Other, true),
                                    CgOperand::createRegOperand(Other, false),
                                    CgOperand::createRegOperand(RHS, false)};
      MF.createCgInstruction(*BB0, TII.get(X86::XOR32rr), Ops);
      MF.createCgInstruction(*BB0, TII.get(TargetOpcode::COPY), Other,
                             MRI.createVirtualRegister(&X86::GR32RegClass));
    } else {
      const unsigned ArithOpc =
          K == MismatchedWidth ? X86::ADD64rr : X86::ADD32rr;
      const auto *RC =
          K == MismatchedWidth ? &X86::GR64RegClass : &X86::GR32RegClass;
      CgRegister Dst = MRI.createVirtualRegister(RC);
      SmallVector<CgOperand, 3> Ops{CgOperand::createRegOperand(Dst, true),
                                    CgOperand::createRegOperand(Dst, false),
                                    CgOperand::createRegOperand(Loaded, false)};
      MF.createCgInstruction(*BB0, TII.get(ArithOpc), Ops);
      if (K == Shared)
        MF.createCgInstruction(*BB0, TII.get(TargetOpcode::COPY), Loaded,
                               MRI.createVirtualRegister(&X86::GR32RegClass));
    }

    X86CgPeephole Peep(MF);
    (void)Peep;
    EXPECT_EQ(countOpcode(MF, X86::MOV32rm), 1u) << int(K) << "\n"
                                                 << dumpCg(MF);
    EXPECT_EQ(countOpcode(MF, X86::ADD32rm) + countOpcode(MF, X86::ADD64rm) +
                  countOpcode(MF, X86::XOR32rm),
              0u)
        << int(K) << "\n"
        << dumpCg(MF);
    finishLitmus(F);
  }
}
