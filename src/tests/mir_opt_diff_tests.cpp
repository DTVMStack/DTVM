// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Direct dMIR differential test harness.
// Design reference:
//   Inspired by Cranelift's `clif-util` / `filetests` direct-IR differential
//   testing approach, bypassing Wasm frontend decoding to stress dMIR
//   optimization, register allocation, and post-RA `CgVerifier` invariants.

#include "common/mem_pool.h"
#include "compiler/cgir/cg_basic_block.h"
#include "compiler/cgir/cg_function.h"
#include "compiler/cgir/cg_instruction.h"
#include "compiler/cgir/cg_operand.h"
#include "compiler/cgir/pass/cg_verifier.h"
#include "compiler/cgir/pass/dead_cg_instruction_elim.h"
#include "compiler/cgir/pass/expand_post_ra_pseudos.h"
#include "compiler/cgir/pass/fast_ra.h"
#include "compiler/cgir/pass/phi_elimination.h"
#include "compiler/cgir/pass/prolog_epilog_inserter.h"
#include "compiler/cgir/pass/reg_alloc_greedy.h"
#include "compiler/cgir/pass/register_coalescer.h"
#include "compiler/cgir/pass/virt_reg_map.h"
#include "compiler/compiler.h"
#include "compiler/context.h"
#include "compiler/llvm-prebuild/Target/X86/X86InstrInfo.h"
#include "compiler/mir/basic_block.h"
#include "compiler/mir/constants.h"
#include "compiler/mir/function.h"
#include "compiler/mir/instructions.h"
#include "compiler/mir/module.h"
#include "compiler/mir/opcode.h"
#include "compiler/mir/pass/dead_basicblock_elim.h"
#include "compiler/mir/pass/loop_opt.h"
#include "compiler/mir/pass/peephole.h"
#include "compiler/mir/pass/verifier.h"
#include "compiler/mir/pointer.h"
#include "compiler/mir/type.h"
#include "compiler/mir/variable.h"
#include "compiler/target/x86/x86_cg_loop_opt.h"
#include "compiler/target/x86/x86_cg_peephole.h"
#include "compiler/target/x86/x86_mc_lowering.h"
#include "compiler/target/x86/x86lowering.h"
#include "platform/map.h"

#include "llvm/Support/raw_ostream.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using namespace COMPILER;
using zen::common::CodeMemPool;
using zen::common::ErrorCode;

namespace {

constexpr size_t kMProtectChunk = 0x1000;
constexpr size_t alignMProtectSize(size_t Sz) {
  return ((Sz + kMProtectChunk - 1) / kMProtectChunk) * kMProtectChunk;
}

void finishLitmus(MFunction &F) {
#ifdef NDEBUG
  F.detachFromPool();
#else
  (void)F;
#endif
}

struct SplitMix64 {
  uint64_t State;
  explicit SplitMix64(uint64_t Seed) : State(Seed) {}

  uint64_t next() {
    uint64_t Z = (State += 0x9e3779b97f4a7c15ULL);
    Z = (Z ^ (Z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    Z = (Z ^ (Z >> 27)) * 0x94d049bb133111ebULL;
    return Z ^ (Z >> 31);
  }

  uint32_t u32(uint32_t Bound) { return static_cast<uint32_t>(next() % Bound); }
  int32_t s32Range(int32_t Lo, int32_t Hi) {
    const uint64_t Span = static_cast<uint64_t>(int64_t(Hi) - int64_t(Lo) + 1);
    return static_cast<int32_t>(int64_t(Lo) +
                                static_cast<int64_t>(next() % Span));
  }
  bool coin() { return (next() & 1ULL) != 0; }
};

std::string dumpMFunc(const MFunction &F) {
  std::string S;
  llvm::raw_string_ostream OS(S);
  F.print(OS);
  return OS.str();
}

std::string dumpCgFunc(const CgFunction &MF) {
  std::string S;
  llvm::raw_string_ostream OS(S);
  MF.print(OS);
  return OS.str();
}

// Direct dMIR -> CgIR -> MC compiler harness exposing unopt/opt and
// FastRA/GreedyRA toggles plus explicit post-RA CgVerifier checks in both Debug
// and Release.
class DirectMIRHarness : public JITCompilerBase {
public:
  struct CompileOutput {
    std::string PreOptMIR;
    std::string PostOptMIR;
    std::string PostPEICgIR;
    std::vector<uint8_t> CodeBytes;
    bool VerifyMIRPreOk = false;
    bool VerifyMIRPostOk = false;
    bool VerifyCgOk = false;
    std::string VerifyErr;
  };

  using FuzzFnPtr = int64_t (*)(int64_t, int64_t, int32_t, int32_t, uint64_t,
                                uint32_t);

  static void compileWithOptions(
      CompileContext &Ctx, MModule &Mod, MFunction &Func, bool RunPeephole,
      bool UseFastRA, CompileOutput &Out,
      const std::function<void(CgFunction &)> *MutatePostPEI = nullptr) {
    if (!Ctx.Inited) {
      Ctx.initialize();
    }

    Out.PreOptMIR = dumpMFunc(Func);
    {
      std::string Err;
      llvm::raw_string_ostream OS(Err);
      MVerifier Verifier(Mod, Func, OS);
      Out.VerifyMIRPreOk = Verifier.verify();
      if (!Out.VerifyMIRPreOk) {
        Out.VerifyErr = "PreOpt MVerifier failed: " + OS.str();
        return;
      }
    }

    if (RunPeephole) {
      MIRPeephole Peep;
      Peep.runOnMFunction(Func);
    }
    DeadMBasicBlockElim MBBDCE;
    MBBDCE.runOnMFunction(Func);

    Out.PostOptMIR = dumpMFunc(Func);
    {
      std::string Err;
      llvm::raw_string_ostream OS(Err);
      MVerifier Verifier(Mod, Func, OS);
      Out.VerifyMIRPostOk = Verifier.verify();
      if (!Out.VerifyMIRPostOk) {
        Out.VerifyErr = "PostOpt MVerifier failed: " + OS.str();
        return;
      }
    }

    CgFunction CgFunc(Ctx, Func);
    if (UseFastRA) {
      CgFunc.getRegInfo().disablePhysRegUseDefTracking();
    }

    X86CgLowering CgLowering(CgFunc, UseFastRA);
    X86CgPeephole CgPeephole(CgFunc);
    CgPhiElimination PhiElim;
    PhiElim.runOnCgFunction(CgFunc);

    if (UseFastRA) {
      Ctx.getFastRA().runOnCgFunction(CgFunc);
    } else {
      CgDeadCgInstructionElim DCE(CgFunc);
      CgDominatorTree DomTree(CgFunc);
      CgLoopInfo Loops(CgFunc);
      X86CgLoopOpt LoopOpt(CgFunc);
      CgSlotIndexes Indexes(CgFunc);
      CgLiveIntervals LIS(CgFunc);
      CgLiveStacks LSS(CgFunc);
      CgBlockFrequencyInfo MBFI(CgFunc);
      CgRegisterCoalescer Coalescer(CgFunc);
      CgVirtRegMap VRM(CgFunc);
      CgLiveRegMatrix Matrix(CgFunc);
      CgEdgeBundles EdgeBundles(CgFunc);
      CgSpillPlacement SpillPlacer(CgFunc);
      CgFunc.EvictAdvisor = std::unique_ptr<CgRegAllocEvictionAdvisorAnalysis>(
          createReleaseModeAdvisor());
      auto RA = std::make_shared<CgRAGreedy>(CgFunc);
      CgVirtRegRewriter Rewriter(CgFunc);
    }

    PrologEpilogInserter PEI;
    PEI.runOnCgFunction(CgFunc);

    if (MutatePostPEI) {
      (*MutatePostPEI)(CgFunc);
    }

    Out.PostPEICgIR = dumpCgFunc(CgFunc);
    Out.VerifyCgOk = CgVerifier::verifyFunction(CgFunc, &Out.VerifyErr);
    if (!Out.VerifyCgOk) {
      if (CgFunc.EvictAdvisor) {
        CgFunc.EvictAdvisor.reset();
      }
      return;
    }

    ExpandPostRAPseudos PseudosExpander;
    PseudosExpander.runOnCgFunction(CgFunc);
    if (CgFunc.EvictAdvisor) {
      CgFunc.EvictAdvisor.reset();
    }

    Ctx.getMCLowering().runOnCgFunction(CgFunc, 0);
    emitObjectBuffer(&Ctx);
    Out.CodeBytes.assign(Ctx.CodePtr, Ctx.CodePtr + Ctx.CodeSize);
  }
};

// Structure-aware + liveness-driven direct dMIR CFG generator (CLIR-inspired).
// Builds signature:
//   (i64 a, i64 b, i32 c, i32 d, i64 mem_ptr, i32 mem_bytes) -> i64
void buildSeededDMIRFunction(uint64_t Seed, CompileContext &Ctx, MModule &Mod,
                             MFunction &F) {
  SplitMix64 Rng(Seed);

  MType *I8 = &CompileContext::I8Type;
  MType *I16 = &CompileContext::I16Type;
  MType *I32 = &CompileContext::I32Type;
  MType *I64 = &CompileContext::I64Type;
  MPointerType *VoidPtr = MPointerType::create(Ctx, Ctx.VoidType);

  MFunctionType *FT =
      MFunctionType::create(Ctx, *I64, {I64, I64, I32, I32, I64, I32});
  Mod.addFuncType(FT);
  F.setFunctionType(FT);

  auto cInt = [&](MBasicBlock &BB, MType *Ty, uint64_t V) -> MInstruction * {
    return F.createInstruction<ConstantInstruction>(
        false, BB, Ty, *MConstantInt::get(Ctx, *Ty, V));
  };
  auto dread = [&](MBasicBlock &BB, uint32_t VarIdx) -> MInstruction * {
    return F.createInstruction<DreadInstruction>(
        false, BB, F.getVariableType(VarIdx), VarIdx);
  };
  auto dassign = [&](MBasicBlock &BB, uint32_t VarIdx, MInstruction *Val) {
    F.createInstruction<DassignInstruction>(true, BB, &Ctx.VoidType, Val,
                                            VarIdx);
  };
  auto bin = [&](MBasicBlock &BB, Opcode Opc, MType *Ty, MInstruction *L,
                 MInstruction *R) -> MInstruction * {
    return F.createInstruction<BinaryInstruction>(false, BB, Opc, Ty, L, R);
  };
  auto unary = [&](MBasicBlock &BB, Opcode Opc, MType *Ty,
                   MInstruction *Op) -> MInstruction * {
    return F.createInstruction<COMPILER::UnaryInstruction>(false, BB, Opc, Ty,
                                                           Op);
  };
  auto conv = [&](MBasicBlock &BB, Opcode Opc, MType *DstTy,
                  MInstruction *Op) -> MInstruction * {
    return F.createInstruction<COMPILER::ConversionInstruction>(false, BB, Opc,
                                                                DstTy, Op);
  };
  auto cmp = [&](MBasicBlock &BB, CmpInstruction::Predicate Pred,
                 MInstruction *L, MInstruction *R) -> MInstruction * {
    return F.createInstruction<COMPILER::CmpInstruction>(false, BB, Pred, I32,
                                                         L, R);
  };

  // Variables:
  // 0..5: params (a:i64, b:i64, c:i32, d:i32, mem_ptr:i64, mem_bytes:i32)
  // 6: acc (i64), 7: x32 (i32), 8: y32 (i32), 9: edgeL (i64), 10: edgeR (i64)
  // 11: dead_tmp (i64), 12: loop_i (i32), 13: ptr (VoidPtr), 14: carry_hi (i64)
  Variable *VAcc = F.createVariable(I64);     // 6
  Variable *VX32 = F.createVariable(I32);     // 7
  Variable *VY32 = F.createVariable(I32);     // 8
  Variable *VEdgeL = F.createVariable(I64);   // 9
  Variable *VEdgeR = F.createVariable(I64);   // 10
  Variable *VDeadTmp = F.createVariable(I64); // 11
  Variable *VLoopI = F.createVariable(I32);   // 12
  Variable *VPtr = F.createVariable(VoidPtr); // 13
  Variable *VCarry = F.createVariable(I64);   // 14

  Variable *VUncI = F.createVariable(I32); // 15

  MBasicBlock *EntryBB = F.createBasicBlock();
  MBasicBlock *LeftBB = F.createBasicBlock();
  MBasicBlock *RightBB = F.createBasicBlock();
  MBasicBlock *DiamondJoinBB = F.createBasicBlock();
  MBasicBlock *CountedHeaderBB = F.createBasicBlock();
  MBasicBlock *CountedBodyBB = F.createBasicBlock();
  MBasicBlock *UncountedLoopBB = F.createBasicBlock();
  MBasicBlock *SwitchBB = F.createBasicBlock();
  std::vector<MBasicBlock *> CaseBBs;
  for (int I = 0; I < 5; ++I) {
    CaseBBs.push_back(F.createBasicBlock());
  }
  MBasicBlock *SwitchDefaultBB = F.createBasicBlock();
  MBasicBlock *MemCheckBB = F.createBasicBlock();
  MBasicBlock *ExitBB = F.createBasicBlock();
  MBasicBlock *OobBB =
      F.getOrCreateExceptionSetBB(ErrorCode::OutOfBoundsMemory);

  F.appendBlock(EntryBB);
  F.appendBlock(LeftBB);
  F.appendBlock(RightBB);
  F.appendBlock(DiamondJoinBB);
  F.appendBlock(CountedHeaderBB);
  F.appendBlock(CountedBodyBB);
  F.appendBlock(UncountedLoopBB);
  F.appendBlock(SwitchBB);
  for (MBasicBlock *CBB : CaseBBs) {
    F.appendBlock(CBB);
  }
  F.appendBlock(SwitchDefaultBB);
  F.appendBlock(MemCheckBB);
  F.appendBlock(ExitBB);
  F.appendBlock(OobBB);

  // --- OobBB: returns deterministic sentinel on SoftMemCheck trap ---
  F.createInstruction<ReturnInstruction>(true, *OobBB, I64,
                                         cInt(*OobBB, I64, -0xDEAD0001ULL));

  // --- EntryBB: initialize variables, uext/sext/trunc, select, adc/sbb ---
  dassign(*EntryBB, VAcc->getVarIdx(),
          bin(*EntryBB, OP_xor, I64, dread(*EntryBB, 0),
              cInt(*EntryBB, I64, Seed * 0x9e3779b97f4a7c15ULL)));
  dassign(*EntryBB, VX32->getVarIdx(), dread(*EntryBB, 2));
  dassign(*EntryBB, VY32->getVarIdx(), dread(*EntryBB, 3));
  dassign(*EntryBB, VEdgeL->getVarIdx(), cInt(*EntryBB, I64, 0));
  dassign(*EntryBB, VEdgeR->getVarIdx(), cInt(*EntryBB, I64, 0));
  dassign(*EntryBB, VDeadTmp->getVarIdx(), cInt(*EntryBB, I64, 0));
  dassign(*EntryBB, VLoopI->getVarIdx(), cInt(*EntryBB, I32, 0));
  dassign(*EntryBB, VPtr->getVarIdx(),
          conv(*EntryBB, OP_inttoptr, VoidPtr, dread(*EntryBB, 4)));

  // Conversion chain: trunc i64->i8/i16/i32 + uext/sext back to i32/i64
  MInstruction *T8 = conv(*EntryBB, OP_trunc, I8, dread(*EntryBB, 0));
  MInstruction *T16 = conv(*EntryBB, OP_trunc, I16, dread(*EntryBB, 1));
  MInstruction *U8 = conv(*EntryBB, OP_uext, I32, T8);
  MInstruction *S8 = conv(*EntryBB, OP_sext, I32, T8);
  MInstruction *S16 = conv(*EntryBB, OP_sext, I64, T16);
  MInstruction *U16 = conv(*EntryBB, OP_uext, I64, T16);
  dassign(*EntryBB, VX32->getVarIdx(),
          bin(*EntryBB, OP_xor, I32, dread(*EntryBB, VX32->getVarIdx()),
              bin(*EntryBB, OP_add, I32, U8, S8)));

  // Select with icmp + non-cmp condition
  MInstruction *SelCmp = cmp(
      *EntryBB,
      Rng.coin() ? CmpInstruction::ICMP_SLT : CmpInstruction::ICMP_ULT,
      dread(*EntryBB, VX32->getVarIdx()), dread(*EntryBB, VY32->getVarIdx()));
  MInstruction *SelVal = F.createInstruction<SelectInstruction>(
      false, *EntryBB, I64, SelCmp, S16, U16);
  dassign(
      *EntryBB, VAcc->getVarIdx(),
      bin(*EntryBB, OP_add, I64, dread(*EntryBB, VAcc->getVarIdx()), SelVal));

  // ADC / SBB carry chain (constant 0 carry/borrow operand)
  MInstruction *AddLo =
      bin(*EntryBB, OP_add, I64, dread(*EntryBB, 0), dread(*EntryBB, 1));
  MInstruction *AdcHi = F.createInstruction<AdcInstruction>(
      false, *EntryBB, I64, AddLo,
      bin(*EntryBB, OP_xor, I64, dread(*EntryBB, 0), cInt(*EntryBB, I64, 0x55)),
      cInt(*EntryBB, I64, 0));
  MInstruction *SubLo = bin(*EntryBB, OP_sub, I64, AddLo, dread(*EntryBB, 1));
  MInstruction *SbbHi = F.createInstruction<SbbInstruction>(
      false, *EntryBB, I64, SubLo, AdcHi, cInt(*EntryBB, I64, 0));
  dassign(*EntryBB, VCarry->getVarIdx(), SbbHi);

  // Branch into diamond
  MInstruction *BranchCond =
      bin(*EntryBB, OP_and, I32, dread(*EntryBB, 2), cInt(*EntryBB, I32, 1));
  F.createInstruction<BrIfInstruction>(true, *EntryBB, Ctx, BranchCond, LeftBB,
                                       RightBB);
  EntryBB->addSuccessor(LeftBB);
  EntryBB->addSuccessor(RightBB);

  // --- LeftBB: edge def for VEdgeL + dead assignment to VEdgeR & VDeadTmp ---
  dassign(*LeftBB, VEdgeL->getVarIdx(),
          bin(*LeftBB, OP_add, I64, dread(*LeftBB, VAcc->getVarIdx()),
              cInt(*LeftBB, I64, Rng.s32Range(1, 500))));
  dassign(*LeftBB, VEdgeR->getVarIdx(),
          bin(*LeftBB, OP_xor, I64, dread(*LeftBB, 0),
              cInt(*LeftBB, I64, 0x1111))); // Dead on Left -> Join edge!
  dassign(*LeftBB, VDeadTmp->getVarIdx(),
          bin(*LeftBB, OP_mul, I64, dread(*LeftBB, 1),
              cInt(*LeftBB, I64, 19))); // Pure dead dassign!
  F.createInstruction<BrInstruction>(true, *LeftBB, Ctx, DiamondJoinBB);
  LeftBB->addSuccessor(DiamondJoinBB);

  // --- RightBB: edge def for VEdgeR + dead assignment to VEdgeL ---
  dassign(*RightBB, VEdgeR->getVarIdx(),
          bin(*RightBB, OP_xor, I64, dread(*RightBB, VAcc->getVarIdx()),
              cInt(*RightBB, I64, Rng.s32Range(1, 500))));
  dassign(*RightBB, VEdgeL->getVarIdx(),
          bin(*RightBB, OP_sub, I64, dread(*RightBB, 1),
              cInt(*RightBB, I64, 0x2222))); // Dead on Right -> Join edge!
  F.createInstruction<BrInstruction>(true, *RightBB, Ctx, DiamondJoinBB);
  RightBB->addSuccessor(DiamondJoinBB);

  // --- DiamondJoinBB: Phi merging VEdgeL (from Left) and VEdgeR (from Right)
  // ---
  PhiInstruction *JoinPhi = F.createInstruction<PhiInstruction>(
      true, *DiamondJoinBB, I64,
      llvm::ArrayRef<PhiInstruction::Incoming>{
          {LeftBB, dread(*DiamondJoinBB, VEdgeL->getVarIdx())},
          {RightBB, dread(*DiamondJoinBB, VEdgeR->getVarIdx())}});
  dassign(*DiamondJoinBB, VAcc->getVarIdx(),
          bin(*DiamondJoinBB, OP_xor, I64, JoinPhi,
              dread(*DiamondJoinBB, VCarry->getVarIdx())));
  dassign(*DiamondJoinBB, VLoopI->getVarIdx(), cInt(*DiamondJoinBB, I32, 0));
  F.createInstruction<BrInstruction>(true, *DiamondJoinBB, Ctx,
                                     CountedHeaderBB);
  DiamondJoinBB->addSuccessor(CountedHeaderBB);

  // --- CountedHeaderBB: multi-block counted loop with header Phi ---
  const int32_t TripLimit = 4 + static_cast<int32_t>(Rng.u32(6));
  PhiInstruction *LoopAccPhi =
      F.createInstruction<PhiInstruction>(true, *CountedHeaderBB, I64, 2);
  PhiInstruction *LoopIdxPhi =
      F.createInstruction<PhiInstruction>(true, *CountedHeaderBB, I32, 2);
  LoopAccPhi->setIncoming(0, DiamondJoinBB,
                          dread(*CountedHeaderBB, VAcc->getVarIdx()));
  LoopIdxPhi->setIncoming(0, DiamondJoinBB,
                          dread(*CountedHeaderBB, VLoopI->getVarIdx()));
  dassign(*CountedHeaderBB, VAcc->getVarIdx(), LoopAccPhi);
  dassign(*CountedHeaderBB, VLoopI->getVarIdx(), LoopIdxPhi);
  dassign(*CountedHeaderBB, VUncI->getVarIdx(), cInt(*CountedHeaderBB, I32, 0));

  MInstruction *LoopCond = cmp(*CountedHeaderBB, CmpInstruction::ICMP_SLT,
                               dread(*CountedHeaderBB, VLoopI->getVarIdx()),
                               cInt(*CountedHeaderBB, I32, TripLimit));
  F.createInstruction<BrIfInstruction>(true, *CountedHeaderBB, Ctx, LoopCond,
                                       CountedBodyBB, UncountedLoopBB);
  CountedHeaderBB->addSuccessor(CountedBodyBB);
  CountedHeaderBB->addSuccessor(UncountedLoopBB);

  // --- CountedBodyBB: unary bitcounts, rotl/rotr, redundant CSE expression ---
  MInstruction *BitTerm =
      unary(*CountedBodyBB, Rng.coin() ? OP_clz : OP_ctz, I32,
            bin(*CountedBodyBB, OP_or, I32,
                dread(*CountedBodyBB, VLoopI->getVarIdx()),
                cInt(*CountedBodyBB, I32, 1)));
  MInstruction *RotTerm = bin(*CountedBodyBB, Rng.coin() ? OP_rotl : OP_rotr,
                              I64, dread(*CountedBodyBB, VAcc->getVarIdx()),
                              conv(*CountedBodyBB, OP_uext, I64,
                                   bin(*CountedBodyBB, OP_and, I32, BitTerm,
                                       cInt(*CountedBodyBB, I32, 7))));
  // Duplicate subexpression for GVN/CSE
  MInstruction *CommonA =
      bin(*CountedBodyBB, OP_add, I32, dread(*CountedBodyBB, VX32->getVarIdx()),
          cInt(*CountedBodyBB, I32, 17));
  MInstruction *CommonB =
      bin(*CountedBodyBB, OP_add, I32, dread(*CountedBodyBB, VX32->getVarIdx()),
          cInt(*CountedBodyBB, I32, 17));
  MInstruction *NextAcc =
      bin(*CountedBodyBB, OP_xor, I64, RotTerm,
          conv(*CountedBodyBB, OP_uext, I64,
               bin(*CountedBodyBB, OP_add, I32, CommonA, CommonB)));
  MInstruction *NextIdx = bin(*CountedBodyBB, OP_add, I32,
                              dread(*CountedBodyBB, VLoopI->getVarIdx()),
                              cInt(*CountedBodyBB, I32, 1));
  dassign(*CountedBodyBB, VAcc->getVarIdx(), NextAcc);
  dassign(*CountedBodyBB, VLoopI->getVarIdx(), NextIdx);
  LoopAccPhi->setIncoming(1, CountedBodyBB,
                          dread(*CountedBodyBB, VAcc->getVarIdx()));
  LoopIdxPhi->setIncoming(1, CountedBodyBB,
                          dread(*CountedBodyBB, VLoopI->getVarIdx()));
  F.createInstruction<BrInstruction>(true, *CountedBodyBB, Ctx,
                                     CountedHeaderBB);
  CountedBodyBB->addSuccessor(CountedHeaderBB);

  // --- UncountedLoopBB: exits when ((acc & 0x3) == 1) or iter >= 8 ---
  PhiInstruction *UncIdxPhi =
      F.createInstruction<PhiInstruction>(true, *UncountedLoopBB, I32, 2);
  UncIdxPhi->setIncoming(0, CountedHeaderBB,
                         dread(*UncountedLoopBB, VUncI->getVarIdx()));
  dassign(*UncountedLoopBB, VUncI->getVarIdx(), UncIdxPhi);
  dassign(*UncountedLoopBB, VAcc->getVarIdx(),
          bin(*UncountedLoopBB, OP_add, I64,
              dread(*UncountedLoopBB, VAcc->getVarIdx()),
              cInt(*UncountedLoopBB, I64, 31)));
  MInstruction *UncNext = bin(*UncountedLoopBB, OP_add, I32,
                              dread(*UncountedLoopBB, VUncI->getVarIdx()),
                              cInt(*UncountedLoopBB, I32, 1));
  dassign(*UncountedLoopBB, VUncI->getVarIdx(), UncNext);
  UncIdxPhi->setIncoming(1, UncountedLoopBB,
                         dread(*UncountedLoopBB, VUncI->getVarIdx()));
  MInstruction *StopMask = cmp(*UncountedLoopBB, CmpInstruction::ICMP_EQ,
                               bin(*UncountedLoopBB, OP_and, I64,
                                   dread(*UncountedLoopBB, VAcc->getVarIdx()),
                                   cInt(*UncountedLoopBB, I64, 3)),
                               cInt(*UncountedLoopBB, I64, 1));
  MInstruction *StopBound = cmp(*UncountedLoopBB, CmpInstruction::ICMP_SGE,
                                dread(*UncountedLoopBB, VUncI->getVarIdx()),
                                cInt(*UncountedLoopBB, I32, 8));
  MInstruction *KeepGoing =
      cmp(*UncountedLoopBB, CmpInstruction::ICMP_EQ,
          bin(*UncountedLoopBB, OP_or, I32, StopMask, StopBound),
          cInt(*UncountedLoopBB, I32, 0));
  F.createInstruction<BrIfInstruction>(true, *UncountedLoopBB, Ctx, KeepGoing,
                                       UncountedLoopBB, SwitchBB);
  UncountedLoopBB->addSuccessor(UncountedLoopBB);
  UncountedLoopBB->addSuccessor(SwitchBB);

  // --- SwitchBB: dense or sparse switch -> CaseBBs -> MemCheckBB ---
  const bool DenseSwitch = Rng.coin();
  MInstruction *SwCond =
      bin(*SwitchBB, OP_and, I32, dread(*SwitchBB, VY32->getVarIdx()),
          cInt(*SwitchBB, I32, 7));
  if (DenseSwitch) {
    llvm::SmallVector<MBasicBlock *, 5> Cases(CaseBBs.begin(), CaseBBs.end());
    F.createInstruction<SwitchInstruction>(true, *SwitchBB, Ctx, SwCond,
                                           SwitchDefaultBB, Cases);
  } else {
    using CasePair = std::pair<ConstantInstruction *, MBasicBlock *>;
    llvm::SmallVector<CasePair, 5> Cases;
    for (int I = 0; I < 5; ++I) {
      auto *CaseConst = llvm::cast<ConstantInstruction>(
          cInt(*SwitchBB, I32, static_cast<uint64_t>(I * 2)));
      Cases.emplace_back(CaseConst, CaseBBs[I]);
    }
    F.createInstruction<SwitchInstruction>(true, *SwitchBB, Ctx, SwCond,
                                           SwitchDefaultBB, Cases);
  }
  for (MBasicBlock *CBB : CaseBBs) {
    SwitchBB->addSuccessor(CBB);
  }
  SwitchBB->addSuccessor(SwitchDefaultBB);

  for (size_t I = 0; I < CaseBBs.size(); ++I) {
    dassign(*CaseBBs[I], VAcc->getVarIdx(),
            bin(*CaseBBs[I], OP_xor, I64, dread(*CaseBBs[I], VAcc->getVarIdx()),
                cInt(*CaseBBs[I], I64, (I + 1) * 0x10101ULL)));
    F.createInstruction<BrInstruction>(true, *CaseBBs[I], Ctx, MemCheckBB);
    CaseBBs[I]->addSuccessor(MemCheckBB);
  }
  dassign(*SwitchDefaultBB, VAcc->getVarIdx(),
          bin(*SwitchDefaultBB, OP_add, I64,
              dread(*SwitchDefaultBB, VAcc->getVarIdx()),
              cInt(*SwitchDefaultBB, I64, 0x7777ULL)));
  F.createInstruction<BrInstruction>(true, *SwitchDefaultBB, Ctx, MemCheckBB);
  SwitchDefaultBB->addSuccessor(MemCheckBB);

  // --- MemCheckBB: SoftMemCheck subsumption + widening + Store + Load ---
  MInstruction *BaseOff =
      bin(*MemCheckBB, OP_and, I32, dread(*MemCheckBB, VX32->getVarIdx()),
          cInt(*MemCheckBB, I32, 63));
  // Check 1: [BaseOff + 4, +4) -> end = 8
  F.createInstruction<WasmCheckMemoryAccessInstruction>(
      true, *MemCheckBB, Ctx, BaseOff, 4, 4, dread(*MemCheckBB, 5));
  // Check 2 (subsumed): [BaseOff + 0, +4) -> end = 4 <= 8
  F.createInstruction<WasmCheckMemoryAccessInstruction>(
      true, *MemCheckBB, Ctx, BaseOff, 0, 4, dread(*MemCheckBB, 5));
  // Pure arithmetic between checks (validates straight-line widening)
  MInstruction *Val32 =
      conv(*MemCheckBB, OP_trunc, I32, dread(*MemCheckBB, VAcc->getVarIdx()));
  // Check 3 (widened): [BaseOff + 16, +8) -> end = 24 > 8
  F.createInstruction<WasmCheckMemoryAccessInstruction>(
      true, *MemCheckBB, Ctx, BaseOff, 16, 8, dread(*MemCheckBB, 5));
  MemCheckBB->addSuccessor(OobBB);

  // Store & Load through VoidPtr + BaseOff (i64 uext index, scale=1, off=16)
  MInstruction *Idx64 = conv(*MemCheckBB, OP_uext, I64, BaseOff);
  F.createInstruction<StoreInstruction>(true, *MemCheckBB, I32, Val32,
                                        dread(*MemCheckBB, VPtr->getVarIdx()),
                                        1, Idx64, 4);
  F.createInstruction<StoreInstruction>(
      true, *MemCheckBB, I64, dread(*MemCheckBB, VAcc->getVarIdx()),
      dread(*MemCheckBB, VPtr->getVarIdx()), 1, Idx64, 16);
  MInstruction *Loaded64 = F.createInstruction<LoadInstruction>(
      false, *MemCheckBB, I64, dread(*MemCheckBB, VPtr->getVarIdx()), 1, Idx64,
      16);
  MInstruction *Loaded32 = F.createInstruction<LoadInstruction>(
      false, *MemCheckBB, I32, dread(*MemCheckBB, VPtr->getVarIdx()), 1, Idx64,
      4);
  dassign(*MemCheckBB, VAcc->getVarIdx(),
          bin(*MemCheckBB, OP_xor, I64, Loaded64,
              conv(*MemCheckBB, OP_uext, I64, Loaded32)));

  F.createInstruction<BrInstruction>(true, *MemCheckBB, Ctx, ExitBB);
  MemCheckBB->addSuccessor(ExitBB);

  // --- ExitBB ---
  F.createInstruction<ReturnInstruction>(true, *ExitBB, I64,
                                         dread(*ExitBB, VAcc->getVarIdx()));
}

int64_t executeCompiled(CodeMemPool &Pool,
                        const DirectMIRHarness::CompileOutput &Out, int64_t A,
                        int64_t B, int32_t C, int32_t D, uint8_t *Mem,
                        uint32_t MemBytes) {
  (void)Pool;
  uint8_t *Raw = nullptr;
  // Allocate executable page via CodeMemPool for clean isolated execution
  CodeMemPool ExecPool;
  const size_t AllocSz = alignMProtectSize(Out.CodeBytes.size());
  Raw = reinterpret_cast<uint8_t *>(
      ExecPool.allocate(AllocSz, CodeMemPool::PageSize));
  std::memcpy(Raw, Out.CodeBytes.data(), Out.CodeBytes.size());
  platform::mprotect(Raw, AllocSz, PROT_READ | PROT_EXEC);
  auto Fn = reinterpret_cast<DirectMIRHarness::FuzzFnPtr>(Raw);
  return Fn(A, B, C, D, reinterpret_cast<uint64_t>(Mem), MemBytes);
}

} // namespace

TEST(MIROptDiff, DirectDMIRDifferentialOptAndRAWithCgVerifier) {
  constexpr uint32_t kNumSeeds = 36;
  uint64_t TotalRuns = 0;

  for (uint32_t S = 1; S <= kNumSeeds; ++S) {
    struct Variant {
      bool Peephole;
      bool FastRA;
      const char *Label;
    };
    const Variant Variants[] = {
        {false, false, "unopt+greedy"},
        {true, false, "opt+greedy"},
        {true, true, "opt+fast"},
        {false, true, "unopt+fast"},
    };

    std::vector<int64_t> RefResults;
    std::vector<std::array<uint8_t, 256>> RefMems;

    const std::array<std::tuple<int64_t, int64_t, int32_t, int32_t, uint32_t>,
                     3>
        Inputs = {{
            {0x123456789abcdef0LL, 0x0fedcba987654321LL,
             static_cast<int32_t>(S), static_cast<int32_t>(S * 3 + 1), 256u},
            {-777LL, 424242LL, static_cast<int32_t>(S + 1),
             static_cast<int32_t>(S + 5), 256u},
            {99LL, -11LL, static_cast<int32_t>(S), 2, 12u}, // OOB SoftMemCheck!
        }};

    for (size_t V = 0; V < std::size(Variants); ++V) {
      CodeMemPool Pool;
      CompileContext Ctx;
      Ctx.CodeMPool = &Pool;
      MModule Mod(Ctx);
      MFunction Func(Ctx, 0);
      buildSeededDMIRFunction(S, Ctx, Mod, Func);

      DirectMIRHarness::CompileOutput Out;
      DirectMIRHarness::compileWithOptions(Ctx, Mod, Func, Variants[V].Peephole,
                                           Variants[V].FastRA, Out);
      ASSERT_TRUE(Out.VerifyMIRPreOk)
          << "seed=" << S << " " << Variants[V].Label << " " << Out.VerifyErr;
      ASSERT_TRUE(Out.VerifyMIRPostOk)
          << "seed=" << S << " " << Variants[V].Label << " " << Out.VerifyErr;
      ASSERT_TRUE(Out.VerifyCgOk) << "seed=" << S << " " << Variants[V].Label
                                  << " " << Out.VerifyErr << "\n"
                                  << Out.PostPEICgIR;
      ASSERT_FALSE(Out.CodeBytes.empty());

      for (size_t I = 0; I < Inputs.size(); ++I) {
        std::array<uint8_t, 256> Mem{};
        for (size_t K = 0; K < Mem.size(); ++K) {
          Mem[K] = static_cast<uint8_t>((K * 37u + S) & 0xffu);
        }
        const auto &[A, B, C, D, MemBytes] = Inputs[I];
        const int64_t Res =
            executeCompiled(Pool, Out, A, B, C, D, Mem.data(), MemBytes);
        ++TotalRuns;
        if (V == 0) {
          RefResults.push_back(Res);
          RefMems.push_back(Mem);
        } else {
          ASSERT_EQ(Res, RefResults[I])
              << "seed=" << S << " input=" << I << " " << Variants[V].Label;
          ASSERT_EQ(Mem, RefMems[I])
              << "seed=" << S << " input=" << I << " " << Variants[V].Label;
        }
      }
      finishLitmus(Func);
    }
  }

  std::fprintf(stderr,
               "[mirOptDiffTests] Verified %u CLIR-style dMIR CFGs (%llu "
               "executions) across Unopt/Opt x GreedyRA/FastRA + CgVerifier.\n",
               kNumSeeds, static_cast<unsigned long long>(TotalRuns));
}

TEST(MIROptDiff, MultiThreadVsSingleThreadNormalizedIRDeterminism) {
  // Initialize LLVM target registry on main thread before spawning workers.
  {
    CompileContext InitCtx;
    InitCtx.initialize();
  }

  constexpr uint32_t kNumSeeds = 16;
  auto compileSeed = [&](uint32_t Seed, bool UseFastRA) {
    CodeMemPool Pool;
    CompileContext Ctx;
    Ctx.CodeMPool = &Pool;
    MModule Mod(Ctx);
    MFunction Func(Ctx, 0);
    buildSeededDMIRFunction(1000ULL + Seed, Ctx, Mod, Func);
    DirectMIRHarness::CompileOutput Out;
    DirectMIRHarness::compileWithOptions(Ctx, Mod, Func, /*RunPeephole=*/true,
                                         UseFastRA, Out);
    EXPECT_TRUE(Out.VerifyMIRPostOk) << Out.VerifyErr;
    EXPECT_TRUE(Out.VerifyCgOk) << Out.VerifyErr;
    finishLitmus(Func);
    return Out;
  };

  std::vector<DirectMIRHarness::CompileOutput> SingleGreedy(kNumSeeds);
  std::vector<DirectMIRHarness::CompileOutput> SingleFast(kNumSeeds);
  for (uint32_t S = 0; S < kNumSeeds; ++S) {
    SingleGreedy[S] = compileSeed(S, false);
    SingleFast[S] = compileSeed(S, true);
  }

  std::vector<DirectMIRHarness::CompileOutput> MultiGreedy(kNumSeeds);
  std::vector<DirectMIRHarness::CompileOutput> MultiFast(kNumSeeds);
  std::vector<std::thread> Workers;
  for (uint32_t T = 0; T < 4; ++T) {
    Workers.emplace_back([&, T]() {
      for (uint32_t S = T; S < kNumSeeds; S += 4) {
        MultiGreedy[S] = compileSeed(S, false);
        MultiFast[S] = compileSeed(S, true);
      }
    });
  }
  for (auto &W : Workers) {
    W.join();
  }

  for (uint32_t S = 0; S < kNumSeeds; ++S) {
    ASSERT_EQ(MultiGreedy[S].PostOptMIR, SingleGreedy[S].PostOptMIR)
        << "seed=" << S;
    ASSERT_EQ(MultiGreedy[S].PostPEICgIR, SingleGreedy[S].PostPEICgIR)
        << "seed=" << S;
    ASSERT_EQ(MultiGreedy[S].CodeBytes, SingleGreedy[S].CodeBytes)
        << "seed=" << S;
    ASSERT_EQ(MultiFast[S].PostOptMIR, SingleFast[S].PostOptMIR)
        << "seed=" << S;
    ASSERT_EQ(MultiFast[S].PostPEICgIR, SingleFast[S].PostPEICgIR)
        << "seed=" << S;
    ASSERT_EQ(MultiFast[S].CodeBytes, SingleFast[S].CodeBytes) << "seed=" << S;
  }
}

TEST(MIROptDiff, CgVerifierNegativeMutationSuite) {
  auto runWithMutation = [](const std::function<void(CgFunction &)> &Mutate)
      -> std::pair<bool, std::string> {
    CodeMemPool Pool;
    CompileContext Ctx;
    Ctx.CodeMPool = &Pool;
    Ctx.initialize();
    MModule Mod(Ctx);
    MFunction Func(Ctx, 0);

    MType *I32 = &CompileContext::I32Type;
    MFunctionType *FT = MFunctionType::create(Ctx, *I32, {I32, I32});
    Mod.addFuncType(FT);
    Func.setFunctionType(FT);

    MBasicBlock *Entry = Func.createBasicBlock();
    MBasicBlock *TrueBB = Func.createBasicBlock();
    MBasicBlock *FalseBB = Func.createBasicBlock();
    Func.appendBlock(Entry);
    Func.appendBlock(TrueBB);
    Func.appendBlock(FalseBB);

    auto *P0 = Func.createInstruction<DreadInstruction>(false, *Entry, I32, 0);
    auto *P1 = Func.createInstruction<DreadInstruction>(false, *Entry, I32, 1);
    auto *Cmp = Func.createInstruction<CmpInstruction>(
        false, *Entry, CmpInstruction::ICMP_SLT, I32, P0, P1);
    Func.createInstruction<BrIfInstruction>(true, *Entry, Ctx, Cmp, TrueBB,
                                            FalseBB);
    Entry->addSuccessor(TrueBB);
    Entry->addSuccessor(FalseBB);

    auto *Add = Func.createInstruction<BinaryInstruction>(
        false, *TrueBB, OP_add, I32,
        Func.createInstruction<DreadInstruction>(false, *TrueBB, I32, 0),
        Func.createInstruction<ConstantInstruction>(
            false, *TrueBB, I32, *MConstantInt::get(Ctx, *I32, 7)));
    Func.createInstruction<ReturnInstruction>(true, *TrueBB, I32, Add);

    auto *Sub = Func.createInstruction<BinaryInstruction>(
        false, *FalseBB, OP_sub, I32,
        Func.createInstruction<DreadInstruction>(false, *FalseBB, I32, 1),
        Func.createInstruction<ConstantInstruction>(
            false, *FalseBB, I32, *MConstantInt::get(Ctx, *I32, 3)));
    Func.createInstruction<ReturnInstruction>(true, *FalseBB, I32, Sub);

    CgFunction CgFunc(Ctx, Func);
    X86CgLowering Lowering(CgFunc, false);
    X86CgPeephole Peephole(CgFunc);
    CgPhiElimination PhiElim;
    PhiElim.runOnCgFunction(CgFunc);
    {
      CgDeadCgInstructionElim DCE(CgFunc);
      CgDominatorTree DomTree(CgFunc);
      CgLoopInfo Loops(CgFunc);
      X86CgLoopOpt LoopOpt(CgFunc);
      CgSlotIndexes Indexes(CgFunc);
      CgLiveIntervals LIS(CgFunc);
      CgLiveStacks LSS(CgFunc);
      CgBlockFrequencyInfo MBFI(CgFunc);
      CgRegisterCoalescer Coalescer(CgFunc);
      CgVirtRegMap VRM(CgFunc);
      CgLiveRegMatrix Matrix(CgFunc);
      CgEdgeBundles EdgeBundles(CgFunc);
      CgSpillPlacement SpillPlacer(CgFunc);
      CgFunc.EvictAdvisor = std::unique_ptr<CgRegAllocEvictionAdvisorAnalysis>(
          createReleaseModeAdvisor());
      auto RA = std::make_shared<CgRAGreedy>(CgFunc);
      CgVirtRegRewriter Rewriter(CgFunc);
    }
    PrologEpilogInserter PEI;
    PEI.runOnCgFunction(CgFunc);

    std::string Err;
    EXPECT_TRUE(CgVerifier::verifyFunction(CgFunc, &Err)) << Err;

    Mutate(CgFunc);
    Err.clear();
    bool Ok = CgVerifier::verifyFunction(CgFunc, &Err);
    if (CgFunc.EvictAdvisor) {
      CgFunc.EvictAdvisor.reset();
    }
    finishLitmus(Func);
    return {Ok, Err};
  };

  // 1. Leftover virtual register
  {
    auto [Ok, Err] = runWithMutation([](CgFunction &MF) {
      CgRegister VReg =
          MF.getRegInfo().createVirtualRegister(&llvm::X86::GR32RegClass);
      const auto &TII = MF.getTargetInstrInfo();
      SmallVector<CgOperand, 2> Ops{
          CgOperand::createRegOperand(VReg, true),
          CgOperand::createImmOperand(1),
      };
      MF.createCgInstruction(MF.front(), MF.front().getFirstTerminator(),
                             TII.get(llvm::X86::MOV32ri), Ops);
    });
    EXPECT_FALSE(Ok);
    EXPECT_NE(Err.find("virtual register"), std::string::npos) << Err;
  }

  // 2. Unresolved FrameIndex post-PEI
  {
    auto [Ok, Err] = runWithMutation([](CgFunction &MF) {
      const auto &TII = MF.getTargetInstrInfo();
      int FI = MF.getFrameInfo().CreateStackObject(4, llvm::Align(4), false);
      SmallVector<CgOperand, 6> Ops{
          CgOperand::createRegOperand(llvm::X86::EAX, true),
          CgOperand::createFI(FI),
          CgOperand::createImmOperand(1),
          CgOperand::createRegOperand(llvm::X86::NoRegister, false),
          CgOperand::createImmOperand(0),
          CgOperand::createRegOperand(llvm::X86::NoRegister, false),
      };
      MF.createCgInstruction(MF.front(), MF.front().getFirstTerminator(),
                             TII.get(llvm::X86::MOV32rm), Ops);
    });
    EXPECT_FALSE(Ok);
    EXPECT_NE(Err.find("FrameIndex"), std::string::npos) << Err;
  }

  // 3. Broken CFG pred/succ symmetry
  {
    auto [Ok, Err] = runWithMutation([](CgFunction &MF) {
      CgBasicBlock *Entry = &MF.front();
      ASSERT_FALSE(Entry->succ_empty());
      CgBasicBlock *Succ = *Entry->succ_begin();
      Succ->removePredecessor(Entry);
    });
    EXPECT_FALSE(Ok);
    EXPECT_NE(Err.find("asymmetry"), std::string::npos) << Err;
  }

  // 4. Illegal write to reserved register (RSP) outside
  // FrameSetup/Destroy/SPAdjust
  {
    auto [Ok, Err] = runWithMutation([](CgFunction &MF) {
      const auto &TII = MF.getTargetInstrInfo();
      SmallVector<CgOperand, 2> Ops{
          CgOperand::createRegOperand(llvm::X86::RSP, true),
          CgOperand::createImmOperand(42),
      };
      MF.createCgInstruction(MF.front(), MF.front().getFirstTerminator(),
                             TII.get(llvm::X86::MOV64ri), Ops);
    });
    EXPECT_FALSE(Ok);
    EXPECT_NE(Err.find("reserved register"), std::string::npos) << Err;
  }

  // 5. Physical register read before definition / after call clobber
  {
    auto [Ok, Err] = runWithMutation([](CgFunction &MF) {
      const auto &TII = MF.getTargetInstrInfo();
      SmallVector<CgOperand, 2> Ops{
          CgOperand::createRegOperand(llvm::X86::EAX, true),
          CgOperand::createRegOperand(llvm::X86::R10D, false),
      };
      MF.createCgInstruction(MF.front(), MF.front().getFirstTerminator(),
                             TII.get(llvm::X86::MOV32rr), Ops);
    });
    EXPECT_FALSE(Ok);
    EXPECT_NE(Err.find("read before definition"), std::string::npos) << Err;
  }

  // 6. EFLAGS clobber (MOV32r0) between CMP and JCC_1
  {
    auto [Ok, Err] = runWithMutation([](CgFunction &MF) {
      const auto &TII = MF.getTargetInstrInfo();
      CgBasicBlock &Entry = MF.front();
      auto TermIt = Entry.getFirstTerminator();
      SmallVector<CgOperand, 1> Ops{
          CgOperand::createRegOperand(llvm::X86::EAX, true),
      };
      MF.createCgInstruction(Entry, TermIt, TII.get(llvm::X86::MOV32r0), Ops);
    });
    EXPECT_FALSE(Ok);
    EXPECT_NE(Err.find("EFLAGS"), std::string::npos) << Err;
  }

  // 7. SysV CSR save/restore asymmetry (modify RBX without Entry prologue save)
  {
    auto [Ok, Err] = runWithMutation([](CgFunction &MF) {
      const auto &TII = MF.getTargetInstrInfo();
      SmallVector<CgOperand, 2> Ops{
          CgOperand::createRegOperand(llvm::X86::RBX, true),
          CgOperand::createImmOperand(99),
      };
      MF.createCgInstruction(MF.front(), MF.front().getFirstTerminator(),
                             TII.get(llvm::X86::MOV64ri), Ops);
    });
    EXPECT_FALSE(Ok);
    EXPECT_NE(Err.find("callee-saved register"), std::string::npos) << Err;
  }
}

namespace {

// Builds a counted-loop linear-memory dMIR CFG matching #707 MIRLoopOpt:
//   (i64 src_off, i64 dst_off, i32 n, i32 seed, i64 mem_ptr, i32 mem_bytes) ->
//   i64
// Loop i = 0..n-1:
//   check(src_off, 0, 8, mem_bytes)
//   v = load.i64(mem_ptr + src_off)
//   check(dst_off + i*8, 0, 8, mem_bytes)
//   store.i64(mem_ptr + dst_off + i*8, acc ^ v)
//   acc = acc + v + seed
void buildCountedLoopMemFunc(CompileContext &Ctx, MModule &Mod, MFunction &F) {
  MType *I32 = &CompileContext::I32Type;
  MType *I64 = &CompileContext::I64Type;
  MPointerType *VoidPtr = MPointerType::create(Ctx, Ctx.VoidType);

  MFunctionType *FT =
      MFunctionType::create(Ctx, *I64, {I64, I64, I32, I32, I64, I32});
  Mod.addFuncType(FT);
  F.setFunctionType(FT);

  auto cInt = [&](MBasicBlock &BB, MType *Ty, uint64_t V) -> MInstruction * {
    return F.createInstruction<ConstantInstruction>(
        false, BB, Ty, *MConstantInt::get(Ctx, *Ty, V));
  };
  auto dread = [&](MBasicBlock &BB, uint32_t VarIdx) -> MInstruction * {
    return F.createInstruction<DreadInstruction>(
        false, BB, F.getVariableType(VarIdx), VarIdx);
  };
  auto dassign = [&](MBasicBlock &BB, uint32_t VarIdx, MInstruction *Val) {
    F.createInstruction<DassignInstruction>(true, BB, &Ctx.VoidType, Val,
                                            VarIdx);
  };
  auto bin = [&](MBasicBlock &BB, Opcode Op, MType *Ty, MInstruction *L,
                 MInstruction *R) -> MInstruction * {
    return F.createInstruction<BinaryInstruction>(false, BB, Op, Ty, L, R);
  };
  auto conv = [&](MBasicBlock &BB, Opcode Op, MType *Ty,
                  MInstruction *Val) -> MInstruction * {
    return F.createInstruction<ConversionInstruction>(false, BB, Op, Ty, Val);
  };
  auto icmp = [&](MBasicBlock &BB, CmpInstruction::Predicate Pred,
                  MInstruction *L, MInstruction *R) -> MInstruction * {
    return F.createInstruction<CmpInstruction>(false, BB, Pred, I32, L, R);
  };

  Variable *VI = F.createVariable(I32);
  Variable *VAcc = F.createVariable(I64);
  Variable *VPtr = F.createVariable(VoidPtr);

  MBasicBlock *EntryBB = F.createBasicBlock();
  MBasicBlock *HeaderBB = F.createBasicBlock();
  MBasicBlock *BodyBB = F.createBasicBlock();
  MBasicBlock *ExitBB = F.createBasicBlock();
  MBasicBlock *OobBB =
      F.getOrCreateExceptionSetBB(ErrorCode::OutOfBoundsMemory);
  F.appendBlock(EntryBB);
  F.appendBlock(HeaderBB);
  F.appendBlock(BodyBB);
  F.appendBlock(ExitBB);
  F.appendBlock(OobBB);

  // Entry: initialize i=0, acc=seed, ptr=inttoptr(mem_ptr)
  dassign(*EntryBB, VI->getVarIdx(), cInt(*EntryBB, I32, 0));
  dassign(*EntryBB, VAcc->getVarIdx(),
          conv(*EntryBB, OP_uext, I64, dread(*EntryBB, 3)));
  dassign(*EntryBB, VPtr->getVarIdx(),
          conv(*EntryBB, OP_inttoptr, VoidPtr, dread(*EntryBB, 4)));
  F.createInstruction<BrInstruction>(true, *EntryBB, Ctx, HeaderBB);
  EntryBB->addSuccessor(HeaderBB);

  // Header: if (i <u n) goto Body else Exit
  MInstruction *Cond =
      icmp(*HeaderBB, CmpInstruction::ICMP_ULT,
           dread(*HeaderBB, VI->getVarIdx()), dread(*HeaderBB, 2));
  F.createInstruction<BrIfInstruction>(true, *HeaderBB, Ctx, Cond, BodyBB,
                                       ExitBB);
  HeaderBB->addSuccessor(BodyBB);
  HeaderBB->addSuccessor(ExitBB);

  // Body: invariant load at src_off + affine store at dst_off + i*8
  MInstruction *SrcOff32 = conv(*BodyBB, OP_trunc, I32, dread(*BodyBB, 0));
  MInstruction *SrcOff64 = conv(*BodyBB, OP_uext, I64, SrcOff32);
  F.createInstruction<WasmCheckMemoryAccessInstruction>(
      true, *BodyBB, Ctx, SrcOff32, 0, 8, dread(*BodyBB, 5));
  MInstruction *Loaded = F.createInstruction<LoadInstruction>(
      false, *BodyBB, I64, dread(*BodyBB, VPtr->getVarIdx()), 1, SrcOff64, 0);

  MInstruction *Stride =
      bin(*BodyBB, OP_shl, I32, dread(*BodyBB, VI->getVarIdx()),
          cInt(*BodyBB, I32, 3));
  MInstruction *DstBase32 = conv(*BodyBB, OP_trunc, I32, dread(*BodyBB, 1));
  MInstruction *DstAddr32 = bin(*BodyBB, OP_add, I32, DstBase32, Stride);
  MInstruction *DstAddr64 = conv(*BodyBB, OP_uext, I64, DstAddr32);
  F.createInstruction<WasmCheckMemoryAccessInstruction>(
      true, *BodyBB, Ctx, DstAddr32, 0, 8, dread(*BodyBB, 5));
  BodyBB->addSuccessor(OobBB);

  MInstruction *ToStore =
      bin(*BodyBB, OP_xor, I64, dread(*BodyBB, VAcc->getVarIdx()), Loaded);
  F.createInstruction<StoreInstruction>(true, *BodyBB, I64, ToStore,
                                        dread(*BodyBB, VPtr->getVarIdx()), 1,
                                        DstAddr64, 0);

  MInstruction *NewAcc =
      bin(*BodyBB, OP_add, I64,
          bin(*BodyBB, OP_add, I64, dread(*BodyBB, VAcc->getVarIdx()), Loaded),
          conv(*BodyBB, OP_uext, I64, dread(*BodyBB, 3)));
  dassign(*BodyBB, VAcc->getVarIdx(), NewAcc);

  dassign(*BodyBB, VI->getVarIdx(),
          bin(*BodyBB, OP_add, I32, dread(*BodyBB, VI->getVarIdx()),
              cInt(*BodyBB, I32, 1)));
  F.createInstruction<BrInstruction>(true, *BodyBB, Ctx, HeaderBB);
  BodyBB->addSuccessor(HeaderBB);

  // Exit: return acc
  F.createInstruction<ReturnInstruction>(true, *ExitBB, I64,
                                         dread(*ExitBB, VAcc->getVarIdx()));
}

} // namespace

TEST(MIROptDiff, CountedLoopMemoryOptAndCgVerifier) {
  struct Variant {
    bool Peephole;
    bool FastRA;
    const char *Name;
  };
  const Variant Variants[] = {
      {false, false, "unopt+greedy"},
      {false, true, "unopt+fast"},
      {true, false, "peephole+greedy"},
      {true, true, "peephole+fast"},
  };

  struct Case {
    int64_t SrcOff;
    int64_t DstOff;
    int32_t N;
    int32_t Seed;
  };
  const Case Cases[] = {
      {0, 64, 8, 3},   // disjoint
      {56, 64, 8, 7},  // adjacent non-overlapping
      {64, 64, 8, 11}, // overlapping at iter 0
      {120, 64, 8, 5}, // overlapping at last iter
      {68, 64, 8, 13}, // partial byte overlap
      {0, 64, 0, 17},  // zero-trip loop
  };

  std::vector<std::pair<int64_t, std::array<uint8_t, 256>>> RefOutputs;
  std::vector<uint8_t> FirstOptGreedyCode;

  for (size_t V = 0; V < 4; ++V) {
    CodeMemPool CodePool;
    CompileContext Ctx;
    Ctx.CodeMPool = &CodePool;
    MModule Mod(Ctx);
    MFunction Func(Ctx, 0);
    buildCountedLoopMemFunc(Ctx, Mod, Func);

    DirectMIRHarness::CompileOutput Out;
    DirectMIRHarness::compileWithOptions(Ctx, Mod, Func, Variants[V].Peephole,
                                         Variants[V].FastRA, Out);
    ASSERT_TRUE(Out.VerifyMIRPreOk)
        << Variants[V].Name << ": " << Out.VerifyErr;
    ASSERT_TRUE(Out.VerifyMIRPostOk)
        << Variants[V].Name << ": " << Out.VerifyErr;
    ASSERT_TRUE(Out.VerifyCgOk) << Variants[V].Name << ": " << Out.VerifyErr;
    ASSERT_FALSE(Out.CodeBytes.empty()) << Variants[V].Name;

    if (Variants[V].Peephole && !Variants[V].FastRA) {
      FirstOptGreedyCode = Out.CodeBytes;
    }

    for (size_t CI = 0; CI < sizeof(Cases) / sizeof(Cases[0]); ++CI) {
      const Case &C = Cases[CI];
      std::array<uint8_t, 256> Mem{};
      for (size_t K = 0; K < 32; ++K) {
        uint64_t Val = 0x100ULL + K * 17ULL;
        std::memcpy(Mem.data() + K * 8, &Val, sizeof(Val));
      }
      CodeMemPool Pool;
      int64_t Res =
          executeCompiled(Pool, Out, C.SrcOff, C.DstOff, C.N, C.Seed,
                          Mem.data(), static_cast<uint32_t>(Mem.size()));
      if (V == 0) {
        RefOutputs.emplace_back(Res, Mem);
      } else {
        EXPECT_EQ(Res, RefOutputs[CI].first)
            << Variants[V].Name << " case=" << CI;
        EXPECT_EQ(Mem, RefOutputs[CI].second)
            << Variants[V].Name << " mem mismatch case=" << CI;
      }
    }
    finishLitmus(Func);
  }

  // Determinism check: second peephole+greedy compile must emit identical
  // bytes.
  {
    CodeMemPool CodePool;
    CompileContext Ctx;
    Ctx.CodeMPool = &CodePool;
    MModule Mod(Ctx);
    MFunction Func(Ctx, 0);
    buildCountedLoopMemFunc(Ctx, Mod, Func);
    DirectMIRHarness::CompileOutput Out2;
    DirectMIRHarness::compileWithOptions(Ctx, Mod, Func, true, false, Out2);
    ASSERT_TRUE(Out2.VerifyCgOk) << Out2.VerifyErr;
    EXPECT_EQ(Out2.CodeBytes, FirstOptGreedyCode);
    finishLitmus(Func);
  }
}

namespace {

// Structure-aware nested-loop + never-taken branch + gas-metered loop kernel
// inspired by CLIR (arXiv:2606.26977) and CVE-2026-156171:
//   (i64 outer_n, i64 inner_n, i32 flag, i32 step_cost, i64 mem_ptr,
//    i32 mem_bytes) -> i64
// Memory layout at mem_ptr:
//   [0..7]:   remaining gas (uint64)
//   [8..15]:  accumulated state written after each completed inner iteration
//   [16..23]: sentinel written only inside the conditionally taken branch
// When GasLimitExceeded triggers, returns -0x77777777LL without modifying
// remaining gas or subsequent state.
MInstruction *buildNestedGasNeverTakenFunc(CompileContext &Ctx, MModule &Mod,
                                           MFunction &F, bool WithGasCheck) {
  MType *I32 = &CompileContext::I32Type;
  MType *I64 = &CompileContext::I64Type;
  MPointerType *VoidPtr = MPointerType::create(Ctx, Ctx.VoidType);

  MFunctionType *FT =
      MFunctionType::create(Ctx, *I64, {I64, I64, I32, I32, I64, I32});
  Mod.addFuncType(FT);
  F.setFunctionType(FT);

  auto cInt = [&](MBasicBlock &BB, MType *Ty, uint64_t V) -> MInstruction * {
    return F.createInstruction<ConstantInstruction>(
        false, BB, Ty, *MConstantInt::get(Ctx, *Ty, V));
  };
  auto dread = [&](MBasicBlock &BB, uint32_t VarIdx) -> MInstruction * {
    return F.createInstruction<DreadInstruction>(
        false, BB, F.getVariableType(VarIdx), VarIdx);
  };
  auto dassign = [&](MBasicBlock &BB, uint32_t VarIdx, MInstruction *Val) {
    F.createInstruction<DassignInstruction>(true, BB, &Ctx.VoidType, Val,
                                            VarIdx);
  };
  auto bin = [&](MBasicBlock &BB, Opcode Op, MType *Ty, MInstruction *L,
                 MInstruction *R) -> MInstruction * {
    return F.createInstruction<BinaryInstruction>(false, BB, Op, Ty, L, R);
  };
  auto conv = [&](MBasicBlock &BB, Opcode Op, MType *Ty,
                  MInstruction *Val) -> MInstruction * {
    return F.createInstruction<ConversionInstruction>(false, BB, Op, Ty, Val);
  };
  auto icmp = [&](MBasicBlock &BB, CmpInstruction::Predicate Pred,
                  MInstruction *L, MInstruction *R) -> MInstruction * {
    return F.createInstruction<CmpInstruction>(false, BB, Pred, I32, L, R);
  };

  Variable *VOi = F.createVariable(I64);
  Variable *VIi = F.createVariable(I64);
  Variable *VAcc = F.createVariable(I64);
  Variable *VPtr = F.createVariable(VoidPtr);

  MBasicBlock *EntryBB = F.createBasicBlock();
  MBasicBlock *OuterHdr = F.createBasicBlock();
  MBasicBlock *OuterGasBB = WithGasCheck ? F.createBasicBlock() : nullptr;
  MBasicBlock *InnerPre = F.createBasicBlock();
  MBasicBlock *InnerHdr = F.createBasicBlock();
  MBasicBlock *InnerBody = F.createBasicBlock();
  MBasicBlock *NeverTakenBB = F.createBasicBlock();
  MBasicBlock *InnerLatch = F.createBasicBlock();
  MBasicBlock *OuterLatch = F.createBasicBlock();
  MBasicBlock *ExitBB = F.createBasicBlock();
  MBasicBlock *GasExceedBB =
      WithGasCheck ? F.getOrCreateExceptionSetBB(ErrorCode::GasLimitExceeded)
                   : nullptr;

  F.appendBlock(EntryBB);
  F.appendBlock(OuterHdr);
  if (WithGasCheck) {
    F.appendBlock(OuterGasBB);
  }
  F.appendBlock(InnerPre);
  F.appendBlock(InnerHdr);
  F.appendBlock(InnerBody);
  F.appendBlock(NeverTakenBB);
  F.appendBlock(InnerLatch);
  F.appendBlock(OuterLatch);
  F.appendBlock(ExitBB);
  if (WithGasCheck) {
    F.appendBlock(GasExceedBB);
  }

  dassign(*EntryBB, VOi->getVarIdx(), cInt(*EntryBB, I64, 0));
  dassign(*EntryBB, VAcc->getVarIdx(), cInt(*EntryBB, I64, 0));
  dassign(*EntryBB, VPtr->getVarIdx(),
          conv(*EntryBB, OP_inttoptr, VoidPtr, dread(*EntryBB, 4)));
  F.createInstruction<BrInstruction>(true, *EntryBB, Ctx, OuterHdr);
  EntryBB->addSuccessor(OuterHdr);

  // OuterHdr: if (oi <u outer_n) goto (OuterGasBB or InnerPre) else ExitBB
  MInstruction *OuterCond =
      icmp(*OuterHdr, CmpInstruction::ICMP_ULT,
           dread(*OuterHdr, VOi->getVarIdx()), dread(*OuterHdr, 0));
  MBasicBlock *OuterNext = WithGasCheck ? OuterGasBB : InnerPre;
  F.createInstruction<BrIfInstruction>(true, *OuterHdr, Ctx, OuterCond,
                                       OuterNext, ExitBB);
  OuterHdr->addSuccessor(OuterNext);
  OuterHdr->addSuccessor(ExitBB);

  if (WithGasCheck) {
    MInstruction *GasLeft = F.createInstruction<LoadInstruction>(
        false, *OuterGasBB, I64, dread(*OuterGasBB, VPtr->getVarIdx()), 1,
        cInt(*OuterGasBB, I64, 0), 0);
    MInstruction *StepCost =
        conv(*OuterGasBB, OP_uext, I64, dread(*OuterGasBB, 3));
    MInstruction *Oog =
        icmp(*OuterGasBB, CmpInstruction::ICMP_ULT, GasLeft, StepCost);
    F.createInstruction<BrIfInstruction>(true, *OuterGasBB, Ctx, Oog,
                                         GasExceedBB);
    OuterGasBB->addSuccessor(GasExceedBB);
    MInstruction *NewGas = bin(*OuterGasBB, OP_sub, I64, GasLeft, StepCost);
    F.createInstruction<StoreInstruction>(true, *OuterGasBB, I64, NewGas,
                                          dread(*OuterGasBB, VPtr->getVarIdx()),
                                          1, cInt(*OuterGasBB, I64, 0), 0);
    F.createInstruction<BrInstruction>(true, *OuterGasBB, Ctx, InnerPre);
    OuterGasBB->addSuccessor(InnerPre);
  }

  // InnerPre: ii = 0
  dassign(*InnerPre, VIi->getVarIdx(), cInt(*InnerPre, I64, 0));
  F.createInstruction<BrInstruction>(true, *InnerPre, Ctx, InnerHdr);
  InnerPre->addSuccessor(InnerHdr);

  // InnerHdr: if (ii <u inner_n) goto InnerBody else OuterLatch
  MInstruction *InnerCond =
      icmp(*InnerHdr, CmpInstruction::ICMP_ULT,
           dread(*InnerHdr, VIi->getVarIdx()), dread(*InnerHdr, 1));
  F.createInstruction<BrIfInstruction>(true, *InnerHdr, Ctx, InnerCond,
                                       InnerBody, OuterLatch);
  InnerHdr->addSuccessor(InnerBody);
  InnerHdr->addSuccessor(OuterLatch);

  // InnerBody: invariant arithmetic + conditional branch to NeverTakenBB.
  // flag == 0: never taken; flag == 1: always taken; flag == 2: odd ii only.
  MInstruction *BaseTerm =
      bin(*InnerBody, OP_xor, I64, cInt(*InnerBody, I64, 0x2468ace13579bdf0ULL),
          dread(*InnerBody, 1));
  MInstruction *AccUpdate = bin(*InnerBody, OP_add, I64,
                                dread(*InnerBody, VAcc->getVarIdx()), BaseTerm);
  dassign(*InnerBody, VAcc->getVarIdx(), AccUpdate);
  MInstruction *TakeBranch =
      icmp(*InnerBody, CmpInstruction::ICMP_EQ,
           bin(*InnerBody, OP_and, I32, dread(*InnerBody, 2),
               cInt(*InnerBody, I32, 1)),
           cInt(*InnerBody, I32, 1));
  MInstruction *AltCond = icmp(*InnerBody, CmpInstruction::ICMP_EQ,
                               dread(*InnerBody, 2), cInt(*InnerBody, I32, 2));
  MInstruction *OddBit =
      conv(*InnerBody, OP_trunc, I32,
           bin(*InnerBody, OP_and, I64, dread(*InnerBody, VIi->getVarIdx()),
               cInt(*InnerBody, I64, 1)));
  MInstruction *BranchCond = F.createInstruction<SelectInstruction>(
      false, *InnerBody, I32, AltCond, OddBit, TakeBranch);
  F.createInstruction<BrIfInstruction>(true, *InnerBody, Ctx, BranchCond,
                                       NeverTakenBB, InnerLatch);
  InnerBody->addSuccessor(NeverTakenBB);
  InnerBody->addSuccessor(InnerLatch);

  // NeverTakenBB: loop-invariant wide constant + memory sentinel write.
  MInstruction *InvVal = bin(*NeverTakenBB, OP_add, I64,
                             cInt(*NeverTakenBB, I64, 0x123456789abcdef1ULL),
                             dread(*NeverTakenBB, 0));
  F.createInstruction<StoreInstruction>(true, *NeverTakenBB, I64, InvVal,
                                        dread(*NeverTakenBB, VPtr->getVarIdx()),
                                        1, cInt(*NeverTakenBB, I64, 16), 0);
  dassign(*NeverTakenBB, VAcc->getVarIdx(),
          bin(*NeverTakenBB, OP_xor, I64,
              dread(*NeverTakenBB, VAcc->getVarIdx()), InvVal));
  F.createInstruction<BrInstruction>(true, *NeverTakenBB, Ctx, InnerLatch);
  NeverTakenBB->addSuccessor(InnerLatch);

  // InnerLatch: persist acc to [8], ii += 1
  F.createInstruction<StoreInstruction>(
      true, *InnerLatch, I64, dread(*InnerLatch, VAcc->getVarIdx()),
      dread(*InnerLatch, VPtr->getVarIdx()), 1, cInt(*InnerLatch, I64, 8), 0);
  dassign(*InnerLatch, VIi->getVarIdx(),
          bin(*InnerLatch, OP_add, I64, dread(*InnerLatch, VIi->getVarIdx()),
              cInt(*InnerLatch, I64, 1)));
  F.createInstruction<BrInstruction>(true, *InnerLatch, Ctx, InnerHdr);
  InnerLatch->addSuccessor(InnerHdr);

  // OuterLatch: oi += 1
  dassign(*OuterLatch, VOi->getVarIdx(),
          bin(*OuterLatch, OP_add, I64, dread(*OuterLatch, VOi->getVarIdx()),
              cInt(*OuterLatch, I64, 1)));
  F.createInstruction<BrInstruction>(true, *OuterLatch, Ctx, OuterHdr);
  OuterLatch->addSuccessor(OuterHdr);

  F.createInstruction<ReturnInstruction>(true, *ExitBB, I64,
                                         dread(*ExitBB, VAcc->getVarIdx()));
  if (WithGasCheck) {
    F.createInstruction<ReturnInstruction>(
        true, *GasExceedBB, I64,
        cInt(*GasExceedBB, I64, static_cast<uint64_t>(-0x77777777LL)));
  }
  return AccUpdate;
}

} // namespace

TEST(MIROptDiff, ScalarLicmRespectsEnclosingGasCheck) {
  for (bool WithGas : {true, false}) {
    CompileContext Ctx;
    MModule Mod(Ctx);
    MFunction Func(Ctx, 0);
    auto *Update = buildNestedGasNeverTakenFunc(Ctx, Mod, Func, WithGas);

    // Output parity alone cannot detect speculative work on zero inner trips.
    // Only the unmetered loop should hoist the invariant inner XOR.
    MIRLoopOpt().runOnMFunction(Func);
    if (WithGas) {
      EXPECT_EQ(Update->getOperand<1>()->getOpcode(), OP_xor);
    } else {
      EXPECT_TRUE(llvm::isa<DreadInstruction>(Update->getOperand<1>()));
    }
    finishLitmus(Func);
  }
}

TEST(MIROptDiff, NestedLoopNeverTakenBranchAndGasMeteredLicmDiff) {
  struct Variant {
    bool Peephole;
    bool FastRA;
    const char *Name;
  };
  const Variant Variants[] = {
      {false, false, "unopt+greedy"},
      {false, true, "unopt+fast"},
      {true, false, "peephole+greedy"},
      {true, true, "peephole+fast"},
  };

  struct Case {
    int64_t OuterN;
    int64_t InnerN;
    int32_t Flag;
    int32_t StepCost;
    uint64_t InitGas;
  };
  const Case Cases[] = {
      {0, 4, 0, 17, 0},   // 0 outer trips at gas=0
      {3, 0, 0, 17, 51},  // 0 inner trips, exact outer gas boundary
      {3, 4, 0, 17, 0},   // gas=0 immediate trap before inner work
      {3, 4, 0, 17, 50},  // 1 gas short of 3rd outer iter
      {3, 4, 0, 17, 51},  // exact boundary, never-taken branch
      {3, 4, 1, 17, 100}, // branch taken every inner iter
      {3, 5, 2, 17, 100}, // branch taken on odd inner iters only
      {2, 3, 2, 1, 1},    // traps on 2nd outer iter with partial state in [8]
  };

  for (bool WithGas : {true, false}) {
    std::vector<std::pair<int64_t, std::array<uint8_t, 32>>> RefOutputs;
    std::vector<uint8_t> FirstOptGreedyCode;

    for (size_t V = 0; V < 4; ++V) {
      CodeMemPool CodePool;
      CompileContext Ctx;
      Ctx.CodeMPool = &CodePool;
      MModule Mod(Ctx);
      MFunction Func(Ctx, 0);
      buildNestedGasNeverTakenFunc(Ctx, Mod, Func, WithGas);

      DirectMIRHarness::CompileOutput Out;
      DirectMIRHarness::compileWithOptions(Ctx, Mod, Func, Variants[V].Peephole,
                                           Variants[V].FastRA, Out);
      ASSERT_TRUE(Out.VerifyMIRPreOk)
          << "withGas=" << WithGas << " " << Variants[V].Name << ": "
          << Out.VerifyErr;
      ASSERT_TRUE(Out.VerifyMIRPostOk)
          << "withGas=" << WithGas << " " << Variants[V].Name << ": "
          << Out.VerifyErr;
      ASSERT_TRUE(Out.VerifyCgOk) << "withGas=" << WithGas << " "
                                  << Variants[V].Name << ": " << Out.VerifyErr;
      ASSERT_FALSE(Out.CodeBytes.empty()) << Variants[V].Name;

      if (Variants[V].Peephole && !Variants[V].FastRA) {
        FirstOptGreedyCode = Out.CodeBytes;
      }

      for (size_t CI = 0; CI < sizeof(Cases) / sizeof(Cases[0]); ++CI) {
        const Case &C = Cases[CI];
        std::array<uint8_t, 32> Mem{};
        std::memcpy(Mem.data(), &C.InitGas, sizeof(C.InitGas));
        CodeMemPool Pool;
        int64_t Res =
            executeCompiled(Pool, Out, C.OuterN, C.InnerN, C.Flag, C.StepCost,
                            Mem.data(), static_cast<uint32_t>(Mem.size()));
        if (V == 0) {
          RefOutputs.emplace_back(Res, Mem);
        } else {
          EXPECT_EQ(Res, RefOutputs[CI].first)
              << "withGas=" << WithGas << " " << Variants[V].Name
              << " case=" << CI;
          EXPECT_EQ(Mem, RefOutputs[CI].second)
              << "withGas=" << WithGas << " " << Variants[V].Name
              << " mem mismatch case=" << CI;
        }
        if (WithGas && C.OuterN == 3 && C.InnerN == 4 && C.InitGas == 0) {
          EXPECT_EQ(Res, -0x77777777LL);
          uint64_t State = 0;
          uint64_t Sent = 0;
          std::memcpy(&State, Mem.data() + 8, sizeof(State));
          std::memcpy(&Sent, Mem.data() + 16, sizeof(Sent));
          EXPECT_EQ(State, 0ULL);
          EXPECT_EQ(Sent, 0ULL);
        }
      }
      finishLitmus(Func);
    }

    // Determinism check: repeated peephole+greedy compile matches
    // byte-for-byte.
    CodeMemPool CodePool;
    CompileContext Ctx;
    Ctx.CodeMPool = &CodePool;
    MModule Mod(Ctx);
    MFunction Func(Ctx, 0);
    buildNestedGasNeverTakenFunc(Ctx, Mod, Func, WithGas);
    DirectMIRHarness::CompileOutput Out2;
    DirectMIRHarness::compileWithOptions(Ctx, Mod, Func, true, false, Out2);
    ASSERT_TRUE(Out2.VerifyCgOk) << Out2.VerifyErr;
    EXPECT_EQ(Out2.CodeBytes, FirstOptGreedyCode);
    finishLitmus(Func);
  }
}

TEST(MIROptDiff, RotateMaskAndStoreForwardingCgVerifierDiff) {
  auto buildFunc = [](CompileContext &Ctx, MModule &Mod, MFunction &F) {
    MType *I32 = &CompileContext::I32Type;
    MType *I64 = &CompileContext::I64Type;
    MPointerType *I64Ptr = MPointerType::create(Ctx, *I64);
    MPointerType *I32Ptr = MPointerType::create(Ctx, *I32);
    F.setFunctionType(MFunctionType::create(Ctx, *I64, {I64, I64, I32}));
    MBasicBlock *BB0 = F.createBasicBlock();
    MBasicBlock *BB1 = F.createBasicBlock();
    F.appendBlock(BB0);
    F.appendBlock(BB1);
    BB0->addSuccessor(BB1);

    auto makeC64 = [&](MBasicBlock *BB, uint64_t V) {
      return F.createInstruction<ConstantInstruction>(
          false, *BB, I64, *MConstantInt::get(Ctx, *I64, V));
    };
    auto makeC32 = [&](MBasicBlock *BB, uint32_t V) {
      return F.createInstruction<ConstantInstruction>(
          false, *BB, I32, *MConstantInt::get(Ctx, *I32, V));
    };
    auto makeBase64 = [&](MBasicBlock *BB) {
      auto *P = F.createInstruction<DreadInstruction>(false, *BB, I64, 0);
      return F.createInstruction<ConversionInstruction>(false, *BB, OP_inttoptr,
                                                        I64Ptr, P);
    };
    auto makeBase32 = [&](MBasicBlock *BB) {
      auto *P = F.createInstruction<DreadInstruction>(false, *BB, I64, 0);
      return F.createInstruction<ConversionInstruction>(false, *BB, OP_inttoptr,
                                                        I32Ptr, P);
    };

    // Rotate 64-bit, associative mask, and select(cmp_ne(i32, 0)).
    auto *X1 = F.createInstruction<DreadInstruction>(false, *BB0, I64, 1);
    auto *X2 = F.createInstruction<DreadInstruction>(false, *BB0, I64, 1);
    auto *ShL = F.createInstruction<BinaryInstruction>(false, *BB0, OP_shl, I64,
                                                       X1, makeC64(BB0, 17));
    auto *ShR = F.createInstruction<BinaryInstruction>(
        false, *BB0, OP_ushr, I64, X2, makeC64(BB0, 47));
    auto *Rot = F.createInstruction<BinaryInstruction>(false, *BB0, OP_xor, I64,
                                                       ShL, ShR);
    auto *Flag = F.createInstruction<DreadInstruction>(false, *BB0, I32, 2);
    auto *Cmp = F.createInstruction<CmpInstruction>(
        false, *BB0, CmpInstruction::ICMP_NE, I32, Flag, makeC32(BB0, 0));
    auto *Sel = F.createInstruction<SelectInstruction>(
        false, *BB0, I64, Cmp, Rot, makeC64(BB0, 0xCAFEBABE12345678ULL));
    auto *M1 = F.createInstruction<BinaryInstruction>(
        false, *BB0, OP_and, I64, Sel, makeC64(BB0, 0xFFFFFFFF00FFFFULL));
    auto *M2 = F.createInstruction<BinaryInstruction>(
        false, *BB0, OP_and, I64, M1, makeC64(BB0, 0xFFFFFFFFFFULL));

    // Store compound expr at offset 0 (const index), disjoint store at 8.
    F.createInstruction<StoreInstruction>(
        true, *BB0, &Ctx.VoidType, M2, makeBase64(BB0), 1, makeC32(BB0, 0), 0);
    F.createInstruction<StoreInstruction>(true, *BB0, &Ctx.VoidType,
                                          makeC64(BB0, 0x55AAULL),
                                          makeBase64(BB0), 1, nullptr, 8);
    F.createInstruction<BrInstruction>(true, *BB0, Ctx, BB1);

    // Single-pred forwarding of offset 0 & 8, then overlapping 32-bit store.
    auto *L0 = F.createInstruction<LoadInstruction>(
        false, *BB1, I64, I64, makeBase64(BB1), 1, nullptr, 0, false);
    auto *L8 = F.createInstruction<LoadInstruction>(
        false, *BB1, I64, I64, makeBase64(BB1), 1, nullptr, 8, false);
    auto *Acc = F.createInstruction<BinaryInstruction>(false, *BB1, OP_add, I64,
                                                       L0, L8);
    F.createInstruction<StoreInstruction>(true, *BB1, &Ctx.VoidType,
                                          makeC32(BB1, 0x11223344u),
                                          makeBase32(BB1), 1, nullptr, 4);
    auto *L0After = F.createInstruction<LoadInstruction>(
        false, *BB1, I64, I64, makeBase64(BB1), 1, nullptr, 0, false);
    auto *Out = F.createInstruction<BinaryInstruction>(false, *BB1, OP_xor, I64,
                                                       Acc, L0After);
    F.createInstruction<ReturnInstruction>(true, *BB1, I64, Out);
  };

  struct Variant {
    const char *Name;
    bool Peephole;
    bool FastRA;
  };
  const Variant Variants[] = {
      {"unopt-fast", false, true},
      {"opt-fast", true, true},
      {"unopt-greedy", false, false},
      {"opt-greedy", true, false},
  };

  using FnTy = int64_t (*)(void *, int64_t, int32_t);
  struct Case {
    int64_t X;
    int32_t Flag;
  };
  const Case Cases[] = {
      {int64_t(0x0123456789ABCDEFULL), 1},
      {int64_t(0x0123456789ABCDEFULL), 0},
      {int64_t(-1), 1},
      {0, 1},
  };

  std::vector<std::pair<int64_t, std::array<uint8_t, 16>>> Ref;
  std::vector<uint8_t> FirstOptGreedy;

  for (size_t V = 0; V < 4; ++V) {
    CodeMemPool CodePool;
    CompileContext Ctx;
    Ctx.CodeMPool = &CodePool;
    MModule Mod(Ctx);
    MFunction Func(Ctx, 0);
    buildFunc(Ctx, Mod, Func);
    DirectMIRHarness::CompileOutput Out;
    DirectMIRHarness::compileWithOptions(Ctx, Mod, Func, Variants[V].Peephole,
                                         Variants[V].FastRA, Out);
    ASSERT_TRUE(Out.VerifyMIRPreOk)
        << Variants[V].Name << ": " << Out.VerifyErr;
    ASSERT_TRUE(Out.VerifyMIRPostOk)
        << Variants[V].Name << ": " << Out.VerifyErr;
    ASSERT_TRUE(Out.VerifyCgOk) << Variants[V].Name << ": " << Out.VerifyErr;
    ASSERT_FALSE(Out.CodeBytes.empty()) << Variants[V].Name;
    if (Variants[V].Peephole && !Variants[V].FastRA) {
      FirstOptGreedy = Out.CodeBytes;
    }

    for (size_t CI = 0; CI < 4; ++CI) {
      std::array<uint8_t, 16> Mem{};
      CodeMemPool Pool;
      const size_t AllocSz = alignMProtectSize(Out.CodeBytes.size());
      void *ExecMem = Pool.allocate(AllocSz, CodeMemPool::PageSize);
      std::memcpy(ExecMem, Out.CodeBytes.data(), Out.CodeBytes.size());
      platform::mprotect(ExecMem, AllocSz, PROT_READ | PROT_EXEC);
      auto Fn = reinterpret_cast<FnTy>(ExecMem);
      const int64_t Res = Fn(Mem.data(), Cases[CI].X, Cases[CI].Flag);
      if (V == 0) {
        Ref.emplace_back(Res, Mem);
      } else {
        EXPECT_EQ(Res, Ref[CI].first) << Variants[V].Name << " case=" << CI;
        EXPECT_EQ(Mem, Ref[CI].second) << Variants[V].Name << " case=" << CI;
      }
    }
    finishLitmus(Func);
  }

  CodeMemPool CodePool;
  CompileContext Ctx;
  Ctx.CodeMPool = &CodePool;
  MModule Mod(Ctx);
  MFunction Func(Ctx, 0);
  buildFunc(Ctx, Mod, Func);
  DirectMIRHarness::CompileOutput Out2;
  DirectMIRHarness::compileWithOptions(Ctx, Mod, Func, true, false, Out2);
  ASSERT_TRUE(Out2.VerifyCgOk) << Out2.VerifyErr;
  EXPECT_EQ(Out2.CodeBytes, FirstOptGreedy);
  finishLitmus(Func);
}
