// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
#include "compiler/wasm_frontend/wasm_mir_compiler.h"
#include "action/bytecode_visitor.h"
#include "compiler/mir/module.h"
#include "compiler/mir/pass/dead_basicblock_elim.h"
#include "compiler/mir/pass/dwasm_gas_batch.h"
#include "compiler/mir/pointer.h"
#include "compiler/wasm_frontend/wasm_inliner.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Support/Casting.h"
#include "llvm/Support/DivisionByConstantInfo.h"
#include "llvm/Support/MathExtras.h"
#include <functional>

namespace COMPILER {

WasmFrontendContext::WasmFrontendContext(runtime::Module &WasmMod)
    : UseSoftMemCheck(WasmMod.checkUseSoftLinearMemoryCheck()),
      WasmMod(WasmMod) {}

WasmFrontendContext::WasmFrontendContext(const WasmFrontendContext &OtherCtx)
    : CompileContext(OtherCtx),
      UseSoftMemCheck(OtherCtx.WasmMod.checkUseSoftLinearMemoryCheck()),
      WasmMod(OtherCtx.WasmMod) {}

MType *WasmFrontendContext::getMIRTypeFromWASMType(WASMType Type) {
  switch (Type) {
  case WASMType::I8:
    return &I8Type;
  case WASMType::I16:
    return &I16Type;
  case WASMType::I32:
    return &I32Type;
  case WASMType::I64:
    return &I64Type;
  case WASMType::F32:
    return &F32Type;
  case WASMType::F64:
    return &F64Type;
  case WASMType::VOID:
    return &VoidType;
  default:
    throw getErrorWithPhase(ErrorCode::UnexpectedType, ErrorPhase::Compilation,
                            ErrorSubphase::MIREmission);
  }
}

WASMType WasmFrontendContext::getWASMTypeFromMIRType(MType *Type) {
  switch (Type->getKind()) {
  case MType::Kind::I8:
    return WASMType::I8;
  case MType::Kind::I16:
    return WASMType::I16;
  case MType::Kind::I32:
    return WASMType::I32;
  case MType::Kind::I64:
    return WASMType::I64;
  case MType::Kind::F32:
    return WASMType::F32;
  case MType::Kind::F64:
    return WASMType::F64;
  case MType::Kind::VOID:
    return WASMType::VOID;
  default:
    throw getErrorWithPhase(ErrorCode::UnexpectedType, ErrorPhase::Compilation,
                            ErrorSubphase::MIREmission);
  }
}

void buildAllMIRFuncTypes(WasmFrontendContext &Context, MModule &MMod,
                          const runtime::Module &WasmMod) {
  uint32_t NumImportFunctions = WasmMod.getNumImportFunctions();
  uint32_t NumInternalFunctions = WasmMod.getNumInternalFunctions();

  for (uint32_t I = 0; I < NumInternalFunctions; ++I) {
    TypeEntry *FuncType = WasmMod.getFunctionType(I + NumImportFunctions);
    CompileVector<MType *> MParamTypes(Context.ThreadMemPool);
    MParamTypes.reserve(FuncType->NumParams + 1);
    MParamTypes.push_back(MPointerType::create(Context, Context.VoidType));
    const WASMType *ParamTypes = FuncType->getParamTypes();
    for (uint32_t J = 0; J < FuncType->NumParams; ++J) {
#ifdef ZEN_ENABLE_WASM_SIMD
      if (ParamTypes[J] == WASMType::V128) {
        MParamTypes.push_back(&Context.I64Type);
        MParamTypes.push_back(&Context.I64Type);
        continue;
      }
#endif
      MParamTypes.push_back(Context.getMIRTypeFromWASMType(ParamTypes[J]));
    }
    MType *MRetType =
        Context.getMIRTypeFromWASMType(FuncType->getNativeReturnType());
    MMod.addFuncType(MFunctionType::create(Context, *MRetType, MParamTypes));
  }
}

FunctionMirBuilder::FunctionMirBuilder(CompilerContext &Context,
                                       MFunction &MFunc,
                                       bool CollectInitialRAHints)
    : CollectInitialRAHints(CollectInitialRAHints), IsOSR(Context.isOSR()),
      TargetOSRLoopOrdinal(Context.OSRLoopOrdinal), Ctx(Context),
      ControlStack(Context.MemPool), CurFunc(&MFunc) {}

bool FunctionMirBuilder::compile([[maybe_unused]] CompilerContext *Context) {
  zen::action::WASMByteCodeVisitor<FunctionMirBuilder> Visitor(*this, &Ctx);
  const bool Ok = Visitor.compile();
  if (!Ok) {
    return false;
  }
  if (IsOSR) {
    if (!FoundTargetOSRLoop) {
      return false;
    }
    DeadMBasicBlockElim MBBDCE;
    MBBDCE.runOnMFunction(*CurFunc);
  }
  if (ZEN_UNLIKELY(Ctx.getWasmMod().getGasFuncIdx() != -1u &&
                   Ctx.NumWasmLoops > 0 && Ctx.LoopTick == nullptr)) {
    const auto &Layout = Ctx.getWasmMod().getLayout();
    DwasmGasBatch::Config BatchCfg;
    BatchCfg.GasOffset = Layout.GasOffset;
    BatchCfg.GlobalVarBaseOffset = Layout.GlobalVarBaseOffset;
    BatchCfg.GlobalVarSize = Layout.GlobalVarSize;
    BatchCfg.MemorySizeOffset = Layout.MemorySizeOffset;
    BatchCfg.MemoryPagesOffset = Layout.MemoryPagesOffset;
    BatchCfg.NumWasmVars = Ctx.getWasmFuncType().NumParams +
                           Ctx.getWasmFuncCode().NumLocals + (IsOSR ? 1u : 0u);
    BatchCfg.MemoryBaseIdx = MemoryBaseIdx;
    BatchCfg.MemorySizeIdx = MemorySizeIdx;
    DwasmGasBatch Batcher(BatchCfg);
    NumBatchedGasLoops = Batcher.runOnMFunction(*CurFunc);
  }
  if (NumInlinedCalls > 0) {
    ZEN_LOG_DEBUG("inlined %u calls (%u bytes) in wasm func %u",
                  NumInlinedCalls, InlinedBytes, Ctx.getCurFuncIdx());
  }
  return Ok;
}

bool FunctionMirBuilder::hasIntegerLoopCarriedLocals() const {
  // Wasm parameters and locals occupy consecutive MIR variables after the
  // hidden instance parameter (and LiveLocals* in OSR mode).
  const uint32_t FirstWasmVar = wasmLocalVarOffset();
  const uint32_t NumWasmVars =
      Ctx.getWasmFuncType().NumParams + Ctx.getWasmFuncCode().NumLocals;
  if (Ctx.NumWasmLoops != 1 || Ctx.NumGuestCalls || NumWasmVars < 4 ||
      NumWasmVars >= 64 || CurFunc->getNumBasicBlocks() > 16) {
    return false;
  }

  for (const MBasicBlock *BB : *CurFunc) {
    auto Succs = BB->successors();
    if (std::distance(Succs.begin(), Succs.end()) != 2 ||
        llvm::find(Succs, BB) == Succs.end()) {
      continue;
    }

    uint64_t Assigned = 0;
    uint64_t ReadOnEntry = 0;
    unsigned NodesLeft = 128;
    auto Scan = [&](auto &&Self, const MInstruction *Inst) -> bool {
      if (!Inst || !NodesLeft || !Inst->getType()->isInteger())
        return false;
      --NodesLeft;
      switch (Inst->getKind()) {
      case MInstruction::DREAD: {
        const auto Idx = llvm::cast<DreadInstruction>(Inst)->getVarIdx();
        if (Idx >= FirstWasmVar && Idx < FirstWasmVar + NumWasmVars) {
          const uint32_t Bit = Idx - FirstWasmVar;
          ReadOnEntry |= (uint64_t(1) << Bit) & ~Assigned;
        }
        return true;
      }
      case MInstruction::CONSTANT:
        return true;
      case MInstruction::UNARY:
      case MInstruction::BINARY:
      case MInstruction::CMP:
      case MInstruction::CONVERSION:
        for (OperandNum I = 0; I < Inst->getNumOperands(); ++I) {
          if (!Self(Self, Inst->getOperand(I)))
            return false;
        }
        return true;
      default:
        return false;
      }
    };
    for (const MInstruction *Stmt : *BB) {
      if (Stmt->getKind() != MInstruction::DASSIGN &&
          Stmt->getKind() != MInstruction::BR_IF)
        return false;
      if (!Scan(Scan, Stmt->getOperand<0>()))
        return false;
      // Process a self-update's input before publishing its new value.
      if (const auto *Write = llvm::dyn_cast<DassignInstruction>(Stmt)) {
        const auto Idx = Write->getVarIdx();
        if (Idx >= FirstWasmVar && Idx < FirstWasmVar + NumWasmVars)
          Assigned |= uint64_t(1) << (Idx - FirstWasmVar);
      }
    }
    return llvm::countPopulation(ReadOnEntry & Assigned) >= 4;
  }
  return false;
}

void FunctionMirBuilder::initFunction(
    [[maybe_unused]] CompilerContext *Context) {
  const runtime::TypeEntry &Type = Ctx.getWasmFuncType();
  const runtime::CodeEntry &Code = Ctx.getWasmFuncCode();

  // Create and enter the entry basic block
  MBasicBlock *EntryBB = createBasicBlock();
  setInsertBlock(EntryBB);

  if (IsOSR) {
    OSREntryBB = EntryBB;
    const uint32_t NumWasmVars = Type.NumParams + Code.NumLocals;
    for (uint32_t I = 0; I < NumWasmVars; ++I) {
      const WASMType WTy =
          (I < Type.NumParams)
              ? Type.getParamTypes()[I]
              : static_cast<WASMType>(Code.LocalTypes[I - Type.NumParams]);
      MType *MTy = Ctx.getMIRTypeFromWASMType(WTy);
      Variable *Var = CurFunc->createVariable(MTy);
      ZEN_ASSERT(Var->getVarIdx() == I + wasmLocalVarOffset());
      (void)Var;
    }

    MBasicBlock *ReturnBB = createBasicBlock();
    enterBlock(CtrlBlockKind::FUNC_ENTRY, &Type, {}, 0, ReturnBB);

    loadWASMInstanceAttr();

    for (uint32_t I = 0; I < NumWasmVars; ++I) {
      const WASMType WTy =
          (I < Type.NumParams)
              ? Type.getParamTypes()[I]
              : static_cast<WASMType>(Code.LocalTypes[I - Type.NumParams]);
      MType *MTy = Ctx.getMIRTypeFromWASMType(WTy);
      MPointerType *PtrTy = MPointerType::create(Ctx, *MTy);
      MInstruction *Ptr = createInstruction<DreadInstruction>(false, PtrTy, 1);
      MInstruction *Val = createInstruction<LoadInstruction>(
          false, MTy, Ptr, 1, nullptr, static_cast<int32_t>(I * 8));
      createInstruction<DassignInstruction>(true, &Ctx.VoidType, Val,
                                            I + wasmLocalVarOffset());
    }

    MBasicBlock *ColdPrefixBB = createBasicBlock();
    setInsertBlock(ColdPrefixBB);
    return;
  }

#ifdef ZEN_ENABLE_WASM_SIMD
  if (Ctx.getWasmMod().getFeatures().SIMD) {
    uint32_t Index = wasmLocalVarOffset();
    for (uint32_t I = 0; I < Type.NumParams + Code.NumLocals; ++I) {
      LocalIndices.push_back(Index);
      auto Ty =
          I < Type.NumParams
              ? Type.getParamTypes()[I]
              : static_cast<WASMType>(Code.LocalTypes[I - Type.NumParams]);
      Index += Ty == WASMType::V128 ? 2 : 1;
    }
    LocalIndices.push_back(Index);
  }
#endif
  for (uint32_t I = 0; I < Code.NumLocals; ++I) {
    WASMType Type = (WASMType)Code.LocalTypes[I];
#ifdef ZEN_ENABLE_WASM_SIMD
    if (Type == WASMType::V128) {
      Operand Local = createTempStackOperand(Type);
      for (unsigned J = 0; J < 2; ++J)
        writeWord(Local, J, createIntConstInstruction(&Ctx.I64Type, 0));
      continue;
    }
#endif
    MType *MTy = Ctx.getMIRTypeFromWASMType(Type);

    Variable *Var = CurFunc->createVariable(MTy);

    MConstant *Constant = nullptr;
    if (Type == WASMType::I32 || Type == WASMType::I64) {
      Constant = MConstantInt::get(Ctx, *MTy, 0);
    } else if (Type == WASMType::F32) {
      Constant = MConstantFloat::get(Ctx, *MTy, float(0));
    } else if (Type == WASMType::F64) {
      Constant = MConstantFloat::get(Ctx, *MTy, double(0));
    } else {
      throw getErrorWithPhase(ErrorCode::UnexpectedType,
                              ErrorPhase::Compilation,
                              ErrorSubphase::MIREmission);
    }

    MInstruction *ConstInst =
        createInstruction<ConstantInstruction>(false, MTy, *Constant);
    createInstruction<DassignInstruction>(true, &Ctx.VoidType, ConstInst,
                                          Var->getVarIdx());
  }

  MBasicBlock *ReturnBB = createBasicBlock();
  enterBlock(CtrlBlockKind::FUNC_ENTRY, &Type, {}, 0, ReturnBB);

  loadWASMInstanceAttr();
}

void FunctionMirBuilder::loadWASMInstanceAttr() {
  InstanceAddr = createInstruction<ConversionInstruction>(
      false, OP_ptrtoint, &Ctx.I64Type,
      createInstruction<DreadInstruction>(false, createVoidPtrType(), 0));

  ExceptionReturnBB = CurFunc->createExceptionReturnBB();

  const auto &Layout = Ctx.getWasmMod().getLayout();

#ifdef ZEN_ENABLE_DWASM
  MBasicBlock *CallStackExhaustedBB =
      getOrCreateExceptionSetBB(ErrorCode::CallStackExhausted);
  MInstruction *StackCost =
      getInstanceElement(&Ctx.I32Type, Layout.StackCostOffset);
  MInstruction *NewStackCost = StackCost;
  if (!IsOSR) {
    MInstruction *CurFuncStackCost = createIntConstInstruction(
        &Ctx.I32Type, Ctx.getWasmFuncCode().JITStackCost);
    NewStackCost = createInstruction<BinaryInstruction>(
        false, OP_add, &Ctx.I32Type, StackCost, CurFuncStackCost);
    NewStackCost = makeReusableValue(NewStackCost, &Ctx.I32Type);
    setInstanceElement(&Ctx.I32Type, NewStackCost, Layout.StackCostOffset);
  }

  MInstruction *StackCostLimit =
      createIntConstInstruction(&Ctx.I32Type, common::PresetReservedStackSize);
  MInstruction *IsExhausted = createInstruction<CmpInstruction>(
      false, CmpInstruction::ICMP_UGT, &Ctx.I8Type, NewStackCost,
      StackCostLimit);
  createInstruction<BrIfInstruction>(true, Ctx, IsExhausted,
                                     CallStackExhaustedBB);
  addUniqueSuccessor(CallStackExhaustedBB);
#elif defined(ZEN_ENABLE_STACK_CHECK_CPU)
  // visit sp-StackGuardSize to check stack overflow before has not stack to
  // call sig handler StackGuardSize is guard space for sig handler
  createInstruction<WasmVisitStackGuardInstruction>(true, Ctx);
#else
  MBasicBlock *CallStackExhaustedBB =
      getOrCreateExceptionSetBB(ErrorCode::CallStackExhausted);
  MInstruction *StackBoundary =
      getInstanceElement(&Ctx.I64Type, Layout.StackBoundaryOffset);
  createInstruction<WasmCheckStackBoundaryInstruction>(true, Ctx,
                                                       StackBoundary);
  addUniqueSuccessor(CallStackExhaustedBB);
#endif

  using StatsFlags = Module::StatsFlags;
  const uint32_t Stats = Ctx.getWasmFuncCode().Stats;
  if (Stats == StatsFlags::SF_none) {
    return;
  }

  // Load the memories address and memory base ptr if needed
  if (Stats & StatsFlags::SF_memory) {
    /**
     *  $_memory_base_idx = load (
     *    base = instance,
     *    offset = MemoryBaseOffset
     *  )
     */
    Variable *MemoryBaseVar = CurFunc->createVariable(&Ctx.I64Type);
    MemoryBaseIdx = MemoryBaseVar->getVarIdx();
    MInstruction *MemoryBase = getMemoryBase();
    createInstruction<DassignInstruction>(true, &Ctx.VoidType, MemoryBase,
                                          MemoryBaseIdx);

    /**
     *  $_memory_size_idx = load (
     *    base = instance,
     *    offset = MemorySizeOffset
     *  )
     */
    if (Ctx.UseSoftMemCheck) {
      Variable *MemorySizeVar = CurFunc->createVariable(&Ctx.I32Type);
      MemorySizeIdx = MemorySizeVar->getVarIdx();
      MInstruction *MemorySize = getMemorySize();
      createInstruction<DassignInstruction>(true, &Ctx.VoidType, MemorySize,
                                            MemorySizeIdx);
    }
  }
}

void FunctionMirBuilder::finalizeFunctionBase() {
  const auto &ExceptionSetBBs = CurFunc->getExceptionSetBBs();

  VariableIdx ExceptionIDIdx =
      CurFunc->createVariable(&Ctx.I32Type)->getVarIdx();
  // when use cpu-trap to process wasm error, _exception_handling_bb means to
  // exit wasm function to wasm caller when use soft check to process wasm
  // error, _exception_handling_bb means to exit to parent wasm function
  MBasicBlock *ExceptionHandlingBB = CurFunc->createExceptionHandlingBB();

  auto GenExceptionSetBBs = [&]() {
    for (const auto [ErrCode, ExceptionSetBB] : ExceptionSetBBs) {
      setInsertBlock(ExceptionSetBB);
      createInstruction<DassignInstruction>(
          true, &Ctx.VoidType,
          createIntConstInstruction(&Ctx.I32Type,
                                    common::to_underlying(ErrCode)),
          ExceptionIDIdx);
      createInstruction<BrInstruction>(true, Ctx, ExceptionHandlingBB);
      addSuccessor(ExceptionHandlingBB);
    }
  };

  auto HandleException = [&](uintptr_t ExceptionHandlerAddr) {
    MInstruction *HandlerAddr =
        createIntConstInstruction(&Ctx.I64Type, ExceptionHandlerAddr);

    CompileVector<MInstruction *> SetExceptionArgs{
        {
            InstanceAddr,
            createInstruction<DreadInstruction>(false, &Ctx.I32Type,
                                                ExceptionIDIdx),
        },
        Ctx.MemPool,
    };
    createInstruction<ICallInstruction>(true, &Ctx.VoidType, HandlerAddr,
                                        SetExceptionArgs);

    createInstruction<BrInstruction>(true, Ctx, ExceptionReturnBB);
    addSuccessor(ExceptionReturnBB);
  };

  auto ReturnZero = [&]() {
    Operand Ret;
    WASMType WType = Ctx.getWasmFuncType().getNativeReturnType();
    switch (WType) {
    case WASMType::I32:
      Ret = handleConst<WASMType::I32>(0);
      break;
    case WASMType::I64:
      Ret = handleConst<WASMType::I64>(0);
      break;
    case WASMType::F32:
      Ret = handleConst<WASMType::F32>(0);
      break;
    case WASMType::F64:
      Ret = handleConst<WASMType::F64>(0);
      break;
    case WASMType::VOID:
      break;
    default:
      ZEN_ABORT();
    }
    handleReturn(Ret);
  };

#if defined(ZEN_ENABLE_CPU_EXCEPTION) && !defined(ZEN_ENABLE_DWASM)
  // When check call exception after call_indirect or call hostapi, just
  // throw, no need set args again
  auto ThrowException = [&] {
    MInstruction *ThrowExceptionAddr = createIntConstInstruction(
        &Ctx.I64Type, uintptr_t(Instance::throwInstanceExceptionOnJIT));

    CompileVector<MInstruction *> ThrowExceptionArgs{
        {InstanceAddr},
        Ctx.MemPool,
    };
    createInstruction<ICallInstruction>(true, &Ctx.VoidType, ThrowExceptionAddr,
                                        ThrowExceptionArgs);
  };
  // Has exceptions that cannot be checked by cpu-hardware
  // No need to worry about underflow
  bool HasPureSoftException =
      ExceptionSetBBs.size() -
          ExceptionSetBBs.count(ErrorCode::IntegerDivByZero) -
          (Ctx.UseSoftMemCheck
               ? 0
               : ExceptionSetBBs.count(ErrorCode::OutOfBoundsMemory)) >
      0;

  if (HasPureSoftException) {
    GenExceptionSetBBs();
    setInsertBlock(ExceptionHandlingBB);
    HandleException(uintptr_t(Instance::setInstanceExceptionOnJIT));
    setInsertBlock(ExceptionReturnBB);
    ThrowException();
    ReturnZero();
  } else if (UseExceptionReturnAfterCall) {
    setInsertBlock(ExceptionReturnBB);
    ThrowException();
    ReturnZero();
    CurFunc->deleteMBasicBlock(ExceptionHandlingBB);
  } else {
    CurFunc->deleteMBasicBlock(ExceptionHandlingBB);
    CurFunc->deleteMBasicBlock(ExceptionReturnBB);
  }
#else
  GenExceptionSetBBs();
  setInsertBlock(ExceptionHandlingBB);
  HandleException(uintptr_t(Instance::triggerInstanceExceptionOnJIT));
  setInsertBlock(ExceptionReturnBB);
#if defined(ZEN_USE_LLVM_IR) && defined(ZEN_ENABLE_DUMP_CALL_STACK)
  // Lazy stubs tail-call separately linked bodies. Record guest frames
  // leaf-first instead of walking platform-specific native frame records.
  auto *Append = createIntConstInstruction(
      &Ctx.I64Type, uintptr_t(Instance::appendWasmFrame));
  uint32_t Index =
      Ctx.getWasmMod().getNumImportFunctions() + Ctx.getCurFuncIdx();
  CompileVector<MInstruction *> Args{
      {InstanceAddr, createIntConstInstruction(&Ctx.I32Type, Index)},
      Ctx.MemPool};
  createInstruction<ICallInstruction>(true, &Ctx.VoidType, Append, Args);
#endif
  ReturnZero();
#endif
}

// ==================== Block and Operand Methods ====================

const FunctionMirBuilder::BlockInfo &
FunctionMirBuilder::getBlockInfo(uint32_t Level) {
  ZEN_ASSERT(Level < ControlStack.size());
  return ControlStack[ControlStack.size() - Level - 1];
}

FunctionMirBuilder::BlockInfo &FunctionMirBuilder::getCurrentBlockInfo() {
  ZEN_ASSERT(!ControlStack.empty());
  return ControlStack.back();
}

void FunctionMirBuilder::makeAssignment(WASMType Type, const Operand &LHS,
                                        const Operand &RHS) {
  ZEN_ASSERT(Type == LHS.getType());
  ZEN_ASSERT(Type == RHS.getType());
#ifdef ZEN_ENABLE_WASM_SIMD
  if (Type == WASMType::V128) {
    for (unsigned I = 0; I < 2; ++I)
      writeWord(LHS, I, readWord(RHS, I));
    return;
  }
#endif
  Variable *Var = LHS.getVar();
  ZEN_ASSERT(Var);
  MInstruction *Val = extractOperand(RHS);
  createInstruction<DassignInstruction>(true, &(Ctx.VoidType), Val,
                                        Var->getVarIdx());
}

MInstruction *FunctionMirBuilder::extractOperand(const Operand &Opnd) {
  if (Opnd.isEmpty()) {
    return nullptr;
  }
  if (Opnd.getInstr()) {
    return Opnd.getInstr();
  }
  Variable *Var = Opnd.getVar();
  ZEN_ASSERT(Var);
  MInstruction *Result = createInstruction<DreadInstruction>(
      false, Var->getType(), Var->getVarIdx());
  return Result;
}

// ==================== Control Instruction Handlers ====================

void FunctionMirBuilder::handleUnreachable() {
  /**
   * br @unreachable
   */
  MBasicBlock *UnreachableBB =
      getOrCreateExceptionSetBB(ErrorCode::Unreachable);
  createInstruction<BrInstruction>(true, Ctx, UnreachableBB);
  addUniqueSuccessor(UnreachableBB);
}

void FunctionMirBuilder::enterBlock(CtrlBlockKind Kind, const TypeEntry *Type,
                                    const std::vector<Operand> &EntryParams,
                                    uint32_t StackSize, MBasicBlock *JumpBlock,
                                    MBasicBlock *NextBlock,
                                    BrIfInstruction *BranchInst) {
  llvm::SmallVector<Operand, 2> ParamVars;
  llvm::SmallVector<Operand, 2> ResultVars;
  const uint32_t NumParams =
      Kind == CtrlBlockKind::FUNC_ENTRY ? 0 : Type->NumParams;
  const WASMType *ParamTypes = Type->getParamTypes();
  ParamVars.reserve(NumParams);
  for (uint32_t I = 0; I < NumParams; ++I) {
    ParamVars.push_back(createTempStackOperand(ParamTypes[I]));
  }
  const uint32_t NumReturns = Type->NumReturns;
  const WASMType *ReturnTypes = Type->getReturnTypes();
  ResultVars.reserve(NumReturns);
  for (uint32_t I = 0; I < NumReturns; ++I) {
    ResultVars.push_back(createTempStackOperand(ReturnTypes[I]));
  }
  assignOperands(ParamVars, EntryParams, /*NeedsStaging=*/false);
  if (CollectInitialRAHints && Kind == CtrlBlockKind::LOOP)
    ++LoopDepth;
  ControlStack.emplace_back(Kind, std::move(ParamVars), std::move(ResultVars),
                            StackSize, JumpBlock, NextBlock, BranchInst);
}

void FunctionMirBuilder::assignOperands(
    const llvm::SmallVectorImpl<Operand> &Dsts,
    const llvm::SmallVectorImpl<Operand> &Srcs, bool NeedsStaging) {
  const size_t Count = Dsts.size();
  ZEN_ASSERT(Srcs.size() == Count);
  if (Count == 0) {
    return;
  }
  if (Count == 1 || !NeedsStaging) {
    for (size_t I = 0; I < Count; ++I) {
      makeAssignment(Dsts[I].getType(), Dsts[I], Srcs[I]);
    }
    return;
  }
  // Stage parallel copies through fresh MIR vars so loop-param swaps cannot
  // clobber live inputs (modeled after Wasmtime `cranelift-wasm` block params).
  llvm::SmallVector<Operand, 4> Staging;
  Staging.reserve(Count);
  for (size_t I = 0; I < Count; ++I) {
    Operand Tmp = createTempStackOperand(Dsts[I].getType());
    makeAssignment(Dsts[I].getType(), Tmp, Srcs[I]);
    Staging.push_back(Tmp);
  }
  for (size_t I = 0; I < Count; ++I) {
    makeAssignment(Dsts[I].getType(), Dsts[I], Staging[I]);
  }
}

void FunctionMirBuilder::assignOperands(
    const llvm::SmallVectorImpl<Operand> &Dsts,
    const std::vector<Operand> &Srcs, bool NeedsStaging) {
  llvm::SmallVector<Operand, 4> SrcVec(Srcs.begin(), Srcs.end());
  assignOperands(Dsts, SrcVec, NeedsStaging);
}

void FunctionMirBuilder::pushParamReads(
    const llvm::SmallVectorImpl<Operand> &ParamVars,
    std::vector<Operand> &OutPushedParams) {
  OutPushedParams.reserve(ParamVars.size());
  for (const Operand &Param : ParamVars) {
#ifdef ZEN_ENABLE_WASM_SIMD
    if (Param.getType() == WASMType::V128) {
      auto Snapshot = createTempStackOperand(Param.getType());
      makeAssignment(Param.getType(), Snapshot, Param);
      OutPushedParams.push_back(Snapshot);
      continue;
    }
#endif
    MType *MTy = Param.getVar()->getType();
    MInstruction *Val = extractOperand(Param);
    MInstruction *SafeVal = protectUnsafeValue(Val, MTy);
    OutPushedParams.emplace_back(SafeVal, Param.getType());
  }
}

void FunctionMirBuilder::assignBlockResults(const BlockInfo &Info,
                                            const std::vector<Operand> &Vals,
                                            bool /*ReleaseSources*/) {
  assignOperands(Info.getResults(), Vals, /*NeedsStaging=*/true);
}

void FunctionMirBuilder::assignBranchValues(const BlockInfo &Info,
                                            bool JumpBack,
                                            const std::vector<Operand> &Vals) {
  assignOperands(JumpBack ? Info.getParams() : Info.getResults(), Vals,
                 /*NeedsStaging=*/true);
}

void FunctionMirBuilder::handleBlock(WASMType Type, uint32_t StackSize) {
  MBasicBlock *EndBlock = createBasicBlock();
  enterBlock(CtrlBlockKind::BLOCK, Type, StackSize, EndBlock);
}

void FunctionMirBuilder::handleBlock(const TypeEntry *Type,
                                     const std::vector<Operand> &Params,
                                     uint32_t StackSize,
                                     std::vector<Operand> &OutPushedParams) {
  MBasicBlock *EndBlock = createBasicBlock();
  enterBlock(CtrlBlockKind::BLOCK, Type, Params, StackSize, EndBlock);
  pushParamReads(ControlStack.back().getParams(), OutPushedParams);
}

void FunctionMirBuilder::handleLoop(WASMType Type, uint32_t StackSize) {
  const uint32_t LoopOrdinal = CurLoopOrdinal++;
  ++Ctx.NumWasmLoops;
  MBasicBlock *LoopBlock = createBasicBlock();
  MBasicBlock *EndBlock = createBasicBlock();
  createInstruction<BrInstruction>(true, Ctx, LoopBlock);
  addSuccessor(LoopBlock);
  if (IsOSR && LoopOrdinal == TargetOSRLoopOrdinal) {
    FoundTargetOSRLoop = true;
    CurFunc->createInstruction<BrInstruction>(true, *OSREntryBB, Ctx,
                                              LoopBlock);
    OSREntryBB->addSuccessor(LoopBlock);
  }

  enterBlock(CtrlBlockKind::LOOP, Type, StackSize, LoopBlock, EndBlock);
  setInsertBlock(LoopBlock);
  if (Ctx.LoopTick) {
    auto *Addr = createIntConstInstruction(
        &Ctx.I64Type, reinterpret_cast<uintptr_t>(Ctx.LoopTick));
    auto *Tick = createInstruction<ICallInstruction>(
        true, &Ctx.VoidType, Addr, llvm::ArrayRef<MInstruction *>{});
    Tick->setPreserveAll();
  }
}

void FunctionMirBuilder::handleLoop(const TypeEntry *Type,
                                    const std::vector<Operand> &Params,
                                    uint32_t StackSize,
                                    std::vector<Operand> &OutPushedParams) {
  const uint32_t LoopOrdinal = CurLoopOrdinal++;
  ++Ctx.NumWasmLoops;
  const bool IsMultiValue = Type->NumParams > 0 || Type->NumReturns > 1;
  MBasicBlock *LoopBlock = createBasicBlock();
  MBasicBlock *EndBlock = createBasicBlock();
  enterBlock(CtrlBlockKind::LOOP, Type, Params, StackSize, LoopBlock, EndBlock);
  createInstruction<BrInstruction>(true, Ctx, LoopBlock);
  addSuccessor(LoopBlock);
  // Multi-value loops are excluded from Singlepass->Multipass OSR.
  if (IsOSR && !IsMultiValue && LoopOrdinal == TargetOSRLoopOrdinal) {
    FoundTargetOSRLoop = true;
    CurFunc->createInstruction<BrInstruction>(true, *OSREntryBB, Ctx,
                                              LoopBlock);
    OSREntryBB->addSuccessor(LoopBlock);
  }

  setInsertBlock(LoopBlock);
  if (Ctx.LoopTick) {
    auto *Addr = createIntConstInstruction(
        &Ctx.I64Type, reinterpret_cast<uintptr_t>(Ctx.LoopTick));
    auto *Tick = createInstruction<ICallInstruction>(
        true, &Ctx.VoidType, Addr, llvm::ArrayRef<MInstruction *>{});
    Tick->setPreserveAll();
  }
  pushParamReads(ControlStack.back().getParams(), OutPushedParams);
}

void FunctionMirBuilder::handleIf(Operand CondOp, WASMType Type,
                                  uint32_t StackSize) {
  MInstruction *Condition = extractOperand(CondOp);
  MBasicBlock *ThenBlock = createBasicBlock();
  MBasicBlock *EndBlock = createBasicBlock();
  auto BranchInst = createInstruction<BrIfInstruction>(true, Ctx, Condition,
                                                       ThenBlock, EndBlock);
  addSuccessor(ThenBlock);
  addSuccessor(EndBlock);

  enterBlock(CtrlBlockKind::IF, Type, StackSize, EndBlock, nullptr, BranchInst);
  setInsertBlock(ThenBlock);
}

void FunctionMirBuilder::handleIf(Operand CondOp, const TypeEntry *Type,
                                  const std::vector<Operand> &Params,
                                  uint32_t StackSize,
                                  std::vector<Operand> &OutPushedParams) {
  MInstruction *Condition = extractOperand(CondOp);
  MBasicBlock *ThenBlock = createBasicBlock();
  MBasicBlock *EndBlock = createBasicBlock();
  // Assign ParamVars before branching so both `then` and `else`/fallthrough
  // observe the block parameters.
  enterBlock(CtrlBlockKind::IF, Type, Params, StackSize, EndBlock, nullptr,
             nullptr);
  auto BranchInst = createInstruction<BrIfInstruction>(true, Ctx, Condition,
                                                       ThenBlock, EndBlock);
  auto ParamVars = ControlStack.back().getParams();
  auto ResultVars = ControlStack.back().getResults();
  ControlStack.back() =
      BlockInfo(CtrlBlockKind::IF, std::move(ParamVars), std::move(ResultVars),
                StackSize, EndBlock, nullptr, BranchInst);
  addSuccessor(ThenBlock);
  addSuccessor(EndBlock);

  setInsertBlock(ThenBlock);
  pushParamReads(ControlStack.back().getParams(), OutPushedParams);
}

void FunctionMirBuilder::handleElse(const BlockInfo &Info) {
  MBasicBlock *EndBlock = Info.getJumpBlock();
  if (Info.reachable()) {
    createInstruction<BrInstruction>(true, Ctx, EndBlock);
    addSuccessor(EndBlock);
  }

  // Patch the else branch for if-else instruction
  MBasicBlock *ElseBlock = createBasicBlock();
  BrIfInstruction *BranchInst = Info.getBranchInstr();
  BranchInst->setFalseBlock(ElseBlock);
  MBasicBlock *PrevBlock = BranchInst->getBasicBlock();
  PrevBlock->replaceSuccessor(EndBlock, ElseBlock);
  ControlStack.back().setHasElseBlock();

  setInsertBlock(ElseBlock);
}

void FunctionMirBuilder::handleElse(const BlockInfo &Info,
                                    std::vector<Operand> &OutPushedParams) {
  handleElse(Info);
  pushParamReads(ControlStack.back().getParams(), OutPushedParams);
}

void FunctionMirBuilder::handleEnd(const BlockInfo &Info) {
  std::vector<Operand> UnusedResults;
  handleEnd(Info, UnusedResults);
}

void FunctionMirBuilder::handleEnd(const BlockInfo &Info,
                                   std::vector<Operand> &OutResults) {
  // Info aliases the top frame; snapshot before ending its lifetime.
  const CtrlBlockKind Kind = Info.getKind();
  const bool HasElse = Info.hasElseBlock();
  MBasicBlock *EndBlock = Info.getJumpBlock();
  MBasicBlock *NextBlock = Info.getNextBlock();
  if (!NextBlock)
    NextBlock = EndBlock;
  BrIfInstruction *IfBranchInst =
      (Kind == CtrlBlockKind::IF) ? Info.getBranchInstr() : nullptr;
  const bool Reachable = Info.reachable();
  const llvm::SmallVector<Operand, 2> ParamVars = Info.getParams();
  const llvm::SmallVector<Operand, 2> ResultVars = Info.getResults();
  const bool HasFP = ControlStack.back().hasFPArithmetic();
  const bool HasCall = Info.hasGuestCall();
  const uint8_t WordLoads = Info.getWordLoads();
  const bool HasStores = Info.hasWordStore();
  const bool HasOtherMemory = Info.hasOtherMemory();
  if (CollectInitialRAHints && Kind == CtrlBlockKind::LOOP) {
    ZEN_ASSERT(LoopDepth > 0);
    const LazyInitialRAPolicy::Region Region{
        LoopDepth, HasFP, HasCall, WordLoads, HasStores, HasOtherMemory};
    HasCallFreeNestedFPLoop |= LazyInitialRAPolicy::matchesFP(Region);
    HasCallFreeDeepWordLoop |= LazyInitialRAPolicy::matchesWord(Region);
    --LoopDepth;
  }
  ControlStack.pop_back();
  if (CollectInitialRAHints && !ControlStack.empty())
    ControlStack.back().mergeLoopEffects(HasFP, HasCall, WordLoads, HasStores,
                                         HasOtherMemory);
  if (Reachable) {
    createInstruction<BrInstruction>(true, Ctx, NextBlock);
    addSuccessor(NextBlock);
  }

  if (Kind == CtrlBlockKind::IF && !HasElse && !ParamVars.empty()) {
    // Balanced `if` without `else`: patch the false edge to copy ParamVars ->
    // ResultVars before merging into EndBlock.
    MBasicBlock *ElseStubBB = createBasicBlock();
    IfBranchInst->setFalseBlock(ElseStubBB);
    IfBranchInst->getBasicBlock()->replaceSuccessor(EndBlock, ElseStubBB);
    setInsertBlock(ElseStubBB);
    assignOperands(ResultVars, ParamVars, /*NeedsStaging=*/true);
    createInstruction<BrInstruction>(true, Ctx, EndBlock);
    addSuccessor(EndBlock);
  }

  setInsertBlock(NextBlock);
  OutResults.assign(ResultVars.begin(), ResultVars.end());
}

void FunctionMirBuilder::handleBranch(uint32_t Level, const BlockInfo &Info) {
  MBasicBlock *JumpBlock = Info.getJumpBlock();
  createInstruction<BrInstruction>(true, Ctx, JumpBlock);
  addSuccessor(JumpBlock);
}

void FunctionMirBuilder::handleBranchIf(Operand CondOp, uint32_t Level,
                                        const BlockInfo &Info) {
  MInstruction *Condition = extractOperand(CondOp);
  MBasicBlock *JumpBlock = Info.getJumpBlock();
  MBasicBlock *NextBlock = createBasicBlock();
  createInstruction<BrIfInstruction>(true, Ctx, Condition, JumpBlock,
                                     NextBlock);
  addSuccessor(JumpBlock);
  addSuccessor(NextBlock);

  setInsertBlock(NextBlock);
}

void FunctionMirBuilder::handleBranchTable(
    Operand Index, const std::vector<Operand> &StackTops,
    const std::vector<uint32_t> &Levels) {
  ZEN_ASSERT(!Levels.empty());
  const bool CopiesResult = !StackTops.empty();

  // Keep the source order independent of allocation addresses or hash buckets.
  llvm::SmallDenseMap<uint32_t, MBasicBlock *, 8> TargetsByDepth;
  llvm::SmallVector<uint32_t, 8> TargetDepths;
  for (uint32_t Depth : Levels) {
    auto [It, Inserted] = TargetsByDepth.try_emplace(Depth, nullptr);
    if (Inserted) {
      It->second = CopiesResult ? createBasicBlock()
                                : getBlockInfo(Depth).getJumpBlock();
      TargetDepths.push_back(Depth);
    }
  }

  llvm::SmallVector<Operand, 4> Staging;
  if (CopiesResult) {
    Staging.reserve(StackTops.size());
    for (const Operand &Top : StackTops) {
      Operand Tmp = createTempStackOperand(Top.getType());
      makeAssignment(Top.getType(), Tmp, Top);
      Staging.push_back(Tmp);
    }
  }

  const uint32_t TableSize = Levels.size() - 1;
  MBasicBlock *Default = TargetsByDepth.lookup(Levels.back());
  if (TableSize == 0) {
    createInstruction<BrInstruction>(true, Ctx, Default);
  } else {
    CompileVector<MBasicBlock *> Cases(Ctx.MemPool);
    Cases.reserve(TableSize);
    for (uint32_t I = 0; I < TableSize; ++I)
      Cases.push_back(TargetsByDepth.lookup(Levels[I]));
    createInstruction<SwitchInstruction>(true, Ctx, extractOperand(Index),
                                         Default, Cases);
  }

  llvm::SmallPtrSet<MBasicBlock *, 8> Linked;
  for (uint32_t Depth : TargetDepths) {
    MBasicBlock *Target = TargetsByDepth.lookup(Depth);
    if (Linked.insert(Target).second)
      addSuccessor(Target);
  }

  if (CopiesResult) {
    for (uint32_t Depth : TargetDepths) {
      setInsertBlock(TargetsByDepth.lookup(Depth));
      const auto &Info = getBlockInfo(Depth);
      const bool JumpBack = (Info.getKind() == CtrlBlockKind::LOOP);
      const auto &Dsts = JumpBack ? Info.getParams() : Info.getResults();
      if (!Dsts.empty()) {
        assignOperands(Dsts, Staging, /*NeedsStaging=*/false);
      }
      handleBranch(Depth, Info);
    }
  }
}

FunctionMirBuilder::Operand FunctionMirBuilder::loadResult(uint32_t Index,
                                                           WASMType Type) {
  const auto &Layout = Ctx.getWasmMod().getLayout();
#ifdef ZEN_ENABLE_WASM_SIMD
  if (Type == WASMType::V128)
    return loadVector(Layout.GlobalVarBaseOffset + Layout.resultOffset(Index));
#endif
  MType *Ty = Ctx.getMIRTypeFromWASMType(Type);
  auto *Value = getInstanceElement(Ty, Layout.GlobalVarBaseOffset +
                                           Layout.resultOffset(Index));
  return Operand(protectUnsafeValue(Value, Ty), Type);
}

void FunctionMirBuilder::storeResult(uint32_t Index, Operand Value) {
  const auto &Layout = Ctx.getWasmMod().getLayout();
#ifdef ZEN_ENABLE_WASM_SIMD
  if (Value.getType() == WASMType::V128)
    return storeVector(Layout.GlobalVarBaseOffset + Layout.resultOffset(Index),
                       Value);
#endif
  setInstanceElement(Ctx.getMIRTypeFromWASMType(Value.getType()),
                     extractOperand(Value),
                     Layout.GlobalVarBaseOffset + Layout.resultOffset(Index));
}

void FunctionMirBuilder::handleReturn(Operand Opnd) {
#ifdef ZEN_ENABLE_DWASM
  if (!IsOSR) {
    const auto &Layout = Ctx.getWasmMod().getLayout();
    MInstruction *StackCost =
        getInstanceElement(&Ctx.I32Type, Layout.StackCostOffset);
    MInstruction *CurFuncStackCost = createIntConstInstruction(
        &Ctx.I32Type, Ctx.getWasmFuncCode().JITStackCost);
    MInstruction *NewStackCost = createInstruction<BinaryInstruction>(
        false, OP_sub, &Ctx.I32Type, StackCost, CurFuncStackCost);
    setInstanceElement(&Ctx.I32Type, NewStackCost, Layout.StackCostOffset);
  }
#endif

  MInstruction *Ret = extractOperand(Opnd);
  MType *Type = Ret ? Ret->getType() : &Ctx.VoidType;
  createInstruction<ReturnInstruction>(true, Type, Ret);
}

bool FunctionMirBuilder::tryInlineCall(uint32_t ModuleFuncIdx,
                                       const ArgumentInfo &ArgInfo,
                                       const std::vector<Operand> &Args,
                                       Operand &OutResult) {
  bool InLoop = false;
  if (InlineDepth == 0) {
    for (const BlockInfo &Block : ControlStack) {
      if (Block.getKind() == CtrlBlockKind::LOOP) {
        InLoop = true;
        break;
      }
    }
  }
  const uint32_t CallerBudget = InLoop ? WasmInliner::MaxLoopCallerInlinedBytes
                                       : WasmInliner::MaxCallerInlinedBytes;
  if (InlineDepth >= WasmInliner::MaxInlineDepth ||
      InlinedBytes >= CallerBudget) {
    return false;
  }

  bool HasConstArg = false;
  if (InLoop) {
    for (const Operand &Arg : Args) {
      if (Arg.getInstr() &&
          Arg.getInstr()->getKind() == MInstruction::Kind::CONSTANT) {
        HasConstArg = true;
        break;
      }
    }
  }

  const runtime::Module &Mod = Ctx.getWasmMod();
  if (InlineDepth == 0) {
    ActiveInlineFuncs[0] = Ctx.getCurFuncIdx() + Mod.getNumImportFunctions();
  }

  WasmInliner::InlineLimits Limits;
  Limits.MaxCodeSize = WasmInliner::MaxCalleeCodeSize;
  Limits.MaxRemainingBytes =
      InlinedBytes < WasmInliner::MaxCallerInlinedBytes
          ? WasmInliner::MaxCallerInlinedBytes - InlinedBytes
          : 0;
  Limits.RemainingDepth = WasmInliner::MaxInlineDepth - InlineDepth;
  Limits.MaxLocals = WasmInliner::MaxCalleeLocals;
  Limits.InLoop = InLoop;
  Limits.HasConstArg = HasConstArg;
  Limits.MaxLoopCodeSize = HasConstArg
                               ? WasmInliner::MaxStraightLineLoopCalleeSize
                               : WasmInliner::MaxLoopCalleeCodeSize;
  Limits.MaxLoopRemainingBytes =
      InLoop ? WasmInliner::MaxLoopCallerInlinedBytes - InlinedBytes : 0;

  const WasmInliner::CalleeInlineInfo Info = WasmInliner::analyzeCallee(
      Mod, ModuleFuncIdx, Limits, ActiveInlineFuncs, InlineDepth + 1);
  if (!Info.Eligible) {
    return false;
  }

  const runtime::TypeEntry *CalleeType = Mod.getFunctionType(ModuleFuncIdx);
  const runtime::CodeEntry *CalleeCode = Mod.getCodeEntry(ModuleFuncIdx);
  ZEN_ASSERT(CalleeType && CalleeCode);
  ZEN_ASSERT(Args.size() == CalleeType->NumParams);
  ZEN_ASSERT(ArgInfo.getReturnType() == CalleeType->getNativeReturnType());

  const uint32_t TotalCalleeVars =
      CalleeType->NumParams + CalleeCode->NumLocals;
  std::vector<Variable *> CalleeVars(TotalCalleeVars, nullptr);
  for (uint32_t I = 0; I < CalleeType->NumParams; ++I) {
    WASMType WTy = CalleeType->getParamTypes()[I];
    MType *MTy = Ctx.getMIRTypeFromWASMType(WTy);
    Variable *Var = CurFunc->createVariable(MTy);
    CalleeVars[I] = Var;
    makeAssignment(WTy, Operand(Var, WTy), Args[I]);
  }
  for (uint32_t I = 0; I < CalleeCode->NumLocals; ++I) {
    WASMType WTy = static_cast<WASMType>(CalleeCode->LocalTypes[I]);
    MType *MTy = Ctx.getMIRTypeFromWASMType(WTy);
    Variable *Var = CurFunc->createVariable(MTy);
    CalleeVars[CalleeType->NumParams + I] = Var;
    MConstant *ZeroConst = nullptr;
    if (WTy == WASMType::I32 || WTy == WASMType::I64) {
      ZeroConst = MConstantInt::get(Ctx, *MTy, 0);
    } else if (WTy == WASMType::F32) {
      ZeroConst = MConstantFloat::get(Ctx, *MTy, float(0));
    } else if (WTy == WASMType::F64) {
      ZeroConst = MConstantFloat::get(Ctx, *MTy, double(0));
    } else {
      ZEN_UNREACHABLE();
    }
    MInstruction *ConstInst =
        createInstruction<ConstantInstruction>(false, MTy, *ZeroConst);
    createInstruction<DassignInstruction>(true, &Ctx.VoidType, ConstInst,
                                          Var->getVarIdx());
  }

  // If the caller had no memory ops of its own, lazily load MemoryBase (and
  // MemorySize for SoftMemCheck) into scoped temps for the duration of this
  // inlined body so they always dominate every inlined access.
  const VariableIdx SavedMemBaseIdx = MemoryBaseIdx;
  const VariableIdx SavedMemSizeIdx = MemorySizeIdx;
  if (Info.UsesMemory && MemoryBaseIdx == VariableIdx(-1)) {
    Variable *MemBaseVar = CurFunc->createVariable(&Ctx.I64Type);
    MemoryBaseIdx = MemBaseVar->getVarIdx();
    createInstruction<DassignInstruction>(true, &Ctx.VoidType, getMemoryBase(),
                                          MemoryBaseIdx);
    if (Ctx.UseSoftMemCheck) {
      Variable *MemSizeVar = CurFunc->createVariable(&Ctx.I32Type);
      MemorySizeIdx = MemSizeVar->getVarIdx();
      createInstruction<DassignInstruction>(true, &Ctx.VoidType,
                                            getMemorySize(), MemorySizeIdx);
    }
  }

  ActiveInlineFuncs[InlineDepth + 1] = ModuleFuncIdx;
  ++InlineDepth;
  InlinedBytes += Info.OwnCodeSize;
  ++NumInlinedCalls;

  Variable *ResultVar = nullptr;
  bool HasResult = false;
  const bool Ok = WasmInliner::emitInlineBody(*this, ModuleFuncIdx, CalleeVars,
                                              CalleeType->getNativeReturnType(),
                                              ResultVar, HasResult);
  ZEN_ASSERT(Ok);
  (void)Ok;

  --InlineDepth;
  MemoryBaseIdx = SavedMemBaseIdx;
  MemorySizeIdx = SavedMemSizeIdx;

  if (HasResult) {
    ZEN_ASSERT(ResultVar != nullptr);
    OutResult = Operand(ResultVar, CalleeType->getNativeReturnType());
  } else {
    OutResult = Operand();
  }
  return true;
}

FunctionMirBuilder::Operand FunctionMirBuilder::handleCall(
    uint32_t FuncIdx, uintptr_t Target, bool IsImport, bool FarCall,
    const ArgumentInfo &ArgInfo, const std::vector<Operand> &Args) {
#if !defined(ZEN_USE_LLVM_IR) || !defined(ZEN_ENABLE_DUMP_CALL_STACK)
  if (!IsImport && !IsOSR && !getWasmMod().hasJITExecutionControls()) {
    Operand InlineResult;
    if (tryInlineCall(FuncIdx, ArgInfo, Args, InlineResult)) {
      return InlineResult;
    }
  }
#endif

  ++Ctx.NumGuestCalls;
  if (CollectInitialRAHints)
    ControlStack.back().noteGuestCall();

  if (IsImport) {
    MInstruction *FuncAddr = createIntConstInstruction(&Ctx.I64Type, Target);
    return handleCallBase<ICallInstruction>(FuncAddr, ArgInfo, Args, true);
  } else {
    ZEN_ASSERT(Target == 0);
    // exclude import functions
    FuncIdx -= Ctx.getWasmMod().getNumImportFunctions();
    return handleCallBase<CallInstruction>(FuncIdx, ArgInfo, Args, false);
  }
}

FunctionMirBuilder::Operand FunctionMirBuilder::handleCallIndirect(
    uint32_t TypeIdx, Operand IndirectFuncIdxOp, uint32_t TblIdx,
    const ArgumentInfo &ArgInfo, const std::vector<Operand> &Args) {
  ++Ctx.NumGuestCalls;
  if (CollectInitialRAHints)
    ControlStack.back().noteGuestCall();

  MInstruction *IndirectFuncIdx = extractOperand(IndirectFuncIdxOp);
  MInstruction *ResuableIndirectFuncIdx =
      makeReusableValue(IndirectFuncIdx, &Ctx.I32Type);

  /**
   *  br_if cmp iuge ($indirect_func_idx, table_size), @undefined_element
   */

  MInstruction *TableSize = getInstanceElement(
      &Ctx.I32Type, Ctx.getWasmMod().getLayout().TableElemSizeOffset);
  MInstruction *IsUndefined = createInstruction<CmpInstruction>(
      false, CmpInstruction::ICMP_UGE, &Ctx.I8Type, ResuableIndirectFuncIdx,
      TableSize);

  MBasicBlock *UndefinedElementBB =
      getOrCreateExceptionSetBB(ErrorCode::UndefinedElement);
  createInstruction<BrIfInstruction>(true, Ctx, IsUndefined,
                                     UndefinedElementBB);
  addUniqueSuccessor(UndefinedElementBB);

  /**
   *  $func_idx = load (
   *    base = instance,
   *    scale = 4,
   *    index = $indirect_func_idx,
   *    offset = TableElemBaseOffset
   *  )
   */

  MInstruction *FuncIdx = getInstanceElement(
      &Ctx.I32Type, sizeof(uint32_t), ResuableIndirectFuncIdx,
      Ctx.getWasmMod().getLayout().TableElemBaseOffset);
  MInstruction *ReusableFuncIdx = makeReusableValue(FuncIdx, &Ctx.I32Type);

  /**
   *  br_if cmp ieq ($func_idx, -1), @uninitialized_element
   */

  MInstruction *IsUninitialized = createInstruction<CmpInstruction>(
      false, CmpInstruction::ICMP_EQ, &Ctx.I8Type, ReusableFuncIdx,
      createIntConstInstruction(&Ctx.I32Type, -1));

  MBasicBlock *UninitializedElementBB =
      getOrCreateExceptionSetBB(ErrorCode::UninitializedElement);
  createInstruction<BrIfInstruction>(true, Ctx, IsUninitialized,
                                     UninitializedElementBB);
  addUniqueSuccessor(UninitializedElementBB);

  /**
   *  $actual_type_idx = load (
   *    base = instance,
   *    scale = 4,
   *    index = $func_idx,
   *    offset = FuncTypeIndexesBaseOffset
   *  )
   *  br_if cmp ine ($actual_type_idx, type_idx), @indirect_call_type_mismatch
   */

  MInstruction *ActualTypeIdx = getInstanceElement(
      &Ctx.I32Type, sizeof(uint32_t), ReusableFuncIdx,
      Ctx.getWasmMod().getLayout().FuncTypeIndexesBaseOffset);

  MInstruction *IsTypeMismatch = createInstruction<CmpInstruction>(
      false, CmpInstruction::ICMP_NE, &Ctx.I8Type, ActualTypeIdx,
      createIntConstInstruction(&Ctx.I32Type, TypeIdx));

  MBasicBlock *IndirectCallTypeMismatchBB =
      getOrCreateExceptionSetBB(ErrorCode::IndirectCallTypeMismatch);
  createInstruction<BrIfInstruction>(true, Ctx, IsTypeMismatch,
                                     IndirectCallTypeMismatchBB);
  addUniqueSuccessor(IndirectCallTypeMismatchBB);

  /**
   *  $func_addr = load (
   *    base = instance,
   *    scale = 8,
   *    index = $func_idx,
   *    offset = FuncPtrsBaseOffset
   *  )
   */

  MInstruction *FuncAddr =
      getInstanceElement(&Ctx.I64Type, sizeof(uintptr_t), ReusableFuncIdx,
                         Ctx.getWasmMod().getLayout().FuncPtrsBaseOffset);
  return handleCallBase<ICallInstruction>(FuncAddr, ArgInfo, Args, true,
                                          ReusableFuncIdx);
}

void FunctionMirBuilder::checkCallException(bool IsImportOrIndirect) {
#if defined(ZEN_ENABLE_CPU_EXCEPTION) && !defined(ZEN_ENABLE_DWASM)
  if (IsImportOrIndirect) {
#endif
    MInstruction *Exception = getInstanceElement(
        &Ctx.I32Type, Ctx.getWasmMod().getLayout().ExceptionOffset);
    MInstruction *HasException = createInstruction<CmpInstruction>(
        false, CmpInstruction::ICMP_NE, &Ctx.I8Type, Exception,
        createIntConstInstruction(&Ctx.I32Type, 0));

    createInstruction<BrIfInstruction>(true, Ctx, HasException,
                                       ExceptionReturnBB);
    addUniqueSuccessor(ExceptionReturnBB);
    UseExceptionReturnAfterCall = true;
#if defined(ZEN_ENABLE_CPU_EXCEPTION) && !defined(ZEN_ENABLE_DWASM)
  }
#endif // ZEN_ENABLE_CPU_EXCEPTION
}

#ifdef ZEN_ENABLE_WASM_SIMD
MInstruction *FunctionMirBuilder::readWord(Operand Vec, unsigned Word) {
  return createInstruction<DreadInstruction>(false, &Ctx.I64Type,
                                             Vec.getVar()->getVarIdx() + Word);
}

void FunctionMirBuilder::writeWord(Operand Vec, unsigned Word,
                                   MInstruction *Value) {
  createInstruction<DassignInstruction>(true, &Ctx.VoidType, Value,
                                        Vec.getVar()->getVarIdx() + Word);
}

FunctionMirBuilder::Operand FunctionMirBuilder::loadVector(uint64_t Offset) {
  Operand Result = createTempStackOperand(WASMType::V128);
  for (unsigned I = 0; I < 2; ++I)
    writeWord(Result, I, getInstanceElement(&Ctx.I64Type, Offset + 8 * I));
  return Result;
}

void FunctionMirBuilder::storeVector(uint64_t Offset, Operand Vec) {
  for (unsigned I = 0; I < 2; ++I)
    setInstanceElement(&Ctx.I64Type, readWord(Vec, I), Offset + 8 * I);
}

// Select the packed operation at compile time. Keep the helper ABI independent
// of host vector calling conventions and avoid alignment assumptions on slots.
template <typename Lane, typename Op> static void packedBinary(Instance *Inst) {
  typedef Lane Packed __attribute__((vector_size(16)));
  Packed A, B;
  auto *Slots = Inst->getResultSlots();
  std::memcpy(&A, Slots, sizeof(A));
  std::memcpy(&B, Slots + sizeof(common::UntypedValue), sizeof(B));
  Packed Result = Op{}(A, B);
  std::memcpy(Slots, &Result, sizeof(Result));
}

FunctionMirBuilder::Operand
FunctionMirBuilder::handleSIMD(const zen::action::simd::Instruction &Inst,
                               Operand *Args) {
  enum : uint32_t {
#define SIMD_OP(Name, Code, ...) Name = Code,
#include "common/wasm_defs/simd.def"
#undef SIMD_OP
  };

  if (Inst.Bytes) {
    Operand Literal = createTempStackOperand(WASMType::V128);
    for (unsigned I = 0; I < 2; ++I) {
      uint64_t Word;
      std::memcpy(&Word, Inst.Bytes + 8 * I, sizeof(Word));
      writeWord(Literal, I, createIntConstInstruction(&Ctx.I64Type, Word));
    }
    if (Inst.Opcode == V128_CONST)
      return Literal;
    storeResult(2, Literal); // shuffle mask
  }

  auto Binary = [&](auto Op) {
    Operand Result = createTempStackOperand(WASMType::V128);
    for (unsigned I = 0; I < 2; ++I)
      writeWord(Result, I,
                createInstruction<BinaryInstruction>(false, Op, &Ctx.I64Type,
                                                     readWord(Args[0], I),
                                                     readWord(Args[1], I)));
    return Result;
  };
  auto Packed = [&](void (*Fn)(Instance *)) {
    storeResult(0, Args[0]);
    storeResult(1, Args[1]);
    emitRuntimeVoidCall(uint64_t(Fn), {}, false);
    return loadResult(0, WASMType::V128);
  };
  switch (Inst.Opcode) {
  case I8X16_ADD:
    return Packed(packedBinary<uint8_t, std::plus<>>);
  case I8X16_SUB:
    return Packed(packedBinary<uint8_t, std::minus<>>);
  case I16X8_ADD:
    return Packed(packedBinary<uint16_t, std::plus<>>);
  case I16X8_SUB:
    return Packed(packedBinary<uint16_t, std::minus<>>);
  case I16X8_MUL:
    return Packed(packedBinary<uint16_t, std::multiplies<>>);
  case I32X4_ADD:
    return Packed(packedBinary<uint32_t, std::plus<>>);
  case I32X4_SUB:
    return Packed(packedBinary<uint32_t, std::minus<>>);
  case I32X4_MUL:
    return Packed(packedBinary<uint32_t, std::multiplies<>>);
  case V128_AND:
    return Binary(OP_and);
  case V128_OR:
    return Binary(OP_or);
  case V128_XOR:
    return Binary(OP_xor);
  case I64X2_ADD:
    return Binary(OP_add);
  case I64X2_SUB:
    return Binary(OP_sub);
  case I64X2_MUL:
    return Binary(OP_mul);
  case I64X2_EXTRACT_LANE:
    return Operand(readWord(Args[0], Inst.Lane), WASMType::I64);
  default:
    break;
  }

  // Complex lanes share the validated arithmetic and memory semantics. Each
  // operand has already been snapshotted, so no helper result aliases a call.
  for (unsigned I = 0; I < 3; ++I)
    if (Inst.Args[I] != WASMType::VOID)
      storeResult(I, Args[I]);
  emitRuntimeVoidCall(uint64_t(zen::action::simd::runCompiled),
                      {createIntConstInstruction(&Ctx.I32Type, Inst.Opcode),
                       createIntConstInstruction(&Ctx.I32Type, Inst.Offset),
                       createIntConstInstruction(&Ctx.I32Type, Inst.Lane)},
                      Inst.Width != 0);
  return Inst.Result == WASMType::VOID ? Operand() : loadResult(0, Inst.Result);
}
#endif

// ==================== Parametric Instruction Handlers ====================

FunctionMirBuilder::Operand
FunctionMirBuilder::handleSelect(Operand CondOp, Operand LHSOp, Operand RHSOp) {
  WASMType Wtype = LHSOp.getType();
#ifdef ZEN_ENABLE_WASM_SIMD
  if (Wtype == WASMType::V128) {
    auto Result = createTempStackOperand(Wtype);
    auto *Cond = makeReusableValue(extractOperand(CondOp), &Ctx.I32Type);
    for (unsigned I = 0; I < 2; ++I)
      writeWord(Result, I,
                createInstruction<SelectInstruction>(false, &Ctx.I64Type, Cond,
                                                     readWord(LHSOp, I),
                                                     readWord(RHSOp, I)));
    return Result;
  }
#endif
  MType *MTy = Ctx.getMIRTypeFromWASMType(Wtype);

  MInstruction *Cond = extractOperand(CondOp);
  MInstruction *LHS = extractOperand(LHSOp);
  MInstruction *RHS = extractOperand(RHSOp);

  MInstruction *SelectInst =
      createInstruction<SelectInstruction>(false, MTy, Cond, LHS, RHS);
  return Operand(SelectInst, Wtype);
}

// ==================== Variable Instruction Handlers ====================

FunctionMirBuilder::Operand
FunctionMirBuilder::handleGetLocalVar(Variable *Var) {
  ZEN_ASSERT(Var);
  MType *MTy = Var->getType();
  WASMType Wtype = Ctx.getWASMTypeFromMIRType(MTy);
  MInstruction *LocalVal =
      createInstruction<DreadInstruction>(false, MTy, Var->getVarIdx());
  MInstruction *SafeLocalVal = protectUnsafeValue(LocalVal, MTy);
  return Operand(SafeLocalVal, Wtype);
}

void FunctionMirBuilder::handleSetLocalVar(Variable *Var, Operand Val) {
  ZEN_ASSERT(Var);
  createInstruction<DassignInstruction>(true, &(Ctx.VoidType),
                                        extractOperand(Val), Var->getVarIdx());
}

FunctionMirBuilder::Operand
FunctionMirBuilder::handleGetLocal(uint32_t LocalIdx) {
#ifdef ZEN_ENABLE_WASM_SIMD
  if (!LocalIndices.empty()) {
    auto Index = LocalIndices[LocalIdx];
    if (LocalIndices[LocalIdx + 1] == Index + 2) {
      auto Result = createTempStackOperand(WASMType::V128);
      for (unsigned I = 0; I < 2; ++I)
        writeWord(Result, I,
                  createInstruction<DreadInstruction>(false, &Ctx.I64Type,
                                                      Index + I));
      return Result;
    }
    LocalIdx = Index;
  } else
#endif
    LocalIdx += wasmLocalVarOffset();
  ZEN_ASSERT(LocalIdx < CurFunc->getNumVariables());
  MType *MTy = CurFunc->getVariableType(LocalIdx);
  WASMType Wtype = Ctx.getWASMTypeFromMIRType(MTy);
  MInstruction *LocalVal =
      createInstruction<DreadInstruction>(false, MTy, LocalIdx);
  MInstruction *SafeLocalVal = protectUnsafeValue(LocalVal, MTy);
  return Operand(SafeLocalVal, Wtype);
}

void FunctionMirBuilder::handleSetLocal(uint32_t LocalIdx, Operand Val) {
#ifdef ZEN_ENABLE_WASM_SIMD
  if (!LocalIndices.empty()) {
    auto Index = LocalIndices[LocalIdx];
    if (Val.getType() == WASMType::V128) {
      for (unsigned I = 0; I < 2; ++I)
        createInstruction<DassignInstruction>(true, &Ctx.VoidType,
                                              readWord(Val, I), Index + I);
      return;
    }
    LocalIdx = Index;
  } else
#endif
    LocalIdx += wasmLocalVarOffset();
  ZEN_ASSERT(LocalIdx < CurFunc->getNumVariables());

  createInstruction<DassignInstruction>(true, &(Ctx.VoidType),
                                        extractOperand(Val), LocalIdx);
}

#ifdef ZEN_ENABLE_WASM_SIMD
// Resolve the global at execution time: a linked mutable global may refer
// to a cell outside the instance's inline globals.
static void readVectorGlobal(Instance *Inst, uint32_t Index) {
  std::memcpy(Inst->getResultSlots(), Inst->getGlobalAddr(Index),
              sizeof(common::V128));
}

static void writeVectorGlobal(Instance *Inst, uint32_t Index) {
  std::memcpy(Inst->getGlobalAddr(Index), Inst->getResultSlots(),
              sizeof(common::V128));
}
#endif

#ifdef ZEN_ENABLE_WASM_SIMD
// Resolve the global at execution time: a linked mutable global may refer
// to a cell outside the instance's inline globals.
static void readVectorGlobal(Instance *Inst, uint32_t Index) {
  std::memcpy(Inst->getResultSlots(), Inst->getGlobalAddr(Index),
              sizeof(common::V128));
}

static void writeVectorGlobal(Instance *Inst, uint32_t Index) {
  std::memcpy(Inst->getGlobalAddr(Index), Inst->getResultSlots(),
              sizeof(common::V128));
}
#endif

#ifdef ZEN_ENABLE_WASM_SIMD
// Resolve the global at execution time: a linked mutable global may refer
// to a cell outside the instance's inline globals.
static void readVectorGlobal(Instance *Inst, uint32_t Index) {
  std::memcpy(Inst->getResultSlots(), Inst->getGlobalAddr(Index),
              sizeof(common::V128));
}

static void writeVectorGlobal(Instance *Inst, uint32_t Index) {
  std::memcpy(Inst->getGlobalAddr(Index), Inst->getResultSlots(),
              sizeof(common::V128));
}
#endif

FunctionMirBuilder::Operand
FunctionMirBuilder::handleGetGlobal(uint32_t GlobalIdx) {
  const auto [WType, Offset] =
      Ctx.getWasmMod().getLayout().getGlobalTypeAndOffset(GlobalIdx);
#ifdef ZEN_ENABLE_WASM_SIMD
  if (WType == WASMType::V128) {
    emitRuntimeVoidCall(uint64_t(readVectorGlobal),
                        {createIntConstInstruction(&Ctx.I32Type, GlobalIdx)},
                        false);
    return loadResult(0, WType);
  }
#endif
  MType *ValType = Ctx.getMIRTypeFromWASMType(WType);
  MInstruction *GlobalVal = getInstanceElement(ValType, Offset);
  MInstruction *SafeGlobalVal = protectUnsafeValue(GlobalVal, ValType);
  return Operand(SafeGlobalVal, WType);
}

void FunctionMirBuilder::handleSetGlobal(uint32_t GlobalIdx, Operand Val) {
  const auto [WType, Offset] =
      Ctx.getWasmMod().getLayout().getGlobalTypeAndOffset(GlobalIdx);
#ifdef ZEN_ENABLE_WASM_SIMD
  if (WType == WASMType::V128) {
    storeResult(0, Val);
    emitRuntimeVoidCall(uint64_t(writeVectorGlobal),
                        {createIntConstInstruction(&Ctx.I32Type, GlobalIdx)},
                        false);
    return;
  }
#endif
  MType *ValType = Ctx.getMIRTypeFromWASMType(WType);
  MInstruction *Value = extractOperand(Val);
  setInstanceElement(ValType, Value, Offset);
}

// ==================== Memory Instruction Handlers ====================

FunctionMirBuilder::Operand FunctionMirBuilder::handleMemorySize() {
  MInstruction *MemorySize = getInstanceElement(
      &Ctx.I32Type, Ctx.getWasmMod().getLayout().MemoryPagesOffset);
  MInstruction *SafeMemorySize = protectUnsafeValue(MemorySize, &Ctx.I32Type);
  return Operand(SafeMemorySize, WASMType::I32);
}

FunctionMirBuilder::Operand FunctionMirBuilder::handleMemoryGrow(Operand Opnd) {
  CompileVector<MInstruction *> MemoryGrowArgs{
      {
          InstanceAddr,
          extractOperand(Opnd),
      },
      Ctx.MemPool,
  };

  MType *MTy = &Ctx.I32Type;

  MInstruction *MemoryGrowAddr = createIntConstInstruction(
      &Ctx.I64Type, uint64_t(Instance::growInstanceMemoryOnJIT));

  MInstruction *MemoryGrowResult = createInstruction<ICallInstruction>(
      false, &Ctx.I32Type, MemoryGrowAddr, MemoryGrowArgs);

  Variable *PrevNumPagesVar = CurFunc->createVariable(MTy);
  createInstruction<DassignInstruction>(true, &(Ctx.VoidType), MemoryGrowResult,
                                        PrevNumPagesVar->getVarIdx());

  updateMemoryBaseAndSize();

  MInstruction *PrevNumPages = createInstruction<DreadInstruction>(
      false, MTy, PrevNumPagesVar->getVarIdx());
  return Operand(PrevNumPages, WASMType::I32);
}

void FunctionMirBuilder::handleExecutionControls() {
  emitRuntimeVoidCall(uint64_t(Instance::checkExecutionControlsOnJIT), {},
                      true);
}

void FunctionMirBuilder::emitRuntimeVoidCall(
    uint64_t FuncAddr, std::initializer_list<MInstruction *> ExtraArgs,
    bool CanTrap) {
  CompileVector<MInstruction *> CallArgs(Ctx.MemPool);
  CallArgs.reserve(1 + ExtraArgs.size());
  CallArgs.push_back(InstanceAddr);
  for (MInstruction *Arg : ExtraArgs) {
    CallArgs.push_back(Arg);
  }
  MInstruction *CalleeAddr = createIntConstInstruction(&Ctx.I64Type, FuncAddr);
  createInstruction<ICallInstruction>(true, &Ctx.VoidType, CalleeAddr,
                                      CallArgs);
  if (CanTrap) {
    checkCallException(true);
  }
}

void FunctionMirBuilder::handleMemoryInit(uint32_t DataIdx, Operand Dst,
                                          Operand Src, Operand Len) {
  MInstruction *DataIdxInst = createIntConstInstruction(&Ctx.I32Type, DataIdx);
  MInstruction *DstInst = extractOperand(Dst);
  MInstruction *SrcInst = extractOperand(Src);
  MInstruction *LenInst = extractOperand(Len);
  emitRuntimeVoidCall(uint64_t(Instance::memoryInitOnJIT),
                      {DataIdxInst, DstInst, SrcInst, LenInst}, true);
}

void FunctionMirBuilder::handleDataDrop(uint32_t DataIdx) {
  MInstruction *DataIdxInst = createIntConstInstruction(&Ctx.I32Type, DataIdx);
  emitRuntimeVoidCall(uint64_t(Instance::dataDropOnJIT), {DataIdxInst}, false);
}

void FunctionMirBuilder::handleMemoryCopy(Operand Dst, Operand Src,
                                          Operand Len) {
  MInstruction *DstInst = extractOperand(Dst);
  MInstruction *SrcInst = extractOperand(Src);
  MInstruction *LenInst = extractOperand(Len);
  emitRuntimeVoidCall(uint64_t(Instance::memoryCopyOnJIT),
                      {DstInst, SrcInst, LenInst}, true);
}

void FunctionMirBuilder::handleMemoryFill(Operand Dst, Operand Val,
                                          Operand Len) {
  MInstruction *DstInst = extractOperand(Dst);
  MInstruction *ValInst = extractOperand(Val);
  MInstruction *LenInst = extractOperand(Len);
  emitRuntimeVoidCall(uint64_t(Instance::memoryFillOnJIT),
                      {DstInst, ValInst, LenInst}, true);
}

void FunctionMirBuilder::handleTableInit(uint32_t TableIdx, uint32_t ElemIdx,
                                         Operand Dst, Operand Src,
                                         Operand Len) {
  MInstruction *TableIdxInst =
      createIntConstInstruction(&Ctx.I32Type, TableIdx);
  MInstruction *ElemIdxInst = createIntConstInstruction(&Ctx.I32Type, ElemIdx);
  MInstruction *DstInst = extractOperand(Dst);
  MInstruction *SrcInst = extractOperand(Src);
  MInstruction *LenInst = extractOperand(Len);
  emitRuntimeVoidCall(uint64_t(Instance::tableInitOnJIT),
                      {TableIdxInst, ElemIdxInst, DstInst, SrcInst, LenInst},
                      true);
}

void FunctionMirBuilder::handleElemDrop(uint32_t ElemIdx) {
  MInstruction *ElemIdxInst = createIntConstInstruction(&Ctx.I32Type, ElemIdx);
  emitRuntimeVoidCall(uint64_t(Instance::elemDropOnJIT), {ElemIdxInst}, false);
}

void FunctionMirBuilder::handleTableCopy(uint32_t DstTableIdx,
                                         uint32_t SrcTableIdx, Operand Dst,
                                         Operand Src, Operand Len) {
  MInstruction *DstTableInst =
      createIntConstInstruction(&Ctx.I32Type, DstTableIdx);
  MInstruction *SrcTableInst =
      createIntConstInstruction(&Ctx.I32Type, SrcTableIdx);
  MInstruction *DstInst = extractOperand(Dst);
  MInstruction *SrcInst = extractOperand(Src);
  MInstruction *LenInst = extractOperand(Len);
  emitRuntimeVoidCall(uint64_t(Instance::tableCopyOnJIT),
                      {DstTableInst, SrcTableInst, DstInst, SrcInst, LenInst},
                      true);
}

std::tuple<MInstruction *, MInstruction *, int32_t>
FunctionMirBuilder::getMemoryLocation(MInstruction *Base, uint32_t Offset,
                                      MType *Type) {
  ZEN_ASSERT(MemoryBaseIdx != (VariableIdx)-1);

  // Do not fold i32.add(dynamic, imm) into AccessOffset. Wasm computes
  // wrap32(addr) first, then adds the memarg offset as an unbounded
  // integer (DTVM: zext64(addr) + offset + size). Replacing Index=add(x,C)
  // with Index=x and disp=N+C uses zext64(x)+N+C, which disagrees on wrap
  // (extra OOB traps, or a wrapping combine of C+N that misses OOB).
  // Const bases are fused below; Scale stays 1 (not {2,4,8}).
  // See docs/notes/2026-10-31-multipass-lazy-jit-leads.md (G) and
  // tests/wast/multipass/address_add_imm_wrap.wast.
  bool IsConstBase = Base->getKind() == MInstruction::Kind::CONSTANT;
  MInstruction *CheckBase =
      IsConstBase ? nullptr : makeReusableValue(Base, Base->getType());
  uint64_t CheckOffset = Offset;
  MInstruction *AccessBase = CheckBase;
  uint32_t AccessOffset = Offset;
  if (IsConstBase) {
    const auto *ConstBase = static_cast<ConstantInstruction *>(Base);
    const MConstant &ConstValue = ConstBase->getConstant();
    ZEN_ASSERT(ConstValue.getType().isI32());
    const auto &IntConst = llvm::cast<MConstantInt>(ConstValue);
    auto BaseOffset = IntConst.getValue().getZExtValue();
    CheckOffset = BaseOffset + uint64_t(AccessOffset);
    if (CheckOffset <= INT32_MAX) {
      AccessOffset = CheckOffset;
    } else {
      AccessBase = makeReusableValue(Base, Base->getType());
    }
  }

  if (Ctx.UseSoftMemCheck) {
    // Static min_size bounds-check elimination (cf. Wasmtime/Cranelift):
    // Wasm linear memory starts at InitSize * 64 KiB and can only grow.
    const auto &WasmMod = Ctx.getWasmMod();
    const uint64_t MinMemBytes =
        (WasmMod.getNumInternalMemories() == 1 &&
         WasmMod.getNumTotalMemories() == 1)
            ? uint64_t(WasmMod.getDefaultMemoryEntry().InitSize) *
                  common::DefaultBytesNumPerPage
            : 0;
    const uint64_t End = CheckOffset + uint64_t(Type->getNumBytes());
    if (CheckBase != nullptr || End > MinMemBytes) {
      ZEN_ASSERT(MemorySizeIdx != (VariableIdx)-1);
      MInstruction *MemorySize = createInstruction<DreadInstruction>(
          false, &Ctx.I32Type, MemorySizeIdx);
      createInstruction<WasmCheckMemoryAccessInstruction>(
          true, Ctx, CheckBase, CheckOffset, Type->getNumBytes(), MemorySize);
      MBasicBlock *OutOfBoundsMemoryBB =
          getOrCreateExceptionSetBB(ErrorCode::OutOfBoundsMemory);
      addUniqueSuccessor(OutOfBoundsMemoryBB);
    }
  }

  MInstruction *MemoryBaseAddr =
      createInstruction<DreadInstruction>(false, &Ctx.I64Type, MemoryBaseIdx);

  // x86_64 address mode only supports int32 offset(displacement), so we need to
  // split the offset into two parts, one is added into the base address, the
  // other is the displacement
  if (AccessOffset > INT32_MAX) {
    // 0x80000000
    constexpr uint64_t Delta = uint64_t(INT32_MAX) + 1;
    MInstruction *BaseDelta = createIntConstInstruction(&Ctx.I64Type, Delta);
    MemoryBaseAddr = createInstruction<BinaryInstruction>(
        false, OP_add, &Ctx.I64Type, MemoryBaseAddr, BaseDelta);
    AccessOffset -= Delta;
  }

  MPointerType *ValuePtrType = MPointerType::create(Ctx, *Type);

  MInstruction *MemoryBasePtr = createInstruction<ConversionInstruction>(
      false, OP_inttoptr, ValuePtrType, MemoryBaseAddr);

  return {MemoryBasePtr, AccessBase, AccessOffset};
}

/**
 * Get the memory base in form of i64
 *
 * load (base = InstPtr, offset = MemoryBaseOffset)
 */
MInstruction *FunctionMirBuilder::getMemoryBase() {
  return getInstanceElement(&Ctx.I64Type,
                            Ctx.getWasmMod().getLayout().MemoryBaseOffset);
}

/**
 * Get the memory size in form of i32
 *
 * load (base = InstPtr, offset = MemorySizeOffset)
 */
MInstruction *FunctionMirBuilder::getMemorySize() {
  return getInstanceElement(&Ctx.I32Type,
                            Ctx.getWasmMod().getLayout().MemorySizeOffset);
}

void FunctionMirBuilder::updateMemoryBaseAndSize() {
  if (MemoryBaseIdx != VariableIdx(-1)) {
    MInstruction *MemoryBase = getMemoryBase();
    createInstruction<DassignInstruction>(true, &Ctx.VoidType, MemoryBase,
                                          MemoryBaseIdx);
    // MemorySizeIdx can only be valid if MemoryBaseIdx is valid
    if (MemorySizeIdx != VariableIdx(-1)) {
      MInstruction *MemorySize = getMemorySize();
      createInstruction<DassignInstruction>(true, &Ctx.VoidType, MemorySize,
                                            MemorySizeIdx);
    }
  }
}

// ==================== Platform Feature Methods ====================

void FunctionMirBuilder::handleGasCall(Operand Delta) {
  // if instance.gas_left < 0 error; instance.gas_left -= delta;
  const auto &Layout = Ctx.getWasmMod().getLayout();
  MBasicBlock *GasExceedBB =
      getOrCreateExceptionSetBB(ErrorCode::GasLimitExceeded);
  MInstruction *GasLeft = getInstanceElement(&Ctx.I64Type, Layout.GasOffset);
  MInstruction *DeltaValue = extractOperand(Delta);
  MInstruction *ReusableDeltaValue =
      makeReusableValue(DeltaValue, &Ctx.I64Type);

  MInstruction *IsExhausted = createInstruction<CmpInstruction>(
      false, CmpInstruction::ICMP_ULT, &Ctx.I8Type, GasLeft,
      ReusableDeltaValue);
  createInstruction<BrIfInstruction>(true, Ctx, IsExhausted, GasExceedBB);
  addUniqueSuccessor(GasExceedBB);

  MInstruction *NewGasLeft = createInstruction<BinaryInstruction>(
      false, OP_sub, &Ctx.I64Type, GasLeft, DeltaValue);
  setInstanceElement(&Ctx.I64Type, NewGasLeft, Layout.GasOffset);
}

MInstruction *FunctionMirBuilder::tryFoldSignedConstDiv(MInstruction *LHS,
                                                        MInstruction *RHS,
                                                        MType *Mtype) {
  ZEN_ASSERT(LHS && RHS && Mtype);
  if (!Mtype->isInteger()) {
    return nullptr;
  }
  const auto *ConstInst = llvm::dyn_cast<ConstantInstruction>(RHS);
  if (!ConstInst) {
    return nullptr;
  }
  const auto *CI = llvm::dyn_cast<MConstantInt>(&ConstInst->getConstant());
  if (!CI) {
    return nullptr;
  }
  const llvm::APInt Divisor = CI->getValue();
  if (!Divisor.isStrictlyPositive() || !Divisor.isPowerOf2()) {
    if (!Mtype->isI32()) {
      return nullptr;
    }
    const llvm::APInt Magnitude = Divisor.abs();
    // Keep trap handling for zero and -1, and keep negative powers of two
    // (including INT_MIN) on the existing path.
    if (Magnitude.ule(1) || Magnitude.isPowerOf2()) {
      return nullptr;
    }
    MInstruction *X = makeReusableValue(LHS, Mtype);
    MInstruction *Quotient = makeSignedI32Quotient(X, Magnitude);
    if (Divisor.isNegative()) {
      return createInstruction<BinaryInstruction>(
          false, OP_sub, Mtype, createIntConstInstruction(Mtype, 0), Quotient);
    }
    return Quotient;
  }
  // Divide by a positive power of two with a bias for negative inputs.
  const unsigned ShiftAmt = Divisor.logBase2();
  if (ShiftAmt == 0) {
    return LHS;
  }
  const unsigned BitWidth = Mtype->getBitWidth();
  ZEN_ASSERT(BitWidth == 32 || BitWidth == 64);
  ZEN_ASSERT(ShiftAmt < BitWidth - 1);
  const uint64_t BiasMask = (uint64_t(1) << ShiftAmt) - 1;
  MInstruction *X = makeReusableValue(LHS, Mtype);
  MInstruction *Sign = createInstruction<BinaryInstruction>(
      false, OP_sshr, Mtype, X, createIntConstInstruction(Mtype, BitWidth - 1));
  MInstruction *Bias = createInstruction<BinaryInstruction>(
      false, OP_and, Mtype, Sign, createIntConstInstruction(Mtype, BiasMask));
  MInstruction *Biased =
      createInstruction<BinaryInstruction>(false, OP_add, Mtype, X, Bias);
  return createInstruction<BinaryInstruction>(
      false, OP_sshr, Mtype, Biased,
      createIntConstInstruction(Mtype, ShiftAmt));
}

MInstruction *FunctionMirBuilder::tryFoldSignedConstRem(MInstruction *LHS,
                                                        MInstruction *RHS,
                                                        MType *Mtype) {
  const auto *Divisor = llvm::dyn_cast<ConstantInstruction>(RHS);
  if (!Divisor) {
    return nullptr;
  }
  const auto *Int = llvm::cast<MConstantInt>(&Divisor->getConstant());
  // Interpret abs(INT_MIN) as an unsigned magnitude at the same width.
  const llvm::APInt Magnitude = Int->getValue().abs();
  if (Magnitude.isZero() || Magnitude.isOne()) {
    return nullptr;
  }
  if (!Magnitude.isPowerOf2()) {
    if (!Mtype->isI32()) {
      return nullptr;
    }
    MInstruction *X = makeReusableValue(LHS, Mtype);
    MInstruction *Quotient = makeSignedI32Quotient(X, Magnitude);
    MInstruction *Product = createInstruction<BinaryInstruction>(
        false, OP_mul, Mtype, Quotient,
        createIntConstInstruction(Mtype, Magnitude.getZExtValue()));
    return createInstruction<BinaryInstruction>(false, OP_sub, Mtype, X,
                                                Product);
  }

  // With mask = |d| - 1, bias is mask for negative x and 0 otherwise.
  // This gives a signed remainder in [-(|d|-1), |d|-1] even for INT_MIN.
  const uint64_t Mask = (Magnitude - 1).getZExtValue();
  MInstruction *X = makeReusableValue(LHS, Mtype);
  MInstruction *Sign = createInstruction<BinaryInstruction>(
      false, OP_sshr, Mtype, X,
      createIntConstInstruction(Mtype, Mtype->getBitWidth() - 1));
  MInstruction *Bias = makeReusableValue(
      createInstruction<BinaryInstruction>(
          false, OP_and, Mtype, Sign, createIntConstInstruction(Mtype, Mask)),
      Mtype);
  MInstruction *Biased =
      createInstruction<BinaryInstruction>(false, OP_add, Mtype, X, Bias);
  MInstruction *Low = createInstruction<BinaryInstruction>(
      false, OP_and, Mtype, Biased, createIntConstInstruction(Mtype, Mask));
  return createInstruction<BinaryInstruction>(false, OP_sub, Mtype, Low, Bias);
}

MInstruction *
FunctionMirBuilder::makeSignedI32Quotient(MInstruction *X,
                                          const llvm::APInt &Magnitude) {
  const auto Info = llvm::SignedDivisionByConstantInfo::get(Magnitude);
  MType *I32 = &Ctx.I32Type;
  MType *I64 = &Ctx.I64Type;
  auto Bin = [this](Opcode Op, MType *Type, MInstruction *L, MInstruction *R) {
    return createInstruction<BinaryInstruction>(false, Op, Type, L, R);
  };
  MInstruction *Wide =
      createInstruction<ConversionInstruction>(false, OP_sext, I64, X);
  MInstruction *Product =
      Bin(OP_mul, I64, Wide,
          createIntConstInstruction(I64, Info.Magic.getSExtValue()));
  const bool AddDividend = Info.Magic.isNegative();
  const unsigned ProductShift = 32 + (AddDividend ? 0 : Info.ShiftAmount);
  MInstruction *High =
      Bin(OP_sshr, I64, Product, createIntConstInstruction(I64, ProductShift));
  MInstruction *Quotient =
      createInstruction<ConversionInstruction>(false, OP_trunc, I32, High);
  if (AddDividend) {
    Quotient = Bin(OP_sshr, I32, Bin(OP_add, I32, Quotient, X),
                   createIntConstInstruction(I32, Info.ShiftAmount));
  }
  // The high product is negative iff X is negative for a positive multiplier.
  // With a negative multiplier, adding X gives the same sign test: the high
  // product is at most floor(|X| / 2) for negative X and at least -X otherwise.
  // Reading the sign from X lets the correction run alongside the multiply.
  MInstruction *Correction =
      Bin(OP_ushr, I32, X, createIntConstInstruction(I32, 31));
  return Bin(OP_add, I32, Quotient, Correction);
}

// ==================== MIR Opcode Methods ====================

Opcode FunctionMirBuilder::getBinOpcode(BinaryOperator BinOpr) {
  switch (BinOpr) {
  case BinaryOperator::BO_ADD:
    return OP_add;
  case BinaryOperator::BO_SUB:
    return OP_sub;
  case BinaryOperator::BO_MUL:
    return OP_mul;
  case BinaryOperator::BO_DIV:
    return OP_fpdiv;
  case BinaryOperator::BO_DIV_S:
    return OP_sdiv;
  case BinaryOperator::BO_DIV_U:
    return OP_udiv;
  case BinaryOperator::BO_REM_S:
    return OP_srem;
  case BinaryOperator::BO_REM_U:
    return OP_urem;
  case BinaryOperator::BO_OR:
    return OP_or;
  case BinaryOperator::BO_AND:
    return OP_and;
  case BinaryOperator::BO_XOR:
    return OP_xor;
  case BinaryOperator::BO_MIN:
    return OP_fpmin;
  case BinaryOperator::BO_MAX:
    return OP_fpmax;
  case BinaryOperator::BO_COPYSIGN:
    return OP_fpcopysign;
  case BinaryOperator::BO_SHL:
    return OP_shl;
  case BinaryOperator::BO_SHR_S:
    return OP_sshr;
  case BinaryOperator::BO_SHR_U:
    return OP_ushr;
  case BinaryOperator::BO_ROTL:
    return OP_rotl;
  case BinaryOperator::BO_ROTR:
    return OP_rotr;
  default:
    ZEN_ASSERT_TODO();
    return OP_unknown;
  }
};

Opcode FunctionMirBuilder::getUnaryOpcode(UnaryOperator UnOpr) {
  switch (UnOpr) {
  case UnaryOperator::UO_CLZ:
    return OP_clz;
  case UnaryOperator::UO_CTZ:
    return OP_ctz;
  case UnaryOperator::UO_POPCNT:
    return OP_popcnt;
  case UnaryOperator::UO_ABS:
    return OP_fpabs;
  case UnaryOperator::UO_NEG:
    return OP_fpneg;
  case UnaryOperator::UO_SQRT:
    return OP_fpsqrt;
  case UnaryOperator::UO_CEIL:
    return OP_fpround_ceil;
  case UnaryOperator::UO_FLOOR:
    return OP_fpround_floor;
  case UnaryOperator::UO_TRUNC:
    return OP_fpround_trunc;
  case UnaryOperator::UO_NEAREST:
    return OP_fpround_nearest;
  default:
    ZEN_ASSERT_TODO();
    return OP_unknown;
  }
}

} // namespace COMPILER
