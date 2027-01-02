// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_SINGLEPASS_COMMON_CODEGEN_H
#define ZEN_SINGLEPASS_COMMON_CODEGEN_H

// ============================================================================
// codegen.h
//
// define common code generator base classes for all one pass jit compilers
//
// ============================================================================

#ifdef ZEN_ENABLE_WASM_SIMD
#include "action/simd.h"
#endif
#include "singlepass/common/definitions.h"

namespace zen::singlepass {

template <typename ConcreteArgumentInfo, typename ConcreteArgumentInfoAttrs>
class ArgumentInfo {
public:
  typedef typename ConcreteArgumentInfoAttrs::DataType DataType;
  typedef typename ConcreteArgumentInfoAttrs::RegNum RegNumType;
  typedef typename ConcreteArgumentInfoAttrs::OnePassABI OnePassABI;
  typedef typename ConcreteArgumentInfoAttrs::ArchABI ArchABI;

  template <DataType Type>
  using TypeAttr = typename ConcreteArgumentInfoAttrs::template TypeAttr<Type>;

  class Argument {
  private:
    WASMType Type : 8;  // formal type
    RegNumType Reg : 8; // argument if passed by register
    uint16_t Offset;    // offset on stack if passed by stack

  public:
    Argument(WASMType Type, RegNumType Reg, uint32_t Offset)
        : Type(Type), Reg(Reg), Offset(Offset) {
      ZEN_ASSERT((Offset >> 16) == 0);
    }

    WASMType getType() const { return Type; }
    RegNumType getRegNum() const { return Reg; }
    bool inReg() const { return Reg != OnePassABI::InvalidParamReg; }
    uint32_t getOffset() const { return Offset; }
  };

  ArgumentInfo(TypeEntry *Type) {
    ZEN_ASSERT(Type);
    uint32_t ArgNum = Type->NumParams;
    RetType = Type->getNativeReturnType();
    uint32_t GpNum = 0;
    uint32_t FpNum = 0;
    uint32_t StkSize = OnePassABI::ActualStackOffset;
    Arguments.reserve(ArgNum + 1); // reserve 1 more for instance

    // instance
    layoutArgument<WASMType::I64>(GpNum, StkSize);

    if (ArgNum == 0) {
      NumGpRegs = GpNum;
      NumFpRegs = 0;
      StackSize = StkSize;
      return;
    }

    const WASMType *ParamTypes = Type->getParamTypes();
    for (uint32_t I = 0; I < ArgNum; ++I) {
      switch (ParamTypes[I]) {
      case WASMType::I32:
        layoutArgument<WASMType::I32>(GpNum, StkSize);
        break;
      case WASMType::I64:
        layoutArgument<WASMType::I64>(GpNum, StkSize);
        break;
      case WASMType::F32:
        layoutArgument<WASMType::F32>(FpNum, StkSize);
        break;
#ifdef ZEN_ENABLE_WASM_SIMD
      case WASMType::V128:
        layoutArgument<WASMType::V128>(FpNum, StkSize);
        break;
#endif
      case WASMType::F64:
        layoutArgument<WASMType::F64>(FpNum, StkSize);
        break;
      default:
        ZEN_ABORT();
      }
    }
    NumGpRegs = GpNum;
    NumFpRegs = FpNum;
    StkSize = ZEN_ALIGN(StkSize, ArchABI::FpRegWidth);
    StackSize = StkSize;
  }

  WASMType getReturnType() const { return RetType; }
  uint32_t getStackSize() const { return StackSize; }

  typedef typename std::vector<Argument>::const_reverse_iterator
      ConstReverseIterator;
  typedef typename std::vector<Argument>::const_iterator ConstIterator;

  ConstIterator cbegin() const { return Arguments.cbegin(); }
  ConstIterator cend() const { return Arguments.cend(); }
  ConstReverseIterator crbegin() const { return Arguments.crbegin(); }
  ConstReverseIterator crend() const { return Arguments.crend(); }
  uint32_t size() const { return Arguments.size(); }
  const Argument &front() const { return Arguments.front(); }
  const Argument &at(uint32_t Index) const { return Arguments[Index]; }

private:
  ConcreteArgumentInfo &self() {
    return static_cast<ConcreteArgumentInfo &>(*this);
  }

  template <WASMType Type>
  void layoutArgument(uint32_t &RegNum, uint32_t &StkSize) {
    constexpr DataType DataType =
        ConcreteArgumentInfo::getDataTypeFromWASMType(Type);

    if (RegNum < OnePassABI::template getNumParamRegs<DataType>()) {
      // in register
      auto Reg = OnePassABI::template getParamRegNum<DataType>(RegNum);
      ++RegNum;
      Arguments.emplace_back(Type, Reg, 1);
    } else {
      constexpr uint32_t Align = TypeAttr<DataType>::StackAlign;
      ZEN_STATIC_ASSERT((Align & (Align - 1)) == 0);
      StkSize = ZEN_ALIGN(StkSize, Align);
      Arguments.emplace_back(Type, OnePassABI::InvalidParamReg, StkSize);
      StkSize += Align;
    }
  }

  std::vector<Argument> Arguments;
  uint8_t NumGpRegs;
  uint8_t NumFpRegs;
  uint16_t StackSize;
  WASMType RetType : 8;
};

constexpr uint32_t InvalidLabelId = asmjit::Globals::kInvalidId;

struct FunctionState {
  // when process wasm trap by software,
  // _exception_exit_label means block label to return current wasm func to
  // parent when process wasm trap by CPU-trap, _exception_exit_label means
  // block label to use cpu trap to exit current wasm function
  uint32_t ExceptionExitLabel = InvalidLabelId;
  std::map<ErrorCode, asmjit::Label> ExceptLabels;

  int32_t FrameSizePatchOffset = -1;
  int32_t GasCheckPatchOffset = -1;
#if defined(ZEN_BUILD_TARGET_X86_64) && !defined(ZEN_ENABLE_DWASM)
  bool BranchToExit = false;
#endif
};

#define _ ASM.Assembler().

template <typename ConcreteCodeGen, typename ConcreteCodeGenAttrs>
class OnePassCodeGen {
public:
  typedef JITCompilerContext CompilerContext;
  typedef typename ConcreteCodeGenAttrs::ArgumentInfo ArgumentInfo;
  typedef typename ConcreteCodeGenAttrs::Operand Operand;
  typedef typename ConcreteCodeGenAttrs::VMState VMState;
  typedef typename ConcreteCodeGenAttrs::Assembler Assembler;
  typedef typename ConcreteCodeGenAttrs::OnePassDataLayout OnePassDataLayout;
  typedef typename ConcreteCodeGenAttrs::CodePatcher CodePatcher;
  typedef typename ConcreteCodeGenAttrs::OnePassABI OnePassABI;
  typedef typename ConcreteCodeGenAttrs::ArchABI ArchABI;
  typedef typename ConcreteCodeGenAttrs::RegNum RegNum;
  typedef typename ConcreteCodeGenAttrs::GP GP;
  typedef typename ConcreteCodeGenAttrs::FP FP;
  typedef typename ConcreteCodeGenAttrs::DataType DataType;
  typedef typename ConcreteCodeGenAttrs::Mem Mem;
  typedef typename ConcreteCodeGenAttrs::RegClass RegClass;

  template <DataType Type>
  using TypeAttr = typename ConcreteCodeGenAttrs::template TypeAttr<Type>;

  static constexpr DataType I32 = ConcreteCodeGenAttrs::I32;
  static constexpr DataType F32 = ConcreteCodeGenAttrs::F32;
  static constexpr DataType I64 = ConcreteCodeGenAttrs::I64;
  static constexpr DataType F64 = ConcreteCodeGenAttrs::F64;
  static constexpr DataType V128 = ConcreteCodeGenAttrs::V128;

  static constexpr uint32_t GlobalBaseOffset =
      offsetof(Instance, GlobalVarData);
  static constexpr uint32_t MemoriesOffset = offsetof(Instance, Memories);
  static constexpr uint32_t MemoryBaseOffset =
      offsetof(MemoryInstance, MemBase);
  static constexpr uint32_t MemorySizeOffset =
      offsetof(MemoryInstance, MemSize);
  static constexpr uint32_t MemoryPagesOffset =
      offsetof(MemoryInstance, CurPages);
  static constexpr uint32_t TablesOffset = offsetof(Instance, Tables);
  static constexpr uint32_t TableSizeOffset = offsetof(TableInstance, CurSize);
  static constexpr uint32_t TableBaseOffset = offsetof(TableInstance, Elements);
  static constexpr uint32_t FunctionTypesOffset =
      offsetof(Instance, FuncTypeIdxs);
  static constexpr uint32_t FunctionPointersOffset =
      offsetof(Instance, JITFuncPtrs);
  static constexpr uint32_t ExceptionOffset = offsetof(Instance, Err.ErrCode);
  static constexpr uint32_t StackBoundaryOffset =
      offsetof(Instance, JITStackBoundary);
  static constexpr uint32_t GasLeftOffset = offsetof(Instance, Gas);
#ifdef ZEN_ENABLE_DWASM
  static constexpr uint32_t InHostApiOffset = offsetof(Instance, InHostAPI);
  static constexpr uint32_t InHostApiSize = sizeof(Instance::InHostAPI);
#endif

  // for control instructions
  enum class CtrlBlockKind : uint8_t { FUNC_ENTRY, BLOCK, LOOP, IF };

  // Record each nested block
  class BlockInfo {
  public:
    BlockInfo(CtrlBlockKind Kind, Operand Result, uint32_t Label,
              uint32_t StackSize)
        : Kind(Kind), Label(Label), StackSize(StackSize) {
      if (Result.getType() != WASMType::VOID) {
        Results.push_back(Result);
      }
    }

    BlockInfo(CtrlBlockKind Kind, std::vector<Operand> Params,
              std::vector<Operand> Results, std::vector<Operand> EntryTempMem,
              uint32_t Label, uint32_t StackSize)
        : Kind(Kind), Params(std::move(Params)), Results(std::move(Results)),
          EntryTempMem(std::move(EntryTempMem)), Label(Label),
          StackSize(StackSize) {}

    // Get block kind
    CtrlBlockKind getKind() const { return Kind; }

    void forwardResult(Operand Value) {
      ZEN_ASSERT(Results.size() == 1);
      Results[0] = Value;
    }

    Operand getResult() const {
      return Results.empty() ? Operand() : Results[0];
    }

    // Get block WASM type (first result, or VOID)
    WASMType getType() const {
      return Results.empty() ? WASMType::VOID : Results[0].getType();
    }

    uint32_t getParamCount() const {
      return static_cast<uint32_t>(Params.size());
    }

    uint32_t getResultCount() const {
      return static_cast<uint32_t>(Results.size());
    }

    uint32_t getBranchCount(bool JumpBack) const {
      return JumpBack ? getParamCount() : getResultCount();
    }

    WASMType getBranchType(bool JumpBack, uint32_t I) const {
      return JumpBack ? Params[I].getType() : Results[I].getType();
    }

    const std::vector<Operand> &getParams() const { return Params; }
    const std::vector<Operand> &getResults() const { return Results; }
    const std::vector<Operand> &getEntryTempMem() const { return EntryTempMem; }

    // Get label associated with the block
    uint32_t getLabel() const { return Label; }

    uint32_t &branchTableLabel() { return BranchTableLabel; }

    // Get native stack size associated with the block
    uint32_t getStackSize() const { return StackSize; }

    // Get label associated with the else block of an if-block
    uint32_t getElseLabel() const {
      ZEN_ASSERT(Kind == CtrlBlockKind::IF);
      return Label + 1;
    }

    void setHasElseLabel() { HasElseLabel = true; }

    bool hasElseLabel() const { return HasElseLabel; }

    void setReachable(bool V) { Reachable = V; }

    bool reachable() const { return Reachable; }

  private:
    CtrlBlockKind Kind;
    bool HasElseLabel = false;
    bool Reachable = true;
    uint32_t BranchTableLabel = InvalidLabelId;
    std::vector<Operand> Params;
    std::vector<Operand> Results;
    std::vector<Operand> EntryTempMem;
    uint32_t Label;
    uint32_t StackSize;
  };

  OnePassCodeGen(asmjit::CodeHolder *Code, OnePassDataLayout &Layout,
                 CodePatcher &Patcher, JITCompilerContext *Ctx)
      : ASM(Code), Layout(Layout), Patcher(Patcher), ABI(Layout.getABI()),
        Ctx(Ctx) {
    Stack.reserve(16);
  }

  // Initialize before handle the function
  void initFunction(JITCompilerContext *Ctx) {
    TypeEntry *Type = Ctx->FuncType;
    // Initialize function state
    CurFuncState = FunctionState();

    // Initialize stack layout
#ifdef ZEN_BUILD_TARGET_AARCH64
    if (!Ctx->SelfContainedABI)
#endif
      Patcher.initFunction(Ctx->Func, Ctx->InternalFuncIdx);

    // Initialize stack layout
    Layout.initFunction(Ctx);

    // Call impl's initFunction at first
    self().emitProlog(Ctx);

    // Save parameters in reg to stack
    saveParamReg(Type->NumParams);

    ZEN_ASSERT(Stack.size() == 0);

    if (Type->NumReturns > 1) {
      std::vector<Operand> Results;
      for (uint32_t I = 0; I < Type->NumReturns; ++I) {
        Results.push_back(getTempStackOperand(Type->getReturnTypes()[I]));
      }
      Stack.emplace_back(CtrlBlockKind::FUNC_ENTRY, std::vector<Operand>{},
                         std::move(Results), std::vector<Operand>{},
                         createLabel(), 0);
      return;
    }
    WASMType RetType = Type->getNativeReturnType();
    // Use stack operand instead of register operand, as return values of
    // function/block have relatively long lifetime and may hold registers
    // for too long.
    auto Res =
        (RetType == WASMType::VOID) ? Operand() : getTempStackOperand(RetType);
    Stack.emplace_back(CtrlBlockKind::FUNC_ENTRY, Res, createLabel(), 0);
  }

  // finalize after handle the function
  void finalizeFunctionBase() {
    ZEN_ASSERT(Stack.size() == 0);

    uint32_t GotExcept = InvalidLabelId;
    for (const auto &P : CurFuncState.ExceptLabels) {
      _ bind(P.second);
      movImm<I32>(ABI.template getParamRegNum<I32, 1>(),
                  static_cast<uint32_t>(P.first));
      if (P.first == ErrorCode::GasLimitExceeded) {
        self().clearGasVal(); // clear remaining gas
      }

      if (GotExcept == InvalidLabelId) {
        GotExcept = createLabel();
      }
      self().branch(GotExcept);
    }

    if (GotExcept != InvalidLabelId) {
      bindLabel(GotExcept);
#ifdef ZEN_ENABLE_CPU_EXCEPTION
      // The C++ trap helper may use the gas register before raising SIGILL.
      self().saveGasVal();
#endif
      mov<I64>(ABI.template getParamRegNum<I64, 0>(), ABI.getModuleInst());
      self().callAbsolute(uintptr_t(Instance::triggerInstanceExceptionOnJIT));

      if (CurFuncState.ExceptionExitLabel == InvalidLabelId) {
        CurFuncState.ExceptionExitLabel = createLabel();
      }
      self().branch(CurFuncState.ExceptionExitLabel);
    }

#ifdef ZEN_BUILD_TARGET_X86_64
    self().prepareOSRStubs();
#endif

    if (CurFuncState.ExceptionExitLabel != InvalidLabelId) {
      bindLabel(CurFuncState.ExceptionExitLabel);

      self().setException();
#ifdef ZEN_ENABLE_CPU_EXCEPTION
      self().saveGasVal();
      mov<I64>(ABI.template getParamRegNum<I64, 0>(), ABI.getModuleInst());
      self().callAbsolute(uintptr_t(Instance::throwInstanceExceptionOnJIT));
#else
      if (Layout.getNumReturns() == 1) {
        self().emitEpilog(getReturnRegOperand(Layout.getReturnType(0)));
      } else {
        self().emitEpilog(Operand());
      }
#endif // ZEN_ENABLE_CPU_EXCEPTION
    }

    self().finalizeFunction();

    // clear stack layout
    Layout.finalizeFunction();
  }

  // release operand and make the register/stack space available for reuse
  void releaseOperand(Operand Opnd) {
    if (!Opnd.isTempReg() && !Opnd.isTempMem()) {
      return;
    }
    Layout.releaseOperand(Opnd);
  }

  template <uint32_t TempRegIndex = ScopedTempReg0>
  void makeAssignment(WASMType Type, Operand LHS, Operand RHS) {
    ZEN_ASSERT(LHS.getType() == Type);
    ZEN_ASSERT(RHS.getType() == Type);
    ZEN_ASSERT(LHS.isReg() || LHS.isMem());
    switch (Type) {
    case WASMType::I32:
      mov<I32, TempRegIndex>(LHS, RHS);
      break;
    case WASMType::I64:
      mov<I64, TempRegIndex>(LHS, RHS);
      break;
    case WASMType::F32:
      mov<F32, TempRegIndex>(LHS, RHS);
      break;
#ifdef ZEN_ENABLE_WASM_SIMD
    case WASMType::V128:
      mov<V128, TempRegIndex>(LHS, RHS);
      break;
#endif
    case WASMType::F64:
      mov<F64, TempRegIndex>(LHS, RHS);
      break;
    default:
      // ZEN_ASSERT_TODO();
      throw getError(ErrorCode::TypeMismatch);
    }
  }

  // ==================== Block Methods ====================

  BlockInfo &getBlockInfo(uint32_t Level) {
    ZEN_ASSERT(Level < Stack.size());
    return Stack[Stack.size() - Level - 1];
  }

  BlockInfo &getCurrentBlockInfo() {
    ZEN_ASSERT(!Stack.empty());
    return Stack.back();
  }

  // ==================== Control Instruction Handlers ====================

  void handleUnreachable() { self().handleUnreachableImpl(); }

  void assignOperands(const std::vector<Operand> &Dsts,
                      const std::vector<Operand> &Srcs,
                      bool NeedsStaging = true) {
    const size_t Count = Dsts.size();
    ZEN_ASSERT(Srcs.size() == Count);
    if (Count == 0) {
      return;
    }
    if (Count == 1 || !NeedsStaging) {
      for (size_t I = 0; I < Count; ++I) {
        makeAssignment<ScopedTempReg0>(Dsts[I].getType(), Dsts[I], Srcs[I]);
      }
      return;
    }
    // Stage through fresh temp slots so parallel copies cannot alias (e.g.
    // swapping loop params on `br 0`). Modeled after Wasmtime Winch/Cranelift.
    std::vector<Operand> Staging(Count);
    for (size_t I = 0; I < Count; ++I) {
      Staging[I] = getTempStackOperand(Dsts[I].getType());
      makeAssignment<ScopedTempReg0>(Dsts[I].getType(), Staging[I], Srcs[I]);
    }
    for (size_t I = 0; I < Count; ++I) {
      makeAssignment<ScopedTempReg0>(Dsts[I].getType(), Dsts[I], Staging[I]);
    }
    for (int32_t I = static_cast<int32_t>(Count) - 1; I >= 0; --I) {
      releaseOperand(Staging[I]);
    }
  }

  void allocateBlockSlots(const TypeEntry *Type,
                          const std::vector<Operand> &EntryParams,
                          std::vector<Operand> &ResultSlots,
                          std::vector<Operand> &ParamSlots,
                          std::vector<Operand> &EntryTempMem) {
    const uint32_t NumReturns = Type->NumReturns;
    const WASMType *ReturnTypes = Type->getReturnTypes();
    ResultSlots.reserve(NumReturns);
    for (uint32_t I = 0; I < NumReturns; ++I) {
      ResultSlots.push_back(getTempStackOperand(ReturnTypes[I]));
    }
    const uint32_t NumParams = Type->NumParams;
    const WASMType *ParamTypes = Type->getParamTypes();
    ZEN_ASSERT(EntryParams.size() == NumParams);
    ParamSlots.reserve(NumParams);
    for (uint32_t I = 0; I < NumParams; ++I) {
      ParamSlots.push_back(getTempStackOperand(ParamTypes[I]));
    }
    for (uint32_t I = 0; I < NumParams; ++I) {
      makeAssignment<ScopedTempReg0>(ParamTypes[I], ParamSlots[I],
                                     EntryParams[I]);
    }
    // Defer entry FLAG_TEMP_MEM releases until block exit to preserve
    // OnePassDataLayout's strict LIFO stack allocator invariant.
    for (uint32_t I = 0; I < NumParams; ++I) {
      if (EntryParams[I].isTempReg()) {
        releaseOperand(EntryParams[I]);
      } else if (EntryParams[I].isTempMem()) {
        EntryTempMem.push_back(EntryParams[I]);
      }
    }
  }

  void pushParamCopies(const std::vector<Operand> &ParamSlots,
                       std::vector<Operand> &OutPushedParams) {
    OutPushedParams.reserve(ParamSlots.size());
    for (const Operand &Param : ParamSlots) {
      Operand Copy = getTempStackOperand(Param.getType());
      makeAssignment<ScopedTempReg0>(Param.getType(), Copy, Param);
      OutPushedParams.push_back(Copy);
    }
  }

  void assignBlockResults(const BlockInfo &Info,
                          const std::vector<Operand> &Vals,
                          bool ReleaseSources) {
#if defined(ZEN_BUILD_TARGET_X86_64) && !defined(ZEN_ENABLE_DWASM)
    // A unique fallthrough into the function epilog needs no join slot.
    // Transfer ownership of the result temporary to the function block.
    if (Info.getKind() == CtrlBlockKind::FUNC_ENTRY && ReleaseSources &&
        !CurFuncState.BranchToExit && Vals.size() == 1 && Vals[0].isTempReg()) {
      ZEN_ASSERT(&Info == &Stack.back());
      releaseOperand(Info.getResult());
      Stack.back().forwardResult(Vals[0]);
      return;
    }
#endif
    assignOperands(Info.getResults(), Vals, /*NeedsStaging=*/true);
    if (ReleaseSources) {
      for (int32_t I = static_cast<int32_t>(Vals.size()) - 1; I >= 0; --I) {
        releaseOperand(Vals[I]);
      }
    }
  }

  void assignBranchValues(const BlockInfo &Info, bool JumpBack,
                          const std::vector<Operand> &Vals) {
#if defined(ZEN_BUILD_TARGET_X86_64) && !defined(ZEN_ENABLE_DWASM)
    if (Info.getKind() == CtrlBlockKind::FUNC_ENTRY)
      CurFuncState.BranchToExit = true;
#endif
    assignOperands(JumpBack ? Info.getParams() : Info.getResults(), Vals,
                   /*NeedsStaging=*/true);
  }

  void handleBlock(WASMType Type, uint32_t Estack) {
    uint32_t Label = createLabel();
    auto Res = (Type == WASMType::VOID) ? Operand() : getTempStackOperand(Type);
    Stack.push_back(BlockInfo(CtrlBlockKind::BLOCK, Res, Label, Estack));
  }

  void handleBlock(const TypeEntry *Type,
                   const std::vector<Operand> &EntryParams, uint32_t Estack,
                   std::vector<Operand> &OutPushedParams) {
    uint32_t Label = createLabel();
    std::vector<Operand> ResultSlots, ParamSlots, EntryTempMem;
    allocateBlockSlots(Type, EntryParams, ResultSlots, ParamSlots,
                       EntryTempMem);
    pushParamCopies(ParamSlots, OutPushedParams);
    Stack.emplace_back(CtrlBlockKind::BLOCK, std::move(ParamSlots),
                       std::move(ResultSlots), std::move(EntryTempMem), Label,
                       Estack);
  }

  void handleLoop(WASMType Type, uint32_t Estack) {
    uint32_t Label = createLabel();
    auto Res = (Type == WASMType::VOID) ? Operand() : getTempStackOperand(Type);
    Stack.push_back(BlockInfo(CtrlBlockKind::LOOP, Res, Label, Estack));
#if defined(ZEN_BUILD_TARGET_X86_64) && defined(ZEN_ENABLE_MULTIPASS_JIT) &&   \
    !defined(ZEN_ENABLE_DWASM)
    if (Estack)
      self().emitLoopEntryCounter();
#endif
    bindLabel(Label);
    self().onLoopHeader(Estack, false);
  }

  void handleLoop(const TypeEntry *Type,
                  const std::vector<Operand> &EntryParams, uint32_t Estack,
                  std::vector<Operand> &OutPushedParams) {
    uint32_t Label = createLabel();
    std::vector<Operand> ResultSlots, ParamSlots, EntryTempMem;
    allocateBlockSlots(Type, EntryParams, ResultSlots, ParamSlots,
                       EntryTempMem);
    Stack.emplace_back(CtrlBlockKind::LOOP, std::move(ParamSlots),
                       std::move(ResultSlots), std::move(EntryTempMem), Label,
                       Estack);
    bindLabel(Label);
    self().onLoopHeader(Estack, Type->NumParams > 0 || Type->NumReturns > 1);
    pushParamCopies(Stack.back().getParams(), OutPushedParams);
  }

  void handleIf(Operand Op, WASMType Type, uint32_t Estack) {
    uint32_t Label = createLabel();
    uint32_t ElseLabel = createLabel();
    ZEN_ASSERT(ElseLabel == Label + 1);
    auto Res = (Type == WASMType::VOID) ? Operand() : getTempStackOperand(Type);
    Stack.push_back(BlockInfo(CtrlBlockKind::IF, Res, Label, Estack));
    self().branchFalse(Op, ElseLabel);
  }

  void handleIf(Operand Cond, const TypeEntry *Type,
                const std::vector<Operand> &EntryParams, uint32_t Estack,
                std::vector<Operand> &OutPushedParams) {
    uint32_t Label = createLabel();
    uint32_t ElseLabel = createLabel();
    ZEN_ASSERT(ElseLabel == Label + 1);
    std::vector<Operand> ResultSlots, ParamSlots, EntryTempMem;
    allocateBlockSlots(Type, EntryParams, ResultSlots, ParamSlots,
                       EntryTempMem);
    self().branchFalse(Cond, ElseLabel);
    if (Cond.isTempReg()) {
      releaseOperand(Cond);
    } else if (Cond.isTempMem()) {
      EntryTempMem.push_back(Cond);
    }
    pushParamCopies(ParamSlots, OutPushedParams);
    Stack.emplace_back(CtrlBlockKind::IF, std::move(ParamSlots),
                       std::move(ResultSlots), std::move(EntryTempMem), Label,
                       Estack);
  }

  // else block in if-block
  // if (!cond) goto else_label;
  //    ...
  //    goto label;
  // else_label:
  //    ...
  // label:
  void handleElse(const BlockInfo &Info,
                  std::vector<Operand> &OutPushedParams) {
    ZEN_ASSERT(Stack.size() > 0);
    ZEN_ASSERT(&Info == &Stack.back());
    ZEN_ASSERT(Info.getKind() == CtrlBlockKind::IF);
    ZEN_ASSERT(Info.getElseLabel() != 0);
    // jump from end of then block to end of if
    self().branch(Info.getLabel());
    // bind else label
    bindLabel(Info.getElseLabel());
    // set else label emitted
    Stack.back().setHasElseLabel();
    pushParamCopies(Info.getParams(), OutPushedParams);
  }

  void handleEnd(const BlockInfo &Info, std::vector<Operand> &OutResults) {
    ZEN_ASSERT(Stack.size() > 0);
    ZEN_ASSERT(&Info == &Stack.back());
    CtrlBlockKind Kind = Info.getKind();
    // bind else label for IF if no else block
    if (Kind == CtrlBlockKind::IF && !Info.hasElseLabel()) {
      if (!Info.getParams().empty()) {
        // Balanced `if` without `else`: `then` skips the false-path copy stub.
        if (Info.reachable()) {
          self().branch(Info.getLabel());
        }
        bindLabel(Info.getElseLabel());
        assignOperands(Info.getResults(), Info.getParams(),
                       /*NeedsStaging=*/true);
      } else {
        bindLabel(Info.getElseLabel());
      }
    }
    // bind label to end of block for BLOCK/IF/FUNC
    if (Kind != CtrlBlockKind::LOOP) {
      bindLabel(Info.getLabel());
    }
    const auto &Params = Info.getParams();
    for (int32_t I = static_cast<int32_t>(Params.size()) - 1; I >= 0; --I) {
      releaseOperand(Params[I]);
    }
    OutResults = Info.getResults();
    if (OutResults.empty()) {
      const auto &EntryTempMem = Info.getEntryTempMem();
      for (int32_t I = static_cast<int32_t>(EntryTempMem.size()) - 1; I >= 0;
           --I) {
        releaseOperand(EntryTempMem[I]);
      }
    }
    Stack.pop_back();
  }

  void handleBranch(uint32_t Level, const BlockInfo &Info) {
    ZEN_ASSERT(Level < Stack.size());
    ZEN_ASSERT(&Info == &Stack[Stack.size() - Level - 1]);
    self().branch(Info.getLabel());
  }

  void handleBranchIf(Operand Op, uint32_t Level, const BlockInfo &Info) {
    ZEN_ASSERT(Level < Stack.size());
    ZEN_ASSERT(&Info == &Stack[Stack.size() - Level - 1]);
    // if (opnd) goto label;
    self().branchTrue(Op, Info.getLabel());
  }

  void handleBranchTable(Operand Index, const std::vector<Operand> &StackTops,
                         const std::vector<uint32_t> &Levels) {
    ZEN_ASSERT(!Levels.empty());
#if defined(ZEN_BUILD_TARGET_X86_64) && !defined(ZEN_ENABLE_DWASM)
    // Tables use their own parallel copies. Conservatively retain the slot.
    CurFuncState.BranchToExit = true;
#endif
    if (Levels.size() == 1) {
      const auto &Info = getBlockInfo(Levels.front());
      const bool JumpBack = (Info.getKind() == CtrlBlockKind::LOOP);
      assignBranchValues(Info, JumpBack, StackTops);
      self().branch(Info.getLabel());
      return;
    }

    std::vector<Operand> Staging;
    if (!StackTops.empty()) {
      Staging.resize(StackTops.size());
      for (size_t I = 0; I < StackTops.size(); ++I) {
        Staging[I] = getTempStackOperand(StackTops[I].getType());
        makeAssignment<ScopedTempReg0>(StackTops[I].getType(), Staging[I],
                                       StackTops[I]);
      }
    }

    std::vector<uint32_t> Labels;
    Labels.reserve(Levels.size());
    // Share the branch stub for entries that target the same block.
    // Use the target's control record as scratch space for this table.
    std::vector<uint32_t> TargetDepths;
    for (uint32_t Level : Levels) {
      uint32_t &Label = getBlockInfo(Level).branchTableLabel();
      if (Label == InvalidLabelId) {
        Label = createLabel();
        TargetDepths.push_back(Level);
      }
      Labels.push_back(Label);
    }
    self().handleBranchTableImpl(Index, Labels);

    for (uint32_t Level : TargetDepths) {
      auto &Info = getBlockInfo(Level);
      bindLabel(Info.branchTableLabel());
      Info.branchTableLabel() = InvalidLabelId;
      const bool JumpBack = (Info.getKind() == CtrlBlockKind::LOOP);
      const auto &Dsts = JumpBack ? Info.getParams() : Info.getResults();
      if (!Dsts.empty()) {
        assignOperands(Dsts, Staging, /*NeedsStaging=*/false);
      }
      self().branch(Info.getLabel());
    }

    for (int32_t I = static_cast<int32_t>(Staging.size()) - 1; I >= 0; --I) {
      releaseOperand(Staging[I]);
    }
  }

  Operand resultSlot(uint32_t Index, WASMType Type) {
    return Operand(Type, ABI.getGlobalDataBase(),
                   Ctx->Mod->getLayout().resultOffset(Index),
                   Operand::FLAG_NONE);
  }

  Operand loadResult(uint32_t Index, WASMType Type) {
    Operand Ret = getTempOperand(Type);
    makeAssignment(Type, Ret, resultSlot(Index, Type));
    return Ret;
  }

  void storeResult(uint32_t Index, Operand Value) {
    makeAssignment(Value.getType(), resultSlot(Index, Value.getType()), Value);
  }

  void handleReturn(Operand Opnd) { self().handleReturnImpl(Opnd); }

  Operand handleCall(uint32_t FuncIdx, uintptr_t Target, bool IsImport,
                     bool FarCall, const ArgumentInfo &ArgInfo,
                     const std::vector<Operand> &Arg) {
    return self().handleCallImpl(FuncIdx, Target, IsImport, FarCall, ArgInfo,
                                 Arg);
  }

  Operand handleCallIndirect(uint32_t TypeIdx, Operand Callee, uint32_t TblIdx,
                             const ArgumentInfo &ArgInfo,
                             const std::vector<Operand> &Arg) {
    return self().handleCallIndirectImpl(TypeIdx, Callee, TblIdx, ArgInfo, Arg);
  }

  // ==================== Parametric Instruction Handlers ====================

  Operand handleSelect(Operand Cond, Operand LHS, Operand RHS) {
    return self().handleSelectImpl(Cond, LHS, RHS);
  }

  // ==================== Variable Instruction Handlers ====================

  Operand getLocalForUpdate(uint32_t LocalIdx) {
    return Layout.getLocal(LocalIdx);
  }

  Operand handleGetLocal(uint32_t LocalIdx) {
    return copyToTemp(Layout.getLocal(LocalIdx));
  }

  Operand copyToTemp(Operand Val) {
    auto Ret = getTempOperand(Val.getType());
    makeAssignment<ScopedTempReg0>(Val.getType(), Ret, Val);
    return Ret;
  }

  void handleSetLocal(uint32_t LocalIdx, Operand Val) {
    auto Local = Layout.getLocal(LocalIdx);
    ZEN_ASSERT(Local.getType() == Val.getType());
    if (Local.isReg() && Val.isReg() && Local.getReg() == Val.getReg() &&
        (Val.getType() == WASMType::F32 || Val.getType() == WASMType::F64))
      return;
    makeAssignment<ScopedTempReg0>(Local.getType(), Local, Val);
  }

  Operand globalOperand(uint32_t GlobalIdx) {
    auto Slot = Layout.getGlobal(ABI.getGlobalDataBase(), GlobalIdx);
#ifdef ZEN_ENABLE_WASM_SIMD
    if (Slot.getType() == WASMType::V128) {
      // Registration can redirect a vector global after compilation.
      const auto &InstLayout = Ctx->Mod->getLayout();
      const auto Offset = InstLayout.GlobalVarBaseOffset -
                          InstLayout.GlobalInstancesSize +
                          GlobalIdx * sizeof(runtime::GlobalInstance) +
                          offsetof(runtime::GlobalInstance, Address);
      auto Addr = Layout.template getScopedTemp<I64, ScopedTempReg1>();
      mov<I64>(Addr, Operand(WASMType::I64, ABI.getModuleInst(), Offset,
                             Operand::FLAG_NONE));
      return Operand(WASMType::V128, Addr, 0, Operand::FLAG_NONE);
    }
#endif
    return Slot;
  }

  Operand handleGetGlobal(uint32_t GlobalIdx) {
    auto Val = globalOperand(GlobalIdx);
    auto Ret = getTempOperand(Val.getType());
    makeAssignment<ScopedTempReg0>(Val.getType(), Ret, Val);
    return Ret;
  }

  void handleSetGlobal(uint32_t GlobalIdx, Operand Val) {
    auto Local = globalOperand(GlobalIdx);
    ZEN_ASSERT(Local.getType() == Val.getType());
    makeAssignment<ScopedTempReg0>(Local.getType(), Local, Val);
  }

  // ==================== Memory Instruction Handlers ====================

  // Load from memory in SrcType and extend to DestType
  template <WASMType DestType, WASMType SrcType, bool Sext>
  Operand handleLoad(Operand Base, uint32_t Offset, uint32_t Align) {
    return self().template handleLoadImpl<DestType, SrcType, Sext>(Base, Offset,
                                                                   Align);
  }

  // Store to memory in DestType
  template <WASMType DestType>
  void handleStore(Operand Value, Operand Base, uint32_t Offset,
                   uint32_t Align) {
    self().template handleStoreImpl<DestType>(Value, Base, Offset, Align);
  }

  Operand handleMemorySize() { return self().handleMemorySizeImpl(); }

#ifdef ZEN_ENABLE_WASM_SIMD
  Operand handleSIMD(const action::simd::Instruction &Inst, Operand *Args) {
    Operand Result;
    auto Left = Layout.template getScopedTemp<V128, ScopedTempReg0>();
    auto Right = Layout.template getScopedTemp<V128, ScopedTempReg1>();
    auto L = Layout.template getScopedTempReg<V128, ScopedTempReg0>();
    auto R = Layout.template getScopedTempReg<V128, ScopedTempReg1>();
#ifdef ZEN_BUILD_TARGET_X86_64
#define PACKED_OP(X86, ARM, Shape) _ X86(L, R)
#else
#define PACKED_OP(X86, ARM, Shape) _ ARM(L.Shape(), L.Shape(), R.Shape())
#endif
#define PACKED_BINARY(Name, X86, ARM, Shape)                                   \
  case action::simd::Name:                                                     \
    mov<V128>(Left, Args[0]);                                                  \
    mov<V128>(Right, Args[1]);                                                 \
    PACKED_OP(X86, ARM, Shape);                                                \
    Result = getTempOperand(WASMType::V128);                                   \
    mov<V128>(Result, Left);                                                   \
    return Result
    switch (Inst.Opcode) {
      PACKED_BINARY(V128_AND, pand, and_, b16);
      PACKED_BINARY(V128_OR, por, orr, b16);
      PACKED_BINARY(V128_XOR, pxor, eor, b16);
      PACKED_BINARY(I16X8_MUL, pmullw, mul, h8);
      PACKED_BINARY(I8X16_ADD, paddb, add, b16);
      PACKED_BINARY(I8X16_ADD_SAT_S, paddsb, sqadd, b16);
      PACKED_BINARY(I8X16_ADD_SAT_U, paddusb, uqadd, b16);
      PACKED_BINARY(I8X16_SUB, psubb, sub, b16);
      PACKED_BINARY(I8X16_SUB_SAT_S, psubsb, sqsub, b16);
      PACKED_BINARY(I8X16_SUB_SAT_U, psubusb, uqsub, b16);
      PACKED_BINARY(I8X16_EQ, pcmpeqb, cmeq, b16);
      PACKED_BINARY(I8X16_GT_S, pcmpgtb, cmgt, b16);
      PACKED_BINARY(I16X8_ADD, paddw, add, h8);
      PACKED_BINARY(I16X8_ADD_SAT_S, paddsw, sqadd, h8);
      PACKED_BINARY(I16X8_ADD_SAT_U, paddusw, uqadd, h8);
      PACKED_BINARY(I16X8_SUB, psubw, sub, h8);
      PACKED_BINARY(I16X8_SUB_SAT_S, psubsw, sqsub, h8);
      PACKED_BINARY(I16X8_SUB_SAT_U, psubusw, uqsub, h8);
      PACKED_BINARY(I16X8_EQ, pcmpeqw, cmeq, h8);
      PACKED_BINARY(I16X8_GT_S, pcmpgtw, cmgt, h8);
      PACKED_BINARY(I32X4_ADD, paddd, add, s4);
      PACKED_BINARY(I32X4_SUB, psubd, sub, s4);
      PACKED_BINARY(I32X4_EQ, pcmpeqd, cmeq, s4);
      PACKED_BINARY(I32X4_GT_S, pcmpgtd, cmgt, s4);
      PACKED_BINARY(I64X2_ADD, paddq, add, d2);
      PACKED_BINARY(I64X2_SUB, psubq, sub, d2);
    default:
      break;
    }
#undef PACKED_BINARY
#undef PACKED_OP

    // Three fixed-width scratch slots. Shuffle's mask occupies the third;
    // no pointer into the source module survives compilation.
    static TypeEntry Sig{};
    static const ArgumentInfo Info(&Sig);
    auto Slot = [&](WASMType Type, unsigned Offset) {
      return Operand(Type, ABI.getStackPointer(), Offset, Operand::FLAG_NONE);
    };
    auto Prepare = [&] {
      self().subStackPointer(48);
      for (unsigned I = 0; I < 3; ++I)
        if (Inst.Args[I] != WASMType::VOID)
          makeAssignment(Inst.Args[I], Slot(Inst.Args[I], I * 16), Args[I]);
      if (Inst.Bytes) {
        unsigned Start = Inst.Opcode == action::simd::V128_CONST ? 0 : 32;
        for (unsigned I = 0; I < 16; I += 4) {
          int32_t Bits;
          std::memcpy(&Bits, Inst.Bytes + I, sizeof(Bits));
          movImm<I32, ScopedTempReg0>(Slot(WASMType::I32, Start + I), Bits);
        }
      }
    };
    auto Finish = [&] {
      if (Inst.Result != WASMType::VOID) {
        Result = getTempOperand(Inst.Result);
        makeAssignment(Inst.Result, Result, Slot(Inst.Result, 0));
      }
      self().addStackPointer(48);
    };
    if (Inst.Opcode == action::simd::V128_CONST) {
      Prepare();
      Finish();
      return Result;
    }
    emitCall(
        Info, {},
        [&] {
          self().saveGasVal();
          Prepare();
        },
        [&] {
          _ mov(ABI.template getParamReg<I64, 1>(), ABI.getStackPointerReg());
          movImm<I32>(ABI.template getParamRegNum<I32, 2>(), Inst.Opcode);
          movImm<I32>(ABI.template getParamRegNum<I32, 3>(), Inst.Offset);
          movImm<I32>(ABI.template getParamRegNum<I32, 4>(), Inst.Lane);
          self().callAbsolute(uintptr_t(action::simd::runHelper));
          Finish();
        },
        [&] {
          self().loadGasVal();
          if (Inst.Width)
            self().checkCallException(true);
        });
    return Result;
  }

#endif
  void handleExecutionControls() {
    static TypeEntry Sig{};
    static const ArgumentInfo Args(&Sig);
    emitCall(
        Args, {}, [this] { self().saveGasVal(); },
        [this] {
          self().callAbsolute(uintptr_t(Instance::checkExecutionControlsOnJIT));
        },
        [this] {
          self().loadGasVal();
          self().checkCallException(true);
        });
  }

  Operand handleMemoryGrow(Operand Op) {
    return self().handleMemoryGrowImpl(Op);
  }

  void handleMemoryInit(uint32_t DataIdx, Operand Dst, Operand Src,
                        Operand Len) {
    self().handleMemoryInitImpl(DataIdx, Dst, Src, Len);
  }

  void handleDataDrop(uint32_t DataIdx) { self().handleDataDropImpl(DataIdx); }

  void handleMemoryCopy(Operand Dst, Operand Src, Operand Len) {
    self().handleMemoryCopyImpl(Dst, Src, Len);
  }

  void handleMemoryFill(Operand Dst, Operand Val, Operand Len) {
    self().handleMemoryFillImpl(Dst, Val, Len);
  }

  void handleTableInit(uint32_t TableIdx, uint32_t ElemIdx, Operand Dst,
                       Operand Src, Operand Len) {
    self().handleTableInitImpl(TableIdx, ElemIdx, Dst, Src, Len);
  }

  void handleElemDrop(uint32_t ElemIdx) { self().handleElemDropImpl(ElemIdx); }

  void handleTableCopy(uint32_t DstTableIdx, uint32_t SrcTableIdx, Operand Dst,
                       Operand Src, Operand Len) {
    self().handleTableCopyImpl(DstTableIdx, SrcTableIdx, Dst, Src, Len);
  }

  // ==================== Numeric Instruction Handlers ====================

  template <WASMType Ty>
  Operand handleConst(typename WASMTypeAttr<Ty>::Type Val) {
    return self().template handleConstImpl<Ty>(Val);
  }

  // compare operator
  template <WASMType Type, CompareOperator Opr>
  Operand handleCompareOp(Operand LHS, Operand RHS) {
    return self().template handleCompareOpImpl<Type, Opr>(LHS, RHS);
  }

  template <WASMType CondType, CompareOperator Opr>
  void handleFusedCompareIfa(Operand LHS, Operand RHS, WASMType Type,
                             uint32_t Estack) {
    uint32_t Label = createLabel();
    uint32_t ElseLabel = createLabel();
    ZEN_ASSERT(ElseLabel == Label + 1);
    auto Res = (Type == WASMType::VOID) ? Operand() : getTempStackOperand(Type);
    Stack.push_back(BlockInfo(CtrlBlockKind::IF, Res, Label, Estack));
    self().template handleFusedCompareBranchImpl<CondType, Opr, false>(
        LHS, RHS, ElseLabel);
  }

  template <WASMType CondType, CompareOperator Opr>
  void handleFusedCompareBranchIf(Operand LHS, Operand RHS, uint32_t Level,
                                  const BlockInfo &Info) {
    ZEN_ASSERT(Level < Stack.size());
    ZEN_ASSERT(&Info == &Stack[Stack.size() - Level - 1]);
    self().template handleFusedCompareBranchImpl<CondType, Opr, true>(
        LHS, RHS, Info.getLabel());
  }

  // fused compare and select
  template <WASMType Type, CompareOperator Opr>
  Operand handleFusedCompareSelect(Operand CmpLHS, Operand CmpRHS,
                                   Operand SelLHS, Operand SelRHS) {
    return self().template handleFusedCompareSelectImpl<Type, Opr>(
        CmpLHS, CmpRHS, SelLHS, SelRHS);
  }

  template <WASMType Type, UnaryOperator Opr>
  Operand handleBitCountOp(Operand Op) {
    return self().template handleBitCountOpImpl<Type, Opr>(Op);
  }

  template <WASMType Type, BinaryOperator Opr, bool CheckNaN = true>
  Operand handleBinaryOp(Operand LHS, Operand RHS) {
    return self().template handleBinaryOpImpl<Type, Opr, CheckNaN>(LHS, RHS);
  }

  template <WASMType Type, BinaryOperator Opr>
  Operand handleIDiv(Operand LHS, Operand RHS) {
    return self().template handleIDivOpImpl<Type, Opr>(LHS, RHS);
  }

  template <WASMType Type, BinaryOperator Opr>
  Operand handleShift(Operand LHS, Operand RHS) {
    return self().template handleShiftOpImpl<Type, Opr>(LHS, RHS);
  }

  template <WASMType Type, UnaryOperator Opr>
  Operand handleUnaryOp(Operand Op) {
    return self().template handleUnaryOpImpl<Type, Opr>(Op);
  }

  template <WASMType Type, BinaryOperator Opr>
  Operand handleFDiv(Operand LHS, Operand RHS) {
    return self().template handleFDivOpImpl<Type, Opr>(LHS, RHS);
  }

  template <WASMType Type, BinaryOperator Opr>
  Operand handleFloatMinMax(Operand LHS, Operand RHS) {
    return self().template handleFloatMinMaxImpl<Type, Opr>(LHS, RHS);
  }

  template <WASMType Type>
  Operand handleFloatCopysign(Operand LHS, Operand RHS) {
    return self().template handleFloatCopysignImpl<Type>(LHS, RHS);
  }

  Operand handleIntTrunc(Operand Op) { return self().handleIntTruncImpl(Op); }

  template <WASMType DestType, WASMType SrcType, bool Sext>
  Operand handleFloatToInt(Operand Op) {
    return self().template handleFloatToIntImpl<DestType, SrcType, Sext>(Op);
  }

  template <WASMType DestType, WASMType SrcType, bool Sext>
  Operand handleFloatToIntSat(Operand Op) {
    return self().template handleFloatToIntSatImpl<DestType, SrcType, Sext>(Op);
  }

  // Extend from SrcType (smaller) to DestType (larger) with the same type kind
  template <WASMType DestType, WASMType SrcType, bool Sext>
  Operand handleIntExtend(Operand Op) {
    return self().template handleIntExtendImpl<DestType, SrcType, Sext>(Op);
  }

  // Convert from SrcType to dtype between integer and floating-point
  template <WASMType DestType, WASMType SrcType, bool Sext>
  Operand handleConvert(Operand Op) {
    return self().template handleConvertImpl<DestType, SrcType, Sext>(Op);
  }

  // Reinterpret value from stype to dtype between integer and floating-point
  template <WASMType DestType, WASMType Srctype>
  Operand handleBitcast(Operand Op) {
    constexpr auto DType = ArgumentInfo::getDataTypeFromWASMType(DestType);
    constexpr auto SType = ArgumentInfo::getDataTypeFromWASMType(Srctype);

    auto Src = self().template toReg<SType, ScopedTempReg0>(Op);
    auto Dest = Layout.template getScopedTemp<DType, ScopedTempReg0>();
    ASM.fmov(RegClass::template getRegRef<DType>(Dest),
             RegClass::template getRegRef<SType>(Src));

    auto Ret = getTempOperand(DestType);
    mov<DType>(Ret, Dest);
    return Ret;
  }

  // ==================== Platform Feature Methods ====================

  void handleGasCall(Operand Delta) {
    self().subGasVal(Delta);
    self().branchLTU(getExceptLabel(ErrorCode::GasLimitExceeded).id());
  }

  template <bool Sign, WASMType Type, BinaryOperator Opr>
  Operand handleCheckedArithmetic(Operand LHS, Operand RHS) {
    return self().template checkedArithmetic<Sign, Type, Opr>(LHS, RHS);
  }
  template <bool Sign, BinaryOperator Opr>
  Operand handleCheckedI128Arithmetic(Operand LHSLow, Operand LHSHigh,
                                      Operand RHSLow, Operand RHSHigh) {
    return self().template checkedI128Arithmetic<Sign, Opr>(LHSLow, LHSHigh,
                                                            RHSLow, RHSHigh);
  }

protected:
  // ==================== Move Methods ====================

  template <DataType Type, uint32_t TempRegIndex>
  void mov(Operand LHS, Operand RHS) {
    ZEN_ASSERT(LHS.isReg() || LHS.isMem());

    if (LHS.isReg()) {
      mov<Type>(LHS.getReg(), RHS);
    } else {
      mov<Type, TempRegIndex>(LHS.template getMem<Type>(), RHS);
    }
  }

  template <DataType Type, bool AllowRemove = true>
  void mov(Operand LHS, RegNum RHS) {
    ZEN_ASSERT(LHS.isReg() || LHS.isMem());

    if (LHS.isReg()) {
      auto LHSReg = LHS.getReg();
      //  when LHS == RHS and Type is 64bit, no need to mov
      if (LHSReg != RHS) {
        mov<Type>(LHSReg, RHS);
      } else if (!AllowRemove && Type == DataType::I32) {
        // some mov reg32, reg32 used to clear first 32bit
        mov<Type>(LHSReg, RHS);
      }
    } else {
      self().template storeRegToMem<Type>(RHS, LHS.template getMem<Type>());
    }
  }

  // store value to memory
  template <DataType Type, uint32_t TempRegIndex>
  void mov(const Mem &Mem, Operand Val) {
    if (Val.isReg()) {
      self().template storeRegToMem<Type>(Val.getReg(), Mem);
      return;
    }
    constexpr DataType WidenType = TypeAttr<Type>::WidenType;
    if (Val.isImm()) {
      self().template storeImmToMem<Type, TempRegIndex>(Val.getImm(), Mem);
    } else if (Val.isMem()) {
      auto TempReg = Layout.template getScopedTemp<Type, TempRegIndex>();
      self().template loadRegFromMem<WidenType, Type, false>(
          TempReg, Val.template getMem<Type>());
      self().template storeRegToMem<Type>(TempReg, Mem);
    } else {
      ZEN_ABORT();
    }
  }

  // move value from rhs (reg, mem, imm) to lhs (reg only)
  template <DataType Type> void mov(RegNum LHS, Operand RHS) {
    if (RHS.isReg()) {
      ASM.template mov<Type>(RegClass::template getRegRef<Type>(LHS),
                             RHS.template getRegRef<Type>());
    } else if (RHS.isMem()) {
      self().template loadRegFromMem<Type>(LHS, RHS.template getMem<Type>());
    } else {
      ASM.template mov<Type>(RegClass::template getRegRef<Type>(LHS),
                             RHS.getImm());
    }
  }

  template <DataType Type> void mov(RegNum LHS, RegNum RHS) {
    ASM.template mov<Type>(RegClass::template getRegRef<Type>(LHS),
                           RegClass::template getRegRef<Type>(RHS));
  }

  // only used for Gp
  template <DataType Type> void movImm(RegNum LHS, int64_t RHS) {
    ASM.template mov<Type>(RegClass::template getRegRef<Type>(LHS), RHS);
  }

  template <DataType Type, uint32_t TempRegIndex>
  void movImm(const Mem &Mem, int64_t RHS) {
    auto TempReg = Layout.template getScopedTemp<Type, TempRegIndex>();
    ASM.template mov<Type>(RegClass::template getRegRef<Type>(TempReg), RHS);
    self().template storeRegToMem<Type>(TempReg, Mem);
  }

  template <DataType Type, uint32_t TempRegIndex>
  void movImm(Operand LHS, int64_t RHS) {
    ZEN_ASSERT(LHS.isReg() || LHS.isMem());
    if (LHS.isReg()) {
      movImm<Type>(LHS.getReg(), RHS);
    } else {
      movImm<Type, TempRegIndex>(LHS.template getMem<Type>(), RHS);
    }
  }

  // ==================== Operand Methods ====================

  // Get a temporary operand either in temp register or stack
  Operand getTempOperand(WASMType Type) {
    const auto [kind, size] = getWASMTypeKindAndSize(Type);
    if (kind == WASMTypeKind::INTEGER) {
      GP RegNum;
      if (Layout.template hasAvailTempReg<I64>(RegNum)) {
        Layout.template clearAvailReg<I64>(RegNum);
        return Operand(Type, RegNum, Operand::FLAG_TEMP_REG);
      }
    } else {
      FP RegNum;
      if (Layout.template hasAvailTempReg<F64>(RegNum)) {
        Layout.template clearAvailReg<F64>(RegNum);
        return Operand(Type, RegNum, Operand::FLAG_TEMP_REG);
      }
    }
    return getTempStackOperand(Type, size);
  }

  // get a temporary space on stack
  Operand getTempStackOperand(WASMType Type, uint32_t Size) {
    ZEN_ASSERT(getWASMTypeSize(Type) == Size);
    auto Ret = Layout.getTempStackOperand(Type, Size);
    ZEN_ASSERT(Ret.isMem());
    return Ret;
  }

  Operand getTempStackOperand(WASMType Type) {
    return getTempStackOperand(Type, getWASMTypeSize(Type));
  }

  // Get return register operand
  Operand getReturnRegOperand(WASMType Type) {
    RegNum Reg;
    if (Type == WASMType::I32 || Type == WASMType::I64) {
      Reg = ABI.template getRetRegNum<I64>();
    } else if (getWASMTypeKind(Type) != WASMTypeKind::INTEGER) {
      Reg = ABI.template getRetRegNum<F64>();
    } else {
      ZEN_ABORT();
    }
    return Operand(Type, Reg, Operand::FLAG_NONE);
  }

  // ==================== Label Methods ====================

  // Bind label to current pc
  void bindLabel(uint32_t Id) { ASM.bind(Id); }

  // Create a label
  uint32_t createLabel() { return ASM.newLabel(); }

  asmjit::Label getExceptLabel(ErrorCode Id) {
    auto It = CurFuncState.ExceptLabels.lower_bound(Id);
    if (It == CurFuncState.ExceptLabels.end() || It->first != Id) {
      It = CurFuncState.ExceptLabels.emplace_hint(It, Id, _ newLabel());
    }
    return It->second;
  }

  void embedLabel(uint32_t Id) { _ embedLabel(asmjit::Label(Id)); }

  void emitJumpTable(uint32_t Table, const std::vector<uint32_t> &Targets) {
    // align code to pointer boundary
    _ align(asmjit::AlignMode::kCode, sizeof(uintptr_t));
    bindLabel(Table);
    for (uint32_t Target : Targets) {
      embedLabel(Target);
    }
  }

  template <typename PrepareCallFn, typename GenerateCallFn,
            typename PostCallFn>
  Operand emitCall(const ArgumentInfo &ArgInfo, const std::vector<Operand> &Arg,
                   PrepareCallFn PreCall, GenerateCallFn GenCall,
                   PostCallFn PostCall) {
    constexpr uint32_t GpRegNum = OnePassABI::template getNumTempRegs<I64>();
    constexpr uint32_t FpRegNum = OnePassABI::template getNumTempRegs<F64>();
    // save temp gp register
    uint32_t GpMask = Layout.template getAvailRegMask<I64>();
    uint32_t FpMask = Layout.template getAvailRegMask<F64>();
    uint32_t GpRegToSave = GpRegNum;
    if (GpMask) {
      GpRegToSave -= __builtin_popcount(GpMask);
    }
    uint32_t FpRegToSave = FpRegNum;
    if (FpMask) {
      FpRegToSave -= __builtin_popcount(FpMask);
    }
    // align gp_reg_to_save to 16 byte
    uint32_t StkSize = (GpRegToSave + (GpRegToSave & 1)) * ArchABI::GpRegWidth +
                       FpRegToSave * ArchABI::FpRegWidth +
                       ArgInfo.getStackSize();
    // allocate stack for function call
    self().subStackPointer(StkSize);

    // save temporary gp to stack
    uint32_t StackOffset = StkSize;
    if (GpRegToSave) {
      saveRestoreTempReg<I64, true>(GpMask, StackOffset);
      if (GpRegToSave & 1) {
        StackOffset -= ArchABI::GpRegWidth;
      }
      ZEN_ASSERT(StackOffset ==
                 FpRegToSave * ArchABI::FpRegWidth + ArgInfo.getStackSize());
    }

    // save temporary fp to stack
    if (FpRegToSave) {
      saveRestoreTempReg<V128, true>(FpMask, StackOffset);
      ZEN_ASSERT(StackOffset == ArgInfo.getStackSize());
    }

    // prepare call
    PreCall();

    // layout argument
    ZEN_ASSERT(ArgInfo.size() == Arg.size() + 1);

    std::vector<uint32_t> NeedSortedMovs;
    uint32_t GpRegUsed = 0;
    uint32_t FpRegUsed = 0;
    for (uint32_t I = 1; I < ArgInfo.size(); ++I) {
      const auto &Info = ArgInfo.at(I);
      if (Info.inReg()) {
        NeedSortedMovs.push_back(I);
        continue;
      }

      Operand Op = Arg[I - 1];
      ZEN_ASSERT(Op.getType() == Info.getType());
      copyParam(Info, Op, GpRegUsed, FpRegUsed, StackOffset);
    }

    // sort movs
    for (uint32_t I = 0; I < NeedSortedMovs.size(); ++I) {
      for (uint32_t J = I + 1; J < NeedSortedMovs.size(); ++J) {
        // should not take this sentence out, because need_sorted_movs
        // may change
        const auto &Info = ArgInfo.at(NeedSortedMovs[I]);
        Operand Op = Arg[NeedSortedMovs[J] - 1];
        if (Op.isReg() && Op.getReg() == Info.getRegNum()) {
          std::swap(NeedSortedMovs[I], NeedSortedMovs[J]);
        }
      }
    }

    // copy sorted movs
    for (uint32_t I : NeedSortedMovs) {
      const auto &Info = ArgInfo.at(I);
      Operand Op = Arg[I - 1];
      ZEN_ASSERT(Op.getType() == Info.getType());
      copyParam(Info, Op, GpRegUsed, FpRegUsed, StackOffset);
    }

    // place instance
    mov<I64>(ABI.template getParamRegNum<I64, 0>(), ABI.getModuleInst());

    // generare call
    GenCall();

    // copy return value if exist
    Operand RetVal;
    WASMType Type = ArgInfo.getReturnType();
    if (Type != WASMType::VOID) {
      RetVal = getTempOperand(Type);
      makeAssignment<ScopedTempReg1>(Type, RetVal, getReturnRegOperand(Type));
    }

    // restore temporary gp from stack
    StackOffset = StkSize;
    if (GpRegToSave) {
      saveRestoreTempReg<I64, false>(GpMask, StackOffset);
      if (GpRegToSave & 1) {
        StackOffset -= ArchABI::GpRegWidth;
      }
      ZEN_ASSERT(StackOffset ==
                 FpRegToSave * ArchABI::FpRegWidth + ArgInfo.getStackSize());
    }

    // restore temporary fp from stack
    if (FpRegToSave) {
      saveRestoreTempReg<V128, false>(FpMask, StackOffset);
      ZEN_ASSERT(StackOffset == ArgInfo.getStackSize());
    }

    // restore stack after function call
    self().addStackPointer(StkSize);

    PostCall();

    return RetVal;
  }

  // Use vector because branch may refer random parent block
  typedef std::vector<BlockInfo> BlockStack;
  BlockStack Stack; // manage nested block
  Assembler ASM;
  OnePassDataLayout &Layout;
  CodePatcher &Patcher;
  const OnePassABI &ABI;
  JITCompilerContext *Ctx;
  FunctionState CurFuncState;

private:
  ConcreteCodeGen &self() { return static_cast<ConcreteCodeGen &>(*this); }

  // save parameters in register to stack
  void saveParamReg(uint32_t ParamCnt) {
    uint32_t GpAvailMask = 0;
    uint32_t FpAvailMask = 0;
    for (uint32_t I = 0; I < ParamCnt; ++I) {
      auto Info = Layout.getLocalInfo(I);
      if (Info.inReg()) {
#if defined(ZEN_BUILD_TARGET_X86_64) && !defined(ZEN_ENABLE_DWASM)
        if (self().keepLeafParam(I, Info.getType(), Info.getReg()))
          continue;
#endif
        Mem Addr(ABI.getFrameBaseReg(), Info.getOffset());
        switch (Info.getType()) {
        case WASMType::I32:
          GpAvailMask |= (1 << Info.getReg());
          self().template storeRegToMem<I32>(Info.getReg(), Addr);
          break;
        case WASMType::I64:
          GpAvailMask |= (1 << Info.getReg());
          self().template storeRegToMem<I64>(Info.getReg(), Addr);
          break;
        case WASMType::F32:
          FpAvailMask |= (1 << Info.getReg());
          self().template storeRegToMem<F32>(Info.getReg(), Addr);
          break;
#ifdef ZEN_ENABLE_WASM_SIMD
        case WASMType::V128:
          FpAvailMask |= (1 << Info.getReg());
          self().template storeRegToMem<V128>(Info.getReg(), Addr);
          break;
#endif
        case WASMType::F64:
          FpAvailMask |= (1 << Info.getReg());
          self().template storeRegToMem<F64>(Info.getReg(), Addr);
          break;
        default:
          // ZEN_ASSERT_TODO();
          throw getError(ErrorCode::TypeMismatch);
        }
        // set local not in register
        Layout.clearLocalInRegister(I);
      }
    }
    if (GpAvailMask) {
      Layout.template markAvailRegMask<I64>(GpAvailMask &
                                            ABI.template getTempRegMask<I64>());
    }
    if (FpAvailMask) {
      Layout.template markAvailRegMask<F64>(FpAvailMask &
                                            ABI.template getTempRegMask<F64>());
    }
    // set all param on stack
    Layout.clearParamInReg();
  }

  // save/restore tempoorary registers for call
  template <DataType Type, bool Save>
  void saveRestoreTempReg(uint32_t Mask, uint32_t &StackOffset) {
    // TODO: optimization with ldp/stp
    constexpr uint32_t RegisterNum =
        OnePassABI::template getNumTempRegs<Type>();
    for (uint32_t I = 0; I < RegisterNum; ++I) {
      RegNum Reg = OnePassABI::template getTempRegNum<Type>(I);
      if ((Mask & (1 << Reg)) == 0) {
        StackOffset -= TypeAttr<Type>::Size;
        Mem Addr(ABI.getStackPointerReg(), StackOffset);
        if (Save) {
          self().template storeRegToMem<Type>(Reg, Addr);
        } else {
          self().template loadRegFromMem<Type>(Reg, Addr);
        }
      }
    }
  }

  void copyParam(const typename ArgumentInfo::Argument &Info, Operand Opnd,
                 uint32_t &GpRegUsed, uint32_t &FpRegUsed,
                 uint32_t StackOffset) {
    WASMTypeKind Kind = getWASMTypeKind(Opnd.getType());
    if (Kind == WASMTypeKind::INTEGER) {
      ZEN_ASSERT(!Opnd.isReg() || (GpRegUsed & (1 << Opnd.getReg())) == 0);
    } else {
      ZEN_ASSERT(!Opnd.isReg() || (FpRegUsed & (1 << Opnd.getReg())) == 0);
    }

    if (Info.inReg()) {
      RegNum Reg = Info.getRegNum();
      makeAssignment<ScopedTempReg1>(
          Info.getType(), Operand(Info.getType(), Reg, Operand::FLAG_NONE),
          Opnd);
      if (Kind == WASMTypeKind::INTEGER) {
        ZEN_ASSERT(GpRegUsed |= (1 << Reg));
      } else {
        ZEN_ASSERT(FpRegUsed |= (1 << Reg));
      }
    } else {
      ZEN_ASSERT(Info.getOffset() < StackOffset);
      Operand Dst(Info.getType(), ABI.getStackPointer(), Info.getOffset(),
                  Operand::FLAG_NONE);

      makeAssignment<ScopedTempReg1>(Info.getType(), Dst, Opnd);
    }
  }
};

#undef _

} // namespace zen::singlepass

#endif // ZEN_SINGLEPASS_COMMON_CODEGEN_H
