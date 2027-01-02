// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_SINGLEPASS_X64_DATALAYOUT_H
#define ZEN_SINGLEPASS_X64_DATALAYOUT_H

// ============================================================================
// x64/datalayout.h
//
// data layout for x64 one pass jit compiler.
//
// ============================================================================

#include "singlepass/common/datalayout.h"
#include "singlepass/common/definitions.h"
#include "singlepass/x64/abi.h"
#include "singlepass/x64/asm/register.h"
#include "singlepass/x64/machine.h"
#include "singlepass/x64/operand.h"

namespace zen::singlepass {

// ============================================================================
// X64DataLayout
//
// layout stack, heap and temporary space for x86-64 one pass jit compiler
//
// ============================================================================

class X64OnePassDataLayout : public OnePassDataLayout<X64OnePassABI> {
protected:
  // VM state to track register/stack status
  X64MachineState VmState;
  bool HasIntLoopLocal = false;

  // each time stack increase 32-byte
  constexpr static uint32_t StackIncrement = 32;

public:
  X64OnePassDataLayout(X64OnePassABI &ABI)
      : OnePassDataLayout<X64OnePassABI>(ABI) {}

private:
  template <WASMType Type>
  void layoutParam(uint32_t &Index, uint32_t &StkSize, uint32_t &UpStkOfst) {
    constexpr X64::Type X64Type = getX64TypeFromWASMType<Type>();
    uint32_t ArgRegIndex = Index;
    if ((X64TypeAttr<X64Type>::Kind == X64::GPR)) {
      ArgRegIndex = Index + 1; // instance in 1st reg
    }
    if (ArgRegIndex < Abi.getNumParamRegs<X64Type>()) {
      // in register
      auto Reg = Abi.getParamRegNum<X64Type>(ArgRegIndex);
      VmState.clearAvailReg<X64Type>(Reg);
      VmState.markParamInReg<X64Type>(Index);
      ++Index;
      constexpr uint32_t Align = X64TypeAttr<X64Type>::Size;
      ZEN_STATIC_ASSERT((Align & (Align - 1)) == 0);
      StkSize = ZEN_ALIGN(StkSize, Align);
      StkSize += Align;
      Locals.push_back(LocalInfo(Type, Reg, -StkSize));
    } else {
      // on prev frame
      constexpr uint32_t Align = X64TypeAttr<X64Type>::StackAlign;
      ZEN_STATIC_ASSERT((Align & (Align - 1)) == 0);
      UpStkOfst = ZEN_ALIGN(UpStkOfst, Align);
      Locals.push_back(LocalInfo(Type, UpStkOfst));
      UpStkOfst += Align;
    }
  }

  template <WASMType Type> void layoutLocal(uint32_t &StkSize) {
    constexpr X64::Type X64Type = getX64TypeFromWASMType<Type>();
    constexpr uint32_t Align = X64TypeAttr<X64Type>::Size;
    ZEN_STATIC_ASSERT((Align & (Align - 1)) == 0);
    StkSize = ZEN_ALIGN(StkSize, Align);
    StkSize += Align;
    Locals.push_back(LocalInfo(Type, -StkSize));
  }

  template <WASMType Type>
  void layoutFloatLocal(uint32_t Index, uint32_t &StkSize,
                        const Module::FloatLoopLocalIndices &LoopLocals) {
    auto Home = std::find(LoopLocals.begin(), LoopLocals.end(), Index);
    if (Home == LoopLocals.end()) {
      layoutLocal<Type>(StkSize);
      return;
    }

    // These registers are outside the argument set. Reserving them makes
    // the normal call path save and restore the local values.
    static constexpr std::array HomeRegs = {X64::XMM10, X64::XMM9, X64::XMM8};
    ZEN_STATIC_ASSERT(HomeRegs.size() == Module::NoLoopLocals.Float.size());
    X64::FP Reg = HomeRegs[Home - LoopLocals.begin()];
    VmState.clearAvailReg<getX64TypeFromWASMType<Type>()>(Reg);
    Locals.emplace_back(Type, Reg, 0);
  }

public:
  void initFunction(JITCompilerContext *Ctx) {
    auto *FuncType = Ctx->FuncType;
    auto *Func = Ctx->Func;
    VmState.initFunction();
    OnePassDataLayout<X64OnePassABI>::initFunction(Ctx);

    // Hardware bounds checks leave the callee-saved size register available.
    // Other homes use non-argument temporaries; calls save them as live values.
    const auto &LoopLocals = Ctx->Mod->getLoopLocals(Ctx->InternalFuncIdx);
    auto IntLoopLocals = (Ctx->UseSoftMemCheck || Ctx->SelfContainedABI)
                             ? Module::NoLoopLocals.Int
                             : LoopLocals.Int;
#if defined(ZEN_ENABLE_MULTIPASS_JIT) && !defined(ZEN_ENABLE_DWASM)
    // Tier-0 may reuse R10 for a cursor. Unlike R11 (continuation target)
    // and R12 (software bounds), this home is free in both memory modes.
    if (Ctx->SelfContainedABI) {
      IntLoopLocals[1] = LoopLocals.Int[1];
      if (!Ctx->UseSoftMemCheck)
        IntLoopLocals[0] = LoopLocals.Int[0];
    }
#endif
    const auto &FloatLoopLocals = LoopLocals.Float;
    HasIntLoopLocal = IntLoopLocals[0] != Module::NoLoopLocal;
    static constexpr std::array IntHomeRegs = {X64::R10, X64::R11};
    ZEN_STATIC_ASSERT(IntHomeRegs.size() + 1 ==
                      Module::NoLoopLocals.Int.size());

    ZEN_ASSERT(Locals.empty());
    Locals.reserve(FuncType->NumParams + Func->NumLocals);

    uint32_t IntParamCnt = 0;
    uint32_t FpParamCnt = 0;
    uint32_t UpStackOffset = X64OnePassABI::FormalStackOffset;
    uint32_t StackTop = GpPresSavedArea + FpPresSavedArea;
    if (HasIntLoopLocal && !Ctx->SelfContainedABI) {
      StackTop += X64OnePassABI::GpRegWidth;
    }
    const auto *ParamTypes = FuncType->getParamTypes();
    for (uint32_t I = 0; I < FuncType->NumParams; ++I) {
      switch (ParamTypes[I]) {
      case WASMType::I32:
        layoutParam<WASMType::I32>(IntParamCnt, StackTop, UpStackOffset);
        break;
      case WASMType::I64:
        layoutParam<WASMType::I64>(IntParamCnt, StackTop, UpStackOffset);
        break;
      case WASMType::F32:
        layoutParam<WASMType::F32>(FpParamCnt, StackTop, UpStackOffset);
        break;
#ifdef ZEN_ENABLE_WASM_SIMD
      case WASMType::V128:
        layoutParam<WASMType::V128>(FpParamCnt, StackTop, UpStackOffset);
        break;
#endif
      case WASMType::F64:
        layoutParam<WASMType::F64>(FpParamCnt, StackTop, UpStackOffset);
        break;
      default:
        ZEN_ABORT();
      }
    } // for (...)

    // layout rest locals
    for (uint32_t I = 0; I < Func->NumLocals; ++I) {
      if (I == IntLoopLocals[0]) {
        ZEN_ASSERT(Func->LocalTypes[I] == WASMType::I32 ||
                   Func->LocalTypes[I] == WASMType::I64);
        Locals.emplace_back(Func->LocalTypes[I], Abi.getMemorySize(), 0);
        continue;
      }
      if (auto Home =
              std::find(IntLoopLocals.begin() + 1, IntLoopLocals.end(), I);
          Home != IntLoopLocals.end()) {
        auto Reg = IntHomeRegs[Home - IntLoopLocals.begin() - 1];
        VmState.clearAvailReg<X64::I64>(Reg);
        Locals.emplace_back(Func->LocalTypes[I], Reg, 0);
        continue;
      }
      switch (Func->LocalTypes[I]) {
      case WASMType::I32:
        layoutLocal<WASMType::I32>(StackTop);
        break;
      case WASMType::I64:
        layoutLocal<WASMType::I64>(StackTop);
        break;
      case WASMType::F32:
        layoutFloatLocal<WASMType::F32>(I, StackTop, FloatLoopLocals);
        break;
#ifdef ZEN_ENABLE_WASM_SIMD
      case WASMType::V128:
        layoutLocal<WASMType::V128>(StackTop);
        break;
#endif
      case WASMType::F64:
        layoutFloatLocal<WASMType::F64>(I, StackTop, FloatLoopLocals);
        break;
      default:
        ZEN_ABORT();
      }
    } // for (...)

    // set _stack_used and _stack_budget
    StackUsed = ((StackTop + 15) / 16) * 16;
    StackBudget = StackUsed + StackIncrement;
    // set param in register
    if (FuncType->NumParams) {
      ParamInRegister = true;
    }
  }

  void finalizeFunction() {
    // check _vm_state
    OnePassDataLayout<X64OnePassABI>::finalizeFunction();
    VmState.finalizeFunction();
  }

  bool hasIntLoopLocal() const { return HasIntLoopLocal; }

  int32_t getIntLoopLocalSaveOffset() const {
    return -static_cast<int32_t>(GpPresSavedArea + FpPresSavedArea +
                                 X64OnePassABI::GpRegWidth);
  }

public:
  template <X64::Type Ty>
  void markAvailReg(typename X64TypeAttr<Ty>::RegNum Reg) {
    VmState.markAvailReg<Ty>(Reg);
  }

  template <X64::Type Ty> void markAvailRegMask(uint32_t Mask) {
    VmState.markAvailRegMask<Ty>(Mask);
  }

  template <X64::Type Ty>
  void clearAvailReg(typename X64TypeAttr<Ty>::RegNum Reg) {
    VmState.clearAvailReg<Ty>(Reg);
  }

  template <X64::Type Ty> uint32_t getAvailRegMask() const {
    return VmState.getAvailRegMask<Ty>();
  }

  void rehomeParam(uint32_t I, X64::GP Reg) {
    auto &Local = Locals[I];
    VmState.clearAvailReg<X64::I64>(Reg);
    Local = LocalInfo(Local.getType(), Reg, Local.getOffset());
  }
  void clearParamInReg() { VmState.clearParamInReg(); }

public:
  X64InstOperand getGlobal(X64::GP Base, uint32_t GlobalIdx) {
    ZEN_ASSERT(GlobalIdx < Globals.size());
    GlobalInfo Info = Globals[GlobalIdx];
    return X64InstOperand(Info.getType(), Base, Info.getOffset(),
                          X64InstOperand::FLAG_NONE);
  }

  X64InstOperand getLocal(uint32_t LocalIdx) {
    ZEN_ASSERT(LocalIdx < Locals.size());
    LocalInfo Info = Locals[LocalIdx];
    if (Info.inReg()) {
      // in register
      return X64InstOperand(Info.getType(), (X64::RegNum)Info.getReg(),
                            X64InstOperand::FLAG_NONE);
    }
    // on stack
    return X64InstOperand(Info.getType(), Abi.getFrameBase(), Info.getOffset(),
                          X64InstOperand::FLAG_NONE);
  }

public:
  // fully manual scoped temporary register management
  // get scoped temporary register number
  template <X64::Type Ty, uint32_t Index>
  constexpr typename X64TypeAttr<Ty>::RegNum getScopedTemp() {
    ZEN_STATIC_ASSERT(Ty >= X64::I8 && Ty <= X64::V128);
    ZEN_STATIC_ASSERT(Index < 3);
    return X64OnePassABI::getScopedTempRegNum<Ty, Index>();
  }

  // get scoped temporary register reference
  template <X64::Type Ty, uint32_t Index>
  constexpr typename X64TypeAttr<Ty>::Type getScopedTempReg() {
    ZEN_STATIC_ASSERT(Ty >= X64::I8 && Ty <= X64::V128);
    ZEN_STATIC_ASSERT(Index < 3);
    return X64OnePassABI::getScopedTempReg<Ty, Index>();
  }

public:
  template <X64::Type Ty>
  bool hasAvailTempReg(typename X64TypeAttr<Ty>::RegNum &Reg) {
    return VmState.hasAvailReg<Ty>(Reg);
  }

  template <WASMType Ty> X64InstOperand getTempRegOperand() {
    constexpr X64::Type X64Type = getX64TypeFromWASMType<Ty>();
    typename X64TypeAttr<X64Type>::RegNum Reg;
    if (VmState.hasAvailReg<X64Type>(Reg)) {
      return X64InstOperand(Ty, Reg, X64InstOperand::FLAG_TEMP_REG);
    }
    ZEN_UNREACHABLE();
  }

  X64InstOperand getTempStackOperand(WASMType Type, uint32_t Size) {
    ZEN_ASSERT(getWASMTypeSize(Type) == Size);
    ZEN_ASSERT((Size & (Size - 1)) == 0);
    StackUsed = ZEN_ALIGN(StackUsed, Size);
    StackUsed += Size;
    // check if need to grow the stack
    if (StackUsed > StackBudget) {
      StackBudget += StackIncrement;
    }
    return X64InstOperand(Type, X64OnePassABI::getFrameBase(),
                          -(int32_t)StackUsed, X64InstOperand::FLAG_TEMP_MEM);
  }

  X64MachineState getVMState() const { return VmState; }

  void releaseOperand(X64InstOperand Op) {
    ZEN_ASSERT(Op.isTempReg() || Op.isTempMem());
    if (Op.isTempReg()) {
      X64::RegNum Reg = Op.isReg() ? Op.getReg() : Op.getBase();
      switch (Op.getType()) {
      case WASMType::I32:
      case WASMType::I64:
        ZEN_ASSERT(X64OnePassABI::isTempReg<X64::I32>(Reg));
        VmState.markAvailReg<X64::I32>((X64::GP)Reg);
        break;
      case WASMType::F32:
#ifdef ZEN_ENABLE_WASM_SIMD
      case WASMType::V128:
#endif
      case WASMType::F64:
        ZEN_ASSERT(X64OnePassABI::isTempReg<X64::F32>(Reg));
        VmState.markAvailReg<X64::F32>((X64::FP)Reg);
        break;
      default:
        ZEN_ASSERT_TODO();
      }
    }
    if (Op.isTempMem()) {
      ZEN_ASSERT(Op.isMem());
      ZEN_ASSERT(Op.getOffset() < 0 && (-Op.getOffset() <= StackUsed));
      ZEN_ASSERT(-Op.getOffset() <= StackUsed);
      StackUsed = (-Op.getOffset() -
                   getWASMTypeSize(Op.getType())); // if stack aligned when
                                                   // getTempStackOperand,
                                                   // some stack space lost;
    }
  }
};
} // namespace zen::singlepass

#endif // ZEN_SINGLEPASS_X64_DATALAYOUT_H
