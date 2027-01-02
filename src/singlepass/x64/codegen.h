// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_SINGLEPASS_X64_CODEGEN_H
#define ZEN_SINGLEPASS_X64_CODEGEN_H

// ============================================================================
// x64/codegen.h
//
// code generator for x64 one pass jit compiler
//
// ============================================================================

#include "singlepass/common/codegen.h"
#include "singlepass/common/definitions.h"
#include "singlepass/common/valtype.h"
#include "singlepass/singlepass.h"
#include "singlepass/x64/asm/assembler.h"
#include "singlepass/x64/asm/register.h"
#include "singlepass/x64/assembler.h"
#include "singlepass/x64/codepatch.h"
#include "singlepass/x64/datalayout.h"
#include "singlepass/x64/machine.h"
#include "singlepass/x64/operand.h"
#include "utils/wasm.h"
#include <cstring>
#include <type_traits>

namespace zen::singlepass {

class X64ArgumentInfoAttrs {
public:
  typedef X64::Type DataType;
  typedef X64::RegNum RegNum;
  typedef X64OnePassABI OnePassABI;
  typedef X64SysVABI ArchABI;

  template <X64::Type Ty> using TypeAttr = X64TypeAttr<Ty>;
};

// ============================================================================
// X64ArgumentInfo
// manage argument for function call
// ============================================================================
class X64ArgumentInfo
    : public ArgumentInfo<X64ArgumentInfo, X64ArgumentInfoAttrs> {
public:
  X64ArgumentInfo(TypeEntry *Type) : ArgumentInfo(Type) {}

  static constexpr X64::Type getDataTypeFromWASMType(WASMType Type) {
    return getX64TypeFromWASMType(Type);
  }
};

// make a short rep for real assembler
#define _ ASM.Assembler().

class X64OnePassCodeGenAttrs {
public:
  typedef X64ArgumentInfo ArgumentInfo;
  typedef X64InstOperand Operand;
  typedef X64MachineState VMState;
  typedef X64Assembler Assembler;
  typedef X64OnePassDataLayout OnePassDataLayout;
  typedef X64CodePatcher CodePatcher;
  typedef X64OnePassABI OnePassABI;
  typedef X64SysVABI ArchABI;
  typedef X64::RegNum RegNum;
  typedef X64::GP GP;
  typedef X64::FP FP;
  typedef X64::Type DataType;
  typedef asmjit::x86::Mem Mem;
  typedef X64Reg RegClass;

  template <X64::Type Ty> using TypeAttr = X64TypeAttr<Ty>;

  static constexpr DataType I32 = X64::I32;
  static constexpr DataType F32 = X64::F32;
  static constexpr DataType I64 = X64::I64;
  static constexpr DataType F64 = X64::F64;
  static constexpr DataType V128 = X64::V128;
};

// ============================================================================
// X64OnePassCodeGenImpl
// code generator implementation for x64 onepass JIT compiler
// ============================================================================
class X64OnePassCodeGenImpl
    : public OnePassCodeGen<X64OnePassCodeGenImpl, X64OnePassCodeGenAttrs> {
public:
  friend class OnePassCodeGen;

  typedef X64ArgumentInfo ArgumentInfo;
  typedef X64InstOperand Operand;
  typedef X64MachineState VMState;
  typedef X64Assembler Assembler;

public:
  // constructor
  X64OnePassCodeGenImpl(X64OnePassDataLayout &Layout, X64CodePatcher &Patcher,
                        asmjit::CodeHolder *Code, JITCompilerContext *Ctx)
      : OnePassCodeGen(Code, Layout, Patcher, Ctx) {}

  void addStackPointer(uint32_t StackSize) {
    if (StackSize) {
      _ add(ABI.getStackPointerReg(), StackSize);
    }
  }

  void subStackPointer(uint32_t StackSize) {
    if (StackSize) {
      _ sub(ABI.getStackPointerReg(), StackSize);
    }
  }

private:
  struct NaNFixup {
    asmjit::Label Entry, Resume;
    asmjit::x86::Xmm Result;
    WASMType Type;
  };
  std::vector<NaNFixup> NaNFixups;

  template <WASMType Type>
  void canonicalizeNaN(const asmjit::x86::Xmm &Result) {
    // Keep the ordered path straight-line, including inside hot loops.
    auto Entry = _ newLabel();
    auto Resume = _ newLabel();
    ASM.cmp<getX64TypeFromWASMType<Type>()>(Result, Result);
    _ jp(Entry);
    _ bind(Resume);
    NaNFixups.push_back({Entry, Resume, Result, Type});
  }

  struct Literal {
    uint64_t Bits;
    asmjit::Label Label;
    uint32_t Size;
  };
  std::vector<Literal> Literals;
  struct JumpTable {
    uint32_t Label;
    std::vector<uint32_t> Targets;
  };
  std::vector<JumpTable> JumpTables;
  size_t FunctionStartOffset = 0;

  // A self-contained Tier-0 leaf using only caller-saved temporaries needs
  // neither fixed instance registers nor their callee-save traffic. Preserve
  // the frame size and hardware stack probe. Software stack checks need r15.
  bool SkipFixedRegs = false;
  // Straight-line wrappers can keep caller-saved arguments only until their
  // first call. Keep the usual context setup and callee-save traffic.
  bool KeepUntilCall = false;
  uint32_t WrapperRegs = 0;

  bool keepLeafParam(uint32_t I, WASMType Type, uint32_t Reg) {
    if ((!SkipFixedRegs && !KeepUntilCall) ||
        (Type != WASMType::I32 && Type != WASMType::I64))
      return false;
    // layoutParam reserved RSI. Keep it unavailable to temporary allocation.
    // RDX is scoped scratch. Move it to caller-saved R10, which is never an
    // incoming argument. The frame slots and stack probe stay unchanged.
    if (Reg == X64::RSI) {
      if (KeepUntilCall)
        WrapperRegs |= 1u << Reg;
      return true;
    }
    if (Reg == X64::RDX) {
      _ mov(asmjit::x86::r10, asmjit::x86::rdx);
      Layout.rehomeParam(I, X64::R10);
      if (KeepUntilCall)
        WrapperRegs |= 1u << X64::R10;
      return true;
    }
    return false;
  }

#if defined(ZEN_ENABLE_STACK_CHECK_CPU) && !defined(ZEN_ENABLE_DWASM)
  // End offsets of validated local.get instructions in the bounded
  // straight-line scan. No runtime state and no changes to frame slots.
  uint16_t LastLocalRead[32]{};
#endif

  bool canRetainParams([[maybe_unused]] const JITCompilerContext *Ctx,
                       [[maybe_unused]] uint32_t &ReadOnEntry,
                       [[maybe_unused]] bool &AfterCall) {
#if defined(ZEN_ENABLE_STACK_CHECK_CPU) && !defined(ZEN_ENABLE_DWASM)
    constexpr uint32_t MaxLeafBytes = 768, MaxWrapperBytes = 96;
    const auto &F = *Ctx->Func;
    if (!Ctx->SelfContainedABI || F.CodeSize > MaxLeafBytes ||
        (F.Summary.hasGuestCall() && F.CodeSize > MaxWrapperBytes) ||
        F.Summary.hasLoop() || F.Summary.hasMemoryAccess() ||
        F.Summary.hasGasCharge() || F.Summary.hasCheckedArithmetic())
      return false;
    uint32_t Written = 0;
    using Op = common::Opcode;
    const uint8_t *P = F.CodePtr, *End = P + F.CodeSize;
    while (P < End) {
      const auto Code = *P++;
      switch (Code) {
      case Op::CALL: {
        uint32_t Index;
        P = utils::readSafeLEBNumber(P, End, Index);
        AfterCall = true;
        break;
      }
      case Op::GET_LOCAL:
      case Op::SET_LOCAL:
      case Op::TEE_LOCAL: {
        if (AfterCall)
          return false;
        uint32_t Index;
        P = utils::readSafeLEBNumber(P, End, Index);
        // Linear control flow makes every prior write unconditional.
        if (Index < 32) {
          const uint32_t Bit = 1u << Index;
          if (Code == Op::GET_LOCAL) {
            ReadOnEntry |= Bit & ~Written;
            LastLocalRead[Index] = static_cast<uint16_t>(P - F.CodePtr);
          } else {
            Written |= Bit;
          }
        }
        break;
      }
      case Op::I32_CONST:
      case Op::I64_CONST:
        // The loader already validated each LEB. Skip its payload without
        // interpreting immediate bytes as opcodes.
        while (P < End && (*P++ & 0x80)) {
        }
        break;
      case Op::SELECT:
      case Op::I64_AND:
      case Op::I64_OR:
      case Op::I64_XOR:
      case Op::I64_ADD:
      case Op::I64_MUL:
      case Op::I64_SUB:
      case Op::I32_AND:
      case Op::I32_OR:
      case Op::I32_XOR:
      case Op::I32_EQ:
      case Op::I32_ADD:
      case Op::I32_MUL:
      case Op::I32_SUB:
      case Op::I32_SHL:
      case Op::I32_SHR_U:
        break;
      case Op::END:
        return P == End;
      default:
        return false;
      }
    }
#endif
    return false;
  }

  struct OSRLoopStubInfo {
    OSRLoopSite *Site = nullptr;
    uint32_t ColdLabel = InvalidLabelId;
    uint32_t ResumeLabel = InvalidLabelId;
  };
  uint32_t CurFuncLoopOrdinal = 0;
  std::vector<OSRLoopStubInfo> OSRStubs;

#if defined(ZEN_ENABLE_MULTIPASS_JIT) && !defined(ZEN_ENABLE_DWASM)
  void emitLoopEntryCounter() {
    // Sample only the first loop, before its backedge label. Reaching this
    // point again requires a fresh invocation. A long single invocation
    // cannot benefit from replacing its function stub.
    if (CurFuncLoopOrdinal || !Ctx->EnableLoopOSR || !Ctx->SelfContainedABI ||
        !Ctx->OSRSites || !Ctx->RequestOSR || Ctx->OSRThreshold <= 0 ||
        Ctx->Func->Summary.hasIndirectCall() ||
        Ctx->Func->Summary.LoopCount > 64)
      return;
    const auto &Config = Ctx->Mod->getRuntime()->getConfig();
    const uint64_t Reentries = Config.osrPromotionReentries(
        Ctx->Func->CodeSize, Ctx->Func->Summary.LoopCount);
    if (!Reentries || Reentries > INT64_MAX ||
        Ctx->OSRSites->size() >= Config.LazyLoopOSRMaxSites)
      return;
    Ctx->OSRSites->emplace_back();
    auto &Site = Ctx->OSRSites->back();
    Site.FuncIdx = Ctx->InternalFuncIdx;
    Site.LoopOrdinal = OSRLoopSite::PromotionOnly;
    Site.Countdown.store(static_cast<int64_t>(Reentries),
                         std::memory_order_relaxed);

    // One atomic update per entry, never per iteration. Only the thread
    // crossing zero requests promotion. The callback also deduplicates
    // competing promotions from regular OSR sites.
    const auto Resume = createLabel();
    _ mov(asmjit::x86::rax, reinterpret_cast<uint64_t>(&Site.Countdown));
    _ lock().dec(asmjit::x86::qword_ptr(asmjit::x86::rax));
    _ jnz(asmjit::Label(Resume));
    // Preserve the caller's live temporaries. No live values enter an OSR
    // continuation. Only future invocations use the promoted function.
    TypeEntry Sig{};
    X64ArgumentInfo ArgInfo(&Sig);
    emitCall(ArgInfo, {}, []{},
             [this, &Site] {
               _ mov(asmjit::x86::rsi, reinterpret_cast<uint64_t>(&Site));
               _ mov(asmjit::x86::rax,
                     reinterpret_cast<uint64_t>(Ctx->RequestOSR));
               _ call(asmjit::x86::rax);
             },
             []{});
    bindLabel(Resume);
  }
#endif

  // Continuation-based loop OSR from Tier-0 Singlepass to Multipass Greedy.
  // Design reference:
  //   Daniele Cono D'Elia and Camil Demetrescu, "On-stack replacement,
  //   distilled", PLDI 2018 (doi:10.1145/3192366.3192396).
  //   Adapted to Wasm's structured control flow and statically typed locals.
  void onLoopHeader(uint32_t Estack, bool IsMultiValue = false) {
    const uint32_t LoopOrdinal = CurFuncLoopOrdinal++;
    static constexpr uint32_t MaxOSRFuncCodeSize = 40 * 1024;
    static constexpr uint32_t MaxOSRFuncLoopCount = 64;
    if (!Ctx->EnableLoopOSR || !Ctx->SelfContainedABI || !Ctx->OSRSites ||
        !Ctx->RequestOSR || Estack != 0 || IsMultiValue ||
        Layout.getNumReturns() > 1 ||
        Ctx->Func->CodeSize > MaxOSRFuncCodeSize ||
        Ctx->Func->Summary.LoopCount > MaxOSRFuncLoopCount ||
        Ctx->Func->Summary.hasIndirectCall()) {
      return;
    }
    static constexpr size_t MaxOSRSitesPerFunc = 64;
    if (OSRStubs.size() >= MaxOSRSitesPerFunc) {
      return;
    }
    const uint32_t NumWasmVars =
        Ctx->FuncType->NumParams + Ctx->Func->NumLocals;
    if (NumWasmVars > 4096) {
      return;
    }

    Ctx->OSRSites->emplace_back();
    OSRLoopSite &Site = Ctx->OSRSites->back();
    Site.FuncIdx = Ctx->InternalFuncIdx;
    Site.LoopOrdinal = LoopOrdinal;
    Site.Countdown.store(Ctx->OSRThreshold, std::memory_order_relaxed);

    const uint32_t ColdLabel = createLabel();
    const uint32_t ResumeLabel = createLabel();
    _ mov(asmjit::x86::rax, reinterpret_cast<uint64_t>(&Site.Countdown));
    _ dec(asmjit::x86::qword_ptr(asmjit::x86::rax));
    _ jle(asmjit::Label(ColdLabel));
    bindLabel(ResumeLabel);
    OSRStubs.push_back({&Site, ColdLabel, ResumeLabel});
  }

  void prepareOSRStubs() {
    if (!OSRStubs.empty() &&
        CurFuncState.ExceptionExitLabel == InvalidLabelId) {
      CurFuncState.ExceptionExitLabel = createLabel();
    }
  }

  void emitOSRStubs() {
    if (OSRStubs.empty()) {
      return;
    }
    ZEN_ASSERT(CurFuncState.ExceptionExitLabel != InvalidLabelId);
    const uint32_t NumVars = Ctx->FuncType->NumParams + Ctx->Func->NumLocals;
    std::vector<uint32_t> InRegLocals;
    for (uint32_t I = 0; I < NumVars; ++I) {
      if (Layout.getLocalInfo(I).inReg()) {
        InRegLocals.push_back(I);
      }
    }
    const uint32_t SaveBytes =
        InRegLocals.empty()
            ? 0u
            : ZEN_ALIGN(static_cast<uint32_t>(InRegLocals.size()) * 8u, 16u);

    const uint32_t SharedEnterLabel = createLabel();
    for (const auto &Stub : OSRStubs) {
      OSRLoopSite *Site = Stub.Site;
      bindLabel(Stub.ColdLabel);
      _ mov(asmjit::x86::rax, reinterpret_cast<uint64_t>(&Site->OSRCodePtr));
      _ mov(asmjit::x86::rax, asmjit::x86::qword_ptr(asmjit::x86::rax));
      _ test(asmjit::x86::rax, asmjit::x86::rax);
      _ jnz(asmjit::Label(SharedEnterLabel));

      if (SaveBytes) {
        _ sub(asmjit::x86::rsp, SaveBytes);
        for (size_t K = 0; K < InRegLocals.size(); ++K) {
          const auto &Info = Layout.getLocalInfo(InRegLocals[K]);
          const auto Reg = static_cast<X64::RegNum>(Info.getReg());
          const int32_t Off = static_cast<int32_t>(K * 8);
          switch (Info.getType()) {
          case WASMType::F32:
            _ movd(asmjit::x86::dword_ptr(asmjit::x86::rsp, Off),
                   X64Reg::getRegRef<X64::F32>(Reg));
            break;
          case WASMType::F64:
            _ movq(asmjit::x86::qword_ptr(asmjit::x86::rsp, Off),
                   X64Reg::getRegRef<X64::F64>(Reg));
            break;
          case WASMType::I32:
            ZEN_ASSERT(Reg != X64::RAX && Reg != X64::RDI && Reg != X64::RSI &&
                       Reg != X64::RDX && Reg != X64::R11);
            _ mov(asmjit::x86::dword_ptr(asmjit::x86::rsp, Off),
                  X64Reg::getRegRef<X64::I32>(Reg));
            break;
          case WASMType::I64:
            ZEN_ASSERT(Reg != X64::RAX && Reg != X64::RDI && Reg != X64::RSI &&
                       Reg != X64::RDX && Reg != X64::R11);
            _ mov(asmjit::x86::qword_ptr(asmjit::x86::rsp, Off),
                  X64Reg::getRegRef<X64::I64>(Reg));
            break;
          default:
            ZEN_ABORT();
          }
        }
      }

      _ mov(asmjit::x86::rdi, ABI.getModuleInstReg());
      _ mov(asmjit::x86::rsi, reinterpret_cast<uint64_t>(Site));
      _ mov(asmjit::x86::rax, reinterpret_cast<uint64_t>(Ctx->RequestOSR));
      _ call(asmjit::x86::rax);

      if (SaveBytes) {
        for (size_t K = 0; K < InRegLocals.size(); ++K) {
          const auto &Info = Layout.getLocalInfo(InRegLocals[K]);
          const auto Reg = static_cast<X64::RegNum>(Info.getReg());
          const int32_t Off = static_cast<int32_t>(K * 8);
          switch (Info.getType()) {
          case WASMType::F32:
            _ movd(X64Reg::getRegRef<X64::F32>(Reg),
                   asmjit::x86::dword_ptr(asmjit::x86::rsp, Off));
            break;
          case WASMType::F64:
            _ movq(X64Reg::getRegRef<X64::F64>(Reg),
                   asmjit::x86::qword_ptr(asmjit::x86::rsp, Off));
            break;
          case WASMType::I32:
            _ mov(X64Reg::getRegRef<X64::I32>(Reg),
                  asmjit::x86::dword_ptr(asmjit::x86::rsp, Off));
            break;
          case WASMType::I64:
            _ mov(X64Reg::getRegRef<X64::I64>(Reg),
                  asmjit::x86::qword_ptr(asmjit::x86::rsp, Off));
            break;
          default:
            ZEN_ABORT();
          }
        }
        _ add(asmjit::x86::rsp, SaveBytes);
      }

      _ test(asmjit::x86::rax, asmjit::x86::rax);
      _ jz(asmjit::Label(Stub.ResumeLabel));
      _ jmp(asmjit::Label(SharedEnterLabel));
    }

    bindLabel(SharedEnterLabel);
    _ mov(asmjit::x86::r11, asmjit::x86::rax);

    const uint32_t AllocBytes = NumVars ? ZEN_ALIGN(NumVars * 8u, 16u) : 0u;
    if (AllocBytes) {
      _ sub(asmjit::x86::rsp, AllocBytes);
      for (uint32_t I = 0; I < NumVars; ++I) {
        const auto &Info = Layout.getLocalInfo(I);
        const WASMType Ty = Info.getType();
        const int32_t SlotOff = static_cast<int32_t>(I * 8);
        if (Info.inReg()) {
          const auto Reg = static_cast<X64::RegNum>(Info.getReg());
          switch (Ty) {
          case WASMType::F32:
            _ movd(asmjit::x86::edx, X64Reg::getRegRef<X64::F32>(Reg));
            _ mov(asmjit::x86::qword_ptr(asmjit::x86::rsp, SlotOff),
                  asmjit::x86::rdx);
            break;
          case WASMType::F64:
            _ movq(asmjit::x86::rdx, X64Reg::getRegRef<X64::F64>(Reg));
            _ mov(asmjit::x86::qword_ptr(asmjit::x86::rsp, SlotOff),
                  asmjit::x86::rdx);
            break;
          case WASMType::I32:
            ZEN_ASSERT(Reg != X64::RDX && Reg != X64::R11);
            _ mov(asmjit::x86::edx, X64Reg::getRegRef<X64::I32>(Reg));
            _ mov(asmjit::x86::qword_ptr(asmjit::x86::rsp, SlotOff),
                  asmjit::x86::rdx);
            break;
          case WASMType::I64:
            ZEN_ASSERT(Reg != X64::RDX && Reg != X64::R11);
            _ mov(asmjit::x86::qword_ptr(asmjit::x86::rsp, SlotOff),
                  X64Reg::getRegRef<X64::I64>(Reg));
            break;
          default:
            ZEN_ABORT();
          }
          continue;
        }
        const int32_t Off = Info.getOffset();
        if (Ty == WASMType::I32 || Ty == WASMType::F32) {
          _ mov(asmjit::x86::edx,
                asmjit::x86::dword_ptr(ABI.getFrameBaseReg(), Off));
          _ mov(asmjit::x86::qword_ptr(asmjit::x86::rsp, SlotOff),
                asmjit::x86::rdx);
        } else {
          _ mov(asmjit::x86::rdx,
                asmjit::x86::qword_ptr(ABI.getFrameBaseReg(), Off));
          _ mov(asmjit::x86::qword_ptr(asmjit::x86::rsp, SlotOff),
                asmjit::x86::rdx);
        }
      }
      _ mov(asmjit::x86::rsi, asmjit::x86::rsp);
    } else {
      _ xor_(asmjit::x86::esi, asmjit::x86::esi);
    }
    _ mov(asmjit::x86::rdi, ABI.getModuleInstReg());
    _ call(asmjit::x86::r11);
    if (AllocBytes) {
      _ add(asmjit::x86::rsp, AllocBytes);
    }

    _ cmp(asmjit::x86::dword_ptr(ABI.getModuleInstReg(), ExceptionOffset), 0);
    _ jne(asmjit::Label(CurFuncState.ExceptionExitLabel));
    if (Layout.getNumReturns() == 1) {
      emitEpilog(getReturnRegOperand(Layout.getReturnType(0)));
    } else {
      emitEpilog(Operand());
    }
  }

  //
  // prolog and epilog
  //

  // Each Tier-0 callee establishes its own instance state. Fixed registers
  // whose values the caller never reads can stay untouched across any call,
  // including a callee that grows memory. Validation records direct accesses.
  bool usesMemoryRegs() const {
#ifndef ZEN_ENABLE_DWASM
    if (!(Ctx->Func->Stats & Module::SF_memory))
      return false;
#endif
    return Ctx->Mod->getNumTotalMemories() > 0;
  }

  bool preserveReg([[maybe_unused]] X64::GP Reg) const {
#ifndef ZEN_ENABLE_DWASM
    if (Ctx->SelfContainedABI) {
      // Tier-0 saves R12 in the fixed SysV area before stack checks.
      if (Reg == ABI.getGasRegNum())
        return false;
      if (Reg == ABI.getMemoryBase())
        return usesMemoryRegs();
      if (Reg == ABI.getMemorySize())
        return Layout.hasIntLoopLocal() ||
               (Ctx->UseSoftMemCheck && usesMemoryRegs());
      if (Reg == ABI.getGlobalDataBase())
        return Ctx->Func->Stats & Module::SF_global;
    }
#endif
    return true;
  }

  // prolog
  void emitProlog(JITCompilerContext *Ctx) {
    FunctionStartOffset = _ offset();
    // setup stack
    _ push(ABI.getFrameBaseReg());
    _ mov(ABI.getFrameBaseReg(), ABI.getStackPointerReg());
    CurFuncState.FrameSizePatchOffset = _ offset();
    _ long_().sub(ABI.getStackPointerReg(), 0); // to be patched later

    uint32_t ReadOnEntry = 0;
    bool HasCall = false;
    const bool Retain = !Ctx->Mod->hasJITExecutionControls() &&
                        canRetainParams(Ctx, ReadOnEntry, HasCall);
    KeepUntilCall = Retain && HasCall;
    WrapperRegs = 0;
    SkipFixedRegs = Retain && !HasCall;
    if (SkipFixedRegs) {
      // Keep slots and stack probing unchanged. Release dead argument registers
      // before saveParamReg so it skips those stores without changing the ABI.
      for (uint32_t I = 0; I < Ctx->FuncType->NumParams && I < 32; ++I) {
        auto Info = Layout.getLocalInfo(I);
        if (!Info.inReg() || (ReadOnEntry & (1u << I)))
          continue;
        const auto Mask = 1u << Info.getReg();
        if (Info.getType() == WASMType::I32 || Info.getType() == WASMType::I64)
          Layout.markAvailRegMask<X64::I64>(Mask &
                                            ABI.getTempRegMask<X64::I64>());
        else
          Layout.markAvailRegMask<X64::F64>(Mask &
                                            ABI.getTempRegMask<X64::F64>());
        Layout.clearLocalInRegister(I);
      }
    }
    if (Ctx->SelfContainedABI && !SkipFixedRegs) {
      // Save modified GPRs before initializing fixed registers or running
      // stack-overflow checks, so software-exception unwinding via emitEpilog
      // always restores the caller's registers.
      for (uint32_t I = 0; I < Layout.getIntPresSavedCount(); ++I) {
        const X64::GP Reg = ABI.getPresRegNum<X64::I64>(I);
        if (!preserveReg(Reg))
          continue;
        _ mov(
            asmjit::x86::Mem(ABI.getFrameBaseReg(), -(I + 1) * ABI.GpRegWidth),
            X64Reg::getRegRef<X64::I64>(Reg));
      }
      _ mov(ABI.getModuleInstReg(), asmjit::x86::rdi);
      if (preserveReg(ABI.getGlobalDataBase()))
        _ mov(ABI.getGlobalDataBaseReg(),
              asmjit::x86::ptr(ABI.getModuleInstReg(), GlobalBaseOffset));
      if (usesMemoryRegs()) {
        _ mov(ABI.getMemoryBaseReg(),
              asmjit::x86::ptr(ABI.getModuleInstReg(), MemoriesOffset));
        if (Ctx->UseSoftMemCheck) {
          _ mov(ABI.getMemorySizeReg(),
                asmjit::x86::ptr(ABI.getMemoryBaseReg(), MemorySizeOffset));
        }
        _ mov(ABI.getMemoryBaseReg(),
              asmjit::x86::ptr(ABI.getMemoryBaseReg(), MemoryBaseOffset));
      }
    }

#ifdef ZEN_ENABLE_DWASM
    // update stack cost
    auto StackCostAddr = asmjit::x86::ptr(ABI.getModuleInstReg(),
                                          Ctx->Mod->getLayout().StackCostOffset,
                                          sizeof(uint32_t));
    auto TmpReg = Layout.getScopedTempReg<X64::I32, ScopedTempReg0>();
    _ mov(TmpReg, StackCostAddr);
    _ add(TmpReg, Ctx->Func->JITStackCost);
    _ mov(StackCostAddr, TmpReg);
    _ cmp(TmpReg, common::PresetReservedStackSize);
    // jump to exception if exceed max stack size
    _ ja(getExceptLabel(ErrorCode::CallStackExhausted));
#elif defined(ZEN_ENABLE_STACK_CHECK_CPU)
    // visit sp-StackGuardSize to check stack overflow before has not stack to
    // call sig handler StackGuardSize is guard space for sig handler
    _ mov(asmjit::x86::rax,
          asmjit::x86::ptr(ABI.getStackPointerReg(), -common::StackGuardSize));
#else
    // check stack overflow
    auto StackBoundAddr =
        asmjit::x86::ptr(ABI.getModuleInstReg(), StackBoundaryOffset);
    _ cmp(ABI.getStackPointerReg(), StackBoundAddr);
    _ jbe(getExceptLabel(ErrorCode::CallStackExhausted));
#endif

    // save preserved registers
    if (!Ctx->SelfContainedABI) {
      uint32_t PresSaveSize = 0;
      uint32_t IntPresMask = 0;
      for (uint32_t I = 0; I < Layout.getIntPresSavedCount(); ++I) {
        const X64::GP Reg = ABI.getPresRegNum<X64::I64>(I);
        _ mov(
            asmjit::x86::Mem(ABI.getFrameBaseReg(), -(I + 1) * ABI.GpRegWidth),
            X64Reg::getRegRef<X64::I64>(Reg));
        PresSaveSize += ABI.GpRegWidth;
        IntPresMask |= (1 << Reg);
      }
      Layout.markAvailRegMask<X64::I64>(IntPresMask);
      ZEN_ASSERT(PresSaveSize ==
                 Layout.getIntPresSavedCount() * ABI.GpRegWidth);
    }

    if (!Ctx->SelfContainedABI && Layout.hasIntLoopLocal()) {
      _ mov(asmjit::x86::ptr(ABI.getFrameBaseReg(),
                             Layout.getIntLoopLocalSaveOffset()),
            ABI.getMemorySizeReg());
    }

    // initialize all locals to zero
    for (uint32_t I = 0; I < Ctx->Func->NumLocals; ++I) {
      const auto Index = I + Ctx->FuncType->NumParams;
      if (SkipFixedRegs && Index < 32 && !(ReadOnEntry & (1u << Index)))
        continue;
      auto Local = Layout.getLocal(Index);
      if (Local.isReg()) {
        if (Local.getType() == WASMType::I32 ||
            Local.getType() == WASMType::I64) {
          auto Reg = X64Reg::getRegRef<X64::I64>(Local.getReg());
          _ xor_(Reg, Reg);
        } else {
          auto Reg = X64Reg::getRegRef<X64::F64>(Local.getReg());
          _ xorpd(Reg, Reg);
        }
      } else {
        if (Local.getType() == WASMType::I32 ||
            Local.getType() == WASMType::F32) {
          _ mov(Local.getMem<X64::I32>(), 0);
        } else {
          _ mov(Local.getMem<X64::I64>(), 0);
#ifdef ZEN_ENABLE_WASM_SIMD
          if (Local.getType() == WASMType::V128)
            _ mov(Local.getMem<X64::I64>().cloneAdjusted(8), 0);
#endif
        }
      }
    }

    loadGasVal();
  } // EmitProlog

  // epilog
  void emitEpilog(Operand Op) {
    saveGasVal();

#ifdef ZEN_ENABLE_DWASM
    // update stack cost
    auto StackCostAddr = asmjit::x86::ptr(ABI.getModuleInstReg(),
                                          Ctx->Mod->getLayout().StackCostOffset,
                                          sizeof(uint32_t));
    _ sub(StackCostAddr, Ctx->Func->JITStackCost);
#endif

    if (Layout.getNumReturns() == 1) {
      ZEN_ASSERT(Layout.getReturnType(0) == Op.getType());
      switch (Op.getType()) {
      case WASMType::I32:
        mov<X64::I32>(ABI.getRetRegNum<X64::I32>(), Op);
        break;
      case WASMType::I64:
        mov<X64::I64>(ABI.getRetRegNum<X64::I64>(), Op);
        break;
      case WASMType::F32:
        mov<X64::F32>(ABI.getRetRegNum<X64::F32>(), Op);
        break;
#ifdef ZEN_ENABLE_WASM_SIMD
      case WASMType::V128:
        mov<X64::V128>(ABI.getRetRegNum<X64::V128>(), Op);
        break;
#endif
      case WASMType::F64:
        mov<X64::F64>(ABI.getRetRegNum<X64::F64>(), Op);
        break;
      default:
        ZEN_ASSERT(false);
      }
    }
    for (uint32_t I = 0; !SkipFixedRegs && I < Layout.getIntPresSavedCount();
         ++I) {
      const X64::GP Reg = ABI.getPresRegNum<X64::I64>(I);
      if (!preserveReg(Reg))
        continue;
      _ mov(X64Reg::getRegRef<X64::I64>(Reg),
            asmjit::x86::Mem(ABI.getFrameBaseReg(), -(I + 1) * ABI.GpRegWidth));
    }
    if (!Ctx->SelfContainedABI && Layout.hasIntLoopLocal()) {
      _ mov(ABI.getMemorySizeReg(),
            asmjit::x86::ptr(ABI.getFrameBaseReg(),
                             Layout.getIntLoopLocalSaveOffset()));
    }
    _ mov(ABI.getStackPointerReg(), ABI.getFrameBaseReg());
    _ pop(ABI.getFrameBaseReg());
    _ ret();
  } // EmitEpilog

  template <uint32_t SizeRegIndex>
  void emitTableSize(uint32_t TblIdx, Operand EntryIdx) {
    ZEN_ASSERT(EntryIdx.getType() == WASMType::I32);

    ZEN_STATIC_ASSERT(sizeof(TableInstance::CurSize) == sizeof(uint32_t));
    uint32_t SizeOffset = Ctx->Mod->getLayout().TableElemSizeOffset;
    asmjit::x86::Mem SizeAddr(ABI.getModuleInstReg(), SizeOffset,
                              sizeof(SizeOffset));
    // compare entry_idx with sizeReg
    if (EntryIdx.isReg()) {
      ZEN_ASSERT(EntryIdx.isTempReg());
      _ cmp(SizeAddr, EntryIdx.getRegRef<X64::I32>());
    } else if (EntryIdx.isMem()) {
      ZEN_ASSERT(EntryIdx.isTempMem());
      auto SizeReg = Layout.getScopedTempReg<X64::I32, SizeRegIndex>();
      _ mov(SizeReg, SizeAddr);
      _ cmp(SizeReg, EntryIdx.getMem<X64::I32>());
    } else if (EntryIdx.isImm()) {
      _ cmp(SizeAddr, EntryIdx.getImm());
    } else {
      ZEN_ABORT();
    }
    _ jbe(getExceptLabel(ErrorCode::UndefinedElement));
  }

  void emitTableGet(uint32_t TblIdx, Operand Elem, X64::GP ResRegNum) {
    // place table[tbl_idx] to ScopedTempReg1
    emitTableSize<ScopedTempReg0>(TblIdx, Elem);
    auto InstReg = ABI.getModuleInstReg();
    auto ResReg = X64Reg::getRegRef<X64::I32>(ResRegNum);
    constexpr uint32_t Shift = 2;
    uint32_t BaseOffset = Ctx->Mod->getLayout().TableElemBaseOffset;
    // load table[tbl_idx].functions[elem] into register
    if (Elem.isReg()) {
      // elem is in reg, reuse this reg
      _ mov(ResReg, asmjit::x86::ptr(InstReg, Elem.getRegRef<X64::I32>(), Shift,
                                     BaseOffset));
    } else if (Elem.isMem()) {
      // elem  is on stack, load it and save to ScopedTempReg0
      auto ElemReg = Layout.getScopedTempReg<X64::I32, ScopedTempReg0>();
      _ mov(ElemReg, Elem.getMem<X64::I32>());
      _ mov(ResReg, asmjit::x86::ptr(InstReg, ElemReg, Shift, BaseOffset));
    } else if (Elem.isImm()) {
      _ mov(ResReg, asmjit::x86::Mem(InstReg, Elem.getImm() * sizeof(uint32_t) +
                                                  BaseOffset));
    }
  }

public:
  //
  // initialization and finalization
  //

  // finalization after compiling a function
  void finalizeFunction() {
    // update RSP adjustment in prolog with the actual frame size
    ZEN_ASSERT(CurFuncState.FrameSizePatchOffset >= 0);
    auto CurrOffset = _ offset();
    _ setOffset(CurFuncState.FrameSizePatchOffset);
    _ long_().sub(ABI.getStackPointerReg(), Layout.getStackBudget());
    _ setOffset(CurrOffset);
    emitOSRStubs();
    for (const auto &Fixup : NaNFixups) {
      _ bind(Fixup.Entry);
      if (Fixup.Type == WASMType::F32) {
        auto Bits = Layout.getScopedTempReg<X64::I32, ScopedTempReg0>();
        _ mov(Bits, FloatAttr<WASMType::F32>::CanonicalNan);
        ASM.fmov(Fixup.Result, Bits);
      } else {
        auto Bits = Layout.getScopedTempReg<X64::I64, ScopedTempReg0>();
        _ mov(Bits, FloatAttr<WASMType::F64>::CanonicalNan);
        ASM.fmov(Fixup.Result, Bits);
      }
      _ jmp(Fixup.Resume);
    }
    // Emit jump tables and literals after the return and exception paths so
    // hot loop bodies stay free of embedded table data and alignment padding.
    for (const auto &JT : JumpTables) {
      emitJumpTable(JT.Label, JT.Targets);
    }
    for (const auto &Lit : Literals) {
      _ align(asmjit::AlignMode::kData, Lit.Size);
      _ bind(Lit.Label);
      if (Lit.Size == 4)
        _ embedUInt32(static_cast<uint32_t>(Lit.Bits));
      else
        _ embedUInt64(Lit.Bits);
    }
  }

public:
  //
  // temporary, stack and vm state management
  //

#ifndef ZEN_ENABLE_DWASM
  bool isLastLinearRead([[maybe_unused]] uint32_t Index,
                        [[maybe_unused]] const uint8_t *End) const {
#ifdef ZEN_ENABLE_STACK_CHECK_CPU
    return (SkipFixedRegs || KeepUntilCall) && Index < 32 &&
           End - Ctx->Func->CodePtr == LastLocalRead[Index];
#else
    return false;
#endif
  }
#endif

  void callAbsolute(uintptr_t Addr) { _ call(Addr); }

  void setException() {
    if (!Ctx->SelfContainedABI) {
      _ or_(ABI.getGlobalDataBaseReg(), 1);
    }
  }

  void checkCallException(bool IsImport) {
#ifdef ZEN_ENABLE_CPU_EXCEPTION
    bool NeedCheck = IsImport;
#ifdef ZEN_ENABLE_DWASM
    if (Ctx->SelfContainedABI) {
      NeedCheck = true;
    }
#endif
    if (NeedCheck) {
      if (CurFuncState.ExceptionExitLabel == InvalidLabelId) {
        CurFuncState.ExceptionExitLabel = createLabel();
      }
      auto Inst = ABI.getModuleInstReg();
      asmjit::x86::Mem ExceptAddr(Inst, ExceptionOffset, 4);
      _ cmp(ExceptAddr, 0);
      jne(CurFuncState.ExceptionExitLabel);
    }
#else
    if (CurFuncState.ExceptionExitLabel == InvalidLabelId) {
      CurFuncState.ExceptionExitLabel = createLabel();
    }

    if (!IsImport && !Ctx->SelfContainedABI) {
      // has exception, reuse r14
      _ test(ABI.getGlobalDataBaseReg(), 1);
      jne(CurFuncState.ExceptionExitLabel);
    } else {
      auto Inst = ABI.getModuleInstReg();
      asmjit::x86::Mem ExceptAddr(Inst, ExceptionOffset, 4);
      _ cmp(ExceptAddr, 0);

      jne(CurFuncState.ExceptionExitLabel);
    }
#endif // ZEN_ENABLE_CPU_EXCEPTION
  }

  void checkCallIndirectException() { checkCallException(true); }

  uint64_t getMinMemoryBytes() const {
    if (Ctx->Mod->getNumInternalMemories() == 1 &&
        Ctx->Mod->getNumTotalMemories() == 1) {
      return uint64_t(Ctx->Mod->getDefaultMemoryEntry().InitSize) *
             common::DefaultBytesNumPerPage;
    }
    return 0;
  }

  template <WASMType Type>
  void checkMemoryOverflow(Operand Base, uint32_t Offset) {
    if (!Ctx->UseSoftMemCheck) {
      return;
    }
    constexpr uint32_t Size = getWASMTypeSize<Type>();
    // Static min_size bounds-check elimination (cf. Wasmtime/Cranelift):
    // Wasm linear memory starts at InitSize * 64 KiB and can only grow.
    if (Base.isImm()) {
      const uint64_t End = uint64_t(static_cast<uint32_t>(Base.getImm())) +
                           uint64_t(Offset) + uint64_t(Size);
      if (End <= getMinMemoryBytes()) {
        return;
      }
      if (End > UINT32_MAX) {
        _ jmp(getExceptLabel(ErrorCode::OutOfBoundsMemory));
        return;
      }
      // Instantiation asserts TotalMemSize <= UINT32_MAX (instantiator.cpp:304)
      // and growLinearMemory rejects NewMemSize >= UINT32_MAX
      // (instance.cpp:227), so r12d cannot wrap at 4 GiB today. Prefer 64-bit
      // r12 cmp whenever End fits in signed imm32 (identical encoding size).
      if (End <= static_cast<uint64_t>(INT32_MAX)) {
        _ cmp(ABI.getMemorySizeReg(), static_cast<int32_t>(End));
      } else {
        _ cmp(X64Reg::getRegRef<X64::I32>(ABI.getMemorySize()),
              static_cast<uint32_t>(End));
      }
      _ jb(getExceptLabel(ErrorCode::OutOfBoundsMemory));
      return;
    }

    Offset += Size;
    // check (offset + size) overflow
    if (Offset < Size) {
      _ jmp(getExceptLabel(ErrorCode::OutOfBoundsMemory));
      return;
    }

    auto BaseRegNum = Layout.getScopedTemp<X64::I32, ScopedTempReg0>();
    auto BaseReg = X64Reg::getRegRef<X64::I32>(BaseRegNum);
    mov<X64::I32>(BaseRegNum, Base);
    _ add(BaseReg, Offset);
    _ jc(getExceptLabel(ErrorCode::OutOfBoundsMemory));
    _ cmp(BaseReg, X64Reg::getRegRef<X64::I32>(ABI.getMemorySize()));
    _ ja(getExceptLabel(ErrorCode::OutOfBoundsMemory));
  }

public:
  //
  // templated method to handle operations
  //

  // in alphabetical order
  // binary operator
  template <WASMType Type, BinaryOperator Opr, bool CheckNaN = true>
  Operand handleBinaryOpImpl(Operand LHS, Operand RHS) {
    constexpr X64::Type X64Type = getX64TypeFromWASMType<Type>();
    auto Emit = [&](const auto &Dst, Operand Src) {
      BinaryOperatorImpl<X64Type, Opr>::emit(ASM, Dst, Src);
      if constexpr (CheckNaN && isWASMTypeFloat<Type>())
        canonicalizeNaN<Type>(Dst);
    };
    if constexpr (isWASMTypeFloat<Type>()) {
      if (LHS.isReg() && !LHS.isTempReg()) {
        Emit(LHS.getRegRef<X64Type>(), RHS);
        return LHS;
      }
    }
    constexpr bool IsCommutative =
        Opr == BinaryOperator::BO_ADD || Opr == BinaryOperator::BO_MUL ||
        Opr == BinaryOperator::BO_AND || Opr == BinaryOperator::BO_OR ||
        Opr == BinaryOperator::BO_XOR;

    // Single-pass register reuse (cf. V8 Liftoff RegisterReuse / Wasmtime Winch
    // value-stack destination targeting): reuse a popped temp register in
    // place, commute mem/imm LHS into a temp-reg RHS (avoiding RAX bounce), or
    // load LHS straight into the destination register when it does not alias
    // RHS.
    if (LHS.isReg() && LHS.isTempReg()) {
      Emit(LHS.getRegRef<X64Type>(), RHS);
      Layout.clearAvailReg<X64Type>(
          static_cast<typename X64TypeAttr<X64Type>::RegNum>(LHS.getReg()));
      return LHS;
    }

    if constexpr (IsCommutative) {
      if (RHS.isReg() && RHS.isTempReg()) {
        Emit(RHS.getRegRef<X64Type>(), LHS);
        Layout.clearAvailReg<X64Type>(
            static_cast<typename X64TypeAttr<X64Type>::RegNum>(RHS.getReg()));
        return RHS;
      }
    }

    auto Ret = getTempOperand(Type);
    if (Ret.isReg() && !(RHS.isReg() && RHS.getReg() == Ret.getReg())) {
      auto RetReg = Ret.getReg();
      mov<X64Type>(RetReg, LHS);
      Emit(X64Reg::getRegRef<X64Type>(RetReg), RHS);
      return Ret;
    }

    auto ResReg = toReg<X64Type, ScopedTempReg0>(LHS);
    Emit(X64Reg::getRegRef<X64Type>(ResReg), RHS);
    mov<X64Type>(Ret, ResReg);
    return Ret;
  }

  template <WASMType Type, UnaryOperator Opr>
  Operand handleBitCountOpImpl(Operand Op) {
    constexpr auto X64Type = getX64TypeFromWASMType<Type>();

    // Reuse popped temp register in place (cf. V8 Liftoff / Wasmtime Winch).
    if (Op.isReg() && Op.isTempReg()) {
      UnaryOperatorImpl<X64Type, Opr>::emit(ASM, Op.getRegRef<X64Type>());
      Layout.clearAvailReg<X64Type>(
          static_cast<typename X64TypeAttr<X64Type>::RegNum>(Op.getReg()));
      return Op;
    }

    auto Ret = getTempOperand(Type);
    auto RegNum = Ret.isReg()
                      ? Ret.getReg()
                      : static_cast<X64::RegNum>(
                            Layout.getScopedTemp<X64Type, ScopedTempReg0>());

    mov<X64Type>(RegNum, Op);
    UnaryOperatorImpl<X64Type, Opr>::emit(ASM,
                                          X64Reg::getRegRef<X64Type>(RegNum));

    if (!Ret.isReg()) {
      mov<X64Type, ScopedTempReg0>(Ret,
                                   Operand(Type, RegNum, Operand::FLAG_NONE));
    }
    return Ret;
  }

  // compare operator
  template <WASMType Type, CompareOperator Opr>
  Operand handleCompareOpImpl(Operand LHS, Operand RHS) {
    constexpr X64::Type X64Type = getX64TypeFromWASMType<Type>();
    ZEN_ASSERT(LHS.getType() == Type);

    // make comparison
    bool Exchanged = false;
    if (Opr == CompareOperator::CO_EQZ) {
      ZEN_ASSERT(RHS.getType() == WASMType::VOID);
      ZEN_ASSERT(RHS.getKind() == OK_None);
      test<X64Type, ScopedTempReg1>(LHS);
    } else {
      cmp<X64Type, ScopedTempReg1>(LHS, RHS, Exchanged);
    }

    // allocate result register
    typename X64TypeAttr<X64::I32>::RegNum RegNum;
    bool HasTempReg = Layout.hasAvailTempReg<X64::I32>(RegNum);
    if (!HasTempReg) {
      RegNum = Layout.getScopedTemp<X64::I32, ScopedTempReg0>();
    } else {
      Layout.clearAvailReg<X64::I32>(RegNum);
    }
    // setcc to resulta
    if (!Exchanged) {
      setcc<Opr, true>(RegNum);
    } else {
      constexpr CompareOperator ExchangedOpr =
          getExchangedCompareOperator<Opr>();
      setcc<ExchangedOpr, true>(RegNum);
    }
    // make a sign-extension
    _ movsx(X64Reg::getRegRef<X64::I32>(RegNum),
            X64Reg::getRegRef<X64::I8>(RegNum));

    // handle NaN operands
    if (Type == WASMType::F32 || Type == WASMType::F64) {
      auto TmpReg = Layout.getScopedTempReg<X64::I32, ScopedTempReg1>();
      if (Opr == CompareOperator::CO_NE) {
        _ mov(TmpReg, 1);
      } else {
        _ mov(TmpReg, 0);
      }
      _ cmovp(X64Reg::getRegRef<X64::I32>(RegNum), TmpReg);
    }

    if (HasTempReg) {
      return Operand(WASMType::I32, RegNum, Operand::FLAG_TEMP_REG);
    }

    // store to stack
    Operand Ret = getTempStackOperand(WASMType::I32);
    ASM.mov<X64::I32>(Ret.getMem<X64::I32>(),
                      X64Reg::getRegRef<X64::I32>(RegNum));
    return Ret;
  }

  // constant
  template <WASMType Ty>
  Operand handleConstImpl(typename WASMTypeAttr<Ty>::Type Val) {
    if (Ty == WASMType::I32) {
      return X64InstOperand(WASMType::I32, Val);
    }
    if (Ty == WASMType::I64) {
      if (Val >= INT32_MIN && Val <= INT32_MAX) {
        return X64InstOperand(WASMType::I64, (int32_t)Val);
      }
      typename X64TypeAttr<X64::I64>::RegNum RegNum;
      bool HasTempReg = Layout.hasAvailTempReg<X64::I64>(RegNum);
      if (!HasTempReg) {
        RegNum = Layout.getScopedTemp<X64::I64, ScopedTempReg0>();
      } else {
        Layout.clearAvailReg<X64::I64>(RegNum);
      }
      const uint64_t UVal = static_cast<uint64_t>(Val);
      if (UVal <= UINT32_MAX) {
        // x86-64 mov r32, imm32 zero-extends to 64 bits (5-6 B vs 10 B movabs).
        _ mov(X64Reg::getRegRef<X64::I32>(RegNum), static_cast<uint32_t>(UVal));
      } else {
        _ movabs(X64Reg::getRegRef<X64::I64>(RegNum), Val);
      }
      if (HasTempReg) {
        return Operand(WASMType::I64, RegNum, Operand::FLAG_TEMP_REG);
      }
      // store to stack
      Operand Ret = getTempStackOperand(WASMType::I64);
      ASM.mov<X64::I64>(Ret.getMem<X64::I64>(),
                        X64Reg::getRegRef<X64::I64>(RegNum));
      return Ret;
    }
    uint64_t Bits = 0;
    std::memcpy(&Bits, &Val, sizeof(Val));
    constexpr size_t MaxPooledLiterals = 8;
    for (const auto &Lit : Literals) {
      if (Lit.Bits == Bits && Lit.Size == sizeof(Val))
        return Operand(Ty, Lit.Label);
    }
    if (Literals.size() == MaxPooledLiterals) {
      Operand Ret = getTempStackOperand(Ty);
      if constexpr (sizeof(Val) == 4) {
        _ mov(Ret.getMem<X64::I32>(), static_cast<int32_t>(Bits));
      } else {
        auto BitsReg = Layout.getScopedTempReg<X64::I64, ScopedTempReg0>();
        _ movabs(BitsReg, Bits);
        _ mov(Ret.getMem<X64::I64>(), BitsReg);
      }
      return Ret;
    }
    asmjit::Label Label(createLabel());
    Literals.push_back({Bits, Label, sizeof(Val)});
    return Operand(Ty, Label);
  }

  // convert from SrcType to DestType (between integer and float-point)
  // TODO: error-handling and conversion to/from unsigned i64
  template <WASMType DestType, WASMType SrcType, bool Sext>
  Operand handleConvertImpl(Operand Op) {
    if (SrcType == WASMType::I64 && !Sext) {
      return convertFromU64<DestType>(Op);
    }

    constexpr auto X64DestType = getX64TypeFromWASMType<DestType>();
    constexpr auto X64SrcType = getX64TypeFromWASMType<SrcType>();

    auto Ret = getTempOperand(DestType);
    auto RetReg = Ret.isReg()
                      ? Ret.getRegRef<X64DestType>()
                      : Layout.getScopedTempReg<X64DestType, ScopedTempReg0>();
    if (!Op.isReg()) {
      auto RegNum = Layout.getScopedTemp<X64SrcType, ScopedTempReg1>();
      mov<X64SrcType>(RegNum, Op);
      Op = Operand(SrcType, RegNum, Operand::FLAG_NONE);
    }

    // CVTSI2S[SD] merges the high lanes. Break the dependency on the
    // previous scalar result when the source is in a different register file.
    if constexpr (isWASMTypeInteger<SrcType>())
      ASM.xor_<X64DestType>(RetReg, RetReg);
    ConvertOpImpl<X64DestType, X64SrcType, Sext>::emit(
        ASM, RetReg, Op.getRegRef<X64SrcType>());
    if constexpr (isWASMTypeFloat<SrcType>())
      canonicalizeNaN<DestType>(RetReg);

    if (!Ret.isReg()) {
      ASM.mov<X64DestType>(Ret.getMem<X64DestType>(), RetReg);
    }
    return Ret;
  }

  template <WASMType DestType> Operand convertFromU64(Operand Op) {
    ZEN_STATIC_ASSERT(isWASMTypeFloat<DestType>());
    constexpr auto X64DestType = getX64TypeFromWASMType<DestType>();

    if (!Op.isReg()) {
      auto RegNum = Layout.getScopedTemp<X64::I64, ScopedTempReg0>();
      mov<X64::I64>(RegNum, Op);
      Op = Operand(WASMType::I64, RegNum, Operand::FLAG_NONE);
    }
    auto OpReg = Op.getRegRef<X64::I64>();

    auto TmpReg = Layout.getScopedTempReg<X64::I64, ScopedTempReg1>();
    _ mov(TmpReg, OpReg);
    _ shr(TmpReg, 1);

    auto TmpReg2 = Layout.getScopedTempReg<X64::I64, ScopedTempReg2>();
    _ mov(TmpReg2, OpReg);
    _ and_(TmpReg2, 0x1);
    _ or_(TmpReg, TmpReg2);

    auto ResReg = Layout.getScopedTempReg<X64DestType, ScopedTempReg0>();
    auto ResRegNum = Layout.getScopedTemp<X64DestType, ScopedTempReg0>();
    ConvertOpImpl<X64DestType, X64::I64, false>::emit(ASM, ResReg, TmpReg);
    ASM.add<X64DestType>(ResReg, ResReg);

    auto Label = _ newLabel();
    _ test(OpReg, OpReg);
    _ js(Label);

    ConvertOpImpl<X64DestType, X64::I64, false>::emit(ASM, ResReg, OpReg);
    _ bind(Label);

    auto Ret = getTempOperand(DestType);
    mov<X64DestType, ScopedTempReg0>(
        Ret, Operand(DestType, ResRegNum, Operand::FLAG_NONE));
    return Ret;
  }

  // float div
  template <WASMType Type, BinaryOperator Opr>
  Operand handleFDivOpImpl(Operand LHS, Operand RHS) {
    ZEN_ASSERT(LHS.getType() == Type);
    ZEN_ASSERT(RHS.getType() == Type);
    ZEN_ASSERT(Type == WASMType::F32 || Type == WASMType::F64);

    constexpr X64::Type X64Type = getX64TypeFromWASMType<Type>();

    typedef typename X64TypeAttr<X64Type>::RegNum RegNum;

    bool LHSIsReg = true;
    if (!LHS.isReg()) {
      LHSIsReg = false;
      RegNum LHSReg = Layout.getScopedTemp<X64Type, ScopedTempReg0>();
      mov<X64Type>(LHSReg, LHS);
      LHS = Operand(Type, LHSReg, Operand::FLAG_NONE);
    } else {
      Layout.clearAvailReg<X64Type>((RegNum)LHS.getReg());
    }

    if (RHS.isImm()) {
      RegNum RHSReg = Layout.getScopedTemp<X64Type, ScopedTempReg1>();
      mov<X64Type>(RHSReg, RHS);
      RHS = Operand(Type, RHSReg, Operand::FLAG_NONE);
    }

    BinaryOperatorImpl<X64Type, Opr>::emit(ASM, LHS, RHS);
    canonicalizeNaN<Type>(LHS.getRegRef<X64Type>());

    if (LHSIsReg) {
      return LHS;
    }

    Operand Ret = getTempOperand(Type);
    mov<X64Type, ScopedTempReg0>(Ret, LHS);
    return Ret;
  }

  template <WASMType Type>
  Operand handleFloatCopysignImpl(Operand LHS, Operand RHS) {
    constexpr auto X64Type = getX64TypeFromWASMType<Type>();
    auto LHSRegNum = toReg<X64Type, ScopedTempReg0>(LHS);
    auto LHSReg = X64Reg::getRegRef<X64Type>(LHSRegNum);
    auto RHSRegNum = toReg<X64Type, ScopedTempReg1>(RHS);
    auto RHSReg = X64Reg::getRegRef<X64Type>(RHSRegNum);

    constexpr auto X64IntType =
        getX64TypeFromWASMType<FloatAttr<Type>::IntType>();
    auto ImmReg = Layout.getScopedTempReg<X64Type, ScopedTempReg2>();
    auto MaskReg = Layout.getScopedTempReg<X64IntType, ScopedTempReg0>();
    auto SignMask = FloatAttr<Type>::SignMask;

    _ mov(MaskReg, ~SignMask);
    ASM.fmov(ImmReg, MaskReg);
    ASM.and_<X64Type>(LHSReg, ImmReg);

    _ mov(MaskReg, SignMask);
    ASM.fmov(ImmReg, MaskReg);
    ASM.and_<X64Type>(RHSReg, ImmReg);

    ASM.or_<X64Type>(LHSReg, RHSReg);

    auto Ret = getTempOperand(Type);
    mov<X64Type>(Ret, LHSRegNum);
    return Ret;
  }

  template <WASMType Type, BinaryOperator Opr>
  Operand handleFloatMinMaxImpl(Operand LHS, Operand RHS) {
    ZEN_STATIC_ASSERT(isWASMTypeFloat<Type>());
    constexpr auto X64Type = getX64TypeFromWASMType<Type>();

    auto TmpReg = Layout.getScopedTempReg<X64Type, ScopedTempReg0>();
    auto TmpRegNum = Layout.getScopedTemp<X64Type, ScopedTempReg0>();
    auto TmpReg2 = Layout.getScopedTempReg<X64Type, ScopedTempReg2>();
    auto TmpRegNum2 = Layout.getScopedTemp<X64Type, ScopedTempReg2>();

    mov<X64Type>(TmpRegNum, LHS);
    BinaryOperatorImpl<X64Type, Opr>::emit(ASM, TmpReg, RHS);

    bool Exchanged = false;
    cmp<X64Type, ScopedTempReg1>(LHS, RHS, Exchanged);
    auto HandleNaN = _ newLabel();
    auto Finish = _ newLabel();
    _ jp(HandleNaN);
    _ jne(Finish);

    constexpr auto X64IntType =
        getX64TypeFromWASMType<FloatAttr<Type>::IntType>();
    auto IntReg = Layout.getScopedTempReg<X64IntType, ScopedTempReg0>();
    auto IntReg2 = Layout.getScopedTempReg<X64IntType, ScopedTempReg1>();

    // handle 0.0 vs -0.0
    mov<X64Type>(TmpRegNum2, LHS);
    _ mov(IntReg, Opr == BinaryOperator::BO_MIN ? FloatAttr<Type>::NegZero : 0);
    ASM.fmov(IntReg2, TmpReg2);
    _ cmp(IntReg, IntReg2);
    _ jne(Finish);
    mov<X64Type>(TmpRegNum, LHS);
    _ jmp(Finish);

    _ bind(HandleNaN);
    auto CanonicalNaN = FloatAttr<Type>::CanonicalNan;
    _ mov(IntReg, CanonicalNaN);
    ASM.fmov(TmpReg, IntReg);

    _ bind(Finish);
    auto Ret = getTempOperand(Type);
    mov<X64Type, ScopedTempReg0>(Ret,
                                 Operand(Type, TmpRegNum, Operand::FLAG_NONE));
    return Ret;
  }

  template <WASMType Type, bool IsRem>
  Operand tryEmitUnsignedConstantDivRem(Operand Dividend, uint32_t Divisor) {
    ZEN_STATIC_ASSERT(Type == WASMType::I32 || Type == WASMType::I64);
    ZEN_ASSERT(Divisor != 0);
    ZEN_ASSERT(Type == WASMType::I32 || Divisor <= INT32_MAX);
    constexpr auto X64Type = getX64TypeFromWASMType<Type>();
    constexpr bool Is32Bit = Type == WASMType::I32;
    constexpr unsigned Bits = Is32Bit ? 32 : 64;
    using Word = std::conditional_t<Is32Bit, uint32_t, uint64_t>;
    using DoubleWord = std::conditional_t<Is32Bit, uint64_t, __uint128_t>;

    const auto AX = X64Reg::getRegRef<X64Type>(X64::RAX);
    const auto DX = X64Reg::getRegRef<X64Type>(X64::RDX);
    const auto CX = X64Reg::getRegRef<X64Type>(X64::RCX);
    const unsigned Shift = 31 - __builtin_clz(Divisor);
    const bool IsPowerOfTwo = (Divisor & (Divisor - 1)) == 0;
    Word Reciprocal = 0;
    if (!IsPowerOfTwo) {
      const DoubleWord Scale = DoubleWord{1} << (Bits + Shift);
      const uint32_t Residual = Scale % Divisor;
      // Use the reciprocal only when the quotient needs a multiply and
      // shift. The correction sequence expands this hot code path and can
      // shift later loops across native instruction fetch boundaries.
      if (Divisor - Residual >= (uint32_t{1} << Shift)) {
        return {};
      }
      Reciprocal = Scale / Divisor + 1;
    }
    mov<X64Type>(X64::RAX, Dividend);

    X64::GP ResultReg = X64::RAX;
    if (IsPowerOfTwo) {
      if constexpr (IsRem) {
        _ and_(AX, Divisor - 1);
      } else if (Shift != 0) {
        _ shr(AX, Shift);
      }
    } else {
      if constexpr (Is32Bit) {
        _ mov(CX, Reciprocal);
      } else {
        _ movabs(CX, Reciprocal);
      }
      _ mul(CX);
      if (Shift != 0) {
        _ shr(DX, Shift);
      }
      ResultReg = X64::RDX;

      if constexpr (IsRem) {
        _ imul(DX, DX, Divisor);
        mov<X64Type>(X64::RCX, Dividend);
        _ sub(CX, DX);
        ResultReg = X64::RCX;
      }
    }

    Operand Result = getTempOperand(Type);
    mov<X64Type, ScopedTempReg0>(Result,
                                 Operand(Type, ResultReg, Operand::FLAG_NONE));
    return Result;
  }

  // Magnitude is a non-power of two in [3, INT32_MAX].
  template <WASMType Type, bool IsRem>
  Operand emitSignedReciprocal(Operand Dividend, uint32_t Magnitude,
                               bool Negative) {
    constexpr auto X64Type = getX64TypeFromWASMType<Type>();
    constexpr bool Is32Bit = Type == WASMType::I32;
    constexpr unsigned Bits = Is32Bit ? 32 : 64;
    using Word = std::conditional_t<Is32Bit, uint32_t, uint64_t>;
    using DoubleWord = std::conditional_t<Is32Bit, uint64_t, __uint128_t>;

    // For S = 2^(Bits+s) and m = ceil(S/d), truncation is exact when
    // m*d - S < 2^(s+1). Try a positive signed multiplier first. If it
    // fails, doubling S guarantees the bound since d < 2^(s+2).
    unsigned Shift = 30 - __builtin_clz(Magnitude);
    const DoubleWord Scale = DoubleWord{1} << (Bits + Shift);
    const Word Base = Scale / Magnitude;
    const uint32_t Residual = Scale % Magnitude;
    Word Magic = Base + 1;
    if (Magnitude - Residual >= (uint32_t{1} << (Shift + 1))) {
      Magic = 2 * Base + (2 * Residual >= Magnitude) + 1;
      ++Shift;
    }

    const auto AX = X64Reg::getRegRef<X64Type>(X64::RAX);
    const auto DX = X64Reg::getRegRef<X64Type>(X64::RDX);
    const auto CX = X64Reg::getRegRef<X64Type>(X64::RCX);
    mov<X64Type>(X64::RAX, Dividend);
    _ mov(CX, AX);
    if constexpr (Is32Bit) {
      _ mov(DX, Magic);
    } else {
      _ movabs(DX, Magic);
    }
    _ imul(DX);
    if (Magic >> (Bits - 1)) {
      // Signed IMUL used m - 2^Bits. Restore x in the high half.
      _ add(DX, CX);
    }
    if (Shift) {
      _ sar(DX, Shift);
    }
    // The reciprocal is strictly above 1/d, so negative exact multiples
    // also need the correction from floor to truncation toward zero.
    if constexpr (IsRem) {
      _ mov(AX, CX);
    }
    const auto Sign = IsRem ? AX : CX;
    _ shr(Sign, Bits - 1);
    _ add(DX, Sign);
    if constexpr (IsRem) {
      _ imul(DX, DX, Magnitude);
      _ sub(CX, DX);
    } else if (Negative) {
      _ neg(DX);
    }
    Operand Result = getTempOperand(Type);
    mov<X64Type>(Result, IsRem ? X64::RCX : X64::RDX);
    return Result;
  }

  template <WASMType Type, bool IsRem>
  Operand tryEmitSignedConstantDivRem(Operand Dividend, int32_t Divisor) {
    constexpr auto X64Type = getX64TypeFromWASMType<Type>();
    const uint32_t Magnitude =
        Divisor < 0 ? uint32_t{0} - static_cast<uint32_t>(Divisor)
                    : static_cast<uint32_t>(Divisor);
    if (Magnitude == 0 || (!IsRem && Divisor == -1)) {
      return {};
    }
    if ((Magnitude & (Magnitude - 1)) != 0) {
      return emitSignedReciprocal<Type, IsRem>(Dividend, Magnitude,
                                               Divisor < 0);
    }
    if (IsRem && Magnitude == 1) {
      return Operand(Type, 0);
    }

    const auto AX = X64Reg::getRegRef<X64Type>(X64::RAX);
    mov<X64Type>(X64::RAX, Dividend);

    if (Magnitude != 1) {
      const uint32_t Mask = Magnitude - 1;
      const auto DX = X64Reg::getRegRef<X64Type>(X64::RDX);
      if constexpr (Type == WASMType::I32) {
        ASM.cdq();
      } else {
        ASM.cqo();
      }
      // Bias negative dividends so the quotient rounds toward zero.
      _ and_(DX, Mask);
      _ add(AX, DX);
      if constexpr (IsRem) {
        _ and_(AX, Mask);
        _ sub(AX, DX);
      } else {
        _ sar(AX, 31 - __builtin_clz(Magnitude));
        if (Divisor < 0) {
          _ neg(AX);
        }
      }
    }

    Operand Result = getTempOperand(Type);
    mov<X64Type>(Result, X64::RAX);
    return Result;
  }

  // integer div
  template <WASMType Type, BinaryOperator Opr>
  Operand handleIDivOpImpl(Operand LHS, Operand RHS) {
    ZEN_ASSERT(LHS.getType() == Type);
    ZEN_ASSERT(RHS.getType() == Type);
    ZEN_ASSERT(Type == WASMType::I32 || Type == WASMType::I64);

    constexpr X64::Type X64Type = getX64TypeFromWASMType<Type>();

    constexpr bool IsUnsigned =
        (Opr == BinaryOperator::BO_DIV_U || Opr == BinaryOperator::BO_REM_U);
    constexpr bool IsRem =
        (Opr == BinaryOperator::BO_REM_U || Opr == BinaryOperator::BO_REM_S);

    if (RHS.isImm()) {
      const int32_t Immediate = RHS.getImm();
      Operand Result;
      if constexpr (IsUnsigned) {
        // i64 literals use a signed 32-bit immediate. The remainder sequence
        // multiplies by the same positive immediate with sign extension.
        const bool CanLower =
            Type == WASMType::I32 ? Immediate != 0 : Immediate > 0;
        if (CanLower) {
          Result = tryEmitUnsignedConstantDivRem<Type, IsRem>(LHS, Immediate);
        }
      } else {
        Result = tryEmitSignedConstantDivRem<Type, IsRem>(LHS, Immediate);
      }
      if (!Result.isNone()) {
        return Result;
      }
    }

    uint32_t NormalPathLabel = 0;
    uint32_t EndLabel = 0;

    Operand Ret = getTempOperand(Type);
    bool Exchanged = false;

    // rem_s
    if (!IsUnsigned) {
      NormalPathLabel = createLabel();
      EndLabel = createLabel();

      Operand CmpOpnd;
      if (X64Type == X64::I32) {
        CmpOpnd = Operand(Type, 0x80000000U);
      } else {
        auto RegNum = Layout.getScopedTemp<X64Type, ScopedTempReg0>();
        _ movabs(X64Reg::getRegRef<X64::I64>(RegNum), 0x8000000000000000ULL);
        CmpOpnd = Operand(Type, RegNum, Operand::FLAG_NONE);
      }

      cmp<X64Type, ScopedTempReg1>(LHS, CmpOpnd, Exchanged);
      jne(NormalPathLabel);

      if (X64Type == X64::I32) {
        CmpOpnd = Operand(Type, 0xffffffffU);
      } else {
        auto RegNum = Layout.getScopedTemp<X64Type, ScopedTempReg0>();
        _ movabs(X64Reg::getRegRef<X64::I64>(RegNum), 0xffffffffffffffffULL);
        CmpOpnd = Operand(Type, RegNum, Operand::FLAG_NONE);
      }

      cmp<X64Type, ScopedTempReg1>(RHS, CmpOpnd, Exchanged);
      jne(NormalPathLabel);

      if (IsRem) {
        mov<X64Type, ScopedTempReg0>(Ret, Operand(Type, 0));
        branch(EndLabel);
      } else {
        _ jmp(getExceptLabel(ErrorCode::IntegerOverflow));
      }

      bindLabel(NormalPathLabel);
    }

#ifndef ZEN_ENABLE_CPU_EXCEPTION
    cmp<X64Type, ScopedTempReg1>(RHS, Operand(Type, 0), Exchanged);
    _ je(getExceptLabel(ErrorCode::IntegerDivByZero));
#endif // ZEN_ENABLE_CPU_EXCEPTION

    mov<X64Type>(X64::RAX, LHS);
    if (IsUnsigned) {
      auto RDXReg = X64Reg::getRegRef<X64Type>(X64::GP::RDX);
      ASM.xor_<X64Type>(RDXReg, RDXReg);
    } else if (X64Type == X64::I32) {
      ASM.cdq();
    } else if (X64Type == X64::I64) {
      ASM.cqo();
    }

    if (!RHS.isReg()) {
      mov<X64Type>(X64::RCX, RHS);
      RHS = Operand(Type, X64::RCX, Operand::FLAG_NONE);
    }

    BinaryOperatorImpl<X64Type, Opr>::emit(ASM, RHS, RHS);

    if (IsRem) {
      mov<X64Type, ScopedTempReg0>(Ret,
                                   Operand(Type, X64::RDX, Operand::FLAG_NONE));
    } else {
      mov<X64Type, ScopedTempReg0>(Ret,
                                   Operand(Type, X64::RAX, Operand::FLAG_NONE));
    }

    // rem_s
    if (!IsUnsigned && IsRem) {
      bindLabel(EndLabel);
    }

    return Ret;
  }

  template <WASMType DestType, WASMType SrcType, bool Sext>
  Operand handleFloatToIntImpl(Operand Op) {
    // tag dispatch
    return handleFloatToIntImpl<DestType, SrcType>(
        Op, std::integral_constant<bool, Sext>());
  }

  // extend from stype to dtype in same type kind (integer or floating-point)
  template <WASMType DestType, WASMType SrcType, bool Sext>
  Operand handleIntExtendImpl(Operand Op) {
    constexpr auto X64DestType = getX64TypeFromWASMType<DestType>();
    constexpr auto X64SrcType = getX64TypeFromWASMType<SrcType>();

    auto Ret = getTempOperand(DestType);
    auto RegNum = Layout.getScopedTemp<X64DestType, ScopedTempReg0>();
    auto RetReg = Ret.isReg() ? Ret.getRegRef<X64DestType>()
                              : X64Reg::getRegRef<X64DestType>(RegNum);

    using ExtendOp = ExtendOperatorImpl<X64DestType, X64SrcType, Sext>;
    if (Op.isImm()) {
      auto RegNum2 = Layout.getScopedTemp<X64SrcType, ScopedTempReg1>();
      auto TmpReg = X64Reg::getRegRef<X64SrcType>(RegNum2);
      _ mov(TmpReg, Op.getImm());
      ExtendOp::emit(ASM, RetReg, TmpReg);
    } else if (Op.isReg()) {
      ExtendOp::emit(ASM, RetReg, Op.getRegRef<X64SrcType>());
    } else {
      ExtendOp::emit(ASM, RetReg, Op.getMem<X64SrcType>());
    }

    if (Ret.isMem()) {
      _ mov(Ret.getMem<X64DestType>(), RetReg);
    }
    return Ret;
  }

  // fused compare and branch
  template <WASMType CondType, CompareOperator Opr, bool TrueBr>
  void handleFusedCompareBranchImpl(Operand CmpLHS, Operand CmpRHS,
                                    uint32_t Label) {
    constexpr X64::Type X64CondType = getX64TypeFromWASMType<CondType>();
    ZEN_ASSERT(CmpLHS.getType() == CondType);

    // make comparison
    bool Exchanged = false;
    if (Opr == CompareOperator::CO_EQZ) {
      ZEN_ASSERT(CmpRHS.getType() == WASMType::VOID);
      ZEN_ASSERT(CmpRHS.getKind() == OK_None);
      test<X64CondType, ScopedTempReg1>(CmpLHS);
    } else {
      cmp<X64CondType, ScopedTempReg1>(CmpLHS, CmpRHS, Exchanged);
    }

    if (!Exchanged) {
      jmpcc<Opr, TrueBr>(Label);
    } else {
      constexpr CompareOperator ExchangedOpr =
          getExchangedCompareOperator<Opr>();
      jmpcc<ExchangedOpr, TrueBr>(Label);
    }
  }

  // fused compare and select
  template <WASMType CondType, CompareOperator Opr>
  Operand handleFusedCompareSelectImpl(Operand CmpLHS, Operand CmpRHS,
                                       Operand LHS, Operand RHS) {
    constexpr X64::Type X64CondType = getX64TypeFromWASMType<CondType>();
    ZEN_ASSERT(CmpLHS.getType() == CondType);

    // make comparison
    bool Exchanged = false;
    if (Opr == CompareOperator::CO_EQZ) {
      ZEN_ASSERT(CmpRHS.getType() == WASMType::VOID);
      ZEN_ASSERT(CmpRHS.getKind() == OK_None);
      test<X64CondType, ScopedTempReg1>(CmpLHS);
    } else {
      cmp<X64CondType, ScopedTempReg1>(CmpLHS, CmpRHS, Exchanged);
    }

    ZEN_ASSERT(LHS.getType() == RHS.getType());
    switch (LHS.getType()) {
    case WASMType::I32:
      return selectWithCMovOnFlags<WASMType::I32, Opr>(LHS, RHS, Exchanged);
    case WASMType::I64:
      return selectWithCMovOnFlags<WASMType::I64, Opr>(LHS, RHS, Exchanged);
    case WASMType::F32:
      return fusedCompareSelectWithIf<WASMType::F32, Opr>(LHS, RHS, Exchanged);
#ifdef ZEN_ENABLE_WASM_SIMD
    case WASMType::V128:
      return fusedCompareSelectWithIf<WASMType::V128, Opr>(LHS, RHS, Exchanged);
#endif
    case WASMType::F64:
      return fusedCompareSelectWithIf<WASMType::F64, Opr>(LHS, RHS, Exchanged);
    default:
      ZEN_ABORT();
    }
  }

  // load value from memory
  template <X64::Type DestType, X64::Type SrcType = DestType, bool Sext = false>
  void loadRegFromMem(X64::RegNum Val, asmjit::x86::Mem Mem) {
    LoadOperatorImpl<DestType, SrcType, Sext>::emit(ASM, Val, Mem);
  }

  // store value to memory
  template <X64::Type Ty>
  void storeRegToMem(X64::RegNum Val, asmjit::x86::Mem Mem) {
    ASM.mov<Ty>(Mem, X64Reg::getRegRef<Ty>(Val));
  }

  // store value to memory
  template <X64::Type Ty, uint32_t TempRegIndex>
  void storeImmToMem(uint32_t Val, asmjit::x86::Mem Mem) {
    ASM.mov<Ty>(Mem, Val);
  }

private:
  template <WASMType SrcType>
  asmjit::x86::Mem getLoadAddress(Operand Base, uint32_t Offset) {
    constexpr X64::Type AddrType =
        getX64TypeFromWASMType<X64OnePassABI::WASMAddrType>();
    ZEN_ASSERT(Base.getType() == X64OnePassABI::WASMAddrType);

    checkMemoryOverflow<SrcType>(Base, Offset);

    bool UseImmAddr = Base.isImm();
    typename X64TypeAttr<AddrType>::RegNum BaseReg =
        X64::RAX; // the initial value only used to suppress compiler error

    asmjit::x86::Mem Addr;
    if (Base.isReg()) {
      BaseReg = (typename X64TypeAttr<AddrType>::RegNum)Base.getReg();
    } else if (Base.isMem()) {
      BaseReg = Layout.getScopedTemp<AddrType, ScopedTempReg1>();
      ASM.mov<AddrType>(X64Reg::getRegRef<AddrType>(BaseReg),
                        Base.getMem<AddrType>());
    } else if (Base.isImm()) {
      uint64_t Offset64 = (uint64_t)Offset;
      Offset64 += (uint32_t)Base.getImm();
      if (Offset64 > INT32_MAX) {
#ifdef ZEN_ENABLE_BUILTIN_WASI
        // WASI (non-blockchain): compute the real large address so the
        // software OOB check fires correctly per the WASM spec.
        BaseReg = Layout.getScopedTemp<AddrType, ScopedTempReg1>();
        _ mov(X64Reg::getRegRef<X64::I32>(BaseReg), (uint32_t)Base.getImm());
        UseImmAddr = false;
#else
        // Blockchain mode: clamp to INT32_MAX so the resulting address
        // falls in a deterministic out-of-range region; CPU exception
        // (SIGSEGV) will trap it via the guard mapping.
        Offset = INT32_MAX; // invalid addr
#endif
      } else {
        Offset = (uint32_t)Offset64;
      }
    } else {
      ZEN_ABORT();
    }

    Addr = UseImmAddr ? asmjit::x86::Mem(ABI.getMemoryBaseReg(), Offset,
                                         getWASMTypeSize<SrcType>())
                      : asmjit::x86::Mem(ABI.getMemoryBaseReg(),
                                         X64Reg::getRegRef<X64::I32>(BaseReg),
                                         0, Offset, getWASMTypeSize<SrcType>());

    if (!UseImmAddr && (Offset > (uint32_t)INT32_MAX)) {
      auto MemAddrReg = Layout.getScopedTemp<AddrType, ScopedTempReg2>();
      _ mov(X64Reg::getRegRef<X64::I32>(MemAddrReg), Offset);
      _ add(X64Reg::getRegRef<X64::I64>(MemAddrReg),
            X64Reg::getRegRef<X64::I64>(BaseReg));
      _ add(X64Reg::getRegRef<X64::I64>(MemAddrReg), ABI.getMemoryBaseReg());
      Addr = asmjit::x86::Mem(X64Reg::getRegRef<X64::I64>(MemAddrReg), 0,
                              getWASMTypeSize<SrcType>());
    }

    return Addr;
  }

public:
#ifndef ZEN_ENABLE_DWASM
  Operand getLocalLoadBase(uint32_t LocalIdx) {
    return Layout.getLocal(LocalIdx);
  }
#endif

  template <WASMType Type>
  Operand handleLoadAdd(Operand LHS, Operand Base, uint32_t Offset) {
    constexpr auto Ty = getX64TypeFromWASMType<Type>();
    auto Addr = getLoadAddress<Type>(Base, Offset);
    if (LHS.isReg() && LHS.isTempReg()) {
      ASM.add<Ty>(LHS.getRegRef<Ty>(), Addr);
      Layout.clearAvailReg<Ty>(
          static_cast<typename X64TypeAttr<Ty>::RegNum>(LHS.getReg()));
      return LHS;
    }
    auto Result = getTempOperand(Type);
    if (Result.isReg() && !(Base.isReg() && Base.getReg() == Result.getReg())) {
      auto ResReg = Result.getReg();
      mov<Ty>(ResReg, LHS);
      ASM.add<Ty>(X64Reg::getRegRef<Ty>(ResReg), Addr);
      return Result;
    }
    auto Reg = toReg<Ty, ScopedTempReg0>(LHS);
    ASM.add<Ty>(X64Reg::getRegRef<Ty>(Reg), Addr);
    mov<Ty>(Result, Reg);
    return Result;
  }

  // load from memory in SrcType and return in DestType
  template <WASMType DestType, WASMType SrcType, bool Sext>
  Operand handleLoadImpl(Operand Base, uint32_t Offset, uint32_t Align) {
    constexpr X64::Type X64DestType = getX64TypeFromWASMType<DestType>();
    constexpr X64::Type X64SrcType = getX64TypeFromWASMType<SrcType>();
    auto Addr = getLoadAddress<SrcType>(Base, Offset);
    typename X64TypeAttr<X64DestType>::RegNum ValReg;
    bool HasTempReg = Layout.hasAvailTempReg<X64DestType>(ValReg);
    if (!HasTempReg) {
      ValReg = Layout.getScopedTemp<X64DestType, ScopedTempReg0>();
    }
    LoadOperatorImpl<X64DestType, X64SrcType, Sext>::emit(
        ASM, X64Reg::getRegRef<X64DestType>(ValReg), Addr);
    if (HasTempReg) {
      Layout.clearAvailReg<X64DestType>(ValReg);
      return Operand(DestType, ValReg, Operand::FLAG_TEMP_REG);
    }
    Operand Ret = getTempStackOperand(DestType);
    ASM.mov<X64DestType>(Ret.getMem<X64DestType>(),
                         X64Reg::getRegRef<X64DestType>(ValReg));
    return Ret;
  }

  // shift
  template <WASMType Type, BinaryOperator Opr>
  Operand handleShiftOpImpl(Operand LHS, Operand RHS) {
    ZEN_ASSERT(LHS.getType() == Type);
    ZEN_ASSERT(RHS.getType() == Type);
    constexpr X64::Type X64Type = getX64TypeFromWASMType<Type>();

    // Materialize a non-immediate shift count in RCX/CL first so direct
    // destination loads cannot clobber RHS (RCX is never a temp reg).
    if (RHS.isMem() || RHS.isReg()) {
      mov<X64Type>(X64::RCX, RHS);
      RHS = Operand(Type, X64::RCX, Operand::FLAG_NONE);
    }

    // Reuse popped temp register in place (cf. V8 Liftoff / Wasmtime Winch).
    if (LHS.isReg() && LHS.isTempReg()) {
      BinaryOperatorImpl<X64Type, Opr>::emit(ASM, LHS.getRegRef<X64Type>(),
                                             RHS);
      Layout.clearAvailReg<X64Type>(
          static_cast<typename X64TypeAttr<X64Type>::RegNum>(LHS.getReg()));
      return LHS;
    }

    auto Ret = getTempOperand(Type);
    if (Ret.isReg()) {
      auto RetReg = Ret.getReg();
      mov<X64Type>(RetReg, LHS);
      BinaryOperatorImpl<X64Type, Opr>::emit(
          ASM, X64Reg::getRegRef<X64Type>(RetReg), RHS);
      return Ret;
    }

    auto ResReg = toReg<X64Type, ScopedTempReg0>(LHS);
    BinaryOperatorImpl<X64Type, Opr>::emit(
        ASM, X64Reg::getRegRef<X64Type>(ResReg), RHS);
    mov<X64Type>(Ret, ResReg);
    return Ret;
  }

  // store value to memory in Type
  template <WASMType Type>
  void handleStoreImpl(Operand Value, Operand Base, uint32_t Offset,
                       uint32_t Align) {
    constexpr X64::Type X64Type = getX64TypeFromWASMType<Type>();
    constexpr X64::Type AddrType =
        getX64TypeFromWASMType<X64OnePassABI::WASMAddrType>();
    ZEN_ASSERT(Base.getType() == X64OnePassABI::WASMAddrType);

    checkMemoryOverflow<Type>(Base, Offset);

    bool UseImmAddr = Base.isImm();
    X64::RegNum RegNum = 0;
    if (Base.isReg()) {
      RegNum = Base.getReg();
    } else if (Base.isMem()) {
      RegNum = Layout.getScopedTemp<AddrType, ScopedTempReg1>();
      ASM.mov<AddrType>(X64Reg::getRegRef<AddrType>(RegNum),
                        Base.getMem<AddrType>());
    } else if (Base.isImm()) {
      uint64_t Offset64 = (uint64_t)Offset;
      Offset64 += (uint32_t)Base.getImm();
      if (Offset64 > INT32_MAX) {
#ifdef ZEN_ENABLE_BUILTIN_WASI
        // WASI (non-blockchain): compute the real large address so the
        // software OOB check fires correctly per the WASM spec.
        RegNum = Layout.getScopedTemp<AddrType, ScopedTempReg1>();
        _ mov(X64Reg::getRegRef<X64::I32>(RegNum), (uint32_t)Base.getImm());
        UseImmAddr = false;
#else
        // Blockchain mode: clamp to INT32_MAX so the resulting address
        // falls in a deterministic out-of-range region; CPU exception
        // (SIGSEGV) will trap it via the guard mapping.
        Offset = INT32_MAX; // invalid addr
#endif
      } else {
        Offset = (uint32_t)Offset64;
      }
    } else {
      ZEN_ABORT();
    }

    asmjit::x86::Mem Addr =
        UseImmAddr ? asmjit::x86::Mem(ABI.getMemoryBaseReg(), Offset,
                                      getWASMTypeSize<Type>())
                   : asmjit::x86::Mem(ABI.getMemoryBaseReg(),
                                      X64Reg::getRegRef<X64::I32>(RegNum), 0,
                                      Offset, getWASMTypeSize<Type>());

    if (!UseImmAddr && (Offset > (uint32_t)INT32_MAX)) {
      auto MemAddrReg = Layout.getScopedTemp<AddrType, ScopedTempReg2>();
      _ mov(X64Reg::getRegRef<X64::I32>(MemAddrReg), Offset);
      _ add(X64Reg::getRegRef<X64::I64>(MemAddrReg),
            X64Reg::getRegRef<X64::I64>(RegNum));
      _ add(X64Reg::getRegRef<X64::I64>(MemAddrReg), ABI.getMemoryBaseReg());
      Addr = asmjit::x86::Mem(X64Reg::getRegRef<X64::I64>(MemAddrReg), 0,
                              getWASMTypeSize<Type>());
    }

    mov<X64Type, ScopedTempReg0>(Addr, Value);
  }

  Operand handleIntTruncImpl(Operand Op) {
    auto Src = toReg<X64::I64, ScopedTempReg0>(Op);
    auto Dest = getTempOperand(WASMType::I32);
    mov<X64::I32, false>(Dest, Src);
    return Dest;
  }

  // floating-point unary operators
  template <WASMType Type, UnaryOperator Opr>
  Operand handleUnaryOpImpl(Operand Op) {
    ZEN_STATIC_ASSERT(Type == WASMType::F32 || Type == WASMType::F64);
    switch (Opr) {
    case UnaryOperator::UO_ABS:
      return floatAbs<Type>(Op);
    case UnaryOperator::UO_NEG:
      return floatNeg<Type>(Op);
    case UnaryOperator::UO_SQRT:
      return floatSqrt<Type>(Op);
    case UnaryOperator::UO_CEIL:
    case UnaryOperator::UO_FLOOR:
    case UnaryOperator::UO_NEAREST:
    case UnaryOperator::UO_TRUNC:
      return floatRound<Type, Opr>(Op);
    default:
      ZEN_ABORT();
    }
  }

public:
  //
  // branch, call and return instructions
  //

  // in alphabetical order
  // branch to given label
  void branch(uint32_t LabelIdx) {
    asmjit::Label L(LabelIdx);
    _ jmp(L);
  }

  void branchLTU(uint32_t LabelIdx) { _ jb(asmjit::Label(LabelIdx)); }

  // branch to label if cond is false
  void branchFalse(Operand Cond, uint32_t LabelIdx) {
    ZEN_ASSERT(Cond.getType() == WASMType::I32 ||
               Cond.getType() == WASMType::I64);
    asmjit::Label L(LabelIdx);
    if (!Cond.isImm()) {
      test<ScopedTempReg1>(Cond);
      _ je(L);
    } else if (!Cond.getImm()) {
      _ jmp(L);
    }
  }

  // branch to label if cond is true
  void branchTrue(Operand Cond, uint32_t LabelIdx) {
    ZEN_ASSERT(Cond.getType() == WASMType::I32 ||
               Cond.getType() == WASMType::I64);
    asmjit::Label L(LabelIdx);
    if (!Cond.isImm()) {
      test<ScopedTempReg1>(Cond);
      _ jne(L);
    } else if (Cond.getImm()) {
      _ jmp(L);
    }
  }

  // branch to table index
  void handleBranchTableImpl(Operand Index,
                             const std::vector<uint32_t> &LabelIdxs) {
    ZEN_ASSERT(Index.getType() == WASMType::I32);
    ZEN_ASSERT(LabelIdxs.size() >= 1);
    uint32_t Bound = LabelIdxs.size() - 1; // last item is default
    // compare index with bound
    if (Index.isImm()) {
      uint32_t IndexImm =
          ((uint32_t)Index.getImm() < Bound) ? Index.getImm() : Bound;
      asmjit::Label L(LabelIdxs[IndexImm]);
      _ jmp(L);
      return;
    }

    // load index into register if necessary
    auto IndexReg = Index.isReg()
                        ? Index.getRegRef<X64::I32>()
                        : Layout.getScopedTempReg<X64::I32, ScopedTempReg1>();
    if (!Index.isReg()) {
      _ mov(IndexReg, Index.getMem<X64::I32>());
    }
    // compare index with bound
    _ cmp(IndexReg, Bound);
    // jump to default label if index >= bound
    _ jae(asmjit::Label(LabelIdxs[Bound]));

    // for small tables, generate if (index == i) goto i; after jae above,
    // index == 0 is the only remaining in-bounds case.
    switch (Bound) {
    case 4:
      _ cmp(IndexReg, 3);
      _ je(asmjit::Label(LabelIdxs[3]));
      // fall through
    case 3:
      _ cmp(IndexReg, 2);
      _ je(asmjit::Label(LabelIdxs[2]));
      // fall through
    case 2:
      _ cmp(IndexReg, 1);
      _ je(asmjit::Label(LabelIdxs[1]));
      // fall through
    case 1:
      _ jmp(asmjit::Label(LabelIdxs[0]));
      return;
    default:
      break;
    }

    // Defer table emission to finalizeFunction() and omit the default slot
    // already handled by the bounds check above.
    uint32_t Table = createLabel();
    auto JmpReg = Layout.getScopedTempReg<X64::I64, ScopedTempReg2>();
    _ lea(JmpReg, asmjit::x86::ptr(asmjit::Label(Table)));
    _ jmp(
        asmjit::x86::Mem(JmpReg, IndexReg, sizeof(uintptr_t) == 4 ? 2 : 3, 0));
    JumpTables.push_back(
        {Table,
         std::vector<uint32_t>(LabelIdxs.begin(), LabelIdxs.begin() + Bound)});
  }

  // call

  Operand handleCallImpl(uint32_t FuncIdx, uintptr_t Target, bool IsImport,
                         bool FarCall, const ArgumentInfo &ArgInfo,
                         const std::vector<Operand> &Args) {
    // Straight-line wrappers have no local accesses after the first call.
    // Any arguments and live stack entries are already independent temporaries.
    if (WrapperRegs) {
      Layout.markAvailRegMask<X64::I64>(WrapperRegs);
      WrapperRegs = 0;
    }
    return emitCall(
        ArgInfo, Args, [this] { saveGasVal(); },
        [&]() {

#ifdef ZEN_ENABLE_DWASM
          // if is_import, update WasmInstance::is_host_api
          if (IsImport) {
            auto InHostAPIFlagAddr = asmjit::x86::ptr(
                ABI.getModuleInstReg(), InHostApiOffset, InHostApiSize);
            _ mov(InHostAPIFlagAddr, 1);
          }
#endif

          // generate call, emit call or record relocation for patching
          if (Target) {
            _ call(Ctx->Precompile ? NativeImage::Import + FuncIdx : Target);
          } else {
            size_t Offset = _ offset();
            _ dw(0);
            _ dd(0); // reserve 6 bytes
            ZEN_ASSERT(_ offset() - Offset == 6);
            Patcher.addCallEntry(Offset - FunctionStartOffset,
                                 _ offset() - Offset, FuncIdx);
          }
        },
        [this, IsImport, FuncIdx]() {
          loadGasVal();
          checkCallException(IsImport);
#ifdef ZEN_ENABLE_DWASM
          (void)FuncIdx;
          const bool Reload = Ctx->SelfContainedABI && usesMemoryRegs();
#else
          // R13/R12 are callee-saved. Only a positive validation proof
          // can rule out changes to the underlying base and size.
          const bool Reload =
              Ctx->SelfContainedABI && usesMemoryRegs() &&
              (IsImport || !Ctx->Mod->getCodeEntry(FuncIdx)
                                ->Summary.preservesMemoryLayout());
#endif
          if (Reload) {
            _ mov(ABI.getMemoryBaseReg(),
                  asmjit::x86::ptr(ABI.getModuleInstReg(), MemoriesOffset));
            if (Ctx->UseSoftMemCheck) {
              _ mov(ABI.getMemorySizeReg(),
                    asmjit::x86::ptr(ABI.getMemoryBaseReg(), MemorySizeOffset));
            }
            _ mov(ABI.getMemoryBaseReg(),
                  asmjit::x86::ptr(ABI.getMemoryBaseReg(), MemoryBaseOffset));
          }

#ifdef ZEN_ENABLE_DWASM
          // if is_import, update WasmInstance::is_host_api
          if (IsImport) {
            auto InHostAPIFlagAddr = asmjit::x86::ptr(
                ABI.getModuleInstReg(), InHostApiOffset, InHostApiSize);
            _ mov(InHostAPIFlagAddr, 0);
          }
#endif
        });
  }

  // call indirect
  Operand handleCallIndirectImpl(uint32_t TypeIdx, Operand Callee,
                                 uint32_t TblIdx, const ArgumentInfo &ArgInfo,
                                 const std::vector<Operand> &Arg) {
    uint32_t NumHostAPIs = Ctx->Mod->getNumImportFunctions();
    return emitCall(
        ArgInfo, Arg,
        // prepare call, check and load callee address into %rax (return
        // reg)
        [this, NumHostAPIs, TypeIdx, Callee, TblIdx]() {
          saveGasVal();

          auto FuncIdxReg = Layout.getScopedTemp<X64::I32, ScopedTempReg0>();

          auto FuncIdx = X64Reg::getRegRef<X64::I32>(FuncIdxReg);

          emitTableGet(TblIdx, Callee, FuncIdxReg);

          auto InstReg = ABI.getModuleInstReg();

          _ cmp(FuncIdx, -1);
          _ je(getExceptLabel(ErrorCode::UninitializedElement));

          constexpr uint32_t Shift0 = 2;
          auto IndexesBaseOffset =
              Ctx->Mod->getLayout().FuncTypeIndexesBaseOffset;
          asmjit::x86::Mem TypeIdxAddr(InstReg, FuncIdx, Shift0,
                                       IndexesBaseOffset, sizeof(TypeIdx));

          _ cmp(TypeIdxAddr, TypeIdx);
          _ jne(getExceptLabel(ErrorCode::IndirectCallTypeMismatch));

#ifdef ZEN_ENABLE_DWASM
          // check func_idx < import_funcs_count (is_import)
          // if is_import, update WasmInstance::is_host_api
          auto UpdateFlagLabel = createLabel();
          auto EndUpdateFlagLabel = createLabel();

          _ cmp(FuncIdx, NumHostAPIs);
          branchLTU(UpdateFlagLabel);
          branch(EndUpdateFlagLabel);

          bindLabel(UpdateFlagLabel);
          auto InHostAPIFlagAddr = asmjit::x86::ptr(
              ABI.getModuleInstReg(), InHostApiOffset, InHostApiSize);
          _ mov(InHostAPIFlagAddr, 1);

          bindLabel(EndUpdateFlagLabel);
#endif

          auto FuncPtr = ABI.getCallTargetReg();
          constexpr uint32_t Shift = sizeof(void *) == 4 ? 2 : 3;
          asmjit::x86::Mem FuncPtrAddr(
              InstReg, FuncIdx, Shift,
              Ctx->Mod->getLayout().FuncPtrsBaseOffset);

          _ mov(FuncPtr, FuncPtrAddr);
        },
        // generate call
        [&]() { _ call(ABI.getCallTargetReg()); },
        [this]() {
          loadGasVal();
          checkCallIndirectException();
          if (Ctx->SelfContainedABI && usesMemoryRegs()) {
            _ mov(ABI.getMemoryBaseReg(),
                  asmjit::x86::ptr(ABI.getModuleInstReg(), MemoriesOffset));
            if (Ctx->UseSoftMemCheck) {
              _ mov(ABI.getMemorySizeReg(),
                    asmjit::x86::ptr(ABI.getMemoryBaseReg(), MemorySizeOffset));
            }
            _ mov(ABI.getMemoryBaseReg(),
                  asmjit::x86::ptr(ABI.getMemoryBaseReg(), MemoryBaseOffset));
          }

#ifdef ZEN_ENABLE_DWASM
          // because func_idx reg not available in post_call
          // so just update the flag directly now(have performance cost)
          auto InHostAPIFlagAddr = asmjit::x86::ptr(
              ABI.getModuleInstReg(), InHostApiOffset, InHostApiSize);
          _ mov(InHostAPIFlagAddr, 0); // update flag back
#endif
        });
  }

  // branch to label if ZF is set
  void je(uint32_t LabelIdx) {
    asmjit::Label L(LabelIdx);
    _ je(L);
  }

  // branch to label if ZF is 1
  void jne(uint32_t LabelIdx) {
    asmjit::Label L(LabelIdx);
    _ jne(L);
  }

  // return
  void handleReturnImpl(Operand Op) { emitEpilog(Op); }

  // unreachable
  void handleUnreachableImpl() {
    _ jmp(getExceptLabel(ErrorCode::Unreachable));
  }

public:
  //
  // non-templated method to handle other individual opcode
  //

  // in alphabetical order

  // memory grow
  Operand handleMemoryGrowImpl(Operand Op) {
    static TypeEntry SigBuf = {
        .NumParams = 1,
        .NumParamCells = 1,
        .NumReturns = 1,
        .NumReturnCells = 1,
        .ReturnTypes = {WASMType::I32},
        {
            .ParamTypesVec = {WASMType::I32},
        },
        .SmallestTypeIdx = uint32_t(-1),
        .ExtReturnTypes = nullptr,
    };

    X64ArgumentInfo ArgInfo(&SigBuf);
    std::vector<Operand> Args({Op});
    return emitCall(
        ArgInfo, Args,
        []() {
          // prepare call, no nothing
        },
        [this]() {
          // generate call, emit call to wasm_enlarge_memory_wrapper
          _ call(uintptr_t(Instance::growInstanceMemoryOnJIT));
          asmjit::Label CallFail = _ newLabel();
          _ cmp(ABI.getRetReg<X64::I32>(), 0);
          _ jl(CallFail); // less than 0, jump to call fail
          auto InstReg = ABI.getModuleInstReg();
          if (Ctx->UseSoftMemCheck) {
            _ mov(ABI.getMemorySizeReg(),
                  asmjit::x86::Mem(InstReg,
                                   Ctx->Mod->getLayout().MemorySizeOffset));
          }
          _ mov(ABI.getMemoryBaseReg(),
                asmjit::x86::Mem(InstReg,
                                 Ctx->Mod->getLayout().MemoryBaseOffset));
          _ bind(CallFail);
        },
        [] {});
  }

  // memory size
  Operand handleMemorySizeImpl() {
    Operand Ret = getTempOperand(WASMType::I32);
    const auto &RetReg =
        Ret.isReg() ? Ret.getRegRef<X64::I32>()
                    : Layout.getScopedTempReg<X64::I32, ScopedTempReg1>();
    if (Ctx->UseSoftMemCheck) {
      _ mov(RetReg, X64Reg::getRegRef<X64::I32>(ABI.getMemorySize()));
      _ shr(RetReg, 16);
    } else {
      _ mov(RetReg,
            asmjit::x86::dword_ptr(ABI.getModuleInstReg(),
                                   Ctx->Mod->getLayout().MemoryPagesOffset));
    }
    if (Ret.isMem()) {
      // mov retReg to return memory
      _ mov(Ret.getMem<X64::I32>(), RetReg);
    }
    return Ret;
  }

  void handleMemoryInitImpl(uint32_t DataIdx, Operand Dst, Operand Src,
                            Operand Len) {
    static TypeEntry SigBuf = {
        .NumParams = 4,
        .NumParamCells = 4,
        .NumReturns = 0,
        .NumReturnCells = 0,
        .ReturnTypes = {},
        {
            .ParamTypesVec = {WASMType::I32, WASMType::I32, WASMType::I32,
                              WASMType::I32},
        },
        .SmallestTypeIdx = uint32_t(-1),
        .ExtReturnTypes = nullptr,
    };
    X64ArgumentInfo ArgInfo(&SigBuf);
    std::vector<Operand> Args{handleConstImpl<WASMType::I32>(DataIdx), Dst, Src,
                              Len};
    emitCall(
        ArgInfo, Args, [this] { saveGasVal(); },
        [this] { _ call(uintptr_t(Instance::memoryInitOnJIT)); },
        [this] {
          loadGasVal();
          checkCallException(true);
        });
  }

  void handleDataDropImpl(uint32_t DataIdx) {
    static TypeEntry SigBuf = {
        .NumParams = 1,
        .NumParamCells = 1,
        .NumReturns = 0,
        .NumReturnCells = 0,
        .ReturnTypes = {},
        {
            .ParamTypesVec = {WASMType::I32},
        },
        .SmallestTypeIdx = uint32_t(-1),
        .ExtReturnTypes = nullptr,
    };
    X64ArgumentInfo ArgInfo(&SigBuf);
    std::vector<Operand> Args{handleConstImpl<WASMType::I32>(DataIdx)};
    emitCall(
        ArgInfo, Args, [this] { saveGasVal(); },
        [this] { _ call(uintptr_t(Instance::dataDropOnJIT)); },
        [this] { loadGasVal(); });
  }

  void handleMemoryCopyImpl(Operand Dst, Operand Src, Operand Len) {
    static TypeEntry SigBuf = {
        .NumParams = 3,
        .NumParamCells = 3,
        .NumReturns = 0,
        .NumReturnCells = 0,
        .ReturnTypes = {},
        {
            .ParamTypesVec = {WASMType::I32, WASMType::I32, WASMType::I32},
        },
        .SmallestTypeIdx = uint32_t(-1),
        .ExtReturnTypes = nullptr,
    };
    X64ArgumentInfo ArgInfo(&SigBuf);
    std::vector<Operand> Args{Dst, Src, Len};
    emitCall(
        ArgInfo, Args, [this] { saveGasVal(); },
        [this] { _ call(uintptr_t(Instance::memoryCopyOnJIT)); },
        [this] {
          loadGasVal();
          checkCallException(true);
        });
  }

  void handleMemoryFillImpl(Operand Dst, Operand Val, Operand Len) {
    static TypeEntry SigBuf = {
        .NumParams = 3,
        .NumParamCells = 3,
        .NumReturns = 0,
        .NumReturnCells = 0,
        .ReturnTypes = {},
        {
            .ParamTypesVec = {WASMType::I32, WASMType::I32, WASMType::I32},
        },
        .SmallestTypeIdx = uint32_t(-1),
        .ExtReturnTypes = nullptr,
    };
    X64ArgumentInfo ArgInfo(&SigBuf);
    std::vector<Operand> Args{Dst, Val, Len};
    emitCall(
        ArgInfo, Args, [this] { saveGasVal(); },
        [this] { _ call(uintptr_t(Instance::memoryFillOnJIT)); },
        [this] {
          loadGasVal();
          checkCallException(true);
        });
  }

  void handleTableInitImpl(uint32_t TableIdx, uint32_t ElemIdx, Operand Dst,
                           Operand Src, Operand Len) {
    static TypeEntry SigBuf = {
        .NumParams = 5,
        .NumParamCells = 5,
        .NumReturns = 0,
        .NumReturnCells = 0,
        .ReturnTypes = {},
        {
            .ParamTypesVec = {WASMType::I32, WASMType::I32, WASMType::I32,
                              WASMType::I32, WASMType::I32},
        },
        .SmallestTypeIdx = uint32_t(-1),
        .ExtReturnTypes = nullptr,
    };
    X64ArgumentInfo ArgInfo(&SigBuf);
    std::vector<Operand> Args{handleConstImpl<WASMType::I32>(TableIdx),
                              handleConstImpl<WASMType::I32>(ElemIdx), Dst, Src,
                              Len};
    emitCall(
        ArgInfo, Args, [this] { saveGasVal(); },
        [this] { _ call(uintptr_t(Instance::tableInitOnJIT)); },
        [this] {
          loadGasVal();
          checkCallException(true);
        });
  }

  void handleElemDropImpl(uint32_t ElemIdx) {
    static TypeEntry SigBuf = {
        .NumParams = 1,
        .NumParamCells = 1,
        .NumReturns = 0,
        .NumReturnCells = 0,
        .ReturnTypes = {},
        {
            .ParamTypesVec = {WASMType::I32},
        },
        .SmallestTypeIdx = uint32_t(-1),
        .ExtReturnTypes = nullptr,
    };
    X64ArgumentInfo ArgInfo(&SigBuf);
    std::vector<Operand> Args{handleConstImpl<WASMType::I32>(ElemIdx)};
    emitCall(
        ArgInfo, Args, [this] { saveGasVal(); },
        [this] { _ call(uintptr_t(Instance::elemDropOnJIT)); },
        [this] { loadGasVal(); });
  }

  void handleTableCopyImpl(uint32_t DstTableIdx, uint32_t SrcTableIdx,
                           Operand Dst, Operand Src, Operand Len) {
    static TypeEntry SigBuf = {
        .NumParams = 5,
        .NumParamCells = 5,
        .NumReturns = 0,
        .NumReturnCells = 0,
        .ReturnTypes = {},
        {
            .ParamTypesVec = {WASMType::I32, WASMType::I32, WASMType::I32,
                              WASMType::I32, WASMType::I32},
        },
        .SmallestTypeIdx = uint32_t(-1),
        .ExtReturnTypes = nullptr,
    };
    X64ArgumentInfo ArgInfo(&SigBuf);
    std::vector<Operand> Args{handleConstImpl<WASMType::I32>(DstTableIdx),
                              handleConstImpl<WASMType::I32>(SrcTableIdx), Dst,
                              Src, Len};
    emitCall(
        ArgInfo, Args, [this] { saveGasVal(); },
        [this] { _ call(uintptr_t(Instance::tableCopyOnJIT)); },
        [this] {
          loadGasVal();
          checkCallException(true);
        });
  }

  Operand handleMaskedSelect(Operand Value, Operand Mask, Operand LHS,
                             Operand RHS) {
    ZEN_ASSERT(Value.isTempReg() && Value.getType() == WASMType::I32);
    ZEN_ASSERT(Mask.isImm() && Mask.getType() == WASMType::I32);
    ZEN_ASSERT(LHS.getType() == RHS.getType());
    const uint32_t Bits = static_cast<uint32_t>(Mask.getImm());
    // TEST r8, imm8 is sufficient when all bits outside the low byte
    // are clear in the mask. In particular, 0x80 is not sign extended.
    if (Bits <= UINT8_MAX)
      _ test(Value.getRegRef<X64::I8>(), Bits);
    else
      _ test(Value.getRegRef<X64::I32>(), Bits);
    if (LHS.getType() == WASMType::I32)
      return selectWithCMovOnFlags<WASMType::I32, CompareOperator::CO_NE>(
          LHS, RHS, false);
    ZEN_ASSERT(LHS.getType() == WASMType::I64);
    return selectWithCMovOnFlags<WASMType::I64, CompareOperator::CO_NE>(
        LHS, RHS, false);
  }

  // select
  Operand handleSelectImpl(Operand Cond, Operand LHS, Operand RHS) {
    ZEN_ASSERT(LHS.getType() == RHS.getType());
    ZEN_ASSERT(Cond.getType() == WASMType::I32 ||
               Cond.getType() == WASMType::I64);
    switch (LHS.getType()) {
    case WASMType::I32:
      return selectWithCMov<WASMType::I32>(Cond, LHS, RHS);
    case WASMType::I64:
      return selectWithCMov<WASMType::I64>(Cond, LHS, RHS);
    case WASMType::F32:
      return selectWithIf<WASMType::F32>(Cond, LHS, RHS);
#ifdef ZEN_ENABLE_WASM_SIMD
    case WASMType::V128:
      return selectWithIf<WASMType::V128>(Cond, LHS, RHS);
#endif
    case WASMType::F64:
      return selectWithIf<WASMType::F64>(Cond, LHS, RHS);
    default:
      ZEN_ABORT();
    }
  }

private:
  template <WASMType Type>
  Operand selectWithCMov(Operand Cond, Operand LHS, Operand RHS) {
    test<ScopedTempReg1>(Cond);
    return selectWithCMovOnFlags<Type, CompareOperator::CO_NE>(LHS, RHS, false);
  }

  template <WASMType Type, CompareOperator Opr>
  Operand selectWithCMovOnFlags(Operand LHS, Operand RHS,
                                bool CompareExchanged) {
    constexpr X64::Type X64Type = getX64TypeFromWASMType<Type>();
    typename X64TypeAttr<X64Type>::RegNum ResReg;
    bool KeepRHS = false;
    if (LHS.isReg() && LHS.isTempReg()) {
      ResReg = (typename X64TypeAttr<X64Type>::RegNum)LHS.getReg();
      Layout.clearAvailReg<X64Type>(ResReg);
    } else if (RHS.isReg() && RHS.isTempReg()) {
      ResReg = (typename X64TypeAttr<X64Type>::RegNum)RHS.getReg();
      Layout.clearAvailReg<X64Type>(ResReg);
      KeepRHS = true;
    } else if (LHS.isImm()) {
      ResReg = Layout.getScopedTemp<X64Type, ScopedTempReg0>();
      mov<X64Type>(ResReg, LHS);
    } else {
      ResReg = Layout.getScopedTemp<X64Type, ScopedTempReg0>();
      mov<X64Type>(ResReg, RHS);
      KeepRHS = true;
    }

    Operand Other = KeepRHS ? LHS : RHS;
    if (CompareExchanged) {
      constexpr CompareOperator ExchangedOpr =
          getExchangedCompareOperator<Opr>();
      cmovcc<X64Type, ExchangedOpr>(ResReg, Other, KeepRHS);
    } else {
      cmovcc<X64Type, Opr>(ResReg, Other, KeepRHS);
    }

    if (ResReg != Layout.getScopedTemp<X64Type, ScopedTempReg0>()) {
      return KeepRHS ? RHS : LHS;
    }

    Operand Ret = getTempOperand(Type);
    mov<X64Type>(Ret, ResReg);
    return Ret;
  }

  template <WASMType Type>
  Operand selectWithIf(Operand Cond, Operand LHS, Operand RHS) {
    auto Ret = getTempOperand(Type);
    constexpr auto X64Type = getX64TypeFromWASMType<Type>();
    auto RegNum = Layout.getScopedTemp<X64Type, ScopedTempReg0>();

    auto Label = createLabel();
    mov<X64Type>(RegNum, LHS);
    test<ScopedTempReg1>(Cond);
    jne(Label);
    mov<X64Type>(RegNum, RHS);
    bindLabel(Label);

    ZEN_ASSERT(!Ret.isImm());
    mov<X64Type, ScopedTempReg0>(Ret,
                                 Operand(Type, RegNum, Operand::FLAG_NONE));
    return Ret;
  }

  template <WASMType Type, CompareOperator Opr>
  Operand fusedCompareSelectWithIf(Operand LHS, Operand RHS, bool Exchanged) {
    auto Ret = getTempOperand(Type);
    constexpr auto X64Type = getX64TypeFromWASMType<Type>();
    auto RegNum = Layout.getScopedTemp<X64Type, ScopedTempReg0>();

    auto Label = createLabel();
    mov<X64Type>(RegNum, LHS);

    if (Exchanged) {
      constexpr auto ExchangedOpr = getExchangedCompareOperator<Opr>();
      jmpcc<ExchangedOpr, true>(Label);
    } else {
      jmpcc<Opr, true>(Label);
    }

    mov<X64Type>(RegNum, RHS);
    bindLabel(Label);

    ZEN_ASSERT(!Ret.isImm());
    mov<X64Type, ScopedTempReg0>(Ret,
                                 Operand(Type, RegNum, Operand::FLAG_NONE));
    return Ret;
  }

private:
  //
  // helper functions, move to op_assembler_x64.h?
  //

  template <X64::Type Ty, CompareOperator Opr>
  void cmovcc(X64::RegNum Dest, Operand Value, bool OnTrue) {
    const auto &DestReg = X64Reg::getRegRef<Ty>(Dest);
    auto Emit = [&](const auto &Src) {
      switch (Opr) {
#define DECL_OPERATOR(M, C, T, F)                                              \
  case CompareOperator::CO_##C:                                                \
    if (OnTrue)                                                                \
      _ T(DestReg, Src);                                                       \
    else                                                                       \
      _ F(DestReg, Src);                                                       \
    return;
        DECL_CMOVCC_OPERATOR()
#undef DECL_OPERATOR
      }
      ZEN_UNREACHABLE();
    };
    if (Value.isMem()) {
      Emit(Value.getMem<Ty>());
    } else {
      auto Src = toReg<Ty, ScopedTempReg1>(Value);
      Emit(X64Reg::getRegRef<Ty>(Src));
    }
  }

  // get an operand in register, using a scoped temp if necessary
  template <X64::Type Ty, uint32_t Temp> X64::RegNum toReg(Operand Op) {
    if (Op.isReg()) {
      return Op.getReg();
    }
    auto TmpReg = Layout.getScopedTemp<Ty, Temp>();
    mov<Ty>(TmpReg, Op);
    return TmpReg;
  }

  // compare value
  template <X64::Type Ty, uint32_t TempRegIndex>
  void cmp(Operand LHS, Operand RHS, bool &Exchanged) {
    // floating-point constants are stored on stack
    ZEN_ASSERT(Ty == X64::I32 || Ty == X64::I64 ||
               (!LHS.isImm() && !RHS.isImm()));

    // in case the caller forgets to initialize this parameter
    Exchanged = false;

    if (LHS.isReg()) {
      if (RHS.isReg()) {
        ASM.cmp<Ty>(LHS.getRegRef<Ty>(), RHS.getRegRef<Ty>());
      } else if (RHS.isMem()) {
        ASM.cmp<Ty>(LHS.getRegRef<Ty>(), RHS.getMem<Ty>());
      } else {
        ASM.cmp<Ty>(LHS.getRegRef<Ty>(), RHS.getImm());
      }
    } else if (LHS.isMem()) {
      if (RHS.isReg()) {
        Exchanged = true;
        ASM.cmp<Ty>(RHS.getRegRef<Ty>(), LHS.getMem<Ty>());
      } else if (RHS.isMem()) {
        auto Reg = Layout.getScopedTempReg<Ty, TempRegIndex>();
        ASM.mov<Ty>(Reg, LHS.getMem<Ty>());
        ASM.cmp<Ty>(Reg, RHS.getMem<Ty>());
      } else {
        ASM.cmp<Ty>(LHS.getMem<Ty>(), RHS.getImm());
      }
    } else {
      if (RHS.isReg()) {
        Exchanged = true;
        ASM.cmp<Ty>(RHS.getRegRef<Ty>(), LHS.getImm());
      } else if (RHS.isMem()) {
        Exchanged = true;
        ASM.cmp<Ty>(RHS.getMem<Ty>(), LHS.getImm());
      } else {
        auto Reg = Layout.getScopedTempReg<Ty, TempRegIndex>();
        ASM.mov<Ty>(Reg, LHS.getImm());
        ASM.cmp<Ty>(Reg, RHS.getImm());
      }
    }
  }

  // test single value with 0
  template <X64::Type Ty, uint32_t TempRegIndex> void test(Operand Op) {
    if (Op.isReg()) {
      auto Reg = Op.getRegRef<Ty>();
      ASM.test<Ty>(Reg, Reg);
    } else if (Op.isMem()) {
      auto Reg = Layout.getScopedTempReg<Ty, TempRegIndex>();
      ASM.mov<Ty>(Reg, Op.getMem<Ty>());
      ASM.test<Ty>(Reg, Reg);
    } else {
      auto Reg = Layout.getScopedTempReg<Ty, TempRegIndex>();
      ASM.mov<Ty>(Reg, Op.getImm());
      ASM.test<Ty>(Reg, Reg);
    }
  }

  // test single value with 0
  template <uint32_t TempRegIndex> void test(Operand Op) {
    if (Op.getType() == WASMType::I32) {
      test<X64::I32, TempRegIndex>(Op);
    } else if (Op.getType() == WASMType::I64) {
      test<X64::I64, TempRegIndex>(Op);
    } else {
      ZEN_ABORT();
    }
  }

  // Jmpcc
  template <CompareOperator Opr, bool Cond> void jmpcc(uint32_t LabelIdx) {
    constexpr JmpccOperator JmpccOpr = getJmpccOperator<Opr>();
    JmpccOperatorImpl<JmpccOpr, Cond>::emit(ASM, LabelIdx);
  }

  // Setcc
  template <CompareOperator Opr, bool Cond> void setcc(X64::RegNum RegNum) {
    constexpr SetccOperator SetccOpr = getSetccOperator<Opr>();
    SetccOperatorImpl<SetccOpr, Cond>::emit(ASM,
                                            X64Reg::getRegRef<X64::I8>(RegNum));
  }

  template <WASMType Type> Operand floatNeg(Operand Op) {
    constexpr auto X64Type = getX64TypeFromWASMType<Type>();
    constexpr auto X64IntType =
        getX64TypeFromWASMType<FloatAttr<Type>::IntType>();

    auto Ret = getTempOperand(Type);
    auto RegNum = Ret.isReg()
                      ? Ret.getReg()
                      : static_cast<X64::RegNum>(
                            Layout.getScopedTemp<X64Type, ScopedTempReg0>());
    mov<X64Type>(RegNum, Op);

    auto ImmReg = Layout.getScopedTempReg<X64Type, ScopedTempReg1>();
    auto ImmReg2 = Layout.getScopedTempReg<X64IntType, ScopedTempReg0>();

    auto SignMask = FloatAttr<Type>::SignMask;
    _ mov(ImmReg2, SignMask);
    ASM.fmov(ImmReg, ImmReg2);
    ASM.xor_<X64Type>(X64Reg::getRegRef<X64Type>(RegNum), ImmReg);

    if (!Ret.isReg()) {
      mov<X64Type, ScopedTempReg0>(Ret,
                                   Operand(Type, RegNum, Operand::FLAG_NONE));
    }
    return Ret;
  }

  template <WASMType Type> Operand floatAbs(Operand Op) {
    constexpr auto X64Type = getX64TypeFromWASMType<Type>();
    constexpr auto X64IntType =
        getX64TypeFromWASMType<FloatAttr<Type>::IntType>();

    auto TmpReg = Layout.getScopedTempReg<X64Type, ScopedTempReg0>();
    auto TmpRegNum = Layout.getScopedTemp<X64Type, ScopedTempReg0>();
    auto TmpIntReg = Layout.getScopedTempReg<X64IntType, ScopedTempReg0>();

    auto Mask = ~FloatAttr<Type>::SignMask;
    _ mov(TmpIntReg, Mask);
    ASM.fmov(TmpReg, TmpIntReg);

    if (Op.isReg()) {
      ASM.and_<X64Type>(TmpReg, Op.getRegRef<X64Type>());
    } else if (Op.isMem()) {
      auto TmpReg2 = Layout.getScopedTemp<X64Type, ScopedTempReg1>();
      mov<X64Type>(TmpReg2, Op);
      ASM.and_<X64Type>(TmpReg, X64Reg::getRegRef<X64Type>(TmpReg2));
    } else {
      ZEN_ABORT();
    }

    auto Ret = getTempOperand(Type);
    mov<X64Type, ScopedTempReg0>(Ret,
                                 Operand(Type, TmpRegNum, Operand::FLAG_NONE));
    return Ret;
  }

  template <WASMType Type> Operand floatSqrt(Operand Op) {
    constexpr auto X64Type = getX64TypeFromWASMType<Type>();
    auto TmpReg = Layout.getScopedTempReg<X64Type, ScopedTempReg0>();
    auto TmpRegNum = Layout.getScopedTemp<X64Type, ScopedTempReg0>();

    if (Op.isReg()) {
      ASM.sqrt<X64Type>(TmpReg, Op.getRegRef<X64Type>());
    } else if (Op.isMem()) {
      auto TmpReg2 = Layout.getScopedTemp<X64Type, ScopedTempReg1>();
      mov<X64Type>(TmpReg2, Op);
      ASM.sqrt<X64Type>(TmpReg, X64Reg::getRegRef<X64Type>(TmpReg2));
    } else {
      ZEN_ABORT();
    }

    canonicalizeNaN<Type>(TmpReg);
    auto Ret = getTempOperand(Type);
    mov<X64Type, ScopedTempReg0>(Ret,
                                 Operand(Type, TmpRegNum, Operand::FLAG_NONE));
    return Ret;
  }

  template <WASMType Type, UnaryOperator Opr> Operand floatRound(Operand Op) {
    constexpr auto X64Type = getX64TypeFromWASMType<Type>();
    auto TmpReg = Layout.getScopedTempReg<X64Type, ScopedTempReg0>();
    auto TmpRegNum = Layout.getScopedTemp<X64Type, ScopedTempReg0>();

    uint8_t Mode = [] {
      switch (Opr) {
      case UnaryOperator::UO_CEIL:
        return 2;
      case UnaryOperator::UO_FLOOR:
        return 1;
      case UnaryOperator::UO_NEAREST:
        return 0;
      case UnaryOperator::UO_TRUNC:
        return 3;
      default:
        ZEN_ABORT();
      }
    }();

    if (Op.isReg()) {
      if (Type == WASMType::F32) {
        _ roundss(TmpReg, Op.getRegRef<X64Type>(), Mode);
      } else {
        _ roundsd(TmpReg, Op.getRegRef<X64Type>(), Mode);
      }
    } else if (Op.isMem()) {
      auto TmpReg2 = Layout.getScopedTemp<X64Type, ScopedTempReg1>();
      mov<X64Type>(TmpReg2, Op);
      if (Type == WASMType::F32) {
        _ roundss(TmpReg, X64Reg::getRegRef<X64Type>(TmpReg2), Mode);
      } else {
        _ roundsd(TmpReg, X64Reg::getRegRef<X64Type>(TmpReg2), Mode);
      }
    } else {
      ZEN_ABORT();
    }

    canonicalizeNaN<Type>(TmpReg);
    auto Ret = getTempOperand(Type);
    mov<X64Type, ScopedTempReg0>(Ret,
                                 Operand(Type, TmpRegNum, Operand::FLAG_NONE));
    return Ret;
  }

  // truncate float to signed integer
  template <WASMType DestType, WASMType SrcType>
  Operand handleFloatToIntImpl(Operand Opnd, std::true_type) {
    constexpr auto X64DestType = getX64TypeFromWASMType<DestType>();
    constexpr auto X64SrcType = getX64TypeFromWASMType<SrcType>();

    auto Ret = getTempOperand(DestType);
    auto RetReg = Ret.isReg()
                      ? Ret.getRegRef<X64DestType>()
                      : Layout.getScopedTempReg<X64DestType, ScopedTempReg0>();
    if (!Opnd.isReg()) {
      auto RegNum = Layout.getScopedTemp<X64SrcType, ScopedTempReg0>();
      mov<X64SrcType>(RegNum, Opnd);
      Opnd = Operand(SrcType, RegNum, Operand::FLAG_NONE);
    }
    auto OpndReg = Opnd.getRegRef<X64SrcType>();

    ConvertOpImpl<X64DestType, X64SrcType, true>::emit(ASM, RetReg, OpndReg);

    auto Finish = _ newLabel();
    _ cmp(RetReg, 1);
    _ jno(Finish);

    ASM.cmp<X64SrcType>(OpndReg, OpndReg);
    _ jp(getExceptLabel(ErrorCode::InvalidConversionToInteger));

    constexpr auto X64IntSrcType =
        getX64TypeFromWASMType<FloatAttr<SrcType>::IntType>();
    auto TmpFReg = Layout.getScopedTempReg<X64SrcType, ScopedTempReg1>();
    auto TmpIReg = Layout.getScopedTempReg<X64IntSrcType, ScopedTempReg1>();

    auto IntMin = FloatAttr<SrcType>::template int_min<DestType>();
    _ mov(TmpIReg, IntMin);
    ASM.fmov(TmpFReg, TmpIReg);

    ASM.cmp<X64SrcType>(OpndReg, TmpFReg);
    _ jbe(getExceptLabel(ErrorCode::IntegerOverflow));

    ASM.xor_<X64SrcType>(TmpFReg, TmpFReg);
    ASM.cmp<X64SrcType>(TmpFReg, OpndReg);
    _ jb(getExceptLabel(ErrorCode::IntegerOverflow));

    _ bind(Finish);
    if (Ret.isMem()) {
      ASM.mov<X64DestType>(Ret.getMem<X64DestType>(), RetReg);
    }
    return Ret;
  }

  // truncate float to unsigned integer
  template <WASMType DestType, WASMType SrcType>
  Operand handleFloatToIntImpl(Operand Op, std::false_type) {
    constexpr auto X64DestType = getX64TypeFromWASMType<DestType>();
    constexpr auto X64SrcType = getX64TypeFromWASMType<SrcType>();

    auto Ret = getTempOperand(DestType);
    auto RetReg = Ret.isReg()
                      ? Ret.getRegRef<X64DestType>()
                      : Layout.getScopedTempReg<X64DestType, ScopedTempReg0>();
    if (!Op.isReg()) {
      auto RegNum = Layout.getScopedTemp<X64SrcType, ScopedTempReg0>();
      mov<X64SrcType>(RegNum, Op);
      Op = Operand(SrcType, RegNum, Operand::FLAG_NONE);
    }
    auto OpndReg = Op.getRegRef<X64SrcType>();

    constexpr auto X64IntSrcType =
        getX64TypeFromWASMType<FloatAttr<SrcType>::IntType>();
    auto TmpFReg = Layout.getScopedTempReg<X64SrcType, ScopedTempReg1>();
    auto TmpIReg = Layout.getScopedTempReg<X64IntSrcType, ScopedTempReg1>();

    auto IntMax = FloatAttr<SrcType>::template int_max<DestType>();
    _ mov(TmpIReg, IntMax);
    ASM.fmov(TmpFReg, TmpIReg);

    auto AboveIntMax = _ newLabel();
    ASM.cmp<X64SrcType>(OpndReg, TmpFReg);
    _ jae(AboveIntMax);
    _ jp(getExceptLabel(ErrorCode::InvalidConversionToInteger));

    ConvertOpImpl<X64DestType, X64SrcType, false>::emit(ASM, RetReg, OpndReg);

    auto Finish = _ newLabel();
    _ cmp(RetReg, 0);
    _ jge(Finish);
    _ jmp(getExceptLabel(ErrorCode::IntegerOverflow));

    _ bind(AboveIntMax);
    ASM.sub<X64SrcType>(OpndReg, TmpFReg);
    ConvertOpImpl<X64DestType, X64SrcType, false>::emit(ASM, RetReg, OpndReg);

    _ cmp(RetReg, 0);
    _ jl(getExceptLabel(ErrorCode::IntegerOverflow));

    auto TmpIReg2 = Layout.getScopedTempReg<X64DestType, ScopedTempReg2>();
    _ mov(TmpIReg2, 1UL << (getWASMTypeSize<DestType>() * CHAR_BIT - 1));
    _ add(RetReg, TmpIReg2);

    _ bind(Finish);
    if (!Ret.isReg()) {
      ASM.mov<X64DestType>(Ret.getMem<X64DestType>(), RetReg);
    }
    return Ret;
  }

  template <WASMType DestType, WASMType SrcType, bool Sext>
  Operand handleFloatToIntSatImpl(Operand Opnd) {
    constexpr auto X64DestType = getX64TypeFromWASMType<DestType>();
    constexpr auto X64SrcType = getX64TypeFromWASMType<SrcType>();
    constexpr bool IsDestI64 = (DestType == WASMType::I64);
    constexpr bool IsSrcF64 = (SrcType == WASMType::F64);
    constexpr auto X64IntSrcType =
        getX64TypeFromWASMType<FloatAttr<SrcType>::IntType>();

    auto Ret = getTempOperand(DestType);
    auto RetReg = Ret.isReg()
                      ? Ret.getRegRef<X64DestType>()
                      : Layout.getScopedTempReg<X64DestType, ScopedTempReg0>();
    if (!Opnd.isReg()) {
      auto RegNum = Layout.getScopedTemp<X64SrcType, ScopedTempReg0>();
      mov<X64SrcType>(RegNum, Opnd);
      Opnd = Operand(SrcType, RegNum, Operand::FLAG_NONE);
    }
    auto OpndReg = Opnd.getRegRef<X64SrcType>();
    auto TmpFReg = Layout.getScopedTempReg<X64SrcType, ScopedTempReg1>();
    auto TmpIReg = Layout.getScopedTempReg<X64IntSrcType, ScopedTempReg1>();

    auto Finish = _ newLabel();
    auto RetZero = _ newLabel();
    auto RetMax = _ newLabel();

    if constexpr (Sext) {
      auto RetMin = _ newLabel();
      // Exact IEEE-754 thresholds: -0x1p31/-0x1p63 and +0x1p31/+0x1p63.
      constexpr uint64_t MinBits =
          IsSrcF64 ? (IsDestI64 ? 0xc3e0000000000000ULL : 0xc1e0000000000000ULL)
                   : (IsDestI64 ? 0xdf000000ULL : 0xcf000000ULL);
      constexpr uint64_t MaxBits =
          IsSrcF64 ? (IsDestI64 ? 0x43e0000000000000ULL : 0x41e0000000000000ULL)
                   : (IsDestI64 ? 0x5f000000ULL : 0x4f000000ULL);

      ASM.cmp<X64SrcType>(OpndReg, OpndReg);
      _ jp(RetZero);

      _ mov(TmpIReg, MinBits);
      ASM.fmov(TmpFReg, TmpIReg);
      ASM.cmp<X64SrcType>(OpndReg, TmpFReg);
      _ jbe(RetMin);

      _ mov(TmpIReg, MaxBits);
      ASM.fmov(TmpFReg, TmpIReg);
      ASM.cmp<X64SrcType>(OpndReg, TmpFReg);
      _ jae(RetMax);

      ConvertOpImpl<X64DestType, X64SrcType, true>::emit(ASM, RetReg, OpndReg);
      _ jmp(Finish);

      _ bind(RetZero);
      _ xor_(RetReg, RetReg);
      _ jmp(Finish);

      _ bind(RetMin);
      if constexpr (IsDestI64) {
        _ mov(RetReg, static_cast<uint64_t>(INT64_MIN));
      } else {
        _ mov(RetReg, static_cast<uint32_t>(INT32_MIN));
      }
      _ jmp(Finish);

      _ bind(RetMax);
      if constexpr (IsDestI64) {
        _ mov(RetReg, static_cast<uint64_t>(INT64_MAX));
      } else {
        _ mov(RetReg, static_cast<uint32_t>(INT32_MAX));
      }
    } else {
      constexpr uint64_t MaxBits =
          IsSrcF64 ? (IsDestI64 ? 0x43f0000000000000ULL : 0x41f0000000000000ULL)
                   : (IsDestI64 ? 0x5f800000ULL : 0x4f800000ULL);

      // ucomis{s,d}(x, 0.0) sets CF=1 or ZF=1 for NaN, negative, and +-0.0.
      ASM.xor_<X64SrcType>(TmpFReg, TmpFReg);
      ASM.cmp<X64SrcType>(OpndReg, TmpFReg);
      _ jbe(RetZero);

      _ mov(TmpIReg, MaxBits);
      ASM.fmov(TmpFReg, TmpIReg);
      ASM.cmp<X64SrcType>(OpndReg, TmpFReg);
      _ jae(RetMax);

      if constexpr (IsDestI64) {
        constexpr uint64_t HalfBits =
            IsSrcF64 ? 0x43e0000000000000ULL : 0x5f000000ULL;
        auto LargePath = _ newLabel();
        _ mov(TmpIReg, HalfBits);
        ASM.fmov(TmpFReg, TmpIReg);
        ASM.cmp<X64SrcType>(OpndReg, TmpFReg);
        _ jae(LargePath);

        ConvertOpImpl<X64::I64, X64SrcType, true>::emit(ASM, RetReg, OpndReg);
        _ jmp(Finish);

        _ bind(LargePath);
        auto TmpFReg2 = Layout.getScopedTempReg<X64SrcType, ScopedTempReg0>();
        if (OpndReg.id() != TmpFReg2.id()) {
          ASM.mov<X64SrcType>(TmpFReg2, OpndReg);
        }
        ASM.sub<X64SrcType>(TmpFReg2, TmpFReg);
        ConvertOpImpl<X64::I64, X64SrcType, true>::emit(ASM, RetReg, TmpFReg2);
        auto TmpIReg2 = Layout.getScopedTempReg<X64::I64, ScopedTempReg2>();
        _ mov(TmpIReg2, 0x8000000000000000ULL);
        _ add(RetReg, TmpIReg2);
        _ jmp(Finish);
      } else {
        // Use 64-bit signed cvtt so values in [2^31, 2^32) do not overflow.
        ConvertOpImpl<X64::I64, X64SrcType, true>::emit(ASM, RetReg.r64(),
                                                        OpndReg);
        _ jmp(Finish);
      }

      _ bind(RetZero);
      _ xor_(RetReg, RetReg);
      _ jmp(Finish);

      _ bind(RetMax);
      if constexpr (IsDestI64) {
        _ mov(RetReg, UINT64_MAX);
      } else {
        _ mov(RetReg, UINT32_MAX);
      }
    }

    _ bind(Finish);
    if (!Ret.isReg()) {
      ASM.mov<X64DestType>(Ret.getMem<X64DestType>(), RetReg);
    }
    return Ret;
  }

  // load gas value from 'module_inst' to register
  void loadGasVal() {
    if (Ctx->SelfContainedABI) {
      return;
    }
    auto InstReg = ABI.getModuleInstReg();
    auto GasAddr = asmjit::x86::ptr(InstReg, GasLeftOffset);
    _ mov(ABI.getGasReg(), GasAddr);
  }

  // save gas value from register to 'module_inst'
  void saveGasVal() {
    if (Ctx->SelfContainedABI) {
      return;
    }
    auto InstReg = ABI.getModuleInstReg();
    auto GasAddr = asmjit::x86::ptr(InstReg, GasLeftOffset);
    _ mov(GasAddr, ABI.getGasReg());
  }

public:
  void clearGasVal() {
    if (Ctx->SelfContainedABI) {
      auto GasAddr =
          asmjit::x86::qword_ptr(ABI.getModuleInstReg(), GasLeftOffset);
      _ mov(GasAddr, 0);
      return;
    }
    movImm<X64::I64>(ABI.getGasRegNum(), 0);
  }

  void subGasVal(Operand Delta) {
    if (Ctx->SelfContainedABI) {
      auto GasAddr =
          asmjit::x86::qword_ptr(ABI.getModuleInstReg(), GasLeftOffset);
      auto TmpRegNum = Layout.getScopedTemp<X64::I64, ScopedTempReg0>();
      auto TmpReg = X64Reg::getRegRef<X64::I64>(TmpRegNum);
      Operand DeltaOp = Delta;
      if (DeltaOp.isReg() && DeltaOp.getReg() == TmpRegNum) {
        auto Tmp2Num = Layout.getScopedTemp<X64::I64, ScopedTempReg1>();
        mov<X64::I64>(Tmp2Num, DeltaOp);
        DeltaOp = Operand(WASMType::I64, Tmp2Num, Operand::FLAG_NONE);
      }
      _ mov(TmpReg, GasAddr);
      Operand GasOp(WASMType::I64, TmpRegNum, Operand::FLAG_NONE);
      BinaryOperatorImpl<X64::I64, BinaryOperator::BO_SUB>::emit(ASM, GasOp,
                                                                 DeltaOp);
      // MOV preserves EFLAGS (CF) for the subsequent branchLTU check.
      _ mov(GasAddr, TmpReg);
      return;
    }
    Operand GasReg(WASMType::I64, ABI.getGasRegNum(), Operand::FLAG_NONE);
    BinaryOperatorImpl<X64::I64, BinaryOperator::BO_SUB>::emit(ASM, GasReg,
                                                               Delta);
  }

  template <bool Sign, WASMType Type, BinaryOperator Opr>
  Operand checkedArithmetic(Operand LHS, Operand RHS) {
    constexpr auto X64Type = getX64TypeFromWASMType<Type>();
    auto OverflowLabel = getExceptLabel(ErrorCode::IntegerOverflow);
    X64::RegNum LHSRegNum = -1;
    if (Opr == BinaryOperator::BO_MUL) {
      LHSRegNum = X64::RAX;
      mov<X64Type>(LHSRegNum, LHS);
      auto RhsRegNum = toReg<X64Type, ScopedTempReg1>(RHS); // avoid RAX
      auto RhsReg = X64Reg::getRegRef<X64Type>(RhsRegNum);
      if (Sign)
        _ imul(RhsReg);
      else
        _ mul(RhsReg);
      _ jo(OverflowLabel);
    } else {
      LHSRegNum = toReg<X64Type, ScopedTempReg0>(LHS);
      auto LhsReg = X64Reg::getRegRef<X64Type>(LHSRegNum);
      BinaryOperatorImpl<X64Type, Opr>::emit(ASM, LhsReg, RHS);
      if (Sign)
        _ jo(OverflowLabel);
      else
        _ jb(OverflowLabel);
    }
    // sign/zero extension
    constexpr bool IsSmallType = (getWASMTypeSize<Type>() < 4);
    if (IsSmallType) {
      auto Dest = X64Reg::getRegRef<I32>(LHSRegNum);
      auto Src = X64Reg::getRegRef<X64Type>(LHSRegNum);
      if (Sign)
        _ movsx(Dest, Src);
      else
        _ movzx(Dest, Src);
    }
    constexpr auto ResType = IsSmallType ? WASMType::I32 : Type;
    constexpr auto X64ResType = getX64TypeFromWASMType<ResType>();
    auto Ret = getTempOperand(ResType);
    mov<X64ResType>(Ret, LHSRegNum);
    return Ret;
  }
  template <bool Sign, BinaryOperator Opr>
  Operand checkedI128Arithmetic(Operand LHSLo, Operand LHSHi, Operand RHSLo,
                                Operand RHSHi) {
    auto LHSLoRegNum = toReg<I64, ScopedTempReg0>(LHSLo);
    auto LHSHiRegNum = toReg<I64, ScopedTempReg1>(LHSHi);
    auto LHSLoReg = X64Reg::getRegRef<I64>(LHSLoRegNum);
    auto LHSHiReg = X64Reg::getRegRef<I64>(LHSHiRegNum);
    // NOTE: 'ScopedTempReg2' will be reused subsequently
    auto RHSLoRegNum = toReg<I64, ScopedTempReg2>(RHSLo);
    auto RHSLoReg = X64Reg::getRegRef<I64>(RHSLoRegNum);
    if (Opr == BinaryOperator::BO_ADD)
      _ add(LHSLoReg, RHSLoReg);
    else
      _ sub(LHSLoReg, RHSLoReg);
    auto RHSHiRegNum = toReg<I64, ScopedTempReg2>(RHSHi);
    auto RHSHiReg = X64Reg::getRegRef<I64>(RHSHiRegNum);
    if (Opr == BinaryOperator::BO_ADD)
      _ adc(LHSHiReg, RHSHiReg);
    else
      _ sbb(LHSHiReg, RHSHiReg);
    auto OverflowLabel = getExceptLabel(ErrorCode::IntegerOverflow);
    if (Sign)
      _ jo(OverflowLabel);
    else
      _ jb(OverflowLabel);
    auto Ret = getTempOperand(WASMType::I64);
    mov<I64>(Ret, LHSHiRegNum);
    return Ret;
  }
}; // X64OnePassCodeGenImpl

// undefine abbr for assembler
#undef _

} // namespace zen::singlepass

#endif // ZEN_SINGLEPASS_X64_CODEGEN_H
