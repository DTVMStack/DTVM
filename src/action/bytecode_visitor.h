// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_ACTION_BYTECODE_VISITOR_H
#define ZEN_ACTION_BYTECODE_VISITOR_H

#include "common/defines.h"
#if defined(ZEN_BUILD_TARGET_X86_64) && !defined(ZEN_ENABLE_DWASM)
#include "action/bit_affine.h"
#endif
#include "common/enums.h"
#include "common/operators.h"
#include "common/type.h"
#include "runtime/module.h"
#include "utils/wasm.h"
#include "vm_eval_stack.h"
#include <stack>
#include <type_traits>
#include <vector>

#ifdef ZEN_ENABLE_CHECKED_ARITHMETIC
#include "action/hook.h"
#endif

namespace zen::action {

using common::BinaryOperator;
using common::CompareOperator;
using common::ErrorCode;
using common::getErrorWithExtraMessage;
using common::getWASMBlockTypeFromOpcode;
using common::isWASMTypeFloat;
using common::isWASMTypeInteger;
using common::Opcode;
using common::UnaryOperator;
using common::WASMType;
using common::WASMTypeAttr;
using runtime::TypeEntry;
using utils::readFixedNumber;
using utils::readSafeLEBNumber;
using utils::skipCurrentBlock;

// ============================================================================
// WASMByteCodeDecoder
//
// Decode WASM function byte code and call IRBuilder's interface to convert
// the byte code to other forms
//
// ============================================================================

template <typename IRBuilder, bool FoldLoads = false, bool SinglePass = false>
class WASMByteCodeVisitor {
  typedef typename IRBuilder::CtrlBlockKind CtrlBlockKind;
  typedef typename IRBuilder::ArgumentInfo ArgumentInfo;
  typedef typename IRBuilder::BlockInfo CtrlBlockInfo;
  typedef typename IRBuilder::CompilerContext CompilerContext;
  typedef typename IRBuilder::Operand Operand; // operand to build ir
  typedef VMEvalStack<Operand> EvalStack;      // byte code evaluation stack

public:
  WASMByteCodeVisitor(IRBuilder &Builder, CompilerContext *Ctx)
      : Builder(Builder), Ctx(Ctx), CurMod(&Ctx->getWasmMod()),
        CurFunc(&Ctx->getWasmFuncCode()) {
    ZEN_ASSERT(Ctx);
  }

  bool compile() {
    ZEN_ASSERT(Stack.getSize() == 0);
    Builder.initFunction(Ctx);
    bool Ret = decode();
    Builder.finalizeFunctionBase();
    ZEN_ASSERT(Stack.getSize() == 0);
    return Ret;
  }

private:
  void push(Operand Opnd) {
    ZEN_ASSERT(!Opnd.isReg() || Opnd.isTempReg());
    ZEN_ASSERT(Opnd.getType() != WASMType::VOID);
    Stack.push(Opnd);
  }

  Operand pop() {
    Operand Opnd = Stack.pop();
    // poped from stack, try to release it
    Builder.releaseOperand(Opnd);
    return Opnd;
  }

  Operand getTop() { return Stack.getTop(); }

#if defined(ZEN_BUILD_TARGET_X86_64) && !defined(ZEN_ENABLE_DWASM)
  struct InlineState {
    static constexpr unsigned MaxArgs = 4;
    static constexpr unsigned MaxBodyBytes = 24;
    unsigned Budget = 128;
    const uint8_t *Resume = nullptr;
    Operand Args[MaxArgs];
    uint8_t Uses[MaxArgs];
  };

  // Inspect the whole validated body before transferring any operand.
  // Keep all spills on the caller stack in strict LIFO order.
  bool beginInline(const runtime::CodeEntry &F, const TypeEntry &Type,
                   InlineState &In, const uint8_t *Resume) {
    auto IsInteger = [](WASMType T) {
      return T == WASMType::I32 || T == WASMType::I64;
    };
    if (F.CodeSize > InlineState::MaxBodyBytes || F.CodeSize > In.Budget ||
        F.NumLocals || !Type.NumParams || Type.NumParams > In.MaxArgs ||
        Type.NumReturns != 1 || !IsInteger(Type.getNativeReturnType()))
      return false;
    // Bound failed scans as well as successful expansions.
    In.Budget -= F.CodeSize;
    for (unsigned I = 0; I < Type.NumParams; ++I) {
      if (!IsInteger(Type.getParamTypes()[I]) || Stack.peek(I).isTempMem())
        return false;
      In.Uses[I] = 0;
    }
    auto *P = F.CodePtr, *End = P + F.CodeSize;
    unsigned LastArg = Type.NumParams;
    while (P < End) {
      auto Op = *P++;
      if (Op == Opcode::GET_LOCAL) {
        uint32_t Index;
        P = readSafeLEBNumber(P, End, Index);
        if (Index >= Type.NumParams)
          return false;
        ++In.Uses[Index];
        LastArg = Index;
        continue;
      } else if ((Op >= Opcode::I32_DIV_S && Op <= Opcode::I32_REM_U) ||
                 (Op >= Opcode::I64_DIV_S && Op <= Opcode::I64_REM_U)) {
        // Only the immediately preceding local.get proves the divisor.
        // Unknown divisors, zero and possible signed overflow retain a call.
        if (LastArg >= Type.NumParams)
          return false;
        const auto &Divisor = Stack.peek(Type.NumParams - 1 - LastArg);
        if (!Divisor.isImm() || !Divisor.getImm() ||
            (Divisor.getImm() == -1 &&
             (Op == Opcode::I32_DIV_S || Op == Opcode::I64_DIV_S)))
          return false;
      } else if (Op == Opcode::I32_CONST || Op == Opcode::I64_CONST) {
        while (P < End && (*P++ & 0x80)) {
        }
      } else if (Op == Opcode::END && P == End) {
        for (unsigned I = Type.NumParams; I-- > 0;) {
          In.Args[I] = Stack.pop();
          if (!In.Uses[I])
            Builder.releaseOperand(In.Args[I]);
        }
        In.Resume = Resume;
        return true;
      } else if (!((Op >= Opcode::I32_ADD && Op <= Opcode::I32_MUL) ||
                   (Op >= Opcode::I32_AND && Op <= Opcode::I32_ROTR) ||
                   (Op >= Opcode::I64_ADD && Op <= Opcode::I64_MUL) ||
                   (Op >= Opcode::I64_AND && Op <= Opcode::I64_ROTR))) {
        return false;
      }
      LastArg = Type.NumParams;
    }
    return false;
  }

  const uint8_t *foldBitPrefix(const uint8_t *Ip,
                               const runtime::Module *Mod = nullptr) {
    BitAffinePrefix Plan;
    auto *Resume = Plan.analyze(*CurFunc, *Ctx->FuncType, Mod);
    if (!Resume)
      return Ip;
    constexpr auto I = WASMType::I32;
    auto Mask = [&](uint32_t Bits) {
      if (Bits != UINT32_MAX) {
        handleConst<I>(Bits);
        handleBinary<I, BinaryOperator::BO_AND>();
      }
    };
    // Count uses after merging broadcasts. Keep a single owning operand
    // outside the Wasm stack and copy it before destructive masks.
    uint32_t Outputs[BitAffinePrefix::MaxTerms]{};
    const unsigned Pairs = Mod ? Plan.groupAdjacentShifts() : 0;
    const uint32_t Keep = Mod ? Plan.commonInputMask() : UINT32_MAX;
    auto Shared = [Keep](uint64_t Bits) {
      return Bits != 0 && (uint32_t(Bits) & Keep) == uint32_t(Bits >> 32);
    };
    unsigned Uses = Shared(Plan.Parity);
    for (unsigned J = 0; J < Plan.Count; ++J) {
      Outputs[J] = Plan.collectBroadcast(J);
      Uses += Shared(Plan.Terms[J].Mask);
    }
    Operand Common;
    if (Uses >= 2) {
      handleGetLocal(0);
      handleGetLocal(1);
      Mask(Keep);
      handleBinary<I, BinaryOperator::BO_XOR>();
      Common = Stack.pop();
    }
    // Equal masks allow one mask after XOR. Otherwise mask each
    // parameter independently before combining the two contributions.
    auto Masked = [&](uint64_t Bits) {
      const uint32_t A = static_cast<uint32_t>(Bits);
      const uint32_t B = static_cast<uint32_t>(Bits >> 32);
      if (Common.isTempReg() && Shared(Bits)) {
        push(Builder.copyToTemp(Common));
        Mask(A);
        return;
      }
      if (A) {
        handleGetLocal(0);
        if (A != B)
          Mask(A);
      }
      if (B) {
        handleGetLocal(1);
        if (A != B)
          Mask(B);
      }
      if (A && B)
        handleBinary<I, BinaryOperator::BO_XOR>();
      if (A == B)
        Mask(A);
    };
    bool HaveValue = false;
    auto Accumulate = [&] {
      if (HaveValue)
        handleBinary<I, BinaryOperator::BO_XOR>();
      HaveValue = true;
    };
    for (unsigned J = 0; J < Plan.Count; ++J) {
      auto T = Plan.Terms[J];
      if (!T.Mask)
        continue;
      Masked(T.Mask);
      if (T.Shift > 0) {
        handleConst<I>(T.Shift);
        handleShift<I, BinaryOperator::BO_SHL>();
      } else if (T.Shift < 0) {
        handleConst<I>(-T.Shift);
        handleShift<I, BinaryOperator::BO_SHR_U>();
      }
      if (Outputs[J]) {
        handleConst<I>(Outputs[J]);
        handleBinary<I, BinaryOperator::BO_MUL>();
      }
      Accumulate();
      if (J + 1 == Pairs) {
        push(Builder.copyToTemp(getTop()));
        handleConst<I>(1);
        handleShift<I, BinaryOperator::BO_SHL>();
        Accumulate();
      }
    }
    if (Plan.Parity) {
      // Multiply a 0/1 bit by the output mask to broadcast the parity.
      Masked(Plan.Parity);
      handleBitCount<I, UnaryOperator::UO_POPCNT>();
      handleConst<I>(1);
      handleBinary<I, BinaryOperator::BO_AND>();
      handleConst<I>(Plan.Broadcast);
      handleBinary<I, BinaryOperator::BO_MUL>();
      Accumulate();
    }
    if (!HaveValue || Plan.Bias) {
      handleConst<I>(Plan.Bias);
      Accumulate();
    }
    Builder.releaseOperand(Common);
    return Resume;
  }
#endif

  bool decode() {
    const uint8_t *Ip = CurFunc->CodePtr;
    const uint8_t *IpEnd = Ip + CurFunc->CodeSize;
#if defined(ZEN_BUILD_TARGET_X86_64) && !defined(ZEN_ENABLE_DWASM)
    struct NoInline {};
    [[maybe_unused]] std::conditional_t<FoldLoads, InlineState, NoInline> In;
    if constexpr (FoldLoads) {
      if (BitAffinePrefix::eligible(*CurFunc))
        Ip = foldBitPrefix(Ip);
#if defined(ZEN_ENABLE_STACK_CHECK_CPU) &&                                     \
    !defined(ZEN_ENABLE_CHECKED_ARITHMETIC)
      else if (Ctx->SelfContainedABI && BitAffinePrefix::wrapper(*CurFunc))
        Ip = foldBitPrefix(Ip, CurMod);
#endif
    }
#endif
    int32_t I32;
    int64_t I64;
    uint32_t U32;
    float F32;
    double F64;

    while (Ip < IpEnd) {
      auto &CurBlock = Builder.getCurrentBlockInfo();
      uint8_t Opcode = *Ip++;
      if (CurMod->hasJITExecutionControls() && CurBlock.reachable()) {
        Builder.handleExecutionControls();
      }

      switch (Opcode) {
      case Opcode::UNREACHABLE:
        handleUnreachable();
        Ip = skipCurrentBlock(Ip, IpEnd);
        if (!Ip) {
          throw getErrorWithExtraMessage(
              ErrorCode::UnexpectedEnd,
              "malformed bytecode: unbalanced blocks after UNREACHABLE");
        }
        CurBlock.setReachable(false);
        break;

      case Opcode::NOP:
        break;

      case Opcode::BLOCK: {
        BlockTypeDesc BT;
        Ip = readBlockType(Ip, IpEnd, BT);
        handleBlock(BT);
        break;
      }

      case Opcode::LOOP: {
        BlockTypeDesc BT;
        Ip = readBlockType(Ip, IpEnd, BT);
        handleLoop(BT);
        break;
      }

      case Opcode::IF: {
        BlockTypeDesc BT;
        Ip = readBlockType(Ip, IpEnd, BT);
        handleIf(BT);
        break;
      }

      case Opcode::ELSE:
        handleElse();
        CurBlock.setReachable(true);
        break;

      case Opcode::END:
#if defined(ZEN_BUILD_TARGET_X86_64) && !defined(ZEN_ENABLE_DWASM)
        if constexpr (FoldLoads) {
          if (In.Resume) {
            Ip = In.Resume;
            IpEnd = CurFunc->CodePtr + CurFunc->CodeSize;
            In.Resume = nullptr;
            break;
          }
        }
#endif
        handleEnd();
        break;

      case Opcode::BR:
        Ip = readSafeLEBNumber(Ip, IpEnd, U32);
        handleBranch(U32);
        Ip = skipCurrentBlock(Ip, IpEnd);
        if (!Ip) {
          throw getErrorWithExtraMessage(
              ErrorCode::UnexpectedEnd,
              "malformed bytecode: unbalanced blocks after BR");
        }
        CurBlock.setReachable(false);
        break;

      case Opcode::BR_IF:
        Ip = readSafeLEBNumber(Ip, IpEnd, U32);
        handleBranchIf(U32);
        break;

      case Opcode::BR_TABLE:
        Ip = readSafeLEBNumber(Ip, IpEnd, U32);
        Ip = handleBranchTable(Ip, IpEnd, U32);
        Ip = skipCurrentBlock(Ip, IpEnd);
        if (!Ip) {
          throw getErrorWithExtraMessage(
              ErrorCode::UnexpectedEnd,
              "malformed bytecode: unbalanced blocks after BR_TABLE");
        }
        CurBlock.setReachable(false);
        break;

      case Opcode::RETURN:
        Ip = skipCurrentBlock(Ip, IpEnd);
        if (!Ip) {
          throw getErrorWithExtraMessage(
              ErrorCode::UnexpectedEnd,
              "malformed bytecode: unbalanced blocks after RETURN");
        }
        handleReturn();
        CurBlock.setReachable(false);
        break;

      case Opcode::CALL: {
        Ip = readSafeLEBNumber(Ip, IpEnd, U32);
        if (U32 == CurMod->getGasFuncIdx()) {
          handleGasCall();
          break;
        }
#ifdef ZEN_ENABLE_CHECKED_ARITHMETIC
#define HANDLE_CHECKED_ARITHMETIC_CALL_POSTHOOK
        HANDLE_CHECKED_ARITHMETIC_CALL(CurMod, U32)
#undef HANDLE_CHECKED_ARITHMETIC_CALL_POSTHOOK
#endif // ZEN_ENABLE_CHECKED_ARITHMETIC
        runtime::CodeEntry *CalleeFunc = CurMod->getCodeEntry(U32);
#if defined(ZEN_BUILD_TARGET_X86_64) && !defined(ZEN_ENABLE_DWASM)
        if constexpr (FoldLoads) {
          if (Ctx->SelfContainedABI && CalleeFunc && !In.Resume &&
              beginInline(*CalleeFunc, *CurMod->getFunctionType(U32), In, Ip)) {
            Ip = CalleeFunc->CodePtr;
            IpEnd = Ip + CalleeFunc->CodeSize;
            break;
          }
        }
#endif
        uint32_t CalleeOffset = CalleeFunc ? CalleeFunc->CodeOffset : 0;
        uint32_t CallSiteOffset = Ip - CurFunc->CodePtr + CurFunc->CodeOffset;
        uint32_t CallOffset = std::abs(int32_t(CallSiteOffset - CalleeOffset));

        handleCall(U32, CallOffset);
        break;
      }

      case Opcode::CALL_INDIRECT: {
        uint32_t TableIdx;
        Ip = readSafeLEBNumber(Ip, IpEnd, U32);
        Ip = readSafeLEBNumber(Ip, IpEnd, TableIdx);
        handleCallIndirect(U32, TableIdx);
        break;
      }

      case Opcode::REF_NULL:
      case Opcode::REF_FUNC:
      case Opcode::REF_IS_NULL:
      case Opcode::TABLE_GET:
      case Opcode::TABLE_SET:
        if constexpr (SinglePass) {
          throw common::getError(ErrorCode::UnsupportedOpcode);
        } else {
          if (Opcode == Opcode::REF_NULL) {
            push(
                Builder.handleRefNull(common::getWASMRefTypeFromOpcode(*Ip++)));
          } else if (Opcode == Opcode::REF_IS_NULL) {
            push(Builder.handleRefIsNull(pop()));
          } else {
            Ip = readSafeLEBNumber(Ip, IpEnd, U32);
            if (Opcode == Opcode::REF_FUNC) {
              push(Builder.handleRefFunc(U32));
            } else if (Opcode == Opcode::TABLE_GET) {
              push(Builder.handleTableGet(U32, pop()));
            } else {
              Operand Value = pop();
              Builder.handleTableSet(U32, pop(), Value);
            }
          }
        }
        break;

      case Opcode::DROP:
      case Opcode::DROP_64:
        handleDrop();
        break;

      case Opcode::SELECT:
      case Opcode::SELECT_64:
        handleSelect();
        break;

      case Opcode::SELECT_T: {
        uint32_t NumTypes = 0;
        Ip = readSafeLEBNumber(Ip, IpEnd, NumTypes);
        ZEN_ASSERT(NumTypes == 1);
        for (uint32_t I = 0; I < NumTypes; ++I) {
          Ip++; // Skip valtype
        }
        handleSelect();
        break;
      }

      case Opcode::GET_LOCAL:
        Ip = readSafeLEBNumber(Ip, IpEnd, U32);
#if defined(ZEN_BUILD_TARGET_X86_64) && !defined(ZEN_ENABLE_DWASM)
        if constexpr (FoldLoads) {
          if (In.Resume) {
            auto Arg = In.Args[U32];
            // Preserve the caller's operand until the final destructive use.
            // Immediates are immutable. All uses can keep their constant
            // value, including division and remainder by the same argument.
            push(--In.Uses[U32] && !Arg.isImm() ? Builder.copyToTemp(Arg)
                                                : Arg);
            break;
          }
          if (CurBlock.getKind() == CtrlBlockKind::LOOP && Ip < IpEnd &&
              *Ip == Opcode::GET_LOCAL && U32 >= Ctx->FuncType->NumParams) {
            auto Local = Builder.getLocalForUpdate(U32);
            if (Local.isReg() &&
                isAccumulatorUpdate(Ip, IpEnd, U32, Local.getType())) {
              Stack.push(Local);
              break;
            }
          }
          if (Ctx->SelfContainedABI && Ip < IpEnd && *Ip >= Opcode::I32_LOAD &&
              *Ip <= Opcode::I64_LOAD32_U && U32 >= Ctx->FuncType->NumParams) {
            // Only the immediately following load may borrow a local home.
            // It reads the address without modifying it, and releaseOperand
            // ignores non-temporaries. Exclude ABI arguments whose upper
            // bits may be unspecified when forming a 64-bit address.
            auto Base = Builder.getLocalLoadBase(U32);
            if (Base.isReg()) {
              Stack.push(Base);
              break;
            }
          }
        }
#endif
        if constexpr (SinglePass) {
          if (CurBlock.getKind() == CtrlBlockKind::LOOP && Ip < IpEnd &&
              (*Ip == Opcode::F32_CONST || *Ip == Opcode::F64_CONST) &&
              U32 >= Ctx->FuncType->NumParams) {
            auto Local = Builder.getLocalForUpdate(U32);
            if (Local.isReg() && updatesSameLocal(Ip, IpEnd, U32)) {
              Stack.push(Local);
              break;
            }
          }
        }
        handleGetLocal(U32);
        break;

      case Opcode::SET_LOCAL:
        Ip = readSafeLEBNumber(Ip, IpEnd, U32);
        handleSetLocal(U32);
        break;

      case Opcode::TEE_LOCAL:
        Ip = readSafeLEBNumber(Ip, IpEnd, U32);
#if defined(ZEN_BUILD_TARGET_X86_64) && !defined(ZEN_ENABLE_DWASM)
        if constexpr (FoldLoads) {
          // In a straight-line leaf or wrapper, an adjacent final get
          // needs only a second independently owned snapshot. Leave the
          // original on the stack and avoid a round trip via its home.
          if (!In.Resume && IpEnd - Ip >= 2 && *Ip == Opcode::GET_LOCAL &&
              U32 < 32 && Ip[1] == U32 && getTop().isTempReg() &&
              (getTop().getType() == WASMType::I32 ||
               getTop().getType() == WASMType::I64) &&
              Builder.isLastLinearRead(U32, Ip + 2)) {
            push(Builder.copyToTemp(getTop()));
            Ip += 2;
            break;
          }
        }
#endif
        handleTeeLocal(U32);
        if constexpr (FoldLoads) {
          if (CurBlock.getKind() == CtrlBlockKind::LOOP && Ip < IpEnd &&
              *Ip == Opcode::GET_LOCAL && !getTop().isImm()) {
            uint32_t ReadLocal;
            const auto *Load = readSafeLEBNumber(Ip + 1, IpEnd, ReadLocal);
            if (ReadLocal == U32 && Load < IpEnd && *Load >= Opcode::I32_LOAD &&
                *Load <= Opcode::I64_LOAD32_U) {
              // The load can read the tee value without consuming its slot.
              TeeFeedsLoad = true;
              Ip = Load;
            }
          }
        }
        break;

      case Opcode::GET_GLOBAL:
        Ip = readSafeLEBNumber(Ip, IpEnd, U32);
        handleGetGlobal(U32);
        break;

      case Opcode::SET_GLOBAL:
        Ip = readSafeLEBNumber(Ip, IpEnd, U32);
        handleSetGlobal(U32);
        break;

      case Opcode::I32_LOAD:
        Ip = handleLoad<WASMType::I32, WASMType::I32, false>(Ip, IpEnd);
        break;
      case Opcode::I32_LOAD8_S:
        Ip = handleLoad<WASMType::I32, WASMType::I8, true>(Ip, IpEnd);
        break;
      case Opcode::I32_LOAD8_U:
        Ip = handleLoad<WASMType::I32, WASMType::I8, false>(Ip, IpEnd);
        break;
      case Opcode::I32_LOAD16_S:
        Ip = handleLoad<WASMType::I32, WASMType::I16, true>(Ip, IpEnd);
        break;
      case Opcode::I32_LOAD16_U:
        Ip = handleLoad<WASMType::I32, WASMType::I16, false>(Ip, IpEnd);
        break;
      case Opcode::I64_LOAD:
        Ip = handleLoad<WASMType::I64, WASMType::I64, false>(Ip, IpEnd);
        break;
      case Opcode::I64_LOAD8_S:
        Ip = handleLoad<WASMType::I64, WASMType::I8, true>(Ip, IpEnd);
        break;
      case Opcode::I64_LOAD8_U:
        Ip = handleLoad<WASMType::I64, WASMType::I8, false>(Ip, IpEnd);
        break;
      case Opcode::I64_LOAD16_S:
        Ip = handleLoad<WASMType::I64, WASMType::I16, true>(Ip, IpEnd);
        break;
      case Opcode::I64_LOAD16_U:
        Ip = handleLoad<WASMType::I64, WASMType::I16, false>(Ip, IpEnd);
        break;
      case Opcode::I64_LOAD32_S:
        Ip = handleLoad<WASMType::I64, WASMType::I32, true>(Ip, IpEnd);
        break;
      case Opcode::I64_LOAD32_U:
        Ip = handleLoad<WASMType::I64, WASMType::I32, false>(Ip, IpEnd);
        break;
      case Opcode::F32_LOAD:
        Ip = handleLoad<WASMType::F32, WASMType::F32, false>(Ip, IpEnd);
        break;
      case Opcode::F64_LOAD:
        Ip = handleLoad<WASMType::F64, WASMType::F64, false>(Ip, IpEnd);
        break;

      case Opcode::I32_STORE:
        Ip = handleStore<WASMType::I32, WASMType::I32>(Ip, IpEnd);
        break;
      case Opcode::I32_STORE8:
        Ip = handleStore<WASMType::I32, WASMType::I8>(Ip, IpEnd);
        break;
      case Opcode::I32_STORE16:
        Ip = handleStore<WASMType::I32, WASMType::I16>(Ip, IpEnd);
        break;
      case Opcode::I64_STORE:
        Ip = handleStore<WASMType::I64, WASMType::I64>(Ip, IpEnd);
        break;
      case Opcode::I64_STORE8:
        Ip = handleStore<WASMType::I64, WASMType::I8>(Ip, IpEnd);
        break;
      case Opcode::I64_STORE16:
        Ip = handleStore<WASMType::I64, WASMType::I16>(Ip, IpEnd);
        break;
      case Opcode::I64_STORE32:
        Ip = handleStore<WASMType::I64, WASMType::I32>(Ip, IpEnd);
        break;
      case Opcode::F32_STORE:
        Ip = handleStore<WASMType::F32, WASMType::F32>(Ip, IpEnd);
        break;
      case Opcode::F64_STORE:
        Ip = handleStore<WASMType::F64, WASMType::F64>(Ip, IpEnd);
        break;

      case Opcode::MEMORY_SIZE:
        // Skip the memory index(0)
        Ip = readSafeLEBNumber(Ip, IpEnd, U32);
        handleMemorySize();
        break;

      case Opcode::MEMORY_GROW:
        // Skip the memory index(0)
        Ip = readSafeLEBNumber(Ip, IpEnd, U32);
        handleMemoryGrow();
        break;

      case Opcode::I32_CONST:
        Ip = readSafeLEBNumber(Ip, IpEnd, I32);
        handleConst<WASMType::I32>(I32);
        break;
      case Opcode::I64_CONST:
        Ip = readSafeLEBNumber(Ip, IpEnd, I64);
        handleConst<WASMType::I64>(I64);
        break;
      case Opcode::F32_CONST:
        Ip = readFixedNumber(Ip, IpEnd, F32);
        handleConst<WASMType::F32>(F32);
        break;
      case Opcode::F64_CONST:
        Ip = readFixedNumber(Ip, IpEnd, F64);
        handleConst<WASMType::F64>(F64);
        break;

      case Opcode::I32_EQZ: // one operand
        Ip = handleCompare<WASMType::I32, CompareOperator::CO_EQZ>(Ip, IpEnd);
        break;
      case Opcode::I32_EQ:
        Ip = handleCompare<WASMType::I32, CompareOperator::CO_EQ>(Ip, IpEnd);
        break;
      case Opcode::I32_NE:
        Ip = handleCompare<WASMType::I32, CompareOperator::CO_NE>(Ip, IpEnd);
        break;
      case Opcode::I32_LT_S:
        Ip = handleCompare<WASMType::I32, CompareOperator::CO_LT_S>(Ip, IpEnd);
        break;
      case Opcode::I32_LT_U:
        Ip = handleCompare<WASMType::I32, CompareOperator::CO_LT_U>(Ip, IpEnd);
        break;
      case Opcode::I32_GT_S:
        Ip = handleCompare<WASMType::I32, CompareOperator::CO_GT_S>(Ip, IpEnd);
        break;
      case Opcode::I32_GT_U:
        Ip = handleCompare<WASMType::I32, CompareOperator::CO_GT_U>(Ip, IpEnd);
        break;
      case Opcode::I32_LE_S:
        Ip = handleCompare<WASMType::I32, CompareOperator::CO_LE_S>(Ip, IpEnd);
        break;
      case Opcode::I32_LE_U:
        Ip = handleCompare<WASMType::I32, CompareOperator::CO_LE_U>(Ip, IpEnd);
        break;
      case Opcode::I32_GE_S:
        Ip = handleCompare<WASMType::I32, CompareOperator::CO_GE_S>(Ip, IpEnd);
        break;
      case Opcode::I32_GE_U:
        Ip = handleCompare<WASMType::I32, CompareOperator::CO_GE_U>(Ip, IpEnd);
        break;

      case Opcode::I64_EQZ: // one operand
        Ip = handleCompare<WASMType::I64, CompareOperator::CO_EQZ>(Ip, IpEnd);
        break;
      case Opcode::I64_EQ:
        Ip = handleCompare<WASMType::I64, CompareOperator::CO_EQ>(Ip, IpEnd);
        break;
      case Opcode::I64_NE:
        Ip = handleCompare<WASMType::I64, CompareOperator::CO_NE>(Ip, IpEnd);
        break;
      case Opcode::I64_LT_S:
        Ip = handleCompare<WASMType::I64, CompareOperator::CO_LT_S>(Ip, IpEnd);
        break;
      case Opcode::I64_LT_U:
        Ip = handleCompare<WASMType::I64, CompareOperator::CO_LT_U>(Ip, IpEnd);
        break;
      case Opcode::I64_GT_S:
        Ip = handleCompare<WASMType::I64, CompareOperator::CO_GT_S>(Ip, IpEnd);
        break;
      case Opcode::I64_GT_U:
        Ip = handleCompare<WASMType::I64, CompareOperator::CO_GT_U>(Ip, IpEnd);
        break;
      case Opcode::I64_LE_S:
        Ip = handleCompare<WASMType::I64, CompareOperator::CO_LE_S>(Ip, IpEnd);
        break;
      case Opcode::I64_LE_U:
        Ip = handleCompare<WASMType::I64, CompareOperator::CO_LE_U>(Ip, IpEnd);
        break;
      case Opcode::I64_GE_S:
        Ip = handleCompare<WASMType::I64, CompareOperator::CO_GE_S>(Ip, IpEnd);
        break;
      case Opcode::I64_GE_U:
        Ip = handleCompare<WASMType::I64, CompareOperator::CO_GE_U>(Ip, IpEnd);
        break;

      case Opcode::F32_EQ:
        Ip = handleCompare<WASMType::F32, CompareOperator::CO_EQ>(Ip, IpEnd);
        break;
      case Opcode::F32_NE:
        Ip = handleCompare<WASMType::F32, CompareOperator::CO_NE>(Ip, IpEnd);
        break;
      case Opcode::F32_LT:
        Ip = handleCompare<WASMType::F32, CompareOperator::CO_LT>(Ip, IpEnd);
        break;
      case Opcode::F32_GT:
        Ip = handleCompare<WASMType::F32, CompareOperator::CO_GT>(Ip, IpEnd);
        break;
      case Opcode::F32_LE:
        Ip = handleCompare<WASMType::F32, CompareOperator::CO_LE>(Ip, IpEnd);
        break;
      case Opcode::F32_GE:
        Ip = handleCompare<WASMType::F32, CompareOperator::CO_GE>(Ip, IpEnd);
        break;

      case Opcode::F64_EQ:
        Ip = handleCompare<WASMType::F64, CompareOperator::CO_EQ>(Ip, IpEnd);
        break;
      case Opcode::F64_NE:
        Ip = handleCompare<WASMType::F64, CompareOperator::CO_NE>(Ip, IpEnd);
        break;
      case Opcode::F64_LT:
        Ip = handleCompare<WASMType::F64, CompareOperator::CO_LT>(Ip, IpEnd);
        break;
      case Opcode::F64_GT:
        Ip = handleCompare<WASMType::F64, CompareOperator::CO_GT>(Ip, IpEnd);
        break;
      case Opcode::F64_LE:
        Ip = handleCompare<WASMType::F64, CompareOperator::CO_LE>(Ip, IpEnd);
        break;
      case Opcode::F64_GE:
        Ip = handleCompare<WASMType::F64, CompareOperator::CO_GE>(Ip, IpEnd);
        break;

      case Opcode::I32_CLZ:
        handleBitCount<WASMType::I32, UnaryOperator::UO_CLZ>();
        break;
      case Opcode::I32_CTZ:
        handleBitCount<WASMType::I32, UnaryOperator::UO_CTZ>();
        break;
      case Opcode::I32_POPCNT:
        handleBitCount<WASMType::I32, UnaryOperator::UO_POPCNT>();
        break;

      case Opcode::I32_ADD:
        handleBinary<WASMType::I32, BinaryOperator::BO_ADD>();
        break;
      case Opcode::I32_SUB:
        handleBinary<WASMType::I32, BinaryOperator::BO_SUB>();
        break;
      case Opcode::I32_MUL:
        handleBinary<WASMType::I32, BinaryOperator::BO_MUL>();
        break;
      case Opcode::I32_DIV_S:
        handleIDiv<WASMType::I32, BinaryOperator::BO_DIV_S>();
        break;
      case Opcode::I32_DIV_U:
        handleIDiv<WASMType::I32, BinaryOperator::BO_DIV_U>();
        break;
      case Opcode::I32_REM_S:
        handleIDiv<WASMType::I32, BinaryOperator::BO_REM_S>();
        break;
      case Opcode::I32_REM_U:
        handleIDiv<WASMType::I32, BinaryOperator::BO_REM_U>();
        break;
      case Opcode::I32_AND:
#ifndef ZEN_ENABLE_DWASM
        if constexpr (FoldLoads) {
          // Consume both opcodes while the mask and its input are still
          // available. No intermediate AND value escapes the select.
          if (Ip < IpEnd &&
              (*Ip == Opcode::SELECT || *Ip == Opcode::SELECT_64) &&
              Stack.getSize() >= 4 && getTop().isImm() &&
              Stack.peek(1).isReg() && Stack.peek(1).isTempReg() &&
              (Stack.peek(2).getType() == WASMType::I32 ||
               Stack.peek(2).getType() == WASMType::I64)) {
            Operand Mask = pop();
            Operand Value = pop();
            Operand RHS = pop();
            Operand LHS = pop();
            push(Builder.handleMaskedSelect(Value, Mask, LHS, RHS));
            ++Ip;
            break;
          }
        }
#endif
        handleBinary<WASMType::I32, BinaryOperator::BO_AND>();
        break;
      case Opcode::I32_OR:
        handleBinary<WASMType::I32, BinaryOperator::BO_OR>();
        break;
      case Opcode::I32_XOR:
        handleBinary<WASMType::I32, BinaryOperator::BO_XOR>();
        break;
      case Opcode::I32_SHL:
        handleShift<WASMType::I32, BinaryOperator::BO_SHL>();
        break;
      case Opcode::I32_SHR_S:
        handleShift<WASMType::I32, BinaryOperator::BO_SHR_S>();
        break;
      case Opcode::I32_SHR_U:
        handleShift<WASMType::I32, BinaryOperator::BO_SHR_U>();
        break;
      case Opcode::I32_ROTL:
        handleShift<WASMType::I32, BinaryOperator::BO_ROTL>();
        break;
      case Opcode::I32_ROTR:
        handleShift<WASMType::I32, BinaryOperator::BO_ROTR>();
        break;

      case Opcode::I64_CLZ:
        handleBitCount<WASMType::I64, UnaryOperator::UO_CLZ>();
        break;
      case Opcode::I64_CTZ:
        handleBitCount<WASMType::I64, UnaryOperator::UO_CTZ>();
        break;
      case Opcode::I64_POPCNT:
        handleBitCount<WASMType::I64, UnaryOperator::UO_POPCNT>();
        break;

      case Opcode::I64_ADD:
        handleBinary<WASMType::I64, BinaryOperator::BO_ADD>();
        break;
      case Opcode::I64_SUB:
        handleBinary<WASMType::I64, BinaryOperator::BO_SUB>();
        break;
      case Opcode::I64_MUL:
        handleBinary<WASMType::I64, BinaryOperator::BO_MUL>();
        break;
      case Opcode::I64_DIV_S:
        handleIDiv<WASMType::I64, BinaryOperator::BO_DIV_S>();
        break;
      case Opcode::I64_DIV_U:
        handleIDiv<WASMType::I64, BinaryOperator::BO_DIV_U>();
        break;
      case Opcode::I64_REM_S:
        handleIDiv<WASMType::I64, BinaryOperator::BO_REM_S>();
        break;
      case Opcode::I64_REM_U:
        handleIDiv<WASMType::I64, BinaryOperator::BO_REM_U>();
        break;
      case Opcode::I64_AND:
        handleBinary<WASMType::I64, BinaryOperator::BO_AND>();
        break;
      case Opcode::I64_OR:
        handleBinary<WASMType::I64, BinaryOperator::BO_OR>();
        break;
      case Opcode::I64_XOR:
        handleBinary<WASMType::I64, BinaryOperator::BO_XOR>();
        break;
      case Opcode::I64_SHL:
        handleShift<WASMType::I64, BinaryOperator::BO_SHL>();
        break;
      case Opcode::I64_SHR_S:
        handleShift<WASMType::I64, BinaryOperator::BO_SHR_S>();
        break;
      case Opcode::I64_SHR_U:
        handleShift<WASMType::I64, BinaryOperator::BO_SHR_U>();
        break;
      case Opcode::I64_ROTL:
        handleShift<WASMType::I64, BinaryOperator::BO_ROTL>();
        break;
      case Opcode::I64_ROTR:
        handleShift<WASMType::I64, BinaryOperator::BO_ROTR>();
        break;

      case Opcode::F32_ABS:
        handleFPUnary<WASMType::F32, UnaryOperator::UO_ABS>();
        break;
      case Opcode::F32_NEG:
        handleFPUnary<WASMType::F32, UnaryOperator::UO_NEG>();
        break;
      case Opcode::F32_CEIL:
        handleFPUnary<WASMType::F32, UnaryOperator::UO_CEIL>();
        break;
      case Opcode::F32_FLOOR:
        handleFPUnary<WASMType::F32, UnaryOperator::UO_FLOOR>();
        break;
      case Opcode::F32_TRUNC:
        handleFPUnary<WASMType::F32, UnaryOperator::UO_TRUNC>();
        break;
      case Opcode::F32_NEAREST:
        handleFPUnary<WASMType::F32, UnaryOperator::UO_NEAREST>();
        break;
      case Opcode::F32_SQRT:
        handleFPUnary<WASMType::F32, UnaryOperator::UO_SQRT>();
        break;

      case Opcode::F32_ADD:
        handleFloatBinary<WASMType::F32, BinaryOperator::BO_ADD>(Ip, IpEnd);
        break;
      case Opcode::F32_SUB:
        handleFloatBinary<WASMType::F32, BinaryOperator::BO_SUB>(Ip, IpEnd);
        break;
      case Opcode::F32_MUL:
        handleFloatBinary<WASMType::F32, BinaryOperator::BO_MUL>(Ip, IpEnd);
        break;
      case Opcode::F32_DIV:
        handleFDiv<WASMType::F32, BinaryOperator::BO_DIV>();
        break;
      case Opcode::F32_MIN:
        handleFloatMinMax<WASMType::F32, BinaryOperator::BO_MIN>();
        break;
      case Opcode::F32_MAX:
        handleFloatMinMax<WASMType::F32, BinaryOperator::BO_MAX>();
        break;
      case Opcode::F32_COPYSIGN:
        handleFloatCopysign<WASMType::F32>();
        break;

      case Opcode::F64_ABS:
        handleFPUnary<WASMType::F64, UnaryOperator::UO_ABS>();
        break;
      case Opcode::F64_NEG:
        handleFPUnary<WASMType::F64, UnaryOperator::UO_NEG>();
        break;
      case Opcode::F64_CEIL:
        handleFPUnary<WASMType::F64, UnaryOperator::UO_CEIL>();
        break;
      case Opcode::F64_FLOOR:
        handleFPUnary<WASMType::F64, UnaryOperator::UO_FLOOR>();
        break;
      case Opcode::F64_TRUNC:
        handleFPUnary<WASMType::F64, UnaryOperator::UO_TRUNC>();
        break;
      case Opcode::F64_NEAREST:
        handleFPUnary<WASMType::F64, UnaryOperator::UO_NEAREST>();
        break;
      case Opcode::F64_SQRT:
        handleFPUnary<WASMType::F64, UnaryOperator::UO_SQRT>();
        break;

      case Opcode::F64_ADD:
        handleFloatBinary<WASMType::F64, BinaryOperator::BO_ADD>(Ip, IpEnd);
        break;
      case Opcode::F64_SUB:
        handleFloatBinary<WASMType::F64, BinaryOperator::BO_SUB>(Ip, IpEnd);
        break;
      case Opcode::F64_MUL:
        handleFloatBinary<WASMType::F64, BinaryOperator::BO_MUL>(Ip, IpEnd);
        break;
      case Opcode::F64_DIV:
        handleFDiv<WASMType::F64, BinaryOperator::BO_DIV>();
        break;
      case Opcode::F64_MIN:
        handleFloatMinMax<WASMType::F64, BinaryOperator::BO_MIN>();
        break;
      case Opcode::F64_MAX:
        handleFloatMinMax<WASMType::F64, BinaryOperator::BO_MAX>();
        break;
      case Opcode::F64_COPYSIGN:
        handleFloatCopysign<WASMType::F64>();
        break;

      case Opcode::I32_WRAP_I64:
        handleIntTrunc();
        break;
      case Opcode::I32_TRUNC_S_F32:
        handleFloatToInt<WASMType::I32, WASMType::F32, true>();
        break;
      case Opcode::I32_TRUNC_U_F32:
        handleFloatToInt<WASMType::I32, WASMType::F32, false>();
        break;
      case Opcode::I32_TRUNC_S_F64:
        handleFloatToInt<WASMType::I32, WASMType::F64, true>();
        break;
      case Opcode::I32_TRUNC_U_F64:
        handleFloatToInt<WASMType::I32, WASMType::F64, false>();
        break;

      case Opcode::I64_EXTEND_S_I32:
        handleIntExtend<WASMType::I64, WASMType::I32, true>();
        break;
      case Opcode::I64_EXTEND_U_I32:
        handleIntExtend<WASMType::I64, WASMType::I32, false>();
        break;
      case Opcode::I64_TRUNC_S_F32:
        handleFloatToInt<WASMType::I64, WASMType::F32, true>();
        break;
      case Opcode::I64_TRUNC_U_F32:
        handleFloatToInt<WASMType::I64, WASMType::F32, false>();
        break;
      case Opcode::I64_TRUNC_S_F64:
        handleFloatToInt<WASMType::I64, WASMType::F64, true>();
        break;
      case Opcode::I64_TRUNC_U_F64:
        handleFloatToInt<WASMType::I64, WASMType::F64, false>();
        break;

      case Opcode::F32_CONVERT_S_I32:
        handleConvert<WASMType::F32, WASMType::I32, true>();
        break;
      case Opcode::F32_CONVERT_U_I32:
        handleConvert<WASMType::F32, WASMType::I32, false>();
        break;
      case Opcode::F32_CONVERT_S_I64:
        handleConvert<WASMType::F32, WASMType::I64, true>();
        break;
      case Opcode::F32_CONVERT_U_I64:
        handleConvert<WASMType::F32, WASMType::I64, false>();
        break;
      case Opcode::F32_DEMOTE_F64:
        handleConvert<WASMType::F32, WASMType::F64, false>();
        break;

      case Opcode::F64_CONVERT_S_I32:
        handleConvert<WASMType::F64, WASMType::I32, true>();
        break;
      case Opcode::F64_CONVERT_U_I32:
        handleConvert<WASMType::F64, WASMType::I32, false>();
        break;
      case Opcode::F64_CONVERT_S_I64:
        handleConvert<WASMType::F64, WASMType::I64, true>();
        break;
      case Opcode::F64_CONVERT_U_I64:
        handleConvert<WASMType::F64, WASMType::I64, false>();
        break;
      case Opcode::F64_PROMOTE_F32:
        handleConvert<WASMType::F64, WASMType::F32, false>();
        break;

      case Opcode::I32_REINTERPRET_F32:
        handleBitcast<WASMType::I32, WASMType::F32>();
        break;
      case Opcode::I64_REINTERPRET_F64:
        handleBitcast<WASMType::I64, WASMType::F64>();
        break;
      case Opcode::F32_REINTERPRET_I32:
        handleBitcast<WASMType::F32, WASMType::I32>();
        break;
      case Opcode::F64_REINTERPRET_I64:
        handleBitcast<WASMType::F64, WASMType::I64>();
        break;

      case Opcode::I32_EXTEND8_S:
        handleIntExtend<WASMType::I32, WASMType::I8, true>();
        break;
      case Opcode::I32_EXTEND16_S:
        handleIntExtend<WASMType::I32, WASMType::I16, true>();
        break;
      case Opcode::I64_EXTEND8_S:
        handleIntExtend<WASMType::I64, WASMType::I8, true>();
        break;
      case Opcode::I64_EXTEND16_S:
        handleIntExtend<WASMType::I64, WASMType::I16, true>();
        break;
      case Opcode::I64_EXTEND32_S:
        handleIntExtend<WASMType::I64, WASMType::I32, true>();
        break;

      case Opcode::PREFIX_FC: {
        uint32_t SubOp = 0;
        Ip = readSafeLEBNumber(Ip, IpEnd, SubOp);
        switch (static_cast<common::WasmFCOpcode>(SubOp)) {
        case common::WasmFCOpcode::I32_TRUNC_SAT_F32_S:
          handleFloatToIntSat<WASMType::I32, WASMType::F32, true>();
          break;
        case common::WasmFCOpcode::I32_TRUNC_SAT_F32_U:
          handleFloatToIntSat<WASMType::I32, WASMType::F32, false>();
          break;
        case common::WasmFCOpcode::I32_TRUNC_SAT_F64_S:
          handleFloatToIntSat<WASMType::I32, WASMType::F64, true>();
          break;
        case common::WasmFCOpcode::I32_TRUNC_SAT_F64_U:
          handleFloatToIntSat<WASMType::I32, WASMType::F64, false>();
          break;
        case common::WasmFCOpcode::I64_TRUNC_SAT_F32_S:
          handleFloatToIntSat<WASMType::I64, WASMType::F32, true>();
          break;
        case common::WasmFCOpcode::I64_TRUNC_SAT_F32_U:
          handleFloatToIntSat<WASMType::I64, WASMType::F32, false>();
          break;
        case common::WasmFCOpcode::I64_TRUNC_SAT_F64_S:
          handleFloatToIntSat<WASMType::I64, WASMType::F64, true>();
          break;
        case common::WasmFCOpcode::I64_TRUNC_SAT_F64_U:
          handleFloatToIntSat<WASMType::I64, WASMType::F64, false>();
          break;
        case common::WasmFCOpcode::MEMORY_INIT: {
          uint32_t DataIdx = 0;
          Ip = readSafeLEBNumber(Ip, IpEnd, DataIdx);
          Ip++; // memidx (0x00)
          handleMemoryInit(DataIdx);
          break;
        }
        case common::WasmFCOpcode::DATA_DROP: {
          uint32_t DataIdx = 0;
          Ip = readSafeLEBNumber(Ip, IpEnd, DataIdx);
          handleDataDrop(DataIdx);
          break;
        }
        case common::WasmFCOpcode::MEMORY_COPY: {
          Ip += 2; // dstmem (0x00), srcmem (0x00)
          handleMemoryCopy();
          break;
        }
        case common::WasmFCOpcode::MEMORY_FILL: {
          Ip++; // memidx (0x00)
          handleMemoryFill();
          break;
        }
        case common::WasmFCOpcode::TABLE_SIZE:
        case common::WasmFCOpcode::TABLE_GROW:
        case common::WasmFCOpcode::TABLE_FILL:
          if constexpr (SinglePass) {
            throw common::getError(ErrorCode::UnsupportedOpcode);
          } else {
            Ip = readSafeLEBNumber(Ip, IpEnd, U32);
            auto Kind = static_cast<common::WasmFCOpcode>(SubOp);
            if (Kind == common::WasmFCOpcode::TABLE_SIZE) {
              push(Builder.handleTableSize(U32));
            } else {
              Operand Len = pop();
              Operand Value = pop();
              if (Kind == common::WasmFCOpcode::TABLE_GROW) {
                push(Builder.handleTableGrow(U32, Value, Len));
              } else {
                Builder.handleTableFill(U32, pop(), Value, Len);
              }
            }
          }
          break;
        case common::WasmFCOpcode::TABLE_INIT: {
          uint32_t ElemIdx = 0;
          uint32_t TableIdx = 0;
          Ip = readSafeLEBNumber(Ip, IpEnd, ElemIdx);
          Ip = readSafeLEBNumber(Ip, IpEnd, TableIdx);
          handleTableInit(TableIdx, ElemIdx);
          break;
        }
        case common::WasmFCOpcode::ELEM_DROP: {
          uint32_t ElemIdx = 0;
          Ip = readSafeLEBNumber(Ip, IpEnd, ElemIdx);
          handleElemDrop(ElemIdx);
          break;
        }
        case common::WasmFCOpcode::TABLE_COPY: {
          uint32_t DstTableIdx = 0;
          uint32_t SrcTableIdx = 0;
          Ip = readSafeLEBNumber(Ip, IpEnd, DstTableIdx);
          Ip = readSafeLEBNumber(Ip, IpEnd, SrcTableIdx);
          handleTableCopy(DstTableIdx, SrcTableIdx);
          break;
        }
        default:
          throw getErrorWithExtraMessage(ErrorCode::UnsupportedOpcode,
                                         "0xfc:" + std::to_string(SubOp));
        }
        break;
      }

      default:
        throw getErrorWithExtraMessage(ErrorCode::UnsupportedOpcode,
                                       std::to_string(Opcode));
      }
    }

    // always emit return after function end, as branch instructions might
    // target a function's end and jump out
    handleReturn();

    return true;
  }

  // ==================== Control Instruction Handlers ====================

  struct BlockTypeDesc {
    WASMType ValType = WASMType::VOID;
    const TypeEntry *FuncType = nullptr;
  };

  // Decode WebAssembly 2.0 blocktype (`0x40 | valtype | s33` with `s33 >= 0`).
  // Validation already ran in FunctionLoader; guard malformed inputs cleanly.
  [[gnu::noinline]] const uint8_t *readBlockTypeSlow(const uint8_t *Ip,
                                                     const uint8_t *IpEnd,
                                                     BlockTypeDesc &Out) const {
    if (!CurMod->getFeatures().MultiValue) {
      throw common::getError(ErrorCode::InvalidType);
    }
    uint64_t Result = 0;
    uint32_t Shift = 0;
    uint32_t Count = 0;
    uint8_t ByteVal = 0;
    while (true) {
      if (Ip >= IpEnd) {
        throw common::getError(ErrorCode::UnexpectedEnd);
      }
      if (Count >= 5) {
        throw common::getError(ErrorCode::LEBIntTooLong);
      }
      ByteVal = *Ip++;
      Result |= static_cast<uint64_t>(ByteVal & 0x7fu) << Shift;
      Shift += 7;
      ++Count;
      if ((ByteVal & 0x80u) == 0) {
        break;
      }
    }
    if (Count == 5) {
      const bool SignBitSet = (ByteVal & 0x10u) != 0;
      const uint8_t TopBits = ByteVal & 0x60u;
      if ((SignBitSet && TopBits != 0x60u) || (!SignBitSet && TopBits != 0)) {
        throw common::getError(ErrorCode::LEBIntTooLarge);
      }
      if (SignBitSet) {
        Result |= (~uint64_t(0) << Shift);
      }
    } else if ((ByteVal & 0x40u) != 0) {
      Result |= (~uint64_t(0) << Shift);
    }
    int64_t TypeIdx = static_cast<int64_t>(Result);
    if (TypeIdx < 0) {
      throw common::getError(ErrorCode::InvalidType);
    }
    if (static_cast<uint64_t>(TypeIdx) > UINT32_MAX ||
        !CurMod->isValidType(static_cast<uint32_t>(TypeIdx))) {
      throw common::getError(ErrorCode::UnknownTypeIdx);
    }
    Out =
        BlockTypeDesc{WASMType::VOID,
                      CurMod->getDeclaredType(static_cast<uint32_t>(TypeIdx))};
    return Ip;
  }

  const uint8_t *readBlockType(const uint8_t *Ip, const uint8_t *IpEnd,
                               BlockTypeDesc &Out) const {
    if (Ip >= IpEnd) {
      throw common::getError(ErrorCode::UnexpectedEnd);
    }
    WASMType Type = getWASMBlockTypeFromOpcode(*Ip);
    if (Type != WASMType::ERROR_TYPE) {
      Out = BlockTypeDesc{Type, nullptr};
      return Ip + 1;
    }
    return readBlockTypeSlow(Ip, IpEnd, Out);
  }

  void popRawOperands(uint32_t Count, std::vector<Operand> &Out) {
    Out.resize(Count);
    for (int32_t I = static_cast<int32_t>(Count) - 1; I >= 0; --I) {
      Out[I] = Stack.pop();
    }
  }

  void peekRawOperands(uint32_t Count, std::vector<Operand> &Out) {
    Out.resize(Count);
    for (int32_t I = static_cast<int32_t>(Count) - 1; I >= 0; --I) {
      Out[I] = Stack.pop();
    }
    for (uint32_t I = 0; I < Count; ++I) {
      Stack.push(Out[I]);
    }
  }

  void handleUnreachable() { Builder.handleUnreachable(); }

  void handleBlock(const BlockTypeDesc &BT) {
    if (!BT.FuncType) {
      Builder.handleBlock(BT.ValType, Stack.getSize());
      return;
    }
    std::vector<Operand> Params;
    popRawOperands(BT.FuncType->NumParams, Params);
    std::vector<Operand> PushedParams;
    Builder.handleBlock(BT.FuncType, Params, Stack.getSize(), PushedParams);
    for (const Operand &Op : PushedParams) {
      push(Op);
    }
  }

  void handleLoop(const BlockTypeDesc &BT) {
    if (!BT.FuncType) {
      Builder.handleLoop(BT.ValType, Stack.getSize());
      return;
    }
    std::vector<Operand> Params;
    popRawOperands(BT.FuncType->NumParams, Params);
    std::vector<Operand> PushedParams;
    Builder.handleLoop(BT.FuncType, Params, Stack.getSize(), PushedParams);
    for (const Operand &Op : PushedParams) {
      push(Op);
    }
  }

  void handleIf(const BlockTypeDesc &BT) {
    if (!BT.FuncType) {
      Operand Cond = pop();
      Builder.handleIf(Cond, BT.ValType, Stack.getSize());
      return;
    }
    Operand Cond = Stack.pop();
    std::vector<Operand> Params;
    popRawOperands(BT.FuncType->NumParams, Params);
    std::vector<Operand> PushedParams;
    Builder.handleIf(Cond, BT.FuncType, Params, Stack.getSize(), PushedParams);
    for (const Operand &Op : PushedParams) {
      push(Op);
    }
  }

  void handleElse() {
    const CtrlBlockInfo &Info = Builder.getCurrentBlockInfo();
    ZEN_ASSERT(verifyCtrlInstValType(Info));
    ZEN_ASSERT(Info.getKind() == CtrlBlockKind::IF);
    const uint32_t ResultCount = Info.getResultCount();
    if (ResultCount > 0 && Info.reachable()) {
      std::vector<Operand> Vals;
      popRawOperands(ResultCount, Vals);
      Builder.assignBlockResults(Info, Vals, /*ReleaseSources=*/true);
    }
    while (Stack.getSize() > Info.getStackSize()) {
      Stack.pop();
    }
    std::vector<Operand> PushedParams;
    Builder.handleElse(Info, PushedParams);
    for (const Operand &Op : PushedParams) {
      push(Op);
    }
  }

  void handleEnd() {
    const CtrlBlockInfo &Info = Builder.getCurrentBlockInfo();
    ZEN_ASSERT(verifyCtrlInstValType(Info));

    const uint32_t ResultCount = Info.getResultCount();
    if (ResultCount > 0 && Info.reachable()) {
      std::vector<Operand> Vals;
      popRawOperands(ResultCount, Vals);
      Builder.assignBlockResults(Info, Vals, /*ReleaseSources=*/true);
    }
    // value stack may have excess elements after an unconditional branch;
    // we need to pop them out before returning to the outer block
    while (Stack.getSize() > Info.getStackSize()) {
      Stack.pop();
    }

    // NOTE: `Info` is popped off its container after this call
    std::vector<Operand> BlockResults;
    Builder.handleEnd(Info, BlockResults);
    for (const Operand &Res : BlockResults) {
      push(Res);
    }
  }

  void handleBranch(uint32_t Level) {
    const CtrlBlockInfo &Info = Builder.getBlockInfo(Level);
    bool JumpBack = (Info.getKind() == CtrlBlockKind::LOOP);
    ZEN_ASSERT(verifyCtrlInstValType(Info, JumpBack));
    const uint32_t Arity = Info.getBranchCount(JumpBack);
    if (Arity > 0) {
      std::vector<Operand> Vals;
      peekRawOperands(Arity, Vals);
      Builder.assignBranchValues(Info, JumpBack, Vals);
    }
    Builder.handleBranch(Level, Info);
  }

  void handleBranchIf(uint32_t Level) {
    Operand Cond = Stack.pop();
    const CtrlBlockInfo &Info = Builder.getBlockInfo(Level);
    bool JumpBack = (Info.getKind() == CtrlBlockKind::LOOP);
    ZEN_ASSERT(verifyCtrlInstValType(Info, JumpBack));
    const uint32_t Arity = Info.getBranchCount(JumpBack);
    if (Arity > 0) {
      std::vector<Operand> Vals;
      peekRawOperands(Arity, Vals);
      Builder.assignBranchValues(Info, JumpBack, Vals);
    }
    Builder.handleBranchIf(Cond, Level, Info);
    Builder.releaseOperand(Cond);
  }

  const uint8_t *handleBranchTable(const uint8_t *Ip, const uint8_t *End,
                                   uint32_t Count) {
    std::vector<uint32_t> Levels;
    uint32_t TotalTargets = Count + 1; // includes last default target
    if (TotalTargets == 0) {
      // Count == UINT32_MAX causes overflow; treat as invalid
      return End;
    }
    Levels.reserve(TotalTargets);
    uint32_t Arity = 0;
    for (uint32_t I = 0; I < TotalTargets; ++I) {
      uint32_t TargetLevel;
      Ip = readSafeLEBNumber(Ip, End, TargetLevel);
      if (Ip >= End) {
        break;
      }
      const auto &Info = Builder.getBlockInfo(TargetLevel);
      const bool JumpBack = (Info.getKind() == CtrlBlockKind::LOOP);
      const uint32_t TargetArity = Info.getBranchCount(JumpBack);
      if (I == 0) {
        Arity = TargetArity;
      } else {
        ZEN_ASSERT(TargetArity == Arity);
      }
      Levels.push_back(TargetLevel);
    }
    // A suffix targeting the default is equivalent to the out-of-range
    // default path. Decode and validate all original depths before trimming.
    size_t TrimmedSize = Levels.size();
    while (TrimmedSize > 1 && Levels[TrimmedSize - 2] == Levels.back())
      --TrimmedSize;
    Levels.resize(TrimmedSize);
    Operand Opnd = Stack.pop();
    std::vector<Operand> StackTops;
    if (Arity > 0) {
      peekRawOperands(Arity, StackTops);
    }
    Builder.handleBranchTable(Opnd, StackTops, Levels);
    Builder.releaseOperand(Opnd);
    return Ip;
  }

  void handleReturn() {
    const TypeEntry &Type = Ctx->getWasmFuncType();
    ZEN_ASSERT(Stack.getSize() >= Type.NumReturns);
    if (Type.NumReturns == 1) {
      Builder.handleReturn(pop());
      return;
    }
    for (uint32_t I = Type.NumReturns; I > 0; --I) {
      Builder.storeResult(I - 1, pop());
    }
    Builder.handleReturn(Operand());
  }

  void pushCallResults(const TypeEntry &Type, Operand Result) {
    if (Type.NumReturns == 1) {
      push(Result);
      return;
    }
    // Snapshot each slot before another call can overwrite the tuple.
    for (uint32_t I = 0; I < Type.NumReturns; ++I) {
      push(Builder.loadResult(I, Type.getReturnTypes()[I]));
    }
  }

  void handleCall(uint32_t FuncIdx, uint32_t CallOffset) {
    uint32_t NumFunctions = CurMod->getNumTotalFunctions();
    ZEN_ASSERT(FuncIdx < NumFunctions);
    TypeEntry *Type = CurMod->getFunctionType(FuncIdx);
    ZEN_ASSERT(Type);
    uintptr_t Target = 0;
    bool IsImport = FuncIdx < CurMod->getNumImportFunctions();
    bool FarCall = !IsImport && CallOffset > (1 << 24);
    if (IsImport) {
      const auto &ImportFunc = CurMod->getImportFunction(FuncIdx);
      Target = (uintptr_t)ImportFunc.FuncPtr;
      ZEN_ASSERT(Target != 0);
    }
    // TODO: create ArgInfo only with type on demand
    ArgumentInfo ArgInfo(Type);
    std::vector<Operand> Args;
    Args.resize(Type->NumParams);
    collectCallParams(Type, Args);

    Operand Result =
        Builder.handleCall(FuncIdx, Target, IsImport, FarCall, ArgInfo, Args);
    pushCallResults(*Type, Result);
  }

  void handleCallIndirect(uint32_t TypeIdx, uint32_t TableIdx) {
    ZEN_ASSERT(CurMod->isValidType(TypeIdx));
    ZEN_ASSERT(TableIdx < CurMod->getNumTotalTables());
    Operand IndirectFuncIdx = pop();
    TypeEntry *Type = CurMod->getDeclaredType(TypeIdx);
    ZEN_ASSERT(Type);
    ArgumentInfo ArgInfo(Type);
    std::vector<Operand> Args;
    Args.resize(Type->NumParams);
    collectCallParams(Type, Args);
    TypeIdx = CurMod->getDeclaredType(TypeIdx)->SmallestTypeIdx;
    Operand Result = Builder.handleCallIndirect(TypeIdx, IndirectFuncIdx,
                                                TableIdx, ArgInfo, Args);

    pushCallResults(*Type, Result);
  }

  // ==================== Parametric Instruction Handlers ====================

  void handleDrop() { pop(); }

  void handleSelect() {
    Operand Cond = pop();
    Operand RHS = pop();
    Operand LHS = pop();
    ZEN_ASSERT(RHS.getType() == LHS.getType());
    ZEN_ASSERT(Cond.getType() == WASMType::I32 ||
               Cond.getType() == WASMType::I64);
    Operand Result = Builder.handleSelect(Cond, LHS, RHS);
    ZEN_ASSERT(Result.getType() == LHS.getType());
    push(Result);
  }

  // ==================== Variable Instruction Handlers ====================

  // Track only the right-hand expression above a register accumulator.
  // Loads can trap, but no instruction can write the home until the final
  // arithmetic op. A tee may only forward the checked result to a store.
  static bool isAccumulatorUpdate(const uint8_t *P, const uint8_t *End,
                                  uint32_t Index, WASMType Type) {
    if (Index >= 128 || (Type != WASMType::F32 && Type != WASMType::F64))
      return false;
    const bool F32 = Type == WASMType::F32;
    unsigned Depth = 0;
    for (unsigned I = 0; I < 16 && P < End; ++I) {
      const auto Op = *P++;
      if (Op == Opcode::GET_LOCAL && P < End && *P < 128) {
        ++P;
        ++Depth;
      } else if (Op == (F32 ? Opcode::F32_LOAD : Opcode::F64_LOAD) && Depth &&
                 End - P >= 2 && P[0] < 128 && P[1] < 128) {
        P += 2;
      } else if (Depth >= 2 &&
                 (Op == Opcode::I32_ADD ||
                  Op == (F32 ? Opcode::F32_MUL : Opcode::F64_MUL))) {
        --Depth;
      } else {
        return Depth == 1 && Op == (F32 ? Opcode::F32_ADD : Opcode::F64_ADD) &&
               End - P >= 2 && P[1] == Index &&
               (P[0] == Opcode::SET_LOCAL ||
                (P[0] == Opcode::TEE_LOCAL && End - P >= 3 &&
                 P[2] == (F32 ? Opcode::F32_STORE : Opcode::F64_STORE)));
      }
    }
    return false;
  }

  // The local can be the destructive destination only if the entire
  // sequence is non-trapping, unobservable and ends in a write to itself.
  static bool updatesSameLocal(const uint8_t *P, const uint8_t *End,
                               uint32_t Index) {
    const bool F32 = *P == Opcode::F32_CONST;
    const auto Const = *P;
    const auto Size = F32 ? 5 : 9;
    for (unsigned I = 0; I < 4 && End - P > Size && *P == Const; ++I) {
      P += Size;
      if (*P != (F32 ? Opcode::F32_ADD : Opcode::F64_ADD) &&
          *P != (F32 ? Opcode::F32_SUB : Opcode::F64_SUB) &&
          *P != (F32 ? Opcode::F32_MUL : Opcode::F64_MUL))
        return false;
      ++P;
      if (End - P >= 2 && *P == Opcode::SET_LOCAL && Index < 128 &&
          P[1] == Index)
        return true;
    }
    return false;
  }

  void handleGetLocal(uint32_t LocalIdx) {
    Operand Result = Builder.handleGetLocal(LocalIdx);
    push(Result);
  }

  void handleSetLocal(uint32_t LocalIdx) {
    Operand Val = pop();
    Builder.handleSetLocal(LocalIdx, Val);
  }

  void handleTeeLocal(uint32_t LocalIdx) {
    Operand Val = getTop();
    Builder.handleSetLocal(LocalIdx, Val);
  }

  void handleGetGlobal(uint32_t GlobalIdx) {
    Operand Result = Builder.handleGetGlobal(GlobalIdx);
    push(Result);
  }

  void handleSetGlobal(uint32_t GlobalIdx) {
    Operand Val = pop();
    Builder.handleSetGlobal(GlobalIdx, Val);
  }

  // ==================== Memory Instruction Handlers ====================

  template <WASMType DestType, WASMType SrcType, bool Sext>
  const uint8_t *handleLoad(const uint8_t *Ip, const uint8_t *End) {
    uint32_t Align;
    uint32_t Offset;
    Ip = readSafeLEBNumber(Ip, End, Align);
    Ip = readSafeLEBNumber(Ip, End, Offset);
    Operand Base;
    if constexpr (FoldLoads) {
      Base = TeeFeedsLoad ? getTop() : pop();
      TeeFeedsLoad = false;
    } else {
      Base = pop();
    }
    if constexpr (FoldLoads && DestType == SrcType &&
                  common::isWASMTypeInteger<DestType>()) {
      constexpr auto Add =
          DestType == WASMType::I32 ? Opcode::I32_ADD : Opcode::I64_ADD;
      if (Ip < End && *Ip == Add &&
          Builder.getCurrentBlockInfo().getKind() == CtrlBlockKind::LOOP) {
        Operand LHS = pop();
        push(Builder.template handleLoadAdd<DestType>(LHS, Base, Offset));
        return Ip + 1;
      }
    }
    Operand Result = Builder.template handleLoad<DestType, SrcType, Sext>(
        Base, Offset, Align);
    push(Result);
    return Ip;
  }

  template <WASMType SrcType, WASMType DestType>
  const uint8_t *handleStore(const uint8_t *Ip, const uint8_t *End) {
    uint32_t Align;
    uint32_t Offset;
    Ip = readSafeLEBNumber(Ip, End, Align);
    Ip = readSafeLEBNumber(Ip, End, Offset);
    Operand Value = pop();
    Operand Base = pop();
    ZEN_ASSERT(Value.getType() == SrcType);
    Builder.template handleStore<DestType>(Value, Base, Offset, Align);
    return Ip;
  }

  void handleMemorySize() {
    Operand Opnd = Builder.handleMemorySize();
    push(Opnd);
  }

  void handleMemoryGrow() {
    Operand Opnd = pop();
    Operand Result = Builder.handleMemoryGrow(Opnd);
    push(Result);
  }

  void handleMemoryInit(uint32_t DataIdx) {
    Operand Len = pop();
    Operand Src = pop();
    Operand Dst = pop();
    Builder.handleMemoryInit(DataIdx, Dst, Src, Len);
  }

  void handleDataDrop(uint32_t DataIdx) { Builder.handleDataDrop(DataIdx); }

  void handleMemoryCopy() {
    Operand Len = pop();
    Operand Src = pop();
    Operand Dst = pop();
    Builder.handleMemoryCopy(Dst, Src, Len);
  }

  void handleMemoryFill() {
    Operand Len = pop();
    Operand Val = pop();
    Operand Dst = pop();
    Builder.handleMemoryFill(Dst, Val, Len);
  }

  void handleTableInit(uint32_t TableIdx, uint32_t ElemIdx) {
    Operand Len = pop();
    Operand Src = pop();
    Operand Dst = pop();
    Builder.handleTableInit(TableIdx, ElemIdx, Dst, Src, Len);
  }

  void handleElemDrop(uint32_t ElemIdx) { Builder.handleElemDrop(ElemIdx); }

  void handleTableCopy(uint32_t DstTableIdx, uint32_t SrcTableIdx) {
    Operand Len = pop();
    Operand Src = pop();
    Operand Dst = pop();
    Builder.handleTableCopy(DstTableIdx, SrcTableIdx, Dst, Src, Len);
  }

  // ==================== Numeric Instruction Handlers ====================

  template <WASMType Ty> void handleConst(typename WASMTypeAttr<Ty>::Type Val) {
    Operand Result = Builder.template handleConst<Ty>(Val);
    push(Result);
  }

  template <WASMType Type, CompareOperator Opr>
  const uint8_t *handleCompare(const uint8_t *Ip, const uint8_t *End) {
    // pop operands
    Operand CmpRHS = (Opr != CompareOperator::CO_EQZ) ? pop() : Operand();
    Operand CmpLHS = pop();

    // floating-point comparisons need special handling with regard to NaN
    if (common::isWASMTypeFloat<Type>()) {
      auto Result = Builder.template handleCompareOp<Type, Opr>(CmpLHS, CmpRHS);
      push(Result);
      return Ip;
    }

    // A fused consumer would skip its own fuel check.
    if (Ip >= End || CurMod->hasJITExecutionControls()) {
      auto Result = Builder.template handleCompareOp<Type, Opr>(CmpLHS, CmpRHS);
      push(Result);
      return Ip;
    }
    uint8_t Opcode = *Ip;
    uint32_t U32Val;
    switch (Opcode) {
    case Opcode::IF: {
      // bounds check; skip fusion for s33 multi-value block types.
      if (Ip + 1 < End &&
          getWASMBlockTypeFromOpcode(*(Ip + 1)) != WASMType::ERROR_TYPE) {
        Ip += 2;
        if (Ip < End) {
          WASMType BlockType = getWASMBlockTypeFromOpcode(*(Ip - 1));
          Builder.template handleFusedCompareIfa<Type, Opr>(
              CmpLHS, CmpRHS, BlockType, Stack.getSize());
          break;
        }
      }
      Operand Result =
          Builder.template handleCompareOp<Type, Opr>(CmpLHS, CmpRHS);
      push(Result);
      break;
    }

    case Opcode::BR_IF: {
      const uint8_t *SavedIp = Ip;
      Ip = readSafeLEBNumber(Ip + 1, End, U32Val);
      // bounds check
      if (Ip < End) {
        const CtrlBlockInfo &Info = Builder.getBlockInfo(U32Val);
        bool JumpBack = (Info.getKind() == CtrlBlockKind::LOOP);
        const uint32_t Arity = Info.getBranchCount(JumpBack);
        if (Arity > 1 || (JumpBack && Arity > 0)) {
          Ip = SavedIp;
          Operand Result =
              Builder.template handleCompareOp<Type, Opr>(CmpLHS, CmpRHS);
          push(Result);
          break;
        }
        ZEN_ASSERT(verifyCtrlInstValType(Info, JumpBack));
        if (Arity == 1 && !JumpBack) {
          // make an assignment to copy stack top to block info
          Builder.makeAssignment(Info.getType(), Info.getResult(), getTop());
        }
        Builder.template handleFusedCompareBranchIf<Type, Opr>(CmpLHS, CmpRHS,
                                                               U32Val, Info);
      }
      break;
    }

    case Opcode::SELECT:
    case Opcode::SELECT_64: {
      Ip++;
      if (Ip < End) {
        Operand SelRHS = pop();
        Operand SelLHS = pop();
        Operand Result = Builder.template handleFusedCompareSelect<Type, Opr>(
            CmpLHS, CmpRHS, SelLHS, SelRHS);
        push(Result);
      }
      break;
    }

    default: {
      Operand Result =
          Builder.template handleCompareOp<Type, Opr>(CmpLHS, CmpRHS);
      push(Result);
      break;
    }
    }

    return Ip;
  }

  template <WASMType Type, UnaryOperator Opr> void handleBitCount() {
    Operand Opnd = pop();
    Operand Result = Builder.template handleBitCountOp<Type, Opr>(Opnd);
    push(Result);
  }

  template <WASMType Type, BinaryOperator Opr>
  void handleFloatBinary(const uint8_t *Ip, const uint8_t *End) {
    if constexpr (SinglePass) {
      // A straight-line arithmetic consumer propagates any NaN and checks
      // its own result. Only a fixed-width constant may intervene: no
      // control flow, local writes, bit observers or tier boundaries.
      constexpr bool F32 = Type == WASMType::F32;
      constexpr auto Const = F32 ? Opcode::F32_CONST : Opcode::F64_CONST;
      constexpr int Size = F32 ? 5 : 9;
      if (End - Ip > Size && *Ip == Const)
        Ip += Size;
      if (Ip < End && (*Ip == (F32 ? Opcode::F32_ADD : Opcode::F64_ADD) ||
                       *Ip == (F32 ? Opcode::F32_SUB : Opcode::F64_SUB) ||
                       *Ip == (F32 ? Opcode::F32_MUL : Opcode::F64_MUL))) {
        Operand RHS = pop();
        Operand LHS = pop();
        Stack.push(Builder.template handleBinaryOp<Type, Opr, false>(LHS, RHS));
        return;
      }
      Operand RHS = pop();
      Operand LHS = pop();
      Stack.push(Builder.template handleBinaryOp<Type, Opr>(LHS, RHS));
      return;
    }
    handleBinary<Type, Opr>();
  }

  template <WASMType Type, BinaryOperator Opr> void handleBinary() {
    Operand RHS = pop();
    Operand LHS = pop();
    Operand Result = Builder.template handleBinaryOp<Type, Opr>(LHS, RHS);
    push(Result);
  }

  template <WASMType Type, BinaryOperator Opr> void handleIDiv() {
    Operand RHS = pop();
    Operand LHS = pop();
    Operand Result = Builder.template handleIDiv<Type, Opr>(LHS, RHS);
    push(Result);
  }

  template <WASMType Type, BinaryOperator Opr> void handleShift() {
    Operand RHS = pop();
    Operand LHS = pop();
    Operand Result = Builder.template handleShift<Type, Opr>(LHS, RHS);
    push(Result);
  }

  template <WASMType Type, UnaryOperator Opr> void handleFPUnary() {
    Operand Opnd = pop();
    Operand Result = Builder.template handleUnaryOp<Type, Opr>(Opnd);
    push(Result);
  }

  template <WASMType Type, BinaryOperator Opr> void handleFDiv() {
    Operand RHS = pop();
    Operand LHS = pop();
    Operand Result = Builder.template handleFDiv<Type, Opr>(LHS, RHS);
    push(Result);
  }

  template <WASMType Type, BinaryOperator Opr> void handleFloatMinMax() {
    Operand RHS = pop();
    Operand LHS = pop();
    Operand Result = Builder.template handleFloatMinMax<Type, Opr>(LHS, RHS);
    push(Result);
  }

  template <WASMType Type> void handleFloatCopysign() {
    Operand RHS = pop();
    Operand LHS = pop();
    Operand Result = Builder.template handleFloatCopysign<Type>(LHS, RHS);
    push(Result);
  }

  // Truncate i64 to i32
  void handleIntTrunc() {
    Operand Opnd = pop();
    ZEN_ASSERT(Opnd.getType() == WASMType::I64);
    Operand Result = Builder.handleIntTrunc(Opnd);
    ZEN_ASSERT(Result.getType() == WASMType::I32);
    push(Result);
  }

  // Convert float to integer
  template <WASMType DestType, WASMType SrcType, bool Sext>
  void handleFloatToInt() {
    ZEN_STATIC_ASSERT(isWASMTypeInteger<DestType>() &&
                      isWASMTypeFloat<SrcType>());
    Operand Opnd = pop();
    ZEN_ASSERT(Opnd.getType() == SrcType);
    Operand Result =
        Builder.template handleFloatToInt<DestType, SrcType, Sext>(Opnd);
    ZEN_ASSERT(Result.getType() == DestType);
    push(Result);
  }

  // Non-trapping saturating float to integer conversion
  template <WASMType DestType, WASMType SrcType, bool Sext>
  void handleFloatToIntSat() {
    ZEN_STATIC_ASSERT(isWASMTypeInteger<DestType>() &&
                      isWASMTypeFloat<SrcType>());
    Operand Opnd = pop();
    ZEN_ASSERT(Opnd.getType() == SrcType);
    Operand Result =
        Builder.template handleFloatToIntSat<DestType, SrcType, Sext>(Opnd);
    ZEN_ASSERT(Result.getType() == DestType);
    push(Result);
  }

  // Extend from SrcType to DestType (only for integer)
  template <WASMType DestType, WASMType SrcType, bool Sext>
  void handleIntExtend() {
    Operand Opnd = pop();
    Operand Result =
        Builder.template handleIntExtend<DestType, SrcType, Sext>(Opnd);
    ZEN_ASSERT(Result.getType() == DestType);
    push(Result);
  }

  // Convert from SrcType to DestType (between integer and float-point)
  template <WASMType DestType, WASMType SrcType, bool Sext>
  void handleConvert() {
    Operand Opnd = pop();
    ZEN_ASSERT(Opnd.getType() == SrcType);
    Operand Result =
        Builder.template handleConvert<DestType, SrcType, Sext>(Opnd);
    ZEN_ASSERT(Result.getType() == DestType);
    push(Result);
  }

  // Reinpterpret between integer and floating-point
  template <WASMType DestType, WASMType SrcType> void handleBitcast() {
    Operand Opnd = pop();
    ZEN_ASSERT(Opnd.getType() == SrcType);
    Operand Result = Builder.template handleBitcast<DestType, SrcType>(Opnd);
    push(Result);
  }

  // ==================== Util Methods ====================

  // Verify consistency between control block and eval block
  bool verifyCtrlInstValType(const CtrlBlockInfo &Info, bool JumpBack = false) {
    if (!Builder.getCurrentBlockInfo().reachable()) {
      // value stack becomes unconstrained after an unconditional branch
      return true;
    }
    const uint32_t Arity = Info.getBranchCount(JumpBack);
    ZEN_ASSERT(Info.getStackSize() + Arity <= Stack.getSize());
    if (Arity <= 255) {
      for (uint32_t I = 0; I < Arity; ++I) {
        ZEN_ASSERT(Info.getBranchType(JumpBack, I) ==
                   Stack.peek(static_cast<uint8_t>(Arity - 1 - I)).getType());
      }
    }
    return true;
  }

  void collectCallParams(TypeEntry *Type, std::vector<Operand> &Args) {
    if (Type->NumParams) {
      ZEN_ASSERT(Args.size() == Type->NumParams);
      for (uint32_t I = 0; I < Type->NumParams; ++I) {
        Args[Type->NumParams - 1 - I] = pop();
      }
    }
  }

  // ==================== Platform Feature Methods ====================

  void handleGasCall() {
    auto Delta = pop();
    ZEN_ASSERT(Delta.getType() == WASMType::I64);
    Builder.handleGasCall(Delta);
  }

  template <bool Signed, WASMType Type, BinaryOperator Opr>
  void handleCheckedArithmetic() {
    auto RHS = pop();
    auto LHS = pop();
    auto Result =
        Builder.template handleCheckedArithmetic<Signed, Type, Opr>(LHS, RHS);
    push(Result);
  }

  template <bool Signed, BinaryOperator Opr>
  void handleCheckedI128Arithmetic() {
    auto RHSHi = pop();
    auto RHSLo = pop();
    auto LHSHi = pop();
    auto LHSLo = pop();
    auto Result = Builder.template handleCheckedI128Arithmetic<Signed, Opr>(
        LHSLo, LHSHi, RHSLo, RHSHi);
    push(Result);
  }

  IRBuilder &Builder;   // ir builder
  EvalStack Stack;      // byte code evaluation stack
  CompilerContext *Ctx; // context
  const runtime::Module *CurMod;
  const runtime::CodeEntry *CurFunc;
  [[maybe_unused]] bool TeeFeedsLoad = false;
};

} // namespace zen::action

#endif // ZEN_ACTION_BYTECODE_VISITOR_H
