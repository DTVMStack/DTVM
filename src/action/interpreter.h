// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_ACTION_INTERPRETER_H
#define ZEN_ACTION_INTERPRETER_H

#include "common/defines.h"
#include "common/enums.h"
#include "runtime/destroyer.h"
#include "runtime/object.h"

namespace zen {

namespace runtime {
struct FunctionInstance;
class Instance;
class Runtime;
} // namespace runtime

namespace action {

struct BlockInfo {
  const uint8_t *TargetAddr;
  uint32_t *ValueStackPtr;
  uint32_t CellNum;
  common::LabelType LabelType;
};

struct InterpFrame {
  runtime::FunctionInstance *FuncInst;
  const uint8_t *Ip;

  // value stack
  uint32_t *ValueBasePtr;
  uint32_t *ValueStackPtr;
  uint32_t *ValueBoundary;

  // control stack
  BlockInfo *CtrlBasePtr;
  BlockInfo *CtrlStackPtr;
  BlockInfo *CtrlBoundary;

  uint32_t *LocalPtr;
  InterpFrame *PrevFrame;

#ifndef NDEBUG
  static inline void interpAssert(bool Cond) { ZEN_ASSERT(Cond); }
#else
  static inline void interpAssert(bool) {}
#endif

  template <typename T>
  [[gnu::always_inline]] inline T valuePeek(uint32_t *ValStackPtr) {
    ZEN_STATIC_ASSERT((sizeof(T) & 0x03) == 0);
    interpAssert(ValStackPtr >= (ValueBasePtr + (sizeof(T) >> 2)));
    uint32_t *Ptr = ValStackPtr - (sizeof(T) >> 2);
    T V;
    std::memcpy(&V, Ptr, sizeof(T));
    return V;
  }

  template <typename T>
  [[gnu::always_inline]] inline void valuePush(uint32_t *&ValStackPtr, T V) {
    ZEN_STATIC_ASSERT((sizeof(T) & 0x03) == 0);
    std::memcpy(ValStackPtr, &V, sizeof(T));
    ValStackPtr += (sizeof(T) >> 2);
    interpAssert(ValStackPtr <= ValueBoundary);
  }

  template <typename T>
  [[gnu::always_inline]] inline T valueGet(uint32_t *ValStackPtr,
                                           uint32_t *Ptr) {
    ZEN_STATIC_ASSERT((sizeof(T) & 0x03) == 0);
    interpAssert(Ptr < ValStackPtr);
    interpAssert(ValStackPtr >= (Ptr + (sizeof(T) >> 2)));
    interpAssert(Ptr >= LocalPtr);
    T V;
    std::memcpy(&V, Ptr, sizeof(T));
    return V;
  }

  template <typename T>
  [[gnu::always_inline]] inline void valueSet(uint32_t *ValStackPtr,
                                              uint32_t *Ptr, T V) {
    ZEN_STATIC_ASSERT((sizeof(T) & 0x03) == 0);
    interpAssert(Ptr < ValStackPtr);
    std::memcpy(Ptr, &V, sizeof(T));
  }

  template <typename T>
  [[gnu::always_inline]] inline T valuePop(uint32_t *&ValStackPtr) {
    ZEN_STATIC_ASSERT((sizeof(T) & 0x03) == 0);
    interpAssert(ValStackPtr >= (ValueBasePtr + (sizeof(T) >> 2)));
    ValStackPtr -= (sizeof(T) >> 2);
    T V;
    std::memcpy(&V, ValStackPtr, sizeof(T));
    return V;
  }

  uint32_t *getValueBp() { return ValueBasePtr; }

  [[gnu::always_inline]] inline void blockPush(BlockInfo *&ControlStackPtr,
                                               const uint8_t *TargetAddr,
                                               uint32_t *ValStackPtr,
                                               uint32_t CellNum,
                                               common::LabelType LabelType) {
    interpAssert(ControlStackPtr <= CtrlBoundary);
    ControlStackPtr->TargetAddr = TargetAddr;
    ControlStackPtr->ValueStackPtr = ValStackPtr;
    ControlStackPtr->CellNum = CellNum;
    ControlStackPtr->LabelType = LabelType;
    ControlStackPtr++;
  }

  [[gnu::always_inline]] inline void blockPop(BlockInfo *&ControlStackPtr) {
    --ControlStackPtr;
  }

  [[gnu::always_inline]] inline void blockPop(BlockInfo *&ControlStackPtr,
                                              uint32_t *&ValStackPtr,
                                              const uint8_t *&Ip,
                                              int32_t Depth) {
    interpAssert(ControlStackPtr - (Depth + 1) >= CtrlBasePtr);

    uint32_t *ValStackPtrOld = ValStackPtr;

    ControlStackPtr -= Depth;

    BlockInfo *CurBlock = (ControlStackPtr - 1);

    ValStackPtr = CurBlock->ValueStackPtr;
    Ip = CurBlock->TargetAddr;

    if (CurBlock->LabelType != common::LABEL_LOOP) {
      uint32_t CellNum = CurBlock->CellNum;
      if (CellNum == 1) {
        *ValStackPtr = *(ValStackPtrOld - 1);
        ValStackPtr += 1;
      } else if (CellNum == 2) {
        uint64_t Val;
        std::memcpy(&Val, ValStackPtrOld - 2, sizeof(Val));
        std::memcpy(ValStackPtr, &Val, sizeof(Val));
        ValStackPtr += 2;
      } else if (CellNum != 0) {
        std::memmove(ValStackPtr, ValStackPtrOld - CellNum, CellNum << 2);
        ValStackPtr += CellNum;
      }
    }
  }
};

class InterpStack : public runtime::RuntimeObject<InterpStack> {
  friend class RuntimeObjectDestroyer;

public:
  uint8_t *TopBoundary = nullptr;
  uint8_t *Top = nullptr;
  uint8_t *Bottom = nullptr;

protected:
  InterpStack(runtime::Runtime &RT) : RuntimeObject(RT){};

public:
  static runtime::RuntimeObjectUniquePtr<InterpStack>
  newInterpStack(runtime::Runtime &RT, uint64_t StackSize) {
    uint64_t TotalSize = sizeof(InterpStack) + StackSize;
    void *Buf = RT.allocate(TotalSize);
    ZEN_ASSERT(Buf);

    InterpStack *Stack = new (Buf) InterpStack(RT);
    Stack->Bottom = reinterpret_cast<uint8_t *>(Stack) + sizeof(InterpStack);
    Stack->Top = Stack->Bottom;
    Stack->TopBoundary = Stack->Top + StackSize;

    return runtime::RuntimeObjectUniquePtr<InterpStack>(Stack);
  }

  template <typename T> inline void push(T V) {
    std::memcpy(Top, &V, sizeof(V));
    Top += sizeof(V);
    ZEN_ASSERT(Top <= TopBoundary);
  }

  template <typename T> inline T pop() {
    // TODO: align for 64 bit read
    ZEN_ASSERT(Top >= Bottom + sizeof(T));
    Top -= sizeof(T);
    return *(T *)(Top);
  }
  uint8_t *top() { return Top; }
};

class InterpreterExecContext {
private:
  runtime::Instance *ModInst;
  InterpStack *Stack;
  InterpFrame *CurFrame = nullptr;

public:
  InterpreterExecContext(runtime::Instance *ModInst, InterpStack *Stack)
      : ModInst(ModInst), Stack(Stack){};

  InterpFrame *allocFrame(runtime::FunctionInstance *FuncInst,
                          uint32_t *LocalPtr);
  void freeFrame(runtime::FunctionInstance *FuncInst, InterpFrame *Frame);

  runtime::FunctionInstance *AsyncImport = nullptr;
  runtime::HostCallToken Pending;

  InterpFrame *getCurFrame() { return CurFrame; }
  void setCurFrame(InterpFrame *Frame) { CurFrame = Frame; }

  InterpStack *getInterpStack() { return Stack; }

  runtime::Instance *getInstance() { return ModInst; }
}; // InterpreterExecContext

class BaseInterpreter {
private:
  InterpreterExecContext &Context;

public:
  BaseInterpreter(InterpreterExecContext &Context) : Context(Context) {}
  void interpret();
};

} // namespace action
} // namespace zen

#endif // ZEN_ACTION_INTERPRETER_H
