// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_ACTION_FUNCTION_LOADER_H
#define ZEN_ACTION_FUNCTION_LOADER_H

#include "action/loader_common.h"

namespace zen::action {

class FunctionLoader final : public LoaderCommon {

  using ErrorCode = common::ErrorCode;
  using WASMType = common::WASMType;

  class ControlBlockType {
    using TypeEntry = runtime::TypeEntry;

  public:
    ControlBlockType() = default;
    ControlBlockType(WASMType Type) : TypeVariant(Type) {}
    ControlBlockType(const TypeEntry *Type) : TypeVariant(Type) {}

    template <typename T> ControlBlockType &operator=(T &&Type) {
      TypeVariant = std::forward<T>(Type);
      return *this;
    }

    // Means the block has the same popped types and pushed types
    bool isBalanced() const;

    std::pair<uint32_t, const WASMType *> getParamTypes() const;
    std::pair<uint32_t, const WASMType *> getReturnTypes() const;

  private:
    common::Variant<WASMType, const TypeEntry *> TypeVariant;
  };

  struct ControlBlock {
    // Bit 0: StackPolymorphic; Bit 1: OuterUnreachable.
    uint8_t UnreachableState = 0;
    uint8_t LoopRegionFlags = 0;
    uint8_t LoopWordLoads = 0;
    common::LabelType LabelType;
    ControlBlockType BlockType;
    const Byte *StartPtr;
    const Byte *ElsePtr;
    const Byte *EndPtr;
    // Total size of the stack at the start of the block
    uint32_t InitStackSize;
    // Number of values on the stack at the start of the block
    uint32_t InitNumValues;
#ifdef ZEN_ENABLE_DWASM
    uint32_t NumChildBlocks;
#endif
  };

  struct InterpreterPatch {
    uint32_t Offset;
    uint8_t Length;
    uint8_t Data[10];
  };

  struct InterpToken {
    uint32_t Offset = 0;
    uint32_t EndOffset = 0;
    uint32_t PatchStart = 0;
    uint8_t Kind = 0;
    uint8_t Aux0 = 0;
    uint8_t Aux1 = 0;
    int64_t Imm = 0;
  };

#if defined(ZEN_ENABLE_SINGLEPASS_JIT)
  struct LoopLocalUse {
    uint32_t ReadDepth = 0;
    uint32_t WriteDepth = 0;
    uint32_t Accesses = 0;
    uint32_t ReadBeforeWriteDepth = 0;
  };
#endif

public:
  struct Scratch {
    std::vector<ControlBlock> ControlBlocks;
    std::vector<WASMType> ValueTypes;
    std::vector<InterpreterPatch> InterpreterPatches;
#if defined(ZEN_ENABLE_SINGLEPASS_JIT)
    std::vector<LoopLocalUse> LoopLocalUses;
#endif
  };

  explicit FunctionLoader(runtime::Module &M, const Byte *PtrStart,
                          const Byte *PtrEnd, uint32_t FuncIdx,
                          const runtime::TypeEntry &TE, runtime::CodeEntry &CE,
                          Scratch &Buf)
      : LoaderCommon(M, PtrStart, PtrEnd),
#if defined(ZEN_ENABLE_SINGLEPASS_JIT)
        LoopLocalUses(Buf.LoopLocalUses),
#endif
        FuncIdx(FuncIdx), FuncTypeEntry(TE), FuncCodeEntry(CE),
        InterpreterPatches(Buf.InterpreterPatches),
        ControlBlocks(Buf.ControlBlocks), ValueTypes(Buf.ValueTypes) {
    ControlBlocks.clear();
    ValueTypes.clear();
    InterpreterPatches.clear();
#if defined(ZEN_ENABLE_SINGLEPASS_JIT)
    LoopLocalUses.clear();
#endif
  }

  size_t load(size_t InterpreterByteBudget);

private:
  static bool checkMemoryAlign(uint8_t Opcode, uint32_t Align);

  static std::string getTypeErrorMsg(WASMType ExpectedType,
                                     WASMType ActualType);

  bool hasMemory() { return Mod.getNumTotalMemories() != 0; }

  void pushBlock(common::LabelType LabelType, ControlBlockType BlockType,
                 const Byte *StartPtr, uint8_t OuterUnreachableBit = 0);

  void popBlock() {
    ZEN_ASSERT(!ControlBlocks.empty());
    ControlBlocks.pop_back();
  }

  void forgetFunctionRefsAbove(size_t Depth) {
    while (!FunctionRefs.empty() && FunctionRefs.back().Depth > Depth)
      FunctionRefs.pop_back();
  }

  void resetStack() {
    ZEN_ASSERT(!ControlBlocks.empty());
    const ControlBlock &Block = ControlBlocks.back();
    StackSize = Block.InitStackSize;
    ValueTypes.resize(Block.InitNumValues);
    forgetFunctionRefsAbove(Block.InitNumValues);
  }

  void setStackPolymorphic(bool Polymorphic) {
    ZEN_ASSERT(!ControlBlocks.empty());
    ControlBlock &Block = ControlBlocks.back();
    if (Polymorphic) {
      Block.UnreachableState |= 1u;
    } else {
      Block.UnreachableState &= ~uint8_t(1u);
    }
  }

  WASMType popValueType(WASMType Type);

  void pushValueType(WASMType Type) {
    ValueTypes.push_back(Type);
    StackSize += getWASMTypeSize(Type);
    MaxStackSize = std::max(MaxStackSize, StackSize);
  }

  void popAndPushValueType(uint32_t NumPops, WASMType PoppedType,
                           WASMType PushedType) {
    for (uint32_t I = 0; I < NumPops; ++I) {
      popValueType(PoppedType);
    }
    pushValueType(PushedType);
  }

  void pushBlockParamTypes();

  void checkTopTypes(ControlBlock &Block, uint32_t NumTypes,
                     const WASMType *Types, bool IsBranch);

  void checkTargetBlockStack(uint32_t NumTypes, const WASMType *Types,
                             uint32_t AvailStackCells);

  void checkBlockStack();

  const ControlBlock &checkBranch();

  WASMType readLocal(uint8_t Opcode);
  [[gnu::noinline]] bool
  checkSingleLoopCarriedCandidate(const Byte *LoopStart) const;
  void emitInterpreterPatch(uint32_t Offset, const uint8_t *Data,
                            uint8_t Length);
  void pushInterpToken(const InterpToken &Tok);
  void recordInterpreterInstruction(const Byte *OpcodePtr, const Byte *NextPtr,
                                    uint8_t Opcode, int64_t ImmVal,
                                    uint8_t BranchTargetIsLoop,
                                    uint32_t PatchStart);

#if defined(ZEN_ENABLE_SINGLEPASS_JIT)
  void selectLoopLocals();

  bool TrackLoopLocals = false;
  bool TrackIntLoopLocals = false;
  uint32_t LoopDepth = 0;
  std::vector<LoopLocalUse> &LoopLocalUses;
#endif

  uint32_t FuncIdx;
  const runtime::TypeEntry &FuncTypeEntry;
  runtime::CodeEntry &FuncCodeEntry;

  bool PrepareInterpreter = false;
  std::vector<InterpreterPatch> &InterpreterPatches;
  InterpToken InterpWindow[4];
  uint8_t InterpWindowLen = 0;
  bool LastLocalDirect = false;
  uint8_t LastLocalCell = 0;
  uint8_t LastLocalWide = 0;

  uint32_t StackSize = 0;
  uint32_t MaxStackSize = 0;
  uint32_t MaxBlockDepth = 0;
  std::vector<ControlBlock> &ControlBlocks;
  std::vector<WASMType> &ValueTypes;
  // Keep the ordinary operand stack compact for numeric modules.
  struct FunctionRef {
    size_t Depth;
    runtime::TypeEntry *Signature;
  };
  std::vector<FunctionRef> FunctionRefs;
};

} // namespace zen::action

#endif // ZEN_ACTION_FUNCTION_LOADER_H
