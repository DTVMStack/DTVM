/*
 * Copyright (C) 2019 Intel Corporation.
 * Copyright (C) 2021-2023 the DTVM authors.
 * SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
 */

#include "entrypoint/entrypoint.h"
#include "common/errors.h"
#include "common/traphandler.h"
#include "common/type.h"
#ifdef ZEN_ENABLE_EVM
#include "runtime/evm_instance.h"
#endif // ZEN_ENABLE_EVM
#include "runtime/instance.h"

namespace zen::entrypoint {

using namespace common;
using namespace runtime;

#ifdef ZEN_BUILD_TARGET_AARCH64
constexpr uint32_t MaxIntRegs = 8;
#else
constexpr uint32_t MaxIntRegs = 6;
#endif
constexpr const uint32_t MaxFloatRegs = 8;

void callNativeGeneral(Instance *Instance, GenericFunctionPointer FuncPtr,
                       const std::vector<TypedValue> &Args,
                       std::vector<TypedValue> &Results, SysMemPool *MPool,
                       bool SkipInstanceProcessing) {
  // Keep calls up to 23 arguments on the stack as a fast path. Larger argument
  // lists allocate ArgvNative from MPool and register it on CallThreadState so
  // JIT traps unwinding via siglongjmp still release it deterministically.
  uint64_t ArgvBuf[64] = {0};
  uint64_t *ArgvNative = ArgvBuf;

  size_t ArgcNative = MaxIntRegs + MaxFloatRegs * 2 + Args.size();
#ifdef ZEN_ENABLE_WASM_SIMD
  for (const auto &Arg : Args)
    if (Arg.Type == WASMType::V128)
      ArgcNative += 2; // Extra word and potential alignment padding.
#endif
  bool HeapArgv = ArgcNative > sizeof(ArgvBuf) / sizeof(uint64_t);
  if (HeapArgv) {
    ArgvNative =
        static_cast<uint64_t *>(MPool->allocate(sizeof(uint64_t) * ArgcNative));
    ZEN_ASSERT(ArgvNative);
  }

  uint32_t NumIntArgs = 0;   // number of used integer registers
  uint32_t NumFpArgs = 0;    // number of used float registers
  uint32_t NumStackArgs = 0; // number of used stack cell

  V128 *Fps = (V128 *)ArgvNative;                    // store float registers
  uint64_t *Ints = (uint64_t *)(Fps + MaxFloatRegs); // store integer registers
  uint64_t *Stacks = Ints + MaxIntRegs; // store extra args in stack

  size_t StackBytes = 0;
  auto PushStack = [&](auto V) {
#if defined(ZEN_BUILD_TARGET_AARCH64) && defined(ZEN_BUILD_PLATFORM_DARWIN)
    // Darwin packs spilled arguments at their natural size and alignment.
    constexpr size_t Slot = sizeof(V);
#else
    constexpr size_t Slot = std::max(sizeof(uint64_t), sizeof(V));
#endif
    StackBytes = ZEN_ALIGN(StackBytes, Slot);
    std::memcpy(reinterpret_cast<uint8_t *>(Stacks) + StackBytes, &V,
                sizeof(V));
    StackBytes += Slot;
    NumStackArgs = (StackBytes + 7) / 8;
  };

  if (Instance) {
    Ints[NumIntArgs++] = (uint64_t)(uintptr_t)Instance;
  } else {
    SkipInstanceProcessing = true;
  }

  for (size_t I = 0; I < Args.size(); ++I) {
    const auto &Value = Args[I].Value;
    switch (Args[I].Type) {
    case WASMType::I32: {
      if (NumIntArgs < MaxIntRegs) {
        std::memcpy(Ints + NumIntArgs, &Value.I32, sizeof(int32_t));
        NumIntArgs++;
      } else {
        PushStack(Value.I32);
      }
      break;
    }
    case WASMType::I64: {
      if (NumIntArgs < MaxIntRegs) {
        std::memcpy(Ints + NumIntArgs, &Value.I64, sizeof(int64_t));
        NumIntArgs++;
      } else {
        PushStack(Value.I64);
      }
      break;
    }
    case WASMType::F32: {
      if (NumFpArgs < MaxFloatRegs) {
        std::memcpy(Fps + NumFpArgs, &Value.F32, sizeof(float));
        NumFpArgs++;
      } else {
        PushStack(Value.F32);
      }
      break;
    }
#if defined(ZEN_ENABLE_WASM_SIMD) && defined(ZEN_ENABLE_SINGLEPASS_JIT)
    case WASMType::V128:
      if (NumFpArgs < MaxFloatRegs)
        std::memcpy(Fps + NumFpArgs++, &Value.Vec, sizeof(V128));
      else
        PushStack(Value.Vec);
      break;
#endif
    case WASMType::F64: {
      if (NumFpArgs < MaxFloatRegs) {
        std::memcpy(Fps + NumFpArgs, &Value.F64, sizeof(double));
        NumFpArgs++;
      } else {
        PushStack(Value.F64);
      }
      break;
    }
    default:
      ZEN_ASSERT_TODO();
    }
  }

#ifdef ZEN_ENABLE_CPU_EXCEPTION
  common::traphandler::CallThreadState *TLS =
      (HeapArgv && Instance) ? common::traphandler::CallThreadState::current()
                             : nullptr;
  if (TLS) {
    TLS->setPendingNativeArgv(ArgvNative, MPool);
  }
#endif

  if (Instance) {
    Instance->getRuntime()->startCPUTracing();
  }

  if (Results.size() != 1) {
    callNative_Void(FuncPtr, ArgvNative, NumStackArgs, SkipInstanceProcessing);
    for (size_t I = 0; I < Results.size(); ++I) {
      std::memcpy(&Results[I].Value,
                  Instance->getResultSlots() + I * sizeof(UntypedValue),
                  getWASMTypeSize(Results[I].Type));
    }
  } else {
    UntypedValue &Value = Results[0].Value;
    switch (Results[0].Type) {
    case WASMType::I32:
      Value.I32 = callNative_Int32(FuncPtr, ArgvNative, NumStackArgs,
                                   SkipInstanceProcessing);
      break;
    case WASMType::I64:
      Value.I64 = callNative_Int64(FuncPtr, ArgvNative, NumStackArgs,
                                   SkipInstanceProcessing);
      break;
    case WASMType::F32:
      Value.F32 = callNativeFloat32(FuncPtr, ArgvNative, NumStackArgs,
                                    SkipInstanceProcessing);
      break;
#if defined(ZEN_ENABLE_WASM_SIMD) && defined(ZEN_ENABLE_SINGLEPASS_JIT)
    case WASMType::V128: {
      using NativeVector = uint8_t __attribute__((vector_size(16)));
      using VectorFunc =
          NativeVector (*)(GenericFunctionPointer, uint64_t *, uint64_t, bool);
      static volatile VectorFunc CallVector = (VectorFunc)(uintptr_t)callNative;
      auto Result =
          CallVector(FuncPtr, ArgvNative, NumStackArgs, SkipInstanceProcessing);
      std::memcpy(&Value.Vec, &Result, sizeof(Result));
      break;
    }
#endif
    case WASMType::F64:
      Value.F64 = callNativeFloat64(FuncPtr, ArgvNative, NumStackArgs,
                                    SkipInstanceProcessing);
      break;
    default:
      ZEN_ASSERT_TODO();
    }
  }

  if (Instance) {
    Instance->getRuntime()->endCPUTracing();
  }

#ifdef ZEN_ENABLE_CPU_EXCEPTION
  if (TLS) {
    TLS->clearPendingNativeArgv(ArgvNative);
  }
#endif
  if (HeapArgv) {
    MPool->deallocate(ArgvNative);
  }
}

#ifdef ZEN_ENABLE_EVM
void callNativeGeneral(EVMInstance *Instance, GenericFunctionPointer FuncPtr,
                       SysMemPool *MPool, bool SkipInstanceProcessing) {

  uint64_t ArgvBuf[32] = {0};
  uint64_t *ArgvNative = ArgvBuf;

  uint64_t ArgcNative = 1 + MaxFloatRegs * 2;
  if (ArgcNative > sizeof(ArgvBuf) / sizeof(uint64_t)) {
    ArgvNative =
        static_cast<uint64_t *>(MPool->allocate(sizeof(uint64_t) * ArgcNative));
    ZEN_ASSERT(ArgvNative);
  }

  uint32_t NumIntArgs = 0;   // number of used integer registers
  uint32_t NumStackArgs = 0; // number of used stack cell

  V128 *Fps = (V128 *)ArgvNative;                    // store float registers
  uint64_t *Ints = (uint64_t *)(Fps + MaxFloatRegs); // store integer registers

  if (Instance) {
    Ints[NumIntArgs++] = (uint64_t)(uintptr_t)Instance;
  } else {
    SkipInstanceProcessing = true;
  }

  if (Instance) {
    Instance->getRuntime()->startCPUTracing();
  }
#ifdef ZEN_USE_LLVM_IR
  // EVM instances do not have the Wasm stack/linear-memory layout.
  SkipInstanceProcessing = true;
#endif
  callNative_Void(FuncPtr, ArgvNative, NumStackArgs, SkipInstanceProcessing);

  if (Instance) {
    Instance->getRuntime()->endCPUTracing();
  }

  if (ArgcNative > sizeof(ArgvBuf) / sizeof(uint64_t)) {
    MPool->deallocate(ArgvNative);
  }
}
#endif // ZEN_ENABLE_EVM

} // namespace zen::entrypoint
