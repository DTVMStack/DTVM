// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_ACTION_LOADER_COMMON_H
#define ZEN_ACTION_LOADER_COMMON_H

#include "common/defines.h"
#include "common/enums.h"
#include "common/errors.h"
#include "common/type.h"
#include "runtime/module.h"
#include "utils/math.h"
#include "utils/wasm.h"

namespace zen::action {

// Base class for ModuleLoader and FunctionLoader
class LoaderCommon {
protected:
  using Byte = common::Byte;
  using Bytes = common::Bytes;
  using ErrorCode = common::ErrorCode;
  using WASMType = common::WASMType;

  LoaderCommon(runtime::Module &M, const Byte *PtrStart, const Byte *PtrEnd)
      : Mod(M), Start(PtrStart), End(PtrEnd), Ptr(PtrStart) {}

  virtual ~LoaderCommon() = default;

  Byte readByte() {
    if (Ptr >= End) {
      throw getError(ErrorCode::UnexpectedEnd);
    }
    return *Ptr++;
  }

  Bytes readBytes(size_t Size) {
    const Byte *PrevPtr = Ptr;
    if (utils::addOverflow(Ptr, Size, Ptr) || Ptr > End) {
      throw getError(ErrorCode::UnexpectedEnd);
    }
    return Bytes(PrevPtr, Size);
  }

  template <typename T> T readLEB() {
    if (Ptr >= End) {
      throw getError(ErrorCode::UnexpectedEnd);
    }
    const uint8_t First = common::to_underlying(*Ptr);
    if (First < 0x80) {
      ++Ptr;
      if constexpr (std::is_signed<T>::value) {
        return static_cast<T>((First ^ 0x40) - 0x40);
      } else {
        return static_cast<T>(First);
      }
    }
    return readLongLEB<T>(Ptr, End);
  }

  template <typename T>
  [[gnu::noinline]] static T readLongLEB(const Byte *&Ptr, const Byte *End) {
    T Result;
    const uint8_t *LEBPtr = reinterpret_cast<const uint8_t *>(Ptr);
    const uint8_t *LEBEnd = reinterpret_cast<const uint8_t *>(End);
    const uint8_t *LEBNextPtr = utils::readLEBNumber(LEBPtr, LEBEnd, Result);
    Ptr = reinterpret_cast<const Byte *>(LEBNextPtr);
    return Result;
  }

  // Read int32_t in form of LEB128
  int32_t readI32() { return readLEB<int32_t>(); }
  // Read int64_t in form of LEB128
  int64_t readI64() { return readLEB<int64_t>(); }
  // Read uint32_t in form of LEB128
  uint32_t readU32() { return readLEB<uint32_t>(); }
  // Read uint64_t in form of LEB128
  uint64_t readU64() { return readLEB<uint64_t>(); }

  // Read an plain uint32_t
  uint32_t readPlainU32() {
    const Byte *PrevPtr = Ptr;
    if (utils::addOverflow(Ptr, sizeof(uint32_t), Ptr) || Ptr > End) {
      throw getError(ErrorCode::UnexpectedEnd);
    }
    uint32_t Result;
    std::memcpy(&Result, PrevPtr, sizeof(uint32_t));
    return Result;
  }

  template <typename T>
  std::enable_if_t<std::is_floating_point<T>::value, T> readFloatingPoint() {
    constexpr uint32_t FPSize = sizeof(T);
    Bytes FP = readBytes(FPSize);
    T Result;
    std::memcpy(&Result, FP.data(), FPSize);
    return Result;
  }

  float readF32() { return readFloatingPoint<float>(); }
  double readF64() { return readFloatingPoint<double>(); }

  typedef WASMType (*GetWASMTypeFromOpcodeFunc)(uint8_t);
  WASMType readTypeBase(GetWASMTypeFromOpcodeFunc Func) {
    uint8_t TypeOpcode = common::to_underlying(readByte());
    WASMType Type = Func(TypeOpcode);
#ifdef ZEN_ENABLE_WASM_SIMD
    if (Type == WASMType::V128 && !Mod.getFeatures().SIMD)
      throw getError(ErrorCode::InvalidType);
#endif
    if (Type == WASMType::ERROR_TYPE) {
      throw getError(ErrorCode::InvalidType);
    }
    return Type;
  }

  WASMType readValType() {
    auto Type = readTypeBase(common::getWASMValTypeFromOpcode);
    if (common::isReferenceType(Type))
      Mod.requireReferenceTypes();
    return Type;
  }

  struct BlockTypeDesc {
    WASMType ValType = WASMType::VOID;
    const runtime::TypeEntry *FuncType = nullptr;
  };

  // Decode a WebAssembly 2.0 blocktype (`0x40 | valtype | s33` with `s33 >=
  // 0`), matching Wasmtime's `wasmparser::BinaryReader::read_block_type`.
  [[gnu::noinline]] static int64_t readS33LEB(const Byte *&Ptr,
                                              const Byte *End) {
    uint64_t Result = 0;
    uint32_t Shift = 0;
    uint32_t Count = 0;
    uint8_t ByteVal = 0;
    while (true) {
      if (Ptr >= End) {
        throw getError(ErrorCode::UnexpectedEnd);
      }
      if (Count >= 5) {
        throw getError(ErrorCode::LEBIntTooLong);
      }
      ByteVal = common::to_underlying(*Ptr++);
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
        throw getError(ErrorCode::LEBIntTooLarge);
      }
      if (SignBitSet) {
        Result |= (~uint64_t(0) << Shift);
      }
    } else if ((ByteVal & 0x40u) != 0) {
      Result |= (~uint64_t(0) << Shift);
    }
    return static_cast<int64_t>(Result);
  }

  BlockTypeDesc readBlockType() {
    if (Ptr >= End) {
      throw getError(ErrorCode::UnexpectedEnd);
    }
    uint8_t First = common::to_underlying(*Ptr);
    WASMType Type = common::getWASMBlockTypeFromOpcode(First);
#ifdef ZEN_ENABLE_WASM_SIMD
    if (Type == WASMType::V128 && !Mod.getFeatures().SIMD)
      throw getError(ErrorCode::InvalidType);
#endif
    if (Type != WASMType::ERROR_TYPE) {
      ++Ptr;
      if (common::isReferenceType(Type))
        Mod.requireReferenceTypes();
      return BlockTypeDesc{Type, nullptr};
    }
    if (!Mod.getFeatures().MultiValue) {
      throw getError(ErrorCode::InvalidType);
    }
    int64_t TypeIdx = readS33LEB(Ptr, End);
    if (TypeIdx < 0) {
      throw getError(ErrorCode::InvalidType);
    }
    if (static_cast<uint64_t>(TypeIdx) > UINT32_MAX ||
        !Mod.isValidType(static_cast<uint32_t>(TypeIdx))) {
      throw getError(ErrorCode::UnknownTypeIdx);
    }
    return BlockTypeDesc{WASMType::VOID,
                         Mod.getDeclaredType(static_cast<uint32_t>(TypeIdx))};
  }

  WASMType readRefType() {
    auto Type = readTypeBase(common::getWASMRefTypeFromOpcode);
    if (Type == WASMType::EXTERNREF)
      Mod.requireReferenceTypes();
    return Type;
  }

  runtime::Module &Mod;

  const Byte *Start;
  const Byte *End;
  const Byte *Ptr;
};

} // namespace zen::action

#endif // ZEN_ACTION_LOADER_COMMON_H
