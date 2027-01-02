// Copyright (C) 2027 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "action/simd.h"
#include "common/errors.h"
#include "utils/wasm.h"
#include <algorithm>
#include <cmath>
#include <cstring>
#include <functional>
#include <limits>

namespace zen::action::simd {
using namespace common;

namespace {
enum Opcode : uint32_t {
#define SIMD_OP(Name, Code, ...) Name = Code,
#include "common/wasm_defs/simd.def"
#undef SIMD_OP
};

Instruction signature(uint32_t Code) {
  using T = WASMType;
  switch (Code) {
#define SIMD_OP(Name, Code, Result, A, B, C, Width, Lanes)                     \
  case Name:                                                                   \
    return {Code, T::Result, {T::A, T::B, T::C}, Width, Lanes};
#include "common/wasm_defs/simd.def"
#undef SIMD_OP
  default:
    throw getError(ErrorCode::UnsupportedOpcode);
  }
}
} // namespace

Instruction decode(const uint8_t *&Ip, const uint8_t *End) {
  auto readU32 = [&]() {
    if (Ip == End)
      throw getError(ErrorCode::UnexpectedEnd);
    uint32_t Value;
    const auto *Start = Ip;
    Ip = utils::readSafeLEBNumber(Ip, End, Value);
    if (Ip - Start == 5 && (Ip[-1] & 0xf0))
      throw getError(ErrorCode::LEBIntTooLarge);
    return Value;
  };
  Instruction Inst = signature(readU32());
  if (Inst.Width) {
    uint32_t Align = readU32();
    if (Align > 4 || (1u << Align) > Inst.Width)
      throw getError(ErrorCode::AlignMustLargerThanNatural);
    Inst.Offset = readU32();
  }
  if (Inst.Lanes) {
    if (Ip == End)
      throw getError(ErrorCode::UnexpectedEnd);
    Inst.Lane = *Ip++;
    if (Inst.Lane >= Inst.Lanes)
      throw getError(ErrorCode::InvalidLane);
  }
  if (Inst.Opcode == V128_CONST || Inst.Opcode == I8X16_SHUFFLE) {
    if (End - Ip < 16)
      throw getError(ErrorCode::UnexpectedEnd);
    Inst.Bytes = Ip;
    Ip += 16;
    if (Inst.Opcode == I8X16_SHUFFLE && *std::max_element(Inst.Bytes, Ip) >= 32)
      throw getError(ErrorCode::InvalidLane);
  }
  return Inst;
}
namespace {
struct Vector {
  uint8_t Data[16]{};

  template <typename T> T get(unsigned I = 0) const {
    T Value;
    std::memcpy(&Value, Data + I * sizeof(T), sizeof(T));
    return Value;
  }

  template <typename T> void set(unsigned I, T Value) {
    std::memcpy(Data + I * sizeof(T), &Value, sizeof(T));
  }

  template <typename T> static Vector scalar(T Value) {
    Vector Result;
    Result.set(0, Value);
    return Result;
  }
};

template <typename T, typename F> Vector lanes(F Fn) {
  Vector Result;
  for (unsigned I = 0; I < 16 / sizeof(T); ++I)
    Result.set<T>(I, Fn(I));
  return Result;
}

template <typename T, typename F> Vector binary(Vector A, Vector B, F Fn) {
  return lanes<T>([&](unsigned I) { return Fn(A.get<T>(I), B.get<T>(I)); });
}

template <typename T, typename F> Vector compare(Vector A, Vector B, F Fn) {
  using Mask = std::conditional_t<
      sizeof(T) == 8, uint64_t,
      std::conditional_t<
          sizeof(T) == 4, uint32_t,
          std::conditional_t<sizeof(T) == 2, uint16_t, uint8_t>>>;
  return lanes<Mask>(
      [&](unsigned I) { return Fn(A.get<T>(I), B.get<T>(I)) ? ~Mask(0) : 0; });
}

template <typename T> T saturate(double X) {
  if (std::isnan(X))
    return 0;
  return static_cast<T>(std::clamp<double>(X, std::numeric_limits<T>::lowest(),
                                           std::numeric_limits<T>::max()));
}

template <typename T> Vector narrow(Vector A, Vector B) {
  using Wide = std::conditional_t<sizeof(T) == 1, int16_t, int32_t>;
  constexpr unsigned N = 16 / sizeof(Wide);
  return lanes<T>([&](unsigned I) {
    return saturate<T>((I < N ? A : B).get<Wide>(I % N));
  });
}

template <typename T> Vector bitmask(Vector A) {
  uint32_t Mask = 0;
  for (unsigned I = 0; I < 16 / sizeof(T); ++I)
    if (A.get<T>(I) < 0)
      Mask |= 1u << I;
  return Vector::scalar(Mask);
}
template <typename T> Vector allTrue(Vector A) {
  for (unsigned I = 0; I < 16 / sizeof(T); ++I)
    if (!A.get<T>(I))
      return {};
  return Vector::scalar(1u);
}

template <typename T> T canonical(T X) {
  return std::isnan(X) ? std::numeric_limits<T>::quiet_NaN() : X;
}

template <typename T> T minimum(T X, T Y) {
  if (std::isnan(X) || std::isnan(Y))
    return std::numeric_limits<T>::quiet_NaN();
  return X == Y ? (std::signbit(X) ? X : Y) : std::min(X, Y);
}
template <typename T> T maximum(T X, T Y) {
  if (std::isnan(X) || std::isnan(Y))
    return std::numeric_limits<T>::quiet_NaN();
  return X == Y ? (std::signbit(X) ? Y : X) : std::max(X, Y);
}

template <typename T> T nearest(T X) {
  T Rounded = std::round(X);
  if (std::abs(X - Rounded) == T(0.5) && std::fmod(Rounded, T(2)) != 0)
    return std::trunc(X);
  return Rounded;
}

Vector memoryOp(const Instruction &Inst, Vector Address, Vector Value,
                uint8_t *Memory, uint64_t Size) {
  const uint64_t Start = uint64_t(Address.get<uint32_t>()) + Inst.Offset;
  if (Start + Inst.Width > Size)
    throw getError(ErrorCode::OutOfBoundsMemory);
  auto *Ptr = Memory + Start;
  auto *Lane = Value.Data + Inst.Lane * Inst.Width;
  if (Inst.Result == WASMType::VOID) {
    std::memcpy(Ptr, Lane, Inst.Width);
    return {};
  }
  std::memcpy(Lane, Ptr, Inst.Width);
  switch (Inst.Opcode) {
  case V128_LOAD8X8_S:
    return lanes<int16_t>([&](unsigned I) { return Value.get<int8_t>(I); });
  case V128_LOAD8X8_U:
    return lanes<uint16_t>([&](unsigned I) { return Value.get<uint8_t>(I); });
  case V128_LOAD16X4_S:
    return lanes<int32_t>([&](unsigned I) { return Value.get<int16_t>(I); });
  case V128_LOAD16X4_U:
    return lanes<uint32_t>([&](unsigned I) { return Value.get<uint16_t>(I); });
  case V128_LOAD32X2_S:
    return lanes<int64_t>([&](unsigned I) { return Value.get<int32_t>(I); });
  case V128_LOAD32X2_U:
    return lanes<uint64_t>([&](unsigned I) { return Value.get<uint32_t>(I); });
  case V128_LOAD8_SPLAT:
  case V128_LOAD16_SPLAT:
  case V128_LOAD32_SPLAT:
  case V128_LOAD64_SPLAT:
    for (unsigned I = Inst.Width; I < 16; I += Inst.Width)
      std::memcpy(Value.Data + I, Ptr, Inst.Width);
    break;
  default:
    break;
  }
  return Value;
}

template <typename T>
Vector relaxedMadd(Vector A, Vector B, Vector C, bool Negate) {
  return lanes<T>([&](unsigned I) {
    T X = A.get<T>(I);
    return canonical(std::fma(Negate ? -X : X, B.get<T>(I), C.get<T>(I)));
  });
}

// Choose signed bytes and wrap each pair before widening for dot-add.
Vector relaxedDot(Vector A, Vector B) {
  auto Product = [&](unsigned I) {
    return A.get<int8_t>(I) * B.get<int8_t>(I);
  };
  return lanes<uint16_t>([&](unsigned I) {
    return uint16_t(Product(2 * I) + Product(2 * I + 1));
  });
}

Vector evaluate(const Instruction &Inst, Vector A, Vector B, Vector C) {
  switch (Inst.Opcode) {
  case F32X4_RELAXED_MADD:
  case F32X4_RELAXED_NMADD:
    return relaxedMadd<float>(A, B, C, Inst.Opcode == F32X4_RELAXED_NMADD);
  case F64X2_RELAXED_MADD:
  case F64X2_RELAXED_NMADD:
    return relaxedMadd<double>(A, B, C, Inst.Opcode == F64X2_RELAXED_NMADD);
  case I16X8_RELAXED_DOT_I8X16_I7X16_S:
    return relaxedDot(A, B);
  case I32X4_RELAXED_DOT_I8X16_I7X16_ADD_S: {
    Vector Pairs = relaxedDot(A, B);
    return lanes<uint32_t>([&](unsigned I) {
      return C.get<uint32_t>(I) + Pairs.get<int16_t>(2 * I) +
             Pairs.get<int16_t>(2 * I + 1);
    });
  }
  case V128_CONST:
    std::memcpy(A.Data, Inst.Bytes, 16);
    return A;
  case I8X16_SHUFFLE:
    return lanes<uint8_t>([&](unsigned I) {
      unsigned J = Inst.Bytes[I];
      return (J < 16 ? A : B).Data[J % 16];
    });
  case I8X16_RELAXED_SWIZZLE:
  case I8X16_SWIZZLE:
    return lanes<uint8_t>(
        [&](unsigned I) { return B.Data[I] < 16 ? A.Data[B.Data[I]] : 0; });
  case V128_NOT:
    return lanes<uint64_t>([&](unsigned I) { return ~A.get<uint64_t>(I); });
  case V128_AND:
    return binary<uint64_t>(A, B, std::bit_and<>{});
  case V128_OR:
    return binary<uint64_t>(A, B, std::bit_or<>{});
  case V128_XOR:
    return binary<uint64_t>(A, B, std::bit_xor<>{});
  case V128_ANDNOT:
    return binary<uint64_t>(A, B, [](auto X, auto Y) { return X & ~Y; });
  case I8X16_RELAXED_LANESELECT:
  case I16X8_RELAXED_LANESELECT:
  case I32X4_RELAXED_LANESELECT:
  case I64X2_RELAXED_LANESELECT:
  case V128_BITSELECT:
    return lanes<uint8_t>([&](unsigned I) {
      return (A.Data[I] & C.Data[I]) | (B.Data[I] & ~C.Data[I]);
    });
  case V128_ANY_TRUE:
    return Vector::scalar(uint32_t(A.get<uint64_t>() || A.get<uint64_t>(1)));
  case I32X4_DOT_I16X8_S:
    return lanes<uint32_t>([&](unsigned I) {
      auto Product = [&](unsigned J) {
        return uint32_t(A.get<int16_t>(J) * B.get<int16_t>(J));
      };
      return Product(2 * I) + Product(2 * I + 1);
    });
  case I16X8_RELAXED_Q15MULR_S:
  case I16X8_Q15MULR_SAT_S:
    return binary<int16_t>(A, B, [](int X, int Y) {
      return saturate<int16_t>((X * Y + 0x4000) >> 15);
    });
  case I8X16_SPLAT:
    return lanes<uint8_t>([&](unsigned) { return A.get<uint8_t>(); });
  case I16X8_SPLAT:
    return lanes<uint16_t>([&](unsigned) { return A.get<uint16_t>(); });
  case I32X4_SPLAT:
    return lanes<uint32_t>([&](unsigned) { return A.get<uint32_t>(); });
  case I64X2_SPLAT:
    return lanes<uint64_t>([&](unsigned) { return A.get<uint64_t>(); });
  case F32X4_SPLAT:
    return lanes<uint32_t>([&](unsigned) { return A.get<uint32_t>(); });
  case F64X2_SPLAT:
    return lanes<uint64_t>([&](unsigned) { return A.get<uint64_t>(); });
  case I8X16_EXTRACT_LANE_S:
    return Vector::scalar(static_cast<uint32_t>(A.get<int8_t>(Inst.Lane)));
  case I8X16_EXTRACT_LANE_U:
    return Vector::scalar(static_cast<uint32_t>(A.get<uint8_t>(Inst.Lane)));
  case I8X16_REPLACE_LANE:
    A.set(Inst.Lane, B.get<uint8_t>());
    return A;
  case I16X8_EXTRACT_LANE_S:
    return Vector::scalar(static_cast<uint32_t>(A.get<int16_t>(Inst.Lane)));
  case I16X8_EXTRACT_LANE_U:
    return Vector::scalar(static_cast<uint32_t>(A.get<uint16_t>(Inst.Lane)));
  case I16X8_REPLACE_LANE:
    A.set(Inst.Lane, B.get<uint16_t>());
    return A;
  case I32X4_EXTRACT_LANE:
    return Vector::scalar(static_cast<uint32_t>(A.get<uint32_t>(Inst.Lane)));
  case I32X4_REPLACE_LANE:
    A.set(Inst.Lane, B.get<uint32_t>());
    return A;
  case I64X2_EXTRACT_LANE:
    return Vector::scalar(static_cast<uint64_t>(A.get<uint64_t>(Inst.Lane)));
  case I64X2_REPLACE_LANE:
    A.set(Inst.Lane, B.get<uint64_t>());
    return A;
  case F32X4_EXTRACT_LANE:
    return Vector::scalar(static_cast<uint32_t>(A.get<uint32_t>(Inst.Lane)));
  case F32X4_REPLACE_LANE:
    A.set(Inst.Lane, B.get<uint32_t>());
    return A;
  case F64X2_EXTRACT_LANE:
    return Vector::scalar(static_cast<uint64_t>(A.get<uint64_t>(Inst.Lane)));
  case F64X2_REPLACE_LANE:
    A.set(Inst.Lane, B.get<uint64_t>());
    return A;
  case I8X16_EQ:
    return compare<uint8_t>(A, B, std::equal_to<>{});
  case I8X16_NE:
    return compare<uint8_t>(A, B, std::not_equal_to<>{});
  case I8X16_LT_S:
    return compare<int8_t>(A, B, std::less<>{});
  case I8X16_LT_U:
    return compare<uint8_t>(A, B, std::less<>{});
  case I8X16_GT_S:
    return compare<int8_t>(A, B, std::greater<>{});
  case I8X16_GT_U:
    return compare<uint8_t>(A, B, std::greater<>{});
  case I8X16_LE_S:
    return compare<int8_t>(A, B, std::less_equal<>{});
  case I8X16_LE_U:
    return compare<uint8_t>(A, B, std::less_equal<>{});
  case I8X16_GE_S:
    return compare<int8_t>(A, B, std::greater_equal<>{});
  case I8X16_GE_U:
    return compare<uint8_t>(A, B, std::greater_equal<>{});
  case I16X8_EQ:
    return compare<uint16_t>(A, B, std::equal_to<>{});
  case I16X8_NE:
    return compare<uint16_t>(A, B, std::not_equal_to<>{});
  case I16X8_LT_S:
    return compare<int16_t>(A, B, std::less<>{});
  case I16X8_LT_U:
    return compare<uint16_t>(A, B, std::less<>{});
  case I16X8_GT_S:
    return compare<int16_t>(A, B, std::greater<>{});
  case I16X8_GT_U:
    return compare<uint16_t>(A, B, std::greater<>{});
  case I16X8_LE_S:
    return compare<int16_t>(A, B, std::less_equal<>{});
  case I16X8_LE_U:
    return compare<uint16_t>(A, B, std::less_equal<>{});
  case I16X8_GE_S:
    return compare<int16_t>(A, B, std::greater_equal<>{});
  case I16X8_GE_U:
    return compare<uint16_t>(A, B, std::greater_equal<>{});
  case I32X4_EQ:
    return compare<uint32_t>(A, B, std::equal_to<>{});
  case I32X4_NE:
    return compare<uint32_t>(A, B, std::not_equal_to<>{});
  case I32X4_LT_S:
    return compare<int32_t>(A, B, std::less<>{});
  case I32X4_LT_U:
    return compare<uint32_t>(A, B, std::less<>{});
  case I32X4_GT_S:
    return compare<int32_t>(A, B, std::greater<>{});
  case I32X4_GT_U:
    return compare<uint32_t>(A, B, std::greater<>{});
  case I32X4_LE_S:
    return compare<int32_t>(A, B, std::less_equal<>{});
  case I32X4_LE_U:
    return compare<uint32_t>(A, B, std::less_equal<>{});
  case I32X4_GE_S:
    return compare<int32_t>(A, B, std::greater_equal<>{});
  case I32X4_GE_U:
    return compare<uint32_t>(A, B, std::greater_equal<>{});
  case F32X4_EQ:
    return compare<float>(A, B, std::equal_to<>{});
  case F32X4_NE:
    return compare<float>(A, B, std::not_equal_to<>{});
  case F32X4_LT:
    return compare<float>(A, B, std::less<>{});
  case F32X4_GT:
    return compare<float>(A, B, std::greater<>{});
  case F32X4_LE:
    return compare<float>(A, B, std::less_equal<>{});
  case F32X4_GE:
    return compare<float>(A, B, std::greater_equal<>{});
  case F64X2_EQ:
    return compare<double>(A, B, std::equal_to<>{});
  case F64X2_NE:
    return compare<double>(A, B, std::not_equal_to<>{});
  case F64X2_LT:
    return compare<double>(A, B, std::less<>{});
  case F64X2_GT:
    return compare<double>(A, B, std::greater<>{});
  case F64X2_LE:
    return compare<double>(A, B, std::less_equal<>{});
  case F64X2_GE:
    return compare<double>(A, B, std::greater_equal<>{});
  case F32X4_DEMOTE_F64X2_ZERO:
    return lanes<float>([&](unsigned I) {
      return I < 2 ? canonical(static_cast<float>(A.get<double>(I))) : 0.0f;
    });
  case F64X2_PROMOTE_LOW_F32X4:
    return lanes<double>([&](unsigned I) {
      return canonical(static_cast<double>(A.get<float>(I)));
    });
  case I8X16_ABS:
    return lanes<uint8_t>([&](unsigned I) {
      return A.get<int8_t>(I) < 0 ? 0u - A.get<uint8_t>(I) : A.get<uint8_t>(I);
    });
  case I8X16_NEG:
    return lanes<uint8_t>([&](unsigned I) { return 0u - A.get<uint8_t>(I); });
  case I8X16_POPCNT:
    return lanes<uint8_t>(
        [&](unsigned I) { return __builtin_popcount(A.get<uint8_t>(I)); });
  case I8X16_ALL_TRUE:
    return allTrue<uint8_t>(A);
  case I8X16_BITMASK:
    return bitmask<int8_t>(A);
  case I8X16_NARROW_I16X8_S:
    return narrow<int8_t>(A, B);
  case I8X16_NARROW_I16X8_U:
    return narrow<uint8_t>(A, B);
  case F32X4_CEIL:
    return lanes<float>(
        [&](unsigned I) { return canonical(std::ceil(A.get<float>(I))); });
  case F32X4_FLOOR:
    return lanes<float>(
        [&](unsigned I) { return canonical(std::floor(A.get<float>(I))); });
  case F32X4_TRUNC:
    return lanes<float>(
        [&](unsigned I) { return canonical(std::trunc(A.get<float>(I))); });
  case F32X4_NEAREST:
    return lanes<float>(
        [&](unsigned I) { return canonical(nearest(A.get<float>(I))); });
  case I8X16_SHL:
    return lanes<uint8_t>([&](unsigned I) {
      return A.get<uint8_t>(I) << (B.get<uint32_t>() % 8);
    });
  case I8X16_SHR_S:
    return lanes<int8_t>([&](unsigned I) {
      return A.get<int8_t>(I) >> (B.get<uint32_t>() % 8);
    });
  case I8X16_SHR_U:
    return lanes<uint8_t>([&](unsigned I) {
      return A.get<uint8_t>(I) >> (B.get<uint32_t>() % 8);
    });
  case I8X16_ADD:
    return binary<uint8_t>(A, B, [](auto X, auto Y) { return X + Y; });
  case I8X16_ADD_SAT_S:
    return binary<int8_t>(
        A, B, [](auto X, auto Y) { return saturate<int8_t>(X + Y); });
  case I8X16_ADD_SAT_U:
    return binary<uint8_t>(
        A, B, [](auto X, auto Y) { return saturate<uint8_t>(X + Y); });
  case I8X16_SUB:
    return binary<uint8_t>(A, B, [](auto X, auto Y) { return X - Y; });
  case I8X16_SUB_SAT_S:
    return binary<int8_t>(
        A, B, [](auto X, auto Y) { return saturate<int8_t>(X - Y); });
  case I8X16_SUB_SAT_U:
    return binary<uint8_t>(
        A, B, [](auto X, auto Y) { return saturate<uint8_t>(X - Y); });
  case F64X2_CEIL:
    return lanes<double>(
        [&](unsigned I) { return canonical(std::ceil(A.get<double>(I))); });
  case F64X2_FLOOR:
    return lanes<double>(
        [&](unsigned I) { return canonical(std::floor(A.get<double>(I))); });
  case I8X16_MIN_S:
    return binary<int8_t>(A, B, [](auto X, auto Y) { return std::min(X, Y); });
  case I8X16_MIN_U:
    return binary<uint8_t>(A, B, [](auto X, auto Y) { return std::min(X, Y); });
  case I8X16_MAX_S:
    return binary<int8_t>(A, B, [](auto X, auto Y) { return std::max(X, Y); });
  case I8X16_MAX_U:
    return binary<uint8_t>(A, B, [](auto X, auto Y) { return std::max(X, Y); });
  case F64X2_TRUNC:
    return lanes<double>(
        [&](unsigned I) { return canonical(std::trunc(A.get<double>(I))); });
  case I8X16_AVGR_U:
    return binary<uint8_t>(A, B,
                           [](auto X, auto Y) { return (X + Y + 1) / 2; });
  case I16X8_EXTADD_PAIRWISE_I8X16_S:
    return lanes<int16_t>([&](unsigned I) {
      return int16_t(A.get<int8_t>(2 * I)) + A.get<int8_t>(2 * I + 1);
    });
  case I16X8_EXTADD_PAIRWISE_I8X16_U:
    return lanes<uint16_t>([&](unsigned I) {
      return uint16_t(A.get<uint8_t>(2 * I)) + A.get<uint8_t>(2 * I + 1);
    });
  case I32X4_EXTADD_PAIRWISE_I16X8_S:
    return lanes<int32_t>([&](unsigned I) {
      return int32_t(A.get<int16_t>(2 * I)) + A.get<int16_t>(2 * I + 1);
    });
  case I32X4_EXTADD_PAIRWISE_I16X8_U:
    return lanes<uint32_t>([&](unsigned I) {
      return uint32_t(A.get<uint16_t>(2 * I)) + A.get<uint16_t>(2 * I + 1);
    });
  case I16X8_ABS:
    return lanes<uint16_t>([&](unsigned I) {
      return A.get<int16_t>(I) < 0 ? 0u - A.get<uint16_t>(I)
                                   : A.get<uint16_t>(I);
    });
  case I16X8_NEG:
    return lanes<uint16_t>([&](unsigned I) { return 0u - A.get<uint16_t>(I); });
  case I16X8_ALL_TRUE:
    return allTrue<uint16_t>(A);
  case I16X8_BITMASK:
    return bitmask<int16_t>(A);
  case I16X8_NARROW_I32X4_S:
    return narrow<int16_t>(A, B);
  case I16X8_NARROW_I32X4_U:
    return narrow<uint16_t>(A, B);
  case I16X8_EXTEND_LOW_I8X16_S:
    return lanes<int16_t>([&](unsigned I) { return A.get<int8_t>(I); });
  case I16X8_EXTEND_HIGH_I8X16_S:
    return lanes<int16_t>([&](unsigned I) { return A.get<int8_t>(I + 8); });
  case I16X8_EXTEND_LOW_I8X16_U:
    return lanes<uint16_t>([&](unsigned I) { return A.get<uint8_t>(I); });
  case I16X8_EXTEND_HIGH_I8X16_U:
    return lanes<uint16_t>([&](unsigned I) { return A.get<uint8_t>(I + 8); });
  case I16X8_SHL:
    return lanes<uint16_t>([&](unsigned I) {
      return A.get<uint16_t>(I) << (B.get<uint32_t>() % 16);
    });
  case I16X8_SHR_S:
    return lanes<int16_t>([&](unsigned I) {
      return A.get<int16_t>(I) >> (B.get<uint32_t>() % 16);
    });
  case I16X8_SHR_U:
    return lanes<uint16_t>([&](unsigned I) {
      return A.get<uint16_t>(I) >> (B.get<uint32_t>() % 16);
    });
  case I16X8_ADD:
    return binary<uint16_t>(A, B, [](auto X, auto Y) { return X + Y; });
  case I16X8_ADD_SAT_S:
    return binary<int16_t>(
        A, B, [](auto X, auto Y) { return saturate<int16_t>(X + Y); });
  case I16X8_ADD_SAT_U:
    return binary<uint16_t>(
        A, B, [](auto X, auto Y) { return saturate<uint16_t>(X + Y); });
  case I16X8_SUB:
    return binary<uint16_t>(A, B, [](auto X, auto Y) { return X - Y; });
  case I16X8_SUB_SAT_S:
    return binary<int16_t>(
        A, B, [](auto X, auto Y) { return saturate<int16_t>(X - Y); });
  case I16X8_SUB_SAT_U:
    return binary<uint16_t>(
        A, B, [](auto X, auto Y) { return saturate<uint16_t>(X - Y); });
  case F64X2_NEAREST:
    return lanes<double>(
        [&](unsigned I) { return canonical(nearest(A.get<double>(I))); });
  case I16X8_MUL:
    return binary<uint16_t>(A, B,
                            [](auto X, auto Y) { return uint64_t(X) * Y; });
  case I16X8_MIN_S:
    return binary<int16_t>(A, B, [](auto X, auto Y) { return std::min(X, Y); });
  case I16X8_MIN_U:
    return binary<uint16_t>(A, B,
                            [](auto X, auto Y) { return std::min(X, Y); });
  case I16X8_MAX_S:
    return binary<int16_t>(A, B, [](auto X, auto Y) { return std::max(X, Y); });
  case I16X8_MAX_U:
    return binary<uint16_t>(A, B,
                            [](auto X, auto Y) { return std::max(X, Y); });
  case I16X8_AVGR_U:
    return binary<uint16_t>(A, B,
                            [](auto X, auto Y) { return (X + Y + 1) / 2; });
  case I16X8_EXTMUL_LOW_I8X16_S:
    return lanes<int16_t>([&](unsigned I) {
      return int16_t(A.get<int8_t>(I)) * B.get<int8_t>(I);
    });
  case I16X8_EXTMUL_HIGH_I8X16_S:
    return lanes<int16_t>([&](unsigned I) {
      return int16_t(A.get<int8_t>(I + 8)) * B.get<int8_t>(I + 8);
    });
  case I16X8_EXTMUL_LOW_I8X16_U:
    return lanes<uint16_t>([&](unsigned I) {
      return uint16_t(A.get<uint8_t>(I)) * B.get<uint8_t>(I);
    });
  case I16X8_EXTMUL_HIGH_I8X16_U:
    return lanes<uint16_t>([&](unsigned I) {
      return uint16_t(A.get<uint8_t>(I + 8)) * B.get<uint8_t>(I + 8);
    });
  case I32X4_ABS:
    return lanes<uint32_t>([&](unsigned I) {
      return A.get<int32_t>(I) < 0 ? 0u - A.get<uint32_t>(I)
                                   : A.get<uint32_t>(I);
    });
  case I32X4_NEG:
    return lanes<uint32_t>([&](unsigned I) { return 0u - A.get<uint32_t>(I); });
  case I32X4_ALL_TRUE:
    return allTrue<uint32_t>(A);
  case I32X4_BITMASK:
    return bitmask<int32_t>(A);
  case I32X4_EXTEND_LOW_I16X8_S:
    return lanes<int32_t>([&](unsigned I) { return A.get<int16_t>(I); });
  case I32X4_EXTEND_HIGH_I16X8_S:
    return lanes<int32_t>([&](unsigned I) { return A.get<int16_t>(I + 4); });
  case I32X4_EXTEND_LOW_I16X8_U:
    return lanes<uint32_t>([&](unsigned I) { return A.get<uint16_t>(I); });
  case I32X4_EXTEND_HIGH_I16X8_U:
    return lanes<uint32_t>([&](unsigned I) { return A.get<uint16_t>(I + 4); });
  case I32X4_SHL:
    return lanes<uint32_t>([&](unsigned I) {
      return A.get<uint32_t>(I) << (B.get<uint32_t>() % 32);
    });
  case I32X4_SHR_S:
    return lanes<int32_t>([&](unsigned I) {
      return A.get<int32_t>(I) >> (B.get<uint32_t>() % 32);
    });
  case I32X4_SHR_U:
    return lanes<uint32_t>([&](unsigned I) {
      return A.get<uint32_t>(I) >> (B.get<uint32_t>() % 32);
    });
  case I32X4_ADD:
    return binary<uint32_t>(A, B, [](auto X, auto Y) { return X + Y; });
  case I32X4_SUB:
    return binary<uint32_t>(A, B, [](auto X, auto Y) { return X - Y; });
  case I32X4_MUL:
    return binary<uint32_t>(A, B,
                            [](auto X, auto Y) { return uint64_t(X) * Y; });
  case I32X4_MIN_S:
    return binary<int32_t>(A, B, [](auto X, auto Y) { return std::min(X, Y); });
  case I32X4_MIN_U:
    return binary<uint32_t>(A, B,
                            [](auto X, auto Y) { return std::min(X, Y); });
  case I32X4_MAX_S:
    return binary<int32_t>(A, B, [](auto X, auto Y) { return std::max(X, Y); });
  case I32X4_MAX_U:
    return binary<uint32_t>(A, B,
                            [](auto X, auto Y) { return std::max(X, Y); });
  case I32X4_EXTMUL_LOW_I16X8_S:
    return lanes<int32_t>([&](unsigned I) {
      return int32_t(A.get<int16_t>(I)) * B.get<int16_t>(I);
    });
  case I32X4_EXTMUL_HIGH_I16X8_S:
    return lanes<int32_t>([&](unsigned I) {
      return int32_t(A.get<int16_t>(I + 4)) * B.get<int16_t>(I + 4);
    });
  case I32X4_EXTMUL_LOW_I16X8_U:
    return lanes<uint32_t>([&](unsigned I) {
      return uint32_t(A.get<uint16_t>(I)) * B.get<uint16_t>(I);
    });
  case I32X4_EXTMUL_HIGH_I16X8_U:
    return lanes<uint32_t>([&](unsigned I) {
      return uint32_t(A.get<uint16_t>(I + 4)) * B.get<uint16_t>(I + 4);
    });
  case I64X2_ABS:
    return lanes<uint64_t>([&](unsigned I) {
      return A.get<int64_t>(I) < 0 ? 0u - A.get<uint64_t>(I)
                                   : A.get<uint64_t>(I);
    });
  case I64X2_NEG:
    return lanes<uint64_t>([&](unsigned I) { return 0u - A.get<uint64_t>(I); });
  case I64X2_ALL_TRUE:
    return allTrue<uint64_t>(A);
  case I64X2_BITMASK:
    return bitmask<int64_t>(A);
  case I64X2_EXTEND_LOW_I32X4_S:
    return lanes<int64_t>([&](unsigned I) { return A.get<int32_t>(I); });
  case I64X2_EXTEND_HIGH_I32X4_S:
    return lanes<int64_t>([&](unsigned I) { return A.get<int32_t>(I + 2); });
  case I64X2_EXTEND_LOW_I32X4_U:
    return lanes<uint64_t>([&](unsigned I) { return A.get<uint32_t>(I); });
  case I64X2_EXTEND_HIGH_I32X4_U:
    return lanes<uint64_t>([&](unsigned I) { return A.get<uint32_t>(I + 2); });
  case I64X2_SHL:
    return lanes<uint64_t>([&](unsigned I) {
      return A.get<uint64_t>(I) << (B.get<uint32_t>() % 64);
    });
  case I64X2_SHR_S:
    return lanes<int64_t>([&](unsigned I) {
      return A.get<int64_t>(I) >> (B.get<uint32_t>() % 64);
    });
  case I64X2_SHR_U:
    return lanes<uint64_t>([&](unsigned I) {
      return A.get<uint64_t>(I) >> (B.get<uint32_t>() % 64);
    });
  case I64X2_ADD:
    return binary<uint64_t>(A, B, [](auto X, auto Y) { return X + Y; });
  case I64X2_SUB:
    return binary<uint64_t>(A, B, [](auto X, auto Y) { return X - Y; });
  case I64X2_MUL:
    return binary<uint64_t>(A, B,
                            [](auto X, auto Y) { return uint64_t(X) * Y; });
  case I64X2_EQ:
    return compare<uint64_t>(A, B, std::equal_to<>{});
  case I64X2_NE:
    return compare<uint64_t>(A, B, std::not_equal_to<>{});
  case I64X2_LT_S:
    return compare<int64_t>(A, B, std::less<>{});
  case I64X2_GT_S:
    return compare<int64_t>(A, B, std::greater<>{});
  case I64X2_LE_S:
    return compare<int64_t>(A, B, std::less_equal<>{});
  case I64X2_GE_S:
    return compare<int64_t>(A, B, std::greater_equal<>{});
  case I64X2_EXTMUL_LOW_I32X4_S:
    return lanes<int64_t>([&](unsigned I) {
      return int64_t(A.get<int32_t>(I)) * B.get<int32_t>(I);
    });
  case I64X2_EXTMUL_HIGH_I32X4_S:
    return lanes<int64_t>([&](unsigned I) {
      return int64_t(A.get<int32_t>(I + 2)) * B.get<int32_t>(I + 2);
    });
  case I64X2_EXTMUL_LOW_I32X4_U:
    return lanes<uint64_t>([&](unsigned I) {
      return uint64_t(A.get<uint32_t>(I)) * B.get<uint32_t>(I);
    });
  case I64X2_EXTMUL_HIGH_I32X4_U:
    return lanes<uint64_t>([&](unsigned I) {
      return uint64_t(A.get<uint32_t>(I + 2)) * B.get<uint32_t>(I + 2);
    });
  case F32X4_ABS:
    return lanes<uint32_t>(
        [&](unsigned I) { return A.get<uint32_t>(I) & ~(uint32_t(1) << 31); });
  case F32X4_NEG:
    return lanes<uint32_t>(
        [&](unsigned I) { return A.get<uint32_t>(I) ^ (uint32_t(1) << 31); });
  case F32X4_SQRT:
    return lanes<float>(
        [&](unsigned I) { return canonical(std::sqrt(A.get<float>(I))); });
  case F32X4_ADD:
    return binary<float>(A, B, [](auto X, auto Y) { return canonical(X + Y); });
  case F32X4_SUB:
    return binary<float>(A, B, [](auto X, auto Y) { return canonical(X - Y); });
  case F32X4_MUL:
    return binary<float>(A, B, [](auto X, auto Y) { return canonical(X * Y); });
  case F32X4_DIV:
    return binary<float>(A, B, [](auto X, auto Y) { return canonical(X / Y); });
  case F32X4_RELAXED_MIN:
  case F32X4_MIN:
    return binary<float>(A, B, [](auto X, auto Y) { return minimum(X, Y); });
  case F32X4_RELAXED_MAX:
  case F32X4_MAX:
    return binary<float>(A, B, [](auto X, auto Y) { return maximum(X, Y); });
  case F32X4_PMIN:
    return binary<float>(A, B, [](auto X, auto Y) { return Y < X ? Y : X; });
  case F32X4_PMAX:
    return binary<float>(A, B, [](auto X, auto Y) { return X < Y ? Y : X; });
  case F64X2_ABS:
    return lanes<uint64_t>(
        [&](unsigned I) { return A.get<uint64_t>(I) & ~(uint64_t(1) << 63); });
  case F64X2_NEG:
    return lanes<uint64_t>(
        [&](unsigned I) { return A.get<uint64_t>(I) ^ (uint64_t(1) << 63); });
  case F64X2_SQRT:
    return lanes<double>(
        [&](unsigned I) { return canonical(std::sqrt(A.get<double>(I))); });
  case F64X2_ADD:
    return binary<double>(A, B,
                          [](auto X, auto Y) { return canonical(X + Y); });
  case F64X2_SUB:
    return binary<double>(A, B,
                          [](auto X, auto Y) { return canonical(X - Y); });
  case F64X2_MUL:
    return binary<double>(A, B,
                          [](auto X, auto Y) { return canonical(X * Y); });
  case F64X2_DIV:
    return binary<double>(A, B,
                          [](auto X, auto Y) { return canonical(X / Y); });
  case F64X2_RELAXED_MIN:
  case F64X2_MIN:
    return binary<double>(A, B, [](auto X, auto Y) { return minimum(X, Y); });
  case F64X2_RELAXED_MAX:
  case F64X2_MAX:
    return binary<double>(A, B, [](auto X, auto Y) { return maximum(X, Y); });
  case F64X2_PMIN:
    return binary<double>(A, B, [](auto X, auto Y) { return Y < X ? Y : X; });
  case F64X2_PMAX:
    return binary<double>(A, B, [](auto X, auto Y) { return X < Y ? Y : X; });
  case I32X4_RELAXED_TRUNC_F32X4_S:
  case I32X4_TRUNC_SAT_F32X4_S:
    return lanes<int32_t>(
        [&](unsigned I) { return saturate<int32_t>(A.get<float>(I)); });
  case I32X4_RELAXED_TRUNC_F32X4_U:
  case I32X4_TRUNC_SAT_F32X4_U:
    return lanes<uint32_t>(
        [&](unsigned I) { return saturate<uint32_t>(A.get<float>(I)); });
  case F32X4_CONVERT_I32X4_S:
    return lanes<float>(
        [&](unsigned I) { return static_cast<float>(A.get<int32_t>(I)); });
  case F32X4_CONVERT_I32X4_U:
    return lanes<float>(
        [&](unsigned I) { return static_cast<float>(A.get<uint32_t>(I)); });
  case I32X4_RELAXED_TRUNC_F64X2_S_ZERO:
  case I32X4_TRUNC_SAT_F64X2_S_ZERO:
    return lanes<int32_t>([&](unsigned I) {
      return I < 2 ? saturate<int32_t>(A.get<double>(I)) : 0;
    });
  case I32X4_RELAXED_TRUNC_F64X2_U_ZERO:
  case I32X4_TRUNC_SAT_F64X2_U_ZERO:
    return lanes<uint32_t>([&](unsigned I) {
      return I < 2 ? saturate<uint32_t>(A.get<double>(I)) : 0;
    });
  case F64X2_CONVERT_LOW_I32X4_S:
    return lanes<double>(
        [&](unsigned I) { return static_cast<double>(A.get<int32_t>(I)); });
  case F64X2_CONVERT_LOW_I32X4_U:
    return lanes<double>(
        [&](unsigned I) { return static_cast<double>(A.get<uint32_t>(I)); });
  default:
    throw getError(ErrorCode::UnsupportedOpcode);
  }
}
} // namespace

void execute(const Instruction &Inst, uint32_t *&Stack, uint8_t *Memory,
             uint64_t Size) {
  Vector Args[3];
  for (int I = 2; I >= 0; --I) {
    auto Cells = getWASMTypeCellNum(Inst.Args[I]);
    Stack -= Cells;
    std::memcpy(Args[I].Data, Stack, Cells * 4);
  }
  Vector Result = Inst.Width ? memoryOp(Inst, Args[0], Args[1], Memory, Size)
                             : evaluate(Inst, Args[0], Args[1], Args[2]);
  auto Cells = getWASMTypeCellNum(Inst.Result);
  std::memcpy(Stack, Result.Data, Cells * 4);
  Stack += Cells;
}
} // namespace zen::action::simd
