// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "common/errors.h"
#include "runtime/isolation.h"
#include "runtime/module.h"
#include "runtime/runtime.h"
#include "zetaengine.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <memory>
#include <string>
#include <utility>
#include <vector>

using zen::common::ErrorCode;
using zen::common::RunMode;
using zen::common::TypedValue;
using zen::common::UntypedValue;
using zen::common::WASMType;
using zen::runtime::Instance;
using zen::runtime::Isolation;
using zen::runtime::LazyPrivateTierPolicy;
using zen::runtime::Module;
using zen::runtime::Runtime;
using zen::runtime::RuntimeConfig;

namespace {

// Deterministic SplitMix64 PRNG for reproducible Optimuzz-style generation.
struct SplitMix64 {
  uint64_t State;
  explicit SplitMix64(uint64_t Seed) : State(Seed) {}

  uint64_t next() {
    uint64_t Z = (State += 0x9e3779b97f4a7c15ULL);
    Z = (Z ^ (Z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    Z = (Z ^ (Z >> 27)) * 0x94d049bb133111ebULL;
    return Z ^ (Z >> 31);
  }

  uint32_t u32(uint32_t Bound) { return static_cast<uint32_t>(next() % Bound); }
  int32_t s32Range(int32_t Lo, int32_t Hi) {
    const uint64_t Span = static_cast<uint64_t>(int64_t(Hi) - int64_t(Lo) + 1);
    return static_cast<int32_t>(int64_t(Lo) +
                                static_cast<int64_t>(next() % Span));
  }
  bool coin() { return (next() & 1ULL) != 0; }
};

namespace wasm_gen {

constexpr uint8_t kI32 = 0x7f;
constexpr uint8_t kI64 = 0x7e;
constexpr uint8_t kF32 = 0x7d;
constexpr uint8_t kF64 = 0x7c;
constexpr uint8_t kVoid = 0x40;

constexpr uint8_t kOpUnreachable = 0x00;
constexpr uint8_t kOpBlock = 0x02;
constexpr uint8_t kOpLoop = 0x03;
constexpr uint8_t kOpIf = 0x04;
constexpr uint8_t kOpElse = 0x05;
constexpr uint8_t kOpEnd = 0x0b;
constexpr uint8_t kOpBr = 0x0c;
constexpr uint8_t kOpBrIf = 0x0d;
constexpr uint8_t kOpBrTable = 0x0e;
constexpr uint8_t kOpReturn = 0x0f;
constexpr uint8_t kOpCall = 0x10;
constexpr uint8_t kOpCallIndirect = 0x11;
constexpr uint8_t kOpDrop = 0x1a;
constexpr uint8_t kOpSelect = 0x1b;
constexpr uint8_t kOpLocalGet = 0x20;
constexpr uint8_t kOpLocalSet = 0x21;
constexpr uint8_t kOpLocalTee = 0x22;
constexpr uint8_t kOpGlobalGet = 0x23;
constexpr uint8_t kOpGlobalSet = 0x24;

constexpr uint8_t kOpI32Load = 0x28;
constexpr uint8_t kOpI64Load = 0x29;
constexpr uint8_t kOpF32Load = 0x2a;
constexpr uint8_t kOpF64Load = 0x2b;
constexpr uint8_t kOpI32Load8S = 0x2c;
constexpr uint8_t kOpI32Load8U = 0x2d;
constexpr uint8_t kOpI32Load16S = 0x2e;
constexpr uint8_t kOpI32Load16U = 0x2f;
constexpr uint8_t kOpI64Load8S = 0x30;
constexpr uint8_t kOpI64Load8U = 0x31;
constexpr uint8_t kOpI64Load16S = 0x32;
constexpr uint8_t kOpI64Load16U = 0x33;
constexpr uint8_t kOpI64Load32S = 0x34;
constexpr uint8_t kOpI64Load32U = 0x35;
constexpr uint8_t kOpI32Store = 0x36;
constexpr uint8_t kOpI64Store = 0x37;
constexpr uint8_t kOpF32Store = 0x38;
constexpr uint8_t kOpF64Store = 0x39;
constexpr uint8_t kOpI32Store8 = 0x3a;
constexpr uint8_t kOpI32Store16 = 0x3b;
constexpr uint8_t kOpI64Store8 = 0x3c;
constexpr uint8_t kOpI64Store16 = 0x3d;
constexpr uint8_t kOpI64Store32 = 0x3e;
constexpr uint8_t kOpMemorySize = 0x3f;
constexpr uint8_t kOpMemoryGrow = 0x40;

constexpr uint8_t kOpI32Const = 0x41;
constexpr uint8_t kOpI64Const = 0x42;
constexpr uint8_t kOpF32Const = 0x43;
constexpr uint8_t kOpF64Const = 0x44;

constexpr uint8_t kOpI32Eqz = 0x45;
constexpr uint8_t kOpI32Eq = 0x46;
constexpr uint8_t kOpI32Ne = 0x47;
constexpr uint8_t kOpI32LtS = 0x48;
constexpr uint8_t kOpI32LtU = 0x49;
constexpr uint8_t kOpI32GtS = 0x4a;
constexpr uint8_t kOpI32GtU = 0x4b;
constexpr uint8_t kOpI32LeS = 0x4c;
constexpr uint8_t kOpI32LeU = 0x4d;
constexpr uint8_t kOpI32GeS = 0x4e;
constexpr uint8_t kOpI32GeU = 0x4f;
constexpr uint8_t kOpF32Ne = 0x5c;
constexpr uint8_t kOpF64Ne = 0x62;

constexpr uint8_t kOpI32Clz = 0x67;
constexpr uint8_t kOpI32Ctz = 0x68;
constexpr uint8_t kOpI32Popcnt = 0x69;
constexpr uint8_t kOpI32Add = 0x6a;
constexpr uint8_t kOpI32Sub = 0x6b;
constexpr uint8_t kOpI32Mul = 0x6c;
constexpr uint8_t kOpI32DivS = 0x6d;
constexpr uint8_t kOpI32DivU = 0x6e;
constexpr uint8_t kOpI32RemS = 0x6f;
constexpr uint8_t kOpI32RemU = 0x70;
constexpr uint8_t kOpI32And = 0x71;
constexpr uint8_t kOpI32Or = 0x72;
constexpr uint8_t kOpI32Xor = 0x73;
constexpr uint8_t kOpI32Shl = 0x74;
constexpr uint8_t kOpI32ShrS = 0x75;
constexpr uint8_t kOpI32ShrU = 0x76;
constexpr uint8_t kOpI32Rotl = 0x77;
constexpr uint8_t kOpI32Rotr = 0x78;

constexpr uint8_t kOpI64Clz = 0x79;
constexpr uint8_t kOpI64Ctz = 0x7a;
constexpr uint8_t kOpI64Add = 0x7c;
constexpr uint8_t kOpI64Sub = 0x7d;
constexpr uint8_t kOpI64Mul = 0x7e;
constexpr uint8_t kOpI64And = 0x83;
constexpr uint8_t kOpI64Or = 0x84;
constexpr uint8_t kOpI64Xor = 0x85;
constexpr uint8_t kOpI64Shl = 0x86;
constexpr uint8_t kOpI64ShrU = 0x88;
constexpr uint8_t kOpI64Rotr = 0x8a;

constexpr uint8_t kOpF32Abs = 0x8b;
constexpr uint8_t kOpF32Neg = 0x8c;
constexpr uint8_t kOpF32Min = 0x96;
constexpr uint8_t kOpF32Max = 0x97;
constexpr uint8_t kOpF32Copysign = 0x98;
constexpr uint8_t kOpF64Abs = 0x99;
constexpr uint8_t kOpF64Neg = 0x9a;
constexpr uint8_t kOpF64Add = 0xa0;
constexpr uint8_t kOpF64Mul = 0xa2;
constexpr uint8_t kOpF64Min = 0xa4;
constexpr uint8_t kOpF64Max = 0xa5;
constexpr uint8_t kOpF64Copysign = 0xa6;

constexpr uint8_t kOpI32WrapI64 = 0xa7;
constexpr uint8_t kOpI32TruncF32S = 0xa8;
constexpr uint8_t kOpI32TruncF32U = 0xa9;
constexpr uint8_t kOpI32TruncF64S = 0xaa;
constexpr uint8_t kOpI32TruncF64U = 0xab;
constexpr uint8_t kOpI64ExtendI32S = 0xac;
constexpr uint8_t kOpI64ExtendI32U = 0xad;
constexpr uint8_t kOpI64TruncF32S = 0xae;
constexpr uint8_t kOpI64TruncF32U = 0xaf;
constexpr uint8_t kOpI64TruncF64S = 0xb0;
constexpr uint8_t kOpI64TruncF64U = 0xb1;
constexpr uint8_t kOpF64ConvertI32S = 0xb7;
constexpr uint8_t kOpI32ReinterpretF32 = 0xbc;
constexpr uint8_t kOpI64ReinterpretF64 = 0xbd;
constexpr uint8_t kOpF32ReinterpretI32 = 0xbe;
constexpr uint8_t kOpF64ReinterpretI64 = 0xbf;

using Bytes = std::vector<uint8_t>;

void writeU32(Bytes &Out, uint32_t V) {
  do {
    uint8_t B = static_cast<uint8_t>(V & 0x7fu);
    V >>= 7;
    if (V != 0) {
      B |= 0x80u;
    }
    Out.push_back(B);
  } while (V != 0);
}

void writeS32(Bytes &Out, int32_t V) {
  bool More = true;
  while (More) {
    uint8_t B = static_cast<uint8_t>(V & 0x7f);
    V >>= 7;
    if ((V == 0 && (B & 0x40) == 0) || (V == -1 && (B & 0x40) != 0)) {
      More = false;
    } else {
      B |= 0x80u;
    }
    Out.push_back(B);
  }
}

void writeS64(Bytes &Out, int64_t V) {
  bool More = true;
  while (More) {
    uint8_t B = static_cast<uint8_t>(V & 0x7f);
    V >>= 7;
    if ((V == 0 && (B & 0x40) == 0) || (V == -1 && (B & 0x40) != 0)) {
      More = false;
    } else {
      B |= 0x80u;
    }
    Out.push_back(B);
  }
}

void writeStr(Bytes &Out, const std::string &S) {
  writeU32(Out, static_cast<uint32_t>(S.size()));
  Out.insert(Out.end(), S.begin(), S.end());
}

void emitI32Const(Bytes &B, int32_t V) {
  B.push_back(kOpI32Const);
  writeS32(B, V);
}

void emitI64Const(Bytes &B, int64_t V) {
  B.push_back(kOpI64Const);
  writeS64(B, V);
}

void emitF32Bits(Bytes &B, uint32_t Bits) {
  B.push_back(kOpF32Const);
  for (int I = 0; I < 4; ++I) {
    B.push_back(static_cast<uint8_t>((Bits >> (8 * I)) & 0xffu));
  }
}

void emitF64Bits(Bytes &B, uint64_t Bits) {
  B.push_back(kOpF64Const);
  for (int I = 0; I < 8; ++I) {
    B.push_back(static_cast<uint8_t>((Bits >> (8 * I)) & 0xffu));
  }
}

void emitGas(Bytes &B, uint64_t Cost) {
  emitI64Const(B, static_cast<int64_t>(Cost));
  B.push_back(kOpCall);
  writeU32(B, 0); // Func 0 is __instrumented_use_gas
}

void emitLocalGet(Bytes &B, uint32_t Idx) {
  B.push_back(kOpLocalGet);
  writeU32(B, Idx);
}

void emitLocalSet(Bytes &B, uint32_t Idx) {
  B.push_back(kOpLocalSet);
  writeU32(B, Idx);
}

void emitLocalTee(Bytes &B, uint32_t Idx) {
  B.push_back(kOpLocalTee);
  writeU32(B, Idx);
}

void emitMemOp(Bytes &B, uint8_t Op, uint32_t Align, uint32_t Offset) {
  B.push_back(Op);
  writeU32(B, Align);
  writeU32(B, Offset);
}

struct FuncDef {
  std::string Name;
  std::vector<uint8_t> Params;
  std::vector<uint8_t> Results;
  std::vector<std::pair<uint32_t, uint8_t>> Locals;
  Bytes Body;
};

struct ModuleBuilder {
  uint32_t InitMemPages = 1;
  uint32_t MaxMemPages = 2;
  bool HasTable = false;
  uint32_t TableInitSize = 0;
  uint32_t TableMaxSize = 0;
  std::vector<std::pair<uint32_t, std::vector<uint32_t>>> Elements;
  std::vector<FuncDef> Funcs;

  ModuleBuilder() {
    FuncDef GasFn;
    GasFn.Name = "__instrumented_use_gas";
    GasFn.Params = {kI64};
    Funcs.push_back(std::move(GasFn));
  }

  uint32_t addFunc(FuncDef Fn) {
    uint32_t Idx = static_cast<uint32_t>(Funcs.size());
    Funcs.push_back(std::move(Fn));
    return Idx;
  }

  Bytes finish() const {
    Bytes Out = {0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};

    auto appendSection = [&](uint8_t SecId, const Bytes &Payload) {
      Out.push_back(SecId);
      writeU32(Out, static_cast<uint32_t>(Payload.size()));
      Out.insert(Out.end(), Payload.begin(), Payload.end());
    };

    // Section 1: Type
    {
      Bytes Sec;
      writeU32(Sec, static_cast<uint32_t>(Funcs.size()));
      for (const auto &Fn : Funcs) {
        Sec.push_back(0x60);
        writeU32(Sec, static_cast<uint32_t>(Fn.Params.size()));
        Sec.insert(Sec.end(), Fn.Params.begin(), Fn.Params.end());
        writeU32(Sec, static_cast<uint32_t>(Fn.Results.size()));
        Sec.insert(Sec.end(), Fn.Results.begin(), Fn.Results.end());
      }
      appendSection(1, Sec);
    }

    // Section 3: Function
    {
      Bytes Sec;
      writeU32(Sec, static_cast<uint32_t>(Funcs.size()));
      for (uint32_t I = 0; I < Funcs.size(); ++I) {
        writeU32(Sec, I);
      }
      appendSection(3, Sec);
    }

    // Section 4: Table (optional, funcref = 0x70)
    if (HasTable) {
      Bytes Sec;
      writeU32(Sec, 1);
      Sec.push_back(0x70);
      Sec.push_back(0x01);
      writeU32(Sec, TableInitSize);
      writeU32(Sec, TableMaxSize);
      appendSection(4, Sec);
    }

    // Section 5: Memory
    {
      Bytes Sec;
      writeU32(Sec, 1);
      Sec.push_back(0x01);
      writeU32(Sec, InitMemPages);
      writeU32(Sec, MaxMemPages);
      appendSection(5, Sec);
    }

    // Section 6: Globals (global 0: mutable i32, global 1: mutable i64)
    {
      Bytes Sec;
      writeU32(Sec, 2);
      Sec.push_back(kI32);
      Sec.push_back(0x01);
      emitI32Const(Sec, 0);
      Sec.push_back(kOpEnd);
      Sec.push_back(kI64);
      Sec.push_back(0x01);
      emitI64Const(Sec, 0);
      Sec.push_back(kOpEnd);
      appendSection(6, Sec);
    }

    // Section 7: Export
    {
      Bytes Sec;
      uint32_t NumExports = 0;
      for (const auto &Fn : Funcs) {
        if (!Fn.Name.empty()) {
          ++NumExports;
        }
      }
      writeU32(Sec, NumExports);
      for (uint32_t I = 0; I < Funcs.size(); ++I) {
        if (Funcs[I].Name.empty()) {
          continue;
        }
        writeStr(Sec, Funcs[I].Name);
        Sec.push_back(0x00);
        writeU32(Sec, I);
      }
      appendSection(7, Sec);
    }

    // Section 9: Element (optional active segments on table 0)
    if (!Elements.empty()) {
      Bytes Sec;
      writeU32(Sec, static_cast<uint32_t>(Elements.size()));
      for (const auto &[Offset, FuncIdxs] : Elements) {
        writeU32(Sec, 0); // table index 0
        emitI32Const(Sec, static_cast<int32_t>(Offset));
        Sec.push_back(kOpEnd);
        writeU32(Sec, static_cast<uint32_t>(FuncIdxs.size()));
        for (uint32_t FIdx : FuncIdxs) {
          writeU32(Sec, FIdx);
        }
      }
      appendSection(9, Sec);
    }

    // Section 10: Code
    {
      Bytes Sec;
      writeU32(Sec, static_cast<uint32_t>(Funcs.size()));
      for (const auto &Fn : Funcs) {
        Bytes Code;
        writeU32(Code, static_cast<uint32_t>(Fn.Locals.size()));
        for (const auto &[Count, Ty] : Fn.Locals) {
          writeU32(Code, Count);
          Code.push_back(Ty);
        }
        Code.insert(Code.end(), Fn.Body.begin(), Fn.Body.end());
        Code.push_back(kOpEnd);
        writeU32(Sec, static_cast<uint32_t>(Code.size()));
        Sec.insert(Sec.end(), Code.begin(), Code.end());
      }
      appendSection(10, Sec);
    }

    return Out;
  }
};

// Emit an Optimuzz-style randomized MIRPeephole & X86MCLowering function
void emitPeepholeKernel(Bytes &B, SplitMix64 &Rng, uint32_t AIdx, uint32_t BIdx,
                        uint32_t CIdx, uint32_t DIdx, uint32_t Acc64Idx,
                        bool AllowTrap) {
  static constexpr uint8_t kI32BinOps[] = {
      kOpI32Add, kOpI32Sub,  kOpI32Mul,  kOpI32And,  kOpI32Or,  kOpI32Xor,
      kOpI32Shl, kOpI32ShrS, kOpI32ShrU, kOpI32Rotl, kOpI32Rotr};
  static constexpr uint32_t kNonZeroDivs[] = {1, 2, 3,  4,  5,   7,
                                              8, 9, 10, 16, 100, 0x80000001u};

  const uint32_t Steps = 8 + Rng.u32(8);
  for (uint32_t S = 0; S < Steps; ++S) {
    const uint32_t Kind = Rng.u32(7);
    if (Kind == 0) {
      // Algebra + commuteSelfAssignBinOp: a = rhs + a or a = (a op b) op const
      emitLocalGet(B, Rng.coin() ? BIdx : AIdx);
      emitLocalGet(B, Rng.coin() ? AIdx : CIdx);
      B.push_back(kI32BinOps[Rng.u32(sizeof(kI32BinOps))]);
      emitI32Const(B, Rng.s32Range(-4096, 4096));
      B.push_back(kI32BinOps[Rng.u32(sizeof(kI32BinOps))]);
      emitLocalSet(B, AIdx);
    } else if (Kind == 1) {
      // Magic / pow2 divrem + trapping urem(div_u(x, d), 1) preservation
      const uint32_t Div =
          kNonZeroDivs[Rng.u32(sizeof(kNonZeroDivs) / sizeof(uint32_t))];
      emitLocalGet(B, AIdx);
      if (AllowTrap && (S % 7 == 0)) {
        emitLocalGet(B, DIdx);
        B.push_back(kOpI32DivU); // May trap if DIdx == 0; urem(., 1) must
                                 // preserve trap!
        emitI32Const(B, 1);
        B.push_back(kOpI32RemU);
      } else {
        emitI32Const(B, static_cast<int32_t>(Div));
        const uint32_t OpPick = Rng.u32(4);
        if (OpPick == 0) {
          B.push_back(kOpI32DivU);
        } else if (OpPick == 1) {
          B.push_back(kOpI32RemU);
        } else if (OpPick == 2) {
          // Avoid INT32_MIN / -1 when signed
          B.push_back(kOpI32DivS);
        } else {
          B.push_back(kOpI32RemS);
        }
      }
      emitLocalGet(B, BIdx);
      B.push_back(kOpI32Xor);
      emitLocalSet(B, BIdx);
    } else if (Kind == 2) {
      // ctz / clz == 0 & != 0 + popcnt
      emitLocalGet(B, AIdx);
      const uint32_t UnaryPick = Rng.u32(3);
      B.push_back(UnaryPick == 0 ? kOpI32Ctz
                                 : (UnaryPick == 1 ? kOpI32Clz : kOpI32Popcnt));
      emitI32Const(B, 0);
      B.push_back(Rng.coin() ? kOpI32Eq : kOpI32Ne);
      emitLocalGet(B, CIdx);
      B.push_back(kOpI32Add);
      emitLocalSet(B, CIdx);
    } else if (Kind == 3) {
      // select(cond, A, B) == Key
      const int32_t VA = Rng.s32Range(-100, 100);
      const int32_t VB = Rng.s32Range(-100, 100);
      const int32_t Key = Rng.u32(3) == 0 ? VA : (Rng.u32(2) == 0 ? VB : 999);
      emitI32Const(B, VA);
      emitI32Const(B, VB);
      emitLocalGet(B, AIdx);
      emitI32Const(B, 3);
      B.push_back(kOpI32And);
      B.push_back(kOpSelect);
      emitI32Const(B, Key);
      B.push_back(Rng.coin() ? kOpI32Eq : kOpI32Ne);
      emitLocalGet(B, BIdx);
      B.push_back(kOpI32Xor);
      emitLocalSet(B, BIdx);
    } else if (Kind == 4) {
      // Reassoc add(add(x, C1), C2) + LEA64_32r scaled add base + (idx << k) +
      // disp
      const int32_t C1 = Rng.s32Range(-10000, 10000);
      const int32_t C2 = Rng.coin() ? -C1 : Rng.s32Range(-10000, 10000);
      emitLocalGet(B, AIdx);
      emitI32Const(B, C1);
      B.push_back(kOpI32Add);
      emitI32Const(B, C2);
      B.push_back(kOpI32Add);
      emitLocalGet(B, CIdx);
      emitI32Const(B, static_cast<int32_t>(1 + Rng.u32(3)));
      B.push_back(kOpI32Shl);
      B.push_back(kOpI32Add);
      emitLocalSet(B, AIdx);
    } else if (Kind == 5) {
      // Const br_if folding + absorption (x & (x | y), not(not(x)))
      emitI32Const(B, Rng.coin() ? 1 : 0);
      B.push_back(kOpIf);
      B.push_back(kVoid);
      emitLocalGet(B, AIdx);
      emitLocalGet(B, AIdx);
      emitLocalGet(B, BIdx);
      B.push_back(kOpI32Or);
      B.push_back(kOpI32And);
      emitI32Const(B, -1);
      B.push_back(kOpI32Xor);
      emitI32Const(B, -1);
      B.push_back(kOpI32Xor);
      emitLocalSet(B, AIdx);
      B.push_back(kOpEnd);
    } else {
      // i64 uext/sext/wrap + rotate + bitcount + global update
      emitLocalGet(B, Acc64Idx);
      emitLocalGet(B, AIdx);
      B.push_back(Rng.coin() ? kOpI64ExtendI32U : kOpI64ExtendI32S);
      emitI64Const(B, static_cast<int64_t>(Rng.u32(64)));
      B.push_back(kOpI64Rotr);
      B.push_back(kOpI64Clz);
      B.push_back(kOpI64Ctz);
      emitLocalGet(B, BIdx);
      B.push_back(kOpI64ExtendI32U);
      B.push_back(kOpI64Xor);
      B.push_back(kOpI64Add);
      emitLocalSet(B, Acc64Idx);
    }
  }
}

// Emit MIRLoopIdiom copy / fill / scan + X86CgLoopOpt LICM kernels
void emitLoopIdiomAndCgOptKernel(Bytes &B, SplitMix64 &Rng, uint32_t BaseIdx,
                                 uint32_t Tmp1Idx, uint32_t Tmp2Idx,
                                 uint32_t Acc64Idx, bool WithGas) {
  // 1. Fill memory region with deterministic pattern or constant (i8 / i32 /
  // f64 NaN)
  const uint32_t FillKind = Rng.u32(4);
  const uint32_t FillBase = 128 + Rng.u32(64) * 8;
  const uint32_t FillIters = 16 + Rng.u32(32);

  emitI32Const(B, 0);
  emitLocalSet(B, Tmp1Idx);
  B.push_back(kOpBlock);
  B.push_back(kVoid);
  B.push_back(kOpLoop);
  B.push_back(kVoid);
  emitLocalGet(B, Tmp1Idx);
  emitI32Const(B, static_cast<int32_t>(FillIters));
  B.push_back(kOpI32GeU);
  B.push_back(kOpBrIf);
  writeU32(B, 1);
  if (WithGas) {
    emitGas(B, 5);
  }
  if (FillKind == 0) {
    // Byte fill (i8)
    emitLocalGet(B, Tmp1Idx);
    emitI32Const(B, static_cast<int32_t>(FillBase));
    B.push_back(kOpI32Add);
    emitI32Const(B, static_cast<int32_t>(Rng.u32(255)));
    emitMemOp(B, kOpI32Store8, 0, 0);
  } else if (FillKind == 1) {
    // i32 fill
    emitLocalGet(B, Tmp1Idx);
    emitI32Const(B, 2);
    B.push_back(kOpI32Shl);
    emitI32Const(B, static_cast<int32_t>(FillBase));
    B.push_back(kOpI32Add);
    emitI32Const(B, Rng.s32Range(-100000, 100000));
    emitMemOp(B, kOpI32Store, 2, 0);
  } else if (FillKind == 2) {
    // f64 fill with NaN payload or -0.0 (bit-exact preservation!)
    emitLocalGet(B, Tmp1Idx);
    emitI32Const(B, 3);
    B.push_back(kOpI32Shl);
    emitI32Const(B, static_cast<int32_t>(FillBase));
    B.push_back(kOpI32Add);
    emitF64Bits(B, Rng.coin() ? 0x7ff8000000001234ULL : 0x8000000000000000ULL);
    emitMemOp(B, kOpF64Store, 3, 0);
  } else {
    // f32 fill with non-zero FP const (exercises hoistNonEntryFPConsts too!)
    emitLocalGet(B, Tmp1Idx);
    emitI32Const(B, 2);
    B.push_back(kOpI32Shl);
    emitI32Const(B, static_cast<int32_t>(FillBase));
    B.push_back(kOpI32Add);
    emitF32Bits(B, Rng.coin() ? 0x7fc00055u : 0x40490fdbu);
    emitMemOp(B, kOpF32Store, 2, 0);
  }
  emitLocalGet(B, Tmp1Idx);
  emitI32Const(B, 1);
  B.push_back(kOpI32Add);
  emitLocalSet(B, Tmp1Idx);
  B.push_back(kOpBr);
  writeU32(B, 0);
  B.push_back(kOpEnd);
  B.push_back(kOpEnd);

  // 2. Copy loop: randomized forward/backward + overlap/disjoint +
  // PostTest1/PreTest2
  const bool Forward = Rng.coin();
  const bool Overlap = Rng.coin();
  const bool Unrolled2 = Forward && Rng.coin();
  const uint32_t CopyIters = 20 + Rng.u32(20);
  if (Forward) {
    const uint32_t Src = 128;
    const uint32_t Dst = Overlap ? (Src + 1 + Rng.u32(7)) : (Src + 512);
    emitI32Const(B, 0);
    emitLocalSet(B, Tmp1Idx);
    emitI32Const(B, static_cast<int32_t>(CopyIters));
    B.push_back(kOpIf);
    B.push_back(kVoid);
    B.push_back(kOpLoop);
    B.push_back(kVoid);
    if (WithGas) {
      emitGas(B, 7);
    }
    if (Unrolled2) {
      for (uint32_t U = 0; U < 2; ++U) {
        emitLocalGet(B, Tmp1Idx);
        emitI32Const(B, 1);
        B.push_back(kOpI32Shl);
        emitI32Const(B, static_cast<int32_t>(Dst + U));
        B.push_back(kOpI32Add);
        emitLocalGet(B, Tmp1Idx);
        emitI32Const(B, 1);
        B.push_back(kOpI32Shl);
        emitI32Const(B, static_cast<int32_t>(Src + U));
        B.push_back(kOpI32Add);
        emitMemOp(B, kOpI32Load8U, 0, 0);
        emitMemOp(B, kOpI32Store8, 0, 0);
      }
    } else {
      emitLocalGet(B, Tmp1Idx);
      emitI32Const(B, static_cast<int32_t>(Dst));
      B.push_back(kOpI32Add);
      emitLocalGet(B, Tmp1Idx);
      emitI32Const(B, static_cast<int32_t>(Src));
      B.push_back(kOpI32Add);
      emitMemOp(B, kOpI32Load8U, 0, 0);
      emitMemOp(B, kOpI32Store8, 0, 0);
    }
    emitLocalGet(B, Tmp1Idx);
    emitI32Const(B, 1);
    B.push_back(kOpI32Add);
    emitLocalTee(B, Tmp1Idx);
    emitI32Const(B, static_cast<int32_t>(CopyIters));
    B.push_back(kOpI32LtU);
    B.push_back(kOpBrIf);
    writeU32(B, 0);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);
  } else {
    // Backward copy loop (countdown != 0)
    const uint32_t Src = 256;
    const uint32_t Dst = Overlap ? (Src - 1 - Rng.u32(7)) : (Src + 512);
    emitI32Const(B, static_cast<int32_t>(CopyIters));
    emitLocalSet(B, Tmp1Idx);
    emitI32Const(B, static_cast<int32_t>(CopyIters));
    B.push_back(kOpIf);
    B.push_back(kVoid);
    B.push_back(kOpLoop);
    B.push_back(kVoid);
    if (WithGas) {
      emitGas(B, 7);
    }
    emitLocalGet(B, Tmp1Idx);
    emitI32Const(B, 1);
    B.push_back(kOpI32Sub);
    emitLocalTee(B, Tmp1Idx);
    emitI32Const(B, static_cast<int32_t>(Dst));
    B.push_back(kOpI32Add);
    emitLocalGet(B, Tmp1Idx);
    emitI32Const(B, static_cast<int32_t>(Src));
    B.push_back(kOpI32Add);
    emitMemOp(B, kOpI32Load8U, 0, 0);
    emitMemOp(B, kOpI32Store8, 0, 0);
    emitLocalGet(B, Tmp1Idx);
    B.push_back(kOpBrIf);
    writeU32(B, 0);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);
  }

  // 3. Bounded byte scan loop (exercises tryTransformByteScan + X86CgLoopOpt
  // preheader LICM)
  const uint32_t ScanTarget =
      Rng.coin() ? Rng.u32(256) : 300u; // 300 tests >255 fallback!
  const bool SignedByte = Rng.coin();
  emitI32Const(B, 0);
  emitLocalSet(B, Tmp1Idx);
  B.push_back(kOpBlock);
  B.push_back(kVoid);
  B.push_back(kOpLoop);
  B.push_back(kVoid);
  emitLocalGet(B, Tmp1Idx);
  emitI32Const(B, 48);
  B.push_back(kOpI32GeU);
  B.push_back(kOpBrIf);
  writeU32(B, 1);
  if (WithGas) {
    emitGas(B, 3);
  }
  emitLocalGet(B, Tmp1Idx);
  emitI32Const(B, 128);
  B.push_back(kOpI32Add);
  emitMemOp(B, SignedByte ? kOpI32Load8S : kOpI32Load8U, 0, 0);
  emitI32Const(B, static_cast<int32_t>(ScanTarget));
  B.push_back(kOpI32Eq);
  B.push_back(kOpBrIf);
  writeU32(B, 1);
  // Loop-invariant LEA64_32r candidate (BaseIdx << 2) + 17 hoisted by
  // X86CgLoopOpt
  emitLocalGet(B, Acc64Idx);
  emitLocalGet(B, BaseIdx);
  emitI32Const(B, 2);
  B.push_back(kOpI32Shl);
  emitI32Const(B, 17);
  B.push_back(kOpI32Add);
  emitLocalGet(B, Tmp1Idx);
  B.push_back(kOpI32Xor);
  B.push_back(kOpI64ExtendI32U);
  B.push_back(kOpI64Add);
  emitLocalSet(B, Acc64Idx);

  emitLocalGet(B, Tmp1Idx);
  emitI32Const(B, 1);
  B.push_back(kOpI32Add);
  emitLocalSet(B, Tmp1Idx);
  B.push_back(kOpBr);
  writeU32(B, 0);
  B.push_back(kOpEnd);
  B.push_back(kOpEnd);

  // Record scan stop index in global 0 and acc
  emitLocalGet(B, Tmp1Idx);
  B.push_back(kOpGlobalSet);
  writeU32(B, 0);
  emitLocalGet(B, Acc64Idx);
  emitLocalGet(B, Tmp1Idx);
  B.push_back(kOpI64ExtendI32U);
  B.push_back(kOpI64Xor);
  emitLocalSet(B, Acc64Idx);
}

// Build a deterministic module containing `NumPrograms` distinct seeded Wasm
// programs (each with its own peephole, loop-idiom, X86CgLoopOpt, and helper
// call kernel) so all 220 programs execute across all engines fast even in
// Debug+ASan builds.
Bytes buildSeededBatchModule(
    uint64_t BaseSeed, uint32_t NumPrograms,
    std::vector<std::tuple<std::string, std::vector<TypedValue>, bool,
                           uint64_t>> &OutSpecs) {
  SplitMix64 ModRng(BaseSeed * 9973ULL + 17ULL);
  ModuleBuilder M;
  OutSpecs.clear();

  // Func 1: Private helper with 10 mixed register+stack arguments (exercises
  // Tier0Singlepass & LazyPrivateTiering ABI + X86CgLoopOpt + FP const hoist).
  uint32_t HelperIdx = 0;
  {
    FuncDef F;
    F.Params = {kI32, kI32, kI32, kI32, kI32, kI32, kI64, kI64, kF32, kF64};
    F.Results = {kI64};
    F.Locals = {{1, kI32}, {1, kI64}}; // 10: i, 11: acc
    auto &B = F.Body;
    emitLocalGet(B, 6);
    emitLocalGet(B, 7);
    B.push_back(kOpI64Xor);
    emitLocalSet(B, 11);

    emitI32Const(B, 0);
    emitLocalSet(B, 10);
    B.push_back(kOpBlock);
    B.push_back(kVoid);
    B.push_back(kOpLoop);
    B.push_back(kVoid);
    emitLocalGet(B, 10);
    emitI32Const(B, 10);
    B.push_back(kOpI32GeU);
    B.push_back(kOpBrIf);
    writeU32(B, 1);
    emitGas(B, 9);
    // Mix register + stack args + non-zero FP constants inside loop
    emitLocalGet(B, 11);
    emitI64Const(B, 131);
    B.push_back(kOpI64Mul);
    emitLocalGet(B, 0);
    emitLocalGet(B, 1);
    emitI32Const(B, 2);
    B.push_back(kOpI32Shl);
    B.push_back(kOpI32Add);
    emitLocalGet(B, 2);
    B.push_back(kOpI32Add);
    emitLocalGet(B, 3);
    B.push_back(kOpI32Xor);
    emitLocalGet(B, 4);
    B.push_back(kOpI32Add);
    emitLocalGet(B, 5);
    B.push_back(kOpI32Xor);
    emitLocalGet(B, 10);
    B.push_back(kOpI32Add);
    B.push_back(kOpI64ExtendI32U);
    B.push_back(kOpI64Xor);
    emitLocalGet(B, 8);
    B.push_back(kOpF32Abs);
    B.push_back(kOpI32ReinterpretF32);
    B.push_back(kOpI64ExtendI32U);
    B.push_back(kOpI64Xor);
    emitLocalGet(B, 9);
    emitF64Bits(B, 0x3ff4000000000000ULL); // 1.25
    B.push_back(kOpF64Add);
    B.push_back(kOpF64Neg);
    B.push_back(kOpI64ReinterpretF64);
    B.push_back(kOpI64Xor);
    emitLocalSet(B, 11);

    emitLocalGet(B, 10);
    emitI32Const(B, 1);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 10);
    B.push_back(kOpBr);
    writeU32(B, 0);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);
    emitLocalGet(B, 11);
    HelperIdx = M.addFunc(std::move(F));
  }

  for (uint32_t P = 0; P < NumPrograms; ++P) {
    const uint64_t Seed = BaseSeed + P;
    SplitMix64 Rng(Seed);
    const bool WithGas = (Seed % 2 == 0);
    const bool AllowTrap = (Seed % 5 == 0);

    FuncDef F;
    std::string ExportName =
        (NumPrograms == 1) ? "run" : ("prog_" + std::to_string(P));
    F.Name = ExportName;
    F.Params = {kI32, kI32, kI32, kI32};
    F.Results = {kI64};
    F.Locals = {{3, kI32}, {2, kI64}};
    auto &B = F.Body;
    emitLocalGet(B, 0);
    emitLocalSet(B, 4);
    emitLocalGet(B, 1);
    emitLocalSet(B, 5);
    emitLocalGet(B, 2);
    emitLocalSet(B, 6);
    emitI64Const(B, static_cast<int64_t>(Seed ^ 0x55aa1234ULL));
    emitLocalSet(B, 7);

    emitPeepholeKernel(B, Rng, 4, 5, 6, 3, 7, AllowTrap);
    emitLoopIdiomAndCgOptKernel(B, Rng, 0, 4, 5, 7, WithGas);

    // Call private helper 8 times in a loop to exercise LazyPrivateTiering
    emitI32Const(B, 0);
    emitLocalSet(B, 5);
    B.push_back(kOpBlock);
    B.push_back(kVoid);
    B.push_back(kOpLoop);
    B.push_back(kVoid);
    emitLocalGet(B, 5);
    emitI32Const(B, 8);
    B.push_back(kOpI32GeU);
    B.push_back(kOpBrIf);
    writeU32(B, 1);
    if (WithGas) {
      emitGas(B, 11);
    }
    emitLocalGet(B, 4);
    emitLocalGet(B, 5);
    emitLocalGet(B, 6);
    emitLocalGet(B, 0);
    emitLocalGet(B, 1);
    emitLocalGet(B, 2);
    emitLocalGet(B, 7);
    emitI64Const(B, 0x123456789ULL);
    emitF32Bits(B, 0x40200000u);           // 2.5f
    emitF64Bits(B, 0x400c000000000000ULL); // 3.5
    B.push_back(kOpCall);
    writeU32(B, HelperIdx);
    emitLocalGet(B, 7);
    B.push_back(kOpI64Xor);
    emitLocalSet(B, 7);

    emitLocalGet(B, 5);
    emitI32Const(B, 1);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 5);
    B.push_back(kOpBr);
    writeU32(B, 0);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);

    // Update global 1 and return combined state
    emitLocalGet(B, 7);
    emitLocalGet(B, 4);
    B.push_back(kOpI64ExtendI32U);
    B.push_back(kOpI64Xor);
    emitLocalTee(B, 8);
    B.push_back(kOpGlobalSet);
    writeU32(B, 1);
    emitLocalGet(B, 8);
    M.addFunc(std::move(F));

    std::vector<TypedValue> Args = {
        TypedValue(UntypedValue(Rng.s32Range(-100000, 100000)), WASMType::I32),
        TypedValue(UntypedValue(Rng.s32Range(1, 50000)), WASMType::I32),
        TypedValue(UntypedValue(Rng.s32Range(-500, 500)), WASMType::I32),
        TypedValue(UntypedValue(
                       AllowTrap && (Seed % 19 == 0) ? 0 : Rng.s32Range(1, 97)),
                   WASMType::I32),
    };
    const uint64_t GasBudget =
        WithGas && (Seed % 17 == 0) ? 120ULL : 1000000ULL;
    OutSpecs.emplace_back(std::move(ExportName), std::move(Args), true,
                          GasBudget);
  }
  (void)ModRng;
  return M.finish();
}

Bytes buildSeededModule(uint64_t Seed, bool /*WithGas*/, bool /*AllowTrap*/,
                        std::vector<TypedValue> &OutArgs) {
  std::vector<std::tuple<std::string, std::vector<TypedValue>, bool, uint64_t>>
      Specs;
  auto Wasm = buildSeededBatchModule(Seed, 1, Specs);
  OutArgs = std::move(std::get<1>(Specs[0]));
  return Wasm;
}

} // namespace wasm_gen

struct EngineSlot {
  std::string Label;
  std::unique_ptr<Runtime> RT;

  EngineSlot(std::string L, RuntimeConfig Cfg) : Label(std::move(L)) {
#ifdef ZEN_ENABLE_BUILTIN_WASI
    Cfg.DisableWASI = true;
#endif
    RT = Runtime::newRuntime(Cfg);
    EXPECT_NE(RT, nullptr) << Label;
  }
};

struct ExecSnapshot {
  bool Ok = false;
  ErrorCode Err = ErrorCode::NoError;
  uint64_t RetBits = 0;
  uint64_t GasLeft = 0;
  uint32_t Global0 = 0;
  uint64_t Global1 = 0;
  std::vector<uint8_t> Mem;
};

std::vector<ExecSnapshot> runBatchOnEngine(
    EngineSlot &Eng, const char *ModName, const std::vector<uint8_t> &WasmBytes,
    const std::vector<std::tuple<std::string, std::vector<TypedValue>, bool,
                                 uint64_t>> &Calls,
    uint32_t RepeatCalls = 1) {
  std::vector<ExecSnapshot> Out;
  auto ModRet = Eng.RT->loadModule(ModName, WasmBytes.data(), WasmBytes.size());
  EXPECT_TRUE(bool(ModRet)) << Eng.Label;
  if (!ModRet) {
    return Out;
  }
  Module *Mod = *ModRet;
  Isolation *Iso = Eng.RT->createManagedIsolation();
  EXPECT_NE(Iso, nullptr) << Eng.Label;
  auto InstRet = Iso->createInstance(*Mod, 1000000ULL);
  EXPECT_TRUE(bool(InstRet)) << Eng.Label;
  if (!InstRet) {
    Eng.RT->deleteManagedIsolation(Iso);
    Eng.RT->unloadModule(Mod);
    return Out;
  }
  Instance *Inst = *InstRet;

  auto &Mem = Inst->getDefaultMemoryInst();
  std::vector<uint8_t> InitMem(Mem.MemSize);
  for (size_t I = 0; I < InitMem.size(); ++I) {
    InitMem[I] = static_cast<uint8_t>((I * 97u + 31u) & 0xffu);
  }

  for (const auto &[FuncName, Args, CaptureMem, GasBudget] : Calls) {
    uint32_t FuncIdx = 0;
    EXPECT_TRUE(Mod->getExportFunc(FuncName.c_str(), FuncIdx)) << FuncName;
    ExecSnapshot Snap;
    for (uint32_t R = 0; R < RepeatCalls; ++R) {
      std::memcpy(Mem.MemBase, InitMem.data(), InitMem.size());
      uint32_t Z32 = 0;
      uint64_t Z64 = 0;
      std::memcpy(Inst->getGlobalAddr(0), &Z32, sizeof(Z32));
      std::memcpy(Inst->getGlobalAddr(1), &Z64, sizeof(Z64));
      Inst->clearError();
      Inst->setGas(GasBudget);

      std::vector<TypedValue> Results;
      const bool Ok = Eng.RT->callWasmFunction(*Inst, FuncIdx, Args, Results);

      Snap.Ok = Ok && !Inst->hasError();
      Snap.Err =
          Inst->hasError() ? Inst->getError().getCode() : ErrorCode::NoError;
      Snap.GasLeft = Inst->getGas();
      std::memcpy(&Snap.Global0, Inst->getGlobalAddr(0), sizeof(Snap.Global0));
      std::memcpy(&Snap.Global1, Inst->getGlobalAddr(1), sizeof(Snap.Global1));
      if (Snap.Ok && !Results.empty()) {
        switch (Results[0].Type) {
        case WASMType::I32:
          Snap.RetBits = static_cast<uint32_t>(Results[0].Value.I32);
          break;
        case WASMType::I64:
          Snap.RetBits = static_cast<uint64_t>(Results[0].Value.I64);
          break;
        case WASMType::F32: {
          uint32_t B = 0;
          std::memcpy(&B, &Results[0].Value.F32, sizeof(B));
          Snap.RetBits = B;
          break;
        }
        case WASMType::F64: {
          uint64_t B = 0;
          std::memcpy(&B, &Results[0].Value.F64, sizeof(B));
          Snap.RetBits = B;
          break;
        }
        default:
          Snap.RetBits = 0;
          break;
        }
      } else {
        Snap.RetBits = 0;
      }
    }
    if (CaptureMem) {
      Snap.Mem.assign(Mem.MemBase, Mem.MemBase + Mem.MemSize);
    }
    Out.push_back(std::move(Snap));
  }

  Iso->deleteInstance(Inst);
  Eng.RT->deleteManagedIsolation(Iso);
  Eng.RT->unloadModule(Mod);
  return Out;
}

ExecSnapshot runModuleOnEngine(EngineSlot &Eng, const char *ModName,
                               const std::vector<uint8_t> &WasmBytes,
                               const char *FuncName,
                               const std::vector<TypedValue> &Args,
                               uint64_t GasBudget, bool CaptureMem,
                               uint32_t RepeatCalls = 1) {
  std::vector<std::tuple<std::string, std::vector<TypedValue>, bool, uint64_t>>
      Calls;
  Calls.emplace_back(FuncName, Args, CaptureMem, GasBudget);
  auto Res = runBatchOnEngine(Eng, ModName, WasmBytes, Calls, RepeatCalls);
  return Res.empty() ? ExecSnapshot{} : std::move(Res[0]);
}

std::vector<std::unique_ptr<EngineSlot>> buildAllEngineSlots() {
  std::vector<std::unique_ptr<EngineSlot>> Slots;
  {
    RuntimeConfig Cfg;
    Cfg.Mode = RunMode::InterpMode;
    Slots.push_back(std::make_unique<EngineSlot>("interp", Cfg));
  }
#ifdef ZEN_ENABLE_SINGLEPASS_JIT
  {
    RuntimeConfig Cfg;
    Cfg.Mode = RunMode::SinglepassMode;
    Cfg.DisableWasmMemoryMap = true;
    Slots.push_back(std::make_unique<EngineSlot>("singlepass.soft", Cfg));
  }
#if defined(ZEN_ENABLE_CPU_EXCEPTION) && !defined(ZEN_ENABLE_SGX)
  {
    RuntimeConfig Cfg;
    Cfg.Mode = RunMode::SinglepassMode;
    Cfg.DisableWasmMemoryMap = false;
    Slots.push_back(std::make_unique<EngineSlot>("singlepass.guarded", Cfg));
  }
#endif
#endif
#ifdef ZEN_ENABLE_MULTIPASS_JIT
  {
    RuntimeConfig Cfg;
    Cfg.Mode = RunMode::MultipassMode;
    Cfg.DisableMultipassMultithread = true;
    Cfg.DisableMultipassGreedyRA = false;
    Cfg.DisableWasmMemoryMap = true;
    Slots.push_back(
        std::make_unique<EngineSlot>("multipass.eager.greedy.st", Cfg));
  }
  {
    RuntimeConfig Cfg;
    Cfg.Mode = RunMode::MultipassMode;
    Cfg.DisableMultipassMultithread = false;
    Cfg.NumMultipassThreads = 2;
    Cfg.DisableMultipassGreedyRA = false;
    Cfg.DisableWasmMemoryMap = true;
    Slots.push_back(
        std::make_unique<EngineSlot>("multipass.eager.greedy.mt", Cfg));
  }
  {
    RuntimeConfig Cfg;
    Cfg.Mode = RunMode::MultipassMode;
    Cfg.DisableMultipassMultithread = true;
    Cfg.DisableMultipassGreedyRA = true;
    Cfg.DisableWasmMemoryMap = true;
    Slots.push_back(std::make_unique<EngineSlot>("multipass.eager.fast", Cfg));
  }
  {
    RuntimeConfig Cfg;
    Cfg.Mode = RunMode::MultipassMode;
    Cfg.EnableMultipassLazy = true;
    Cfg.DisableMultipassMultithread = false;
    Cfg.NumMultipassThreads = 2;
    Cfg.DisableWasmMemoryMap = true;
    Slots.push_back(std::make_unique<EngineSlot>("multipass.lazy.mt", Cfg));
  }
  {
    RuntimeConfig Cfg;
    Cfg.Mode = RunMode::MultipassMode;
    Cfg.EnableMultipassLazy = true;
    Cfg.DisableMultipassMultithread = false;
    Cfg.NumMultipassThreads = 2;
    Cfg.EnableLazyPrivateTiering = true;
    Cfg.LazyTierPolicy = LazyPrivateTierPolicy::Loops;
    Cfg.LazyTierCallThreshold = 2;
    Cfg.LazyTierLoopThreshold = 16;
    Cfg.LazyTierBudgetMs = 1000;
    Cfg.DisableWasmMemoryMap = true;
    Slots.push_back(std::make_unique<EngineSlot>("multipass.lazy.priv", Cfg));
  }
#if defined(ZEN_ENABLE_CPU_EXCEPTION) && !defined(ZEN_ENABLE_SGX)
  {
    RuntimeConfig Cfg;
    Cfg.Mode = RunMode::MultipassMode;
    Cfg.DisableMultipassMultithread = true;
    Cfg.DisableMultipassGreedyRA = false;
    Cfg.DisableWasmMemoryMap = false;
    Slots.push_back(
        std::make_unique<EngineSlot>("multipass.eager.greedy.guarded", Cfg));
  }
  {
    RuntimeConfig Cfg;
    Cfg.Mode = RunMode::MultipassMode;
    Cfg.EnableMultipassLazy = true;
    Cfg.DisableMultipassMultithread = false;
    Cfg.NumMultipassThreads = 2;
    Cfg.EnableLazyPrivateTiering = true;
    Cfg.LazyTierPolicy = LazyPrivateTierPolicy::Loops;
    Cfg.LazyTierCallThreshold = 2;
    Cfg.LazyTierLoopThreshold = 16;
    Cfg.LazyTierBudgetMs = 1000;
    Cfg.DisableWasmMemoryMap = false;
    Slots.push_back(
        std::make_unique<EngineSlot>("multipass.lazy.priv.guarded", Cfg));
  }
#endif
#endif
  return Slots;
}

void assertSnapshotsMatch(const ExecSnapshot &Expected, const ExecSnapshot &Got,
                          const std::string &CtxLabel) {
  ASSERT_EQ(Got.Ok, Expected.Ok) << CtxLabel;
  ASSERT_EQ(Got.Err, Expected.Err) << CtxLabel;
  ASSERT_EQ(Got.GasLeft, Expected.GasLeft) << CtxLabel;
  ASSERT_EQ(Got.Global0, Expected.Global0) << CtxLabel;
  ASSERT_EQ(Got.Global1, Expected.Global1) << CtxLabel;
  if (Expected.Ok) {
    ASSERT_EQ(Got.RetBits, Expected.RetBits) << CtxLabel;
  }
  ASSERT_EQ(Got.Mem, Expected.Mem) << CtxLabel;
}

} // namespace

TEST(WasmOptDiff, DifferentialFuzz220GeneratedModulesAcrossAllEngines) {
  auto Engines = buildAllEngineSlots();
  ASSERT_GE(Engines.size(), 1u);

  constexpr uint32_t kNumModules = 22;
  constexpr uint32_t kProgramsPerModule = 10;
  uint64_t TotalExecutions = 0;

  for (uint32_t M = 0; M < kNumModules; ++M) {
    const uint64_t BaseSeed = 1ULL + uint64_t(M) * kProgramsPerModule;
    std::vector<
        std::tuple<std::string, std::vector<TypedValue>, bool, uint64_t>>
        Specs;
    const auto Wasm =
        wasm_gen::buildSeededBatchModule(BaseSeed, kProgramsPerModule, Specs);
    const std::string ModName = "opt_diff_mod_" + std::to_string(M);

    const auto Expected =
        runBatchOnEngine(*Engines[0], ModName.c_str(), Wasm, Specs, 1);
    ASSERT_EQ(Expected.size(), kProgramsPerModule);
    TotalExecutions += Expected.size();

    for (size_t E = 1; E < Engines.size(); ++E) {
      const auto Got =
          runBatchOnEngine(*Engines[E], ModName.c_str(), Wasm, Specs, 1);
      ASSERT_EQ(Got.size(), Expected.size());
      TotalExecutions += Got.size();
      for (size_t P = 0; P < Expected.size(); ++P) {
        assertSnapshotsMatch(Expected[P], Got[P],
                             ModName + " prog=" + std::to_string(P) +
                                 " engine=" + Engines[E]->Label);
      }
    }
  }

  std::fprintf(stderr,
               "[wasmOptDiffTests] Verified %u seeded programs (%llu "
               "executions) across %zu engines with 0 mismatches.\n",
               kNumModules * kProgramsPerModule,
               static_cast<unsigned long long>(TotalExecutions),
               Engines.size());
}

TEST(WasmOptDiff, LazyPrivateTieringMultiCallExactnessAcrossPolicies) {
  std::vector<TypedValue> Args;
  const auto Wasm = wasm_gen::buildSeededModule(4242, true, false, Args);

  RuntimeConfig InterpCfg;
  InterpCfg.Mode = RunMode::InterpMode;
  EngineSlot Interp("interp", InterpCfg);
  const auto Expected = runModuleOnEngine(Interp, "tier_ref", Wasm, "run", Args,
                                          1000000ULL, true, 1);

#ifdef ZEN_ENABLE_MULTIPASS_JIT
  for (auto Policy :
       {LazyPrivateTierPolicy::Calls, LazyPrivateTierPolicy::Loops,
        LazyPrivateTierPolicy::Budgeted}) {
    RuntimeConfig Cfg;
    Cfg.Mode = RunMode::MultipassMode;
    Cfg.EnableMultipassLazy = true;
    Cfg.DisableMultipassMultithread = false;
    Cfg.NumMultipassThreads = 2;
    Cfg.EnableLazyPrivateTiering = true;
    Cfg.LazyTierPolicy = Policy;
    Cfg.LazyTierCallThreshold = 2;
    Cfg.LazyTierLoopThreshold = 8;
    Cfg.LazyTierBudgetMs = 1000;
    EngineSlot TierEng("lazy_priv", Cfg);
    // Repeat 12 calls on the same instance so Tier-0 -> profiling -> Greedy
    // promotion happens cleanly while preserving exact results & memory.
    const auto Got = runModuleOnEngine(TierEng, "tier_cand", Wasm, "run", Args,
                                       1000000ULL, true, 12);
    assertSnapshotsMatch(Expected, Got,
                         "LazyPrivateTiering policy=" +
                             std::to_string(static_cast<int>(Policy)));
  }
#endif
}

TEST(WasmOptDiff, DwasmGasBoundaryAndTrapPriorityExactness) {
  auto Engines = buildAllEngineSlots();
  std::vector<TypedValue> Args;
  const auto Wasm = wasm_gen::buildSeededModule(777, true, true, Args);
  // Test exact gas boundary budgets around loop & helper gas consumption
  const uint64_t Budgets[] = {0ULL,   1ULL,   10ULL,    50ULL,
                              100ULL, 250ULL, 100000ULL};
  for (uint64_t Gas : Budgets) {
    const auto Expected = runModuleOnEngine(*Engines[0], "gas_ref", Wasm, "run",
                                            Args, Gas, true, 1);
    for (size_t E = 1; E < Engines.size(); ++E) {
      const auto Got = runModuleOnEngine(*Engines[E], "gas_cand", Wasm, "run",
                                         Args, Gas, true, 1);
      assertSnapshotsMatch(Expected, Got,
                           "gas=" + std::to_string(Gas) +
                               " engine=" + Engines[E]->Label);
    }
  }
}

TEST(WasmOptDiff, CVERegression_MemoryGrowBoundsInvalidation) {
  using namespace wasm_gen;
  ModuleBuilder M;
  M.InitMemPages = 1;
  M.MaxMemPages = 3;

  // grow_and_access(delta: i32, probe_addr: i32) -> i64:
  // Loads at probe_addr before grow? No: loads at 0, then memory.grow(delta),
  // then loads/stores at probe_addr + 65536 (valid iff grow succeeded),
  // and also checks that cached bounds check on base=0 before grow is
  // invalidated after memory.grow!
  {
    FuncDef F;
    F.Name = "grow_invalidate";
    F.Params = {kI32, kI32};
    F.Results = {kI64};
    F.Locals = {{2, kI32}}; // 2: old_pages_or_ret, 3: pre_val
    auto &B = F.Body;
    // Pre-grow load at base=0, offset=64 (seeds MemCheckTable for Base=0)
    emitI32Const(B, 0);
    emitMemOp(B, kOpI32Load, 2, 64);
    emitLocalSet(B, 3);

    // memory.grow(delta)
    emitLocalGet(B, 0);
    B.push_back(kOpMemoryGrow);
    B.push_back(0x00);
    emitLocalSet(B, 2);

    // Post-grow access at probe_addr (e.g. 65536 or 131072 -> traps if OOB!)
    emitLocalGet(B, 1);
    emitLocalGet(B, 3);
    emitI32Const(B, 0x12345678);
    B.push_back(kOpI32Xor);
    emitMemOp(B, kOpI32Store, 2, 0);

    emitLocalGet(B, 1);
    emitMemOp(B, kOpI32Load, 2, 0);
    B.push_back(kOpI64ExtendI32U);
    emitLocalGet(B, 2);
    B.push_back(kOpI64ExtendI32S);
    emitI64Const(B, 32);
    B.push_back(kOpI64Shl);
    B.push_back(kOpI64Or);
    M.addFunc(std::move(F));
  }

  // Also test conditional grow in a diamond followed by base=0, offset=65536
  {
    FuncDef F;
    F.Name = "cond_grow";
    F.Params = {kI32}; // do_grow
    F.Results = {kI64};
    F.Locals = {{1, kI32}};
    auto &B = F.Body;
    emitI32Const(B, 0);
    emitMemOp(B, kOpI32Load, 2, 0);
    emitLocalSet(B, 1);
    emitLocalGet(B, 0);
    B.push_back(kOpIf);
    B.push_back(kVoid);
    emitI32Const(B, 1);
    B.push_back(kOpMemoryGrow);
    B.push_back(0x00);
    B.push_back(kOpDrop);
    B.push_back(kOpEnd);
    // Access page 1 at fixed offset 65536 (traps when do_grow==0, succeeds when
    // 1)
    emitI32Const(B, 0);
    emitMemOp(B, kOpI32Load, 2, 65536);
    emitLocalGet(B, 1);
    B.push_back(kOpI32Add);
    B.push_back(kOpI64ExtendI32U);
    M.addFunc(std::move(F));
  }

  const auto Wasm = M.finish();
  auto Engines = buildAllEngineSlots();

  const std::pair<int32_t, int32_t> GrowCases[] = {
      {1, 65536},  // grow 1->2 pages, access page 1: OK
      {2, 131072}, // grow 1->3 pages, access page 2: OK
      {5, 65536},  // grow exceeds max=3 -> returns -1, access 65536: OOB trap!
      {0, 65536},  // grow 0 -> still 1 page, access 65536: OOB trap!
      {1, 131072}, // grow 1->2 pages, access page 2: OOB trap!
  };
  for (size_t C = 0; C < std::size(GrowCases); ++C) {
    std::vector<TypedValue> Args = {
        TypedValue(UntypedValue(GrowCases[C].first), WASMType::I32),
        TypedValue(UntypedValue(GrowCases[C].second), WASMType::I32),
    };
    const auto Expected =
        runModuleOnEngine(*Engines[0], "cve_grow_ref", Wasm, "grow_invalidate",
                          Args, 1000000ULL, true, 1);
    for (size_t E = 1; E < Engines.size(); ++E) {
      const auto Got =
          runModuleOnEngine(*Engines[E], "cve_grow_cand", Wasm,
                            "grow_invalidate", Args, 1000000ULL, true, 1);
      assertSnapshotsMatch(Expected, Got,
                           "grow_invalidate case=" + std::to_string(C) +
                               " engine=" + Engines[E]->Label);
    }
  }

  for (int32_t DoGrow : {0, 1}) {
    std::vector<TypedValue> Args = {
        TypedValue(UntypedValue(DoGrow), WASMType::I32)};
    const auto Expected =
        runModuleOnEngine(*Engines[0], "cve_cgrow_ref", Wasm, "cond_grow", Args,
                          1000000ULL, true, 1);
    for (size_t E = 1; E < Engines.size(); ++E) {
      const auto Got =
          runModuleOnEngine(*Engines[E], "cve_cgrow_cand", Wasm, "cond_grow",
                            Args, 1000000ULL, true, 1);
      assertSnapshotsMatch(Expected, Got,
                           "cond_grow do=" + std::to_string(DoGrow) +
                               " engine=" + Engines[E]->Label);
    }
  }
}

TEST(WasmOptDiff, CVERegression_Wrap32BasePlusScaledIndex) {
  using namespace wasm_gen;
  ModuleBuilder M;
  M.InitMemPages = 1;
  M.MaxMemPages = 1;

  // wrap32_scaled(base: i32, idx: i32, mem_off_mode: i32) -> i64
  // CVE-2023-26489 style: 32-bit wrap of base + (idx << 2) vs non-wrapping
  // 64-bit MemArg offset addition.
  {
    FuncDef F;
    F.Name = "wrap32_scaled";
    F.Params = {kI32, kI32, kI32};
    F.Results = {kI64};
    F.Locals = {{1, kI32}}; // 3: ea32
    auto &B = F.Body;
    emitLocalGet(B, 0);
    emitLocalGet(B, 1);
    emitI32Const(B, 2);
    B.push_back(kOpI32Shl);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 3);

    emitLocalGet(B, 2);
    B.push_back(kOpI32Eqz);
    B.push_back(kOpIf);
    B.push_back(kI64);
    // Mode 0: load with memarg offset=16 (valid if u32(ea32)+16+4 <= 65536)
    emitLocalGet(B, 3);
    emitMemOp(B, kOpI32Load, 2, 16);
    B.push_back(kOpI64ExtendI32U);
    B.push_back(kOpElse);
    emitLocalGet(B, 2);
    emitI32Const(B, 1);
    B.push_back(kOpI32Eq);
    B.push_back(kOpIf);
    B.push_back(kI64);
    // Mode 1: large unsigned memarg offset 0x7ffffff0 (must trap when ea32 >=
    // 0x80000010!)
    emitLocalGet(B, 3);
    emitMemOp(B, kOpI32Load, 2, 0x7ffffff0u);
    B.push_back(kOpI64ExtendI32U);
    B.push_back(kOpElse);
    // Mode 2: high-bit memarg offset 0x80000000u (must ALWAYS trap in 1-page
    // mem)
    emitLocalGet(B, 3);
    emitMemOp(B, kOpI32Load, 2, 0x80000000u);
    B.push_back(kOpI64ExtendI32U);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);
    M.addFunc(std::move(F));
  }

  const auto Wasm = M.finish();
  auto Engines = buildAllEngineSlots();

  struct Case {
    uint32_t Base;
    uint32_t Idx;
    int32_t Mode;
  };
  const Case Cases[] = {
      {0x80000000u, 0x20000004u, 0}, // wraps to 0x10 -> +16 = 32 -> OK
      {0xfffffff0u, 8u, 0},          // wraps to 0x10 -> +16 = 32 -> OK
      {0xffffffecU, 0u, 0}, // 0xffffffec + 16 = 0xfffffffc -> OOB trap!
      {0x80000010u, 0u, 1}, // 0x80000010 + 0x7ffffff0 = 2^32 -> OOB trap!
      {16u, 0u, 2},         // 16 + 0x80000000 -> OOB trap!
  };

  for (size_t C = 0; C < std::size(Cases); ++C) {
    std::vector<TypedValue> Args = {
        TypedValue(UntypedValue(static_cast<int32_t>(Cases[C].Base)),
                   WASMType::I32),
        TypedValue(UntypedValue(static_cast<int32_t>(Cases[C].Idx)),
                   WASMType::I32),
        TypedValue(UntypedValue(Cases[C].Mode), WASMType::I32),
    };
    const auto Expected =
        runModuleOnEngine(*Engines[0], "cve_wrap_ref", Wasm, "wrap32_scaled",
                          Args, 1000000ULL, false, 1);
    for (size_t E = 1; E < Engines.size(); ++E) {
      const auto Got =
          runModuleOnEngine(*Engines[E], "cve_wrap_cand", Wasm, "wrap32_scaled",
                            Args, 1000000ULL, false, 1);
      assertSnapshotsMatch(Expected, Got,
                           "wrap32_scaled case=" + std::to_string(C) +
                               " engine=" + Engines[E]->Label);
    }
  }
}

TEST(WasmOptDiff, CVERegression_BrTableCornerCases) {
  using namespace wasm_gen;
  ModuleBuilder M;
  {
    FuncDef F;
    F.Name = "br_table_corner";
    F.Params = {kI32, kI32};
    F.Results = {kI64};
    F.Locals = {{2, kI32}, {1, kI64}}; // 2: sel_copy, 3: i, 4: acc
    auto &B = F.Body;

    // 8-case dense br_table with side-effecting local.tee selector
    for (int I = 0; I < 6; ++I) {
      B.push_back(kOpBlock);
      B.push_back(kVoid);
    }
    emitLocalGet(B, 0);
    emitI32Const(B, 1);
    B.push_back(kOpI32Add);
    emitLocalTee(B, 2);
    B.push_back(kOpBrTable);
    writeU32(B, 8);
    // 8 cases -> depths 0..4, default -> depth 5
    for (uint32_t T : {0u, 1u, 2u, 3u, 4u, 2u, 1u, 0u, 5u}) {
      writeU32(B, T);
    }
    B.push_back(kOpEnd); // arm 0
    emitI64Const(B, 11);
    emitLocalSet(B, 4);
    B.push_back(kOpBr);
    writeU32(B, 4);
    B.push_back(kOpEnd); // arm 1
    emitI64Const(B, 22);
    emitLocalSet(B, 4);
    B.push_back(kOpBr);
    writeU32(B, 3);
    B.push_back(kOpEnd); // arm 2
    emitI64Const(B, 33);
    emitLocalSet(B, 4);
    B.push_back(kOpBr);
    writeU32(B, 2);
    B.push_back(kOpEnd); // arm 3
    emitI64Const(B, 44);
    emitLocalSet(B, 4);
    B.push_back(kOpBr);
    writeU32(B, 1);
    B.push_back(kOpEnd); // arm 4
    emitI64Const(B, 55);
    emitLocalSet(B, 4);
    B.push_back(kOpEnd); // default

    // Second br_table inside a loop testing continue (depth 0) and break (depth
    // 1)
    emitI32Const(B, 0);
    emitLocalSet(B, 3);
    B.push_back(kOpBlock);
    B.push_back(kVoid);
    B.push_back(kOpLoop);
    B.push_back(kVoid);
    emitLocalGet(B, 3);
    emitI32Const(B, 6);
    B.push_back(kOpI32GeU);
    B.push_back(kOpBrIf);
    writeU32(B, 1);
    emitLocalGet(B, 4);
    emitLocalGet(B, 2);
    B.push_back(kOpI64ExtendI32S);
    B.push_back(kOpI64Xor);
    emitLocalGet(B, 1);
    B.push_back(kOpI64ExtendI32U);
    B.push_back(kOpI64Add);
    emitLocalSet(B, 4);

    B.push_back(kOpBlock);
    B.push_back(kVoid);
    emitLocalGet(B, 3);
    emitI32Const(B, 1);
    B.push_back(kOpI32Add);
    emitLocalTee(B, 3);
    B.push_back(kOpBrTable);
    writeU32(B, 4);
    // cases 0..2 continue loop (depth 1), case 3 breaks outer block (depth 2),
    // default falls into arm (depth 0)
    for (uint32_t T : {1u, 1u, 1u, 2u, 0u}) {
      writeU32(B, T);
    }
    B.push_back(kOpEnd);
    emitLocalGet(B, 4);
    emitI64Const(B, 999);
    B.push_back(kOpI64Add);
    emitLocalSet(B, 4);
    B.push_back(kOpBr);
    writeU32(B, 0);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);

    emitLocalGet(B, 4);
    emitLocalGet(B, 2);
    B.push_back(kOpI64ExtendI32U);
    emitI64Const(B, 40);
    B.push_back(kOpI64Shl);
    B.push_back(kOpI64Xor);
    M.addFunc(std::move(F));
  }

  const auto Wasm = M.finish();
  auto Engines = buildAllEngineSlots();

  const int32_t Selectors[] = {-1,
                               0,
                               1,
                               2,
                               3,
                               6,
                               7,
                               8,
                               100,
                               std::numeric_limits<int32_t>::min(),
                               std::numeric_limits<int32_t>::max()};
  std::vector<std::tuple<std::string, std::vector<TypedValue>, bool, uint64_t>>
      Calls;
  for (int32_t Sel : Selectors) {
    Calls.emplace_back(
        "br_table_corner",
        std::vector<TypedValue>{
            TypedValue(UntypedValue(Sel), WASMType::I32),
            TypedValue(UntypedValue(int32_t(0x12345)), WASMType::I32)},
        false, 1000000ULL);
  }
  const auto Expected =
      runBatchOnEngine(*Engines[0], "cve_brt_ref", Wasm, Calls, 1);
  for (size_t E = 1; E < Engines.size(); ++E) {
    const auto Got =
        runBatchOnEngine(*Engines[E], "cve_brt_cand", Wasm, Calls, 1);
    ASSERT_EQ(Got.size(), Expected.size());
    for (size_t I = 0; I < Expected.size(); ++I) {
      assertSnapshotsMatch(Expected[I], Got[I],
                           "br_table case=" + std::to_string(I) +
                               " engine=" + Engines[E]->Label);
    }
  }
}

TEST(WasmOptDiff, CVERegression_LargeSSAAndHighFuncPressure) {
  using namespace wasm_gen;
  ModuleBuilder M;

  // Add 32 private helper functions to stress large function tables / lazy
  // stubs.
  std::vector<uint32_t> HelperIdxs;
  for (uint32_t H = 0; H < 32; ++H) {
    FuncDef F;
    F.Params = {kI32, kI64};
    F.Results = {kI64};
    auto &B = F.Body;
    emitLocalGet(B, 1);
    emitI64Const(B, static_cast<int64_t>(H * 131 + 7));
    B.push_back(kOpI64Mul);
    emitLocalGet(B, 0);
    B.push_back(kOpI64ExtendI32U);
    B.push_back(kOpI64Xor);
    HelperIdxs.push_back(M.addFunc(std::move(F)));
  }

  // Exported high-pressure function with 48 locals (24 i32 + 16 i64 + 8 f64)
  {
    FuncDef F;
    F.Name = "high_pressure";
    F.Params = {kI32, kI64};
    F.Results = {kI64};
    F.Locals = {{24, kI32}, {16, kI64}, {8, kF64}};
    auto &B = F.Body;
    // Locals: 2..25 i32, 26..41 i64, 42..49 f64
    for (uint32_t I = 0; I < 24; ++I) {
      emitLocalGet(B, 0);
      emitI32Const(B, static_cast<int32_t>(I * 17 + 3));
      B.push_back(kOpI32Add);
      emitLocalSet(B, 2 + I);
    }
    for (uint32_t I = 0; I < 16; ++I) {
      emitLocalGet(B, 1);
      emitI64Const(B, static_cast<int64_t>(I * 29 + 11));
      B.push_back(kOpI64Xor);
      emitLocalSet(B, 26 + I);
    }
    for (uint32_t I = 0; I < 8; ++I) {
      emitLocalGet(B, 2 + I);
      B.push_back(kOpF64ConvertI32S);
      emitF64Bits(B, 0x3ff8000000000000ULL + (uint64_t(I) << 48));
      B.push_back(kOpF64Add);
      emitLocalSet(B, 42 + I);
    }

    // Diamond + loop updating many live locals across helper calls
    emitLocalGet(B, 0);
    emitI32Const(B, 1);
    B.push_back(kOpI32And);
    B.push_back(kOpIf);
    B.push_back(kVoid);
    for (uint32_t I = 0; I < 24; ++I) {
      emitLocalGet(B, 2 + I);
      emitLocalGet(B, 2 + ((I + 7) % 24));
      B.push_back(kOpI32Xor);
      emitLocalSet(B, 2 + I);
    }
    B.push_back(kOpEnd);

    for (uint32_t Step = 0; Step < 8; ++Step) {
      emitLocalGet(B, 2 + Step);
      emitLocalGet(B, 26 + Step);
      B.push_back(kOpCall);
      writeU32(B, HelperIdxs[Step * 4]);
      emitLocalSet(B, 26 + ((Step + 1) % 16));
    }

    // Combine all 48 live locals into result
    emitI64Const(B, 0);
    for (uint32_t I = 0; I < 24; ++I) {
      emitLocalGet(B, 2 + I);
      B.push_back(kOpI64ExtendI32U);
      B.push_back(kOpI64Xor);
    }
    for (uint32_t I = 0; I < 16; ++I) {
      emitLocalGet(B, 26 + I);
      B.push_back(kOpI64Add);
    }
    for (uint32_t I = 0; I < 8; ++I) {
      emitLocalGet(B, 42 + I);
      B.push_back(kOpI64ReinterpretF64);
      B.push_back(kOpI64Xor);
    }
    M.addFunc(std::move(F));
  }

  const auto Wasm = M.finish();
  auto Engines = buildAllEngineSlots();
  std::vector<TypedValue> Args = {
      TypedValue(UntypedValue(int32_t(0x13579bdf)), WASMType::I32),
      TypedValue(UntypedValue(int64_t(0x0123456789abcdefLL)), WASMType::I64),
  };
  const auto Expected =
      runModuleOnEngine(*Engines[0], "cve_hp_ref", Wasm, "high_pressure", Args,
                        1000000ULL, false, 1);
  for (size_t E = 1; E < Engines.size(); ++E) {
    const auto Got =
        runModuleOnEngine(*Engines[E], "cve_hp_cand", Wasm, "high_pressure",
                          Args, 1000000ULL, false, 1);
    assertSnapshotsMatch(Expected, Got,
                         "high_pressure engine=" + Engines[E]->Label);
  }
}

TEST(WasmOptDiff, CVERegression_FPUNaNAndTruncEdgeCases) {
  using namespace wasm_gen;
  ModuleBuilder M;

  // fpu_edge(f32_bits: i32, f64_bits: i64, op_sel: i32) -> i64
  {
    FuncDef F;
    F.Name = "fpu_edge";
    F.Params = {kI32, kI64, kI32};
    F.Results = {kI64};
    F.Locals = {{1, kF32}, {1, kF64}}; // 3: f32 tmp, 4: f64 tmp
    auto &B = F.Body;

    auto emitCanonF32 = [&] {
      emitLocalSet(B, 3);
      emitI32Const(B, static_cast<int32_t>(0x7fc00000u));
      emitLocalGet(B, 3);
      B.push_back(kOpI32ReinterpretF32);
      emitLocalGet(B, 3);
      emitLocalGet(B, 3);
      B.push_back(kOpF32Ne);
      B.push_back(kOpSelect);
      B.push_back(kOpI64ExtendI32U);
    };
    auto emitCanonF64 = [&] {
      emitLocalSet(B, 4);
      emitI64Const(B, static_cast<int64_t>(0x7ff8000000000000ULL));
      emitLocalGet(B, 4);
      B.push_back(kOpI64ReinterpretF64);
      emitLocalGet(B, 4);
      emitLocalGet(B, 4);
      B.push_back(kOpF64Ne);
      B.push_back(kOpSelect);
    };

    auto emitCase = [&](int32_t OpSel, auto &&EmitBody) {
      emitLocalGet(B, 2);
      emitI32Const(B, OpSel);
      B.push_back(kOpI32Eq);
      B.push_back(kOpIf);
      B.push_back(kI64);
      EmitBody();
      B.push_back(kOpElse);
    };

    emitCase(0, [&] {
      // canon(f32.min(-0.0, f32_bits)) | (canon(f32.max(+0.0, f32_bits)) << 32)
      emitF32Bits(B, 0x80000000u);
      emitLocalGet(B, 0);
      B.push_back(kOpF32ReinterpretI32);
      B.push_back(kOpF32Min);
      emitCanonF32();
      emitF32Bits(B, 0x00000000u);
      emitLocalGet(B, 0);
      B.push_back(kOpF32ReinterpretI32);
      B.push_back(kOpF32Max);
      emitCanonF32();
      emitI64Const(B, 32);
      B.push_back(kOpI64Shl);
      B.push_back(kOpI64Or);
    });
    emitCase(1, [&] {
      // f64.copysign(f64_bits, -1.0) ^ canon(f64.min(f64_bits, 1.0))
      emitLocalGet(B, 1);
      B.push_back(kOpF64ReinterpretI64);
      emitF64Bits(B, 0xbff0000000000000ULL);
      B.push_back(kOpF64Copysign);
      B.push_back(kOpI64ReinterpretF64);
      emitLocalGet(B, 1);
      B.push_back(kOpF64ReinterpretI64);
      emitF64Bits(B, 0x3ff0000000000000ULL);
      B.push_back(kOpF64Min);
      emitCanonF64();
      B.push_back(kOpI64Xor);
    });
    emitCase(2, [&] {
      emitLocalGet(B, 0);
      B.push_back(kOpF32ReinterpretI32);
      B.push_back(kOpI32TruncF32S);
      B.push_back(kOpI64ExtendI32S);
    });
    emitCase(3, [&] {
      emitLocalGet(B, 0);
      B.push_back(kOpF32ReinterpretI32);
      B.push_back(kOpI32TruncF32U);
      B.push_back(kOpI64ExtendI32U);
    });
    emitCase(4, [&] {
      emitLocalGet(B, 1);
      B.push_back(kOpF64ReinterpretI64);
      B.push_back(kOpI64TruncF64S);
    });
    emitCase(5, [&] {
      emitLocalGet(B, 1);
      B.push_back(kOpF64ReinterpretI64);
      B.push_back(kOpI64TruncF64U);
    });
    emitI64Const(B, 0);
    for (int I = 0; I < 6; ++I) {
      B.push_back(kOpEnd);
    }
    M.addFunc(std::move(F));
  }

  const auto Wasm = M.finish();
  auto Engines = buildAllEngineSlots();

  struct Case {
    uint32_t F32Bits;
    uint64_t F64Bits;
    int32_t OpSel;
  };
  const Case Cases[] = {
      {0x00000000u, 0ULL, 0},         // +0.0 vs -0.0 min/max
      {0x80000000u, 0ULL, 0},         // -0.0 vs +0.0 min/max
      {0x7fc00055u, 0ULL, 0},         // quiet NaN payload
      {0x7f800001u, 0ULL, 0},         // signaling NaN
      {0u, 0x7ff8000000001234ULL, 1}, // f64 qNaN copysign + min
      {0u, 0x8000000000000000ULL, 1}, // f64 -0.0 copysign + min
      {0xcf000000u, 0ULL, 2},         // -2147483648.0f -> INT32_MIN
      {0x4effffffu, 0ULL, 2},         // 2147483520.0f -> OK
      {0x4f000000u, 0ULL, 2},         // 2147483648.0f -> overflow trap!
      {0x7fc00000u, 0ULL, 2},         // NaN -> invalid conv trap!
      {0xbf7fffffu, 0ULL, 3},         // -0.99999994f -> 0u (OK!)
      {0xbf800000u, 0ULL, 3},         // -1.0f -> u32 overflow trap!
      {0x4f7fffffu, 0ULL, 3},         // 4294967040.0f -> OK
      {0x4f800000u, 0ULL, 3},         // 4294967296.0f -> u32 overflow trap!
      {0u, 0xc3e0000000000000ULL, 4}, // -2^63 -> INT64_MIN
      {0u, 0x43e0000000000000ULL, 4}, // +2^63 -> i64 overflow trap!
      {0u, 0xbfefffffffffffe0ULL, 5}, // -0.9999 -> 0u (OK!)
      {0u, 0xbff0000000000000ULL, 5}, // -1.0 -> u64 overflow trap!
      {0u, 0x43efffffffffffffULL, 5}, // near 2^64-1 -> OK!
      {0u, 0x43f0000000000000ULL, 5}, // +2^64 -> u64 overflow trap!
      {0u, 0x7ff0000000000000ULL, 5}, // +Inf -> trap!
  };

  std::vector<std::tuple<std::string, std::vector<TypedValue>, bool, uint64_t>>
      Calls;
  for (const Case &C : Cases) {
    Calls.emplace_back(
        "fpu_edge",
        std::vector<TypedValue>{
            TypedValue(UntypedValue(static_cast<int32_t>(C.F32Bits)),
                       WASMType::I32),
            TypedValue(UntypedValue(static_cast<int64_t>(C.F64Bits)),
                       WASMType::I64),
            TypedValue(UntypedValue(C.OpSel), WASMType::I32)},
        false, 1000000ULL);
  }
  const auto Expected =
      runBatchOnEngine(*Engines[0], "cve_fpu_ref", Wasm, Calls, 1);
  for (size_t E = 1; E < Engines.size(); ++E) {
    const auto Got =
        runBatchOnEngine(*Engines[E], "cve_fpu_cand", Wasm, Calls, 1);
    ASSERT_EQ(Got.size(), Expected.size());
    for (size_t I = 0; I < Expected.size(); ++I) {
      assertSnapshotsMatch(Expected[I], Got[I],
                           "fpu_edge case=" + std::to_string(I) +
                               " engine=" + Engines[E]->Label);
    }
  }
}

// Regression test for #711 WasmInliner edge interactions:
// - memory.grow & OOB trap inside inlined helper
// - caller-local non-aliasing under depth-2 inlining
// - br_if / return inside inlined callee followed by caller code
// - f32 / f64 NaN payload preservation across inlined helpers
TEST(WasmOptDiffTest, WasmInlinerEdgeInteractions) {
  using namespace wasm_gen;
  ModuleBuilder M;
  M.InitMemPages = 1;
  M.MaxMemPages = 3;

  // Func 1: helper_grow_and_load(addr, do_grow) -> i32
  uint32_t FnGrowLoad = 0;
  {
    FuncDef F;
    F.Params = {kI32, kI32};
    F.Results = {kI32};
    auto &B = F.Body;
    emitLocalGet(B, 1);
    B.push_back(kOpIf);
    B.push_back(kVoid);
    emitI32Const(B, 1);
    B.push_back(kOpMemoryGrow);
    B.push_back(0x00);
    B.push_back(kOpDrop);
    B.push_back(kOpEnd);
    emitLocalGet(B, 0);
    emitMemOp(B, kOpI32Load, 2, 0);
    FnGrowLoad = M.addFunc(std::move(F));
  }

  // Func 2: caller_grow(addr, do_grow) -> i32
  {
    FuncDef F;
    F.Name = "caller_grow";
    F.Params = {kI32, kI32};
    F.Results = {kI32};
    auto &B = F.Body;
    // Store sentinel at 0 before calling helper_grow_and_load.
    emitI32Const(B, 0);
    emitI32Const(B, 0x12345678);
    emitMemOp(B, kOpI32Store, 2, 0);
    emitLocalGet(B, 0);
    emitLocalGet(B, 1);
    B.push_back(kOpCall);
    writeU32(B, FnGrowLoad);
    emitI32Const(B, 7);
    B.push_back(kOpI32Add);
    M.addFunc(std::move(F));
  }

  // Func 3: leaf_local_br(x, y) -> i32
  // Mutates its own locals 0/1 and uses br_if + return.
  uint32_t FnLeaf = 0;
  {
    FuncDef F;
    F.Params = {kI32, kI32};
    F.Results = {kI32};
    auto &B = F.Body;
    B.push_back(kOpBlock);
    B.push_back(kVoid);
    emitLocalGet(B, 0);
    emitI32Const(B, 10);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 0);
    emitLocalGet(B, 1);
    emitI32Const(B, 1);
    B.push_back(kOpI32And);
    B.push_back(kOpBrIf);
    writeU32(B, 0); // branch out of block if (y & 1) != 0
    emitLocalGet(B, 0);
    emitLocalGet(B, 1);
    B.push_back(kOpI32Xor);
    B.push_back(kOpReturn); // early return must stay inside isolated block
    B.push_back(kOpEnd);
    emitLocalGet(B, 0);
    emitI32Const(B, 3);
    B.push_back(kOpI32Mul);
    FnLeaf = M.addFunc(std::move(F));
  }

  // Func 4: mid_local_br(a, b) -> i32 (calls leaf)
  uint32_t FnMid = 0;
  {
    FuncDef F;
    F.Params = {kI32, kI32};
    F.Results = {kI32};
    F.Locals = {{1, kI32}};
    auto &B = F.Body;
    emitLocalGet(B, 0);
    emitLocalGet(B, 1);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 2);
    emitLocalGet(B, 0);
    emitLocalGet(B, 1);
    B.push_back(kOpCall);
    writeU32(B, FnLeaf);
    emitLocalGet(B, 2);
    B.push_back(kOpI32Add);
    FnMid = M.addFunc(std::move(F));
  }

  // Func 5: caller_depth2(p0, p1) -> i32 (depth-2 inlining + caller local
  // check)
  {
    FuncDef F;
    F.Name = "caller_depth2";
    F.Params = {kI32, kI32};
    F.Results = {kI32};
    auto &B = F.Body;
    emitLocalGet(B, 0);
    emitLocalGet(B, 1);
    B.push_back(kOpCall);
    writeU32(B, FnMid);
    // Caller locals 0 and 1 must be unchanged after depth-2 inlining.
    emitLocalGet(B, 0);
    emitI32Const(B, 100);
    B.push_back(kOpI32Mul);
    B.push_back(kOpI32Add);
    emitLocalGet(B, 1);
    B.push_back(kOpI32Sub);
    M.addFunc(std::move(F));
  }

  // Func 6 & 7: f32 / f64 NaN payload preservation helpers
  uint32_t FnF32Id = 0;
  uint32_t FnF64Id = 0;
  {
    FuncDef F;
    F.Params = {kF32};
    F.Results = {kF32};
    emitLocalGet(F.Body, 0);
    FnF32Id = M.addFunc(std::move(F));
  }
  {
    FuncDef F;
    F.Params = {kF64};
    F.Results = {kF64};
    emitLocalGet(F.Body, 0);
    FnF64Id = M.addFunc(std::move(F));
  }
  // Func 8: caller_fp_bits(f32_bits, f64_bits) -> i64
  {
    FuncDef F;
    F.Name = "caller_fp_bits";
    F.Params = {kI32, kI64};
    F.Results = {kI64};
    auto &B = F.Body;
    emitLocalGet(B, 0);
    B.push_back(kOpF32ReinterpretI32);
    B.push_back(kOpCall);
    writeU32(B, FnF32Id);
    B.push_back(kOpI32ReinterpretF32);
    B.push_back(kOpI64ExtendI32U);
    emitLocalGet(B, 1);
    B.push_back(kOpF64ReinterpretI64);
    B.push_back(kOpCall);
    writeU32(B, FnF64Id);
    B.push_back(kOpI64ReinterpretF64);
    B.push_back(kOpI64Xor);
    M.addFunc(std::move(F));
  }

  const auto Wasm = M.finish();
  auto Engines = buildAllEngineSlots();

  std::vector<std::tuple<std::string, std::vector<TypedValue>, bool, uint64_t>>
      Calls = {
          // Valid load without grow
          {"caller_grow",
           {TypedValue(UntypedValue(int32_t(0)), WASMType::I32),
            TypedValue(UntypedValue(int32_t(0)), WASMType::I32)},
           false,
           1000000ULL},
          // OOB trap inside inlined helper before grow
          {"caller_grow",
           {TypedValue(UntypedValue(int32_t(65536)), WASMType::I32),
            TypedValue(UntypedValue(int32_t(0)), WASMType::I32)},
           false,
           1000000ULL},
          // Valid load after memory.grow(1) inside inlined helper
          {"caller_grow",
           {TypedValue(UntypedValue(int32_t(65536)), WASMType::I32),
            TypedValue(UntypedValue(int32_t(1)), WASMType::I32)},
           false,
           1000000ULL},
          // Depth-2 inlining: both br_if taken (odd y) and early return (even
          // y)
          {"caller_depth2",
           {TypedValue(UntypedValue(int32_t(5)), WASMType::I32),
            TypedValue(UntypedValue(int32_t(3)), WASMType::I32)},
           false,
           1000000ULL},
          {"caller_depth2",
           {TypedValue(UntypedValue(int32_t(5)), WASMType::I32),
            TypedValue(UntypedValue(int32_t(4)), WASMType::I32)},
           false,
           1000000ULL},
          {"caller_depth2",
           {TypedValue(UntypedValue(int32_t(-7)), WASMType::I32),
            TypedValue(UntypedValue(int32_t(0)), WASMType::I32)},
           false,
           1000000ULL},
          // F32/F64 quiet NaN, signaling NaN, -0.0 bit preservation
          {"caller_fp_bits",
           {TypedValue(UntypedValue(static_cast<int32_t>(0x7fc00055u)),
                       WASMType::I32),
            TypedValue(
                UntypedValue(static_cast<int64_t>(0x7ff8000000001234ULL)),
                WASMType::I64)},
           false,
           1000000ULL},
          {"caller_fp_bits",
           {TypedValue(UntypedValue(static_cast<int32_t>(0x7f800001u)),
                       WASMType::I32),
            TypedValue(
                UntypedValue(static_cast<int64_t>(0x7ff0000000000001ULL)),
                WASMType::I64)},
           false,
           1000000ULL},
          {"caller_fp_bits",
           {TypedValue(UntypedValue(static_cast<int32_t>(0x80000000u)),
                       WASMType::I32),
            TypedValue(
                UntypedValue(static_cast<int64_t>(0x8000000000000000ULL)),
                WASMType::I64)},
           false,
           1000000ULL},
      };

  const auto Expected =
      runBatchOnEngine(*Engines[0], "w7_inliner_ref", Wasm, Calls, 1);
  for (size_t E = 1; E < Engines.size(); ++E) {
    const auto Got =
        runBatchOnEngine(*Engines[E], "w7_inliner_cand", Wasm, Calls, 1);
    ASSERT_EQ(Got.size(), Expected.size());
    for (size_t I = 0; I < Expected.size(); ++I) {
      assertSnapshotsMatch(Expected[I], Got[I],
                           "inliner case=" + std::to_string(I) +
                               " engine=" + Engines[E]->Label);
    }
  }
}

// Regression test for #707 MIRLoopOpt aliasing vs non-aliasing invariant FP
// load hoisting, including 1-element boundary overlap and n=0 OOB safety.
TEST(WasmOptDiffTest, MIRLoopOptInvariantFPLoadAliasing) {
  using namespace wasm_gen;
  ModuleBuilder M;
  M.InitMemPages = 1;
  M.MaxMemPages = 1;

  // fp_loop_alias(src, dst, n) -> i64 (bit pattern of f64 accumulator)
  // Initializes memory[0..256) with deterministic f64 values, then loops
  // i = 0..n-1:
  //   acc += f64.load(src)
  //   f64.store(dst + i*8, acc)
  {
    FuncDef F;
    F.Name = "fp_loop_alias";
    F.Params = {kI32, kI32, kI32};
    F.Results = {kI64};
    F.Locals = {{1, kI32}, {1, kF64}}; // local 3: i, local 4: acc
    auto &B = F.Body;

    // Seed memory[0..256) with (k + 1) as f64.
    B.push_back(kOpLoop);
    B.push_back(kVoid);
    emitLocalGet(B, 3);
    emitI32Const(B, 3);
    B.push_back(kOpI32Shl);
    emitLocalGet(B, 3);
    emitI32Const(B, 1);
    B.push_back(kOpI32Add);
    B.push_back(kOpF64ConvertI32S);
    emitMemOp(B, kOpF64Store, 3, 0);
    emitLocalGet(B, 3);
    emitI32Const(B, 1);
    B.push_back(kOpI32Add);
    emitLocalTee(B, 3);
    emitI32Const(B, 32);
    B.push_back(kOpI32LtU);
    B.push_back(kOpBrIf);
    writeU32(B, 0);
    B.push_back(kOpEnd);

    // Reset i = 0, acc = 0.0
    emitI32Const(B, 0);
    emitLocalSet(B, 3);
    emitF64Bits(B, 0ULL);
    emitLocalSet(B, 4);

    // Main counted loop guarded by i <u n
    B.push_back(kOpBlock);
    B.push_back(kVoid);
    emitLocalGet(B, 3);
    emitLocalGet(B, 2);
    B.push_back(kOpI32GeU);
    B.push_back(kOpBrIf);
    writeU32(B, 0);

    B.push_back(kOpLoop);
    B.push_back(kVoid);
    // acc += f64.load(src)
    emitLocalGet(B, 4);
    emitLocalGet(B, 0);
    emitMemOp(B, kOpF64Load, 3, 0);
    B.push_back(kOpF64Add);
    emitLocalSet(B, 4);
    // f64.store(dst + i*8, acc)
    emitLocalGet(B, 1);
    emitLocalGet(B, 3);
    emitI32Const(B, 3);
    B.push_back(kOpI32Shl);
    B.push_back(kOpI32Add);
    emitLocalGet(B, 4);
    emitMemOp(B, kOpF64Store, 3, 0);
    emitLocalGet(B, 3);
    emitI32Const(B, 1);
    B.push_back(kOpI32Add);
    emitLocalTee(B, 3);
    emitLocalGet(B, 2);
    B.push_back(kOpI32LtU);
    B.push_back(kOpBrIf);
    writeU32(B, 0);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);

    emitLocalGet(B, 4);
    B.push_back(kOpI64ReinterpretF64);
    M.addFunc(std::move(F));
  }

  const auto Wasm = M.finish();
  auto Engines = buildAllEngineSlots();

  struct Case {
    int32_t Src;
    int32_t Dst;
    int32_t N;
  };
  const Case Cases[] = {
      {0, 64, 8},     // disjoint non-overlapping
      {56, 64, 8},    // adjacent non-overlapping [56,64) vs [64,128)
      {64, 64, 8},    // overlap at first element
      {120, 64, 8},   // overlap at last element [120,128) vs [64,128)
      {68, 64, 8},    // partial byte overlap [68,76) vs [64,128)
      {128, 64, 8},   // adjacent right non-overlapping [128,136) vs [64,128)
      {65532, 64, 0}, // OOB src with n=0 must NOT trap
      {65532, 64, 1}, // OOB src with n=1 MUST trap
  };

  std::vector<std::tuple<std::string, std::vector<TypedValue>, bool, uint64_t>>
      Calls;
  for (const Case &C : Cases) {
    Calls.emplace_back(
        "fp_loop_alias",
        std::vector<TypedValue>{TypedValue(UntypedValue(C.Src), WASMType::I32),
                                TypedValue(UntypedValue(C.Dst), WASMType::I32),
                                TypedValue(UntypedValue(C.N), WASMType::I32)},
        false, 1000000ULL);
  }

  const auto Expected =
      runBatchOnEngine(*Engines[0], "w7_loopopt_ref", Wasm, Calls, 1);
  for (size_t E = 1; E < Engines.size(); ++E) {
    const auto Got =
        runBatchOnEngine(*Engines[E], "w7_loopopt_cand", Wasm, Calls, 1);
    ASSERT_EQ(Got.size(), Expected.size());
    for (size_t I = 0; I < Expected.size(); ++I) {
      assertSnapshotsMatch(Expected[I], Got[I],
                           "loopopt case=" + std::to_string(I) +
                               " engine=" + Engines[E]->Label);
    }
  }
}

// Regression test inspired by CVE-2026-34987 (Wasmtime Winch 32-bit
// index/offset assumption on 64-bit hosts): exercises dirty upper 32 bits via
// i64->i32 wrap, dynamic wrapping i32.add near 0xFFFFFFFF / 0x80000000, and
// large constant memarg.offset values for both loads and stores.
TEST(WasmOptDiff, CVERegression_SandboxWrap32LargeOffsetAndAdd) {
  using namespace wasm_gen;
  ModuleBuilder M;
  M.InitMemPages = 1;
  M.MaxMemPages = 1;

  // wrap32_large_off(raw64: i64, delta: i32, mode: i32) -> i64
  // Computes ea32 = i32.add(i32.wrap_i64(raw64), delta) so callers can pass
  // non-zero upper 32 bits in raw64 alongside 32-bit wraparound deltas.
  {
    FuncDef F;
    F.Name = "wrap32_large_off";
    F.Params = {kI64, kI32, kI32};
    F.Results = {kI64};
    F.Locals = {{1, kI32}}; // 3: ea32
    auto &B = F.Body;
    emitLocalGet(B, 0);
    B.push_back(kOpI32WrapI64);
    emitLocalGet(B, 1);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 3);

    auto emitMode = [&](int32_t Mode, auto &&EmitBody) {
      emitLocalGet(B, 2);
      emitI32Const(B, Mode);
      B.push_back(kOpI32Eq);
      B.push_back(kOpIf);
      B.push_back(kI64);
      EmitBody();
      B.push_back(kOpElse);
    };

    emitMode(0, [&] {
      // offset = 0x0000FFFF (last byte of page 0 when ea32 == 0)
      emitLocalGet(B, 3);
      emitMemOp(B, kOpI32Load8U, 0, 0x0000ffffu);
      B.push_back(kOpI64ExtendI32U);
    });
    emitMode(1, [&] {
      // offset = 0x00010000 (exact start of unmapped page 1 -> MUST trap)
      emitLocalGet(B, 3);
      emitMemOp(B, kOpI32Load8U, 0, 0x00010000u);
      B.push_back(kOpI64ExtendI32U);
    });
    emitMode(2, [&] {
      // offset = 0x7FFFFFFF (large positive 31-bit offset -> MUST trap)
      emitLocalGet(B, 3);
      emitMemOp(B, kOpI32Load, 2, 0x7fffffffu);
      B.push_back(kOpI64ExtendI32U);
    });
    emitMode(3, [&] {
      // offset = 0xFFFFFFFC (near 2^32; wraps in 32-bit if mishandled)
      emitLocalGet(B, 3);
      emitMemOp(B, kOpI32Load, 2, 0xfffffffcu);
      B.push_back(kOpI64ExtendI32U);
    });
    emitMode(4, [&] {
      // store with offset = 0xFFFFFFFF (MUST trap without corrupting memory)
      emitLocalGet(B, 3);
      emitI32Const(B, 0x5a);
      emitMemOp(B, kOpI32Store8, 0, 0xffffffffu);
      emitI64Const(B, 0xaa);
    });
    emitMode(5, [&] {
      // store8 at offset 0x0000FFFF (valid iff ea32 == 0)
      emitLocalGet(B, 3);
      emitI32Const(B, 0x7e);
      emitMemOp(B, kOpI32Store8, 0, 0x0000ffffu);
      emitLocalGet(B, 3);
      emitMemOp(B, kOpI32Load8U, 0, 0x0000ffffu);
      B.push_back(kOpI64ExtendI32U);
    });
    emitI64Const(B, 0);
    for (int I = 0; I < 6; ++I) {
      B.push_back(kOpEnd);
    }
    M.addFunc(std::move(F));
  }

  const auto Wasm = M.finish();
  auto Engines = buildAllEngineSlots();

  struct Case {
    uint64_t Raw64;
    uint32_t Delta;
    int32_t Mode;
  };
  const Case Cases[] = {
      {0xdeadbeef00000000ULL, 0u, 0},          // ea32=0, off=0xFFFF -> OK
      {0xdeadbeef80000000ULL, 0x80000000u, 0}, // wraps to 0, off=0xFFFF -> OK
      {0xffffffffffffffffULL, 1u, 0},          // wraps to 0, off=0xFFFF -> OK
      {0xcafebabe00000000ULL, 1u, 0},          // ea32=1, off=0xFFFF -> trap
      {0xdeadbeef00000000ULL, 0u, 1},          // ea32=0, off=0x10000 -> trap
      {0xdeadbeef80000000ULL, 0x80000000u,
       1},                            // wraps to 0, off=0x10000 -> trap
      {0xdeadbeef80000001ULL, 0u, 2}, // high-bit ea32 + 0x7FFFFFFF -> trap
      {0xdeadbeef00000004ULL, 0u, 3}, // 4 + 0xFFFFFFFC == 2^32 -> trap
      {0xdeadbeef00000001ULL, 0u, 4}, // store 1 + 0xFFFFFFFF == 2^32 -> trap
      {0xdeadbeef00000000ULL, 0u, 4}, // store 0 + 0xFFFFFFFF -> trap
      {0xdeadbeef80000000ULL, 0x80000000u, 5}, // store8 wraps to 0xFFFF -> OK
      {0xdeadbeeff0000000ULL, 0x10000001u,
       5}, // store8 wraps to 0x10000 -> trap
  };

  std::vector<std::tuple<std::string, std::vector<TypedValue>, bool, uint64_t>>
      Calls;
  for (const Case &C : Cases) {
    Calls.emplace_back(
        "wrap32_large_off",
        std::vector<TypedValue>{
            TypedValue(UntypedValue(static_cast<int64_t>(C.Raw64)),
                       WASMType::I64),
            TypedValue(UntypedValue(static_cast<int32_t>(C.Delta)),
                       WASMType::I32),
            TypedValue(UntypedValue(C.Mode), WASMType::I32)},
        true, 1000000ULL);
  }

  const auto Expected =
      runBatchOnEngine(*Engines[0], "w8_wrap32_ref", Wasm, Calls, 1);
  for (size_t E = 1; E < Engines.size(); ++E) {
    const auto Got =
        runBatchOnEngine(*Engines[E], "w8_wrap32_cand", Wasm, Calls, 1);
    ASSERT_EQ(Got.size(), Expected.size());
    for (size_t I = 0; I < Expected.size(); ++I) {
      assertSnapshotsMatch(Expected[I], Got[I],
                           "wrap32_large_off case=" + std::to_string(I) +
                               " engine=" + Engines[E]->Label);
    }
  }
}

// Verifies memory.grow failure (max pages exceeded and huge deltas),
// memory.size invariance after failure, and subsequent exact-boundary
// load/store traps across all engines.
TEST(WasmOptDiff, CVERegression_MemoryGrowMaxExceededAndSizeChecks) {
  using namespace wasm_gen;
  ModuleBuilder M;
  M.InitMemPages = 1;
  M.MaxMemPages = 2;

  // grow_fail_and_probe(delta1: i32, delta2: i32, probe: i32, do_store: i32) ->
  // i64
  {
    FuncDef F;
    F.Name = "grow_fail_and_probe";
    F.Params = {kI32, kI32, kI32, kI32};
    F.Results = {kI64};
    F.Locals = {{4, kI32}}; // 4: r1, 5: r2, 6: sz, 7: val
    auto &B = F.Body;

    emitLocalGet(B, 0);
    B.push_back(kOpMemoryGrow);
    B.push_back(0x00);
    emitLocalSet(B, 4);

    emitLocalGet(B, 1);
    B.push_back(kOpMemoryGrow);
    B.push_back(0x00);
    emitLocalSet(B, 5);

    B.push_back(kOpMemorySize);
    B.push_back(0x00);
    emitLocalSet(B, 6);

    emitLocalGet(B, 3);
    B.push_back(kOpIf);
    B.push_back(kVoid);
    emitLocalGet(B, 2);
    emitI32Const(B, 0xa5);
    emitMemOp(B, kOpI32Store8, 0, 0);
    B.push_back(kOpEnd);

    emitLocalGet(B, 2);
    emitMemOp(B, kOpI32Load8U, 0, 0);
    emitLocalSet(B, 7);

    // Pack (r1 & 0xff) | ((r2 & 0xff) << 8) | ((sz & 0xff) << 16) | ((val &
    // 0xff) << 24)
    emitLocalGet(B, 4);
    emitI32Const(B, 0xff);
    B.push_back(kOpI32And);
    emitLocalGet(B, 5);
    emitI32Const(B, 0xff);
    B.push_back(kOpI32And);
    emitI32Const(B, 8);
    B.push_back(kOpI32Shl);
    B.push_back(kOpI32Or);
    emitLocalGet(B, 6);
    emitI32Const(B, 0xff);
    B.push_back(kOpI32And);
    emitI32Const(B, 16);
    B.push_back(kOpI32Shl);
    B.push_back(kOpI32Or);
    emitLocalGet(B, 7);
    emitI32Const(B, 0xff);
    B.push_back(kOpI32And);
    emitI32Const(B, 24);
    B.push_back(kOpI32Shl);
    B.push_back(kOpI32Or);
    B.push_back(kOpI64ExtendI32U);
    M.addFunc(std::move(F));
  }

  const auto Wasm = M.finish();
  auto Engines = buildAllEngineSlots();

  struct Case {
    uint32_t D1;
    uint32_t D2;
    uint32_t Probe;
    int32_t DoStore;
  };
  const Case Cases[] = {
      {1u, 1u, 131071u, 1}, // grow 1->2 ok, grow 2->3 fail(-1), size=2,
                            // store/load last valid byte OK
      {1u, 1u, 131072u,
       0}, // grow 1->2 ok, grow 2->3 fail(-1), size=2, load 1 past end -> trap
      {1u, 1u, 131072u, 1}, // store 1 past end -> trap
      {1u, 0xffffffffu, 131071u,
       1}, // huge unsigned delta -1 fails(-1), size stays 2, last byte OK
      {1u, 0x7fffffffu, 131072u,
       0}, // INT32_MAX delta fails(-1), size stays 2, 131072 -> trap
      {65536u, 0u, 65535u,
       1}, // first grow fails(-1), size stays 1, last byte of page 0 OK
      {65536u, 0u, 65536u,
       0}, // first grow fails(-1), size stays 1, 65536 -> trap
      {0xffffffffu, 1u, 131071u,
       0}, // first fails(-1), second succeeds(1->2), 131071 OK
  };

  std::vector<std::tuple<std::string, std::vector<TypedValue>, bool, uint64_t>>
      Calls;
  for (const Case &C : Cases) {
    Calls.emplace_back(
        "grow_fail_and_probe",
        std::vector<TypedValue>{
            TypedValue(UntypedValue(static_cast<int32_t>(C.D1)), WASMType::I32),
            TypedValue(UntypedValue(static_cast<int32_t>(C.D2)), WASMType::I32),
            TypedValue(UntypedValue(static_cast<int32_t>(C.Probe)),
                       WASMType::I32),
            TypedValue(UntypedValue(C.DoStore), WASMType::I32)},
        true, 1000000ULL);
  }

  const auto Expected =
      runBatchOnEngine(*Engines[0], "w8_growmax_ref", Wasm, Calls, 1);
  for (size_t E = 1; E < Engines.size(); ++E) {
    const auto Got =
        runBatchOnEngine(*Engines[E], "w8_growmax_cand", Wasm, Calls, 1);
    ASSERT_EQ(Got.size(), Expected.size());
    for (size_t I = 0; I < Expected.size(); ++I) {
      assertSnapshotsMatch(Expected[I], Got[I],
                           "grow_fail_and_probe case=" + std::to_string(I) +
                               " engine=" + Engines[E]->Label);
    }
  }
}

// MVP-compatible byte-loop memory.fill / memory.copy boundary tests (DTVM
// disables 0xFC bulk-memory opcodes; loops also exercise MIRLoopIdiom
// lowering): zero-length at exact end-of-memory vs 1 byte past, straddling OOB,
// overlapping forward/backward/identical copies, and huge len wrap32 edges.
TEST(WasmOptDiff, CVERegression_BulkFillAndCopyBoundaryLoops) {
  using namespace wasm_gen;
  ModuleBuilder M;
  M.InitMemPages = 1;
  M.MaxMemPages = 1;

  // fill_loop(dst: i32, val: i32, len: i32) -> i64
  {
    FuncDef F;
    F.Name = "fill_loop";
    F.Params = {kI32, kI32, kI32};
    F.Results = {kI64};
    F.Locals = {{1, kI32}}; // 3: i
    auto &B = F.Body;
    B.push_back(kOpBlock);
    B.push_back(kVoid);
    B.push_back(kOpLoop);
    B.push_back(kVoid);
    emitLocalGet(B, 3);
    emitLocalGet(B, 2);
    B.push_back(kOpI32GeU);
    B.push_back(kOpBrIf);
    writeU32(B, 1);
    emitLocalGet(B, 0);
    emitLocalGet(B, 3);
    B.push_back(kOpI32Add);
    emitLocalGet(B, 1);
    emitMemOp(B, kOpI32Store8, 0, 0);
    emitLocalGet(B, 3);
    emitI32Const(B, 1);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 3);
    B.push_back(kOpBr);
    writeU32(B, 0);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);
    emitLocalGet(B, 3);
    B.push_back(kOpI64ExtendI32U);
    M.addFunc(std::move(F));
  }

  // copy_loop(dst: i32, src: i32, len: i32) -> i64
  // Handles overlap via memmove direction selection.
  {
    FuncDef F;
    F.Name = "copy_loop";
    F.Params = {kI32, kI32, kI32};
    F.Results = {kI64};
    F.Locals = {{1, kI32}}; // 3: i
    auto &B = F.Body;
    emitLocalGet(B, 0);
    emitLocalGet(B, 1);
    B.push_back(kOpI32LeU);
    B.push_back(kOpIf);
    B.push_back(kVoid);
    // Forward copy
    B.push_back(kOpBlock);
    B.push_back(kVoid);
    B.push_back(kOpLoop);
    B.push_back(kVoid);
    emitLocalGet(B, 3);
    emitLocalGet(B, 2);
    B.push_back(kOpI32GeU);
    B.push_back(kOpBrIf);
    writeU32(B, 1);
    emitLocalGet(B, 0);
    emitLocalGet(B, 3);
    B.push_back(kOpI32Add);
    emitLocalGet(B, 1);
    emitLocalGet(B, 3);
    B.push_back(kOpI32Add);
    emitMemOp(B, kOpI32Load8U, 0, 0);
    emitMemOp(B, kOpI32Store8, 0, 0);
    emitLocalGet(B, 3);
    emitI32Const(B, 1);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 3);
    B.push_back(kOpBr);
    writeU32(B, 0);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);
    B.push_back(kOpElse);
    // Backward copy
    emitLocalGet(B, 2);
    emitLocalSet(B, 3);
    B.push_back(kOpBlock);
    B.push_back(kVoid);
    B.push_back(kOpLoop);
    B.push_back(kVoid);
    emitLocalGet(B, 3);
    B.push_back(kOpI32Eqz);
    B.push_back(kOpBrIf);
    writeU32(B, 1);
    emitLocalGet(B, 3);
    emitI32Const(B, 1);
    B.push_back(kOpI32Sub);
    emitLocalTee(B, 3);
    emitLocalGet(B, 0);
    B.push_back(kOpI32Add);
    emitLocalGet(B, 1);
    emitLocalGet(B, 3);
    B.push_back(kOpI32Add);
    emitMemOp(B, kOpI32Load8U, 0, 0);
    emitMemOp(B, kOpI32Store8, 0, 0);
    B.push_back(kOpBr);
    writeU32(B, 0);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);
    emitLocalGet(B, 2);
    B.push_back(kOpI64ExtendI32U);
    M.addFunc(std::move(F));
  }

  const auto Wasm = M.finish();
  auto Engines = buildAllEngineSlots();

  std::vector<std::tuple<std::string, std::vector<TypedValue>, bool, uint64_t>>
      Calls;
  auto addCall = [&](const char *Name, uint32_t A, uint32_t B, uint32_t C) {
    Calls.emplace_back(
        Name,
        std::vector<TypedValue>{
            TypedValue(UntypedValue(static_cast<int32_t>(A)), WASMType::I32),
            TypedValue(UntypedValue(static_cast<int32_t>(B)), WASMType::I32),
            TypedValue(UntypedValue(static_cast<int32_t>(C)), WASMType::I32)},
        true, 1000000ULL);
  };

  // fill_loop edge cases
  addCall("fill_loop", 65536u, 0x33u, 0u); // zero-len at exact end -> OK
  addCall("fill_loop", 65537u, 0x33u, 0u); // zero-len 1 byte past -> OK
  addCall("fill_loop", 65535u, 0x44u, 1u); // last valid byte -> OK
  addCall("fill_loop", 65536u, 0x44u, 1u); // 1 byte past end -> trap
  addCall("fill_loop", 65535u, 0x55u, 2u); // straddles end -> trap
  addCall("fill_loop", 65532u, 0x66u, 0xffffffffu); // huge wrap32 len -> trap

  // copy_loop edge cases
  addCall("copy_loop", 65536u, 65536u, 0u);    // zero-len at exact end -> OK
  addCall("copy_loop", 65537u, 65536u, 0u);    // zero-len 1 byte past -> OK
  addCall("copy_loop", 128u, 128u, 64u);       // identical overlap -> OK
  addCall("copy_loop", 132u, 128u, 64u);       // backward overlap -> OK
  addCall("copy_loop", 128u, 132u, 64u);       // forward overlap -> OK
  addCall("copy_loop", 65535u, 0u, 2u);        // dst straddles end -> trap
  addCall("copy_loop", 0u, 65535u, 2u);        // src straddles end -> trap
  addCall("copy_loop", 10u, 20u, 0xfffffff0u); // huge wrap32 len -> trap

  const auto Expected =
      runBatchOnEngine(*Engines[0], "w8_bulk_ref", Wasm, Calls, 1);
  for (size_t E = 1; E < Engines.size(); ++E) {
    const auto Got =
        runBatchOnEngine(*Engines[E], "w8_bulk_cand", Wasm, Calls, 1);
    ASSERT_EQ(Got.size(), Expected.size());
    for (size_t I = 0; I < Expected.size(); ++I) {
      assertSnapshotsMatch(Expected[I], Got[I],
                           "bulk_loop case=" + std::to_string(I) +
                               " engine=" + Engines[E]->Label);
    }
  }
}

// Verifies call_indirect table bounds traps, null funcref traps, and signature
// mismatch traps match identically across all engines.
TEST(WasmOptDiff, CVERegression_CallIndirectBoundsNullAndSigMismatch) {
  using namespace wasm_gen;
  ModuleBuilder M;
  M.HasTable = true;
  M.TableInitSize = 4;
  M.TableMaxSize = 4;

  // Func 1: (i32) -> i32
  uint32_t FnI32 = 0;
  {
    FuncDef F;
    F.Params = {kI32};
    F.Results = {kI32};
    emitLocalGet(F.Body, 0);
    emitI32Const(F.Body, 17);
    F.Body.push_back(kOpI32Mul);
    emitI32Const(F.Body, 3);
    F.Body.push_back(kOpI32Add);
    FnI32 = M.addFunc(std::move(F));
  }

  // Func 2: (i64) -> i64
  uint32_t FnI64 = 0;
  {
    FuncDef F;
    F.Params = {kI64};
    F.Results = {kI64};
    emitLocalGet(F.Body, 0);
    emitI64Const(F.Body, 0x11223344ULL);
    F.Body.push_back(kOpI64Xor);
    FnI64 = M.addFunc(std::move(F));
  }

  // Populate table[0] = FnI32, table[1] = FnI64; table[2], table[3] stay null.
  M.Elements.push_back({0u, {FnI32, FnI64}});

  // Func 3: dispatch_i32(tbl_idx: i32, arg: i32) -> i32
  {
    FuncDef F;
    F.Name = "dispatch_i32";
    F.Params = {kI32, kI32};
    F.Results = {kI32};
    emitLocalGet(F.Body, 1);
    emitLocalGet(F.Body, 0);
    F.Body.push_back(kOpCallIndirect);
    writeU32(F.Body, FnI32); // type index == func index in ModuleBuilder
    writeU32(F.Body, 0);     // table index 0
    M.addFunc(std::move(F));
  }

  // Func 4: dispatch_i64(tbl_idx: i32, arg: i64) -> i64
  {
    FuncDef F;
    F.Name = "dispatch_i64";
    F.Params = {kI32, kI64};
    F.Results = {kI64};
    emitLocalGet(F.Body, 1);
    emitLocalGet(F.Body, 0);
    F.Body.push_back(kOpCallIndirect);
    writeU32(F.Body, FnI64);
    writeU32(F.Body, 0);
    M.addFunc(std::move(F));
  }

  const auto Wasm = M.finish();
  auto Engines = buildAllEngineSlots();

  std::vector<std::tuple<std::string, std::vector<TypedValue>, bool, uint64_t>>
      Calls = {
          // Valid i32 call_indirect at table[0]
          {"dispatch_i32",
           {TypedValue(UntypedValue(int32_t(0)), WASMType::I32),
            TypedValue(UntypedValue(int32_t(5)), WASMType::I32)},
           false,
           1000000ULL},
          // Signature mismatch: table[1] is (i64)->i64
          {"dispatch_i32",
           {TypedValue(UntypedValue(int32_t(1)), WASMType::I32),
            TypedValue(UntypedValue(int32_t(5)), WASMType::I32)},
           false,
           1000000ULL},
          // Null funcref at table[2] and table[3]
          {"dispatch_i32",
           {TypedValue(UntypedValue(int32_t(2)), WASMType::I32),
            TypedValue(UntypedValue(int32_t(5)), WASMType::I32)},
           false,
           1000000ULL},
          {"dispatch_i32",
           {TypedValue(UntypedValue(int32_t(3)), WASMType::I32),
            TypedValue(UntypedValue(int32_t(5)), WASMType::I32)},
           false,
           1000000ULL},
          // Table OOB: 4, -1, 0x7FFFFFFF
          {"dispatch_i32",
           {TypedValue(UntypedValue(int32_t(4)), WASMType::I32),
            TypedValue(UntypedValue(int32_t(5)), WASMType::I32)},
           false,
           1000000ULL},
          {"dispatch_i32",
           {TypedValue(UntypedValue(int32_t(-1)), WASMType::I32),
            TypedValue(UntypedValue(int32_t(5)), WASMType::I32)},
           false,
           1000000ULL},
          {"dispatch_i32",
           {TypedValue(UntypedValue(int32_t(0x7fffffff)), WASMType::I32),
            TypedValue(UntypedValue(int32_t(5)), WASMType::I32)},
           false,
           1000000ULL},
          // Valid i64 call_indirect at table[1]
          {"dispatch_i64",
           {TypedValue(UntypedValue(int32_t(1)), WASMType::I32),
            TypedValue(UntypedValue(int64_t(0x55aa)), WASMType::I64)},
           false,
           1000000ULL},
          // Signature mismatch: table[0] is (i32)->i32
          {"dispatch_i64",
           {TypedValue(UntypedValue(int32_t(0)), WASMType::I32),
            TypedValue(UntypedValue(int64_t(0x55aa)), WASMType::I64)},
           false,
           1000000ULL},
          // Table OOB on i64 dispatch
          {"dispatch_i64",
           {TypedValue(UntypedValue(int32_t(4)), WASMType::I32),
            TypedValue(UntypedValue(int64_t(0x55aa)), WASMType::I64)},
           false,
           1000000ULL},
      };

  const auto Expected =
      runBatchOnEngine(*Engines[0], "w8_callind_ref", Wasm, Calls, 1);
  for (size_t E = 1; E < Engines.size(); ++E) {
    const auto Got =
        runBatchOnEngine(*Engines[E], "w8_callind_cand", Wasm, Calls, 1);
    ASSERT_EQ(Got.size(), Expected.size());
    for (size_t I = 0; I < Expected.size(); ++I) {
      assertSnapshotsMatch(Expected[I], Got[I],
                           "call_indirect case=" + std::to_string(I) +
                               " engine=" + Engines[E]->Label);
    }
  }
}

// Verifies 64-arm dense br_table boundary/default dispatch and deep recursion
// safe-depth parity plus stack-overflow trap parity across engines.
TEST(WasmOptDiff, CVERegression_DeepBrTableAndStackOverflowParity) {
  using namespace wasm_gen;
  ModuleBuilder M;

  // deep_br_table(sel: i32) -> i32 (64 cases + default)
  {
    FuncDef F;
    F.Name = "deep_br_table";
    F.Params = {kI32};
    F.Results = {kI32};
    F.Locals = {{1, kI32}}; // 1: res
    auto &B = F.Body;
    constexpr uint32_t kArms = 64;
    for (uint32_t I = 0; I < kArms + 1; ++I) {
      B.push_back(kOpBlock);
      B.push_back(kVoid);
    }
    emitLocalGet(B, 0);
    B.push_back(kOpBrTable);
    writeU32(B, kArms);
    for (uint32_t I = 0; I < kArms; ++I) {
      writeU32(B, I);
    }
    writeU32(B, kArms); // default
    for (uint32_t I = 0; I < kArms; ++I) {
      B.push_back(kOpEnd);
      emitI32Const(B, static_cast<int32_t>(I * 13 + 7));
      emitLocalSet(B, 1);
      B.push_back(kOpBr);
      writeU32(B, kArms - 1 - I);
    }
    B.push_back(kOpEnd); // default
    emitLocalGet(B, 1);
    M.addFunc(std::move(F));
  }

  // recurse(n: i32) -> i32
  uint32_t FnRecurse = static_cast<uint32_t>(M.Funcs.size());
  {
    FuncDef F;
    F.Name = "recurse";
    F.Params = {kI32};
    F.Results = {kI32};
    auto &B = F.Body;
    emitLocalGet(B, 0);
    B.push_back(kOpI32Eqz);
    B.push_back(kOpIf);
    B.push_back(kI32);
    emitI32Const(B, 0);
    B.push_back(kOpElse);
    emitLocalGet(B, 0);
    emitI32Const(B, 1);
    B.push_back(kOpI32Sub);
    B.push_back(kOpCall);
    writeU32(B, FnRecurse);
    emitLocalGet(B, 0);
    B.push_back(kOpI32Add);
    B.push_back(kOpEnd);
    M.addFunc(std::move(F));
  }

  const auto Wasm = M.finish();
  auto Engines = buildAllEngineSlots();

  std::vector<std::tuple<std::string, std::vector<TypedValue>, bool, uint64_t>>
      Calls;
  const uint32_t BrSels[] = {0u,  1u,  31u,         32u,         62u,
                             63u, 64u, 0x7fffffffu, 0x80000000u, 0xffffffffu};
  for (uint32_t S : BrSels) {
    Calls.emplace_back(
        "deep_br_table",
        std::vector<TypedValue>{
            TypedValue(UntypedValue(static_cast<int32_t>(S)), WASMType::I32)},
        false, 1000000ULL);
  }
  // Safe recursion depth returns exact triangular sum.
  Calls.emplace_back("recurse",
                     std::vector<TypedValue>{
                         TypedValue(UntypedValue(int32_t(64)), WASMType::I32)},
                     false, 1000000ULL);
  // Excessive recursion depth must trap cleanly with CallStackExhausted on
  // both interpreter and native JIT stacks (100000 fits in an 8 MB native
  // stack when each frame is 16-32 bytes).
  Calls.emplace_back("recurse",
                     std::vector<TypedValue>{TypedValue(
                         UntypedValue(int32_t(1000000)), WASMType::I32)},
                     false, 1000000ULL);

  const auto Expected =
      runBatchOnEngine(*Engines[0], "w8_brt_rec_ref", Wasm, Calls, 1);
  ASSERT_TRUE(Expected[Expected.size() - 2].Ok);
  ASSERT_EQ(Expected[Expected.size() - 2].RetBits, uint64_t(64 * 65 / 2));
  ASSERT_FALSE(Expected.back().Ok);
  ASSERT_EQ(Expected.back().Err,
            zen::common::getError(ErrorCode::CallStackExhausted).getCode());

  for (size_t E = 1; E < Engines.size(); ++E) {
    const auto Got =
        runBatchOnEngine(*Engines[E], "w8_brt_rec_cand", Wasm, Calls, 1);
    ASSERT_EQ(Got.size(), Expected.size());
    for (size_t I = 0; I < Expected.size(); ++I) {
      assertSnapshotsMatch(Expected[I], Got[I],
                           "brt_rec case=" + std::to_string(I) +
                               " engine=" + Engines[E]->Label);
    }
  }
}

// Verifies every sub-word load/store width (8/16/32/64-bit, signed and
// unsigned) at the exact last valid byte offset and straddling 1 byte past the
// end of page 0.
TEST(WasmOptDiff, CVERegression_SubWordStraddlePageBoundary) {
  using namespace wasm_gen;
  ModuleBuilder M;
  M.InitMemPages = 1;
  M.MaxMemPages = 1;

  // subword_access(addr: i32, kind: i32) -> i64
  {
    FuncDef F;
    F.Name = "subword_access";
    F.Params = {kI32, kI32};
    F.Results = {kI64};
    auto &B = F.Body;
    auto emitCase = [&](int32_t Kind, auto &&EmitBody) {
      emitLocalGet(B, 1);
      emitI32Const(B, Kind);
      B.push_back(kOpI32Eq);
      B.push_back(kOpIf);
      B.push_back(kI64);
      EmitBody();
      B.push_back(kOpElse);
    };

    emitCase(0, [&] {
      emitLocalGet(B, 0);
      emitMemOp(B, kOpI32Load8S, 0, 0);
      B.push_back(kOpI64ExtendI32S);
    });
    emitCase(1, [&] {
      emitLocalGet(B, 0);
      emitMemOp(B, kOpI32Load8U, 0, 0);
      B.push_back(kOpI64ExtendI32U);
    });
    emitCase(2, [&] {
      emitLocalGet(B, 0);
      emitMemOp(B, kOpI32Load16S, 0, 0);
      B.push_back(kOpI64ExtendI32S);
    });
    emitCase(3, [&] {
      emitLocalGet(B, 0);
      emitMemOp(B, kOpI32Load16U, 0, 0);
      B.push_back(kOpI64ExtendI32U);
    });
    emitCase(4, [&] {
      emitLocalGet(B, 0);
      emitMemOp(B, kOpI32Load, 0, 0);
      B.push_back(kOpI64ExtendI32U);
    });
    emitCase(5, [&] {
      emitLocalGet(B, 0);
      emitMemOp(B, kOpI64Load8S, 0, 0);
    });
    emitCase(6, [&] {
      emitLocalGet(B, 0);
      emitMemOp(B, kOpI64Load8U, 0, 0);
    });
    emitCase(7, [&] {
      emitLocalGet(B, 0);
      emitMemOp(B, kOpI64Load16S, 0, 0);
    });
    emitCase(8, [&] {
      emitLocalGet(B, 0);
      emitMemOp(B, kOpI64Load16U, 0, 0);
    });
    emitCase(9, [&] {
      emitLocalGet(B, 0);
      emitMemOp(B, kOpI64Load32S, 0, 0);
    });
    emitCase(10, [&] {
      emitLocalGet(B, 0);
      emitMemOp(B, kOpI64Load32U, 0, 0);
    });
    emitCase(11, [&] {
      emitLocalGet(B, 0);
      emitMemOp(B, kOpI64Load, 0, 0);
    });
    emitCase(12, [&] {
      emitLocalGet(B, 0);
      emitI32Const(B, 0x7f);
      emitMemOp(B, kOpI32Store8, 0, 0);
      emitI64Const(B, 12);
    });
    emitCase(13, [&] {
      emitLocalGet(B, 0);
      emitI32Const(B, 0x1234);
      emitMemOp(B, kOpI32Store16, 0, 0);
      emitI64Const(B, 13);
    });
    emitCase(14, [&] {
      emitLocalGet(B, 0);
      emitI32Const(B, static_cast<int32_t>(0x89abcdefu));
      emitMemOp(B, kOpI32Store, 0, 0);
      emitI64Const(B, 14);
    });
    emitCase(15, [&] {
      emitLocalGet(B, 0);
      emitI64Const(B, 0x11);
      emitMemOp(B, kOpI64Store8, 0, 0);
      emitI64Const(B, 15);
    });
    emitCase(16, [&] {
      emitLocalGet(B, 0);
      emitI64Const(B, 0x1122);
      emitMemOp(B, kOpI64Store16, 0, 0);
      emitI64Const(B, 16);
    });
    emitCase(17, [&] {
      emitLocalGet(B, 0);
      emitI64Const(B, 0x11223344);
      emitMemOp(B, kOpI64Store32, 0, 0);
      emitI64Const(B, 17);
    });
    emitCase(18, [&] {
      emitLocalGet(B, 0);
      emitI64Const(B, static_cast<int64_t>(0x0102030405060708ULL));
      emitMemOp(B, kOpI64Store, 0, 0);
      emitI64Const(B, 18);
    });
    emitI64Const(B, 0);
    for (int I = 0; I < 19; ++I) {
      B.push_back(kOpEnd);
    }
    M.addFunc(std::move(F));
  }

  const auto Wasm = M.finish();
  auto Engines = buildAllEngineSlots();

  struct OpSpec {
    int32_t Kind;
    uint32_t Width;
  };
  const OpSpec Specs[] = {
      {0, 1},  {1, 1},  {2, 2},  {3, 2},  {4, 4},  {5, 1},  {6, 1},
      {7, 2},  {8, 2},  {9, 4},  {10, 4}, {11, 8}, {12, 1}, {13, 2},
      {14, 4}, {15, 1}, {16, 2}, {17, 4}, {18, 8},
  };

  std::vector<std::tuple<std::string, std::vector<TypedValue>, bool, uint64_t>>
      Calls;
  for (const OpSpec &S : Specs) {
    // Exact last valid address (65536 - Width) -> OK
    Calls.emplace_back(
        "subword_access",
        std::vector<TypedValue>{
            TypedValue(UntypedValue(static_cast<int32_t>(65536u - S.Width)),
                       WASMType::I32),
            TypedValue(UntypedValue(S.Kind), WASMType::I32)},
        true, 1000000ULL);
    // Straddling by 1 byte past page 0 (65536 - Width + 1) -> MUST trap
    Calls.emplace_back("subword_access",
                       std::vector<TypedValue>{
                           TypedValue(UntypedValue(static_cast<int32_t>(
                                          65536u - S.Width + 1u)),
                                      WASMType::I32),
                           TypedValue(UntypedValue(S.Kind), WASMType::I32)},
                       true, 1000000ULL);
  }

  const auto Expected =
      runBatchOnEngine(*Engines[0], "w8_subword_ref", Wasm, Calls, 1);
  for (size_t I = 0; I < std::size(Specs); ++I) {
    ASSERT_TRUE(Expected[I * 2].Ok) << "kind=" << Specs[I].Kind;
    ASSERT_FALSE(Expected[I * 2 + 1].Ok) << "kind=" << Specs[I].Kind;
    ASSERT_EQ(Expected[I * 2 + 1].Err,
              zen::common::getError(ErrorCode::OutOfBoundsMemory).getCode())
        << "kind=" << Specs[I].Kind;
  }

  for (size_t E = 1; E < Engines.size(); ++E) {
    const auto Got =
        runBatchOnEngine(*Engines[E], "w8_subword_cand", Wasm, Calls, 1);
    ASSERT_EQ(Got.size(), Expected.size());
    for (size_t I = 0; I < Expected.size(); ++I) {
      assertSnapshotsMatch(Expected[I], Got[I],
                           "subword case=" + std::to_string(I) +
                               " engine=" + Engines[E]->Label);
    }
  }
}
