// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "runtime/module.h"
#include "utils/wasm.h"
#include <array>
#include <utility>

namespace zen::action {

// Each output bit is a constant XOR the parity of a subset of input bits.
// Bits 0..31 refer to parameter 0, bits 32..63 to parameter 1.
struct BitAffinePrefix {
  static constexpr unsigned MaxLocals = 4;
  static constexpr unsigned MaxDepth = 8;
  static constexpr unsigned LeafTerms = 6;
  static constexpr unsigned MaxTerms = 8;

  static bool wrapper(const runtime::CodeEntry &F) {
    const auto &S = F.Summary;
    return F.CodeSize <= 64 && S.hasGuestCall() && F.MaxBlockDepth <= 1 &&
           !S.hasLoop() && !S.hasMemoryAccess() && !S.hasMemoryGrow() &&
           !S.hasGasCharge() && !S.hasCheckedArithmetic();
  }

  static bool eligible(const runtime::CodeEntry &F) {
    const auto &S = F.Summary;
    // Emitting a term needs at most the accumulator, two inputs and a mask.
    return F.CodeSize <= 768 && F.MaxBlockDepth <= 1 && F.MaxStackSize >= 4 &&
           S.IntArithCount >= 24 && !S.hasLoop() && !S.hasGuestCall() &&
           !S.hasMemoryAccess() && !S.hasMemoryGrow() && !S.hasGasCharge() &&
           !S.hasCheckedArithmetic();
  }

private:
  using Opcode = common::Opcode;
  struct Word {
    std::array<uint64_t, 32> Rows{};
    uint32_t Bias = 0;
    // The truth value is affine when at most one bit can be nonzero.
    bool boolean(uint64_t &Row, uint32_t &Bit) const {
      uint32_t Possible = Bias;
      for (unsigned I = 0; I < 32; ++I)
        if (Rows[I])
          Possible |= 1u << I;
      if (Possible & (Possible - 1))
        return false;
      Row = Possible ? Rows[__builtin_ctz(Possible)] : 0;
      Bit = Bias != 0;
      return true;
    }
    // Equality is the inverse truth value of XOR. Reject it unless
    // that test is itself affine, including for high-bit masks.
    bool apply(uint8_t Op, const Word &B) {
      if (Op == Opcode::I32_XOR || Op == Opcode::I32_EQ) {
        Bias ^= B.Bias;
        for (unsigned I = 0; I < 32; ++I)
          Rows[I] ^= B.Rows[I];
        if (Op == Opcode::I32_EQ) {
          uint64_t Row;
          uint32_t Bit;
          if (!boolean(Row, Bit))
            return false;
          *this = Word{};
          Rows[0] = Row;
          Bias = Bit ^ 1;
        }
      } else if (Op == Opcode::I32_AND && B.constant()) {
        Bias &= B.Bias;
        for (unsigned I = 0; I < 32; ++I)
          if (!(B.Bias & (1u << I)))
            Rows[I] = 0;
      } else if ((Op == Opcode::I32_SHL || Op == Opcode::I32_SHR_U) &&
                 B.constant()) {
        unsigned S = B.Bias & 31;
        if (Op == Opcode::I32_SHL) {
          Bias <<= S;
          for (unsigned I = 32; I-- > 0;)
            Rows[I] = I < S ? 0 : Rows[I - S];
        } else {
          Bias >>= S;
          for (unsigned I = 0; I < 32; ++I)
            Rows[I] = I + S >= 32 ? 0 : Rows[I + S];
        }
      } else
        return false;
      return true;
    }

    bool constant() const { return Rows == std::array<uint64_t, 32>{}; }
  };

public:
  struct Term {
    uint64_t Mask;
    int Shift;
  };
  Term Terms[MaxTerms];
  unsigned Count = 0;
  uint32_t Bias = 0;
  uint64_t Parity = 0;
  uint32_t Broadcast = 0;

  // If every high mask B equals A & Keep, all terms can start from
  // x XOR (y & Keep). Include the parity row in the same proof.
  uint32_t commonInputMask() const {
    uint32_t Keep = Parity >> 32;
    for (unsigned I = 0; I < Count; ++I)
      Keep |= Terms[I].Mask >> 32;
    auto Matches = [Keep](uint64_t M) {
      return (uint32_t(M) & Keep) == (M >> 32);
    };
    if (!Keep || !Matches(Parity))
      return UINT32_MAX;
    for (unsigned I = 0; I < Count; ++I)
      if (!Matches(Terms[I].Mask))
        return UINT32_MAX;
    return Keep;
  }

  // Several pairs T, T << 1 can share one shift of their XOR. The
  // diagonals contain only bits with valid destinations, so even a
  // right shift in the first term cannot discard a selected bit.
  unsigned groupAdjacentShifts() {
    if (Count < 4)
      return 0;
    Term Ordered[MaxTerms];
    unsigned Pairs = 0, Used = 0;
    for (unsigned I = 0; I < Count; ++I) {
      const auto T = Terms[I];
      const uint32_t Bits = uint32_t(T.Mask) | uint32_t(T.Mask >> 32);
      if ((Used & (1u << I)) || !(Bits & (Bits - 1)))
        continue; // Single-bit terms use collectBroadcast instead.
      for (unsigned J = 0; J < Count; ++J) {
        if (!(Used & (1u << J)) && Terms[J].Mask == T.Mask &&
            Terms[J].Shift == T.Shift + 1) {
          Ordered[Pairs++] = T;
          Used |= (1u << I) | (1u << J);
          break;
        }
      }
    }
    if (Pairs < 2)
      return 0;
    unsigned N = Pairs;
    for (unsigned I = 0; I < Count; ++I)
      if (!(Used & (1u << I)))
        Ordered[N++] = Terms[I];
    Count = N;
    for (unsigned I = 0; I < Count; ++I)
      Terms[I] = Ordered[I];
    return Pairs;
  }

  // Terms with the same one-bit input can broadcast it with a single
  // multiply. The shift of each diagonal maps that bit to a distinct output.
  uint32_t collectBroadcast(unsigned J) {
    auto &T = Terms[J];
    const uint32_t Input = uint32_t(T.Mask) | uint32_t(T.Mask >> 32);
    if (!Input || (Input & (Input - 1)))
      return 0;
    const int Bit = __builtin_ctz(Input);
    uint32_t Outputs = 0;
    for (unsigned K = J + 1; K < Count; ++K) {
      if (Terms[K].Mask == T.Mask) {
        Outputs |= 1u << (Bit + Terms[K].Shift);
        Terms[K].Mask = 0;
      }
    }
    if (!Outputs)
      return 0;
    Outputs |= 1u << (Bit + T.Shift);
    T.Shift = -Bit;
    return Outputs;
  }

private:
  // Factor a repeated dense row, then group residual coefficients by
  // diagonal. All members of a diagonal have the same shift distance.
  bool factor(Word W, bool Composed) {
    Bias = W.Bias;
    if (Composed) {
      // A common parity can differ by a few bits in each output. The
      // majority minimizes the total residual weight of these three rows.
      uint64_t Dense[3]{};
      for (auto R : W.Rows)
        for (auto &D : Dense)
          if (__builtin_popcountll(R) > __builtin_popcountll(D))
            std::swap(R, D);
      Parity =
          (Dense[0] & Dense[1]) | (Dense[0] & Dense[2]) | (Dense[1] & Dense[2]);
    } else {
      unsigned Best = 1;
      for (auto R : W.Rows) {
        if (__builtin_popcountll(R) < 4)
          continue;
        unsigned N = 0;
        for (auto S : W.Rows)
          N += S == R;
        if (N > Best) {
          Best = N;
          Parity = R;
        }
      }
    }
    for (int I = 0; I < 32; ++I) {
      uint64_t R = W.Rows[I];
      if (Parity &&
          __builtin_popcountll(R ^ Parity) < __builtin_popcountll(R)) {
        R ^= Parity;
        Broadcast |= 1u << I;
      }
      while (R) {
        unsigned Bit = __builtin_ctzll(R);
        int Shift = I - int(Bit % 32);
        unsigned J = 0;
        while (J < Count && Terms[J].Shift != Shift)
          ++J;
        if (J == Count) {
          if (Count == (Composed ? MaxTerms : LeafTerms))
            return false;
          Terms[Count++] = {0, Shift};
        }
        Terms[J].Mask |= uint64_t(1) << Bit;
        R &= R - 1;
      }
    }
    return true;
  }

  // A skipped local write is harmless only if the suffix overwrites
  // the local before reading it, or the function ends first.
  static bool deadWrites(const uint8_t *P, const uint8_t *End, unsigned Dirty) {
    while (Dirty && P < End) {
      uint8_t Op = *P++;
      uint32_t Index;
      int32_t V;
      switch (Op) {
      case Opcode::GET_LOCAL:
      case Opcode::TEE_LOCAL:
      case Opcode::SET_LOCAL:
        P = utils::readSafeLEBNumber(P, End, Index);
        if (Index >= MaxLocals)
          return false;
        if (Op == Opcode::GET_LOCAL && (Dirty & (1u << Index)))
          return false;
        Dirty &= ~(1u << Index);
        break;
      case Opcode::I32_CONST:
        P = utils::readSafeLEBNumber(P, End, V);
        break;
      case Opcode::I32_AND:
      case Opcode::I32_XOR:
      case Opcode::I32_SHL:
      case Opcode::I32_SHR_U:
      case Opcode::SELECT:
        break;
      case Opcode::END:
        return P == End;
      default:
        return false;
      }
    }
    return !Dirty;
  }

  // Only a top-level wrapper may enter leaves. Each call consumes its
  // actual argument expressions, including masks and constant bits.
  struct Scan {
    unsigned Ops = 0, Calls = 0, Selects = 0;
  };
  static const uint8_t *evaluate(const runtime::CodeEntry &F,
                                 const runtime::TypeEntry &Type, Word &Result,
                                 Scan &State, const runtime::Module *Mod,
                                 const Word *Args = nullptr) {
    const bool Exact = Mod || Args;
    if (Exact && (Type.NumReturns != 1 ||
                  Type.getNativeReturnType() != common::WASMType::I32))
      return nullptr;
    unsigned Params = Type.NumParams;
    if (!Params || Params > 2 || Params + F.NumLocals > MaxLocals)
      return nullptr;
    Word Locals[MaxLocals], Stack[MaxDepth];
    for (unsigned I = 0; I < Params; ++I) {
      if (Type.getParamTypes()[I] != common::WASMType::I32)
        return nullptr;
      if (Args) {
        Locals[I] = Args[I];
        continue;
      }
      for (unsigned J = 0; J < 32; ++J)
        Locals[I].Rows[J] = uint64_t(1) << (32 * I + J);
    }
    for (unsigned I = 0; I < F.NumLocals; ++I)
      if (F.LocalTypes[I] != common::WASMType::I32)
        return nullptr;
    unsigned PrefixOps = 0;
    unsigned Depth = 0, Dirty = 0, SavedDirty = 0;
    const uint8_t *P = F.CodePtr, *End = P + F.CodeSize, *Resume = nullptr;
    while (P < End) {
      ++State.Ops;
      uint8_t Op = *P++;
      if (Exact && Op == Opcode::END && P == End && Depth == 1) {
        Result = Stack[0];
        return P - 1;
      }
      if (Mod && Op == Opcode::CALL) {
        uint32_t Index;
        P = utils::readSafeLEBNumber(P, End, Index);
        if (++State.Calls > 2 || Index == Mod->getGasFuncIdx())
          return nullptr;
        const auto *Leaf = Mod->getCodeEntry(Index);
        if (!Leaf || !eligible(*Leaf))
          return nullptr;
        const auto &Sig = *Mod->getFunctionType(Index);
        if (!Sig.NumParams || Depth < Sig.NumParams)
          return nullptr;
        Depth -= Sig.NumParams;
        Word Value;
        if (!evaluate(*Leaf, Sig, Value, State, nullptr, Stack + Depth))
          return nullptr;
        Stack[Depth++] = Value;
      } else if (Op == Opcode::I32_CONST) {
        if (Depth == MaxDepth)
          break;
        int32_t V;
        P = utils::readSafeLEBNumber(P, End, V);
        Stack[Depth++] = Word{{}, uint32_t(V)};
      } else if (Op == Opcode::GET_LOCAL || Op == Opcode::TEE_LOCAL ||
                 Op == Opcode::SET_LOCAL) {
        uint32_t Index;
        P = utils::readSafeLEBNumber(P, End, Index);
        if (Index >= Params + F.NumLocals)
          return nullptr;
        if (Op == Opcode::GET_LOCAL) {
          if (Depth == MaxDepth)
            break;
          Stack[Depth++] = Locals[Index];
        } else {
          if (!Depth)
            return nullptr;
          Dirty |= 1u << Index;
          Locals[Index] = Stack[Depth - 1];
          if (Op == Opcode::SET_LOCAL)
            --Depth;
        }
      } else if (Op == Opcode::SELECT) {
        if (Depth < 3)
          return nullptr;
        const Word &C = Stack[--Depth];
        const Word &B = Stack[--Depth];
        Word &A = Stack[Depth - 1];
        uint64_t Row;
        uint32_t Bit;
        // select(A, B, C) = B XOR (C ? (A XOR B) : 0).
        // Equal rows make the difference a constant mask.
        if (A.Rows != B.Rows || !C.boolean(Row, Bit))
          break;
        uint32_t Delta = A.Bias ^ B.Bias;
        if (!Bit)
          A.Bias = B.Bias;
        for (unsigned I = 0; I < 32; ++I)
          if (Delta & (1u << I))
            A.Rows[I] ^= Row;
        if (++State.Selects >= 4 && !Exact && Depth == 1) {
          Result = A;
          Resume = P;
          PrefixOps = State.Ops;
          SavedDirty = Dirty;
        }
      } else {
        if (Depth < 2)
          break;
        const Word &B = Stack[--Depth];
        Word &A = Stack[Depth - 1];
        if (!A.apply(Op, B))
          break;
      }
    }
    if (Exact || !Resume || !deadWrites(Resume, End, SavedDirty))
      return nullptr;
    State.Ops = PrefixOps;
    return Resume;
  }

public:
  // Prefix folding keeps the ordinary suffix. Across calls, require
  // every instruction through the wrapper's final result to be proven.
  const uint8_t *analyze(const runtime::CodeEntry &F,
                         const runtime::TypeEntry &Type,
                         const runtime::Module *Mod = nullptr) {
    Scan State;
    Word Result;
    const auto *Resume = evaluate(F, Type, Result, State, Mod);
    if (!Resume || (Mod && (!State.Calls || State.Selects < 4)) ||
        !factor(Result, Mod != nullptr))
      return nullptr;
    // Estimate the cost of masks, loads, shifts and parity. Require at
    // least two source operations per cost unit. Count opcodes so padded
    // immediates cannot inflate the saving.
    unsigned Cost = 1 + 6 * Count + (Parity ? 9 : 0);
    return State.Ops >= 2 * Cost ? Resume : nullptr;
  }
};
} // namespace zen::action
