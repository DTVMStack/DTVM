// Copyright (C) 2026 the DTVM authors
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "common/mem_pool.h"
#include "compiler/target/x86/walk_proof_policy.h"
#include "compiler/target/x86/walk_region.h"
#include <cassert>
#include <cstring>
#include <initializer_list>

namespace COMPILER {
class LazyJITCompiler;
// Private calling convention. Only generated walk samplers call this.
extern "C" void lazyWalkResolveBridge();

// Serial lazy bodies start at a page boundary. Reserve a distinct entry
// offset in unused page padding for an immutable, argument-only gate.
// Never rewrite executable body pages, even when another instance is
// still executing the short version.
struct LazyWalkGate {
  static constexpr unsigned Threshold =
      WalkProofPolicy::sharedExpiry().Threshold;
  static constexpr size_t Size = 14;
  static_assert(Threshold > 0 && Threshold <= 127);
  static_assert(Size < zen::common::CodeMemPool::PageSize);

  static bool installed(const uint8_t *Entry) {
    return (reinterpret_cast<uintptr_t>(Entry) + Size) %
               zen::common::CodeMemPool::PageSize ==
           0;
  }

  // Fallback when the depth sampler is unavailable. Enter one byte
  // earlier until the first medium batch. Publishing
  // the adjacent gate records demand without a counter or mutable RX data.
  // With no reuse evidence, budget one full observation window per
  // resident root. A repeat demand needs just the bank's own guard.
  static constexpr unsigned Immediate =
      WalkProofPolicy::SharedRoots * (Threshold + 1);

  static uint8_t *body(uint8_t *Gate) {
    int32_t Delta;
    std::memcpy(&Delta, Gate + 10, 4);
    return Gate + Size + Delta;
  }

  // A template returns to the cold body that owns it. Check the entire
  // scan and exit, including result constants, before sharing that entry.
  // Both sides are already RX and belong to this serial module.
  static bool matches(uint8_t *Gate, uint8_t *Previous, const WalkRegion &R) {
    const auto Size = R.PackedBytes;
    return Size == WalkRegion::storedSize(Previous - 1) &&
           !std::memcmp(Gate - 1 - Size, Previous - 1 - Size, Size) &&
           !std::memcmp(body(Gate), body(Previous), R.LocalBytes);
  }

  static uint8_t *promote(uint8_t *Gate, zen::common::CodeMemPool &Pool,
                          const WalkRegion &R, uint8_t *Hint) {
    auto *Cold = body(Gate);
    llvm::SmallVector<char, 1024> Code;
    constexpr auto Page = zen::common::CodeMemPool::PageSize;
    const size_t Used = Pool.getMemEnd() - Pool.getMemStart();
    if (!R.generate(Code, Hint) || R.ScanOffset + Code.size() + 10 > Page ||
        Used > Pool.MaxCodeSize - 2 * Page)
      return Cold;
    auto *Hot = static_cast<uint8_t *>(Pool.allocate(Page, Page));
    std::memcpy(Hot, Cold, R.ScanOffset);
    auto *Out = Hot + R.ScanOffset;
    std::memcpy(Out, Code.data(), Code.size());
    Out += Code.size();
    // finish() places Slow immediately after the five-byte exit jump.
    // Both edges reuse the original frame, including the remaining trips.
    for (unsigned Target : {R.ExitOffset, R.ScanOffset}) {
      *Out++ = 0xe9;
      const int32_t Disp = Cold + Target - (Out + 4);
      std::memcpy(Out, &Disp, 4);
      Out += 4;
    }
    zen::platform::mprotect(Hot, Page, PROT_READ | PROT_EXEC);
    return Hot;
  }

  // Execute up to two demanded probes per query in cold page slack.
  // Only a third demanded probe can trigger generation. Align the
  // copied prologue and keep a distinct sampler entry offset.
  using Resolver = uint8_t *(*)(LazyJITCompiler *, uint8_t *,
                                uint8_t *) noexcept;
  static constexpr size_t SampleTail = 1024;
  static constexpr size_t SampleToGate = SampleTail - Size;
  static_assert(SampleTail < zen::common::CodeMemPool::PageSize);

  static uint8_t *sample(uint8_t *Cold, size_t Used, uint8_t *Gate,
                         uint8_t *Stub, const WalkRegion &R,
                         LazyJITCompiler *Owner, Resolver ResolveBatch) {
    auto *Fallback = Gate - 1;
    // Only conditional link edits with local code and a dedicated
    // cursor. Keep the locked displacement wholly within one cache line.
    if (!R.LocalBytes || R.LinkIndex >= 16 || !R.Predicate.Size ||
        R.Skip >= 16 || R.Cursor == R.Address || R.Cursor == R.Value ||
        R.Value == R.Address || R.Value >= 16 || R.Trips >= 16 ||
        R.InnerOffset >= Used ||
        (reinterpret_cast<uintptr_t>(Stub + 1) & 63) > 60)
      return Fallback;
    if (size_t(Gate - Cold) < Used + SampleToGate)
      return Fallback;
    const size_t Start = Gate - Cold - SampleToGate;
    llvm::SmallVector<char, 320> Code;

    auto Word = [&](int32_t Value) {
      auto *P = reinterpret_cast<const char *>(&Value);
      Code.append(P, P + 4);
    };
    auto Branch = [&](unsigned CC) {
      Code.push_back(0x0f);
      Code.push_back(char(0x80 + CC));
      Word(0);
      return Code.size();
    };
    auto Bind = [&](size_t End, size_t Target) {
      const int32_t Offset = int32_t(Target) - int32_t(End);
      std::memcpy(Code.data() + End - 4, &Offset, 4);
    };
    auto Resume = [&](unsigned Offset) {
      Code.push_back(char(0xe9));
      Word(int32_t(Offset) - int32_t(Start + Code.size() + 4));
    };
    auto Emit = [&](std::initializer_list<uint8_t> Bytes) {
      Code.append(Bytes.begin(), Bytes.end());
    };
    // Value is a dead caller-saved scratch on entry to the next
    // prefix. Emit a 32-bit transfer to/from a low XMM register.
    auto Transfer = [&](uint8_t Op, unsigned Xmm, unsigned Gpr) {
      Emit({0x66});
      if (Gpr >= 8)
        Emit({0x41});
      Emit({0x0f, Op, uint8_t(0xc0 | (Xmm << 3) | (Gpr & 7))});
    };
    Code.append(Cold, Cold + R.ScanOffset);
    Emit({0x66, 0x0f, 0xef, 0xd2}); // pxor xmm2,xmm2: no previous sample
    constexpr unsigned Equal = 4, NotEqual = 5;
    const auto Loop = Code.size();
    R.Prefix.appendTo(Code);
    R.Read.appendTo(Code);
    R.Compare.appendTo(Code);
    auto First = Branch(Equal);
    R.Advance.appendTo(Code);
    auto Empty = Branch(Equal);
    R.Read.appendTo(Code);
    R.Compare.appendTo(Code);
    auto Follow = Branch(NotEqual);
    const auto Join = Code.size();
    Bind(First, Join);
    Bind(Empty, Join);
    R.Predicate.appendTo(Code);
    auto Skip = Branch(R.Skip);
    R.Update.appendTo(Code);
    Bind(Skip, Code.size());
    R.Latch.appendTo(Code);
    Bind(Branch(NotEqual), Loop);
    Resume(R.ExitOffset);

    // Keep the second match on the fallthrough edge. Only a mismatch
    // demands another link load, and a null link still joins normally.
    Bind(Follow, Code.size());
    R.Advance.appendTo(Code);
    Bind(Branch(Equal), Join);
    // One trip is still in progress. Require a full window after it.
    if (R.Trips >= 8)
      Emit({0x41});
    Emit({0x83, uint8_t(0xf8 | (R.Trips & 7)), Threshold});
    auto Measure = Branch(7); // ja
    // The wide bank proves all vector aliases dead. Preserve the full
    // GPRs without touching the guest frame. CAS only from this sampler,
    // so a late observation cannot downgrade a promoted stub.
    Emit({0x66, 0x48, 0x0f, 0x6e, 0xc0, 0x66, 0x48, 0x0f, 0x6e, 0xc9, 0xb8});
    Word((Cold - Stub) + int64_t(Start) - 5);
    Emit({0xb9});
    Word(Gate - Stub - 5);
    Emit({0xf0, 0x0f, 0xb1, 0x0d}); // lock cmpxchg [rip+disp32], ecx
    Word((Stub - Cold) + 1 - int64_t(Start + Code.size() + 4));
    Emit({0x66, 0x48, 0x0f, 0x7e, 0xc9, 0x66, 0x48, 0x0f, 0x7e, 0xc0});
    Resume(R.InnerOffset);

    // Finish just this request from its third node. All earlier edits
    // and the countdown are committed before entering the new region.
    Bind(Measure, Code.size());
    // Count actual probes beyond the two inline probes. No guest
    // memory access is added. A dead SIMD lane keeps the dependence
    // off the cursor chain and is observed only after the latch.
    Emit({0x66, 0x0f, 0xef, 0xc0, 0x66, 0x0f, 0x76, 0xc9}); // zero, -1
    const auto Third = Code.size();
    Emit({0x66, 0x0f, 0xfa, 0xc1}); // psubd xmm0,xmm1
    R.Read.appendTo(Code);
    R.Compare.appendTo(Code);
    auto Found = Branch(Equal);
    R.Advance.appendTo(Code);
    Bind(Branch(NotEqual), Third);
    Bind(Found, Code.size());
    R.Predicate.appendTo(Code);
    auto NoEdit = Branch(R.Skip);
    R.Update.appendTo(Code);
    Bind(NoEdit, Code.size());
    R.Latch.appendTo(Code);

    // The proof bank needs eight advances before it can learn a
    // suffix. If the first candidate cannot pay that price, stop
    // sampling this batch. No credit survives the invocation.
    Transfer(0x7e, 0, R.Value);
    auto CompareValue = [&](uint8_t Limit) {
      if (R.Value >= 8)
        Emit({0x41});
      Emit({0x83, uint8_t(0xf8 | (R.Value & 7)), Limit});
    };
    constexpr unsigned MinAdvances = LoopProofPolicy::summaries().Price.Saving;
    static_assert(MinAdvances > 1 && MinAdvances <= 128);
    // Two inline probes plus N further probes imply N+1 advances.
    CompareValue(MinAdvances - 1);
    auto Deep = Branch(3); // jae
    Resume(R.ScanOffset);
    Bind(Deep, Code.size());
    // Bound the forecast to the bank's initial trial. Require
    // another expensive scan within this many guest requests.
    Transfer(0x7e, 2, R.Value);
    Transfer(0x6e, 2, R.Trips);
    CompareValue(0);
    Bind(Branch(Equal), Loop);
    // sub Value,Trips: both are 32-bit encodings.
    const unsigned Rex = 0x40 | ((R.Trips >> 3) << 2) | (R.Value >> 3);
    if (Rex != 0x40)
      Emit({uint8_t(Rex)});
    Emit({0x29, uint8_t(0xc0 | ((R.Trips & 7) << 3) | (R.Value & 7))});
    static_assert(WalkProofPolicy::SharedTrial <= 127);
    CompareValue(WalkProofPolicy::SharedTrial);
    Bind(Branch(7), Loop); // ja

    // PatchBank proved all vector aliases and Value dead at the next
    // prefix. Keep the guest leaf red zone intact across the call.
    // The shared bridge in stub_x86_64.S reads this immutable record
    // relative to the return PC. A normal return skips the record.
    static_assert(sizeof(uintptr_t) == 8);
    constexpr uint8_t RecordSize = 3 * 8 + 3 * 4;
    Emit({0x48, 0x8d, 0x64, 0x24, 0x80}); // lea rsp,[rsp-128]
    Emit({0xff, 0x15, 2, 0, 0, 0});       // call [rip+2]
    Emit({0xeb, RecordSize});
    const auto Record = Start + Code.size();
    auto Pointer = [&](uintptr_t Ptr) {
      const auto *P = reinterpret_cast<const char *>(&Ptr);
      Code.append(P, P + sizeof(Ptr));
    };
    Pointer(reinterpret_cast<uintptr_t>(lazyWalkResolveBridge));
    Pointer(reinterpret_cast<uintptr_t>(Owner));
    Pointer(reinterpret_cast<uintptr_t>(ResolveBatch));
    Word((Stub - Cold) - int64_t(Record));
    Word(-int32_t(Record));
    Word(R.ScanOffset);
    assert(Start + Code.size() == Record + RecordSize);
    Emit({0x48, 0x8d, 0xa4, 0x24}); // lea rsp,[rsp+128]
    Word(128);
    Emit({0x66, uint8_t(R.Value >= 8 ? 0x49 : 0x48), 0x0f, 0x7e,
          uint8_t(0xc0 | (R.Value & 7))});
    if (R.Value >= 8)
      Emit({0x41});
    Emit({0xff, uint8_t(0xe0 | (R.Value & 7))}); // jmp Value
    if (Start + Code.size() > size_t(Fallback - Cold) - R.PackedBytes)
      return Fallback;
    std::memcpy(Cold + Start, Code.data(), Code.size());
    return Cold + Start;
  }

  static uint8_t *emit(uint8_t *Body, size_t Used, size_t Reserved,
                       uint8_t *Stub, const WalkRegion &R,
                       LazyJITCompiler *Owner, Resolver ResolveBatch) {
    if (Reserved < Used || Reserved - Used < Size + 1 + R.PackedBytes ||
        !installed(Body + Reserved - Size))
      return Body;
    auto *Gate = Body + Reserved - Size;
    // cmp esi, threshold; jae stub+5 (resolver call); jmp body.
    // Both targets are in the same code pool. Re-enter before the
    // prologue, with every argument and the guest stack intact.
    const auto Resolve = (Stub + 5) - (Gate + 9);
    const auto Short = Body - (Gate + Size);
    if (Resolve < INT32_MIN || Resolve > INT32_MAX || Short < INT32_MIN)
      return Body;
    const uint8_t Code[] = {0x83, 0xfe, Threshold, 0x0f, 0x83, 0, 0,
                            0,    0,    0xe9,      0,    0,    0, 0};
    static_assert(sizeof(Code) == Size);
    std::memcpy(Gate, Code, Size);
    const int32_t ToResolver = static_cast<int32_t>(Resolve);
    const int32_t ToShort = static_cast<int32_t>(Short);
    std::memcpy(Gate + 5, &ToResolver, 4);
    std::memcpy(Gate + 10, &ToShort, 4);
    Gate[-1] = 0x90;
    R.store(Gate - 1);
    return sample(Body, Used, Gate, Stub, R, Owner, ResolveBatch);
  }
};

} // namespace COMPILER
