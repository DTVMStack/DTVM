// Copyright (C) 2026 the DTVM authors
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "common/mem_pool.h"
#include "compiler/target/x86/walk_proof_policy.h"
#include <cstring>

namespace COMPILER {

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

  static uint8_t *emit(uint8_t *Body, size_t Used, size_t Reserved,
                       uint8_t *Stub) {
    if (Reserved < Used || Reserved - Used < Size ||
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
    return Gate;
  }
};

} // namespace COMPILER
