// Copyright (C) 2027 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "common/type.h"

namespace zen::runtime {
class Instance;
}

namespace zen::action::simd {
enum Opcode : uint32_t {
#define SIMD_OP(Name, Code, ...) Name = Code,
#include "common/wasm_defs/simd.def"
#undef SIMD_OP
};

#ifdef ZEN_ENABLE_SINGLEPASS_JIT
void runHelper(runtime::Instance *Instance, uint8_t *Slots, uint32_t Code,
               uint32_t Offset, uint32_t Lane);
#endif

struct Instruction {
  uint32_t Opcode;
  common::WASMType Result;
  common::WASMType Args[3];
  uint8_t Width;
  uint8_t Lanes;
  uint32_t Offset = 0;
  uint8_t Lane = 0;
  const uint8_t *Bytes = nullptr;
};

Instruction decode(const uint8_t *&Ip, const uint8_t *End);
void execute(const Instruction &Inst, uint32_t *&Stack, uint8_t *Memory,
             uint64_t Size);
} // namespace zen::action::simd
