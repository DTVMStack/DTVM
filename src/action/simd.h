// Copyright (C) 2027 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "common/type.h"

namespace zen::action::simd {
struct Instruction {
  uint32_t Opcode;
  common::WASMType Result;
  common::WASMType Args[3];
  uint8_t Width;
  uint8_t Lanes;
  uint32_t Offset = 0;
  uint8_t Lane = 0;
  const uint8_t *Bytes = nullptr;

  bool isRelaxed() const { return Opcode >= 0x100 && Opcode <= 0x113; }
};

Instruction decode(const uint8_t *&Ip, const uint8_t *End);
void execute(const Instruction &Inst, uint32_t *&Stack, uint8_t *Memory,
             uint64_t Size);
} // namespace zen::action::simd
