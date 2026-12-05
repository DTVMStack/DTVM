// Copyright (C) 2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_ACTION_INTERP_OPCODE_H
#define ZEN_ACTION_INTERP_OPCODE_H

#include <cstdint>

namespace zen::action {

enum InterpreterOpcode : uint8_t {
#define DEFINE_INTERP_OPCODE(Name, Value) Name = Value,
#include "action/interp_opcode.def"
#undef DEFINE_INTERP_OPCODE
};

} // namespace zen::action

#endif // ZEN_ACTION_INTERP_OPCODE_H
