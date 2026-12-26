// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
#ifndef COMPILER_IR_OPCODE_H
#define COMPILER_IR_OPCODE_H

#include "compiler/common/common_defs.h"
#include <string>

namespace COMPILER {

enum Opcode : uint16_t {
  OP_placeholder = 0,
#define OPCODE(STR) OP_##STR,
#include "compiler/mir/opcodes.def"
#undef OPCODE
  OP_unknown,

  /* following may need to be updated after adding a new opcode */
  OP_UNARY_EXPR_START = OP_clz,
  OP_UNARY_EXPR_END = OP_fpround_nearest,

  OP_BIN_EXPR_START = OP_add,
  OP_BIN_EXPR_END = OP_wasm_umul_overflow,

  OP_OVERFLOW_BIN_EXPR_START = OP_wasm_sadd_overflow,
  OP_OVERFLOW_BIN_EXPR_END = OP_BIN_EXPR_END,

  OP_CONV_EXPR_START = OP_inttoptr,
  OP_CONV_EXPR_END = OP_wasm_fptoui,

  OP_OTHER_EXPR_START = OP_dread,
  OP_OTHER_EXPR_END = OP_evm_urem128_by64,

  OP_CTRL_STMT_START = OP_br,
  OP_CTRL_STMT_END = OP_return,

  OP_OTHER_STMT_START = OP_phi,
  OP_OTHER_STMT_END = OP_wasm_check_stack_boundary,

  OP_START = OP_UNARY_EXPR_START,
  OP_END = OP_wasm_trunc_sat_u,
};

const std::string &getOpcodeString(Opcode opcode);

class OpcodeDesc {
public:
  // Only for floating-point results. Bitwise operations (including neg,
  // abs and copysign) must preserve even signaling NaN payloads.
  static constexpr bool requiresCanonicalNaN(Opcode Op) {
    switch (Op) {
    case OP_add:
    case OP_sub:
    case OP_mul:
    case OP_fpdiv:
    case OP_fpmin:
    case OP_fpmax:
    case OP_fpsqrt:
    case OP_fpround_ceil:
    case OP_fpround_floor:
    case OP_fpround_trunc:
    case OP_fpround_nearest:
    case OP_fptrunc:
    case OP_fpext:
      return true;
    default:
      return false;
    }
  }

  static constexpr bool isStatement(Opcode opcode) {
    // TODO: use desc information
    switch (opcode) {
    case OP_dassign:
    case OP_phi:
    case OP_return:
    case OP_store:
      return true;
    default:
      return false;
    }
  }
};

} // namespace COMPILER

#endif // COMPILER_IR_OPCODE_H
