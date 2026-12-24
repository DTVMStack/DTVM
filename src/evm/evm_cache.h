// Copyright (C) 2025 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_EVM_EVM_CACHE_H
#define ZEN_EVM_EVM_CACHE_H

#include "intx/intx.hpp"
#include "platform/platform.h"

#include <evmc/evmc.h>
#include <evmc/instructions.h>

#include <cstddef>
#include <cstdint>
#include <unordered_map>
#include <vector>

namespace zen::evm {

// PUSH1..PUSH32 share a handler that reads the width from the original
// bytecode. Reuse two spare dispatch slots without widening the table.
inline constexpr uint8_t PUSH_DISPATCH = evmc_opcode::OP_PUSH1;
inline constexpr uint8_t STATIC_JUMP = evmc_opcode::OP_PUSH2;
inline constexpr uint8_t STATIC_JUMPI = evmc_opcode::OP_PUSH3;

struct EVMBytecodeCache {
  std::vector<uint8_t> JumpDestMap;
  std::vector<intx::uint256> PushValueMap;
  // DUP indices retain their opcode so the handler can read the stack depth.
  // Metering and PUSH widths always use the original bytecode.
  std::vector<uint8_t> DispatchOpcodes;
  std::vector<uint32_t> GasChunkEnd;
  // Per-chunk-start unshifted gas cost. Interpreter reads this — it must
  // equal the original block base cost (see PR #371).
  std::vector<uint64_t> GasChunkCost;
  // Per-chunk-start SPP-shifted gas cost for the multipass JIT. Produced by
  // buildGasChunksSPP's metering pass; never read by the interpreter.
  std::vector<uint64_t> GasChunkCostSPP;
  /// Pre-resolved jump targets via abstract stack simulation.
  /// Key: PC of the JUMP/JUMPI opcode.
  /// Value: canonical target JUMPDEST PC.
  /// Only constant jumps are present; absence means dynamic/unresolved.
  std::unordered_map<uint32_t, uint32_t> ResolvedJumpTargets;
};

// Build the bytecode cache. When EnableSPP is true, the expensive SPP
// metering pipeline runs and GasChunkCostSPP is populated with shifted
// per-chunk costs for the multipass JIT. When false (interpreter-only
// modules), the pipeline is skipped and GasChunkCostSPP stays empty.
void buildBytecodeCache(EVMBytecodeCache &Cache, const common::Byte *Code,
                        size_t CodeSize, evmc_revision Rev,
                        bool EnableSPP = false);

} // namespace zen::evm

#endif // ZEN_EVM_EVM_CACHE_H
