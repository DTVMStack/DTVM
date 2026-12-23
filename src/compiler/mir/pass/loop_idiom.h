// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "compiler/mir/function.h"

namespace COMPILER {

/// Provably-safe Wasm loop memory idiom recognition (memcpy / overlapping
/// memmove / memset / byte-scan) on dMIR.
///
/// Recognizes scalar and unrolled contiguous memory copy, fill, and byte-scan
/// loops purely from dMIR CFG, affine induction-variable dataflow, and linear
/// memory addressing. Emits a lightweight runtime entry guard (count threshold,
/// exact uint64 bounds and non-wraparound check, and exact direction/overlap
/// check for copies) that dispatches to a bulk helper on success and falls back
/// to the unmodified original scalar loop on any guard failure, preserving
/// bit-exact Wasm and dWasm trap, partial-write, and gas semantics.
/// Function-local, deterministic, no shared mutable state.
///
/// Design references:
///   - Idiom matching and runtime-guarded fallback follow the general approach
///     of LLVM's `LoopIdiomRecognize` pass (adapted here to dMIR with explicit
///     uint64 wraparound/bounds guards to preserve Wasm/dWasm trap semantics).
///   - Overlapping forward/backward copy direction and safe load-before-store
///     considerations follow Wasmtime/Cranelift's memory-copy lowering
///     strategy.
class MIRLoopIdiom {
public:
  void runOnMFunction(MFunction &Func);
};

} // namespace COMPILER
