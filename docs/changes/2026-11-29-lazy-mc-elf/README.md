# Change: Reduce x86 emission and Lazy Wasm ELF loading overhead

- **Status**: Implemented
- **Date**: 2026-11-29
- **Tier**: Light

## Overview

Use temporary symbols for local x86 basic blocks and jump tables. Load the
single-function ELF object emitted by Lazy Wasm through typed LLVM views
after validating its section and relocation layout.

## Impact

Preserve the instruction stream, local branch relaxation, relocation arithmetic,
and executable publication. Generic object formats and diagnostic configurations
use the existing loader.

## Checklist

- [x] Measure emission and loading independently
- [x] Verify the combined patch in supported compilation modes
