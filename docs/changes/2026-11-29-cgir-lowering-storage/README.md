# Change: Reduce CGIR lowering storage overhead

- **Status**: Implemented
- **Date**: 2026-11-29
- **Tier**: Light

## Overview

Index variable registers by their contiguous MIR variable IDs and use LLVM's
dense map for the expression-to-register cache. Materialize the register
allocation hint table when a caller first sets a hint.

## Motivation

MIR lowering runs on the first invocation path of Lazy Multipass. Variable
and expression lookup currently allocate per-entry hash nodes. FastRA also
grows a vector of register allocation hints that it never reads.

## Impact

Keep the lookup order, on-demand virtual register creation, expression cache
semantics and register allocation algorithms. Greedy retains its ordered hints.
An unwritten hint reads as an empty hint.

## Checklist

- [x] Implementation complete
- [x] Build and tests pass
- [x] Benchmark against the main branch
