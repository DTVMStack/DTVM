# Change: Preserve lookup evidence across independent stores

- **Status**: Implemented
- **Date**: 2026-12-29
- **Tier**: Light

## Overview

Keep the scope of [lookup proofs](../../modules/compiler/spec.md) tied to
the bytes read by the inner walk. Let the cost of unsuccessful scans
limit the time spent in exact history.

## Motivation

Even a store to a separate field can prevent reuse. Sparse searches
can also spend more time looking for reusable evidence than they save.

## Impact

Private x86-64 Wasm lookup versions only. Keep guest effects in order,
leave gas metering and dMIR unchanged and share no feedback between calls.

## Checklist

- [x] Check disjoint and overlapping stores, invalidation and traps.
- [x] Compare isolated cost and alias policies with the baseline.
- [x] Update the compiler contract and run regression tests.
