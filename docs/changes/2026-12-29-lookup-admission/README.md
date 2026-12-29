# Change: Adapt admission and retirement of lookup history

- **Status**: Implemented
- **Date**: 2026-12-29
- **Tier**: Light

## Overview

Admit private lookup positions on early evidence of repeated deep
queries and bound the cost of an unproductive history.

## Motivation

Consecutive hits reset the observation window, delaying admission
indefinitely. A working set larger than the history can instead pay
for many scans without reusing a position. Separate replacement from
reuse, pause churn briefly and return terminal-heavy streams to learning.
For at most two key-derived buckets, record both signed halfword extrema
from the already demanded keys of a complete miss.

## Impact

Limit the change to the [x86 walk emitter](../../modules/compiler/spec.md)
without changing guest memory access order or shared state.

## Checklist

- [x] Measure admission and retirement independently.
- [x] Check first-match behavior, budget boundaries and demanded traps.
- [x] Verify concurrent compilation, dMIR and workload controls.
