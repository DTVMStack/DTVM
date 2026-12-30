# Change: Reuse deep read-only searches across requests

- **Status**: Implemented
- **Date**: 2026-12-30
- **Tier**: Light

## Overview

Extend the private [compiler walk proof](../../modules/compiler/spec.md)
for batches with variable repetition and long searches.

## Motivation

A short unproductive prefix can hide later locality. A single remembered
answer also misses alternating requests. Measure actual reuse distances
and the cost of searches that still have to run.

## Impact

Keep the optimization local to guarded x86-64 Multipass lowering.
Preserve traps, the first matching position and both visible outputs.
Retain scalar fallback and bound the generated code.

## Checklist

- [x] Compare exact history, reactivation and grouped search separately.
- [x] Verify edge cases, determinism and control workloads.
- [x] Document applicability, resource limits and remaining costs.

## Verification

Exercise old-lane and adjacent hits, changed starts, zero words, page
edges, exhaustion and late traps. Check code generation for live scratch,
masked or strided scans, and a displaced end beyond initial memory.
Compare ordered trace windows separately from synthetic rotations.
Long missing-key searches can benefit from grouping even when exact
reuse is rare. Alternating more than four positions can evict an answer
before reuse. Sampling may miss a short burst or align with a workload's
period, and the wider version uses more code space.
