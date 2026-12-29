# Change: Budget cross-loop proofs by avoided work

- **Status**: Implemented
- **Date**: 2026-12-29
- **Tier**: Light

## Overview

Separate proof validity from decisions to keep or replace evidence
in private x86-64 [walk versions](../../modules/compiler/spec.md).

## Motivation

A history hit can save only one comparison or a long chain of loads.
Uniform renewal cannot distinguish these cases. Cyclic queries and
terminal misses can evict useful evidence or sustain unproductive work.

## Impact

Keep feedback local to the executing region and leave dMIR, runtime
interfaces, and fallback checks unchanged.

## Checklist

- [x] Isolate the costs of renewal, replacement and expiry.
- [x] Validate first-match, signed bounds, invalidation and trap behavior.
- [x] Compare concurrent compilation, compile time and workload controls.
