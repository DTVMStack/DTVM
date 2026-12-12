# Scale Wasm module loading and reuse

- **Status**: Proposed
- **Date**: 2026-12-12
- **Tier**: Light

## Overview

Use the same symbol index for export validation and function lookup. Share
the immutable initial memory image across workers of a loaded module.

## Motivation

Checking each pair of export names grows quadratically. Rebuilding an image
for each short-lived worker retains files until the module cache is cleared.
Both costs are avoidable without changing guest code.

## Impact

The loader still consumes declarations in order. The runtime adds eight bytes
per indexed export for bucket heads and collision links. Small tables stay
linear. A hardware-checked memory still gets a separate guarded reservation
and private writable pages. See the action and runtime module specifications.

## Verification

Exercise export aliases, duplicate error priority, the index threshold,
concurrent image mappings, instance isolation and dWasm trap recovery.
Compare normalized per-function dMIR and measure cold starts separately from
module loading and repeated name lookup.
