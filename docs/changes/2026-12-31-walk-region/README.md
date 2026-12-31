# Change: Promote mutable lookup regions on demand

- **Status**: Implemented
- **Date**: 2026-12-31
- **Tier**: Light

## Overview

Keep a bounded recipe in cold page padding after a short first call.
Use a second entry offset as one bit of demand history. Generate the proof
region on repeated demand or enough pending requests.

## Motivation

A single medium batch can finish before a second full compilation would
pay for itself. Even on a long batch the cold body already has a valid
frame, fallback and exit.

## Impact

Linux x86-64 serial Lazy Multipass only. The recipe holds no compiler
pointers. The foreground lock protects admission and publication.
The code pool retains at most one additional page for this promotion.
Existing register, alias and invalidation checks apply before capture.
No public ABI, dMIR or dWasm format changes.

## Checklist

- [x] Implementation complete
- [x] Tests cover medium demand, page growth and racing large requests
- [x] Compiler module spec updated
- [x] Release build and targeted tests pass
