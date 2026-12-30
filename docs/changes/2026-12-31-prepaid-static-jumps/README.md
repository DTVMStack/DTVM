# Change: Fuse validated prepaid static jumps

- **Status**: Implemented
- **Date**: 2026-12-31
- **Tier**: Light

## Overview

Use the gas block builder's adjacent PUSH1–32 and JUMP/JUMPI proof in
computed-goto dispatch. A taken branch re-enters normal target metering.

## Motivation

Avoid a temporary 256-bit stack entry, a dispatch and destination validation
without adding a new per-byte allocation or changing executable bytecode.

## Impact

Only an immediate byte's unused cost slot carries a target. Chunk starts,
the JIT, invalid targets, dynamic jumps and per-opcode execution are unchanged.

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [x] Cache layout documented
- [x] Build and tests pass
