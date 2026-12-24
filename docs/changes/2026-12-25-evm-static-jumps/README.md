# Change: Fuse validated static jumps in the EVM interpreter

- **Status**: Implemented
- **Date**: 2026-12-25
- **Tier**: Light

## Overview

Give a PUSH1–PUSH32 immediately preceding a validated JUMP or JUMPI in
the same gas block an internal dispatch index. The computed-goto loop uses
the decoded immediate directly, without changing the original bytecode.

## Motivation

Solidity control flow repeatedly pushes an immediate only for the next
opcode to pop and validate it. The gas block builder already knows both
instructions and the cache can prove that the destination is valid.

## Impact

The dispatch array adds one byte per bytecode byte. Ordinary PUSH widths share one slot and use the original opcode with local stack and PC cursors. Only the prepaid
interpreter path consumes it. A full stack still faults at PUSH; a missing
condition falls back to the normal PUSH and JUMPI. Both successors re-enter
gas metering, including a non-taken branch. Unresolved targets, insufficient
gas, JIT lowering, PC and CODECOPY keep their existing semantics.
Standalone JUMPDEST blocks advance directly after their gas charge.

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [x] Module spec updated
- [x] Interpreter, cache and evmone tests pass; the native all-revision
      state runner has the same failing cases as the baseline.
