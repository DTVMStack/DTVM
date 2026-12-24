# Change: Dispatch contiguous DUP and POP instructions directly

- **Status**: Implemented
- **Date**: 2026-12-25
- **Tier**: Light

## Motivation

Runs of stack copies and drops do not need a separate indirect branch for
every opcode. Dispatch them in one local loop in the prepaid interpreter.
This is independent of static jumps and requires no new bytecode metadata.

## Invariants

- DUP1–DUP16 and POP are available from Frontier. All other opcodes go
  through the revision-specific dispatch table.
- Check the prepaid block boundary before reading another byte. Low-gas
  execution, metering, original code, and JIT lowering are unchanged.
- Check each instruction before moving the PC. For depth N in [1, 16],
  unsigned `sp - N < MAXSTACK - N` holds exactly when the source exists
  and the destination fits. Underflow wraps outside that range. Report
  the original trap before touching the stack.

## Verification

Cover all DUP depths, full and empty stacks, transitions to other opcodes,
block boundaries, exact gas, and insufficient gas. Compare against the
unmodified interpreter and check generated inputs in both execution modes.
