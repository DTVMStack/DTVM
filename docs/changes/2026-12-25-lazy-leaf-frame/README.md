# Change: Avoid unused x64 fixed registers in Tier-0 leaves

- **Status**: Implemented
- **Date**: 2026-12-25
- **Tier**: Light

## Overview

Use a bounded scan of validated Wasm to prove that a Tier-0 leaf neither
reads instance state nor clobbers the fixed callee-saved registers.

## Motivation

Small indirect calls can spend more instructions setting up fixed registers
than evaluating their operands.

## Impact

The x64 Tier-0 frame keeps the same size, argument slots and hardware stack
probe. The software stack check and dWasm paths retain the full prologue.
No change to dMIR, the public ABI, OSR or promotion policy.

## Checklist

- [x] Implement a conservative opcode allowlist with normal fallback.
- [x] Exercise direct and indirect calls, stack arguments and trap paths.
- [x] Document the x64 register contract and verify both memory check modes.
