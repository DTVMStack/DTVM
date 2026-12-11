# Reduce x86 stack-frame finalization overhead

- **Status**: Implemented
- **Date**: 2026-12-11
- **Tier**: Light

## Overview

Remove call-frame pseudos during the sizing scan. After register allocation
and frame layout, resolve frame indices in place in basic-block layout order.

## Verification

The isolated x86 frame pass ran 16.5% to 30.5% faster on six original
WAPM and PolyBench workloads against main `5932092`. Cold whole-process
comparisons and their follow-up measurements stayed within run-to-run
variation. The phase and wall-clock runs use separate processes.

The stack-frame pass preserves the compiler inputs and stack offsets.
The signal-mask regression test covers a Lazy compiler logger that
changes the host thread mask before a guest trap.
