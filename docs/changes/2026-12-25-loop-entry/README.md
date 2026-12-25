# Change: Promote repeatedly entered loops with live operands

- **Status**: Implemented
- **Date**: 2026-12-25
- **Tier**: Light

## Overview

Allow a Tier-0 helper to request whole-function promotion when its first
loop has a nonempty evaluation stack. Keep the first recognized linked
memory cursor in a register across basic blocks.

## Motivation

An OSR continuation currently receives locals only. Switching a live
frame with unrelated operands below the loop would lose those operands.
A repeated helper can still benefit from replacing its entry stub.
While the helper runs in Tier-0, a loop-carried pointer need not return
to the frame on every traversal step.

## Impact

The loop policy affects x64 Lazy Tier-0 outside dWasm. The entry counter uses the
configured promotion policy. It never transfers the live frame. The
cursor stays in a caller-saved register handled by existing call and OSR
save/restore code. No guest loads are removed or reordered.

Tier-0 can use a register local directly as a load index. The hardware
bounds path can also retain a comparison key in the callee-saved R12.
This is a register allocation hint. Correctness does not depend on the
key being invariant.

The x64 Multipass backend can replace a temporary XOR and self-test
with CMP before an equality branch. The result must have no other uses
and successors must not require the old flags. This changes native
instruction selection after dMIR construction.

## Checklist

- [x] Compare entry counting with backedge instrumentation on short helpers
      and a single long invocation.
- [x] Check traversals with live operands, aliasing and both memory modes.
- [x] Add threshold, concurrent entry and bounds tests.
- [x] Update the Singlepass module specification.
