# Change: Share shallow lookup exits

- **Status**: Implemented
- **Date**: 2026-12-28
- **Tier**: Light

## Overview

Reduce the work before a shallow hit and the cost of scanning short,
changing buckets on the existing read-only x86-64 Lazy lookup path.

## Motivation

Learning needs to record a deep observation, while a second-node hit
immediately discards its partial state. In an expired region, even a
short unproductive scan can incur avoidable control transfers.

## Impact

Keep the original order of memory access, prefix and latch semantics,
private register and memory gates and bounded version size. Preserve
dWasm exclusions and determinism.

## Design

Compare the second key before initializing the running maximum, common
bits and depth counter. A first or second hit goes straight to the
original latch. Later shallow hits restore the comparison there.
On a second mismatch, consume the key once in the existing reduction.
Use checked short jumps to already emitted targets to keep space for
optional history within the existing size budget.

A complete miss in one short bucket does not predict the depth of
other buckets. Keep the first two warm probes direct. After them,
let a hit qualify for immediate same-root reuse. Count at most six
more unsuccessful probes with non-null links in the dead cursor
register. Reaching a ninth probe clears the short-walk charge.
At expiry, require this charge to be clear before switching from
a warm hit to multi-root history. Otherwise continue plain scanning.
The cold path retains its own depth check. The signal never authorizes
a memory access, an absence proof or a hit.

## Alternatives and validation

Disabling history helped short rotating lookups but hurt long ones.
Using the depth of complete misses alone also penalized short buckets
followed by deep hits in other chains. Counting every subsequent
pair added unnecessary work to long walks in public trace replays.
A grouped prefix that bypassed all repeats until deep visits also
lost useful same-root hits near the end of short chains. Separate
the two decisions and keep the steady pair free of depth accounting.
Test unequal bucket lengths, repeated hits near the tail, head-heavy
traffic, second-node hits and rotating roots separately.

The lowering test checks that depth is applied only with enough dead
registers. The WAST exercises wrapped cursors, invalid successors that
must remain unread, demanded traps, and inclusion of the second key
in both rejection tests. See the [compiler contract](../../modules/compiler/spec.md).

## Checklist

- [x] Measure fixed-depth hits and changing roots separately.
- [x] Exercise null links, duplicate keys, expiry and demanded traps.
- [x] Document the selected lowering in the compiler contract.
- [x] Verify generated code, compile time and application controls.
