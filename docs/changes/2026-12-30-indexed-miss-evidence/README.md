# Change: Reduce redundant indexed walk reductions and filter collisions

- **Status**: Implemented
- **Date**: 2026-12-30
- **Tier**: Light

## Overview

Distinguish the cost of rebuilding a read-only proof from evidence for
retaining a profitable one. Use a second negative
filter without changing guest-observable behavior.

## Motivation

Long walks make false positives expensive. A full history of roots can
also spend the benefit of a saved walk on observing an unrelated root.

## Impact

Private x86-64 lowering only. Preserve the proof lifetime, exact miss
exit recipe, guest memory access order and dMIR.

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [x] Module specs updated
- [x] Build and tests pass

## Verification

- Test both halves of the secondary map, the spare transfer, duplicate
  keys, third-root misses, key and root changes, and a poisoned successor.
- Compare hardware and software bounds, serial and concurrent dMIR
  generation, and the four execution configurations.
- Compare the 256-bit baseline with 64- and 128-bit additions. Separate
  shallow admission from repeated negative reuse. Check rotating roots,
  overlapping working sets, shifted phases and real key-order replays.
- Keep the code-size fallback. Raising the filtered walk allowance by
  368 bytes covers packing, both extra checks and a bounded copy of
  the repeat path. Other walks keep their previous budget.
