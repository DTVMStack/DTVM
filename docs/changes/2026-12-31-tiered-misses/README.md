# Change: Separate trial and hot exact misses

- **Status**: Implemented
- **Date**: 2026-12-31
- **Tier**: Light

## Overview

Promote only on trial reuse. Keep the hot entry on unrelated scans.
Use a dead caller-saved register when proven available. Otherwise
fold two fingerprint slices to make room without spilling.

## Motivation

Maintaining protection credit adds overhead to already hot pairs.
Replacing on every miss can let unrelated traffic evict the hot pair.

## Impact

Only the private x86 read-only lookup version changes. The optional
code limit grows by 96 bytes. Folding may increase false positives.
The compiler contract and tests document exact checks and expiry.

## Checklist

- [x] Compare credit, FIFO and promotion strategies
- [x] Test both boundaries of the folded slice
- [x] Verify bounds modes, dMIR and benchmark controls
