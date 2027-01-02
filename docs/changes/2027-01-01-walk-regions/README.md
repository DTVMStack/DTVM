# Change: Resume deferred lookup regions and filter template admission

- **Status**: Implemented
- **Date**: 2027-01-01
- **Tier**: Light

## Overview

Finish a deep request before resolving the remaining batch. Admit overflow
templates to the hot set only after verified reuse.

## Motivation

A count alone forces generation on shallow batches. Nine cyclic exits can
evict every entry in an eight-slot recency cache.

## Impact

Serial Linux x86-64 lazy lowering only. Keep the existing proof matcher,
fallback scan, guest writes and dWasm path. Test batch boundaries, racing
instances, changes of exit and sustained rotation.

## Checklist

- [x] Implement both policies
- [x] Exercise behavior and publication
- [x] Update compiler specification
- [x] Build and test
