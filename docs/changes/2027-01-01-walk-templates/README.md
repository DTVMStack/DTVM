# Change: Share lookup regions and price shallow trials

- **Status**: Implemented
- **Date**: 2027-01-01
- **Tier**: Light

## Overview

Use a bounded, module-local immutable code cache and a shorter
probation period before the first productive deep scan.

## Motivation

Identical helpers each allocate a page on promotion. Shallow hits can
keep an unproductive trial active for most of a short batch.

## Impact

Limit sharing to matching relocation-free cold bodies and recipes.
Keep existing invalidation, trap and dWasm behavior.

## Checklist

- [x] Validate positive and negative sharing and shallow and deep workloads.
- [x] Update compiler spec and run regression tests.

## Verification

Compare admission-only, template-only and combined builds against
main. Use repeated identical helpers and helpers with different return
constants. Exercise first and second position hits, sparse deep queries,
frequent and sparse writes and the existing proof and bounds suites.
The cache is one non-owning pair of pointers protected by the serial
foreground lock. Evicting that pair cannot unmap an active entry.
