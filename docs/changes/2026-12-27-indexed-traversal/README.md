# Change: Reuse traversal facts across indexed searches

- **Status**: Implemented
- **Date**: 2026-12-27
- **Tier**: Light

## Overview

Extend the local x64 Lazy traversal proof to repeated lookups in a pool
of records addressed by an integer index. Preserve Wasm address wrapping,
demand order, live outputs and trapping behavior. Distinguish proof
construction from reuse and discard facts when memory may have changed.

## Plan

1. Reproduce fixed-pool reads and mutations, capture the machine pattern.
2. Share proof propagation and expiry with the existing walk where safe.
3. Test negative shapes, observable exits and mutations. Compare cold
   compilation, runtime and regression suites to the parent.

## Impact

Private code generation only. No changes to canonical dMIR, execution
tiers, synchronization, public options or memory policy.

## Evidence and expiry

The [compiler contract](../../modules/compiler/spec.md) separates the
instructions that address a record from what a complete traversal proves.
A pointer and a slot index can use the same negative membership test.
A successful lookup only observed a prefix. It cannot certify a suffix
that might trap or contain a duplicate.

Consider slot 2 with key 4. Before an update, an unsuccessful query for
1 can prove all keys even. If a conditional store replaces 4 with 1,
that proof would incorrectly hide slot 2. Both the learning path and
the specialized path execute the same update code and leave it with
no usable facts. The next lookup either observes the new contents or
uses ordinary code. Even a link-only update drops the mask. No assumption
about the pool's capacity, alignment, disjointness or allocator is needed.

The mask can lose selectivity temporarily. In a shuffled pool where a key
alternates between 0 and 1, permanently abandoning the version after a
non-rejecting observation missed useful intervals after later writes.
Staying in the version after a complete miss preserves that opportunity.
It costs extra comparisons when all queries need full scans. The original
read-only activation policy stays unchanged.

## Verification

- Extend the x86 lowering test with indexed and indirect accesses, both
  update conditions, register conflicts, an incorrect link, a foreign
  store base, a counter change and an unexpected jump.
- Run `tests/wast/spec_extra/index_pool.wast` in interpreter, Singlepass,
  Lazy and eager Multipass with both memory checks. Cover aliased high
  indices, address live-outs, first-match order, an inaccessible suffix,
  key changes and slot reuse. For example, after preparing WAST fixtures:
  `./specUnitTests -m multipass --enable-multipass-lazy -c spec_extra index_pool`.
- Compare main 8c32c77, an indexed read-only variant, rebuilding every
  query, full reuse and Wasmer 7.6 LLVM. Use the same fixed-capacity
  Wasm pools, randomized suffix order, inline keys and a unit countdown.
  Check the sum of first-match indices against an independent ordered map.
  Compare CPU time including startup separately from compilation counters
  and full-program throughput. These are synthetic lookup experiments.
