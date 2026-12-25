# Thread constant states through guarded loop latches

- **Status**: Implemented
- **Date**: 2026-12-25
- **Tier**: Light

## Motivation

A parser may set its next state before advancing a cursor and checking
for the end of input. The common latch merges states. Every character
then repeats comparisons to rediscover a value known on an incoming
edge. Simply reordering the equality tests gave inconsistent results.

## Implementation

The Linux x64 Lazy direct emitter recognizes an immediate assignment
after register allocation. A bounded walk stages a private copy of the
shared path and its exits. The backedge must be provably taken. The
header redefines flags, and the selected equality comparison is retained
so the destination observes the original flags. Unknown states keep the
ordinary dispatch. See the [compiler spec](../../modules/compiler/spec.md)
for the limits.

The copy preserves memory order and conditional exits. It does not
alter either IR, the OSR protocol, register allocation or billing. Extra
native text may increase instruction-cache pressure. There is no mutable
state shared across compilations.

## Verification

The direct-emission tests resolve the copied branches and check rejection
of dynamic states, alias writes, early matches, wrong predicates and
untaken backedges. Also compare guarded and software memory configurations
and run the dWasm suite before release.
