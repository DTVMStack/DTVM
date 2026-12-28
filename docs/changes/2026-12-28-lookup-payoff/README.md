# Change: Reuse profitable read-only search results and isolate cold code

- **Status**: Implemented
- **Date**: 2026-12-28
- **Tier**: Light

## Overview

Use observed savings to guide reuse on tagged read-only walks. Separate
the repeated search from learning code in the x86-64 Lazy direct emitter.

## Motivation

A complete observation is useful only to the extent it avoids later work.
Changes to the learning path in #795 also changed the address of the hot
paired search even on long chains.

## Design

Keep the paired scan ahead of observation and prefix copies. Layout alone
did not remove the cost of repeated hits. For read-only queries, retain
the first matching logical cursor after a deep search. Require an exact
root and key repeat after the next prefix. Renew the observation window
only when this actually replaces a traversal or the mask rejects a query.
The first four probes of the scan exit directly on a hit. Saving every
hit penalized short chains. In particular, repeated cold hits near the
end of an eight-node chain could keep the observer running indefinitely.
Require eight failed probes after the head during observation, while
preserving the original four-probe test on complete misses. Early root
replacement also hurt alternating roots, so the two-request admission
rule stays in place.

## Impact

Maintain the [compiler contract](../../modules/compiler/spec.md).
No changes to dMIR, shared runtime state, tier selection or dWasm.

## Checklist

- [x] Compare observation and layout changes in isolation and together.
- [x] Verify the root, duplicate key, alias and trap boundaries.
- [x] Update the compiler contract.
- [x] Check compilation cost, deterministic lowering and benchmark controls.
