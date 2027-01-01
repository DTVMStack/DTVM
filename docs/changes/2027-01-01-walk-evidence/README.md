# Change: Delay lookup trials and retain recently reused regions

- **Status**: Implemented
- **Date**: 2027-01-01
- **Tier**: Light

## Overview

Separate guest demand for a longer scan from demand for another code
template. Use only observations already available in the serial path.

## Motivation

Even the initial sixteen-query trial can be expensive when every lookup
finishes in one or two probes. A FIFO of four entries also recompiles every
helper in a five-way rotation, even when all exits are locally reusable.

## Impact

For a promoted conditional link update with separate cursor, address and
key scratch, run the first two comparisons in guest order. On the second
mismatch, initialize the usual short trial and join before checking the
link. Only a complete reduction can publish a new tag. Shallow updates
have no bank to repair. The extra code has a separate 192-byte limit
within the existing page budget. Unreachable padding preserves the
cache-line offset of the original learning loop.

Keep five module-local descriptors in recency order within the old
64-byte budget. Exit bytes can reject a candidate, never authorize it.
Access stays under the foreground lock. Eviction forgets metadata only.
The serial gate excludes dWasm and background compilation.

## Checklist

- [x] Compare isolated and combined changes under changing depth and reuse distance.
- [x] Check shallow-to-deep writes, traps, resolver races and deterministic lowering.
- [x] Document the scope and limits in the compiler specification.
