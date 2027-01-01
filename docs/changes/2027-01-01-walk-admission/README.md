# Change: Gate lookup code generation on traversal depth

- **Status**: Implemented
- **Date**: 2027-01-01
- **Tier**: Light

## Overview

Use observed traversal depth to arm the existing serial lookup gate.
Keep recently reused entries through one competing insertion.

## Motivation

A large batch can finish entirely at the first two nodes. Count alone
can therefore allocate a page without a useful proof. Separately, six
rotating helpers defeat a five-entry template directory.

## Impact

The cold sampler occupies existing page slack. A demanded third probe
records one bit of demand through a monotone stub update. Generation
still requires a later large enough batch. A late transition can leave
one deep batch running without a proof. Only the admission decision
is shared between instances. No guest memory or proof contents escape.

The directory spends one avoided page allocation to protect an entry
against at most one competing insertion. This bounds stale protection.
Eight descriptors cost 64 bytes per eligible compiler, formerly 60.
The packed page offsets are internal. Rebuild the compiler and runtime
together. Full equality remains mandatory after the prefix filter.

## Checklist

- [x] Compare cold depth sampling, template reuse and their combination.
- [x] Cover writes, traps, shared instances and resolver publication.
- [x] Check both memory modes and compare deterministic lowering.
- [x] Update compiler specification.
