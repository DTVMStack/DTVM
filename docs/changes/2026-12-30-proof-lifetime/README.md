# Price short bursts and share negative lookup proofs

- **Status**: Implemented
- **Date**: 2026-12-30
- **Tier**: Full

## Motivation

On a root change, a third opportunity to use an indexed summary may
never arrive. At the other extreme, deep interleaved scans exceed the
capacity of two independent proofs even when most keys are absent.

## Design

Count savings already realized at the time of replacement. Two uses
saving eight links each repay a sixteen-link debt. Require a single use
to cover that debt itself and to have used the full reduction.

For competing read-only chains, sample a small part of the request
stream. Require both a deep walk and another full trial of requests.
Reuse the existing vector registers for eight complete logical roots
and a shared set of key fingerprints. A clear bit proves absence only
for a published root. A root is published only on reaching null. Leave
for plain scanning after a trial without a successful shortcut.

## Scope and risks

The optional tier needs dead probe outputs, the original private
memory proof and a separate 1024-byte allowance. Failure leaves the
old challenger edge in place. Keep the normal scan layout. No new
memory state, ISA requirement, timing source or dMIR instruction.

Collisions, changing working sets and shallow requests may limit
savings. Compare short and deep scans independently. Measure the cost
of growing the cold code even on queries that never use it.

## Validation

- [x] Test repayment cutoffs and register liveness at each boundary.
- [x] Check shared keys, first hits, incomplete walks and late traps.
- [x] Compare execution modes, bounds mechanisms and concurrent dMIR.
- [x] Screen admission, capacity and scan layout independently.
