# Change: closed component records and variants

- **Status**: Implemented
- **Date**: 2027-01-01
- **Tier**: Full

## Overview and motivation

Continue [issue 839](https://github.com/DTVMStack/DTVM/issues/839) with
non-nested u32 records and variants with optional u32 payloads. This covers
field order, discriminants, inactive slots and indirect result layout without
introducing recursive types or allocator calls for aggregate members.

## Impact and compatibility

Extend the [action loader](../../modules/action/spec.md#closed-component-loader)
and its internal C++ value API only. Keep scalar and buffer calls unchanged.

## Implementation plan

- [x] Validate definitions, type exports, flattened signatures and options.
- [x] Lower arguments and lift direct and memory results.
- [x] Exercise boundary cases across enabled engines and document limits.

## Risks

Type exports introduce fresh indices. Reject unnamed aggregate references at
the export boundary. Check tags before selecting payloads and validate the
whole aligned memory representation even for inactive payloads.
