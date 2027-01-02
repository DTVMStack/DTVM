# Change: bounded writable Preview 2 preopen

- **Status**: Implemented
- **Date**: 2027-01-03
- **Tier**: Full

## Overview and motivation

Exercise create, positional write and read in a standard component for #835
without introducing ambient authority or persistent storage.

## Impact and compatibility

Extend the [fixture host](../../modules/host/spec.md) only by opt-in.
Keep the [component profile](../../modules/action/spec.md), default read-only
policy, Preview 1, strict core loaders and dWasm exclusions unchanged.

## Implementation plan

1. Validate a bounded writable snapshot and track rights per descriptor.
2. Bind positional writes and support create, exclusive create and truncate.
3. Exercise aliases, isolation, limits and traps and compare with Wasmtime.

## Risks

Keep stable references across file growth, check ranges before mutation,
and charge sparse gaps against the same quota as payload bytes.
