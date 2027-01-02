# Change: deterministic Preview 2 timers and terminals

- **Status**: Implemented
- **Date**: 2027-01-02
- **Tier**: Light

## Overview and motivation

Rust command components import duration subscriptions and terminal detection
even when stdio is redirected. Support these in the [host](../../modules/host/spec.md)
without consulting the machine clock or terminal.

## Impact and plan

1. Advance virtual timers on blocking waits and return only ready indices.
2. Lower optional terminal handles from explicit per-stream configuration.
3. Exercise canonical calls and drops independently of version and type alias
   decoding. Keep Preview 1 and dWasm unchanged.
