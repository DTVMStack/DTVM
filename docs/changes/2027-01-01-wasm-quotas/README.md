# Change: Wasm resource quotas

- **Status**: Implemented
- **Date**: 2027-01-01
- **Tier**: Full

## Overview

Give embedders deterministic admission and growth limits for raw Wasm
without requiring instrumentation ([#836](https://github.com/DTVMStack/DTVM/issues/836)).

## Impact

RuntimeConfig sets page and element ceilings per memory and table, and a
live Wasm instance ceiling per isolation. Common supplies distinct errors;
action applies the effective maxima. Defaults preserve existing limits.

## Implementation plan

- [x] Reject oversized minima before allocating the instance layout.
- [x] Reserve slots across start functions and release on failure or deletion.
- [x] Exercise guest growth, repeated denials and recovery in specUnitTests.

## Compatibility and risks

Keep module declarations unchanged and intersect ceilings with existing
limits. Count in-progress starts so reentrant host calls cannot overbook.
These logical limits do not meter compilation, host allocations or EVM.
