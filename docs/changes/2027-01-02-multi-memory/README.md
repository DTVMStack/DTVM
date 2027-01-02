# Change: Core Wasm multiple memories

- **Status**: Implemented
- **Date**: 2027-01-02
- **Tier**: Full

## Overview and motivation

Allow guests to separate linear memories without combining their address spaces.
Keep legacy binaries, validation and deterministic execution unchanged by default.

## Impact and compatibility

Common, CLI, action, runtime and tests. Opt in via WasmFeatures.MultiMemory
or --enable-multi-memory outside dWasm. Cap the combined index space at 100
memories. Existing host pointer APIs continue to address memory zero.
Native backends assume a single memory; execute indexed modules in the
interpreter and reject native artifacts for them. No memory64 or shared memory.

## Implementation plan

- [x] Validate counts, memargs, memory indices and data targets.
- [x] Resolve aliases, select memory per instruction and check both copy ranges.
- [x] Verify strict profiles, bounds, growth, imports and bulk operations.
