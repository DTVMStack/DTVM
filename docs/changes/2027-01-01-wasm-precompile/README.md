# Change: Persistent SinglePass modules

- **Status**: Implemented
- **Date**: 2027-01-01
- **Tier**: Full

## Overview and motivation

[Issue 838](https://github.com/DTVMStack/DTVM/issues/838): reuse native code
across processes without sharing a live code pool or depending on ASLR.

## Impact and compatibility

Runtime and CLI gain explicit compile/save/load paths. SinglePass gains an
eager image output. Ordinary Wasm execution and the process cache stay separate.

## Implementation plan

- [x] Emit relocatable x86-64 code and symbolic fixups.
- [x] Validate the envelope and target before installing code; expose CLI flags.
- [x] Compare independent builds and test reload and rejection in new processes.

## Risks

Native code requires trusted provenance. Checksums detect damage, not forgery.
Reject unrecognized relocations instead of persisting process addresses.
