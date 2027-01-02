# Change: Optional Wasm trap core dumps

- **Status**: Implemented
- **Date**: 2027-01-03
- **Tier**: Full

## Overview and motivation

Preserve guest state for post-mortem debugging without rerunning a trap
or enabling native crash dumps.

## Impact

The runtime optionally reports guest function indices at unwind. The CLI
owns the output path and serializes a partial WebAssembly core dump.

## Implementation plan

- [x] Capture bounded interpreter frames and a JIT entry fallback.
- [x] Encode core sections, trap reason and a bounded memory snapshot.
- [x] Decode the output from CLI tests and compare default behavior.

## Compatibility and risks

No guest imports, feature changes or extra metered instructions. Keep file
I/O outside guest execution, avoid overwriting files and restrict access:
guest memory can contain secrets. Debug output failures must not mask traps.
