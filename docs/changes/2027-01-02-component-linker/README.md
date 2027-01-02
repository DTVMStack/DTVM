# Change: explicit component linking

- **Status**: Implemented
- **Date**: 2027-01-02
- **Tier**: Light

## Overview and motivation

Continue [#839](https://github.com/DTVMStack/DTVM/issues/839) with non-WASI
host functions and interface imports. A closed list of built-in WASI names
cannot express application-defined WIT dependencies.

## Impact

Add an opt-in [action API](../../modules/action/spec.md) with no ambient
resolution. Keep the existing closed and WASI paths, runtime feature profiles
and core entry points unchanged. Do not enable this linker in dWasm.

## Checklist

- [x] Register typed native entries and validate ordered component signatures.
- [x] Resolve imports, aliases, canonical lowers and explicit core arguments.
- [x] Test positive and negative links and strict build isolation.
