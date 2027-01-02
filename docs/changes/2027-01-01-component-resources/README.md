# Change: closed component resource handles

- **Status**: Implemented
- **Date**: 2027-01-01
- **Tier**: Light

## Overview and motivation

Continue [issue 839](https://github.com/DTVMStack/DTVM/issues/839) with
nominal local resources. Hosts need to distinguish a borrowed representation
from a transferable owner even though both flatten to i32.

## Impact

Extend only the internal [action API](../../modules/action/spec.md#closed-component-loader).
Fuse direct new/drop lifts and pass same-instance borrows to closed core
functions. No general guest handle table, imports or destructors.

## Checklist

- [x] Validate resource identities, handle types and canonical operations.
- [x] Enforce instance ownership and consumption across host copies.
- [x] Document and test the supported boundary across enabled engines.
