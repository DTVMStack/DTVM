# Change: closed WIT world exports

- **Status**: Implemented
- **Date**: 2027-01-01
- **Tier**: Light

## Overview and motivation

Continue [issue 839](https://github.com/DTVMStack/DTVM/issues/839) with
binary inline interface exports and host-declared WIT function requirements.
Hosts need to distinguish functions with identical core signatures and
address same-named functions in different interfaces.

## Impact

Extend only the internal [action API](../../modules/action/spec.md#closed-component-loader).
Keep flat calls and the existing Canonical ABI path. Bound instance members
within the section budget and share instances across re-exports.

## Checklist

- [x] Validate instance definitions and exports in declaration order.
- [x] Check required signatures and dispatch scoped calls.
- [x] Document the subset and verify across enabled engines.
