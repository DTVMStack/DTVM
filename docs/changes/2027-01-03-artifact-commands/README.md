# Change: SinglePass artifact commands

- **Status**: Implemented
- **Date**: 2027-01-03
- **Tier**: Light

## Overview and motivation

Expose the existing [artifact workflow](../../user-guide.md#precompiled-wasm)
as discoverable commands. Keep native execution explicit even without a
source file. Never infer trust from an extension or file header.

## Impact

CLI only. Use the same profile selection, runtime API, format and validation
as the existing flags. Preserve ordinary single-input invocations.

## Checklist

- [x] Add compile and trusted reload commands and document their syntax.
- [x] Check fresh-process interoperability with the existing flags.
- [x] Check strict feature profiles and invalid inputs.
