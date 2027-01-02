# Change: Invoke closed component exports from the CLI

- **Status**: Implemented
- **Date**: 2027-01-03
- **Tier**: Light

## Overview

Dispatch community-profile component binaries to the existing closed
component loader for named, parameterless functions returning u32.

## Motivation

The core loader rejects the component version before resolving the requested
export, even when the C++ component loader supports the lift.

## Impact

CLI only. No host imports, command worlds, core loader changes or strict
profile extensions. See the [action contract](../../modules/action/spec.md).

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [x] CLI specification updated
- [x] Interpreter build and tests pass
