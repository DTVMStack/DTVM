# Change: Core reference types and multiple tables

- **Status**: Proposed
- **Date**: 2027-01-02
- **Tier**: Full

## Overview and motivation

Community modules need nullable references, mutable tables and indexed indirect
calls. The existing native backends assume a fixed inline table at index zero.

## Impact and compatibility

Common, action, runtime, utils and tests. Add a ReferenceTypes feature to
CommunityDefault only. Keep Wasm1_0 and DWasmStrict single-table and numeric.
Use instance-local function indices, never guest pointers. Native lowering and
external object lifetime management are outside this change.

## Implementation plan

1. Validate typed declarations, expressions and instructions under the gate.
2. Route modules using these extensions to the interpreter; preserve the legacy
   table layout and bound growth by declared and configured limits.
3. Exercise execution, invalid modules, resource failures and strict profiles.
