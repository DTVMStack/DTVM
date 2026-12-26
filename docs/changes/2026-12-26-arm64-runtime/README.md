# Change: ARM64 runtime compatibility

- **Status**: Implemented
- **Date**: 2026-12-26
- **Tier**: Full

## Motivation and impact

Native frame walking cannot reliably identify independently linked lazy bodies.
Worker stacks may be smaller than the configured guest budget. Hardened macOS
denies ordinary anonymous executable mappings with only the JIT entitlement.

## Implementation plan

1. Runtime/compiler: bound the physical stack budget and collect guest indexes
   on explicit exception returns, without changing the entry ABI.
2. Common/compiler: opt into a process-wide Apple Silicon MAP_JIT mapping,
   with per-link storage owned by the existing module code pool.
3. Tests: exercise default and full builds, large Wasm modules, recursion,
   error recovery, and signed hardened execution on native CI runners.

## Compatibility and risks

Tracing disables Wasm inlining to preserve guest frames. The hardened option
is for MultiPass-only executables; it requires ownership of the process JIT
mapping. No signing changes are applied to downstream applications.
