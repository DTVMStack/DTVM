# Specialize pure integer calls and narrow loop accesses

- **Status**: Implemented
- **Date**: 2026-12-27
- **Tier**: Full

## Motivation

An integer comparison that depends on many input bits in a leaf may
depend on just one after the caller masks or shifts an argument.
Separately, updating a fixed byte or word on each loop iteration can
create a load dependency on the preceding store.

## Design and impact

The action visitor and x64 Lazy Tier-0 compose bounded pure calls before
emission. See the Singlepass module specification for eligibility, work
limits and fallback. The x64 direct emitter also forwards narrow loop
stores under the compiler module's existing address and alias proof.
Neither change modifies dMIR, the calling convention or shared state.

## Verification

- [x] Compare shallow inlining and symbolic composition on a dependent
  chain. Reject shallow inlining when it hides the argument constraints.
- [x] Exercise masked, literal, unrestricted and excessive calls, including
  an unsupported trapping suffix.
- [x] Check signed and unsigned widths, live final values, overlapping
  stores, clobbers, loop entry and the memory boundary.
- [x] Compare interpreter and JIT modes with both memory check settings.
  Exercise dWasm and repeated concurrent OSR tests.

## Compatibility and risks

Both optimizations are disabled for dWasm. Eliminating a pure leaf can
reduce native stack usage and bypass its tier counter. The wrapper keeps
its own stack check. Calls with effects or unsupported operations retain
normal execution. No assumption is made about concurrent tier publication.
The loop proof requires ordinary unshared memory. Keep the initial load
and every store in order. Re-extend the stored low bits on the backedge
so the exit still sees the full arithmetic value.
