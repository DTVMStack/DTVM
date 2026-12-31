# Select small integer diamonds and widen shared negative proofs

- **Status**: Implemented
- **Date**: 2026-12-31
- **Tier**: Light

## Motivation

A comparison implied by a dominating edge can disappear while the
surviving diamond still branches on unpredictable input. Independent
roots can also collide in a shared lookup summary and force a full scan.

## Implementation

After dead assignment elimination, visit only blocks where a two-way
condition folded. Permit a single forwarding edge on each private arm.
Convert one pure integer operation per side to a select with fresh
reads, then reconnect the common join. Keep the original condition.

For already eligible read-only lookup regions, use a 3072-bit shared
summary when both scratch registers are available and LLVM confirms
AVX2 with OS support. The existing depth, expiry and saturation
decisions remain local to each invocation. A fingerprint match
still requires exact evidence or a scan. No additional memory or
cross-invocation profile is used.

## Verification

Exercise forwarders, non-speculatable division, signed comparisons and
input overwrites. Check x86 insertion, extraction, exit cleanup and live
register exclusions. Compare the portable path with the AVX2 path over
all fingerprint positions. Check concurrent compilation under both bounds
modes. Affected optimized MIR may change across compiler versions. Host
feature checks occur only after MIR and outside dWasm lowering.
