# Reuse expired lookup registers for exact results

- **Status**: Implemented
- **Date**: 2026-12-31
- **Tier**: Light

## Motivation

A full replay to register a new root may consume the remaining useful
lifetime of a shared summary. Conversely, a transition to successful
lookups can make the summary expire while exact positions become useful.

## Plan

1. Estimate the remaining opportunity from the guest countdown and proof
   age. Decline replay when fewer than one rotation per required reuse
   remains. Keep a completed miss available for exact adjacent reuse.
2. On expiry, enter fresh bounded position history when present. Never
   reuse summary bits as cursor evidence. Preserve the plain fallback.
3. Compare both decisions separately and together. Check collisions,
   late traps, root changes, both bounds modes and parallel dMIR.

## Verification

The six-root transition from misses to recurring deep hits reduced
median paired CPU time by 63.9% across eight seeds on one EPYC host.
The four-root control was within noise. The ablation attributes the
large effect to starting fresh position history. The replay gate bounds
late construction work and does not explain that speedup. A competing
two-entry FIFO that reduced fingerprint capacity regressed both trace
screens and was discarded. No general trace speedup is claimed.

The added WAST cases cover changed keys, shared terminal keys, a late
trap and a short remaining lifetime. Checked 182 compiler tests, 133
spec units in four modes with both bounds configurations, 24 rounds of
OSR and validation tests and 80 normalized dMIR comparisons.
