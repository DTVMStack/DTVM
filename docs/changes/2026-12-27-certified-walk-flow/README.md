# Carry proven values across certified walks

- **Status**: Implemented
- **Tier**: Light
- **Date**: 2026-12-27

## Goal and plan

Reduce the dependent load chain inside repeated lookups and their consumers.
Restrict changes to already certified x64 Lazy loop versions. Compare direct
memory comparisons and link forwarding separately and together. Require
exact equality, recovery of live registers, unambiguous path facts and the
original fallback. Exercise aliases, misses, early and terminal hits,
post-trap state, dWasm, parallel compilation and performance controls.

## Decisions and checks

Fold equality into a memory comparison only at the validated guest width.
The memory proof separates payloads from every reversed link. This allows
the link store to precede the comparison and the last payload to be
reloaded once on exit. No intermediate key value escapes the matched lane.

Carry one link between iterations on the shorter comparison path. Reuse
the dead XMM0 already checked for guard scratch space. Every exit of
the three-lane rotation saves the previous link before assigning results.
An early hit keeps that value only for an empty suffix. Otherwise the
suffix supplies the final link. A completed splice supersedes it. The
head may be the matched node, so the load after detachment must read
memory. Any conflicting incoming fact also keeps the original load.

The control using only link forwarding slowed some lengths. Limit it to
certified splicing loops with foldable keys on all search paths. Keep
all changes in the direct emitter with no changes to dMIR, publication
or guard criteria. Exercise byte, word, full-width and unproven keys,
the final-node alias and a splice consumed on the next iteration.
