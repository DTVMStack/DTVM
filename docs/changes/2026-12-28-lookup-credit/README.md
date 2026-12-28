# Change: Budget and retain read-only lookup evidence

- **Status**: Implemented
- **Date**: 2026-12-28
- **Tier**: Light

## Motivation

An avoided short walk and a long one currently buy the same observation
window. Switching between independent roots can also discard useful
observations before the next request for either root.

## Implementation

Keep state in dead registers on the x86-64 Lazy direct path, within the
existing [compiler constraints](../../modules/compiler/spec.md). Measure
savings separately from eligibility. Preserve the exact first match and
all guest-visible terminal values. Compare both ideas independently and
together, including ordered requests, short chains and changing keys.

Use the existing saturated probe count to measure a lower bound on
work saved by each rejected query. Spend that credit on replacing a
second proof. Charging every short miss against the whole observation
window too aggressively hurt mixed workloads. Pinning two proofs hurt
phase changes. Retain ordinary admission when credit is insufficient.

Short, changing buckets can pay for root checks without ever observing
the same new root twice. Check the remaining budget on one-off lookups
and emit a separate grouped scan after the hot code for expired
observations. Preserve the prefix and both early exits at every probe.

The scope is limited to read-only tagged walks with enough scratch
registers. No new ISA dependency, public API or shared state is needed.

- [x] Evaluate bounded credit and root retention.
- [x] Exercise live scratch registers, traps and duplicate keys.
- [x] Check parallel lowering, compile time and benchmark controls.
- [x] Record the selected policy and limits.

## Follow-up for repeated hits

Alternating roots can repeatedly return the same key at different
positions. Keeping two negative proofs cannot save those traversals.
After a deep hit, use an equal key and a changed logical root as a
signal to try exact positions. Delay switching until half the window
has elapsed while learning or the full window with established evidence.
Immediate switching lost useful rejections on mixed hit and miss streams.

Reclaim the existing vectors for four recent requests. Require full
root and key equality and a nonzero cursor. Expire unproductive history
into the grouped scan. Check a matching spare before charging one-off
queries. Expiring the spare after an unproductive interval lost the
benefit on a two-bucket block trace. Omit history when it would exceed
the code limit.
Exercise alternating roots, duplicate keys, slot zero, wrapped indices
and a final demand trap in the index pool tests.

## Shallow hits and delayed setup

The initial version slowed down repeated head hits. Compare the cold
head before saving the logical root. A null link ends the request before
initializing the reduction. Keep the original head in the proof on a
deeper walk. Starting the proof three or four nodes later lost useful
whole-chain rejections on the two-bucket block replay.

After expiry, put the latch next to the head comparison and keep the
successor loop separate. Groups of three successors keep the same
number of static probes as the old group of four. Where the latch is
close enough, use short backward hit and null exits to leave space for
the optional position history. The existing code budget still applies.

- [x] Compare delayed setup, head layout and tail group sizes separately.
- [x] Check a missing successor, duplicate matches and a newly demanded
      invalid link after a run of head hits.
