# Extend shared negative lookup proofs to disjoint output stores

## Motivation

A shared set can admit false positives from unrelated roots. A query
that writes metadata in the same record can also miss the shared tier
when the latch computes a fresh address in the old address register.

## Design

Use two positions in the selected 64-bit word on the AVX2 path. The
second projection avoids aligned low bits without selecting another
vector. The prefix, exact trials, depth gate, expiry and code budget are
unchanged. No counters or profiles survive the region.

Admit an unconditional output latch after the existing field separation
proof and the terminal liveness checks succeed. Check reads before a full
address redefinition. The result cursor still drives the original latch
on every hit and miss. Key and successor writes remain on existing paths.
The optimized region is emitted after MIR and does not change dWasm.

## Validation

Exercise a disjoint latch store and a read before redefinition. Check
both insertion and query encodings. Replay source-ordered keys on
four- and six-root snapshots with metadata writes, then separately
update root keys and check the full table digest. Compare against the
previous compiler, including short walks and live-register exclusions.
