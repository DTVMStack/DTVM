# Adaptive walk trials and compact template history

Status: Implemented

## Decision

Keep the existing proof rules and use retirement as the negative signal.
The bank can extend the initial trial after a complete deep reduction.
After that it renews on a real shortcut. An expired bank records only
the order of the remaining work. A similar batch starts on the ordinary
scan, decreasing the penalty. A much larger batch can retry immediately.
For example, retiring with 1009 requests left writes 9. Two calls with
1025 requests decay the hint to 7 and the third retries. A batch of 8193
can retry immediately. A productive trial needs no shared writes to renew.

Only promoted local conditional link templates can borrow a byte. The
module allocates at most 256 bytes on demand and never hands a live slot
to another template. The foreground lock protects assignment. Following
publication, byte loads and stores may interleave. Lost updates affect
scheduling only. No branch can skip the original scan without fresh
evidence, and no hint indexes memory. No RX rewrite or dMIR changes.

Keep eight hot entries. Store the remaining exact page pairs in five
bytes each, with an optional narrow-page tag. Require the same full
comparison on every candidate. Trial storage grows to 120, 440 and 960
bytes. Dropping a descriptor never frees code.

## Validation

The serial walk tests cover decay, larger batches, successful renewal,
a new key after renewal, disjoint instances, resolver races, colliding
discriminators, wide offsets and eviction. Check the paper benchmarks
separately from repeated-template generation counts. Only local serial
Linux x86-64 lazy code with the existing eligibility checks participates.
