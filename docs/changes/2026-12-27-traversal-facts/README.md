# Reuse traversal facts in x64 Lazy JIT

- **Tier** Light
- **Status** Implemented
- **Date** 2026-12-27

## Goal and plan

Separate evidence about node identity, reachable length, order and key values.
Study two uses independently and together. A certified permutation preserves
length and can support scheduling a short non-null prefix. A repeated immutable
search can learn key and edge facts from demanded reads. Keep proofs local to
one native loop invocation and reject unsupported effects. Preserve first-hit
order, traps, live registers and the original fallback. Check short and long
lists, alternative key widths, concurrent compilation, dWasm, compile overhead,
CoreMark, WAPM and PolyBench against the merged baseline.

## What survives an iteration

A fact requires both a witness and a proof that the intervening effects
preserve it. Different facts about the same traversal have different
lifetimes. Apply each fact only in the clone reached through its witness.

| Fact | Evidence | Read-only backedge | Reversal and verified splice |
| --- | --- | --- | --- |
| Non-null prefix | Bounded preflight or completed traversal | Preserved | Length preserved |
| Root successor | Load at the current root | Preserved | Replace from the last proven link update |
| First key and final miss value | Demanded loads | Preserved | Discard positional values |
| Bits common to every key | Complete miss | Preserved | Unused in the mutating version |

Any unknown write, call or unsupported entry excludes the read-only version.
The mutating version still requires the existing disjointness and complete
permutation proof. No observation escapes the current invocation. The
compiler uses no profiling state, addresses, timing observations or module
names to choose a transformation.

## Consumers and checks

For a complete miss with keys k0 through kn, compute the bitwise complement
of the OR of all (ki XOR k0). Call this mask M. Every matching query q
satisfies ((q XOR k0) AND M) = 0. The converse need not hold. A possible
match must follow the original order, including duplicates. This supports
both inline and indirect keys, even with unaligned or overlapping fields
in the immutable version. Learning performs no extra guest reads. Use the
mask only after it has explained a real miss. Failed observations are
bounded by the low three bits of the original unit countdown.

For a certified permutation, schedule a peeled rotation using one carried
edge. The second load of each pair uses the same current cursor, so the
next link can issue before the payload dependency without reading a future
payload. Retain the hit exits. An additional carried edge increased code
and did not consistently improve the experiment. Range summaries alone
failed to exclude holes between valid keys.

Machine-code tests check both accepted shapes and rejected effects. Guest
tests cover cyclic early exits, out-of-bounds suffixes, duplicates, changes
to payloads and roots, and unsigned comparison boundaries. Native replay
compared the selected and ordinary list regions over 5,375 inputs, including
the full linear memory, exit registers and flags. No dMIR, ABI, publication,
OSR or dWasm changes are required.
