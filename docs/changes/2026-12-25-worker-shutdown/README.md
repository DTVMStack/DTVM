# Synchronize JIT worker shutdown

- **Status**: Implemented
- **Date**: 2026-12-25
- **Tier**: Light

## Motivation

An idle worker can miss an interrupt between checking the condition and
blocking. The owner then waits indefinitely in join. The Lazy OSR test
exposes this window by repeatedly creating and destroying worker pools.

## Plan

Publish queue size changes and stop predicates under the queue mutex.
Preserve eager draining with exactly one tail callback per worker and
Lazy interruption without starting queued work. Verify both lifecycles
and exercise the OSR test with a delayed condition wait.

## Verification

Delaying entry to pthread_cond_wait by 1.5 ms in a diagnostic preload
reproduced a 25-second timeout on the first OSR iteration before the fix.
The same test with the delay passed 50 consecutive times after the fix.
The full Debug Lazy test executable passed all 43 tests. The checked-in
tests use no timing assumptions or preload library. The owner still joins
outside the lock. No compilation decision, dMIR, or code publication
protocol changes.

## CI comparison

The EVM performance workflow builds its main library with precompile
fallback enabled. The candidate used the default OFF. Explicitly enable
the same option for the benchmark suite. Dry runs for both benchmark
modes now match the baseline CMake feature set. Sampling and regression
limits are unchanged. The mismatch alone does not establish the cause
of the observed interpreter timing variation.

In the interleaved comparison, stage each library under a sibling path
of equal length. This controls an input to both argv and the EVMC
environment. The previous library paths were 31 and 15 bytes long.
Both benchmark modes still run the same tests and repetitions.

## OSR warmup race

With a single available CPU the worker can publish before warmup exits.
Publication clears the cooldown. Further iterations then enter OSR and
can bypass the second site or count a premature re-entry. Queue each
site on the last of 32 visits. Keep all re-entry, concurrency and trap
assertions. This assertion race is distinct from the shutdown hang.
