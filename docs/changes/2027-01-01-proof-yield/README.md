# Adapt proof maintenance to measured work and tag pressure

Status: Implemented

## Motivation

A replay that evicts a tag can cost more than filling an empty slot.
A profitable shared suffix can shrink a working set enough to turn
off its own discovery. Array and open-addressed searches also repeat
unproductive history trials on every invocation.

## Design

Apply the existing summary prices to measured replay lengths. Keep the same
twelve-tag threshold for discovery and feedback. Treat a profitable contraction
from twelve or more tags to two through eleven as indirect evidence
of sharing. Extend the trial once, with a bounded return to ordinary
probing. All tag matches and invalidations are still mandatory.

Allocate distinct hint bytes from the serial resolver's existing
pool. A grouped search that exhausted its trial asks the next eligible
call to classify its first completed search immediately. Preserve
the shallow restart and cold sampling paths. The cold array scan
uses two groups when both fit and one group near the end. Keep
exhaustion and wrapping behavior on the original scalar path.

## Validation

Check hint consumption after memory changes, single-root migration,
bounded contraction, concurrent instances and both bounds modes.
Compare ordered query windows and controls with the same build of
main. Test dense and sparse inputs separately. Hint state never
authorizes a result or changes dMIR.
