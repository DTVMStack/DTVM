# Sample unassisted searches after history expires

Status: Implemented

## Motivation

Grouped searches periodically pay for a full history trial even when
ordinary probes repeatedly terminate before one useful group.

## Plan

Sample real unassisted requests after an unpaid trial. Bound the number of
samples, detect phase changes from observed depth and recheck full history.
Compare fixed and depth-sensitive windows on ordered traces. Exercise phase
changes and traps, review generated instructions and compare dMIR output.

## Design and limits

An expired history provides the treatment signal. The next eligible
batch measures the first search without consulting any cached result.
A stride threshold estimates whether reuse might recover meaningful work.
The high bits of an invocation-local site's hint bound the sampling window.
A deep measurement cuts it short. This deterministic estimate can be
biased by a regular first query. A mandatory full trial after at most
three controls in serial execution limits that bias. No clocks, random
state or extra guest loads are required.

For shallow open addressing, a temporary vector flag repeats a four-step
scalar group once before falling through to the ordinary continuation.
Every step retains its key, sentinel and wrap exits. The shared hint
never authorizes a result or changes a guard.

## Verification

Compare fixed and depth-sensitive control windows, unconditional scalar
prefixes and one versus two short groups. Verify changing terminals and
second-query traps with SerialWalkResamplesAfterShallowBatches. Compare
the emitted control flow and normalized dMIR under both bounds modes.
