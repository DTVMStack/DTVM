# Defer mutable lookup code and select packed words directly

Status: Implemented
Date: 2026-12-31
Tier: Light

## Overview

Short dynamic calls used to pay to generate a mutable proof even when
the entry guard prevented all use. In long calls a link-tracked lookup
branched twice to extract a word from each selected key vector.

## Design

Use the existing serial resolver on Linux x86-64. Sample the low 32 bits
of the first integer argument before replacing RSI with the return address.
Only a first i32 parameter traced to the countdown through entry copies
may defer emission. The observation is a profitability hint. The cold
version implements the complete original function for all arguments.

Place a 14-byte immutable gate in the final page padding before RX
publication. Ordinary serial body entries are page aligned. The gate
ends at a page boundary, so stale resolver entries can distinguish it
from a final body while holding the foreground lock. Short calls jump
to the cold body. The first long call enters the original stub's CALL
before any prologue. Compile the full body once and atomically redirect
the stub. Existing frames and old gate visitors retain their mappings.
If there is no space for the gate, publish the ordinary valid scan.
No new global cache, code page patching, clocks or MIR inputs are needed.

For link-tracked key tests, permute the adjacent 32-bit halves of a
selected word together. Keep the original hash, footprint mapping,
probe order and all invalidation rules.

## Verification

Exercise short-first, long-first and concurrent resolver arrivals with
the shared lookup fixture. Check short-to-long transitions in a private
helper, all four execution configurations on mutation fixtures, normalized
MIR under both bounds modes, and cold and steady performance separately.
The second compilation and retained cold body are costs for mixed demand.
