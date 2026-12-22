# Signed immediate division in x64 Singlepass

- Status: Verified
- Date: 2026-12-22
- Tier: Light

## Overview

Use a signed high multiply for i32 and i64 division and remainder by
non-power-of-two signed immediates. Keep the existing cases for zero,
powers of two, and divisors outside the immediate representation.

## Motivation

Decimal digit counting and fixed-scale integer conversions currently pay
for a hardware divide and trap checks at each iteration.

## Impact

Only x64 Singlepass instruction selection changes. For a w-bit dividend x
and positive divisor magnitude d, let s = floor(log2(d)) - 1, S = 2^(w+s)
and m = ceil(S/d). Require m*d - S < 2^(s+1). If necessary, increment s
and recalculate m, which guarantees the bound. The error in x*m/S is
strictly smaller in magnitude than
1/d. The error is strictly negative for
negative dividends because d cannot divide S. After taking the floor,
adding the sign bit therefore gives truncation toward zero even for
negative exact multiples. The remainder uses the positive magnitude.

No new Wasm operations, gas charges, feature checks or mutable shared state.

## Verification

Run the spec_extra singlepass_signed_const_div_rem assertions with and
without --disable-wasm-memory-map. For a process-level decimal digit
counting benchmark, run these commands from this directory with both builds.

```sh
wat2wasm digits.wat -o /tmp/digits.wasm
dtvm -m singlepass -f run /tmp/digits.wasm
```
