# Lower i64 literal division and remainder on x86-64

- Status: Verified
- Date: 2026-12-22
- Tier: Light

## Overview

Keep i64 non-power-of-two divisor literals visible to target lowering.
Use LLVM 15 division parameters to select high multiply, shift and
correction sequences for signed and unsigned operations.

## Motivation

Decimal conversions and fixed-unit conversions repeatedly execute DIV or
IDIV in the loop body, even with a known nonzero divisor.

## Impact

Preserve the existing zero, unit, power-of-two and dynamic paths. The Wasm
frontend evaluates the dividend once. The x86 backend uses the same rules
for literal operands of direct dMIR division and remainder instructions.
The decision depends only on the opcode, width and literal bits.

## Verification

Run spec_extra/multipass_i64_const_div_rem with eager and lazy compilation.
For a process-level decimal digit counting benchmark, run the following
from this directory with both builds. Change div_u to div_s for signed input.

```sh
wat2wasm digits.wat -o /tmp/digits.wasm
dtvm -m multipass --enable-multipass-lazy --disable-multipass-multithread -f run /tmp/digits.wasm
```
