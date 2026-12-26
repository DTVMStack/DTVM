# Change: ARM64 EVM gas register

- **Status**: Implemented
- **Date**: 2026-12-26
- **Tier**: Light

## Overview

Enable the existing opt-in EVM gas local on AArch64 MultiPass. LLVM promotes
the local to SSA and allocates registers without reserving an ABI register.

## Motivation

Avoid repeated instance and message loads, stores and null checks between
gas synchronization points. Keep memory metering as the default.

## Impact

No new calling convention or change to gas schedules. Reuse the existing
frontend synchronization contract (see the compiler module specification).

## Checklist

- [x] Enable the existing option on ARM64 without x86 headers.
- [x] Check GAS after a cold storage read, exact gas and out-of-gas.
- [x] Document register allocation and validate native performance and parity.
