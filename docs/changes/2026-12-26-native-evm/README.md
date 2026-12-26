# Change: Native EVM parity checks

- **Status**: Implemented
- **Date**: 2026-12-26
- **Tier**: Light

## Overview

Run the differential suite and repository state fixtures through Cancun plus Prague opcode fixtures on native Linux x86-64,
Linux ARM64 and Apple Silicon. Compare stable per-case results, not test timings.

## Motivation

The ARM64 smoke test runs one Cancun contract. State tests currently hardcode
interpreter mode, even in MultiPass builds.

## Impact

Test host, GoogleTest reports and CI only. Preserve interpreter defaults and
separate transactions without VM dispatch from JIT coverage.

## Checklist

- [x] Enable synchronous MultiPass and record dispatch.
- [x] Validate coverage and compare results across runners.
- [x] Document replay and add native build gates.
