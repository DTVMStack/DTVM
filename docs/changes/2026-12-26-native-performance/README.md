# Change: paired native MultiPass baselines

- **Status**: Implemented
- **Date**: 2026-12-26
- **Tier**: Light

## Overview

Run one Wasm AMM and one Solidity proof workload in fresh native processes
on Linux x86-64, Linux ARM64 and Apple Silicon. Compare the same harness
against base and candidate on each runner.

## Motivation

Correctness smoke tests and x86-only timing cannot quantify native ARM64
startup, lazy compilation or steady-state cost.

## Impact

Opt-in benchmark and PR CI only. No change to execution policy or VM semantics.

## Checklist

- [x] Validate results, gas and JIT dispatch before comparing timings.
- [x] Report paired medians and keep machine-readable samples.
- [x] Add native build and comparison jobs.
