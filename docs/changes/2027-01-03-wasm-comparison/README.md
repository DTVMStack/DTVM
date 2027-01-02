# Change: Compare Wasm interactions and workloads against Wasmtime

- **Status**: Implemented
- **Date**: 2027-01-03
- **Tier**: Light

## Overview

Run identical binary inputs through a pinned Wasmtime and labeled DTVM
interpreters. Compare results and command streams, retaining failure evidence.

## Motivation

Individual instruction probes do not establish that features compose or
that compiler-produced WASI commands can load.

## Impact

Developer tests only. An explicitly built component driver uses the existing
embedding API; no change to CLI behavior, profiles or default build products.

## Checklist

- [x] Compare unmodified workloads and interaction cases.
- [x] Check strict presets and dedicated dWasm builds.
- [x] Verify the [report and reproduction steps](../../../tools/wasm_conformance/README.md).
