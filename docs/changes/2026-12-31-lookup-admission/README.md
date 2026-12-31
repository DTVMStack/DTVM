# Change: Trial and protect exact lookup misses

- **Status**: Implemented
- **Date**: 2026-12-31
- **Tier**: Light

## Overview

Trial a completed read-only miss before its first adjacent reuse. Protect
a useful result for a bounded distance before allowing replacement.

## Motivation

Requiring adjacent repetition misses separated requests. Unconditional
replacement lets noise evict the working set.

## Impact

Only the private x86 lookup emitter and benchmark controls change.

## Checklist

- [x] Compare admission, retention and migration on identical traces
- [x] Verify zero keys, logical roots, expiry and guest execution modes
- [x] Update compiler contract and validate build
