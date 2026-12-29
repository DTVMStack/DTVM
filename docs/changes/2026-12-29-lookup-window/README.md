# Change: Adapt the lifetime of private lookup history

- **Status**: Implemented
- **Date**: 2026-12-29
- **Tier**: Light

## Overview

Separate the lifetime of proven lookup positions from the layout of ordinary
scans. Use prior deep reuse to pay for holding positions across a cold
phase. Skip consecutive duplicate insertions and keep the extra budget
check off the common scan path.

## Motivation

A fixed observation window can retire a productive history just before
repeated deep queries resume. Repeated insertion can also crowd out other
roots.

## Impact

Keep the [compiler contract](../../modules/compiler/spec.md), local state,
code limits and demand order. No changes to the guest or runtime ABI.

## Checklist

- [x] Isolate admission, replacement and code placement.
- [x] Check phase transitions, first matches, nulls and trap order.
- [x] Compare bounds modes, parallel compilation and application controls.
