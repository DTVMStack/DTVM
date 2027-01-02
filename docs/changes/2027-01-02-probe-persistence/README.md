# Verify continued locality before restoring full probe history

- **Status**: Implemented
- **Date**: 2027-01-02
- **Tier**: Light

## Overview

A recovered sample earns four requests to confirm continued reuse.
Use existing history credits after confirmation. On the scalar path,
follow predictable direct and empty exits before combining branches
when outcomes change and the latch kills the key.

## Motivation

A late paid sample in a hot batch currently admits a full trial even
if the next batch immediately becomes cold. Shallow lookups have
little opportunity for history reuse and pay for two exit tests.

## Impact

Keep the scope to serial x86-64 grouped ring probes. Preserve the
independent observation phase, guest validation and access order.

## Checklist

- [x] Compare alternating and sustained batches.
- [x] Isolate the shallow path on ordered sparse traces.
- [x] Check fuel, concurrency, dMIR and unrelated workloads.
