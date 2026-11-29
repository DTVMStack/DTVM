# Reuse Wasm memory reservations and compiler state

- **Status**: Proposed
- **Date**: 2026-11-29
- **Tier**: Full

When Wasm linear memory outgrows a mapped bucket, the allocator moves it
to an independent mapping. Subsequent growth uses that mapping's own
capacity. The first move retains the bucket's existing protection,
copying, and retirement rules. Guest page limits apply before growth.

Multipass keeps FastRA's register-class orders in each compile context.
It checks target, callee-saved and reserved registers before reuse.
The object loader borrows the emitted bytes during parsing and copying,
then retains up to 64 KiB of capacity in the context. These changes preserve
register selection, relocation processing and the code publication path.

See the [runtime specification](../../modules/runtime/spec.md) and
[compiler specification](../../modules/compiler/spec.md).

The [benchmark report](BENCHMARK.md) includes matched process measurements,
incremental compiler experiments and the mapping correctness checks.
