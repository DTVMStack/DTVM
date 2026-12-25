# Collapse bit-affine expressions in x64 Singlepass

- **Tier**: Light
- **Status**: Implemented
- **Date**: 2026-12-25

## Motivation

An arithmetic leaf can remain in Tier-0 even after its caller is
promoted. Assigning more local registers removed spills in a CoreMark
helper but also increased temporary pressure and gave inconsistent
speedups. Its longest dependency chain repeatedly selected between
two expressions differing by a constant.

## Design

The [Singlepass specification](../../modules/singlepass/spec.md)
describes the eligibility and cost limits. Before emitting instructions,
symbolically execute a pure prefix over the bits of its arguments.
An output row represents one parity and a constant. Factoring out a
repeated row and grouping equal shift distances reduces serial work.
Use the first maximum-frequency candidate on ties. All scratch state
belongs to the current invocation. No runtime lookup tables, names,
profile thresholds or new stub transitions are involved.

The regular x64 path also folds an immediate AND used only by an
integer select. The bounded LEB reader uses unsigned shifts to handle
the sign padding of full-width negative constants. dMIR generation,
register allocation policy, memory checks and tiering stay unchanged.

## Validation

Run the core and spec_extra suites in Singlepass and eager and lazy
Multipass with both memory-check modes. The new bit_linear_prefix and
singlepass_masked_select fixtures exercise wrapped shifts, high bits,
a live local at the cut, multi-bit truth values, dynamic masks and
different result widths.

In an 11-round diagnostic on a shared x86-64 host, the extracted
arithmetic helper took 181.18 ms on main, 148.91 ms with mask folding,
54.39 ms with affine folding and 54.08 ms with both. The replay used
50,000 outer iterations per process and checked identical output.
Scheduling induction updates earlier in a separate matrix experiment
did not consistently help, so the matrix emitter is unchanged.
