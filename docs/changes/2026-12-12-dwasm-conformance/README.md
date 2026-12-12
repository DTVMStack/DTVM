# Change: Verify dWasm conformance per case and execution policy

- **Status**: Implemented
- **Date**: 2026-12-12
- **Tier**: Light

## Motivation

A green aggregate test does not prove that all fixtures ran. In particular,
directory discovery can lose an entire fixture and some WAST commands have
no implementation in the runner. The CI contract should identify a failure
by source case, mode and memory policy, and allow a single-case replay.

## Plan

- [x] Separate the test obligations for Wasm, dWasm, EVM and benchmarks.
- [x] Register source cases explicitly and check actual results against the required matrix.
- [x] Exercise a pinned WebAssembly core subset and local deterministic traps.
- [x] Verify positive and negative controls in both CPU exception configurations.

## Design decisions

The unit of isolation is a WAST file. It owns a sequence of module loads,
invocations, traps and state observations. Splitting at an assertion would
lose the state under test. Grouping by engine alone makes a process crash
hide later cases. Registration comes from source files, and CI checks the
generated commands and the resulting JUnit entries independently. An
explicit core list lets us pin the inputs without copying upstream files.
See the [test contract](../../modules/tests/spec.md) and
[replay instructions](../../testing/README.md#dwasm-conformance).

The previous EVM unit job selected a suite absent from the shell dispatcher.
It could build and exit successfully without running evmone. Unit and state
jobs now share a pinned evmone build path. Unit selection is verified against
GoogleTest XML, while EEST retains its own revision and case checks.
The virtual stack build disables compiler ASan instrumentation in the
top-level CMake configuration. Count this as external functional coverage.

## Verification

Linux x86-64, based on `3ce6733`. Both local Debug builds and the fork's
[Wasm workflow](https://github.com/zoowii/DTVM/actions/runs/48966264645)
passed 385 CTests with CPU exceptions and 222 without. The 48 local files
and six core files contain 145 and 441 assertions respectively. Each of the
eleven execution configurations exercised all 54 files. The Linux host
failure test runs once. Ordinary Release Wasm passed 117 files in each of
the interpreter, Singlepass, eager and lazy modes.

During an initial simultaneous run of two builds on a two-CPU worker, the
private tier test observed no greedy publication. It passed five isolated
repeats. CTest now schedules that suite serially within its own invocation.
The runtime budget and publication assertions are unchanged. Separate CI
workers can still experience external scheduling pressure.

Local negative controls rejected missing, duplicated and skipped results,
incorrect engine flags, a missing registration and an incorrect memory
policy. The spec runner rejected invalid JSON, an empty script, a module
without assertions, unsupported global and text assertions, and incorrect
gas and trap expectations. The [external unit job](https://github.com/zoowii/DTVM/actions/runs/48966264626/job/150606625229)
verified all 215 interpreter and 223 multipass cases.
