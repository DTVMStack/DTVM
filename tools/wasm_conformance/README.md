# Wasmtime 52.0.1 differential checks

This is a gap finder, not a green CI gate or a measure of spec coverage.
Use trusted inputs. No guest is patched, stripped, relinked or rebuilt
between engines. The opt-in componentProbe target uses ComponentInstance::load
and call/runCommand, not the Core CLI or a custom linker. No network,
filesystem or random capabilities are supplied to the guest.

## Reproduce (Linux x86-64, from repo root)

Use [Wasmtime 52.0.1](https://github.com/bytecodealliance/wasmtime/releases/tag/v52.0.1)
and [wasm-tools 1.264.0](https://github.com/bytecodealliance/wasm-tools/releases/tag/v1.264.0)
on PATH, Python 3.10+, Rust 1.99.1 and the usual CMake/Ninja prerequisites.
Rust compiler and standard library changes can change the component encoding.
Use a clean directory for the upstream sources.

```bash
rustup target add wasm32-wasip2
src=$(mktemp -d)
base=https://raw.githubusercontent.com/bytecodealliance/wasmtime/v52.0.1
for name in gcd memory; do
  curl -fsSL "$base/examples/$name.wat" -o "$src/$name.wat"
done
for name in args stdin exit_default hello_stdout; do
  file=p2_cli_$name.rs
  curl -fsSL "$base/crates/test-programs/src/bin/$file" -o "$src/$file"
done
opts=(-G Ninja -DCMAKE_BUILD_TYPE=Release "-DCMAKE_CXX_FLAGS_RELEASE=-O0 -DNDEBUG" -DZEN_ENABLE_SINGLEPASS_JIT=OFF)
cmake -B build-full "${opts[@]}" -DZEN_ENABLE_WASM_SIMD=ON
cmake --build build-full -j2 --target dtvm componentProbe
cmake -B build-strict "${opts[@]}" -DZEN_ENABLE_DWASM=ON
cmake --build build-strict -j2 --target dtvm
python3 tools/wasm_conformance/compare.py --sources "$src" --label "$(git rev-parse HEAD)" \
  --build build-full --dwasm build-strict --output result.json
```

The runner verifies the upstream source hashes, compiles the original Rust
programs directly for wasm32-wasip2 and parses WAT with wasm-tools. It records
versions, binary hashes, argv, stdin, status and both streams. Paths in argv
point into a temporary directory; rerun the script to regenerate inputs.
Compare case hashes before comparing reports. A mismatch or unusable oracle
makes the run exit nonzero. Each DTVM check must match twice in fresh processes.
Core integers compare by bit pattern; the OOB case requires a specific execution
trap, not just failure. Commands require successful exit and exact stdout/stderr.
The timer blocks on a subscription, checks readiness and drops the handle;
the patch variant changes only the two import versions.

## Observations on a9945325ab935372a0239dc3e9fed20db43dcbb1

Both interpreters used the same inputs as Wasmtime. The right column is
**not main** and does not attribute behavior to any single PR.

| Input / Wasmtime observation | Main | Disposable combination |
|---|---|---|
| Unchanged coremark_mix, json_scanner, lz4_roundtrip, wasm2_bulk_ops (37 iterations) | All i64 values match | Same |
| Upstream gcd(1071,462), load(4099), load(131072) | 21, 4, OOB trap | Same |
| Dropped data + overlapping copy; extended const + multi-value + saturating typed select | Both 42 | Same |
| Table mutation + multi-value indirect call; relaxed swizzle on filled memory | Both unsupported opcodes | Both 42 |
| Memory64 fill + overlapping copy + SIMD load (42) | Rejects memory.fill | Same |
| Lifted SIMD result; nested forwarder (42) | 42; unsupported section | Same via load without linker |
| Timer 0.2.0 / imports 0.2.12 | OK / type mismatch | Both OK |
| Upstream exit_default and hello_stdout | Load: type mismatch | OK; hello on both streams |
| Upstream args (empty, spaces, UTF-8) | Load: type mismatch | Invoke: component host trap |
| Upstream stdin | Load: type mismatch | Load: unexpected component encoding |

Strict CLI controls: wasm-1.0, dwasm-strict and the dedicated dWasm build all
matched the six MVP executions (including the trap) and rejected every other
input at load on both trees. This tests CLI isolation, not rejection by the
embedding API or individual gates hidden behind earlier validation errors.
**Explicit override:** adding --enable-bulk-memory to either runtime preset
executed bulk.wasm (42) on both trees. The dedicated build rejected that flag
at configuration validation. The report flags runtime overrides separately
against a fail-closed expectation; a preset alone is not a policy lock.

Separate retest: replacing only the 873 revision below with
`a66e8543f08c84770b81fd876e18c990f94d0486` made both presets reject
the override before loading, with no change to the community observations.
This result does not apply to main.

### Disposable source recipe

In a detached worktree of this test change based on the main SHA above,
apply only production source diffs, in order, using
`git diff a9945325...<sha> -- src ':!src/tests' | git apply --3way`.
Fetch the commits first and use full history. Do not merge or push this tree.

```text
873 2b11b49233fcb62ba1e07af0ae1f0c465e53af54
874 a5b1565c0094a5d6e8200548e27d1e80909a1ca8
891 2e1408533f3027ded4271f01db69c6682c7dacd3
875 c9d723e1e94a89cafa45b06cd11987aca8083b52
880 4ff6dfd2156bf69da5e8f4d3b7f83d50237b883c
898 2eb6f10bb6c24d519ea14ce4083643dd45fdecb9
896 3dabfb01ea46d5c1025f5ad1b4cf41febc457cff
897 97fb6a8c89371ed37bf5db1e3b0a3b5d3295ee16
```

Resolve two overlaps locally: for 874 retain 873's full strict comparison in
src/runtime/config.h; for 896 retain the linker branch in
src/action/component_loader.cpp and pass *Instance.Wasi as the second
argument to Host.importInstance in the non-linker branch. Stage each
resolution before continuing. Repeat the build and comparison in fresh
directories with an explicit disposable label (HEAD alone omits staged changes).
