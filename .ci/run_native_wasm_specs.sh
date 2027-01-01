#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
build=${1:?expected Wasm build directory}

# Check against sources, not the generated JSON tree: a missing category
# otherwise looks like a successful (but smaller) GoogleTest run.
dirs=(tests/wast/{spec/test/core,proposals,gas,multipass,spec_extra})
if [[ ${2:-} == singlepass ]]; then
  dirs=(tests/wast/spec_extra)
fi
for dir in "${dirs[@]}"; do
  for source in "$dir"/*.wast; do
    test -f "$source"
    name=${source##*/}
    echo "${dir##*/}/${name%.wast}"
  done
done | sort > "$build/expected-units"

run_specs() {
  local mode=$1
  shift
  echo "Running Wasm specs: $mode"
  "$build/specUnitTests" "$@" | tee "$build/$mode.log"
  sed -n 's/^Testing unit name: //p' "$build/$mode.log" | sort > "$build/$mode.units"
  diff -u "$build/expected-units" "$build/$mode.units"
}

if [[ ${2:-} == singlepass ]]; then
  run_specs singlepass --mode singlepass --category spec_extra
  "$build/specUnitTests" --mode singlepass --category proposals bulk-memory
  "$build/specUnitTests" --mode singlepass --category core imports
  "$build/specUnitTests" --mode singlepass --category proposals host-imports
  exit 0
fi
run_specs interpreter --mode interpreter
run_specs eager --mode multipass --num-multipass-threads 2
run_specs lazy --mode multipass --enable-multipass-lazy --num-multipass-threads 2
