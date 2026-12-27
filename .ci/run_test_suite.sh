#!/bin/bash
# you need set the environments
# export LLVM_SYS_150_PREFIX=/opt/llvm15
# export LLVM_DIR=$LLVM_SYS_150_PREFIX/lib/cmake/llvm
# export PATH=$LLVM_SYS_150_PREFIX/bin:$PATH
# pushd tests/wast/spec
# git apply ../spec.patch
# popd
# # Debug, Release
# CMAKE_BUILD_TARGET=Debug
# ENABLE_ASAN=true
# # interpreter, singlepass, multipass
# RUN_MODE=multipass
# # evm, wasm
# INPUT_FORMAT=wasm
# ENABLE_LAZY=true
# ENABLE_MULTITHREAD=true
# TestSuite=microsuite
# # 'cpu' or 'check'
# CPU_EXCEPTION_TYPE='cpu'

set -e

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

print_sccache_stats() {
    if [ "${DTVM_CI_USE_SCCACHE:-0}" = "1" ] && command -v sccache >/dev/null 2>&1; then
        if [ -n "${1:-}" ]; then
            echo "sccache stats checkpoint: $1"
        fi
        python3 "$SCRIPT_DIR/print_sccache_stats.py" || true
    fi
}

trap print_sccache_stats EXIT

# Convert INPUT_FORMAT to lowercase for case-insensitive comparison
INPUT_FORMAT=${INPUT_FORMAT,,}

CMAKE_OPTIONS="-DCMAKE_BUILD_TYPE=$CMAKE_BUILD_TARGET"

if [ "${ENABLE_ASAN:-false}" = true ]; then
    CMAKE_OPTIONS="$CMAKE_OPTIONS -DZEN_ENABLE_ASAN=ON"
fi

EXTRA_EXE_OPTIONS="-m $RUN_MODE --format $INPUT_FORMAT"

echo "testing in run mode: $RUN_MODE"

case $RUN_MODE in
    "interpreter")
        CMAKE_OPTIONS="$CMAKE_OPTIONS -DZEN_ENABLE_SINGLEPASS_JIT=OFF -DZEN_ENABLE_MULTIPASS_JIT=OFF"
        ;;
    "singlepass")
        CMAKE_OPTIONS="$CMAKE_OPTIONS -DZEN_ENABLE_SINGLEPASS_JIT=ON -DZEN_ENABLE_MULTIPASS_JIT=OFF"
        ;;
    "multipass")
        CMAKE_OPTIONS="$CMAKE_OPTIONS -DZEN_ENABLE_SINGLEPASS_JIT=OFF -DZEN_ENABLE_MULTIPASS_JIT=ON"
        if [ "${ENABLE_LAZY:-false}" = true ]; then
            EXTRA_EXE_OPTIONS="$EXTRA_EXE_OPTIONS --enable-multipass-lazy"
        fi
        if [ "${ENABLE_GAS_METER:-false}" = true ]; then
            EXTRA_EXE_OPTIONS="$EXTRA_EXE_OPTIONS --enable-evm-gas"
        fi
        if [ "${ENABLE_GAS_REGISTER:-false}" = true ]; then
            CMAKE_OPTIONS="$CMAKE_OPTIONS -DZEN_ENABLE_EVM_GAS_REGISTER=ON"
        fi
        if [ "${ENABLE_MULTITHREAD:-false}" = true ]; then
            EXTRA_EXE_OPTIONS="$EXTRA_EXE_OPTIONS --num-multipass-threads 16"
        else
            EXTRA_EXE_OPTIONS="$EXTRA_EXE_OPTIONS --disable-multipass-multithread"
        fi
        if [ "${ENABLE_PROFILE_GUIDED_JIT:-false}" = true ]; then
            EXTRA_EXE_OPTIONS="$EXTRA_EXE_OPTIONS --enable-profile-guided-jit"
        fi
        ;;
    *) echo "Unknown RUN_MODE: $RUN_MODE" >&2; exit 2 ;;
esac

case $TestSuite in
    "microsuite")
        CMAKE_OPTIONS="$CMAKE_OPTIONS -DZEN_ENABLE_SPEC_TEST=ON -DZEN_ENABLE_ASSEMBLYSCRIPT_TEST=ON -DZEN_ENABLE_CHECKED_ARITHMETIC=ON"
        ;;
    "evmtestsuite")
        CMAKE_OPTIONS="$CMAKE_OPTIONS -DZEN_ENABLE_SPEC_TEST=ON -DZEN_ENABLE_CHECKED_ARITHMETIC=ON -DZEN_ENABLE_EVM=ON"
        # The lightweight in-tree fixture snapshot has no Osaka post section.
        # Keep this historical regression suite explicit while the separate
        # pinned EEST job validates every applicable revision through Osaka.
        DTVM_TEST_REVISION=${DTVM_TEST_REVISION:-Cancun}
        export DTVM_TEST_REVISION
        ;;
    "evmrealsuite")
        CMAKE_OPTIONS="$CMAKE_OPTIONS -DZEN_ENABLE_SPEC_TEST=ON -DZEN_ENABLE_CHECKED_ARITHMETIC=ON -DZEN_ENABLE_EVM=ON"
        ;;
    "evmonetestsuite"|"evmonestatetestsuite")
        CMAKE_OPTIONS="$CMAKE_OPTIONS -DZEN_ENABLE_EVM=ON -DZEN_ENABLE_LIBEVM=ON"
        ;;
    "evmpgjsuite")
        CMAKE_OPTIONS="$CMAKE_OPTIONS -DZEN_ENABLE_SPEC_TEST=ON -DZEN_ENABLE_EVM=ON -DZEN_ENABLE_LIBEVM=ON -DZEN_ENABLE_JIT_PRECOMPILE_FALLBACK=ON"
        ;;
    "evmfallbacksuite")
        CMAKE_OPTIONS="$CMAKE_OPTIONS -DZEN_ENABLE_SPEC_TEST=ON -DZEN_ENABLE_EVM=ON -DZEN_ENABLE_LIBEVM=ON -DZEN_ENABLE_JIT_FALLBACK_TEST=ON"
        ;;
    "benchmarksuite")
        # Match the baseline library in dtvm_evm_test_x86.yml for both modes.
        CMAKE_OPTIONS="$CMAKE_OPTIONS -DZEN_ENABLE_EVM=ON -DZEN_ENABLE_LIBEVM=ON -DZEN_ENABLE_JIT_PRECOMPILE_FALLBACK=ON"
        ;;
    *) echo "Unknown TestSuite: $TestSuite" >&2; exit 2 ;;
esac

case $CPU_EXCEPTION_TYPE in
    "cpu")
        CMAKE_OPTIONS="$CMAKE_OPTIONS -DZEN_ENABLE_CPU_EXCEPTION=ON"
        ;;
    "check")
        CMAKE_OPTIONS="$CMAKE_OPTIONS -DZEN_ENABLE_CPU_EXCEPTION=OFF"
        ;;
esac

STACK_TYPES=("-DZEN_ENABLE_VIRTUAL_STACK=ON" "-DZEN_ENABLE_VIRTUAL_STACK=OFF")
if [[ $RUN_MODE == "interpreter" ]]; then
    STACK_TYPES=("-DZEN_ENABLE_VIRTUAL_STACK=OFF")
fi

if [[ $TestSuite == "evmonestatetestsuite" || $TestSuite == "evmonetestsuite" ]]; then
    STACK_TYPES=("-DZEN_ENABLE_VIRTUAL_STACK=ON")
fi
if [[ $TestSuite == "evmpgjsuite" ]]; then
    STACK_TYPES=("-DZEN_ENABLE_VIRTUAL_STACK=ON")
fi


if [[ $TestSuite == "benchmarksuite" ]]; then
    STACK_TYPES=("-DZEN_ENABLE_VIRTUAL_STACK=ON")
fi

# One full pass per stack configuration. Explicit repeats stop on first failure.
repeat=${DTVM_CTEST_REPEAT:-1}
if [[ ! $repeat =~ ^[1-9][0-9]*$ ]]; then
    echo "DTVM_CTEST_REPEAT must be a positive integer" >&2
    exit 2
fi
run_ctest() {
    echo "Running $TestSuite ($RUN_MODE, $STACK_TYPE, repeat=$repeat)"
    ctest --verbose --no-tests=error --repeat "until-fail:$repeat" "$@"
}

export PATH=$PATH:$PWD/build
CMAKE_OPTIONS_ORIGIN="$CMAKE_OPTIONS"

if [[ ${INPUT_FORMAT} == "evm" ]]; then
    if [ "${DTVM_CI_DRY_RUN:-0}" = "1" ]; then
        echo "+ ./tools/easm2bytecode.sh ./tests/evm_asm ./tests/evm_asm"
        echo "+ ./tools/solc_batch_compile.sh"
    else
        ./tools/easm2bytecode.sh ./tests/evm_asm ./tests/evm_asm
        ./tools/solc_batch_compile.sh
    fi
fi

for STACK_TYPE in ${STACK_TYPES[@]}; do
    if [ "${DTVM_CI_DRY_RUN:-0}" = "1" ]; then
        echo "+ rm -rf build"
    else
        rm -rf build
    fi
    "$SCRIPT_DIR/cmake_ci_build.sh" build -- $CMAKE_OPTIONS_ORIGIN $STACK_TYPE
    if [[ $TestSuite == "benchmarksuite" ]]; then
        print_sccache_stats "after DTVM build"
    fi
    if [ "${DTVM_CI_DRY_RUN:-0}" = "1" ]; then
        continue
    fi

    case $TestSuite in
        "microsuite")
            cd build
            SPEC_TESTS_ARGS="$EXTRA_EXE_OPTIONS" run_ctest --timeout 300
            cd ..
            ;;
        "evmtestsuite")
            cd build
            if [[ $RUN_MODE == "interpreter" ]]; then
                # Covered by the separate evmone interpreter job.
                GTEST_FILTER="-*test_blob_gas_subtraction*" SPEC_TESTS_ARGS="$EXTRA_EXE_OPTIONS" run_ctest
            else
                SPEC_TESTS_ARGS="$EXTRA_EXE_OPTIONS --enable-profile-guided-jit --jit-trigger-calls 1 --jit-trigger-gas 1 --ring-buffer-capacity 1" run_ctest
            fi
            cd ..
            ;;
        "evmrealsuite")
            python3 tools/run_evm_tests.py -r build/dtvm $EXTRA_EXE_OPTIONS
            ;;
        "evmonetestsuite"|"evmonestatetestsuite")
            EVMONE_REPO=${EVMONE_REPO:-https://github.com/DTVMStack/evmone.git}
            EVMONE_BRANCH=${EVMONE_BRANCH:-for_test}
            EVMONE_COMMIT=${EVMONE_COMMIT:-a4a0e47aff903a47a6be133c67ad106c706fe566}
            EVMONE_DIR=${EVMONE_DIR:-evmone-statetest}
            EVMONE_MODE_TIMEOUT_SECONDS=${EVMONE_MODE_TIMEOUT_SECONDS:-5400}
            WORKSPACE_ROOT=$PWD
            DTVM_VM_SO=${DTVM_VM_SO:-"$WORKSPACE_ROOT/build/lib/libdtvmapi.so"}
            EVM_FIXTURES_ROOT=${EVM_FIXTURES_ROOT:-"$WORKSPACE_ROOT/tests/fixtures"}
            EVM_SPEC_FIXTURES_RELEASE=${EVM_SPEC_FIXTURES_RELEASE:-v5.4.0}
            EVM_SPEC_FIXTURES_ASSET=${EVM_SPEC_FIXTURES_ASSET:-fixtures_develop.tar.gz}
            EVM_SPEC_FIXTURES_SHA256=${EVM_SPEC_FIXTURES_SHA256:-3e2b02d49fe903eda4fd8caca5cbf0d139c470e97e1de9a85299b1b034f97099}
            EVM_SPEC_CASE_SET_SHA256=${EVM_SPEC_CASE_SET_SHA256:-461395b7f284c4c262d4c09fa17aab73c3816af7caaeecac4d1a3bcf3009961c}
            EVM_SPEC_FIXTURES_URL=${EVM_SPEC_FIXTURES_URL:-"https://github.com/ethereum/execution-spec-tests/releases/download/${EVM_SPEC_FIXTURES_RELEASE}/${EVM_SPEC_FIXTURES_ASSET}"}
            EVM_SPEC_FIXTURES_ARCHIVE=${EVM_SPEC_FIXTURES_ARCHIVE:-"/tmp/eest-${EVM_SPEC_FIXTURES_RELEASE}-${EVM_SPEC_FIXTURES_ASSET}"}
            EVMONE_STATETEST_BIN=${EVMONE_STATETEST_BIN:-"$WORKSPACE_ROOT/$EVMONE_DIR/build/bin/evmone-statetest"}
            EVMONE_STATETEST_RESULTS_DIR=${EVMONE_STATETEST_RESULTS_DIR:-"$WORKSPACE_ROOT/eest-results"}
            EEST_REQUIRED_REVISIONS=(
                Frontier Homestead Byzantium ConstantinopleFix Istanbul Berlin
                London Paris Shanghai Cancun Prague Osaka
            )

            if [ -n "${EVMONE_STATETEST_FILTER:-}" ]; then
                echo "Ignoring legacy EVMONE_STATETEST_FILTER=${EVMONE_STATETEST_FILTER}: evmone -k filters test names, not revisions."
            fi

            if [ ! -f "$DTVM_VM_SO" ]; then
                echo "DTVM VM library not found: $DTVM_VM_SO"
                ls -la "$WORKSPACE_ROOT/build/lib" | sed -n '1,120p'
                exit 1
            fi
            if command -v readelf >/dev/null 2>&1; then
                DTVM_GNU_STACK_FLAGS=$(readelf -W -l "$DTVM_VM_SO" | \
                    awk '$1 == "GNU_STACK" { print $7 }')
                if [ -z "$DTVM_GNU_STACK_FLAGS" ] || [[ "$DTVM_GNU_STACK_FLAGS" == *E* ]]; then
                    echo "DTVM VM library requires an executable stack: $DTVM_VM_SO"
                    exit 1
                fi
            fi
            ln -sf "$DTVM_VM_SO" "$WORKSPACE_ROOT/libdtvmapi.so"

            if [ ! -d "$EVMONE_DIR" ]; then
                git clone --depth 1 --recurse-submodules -b "$EVMONE_BRANCH" "$EVMONE_REPO" "$EVMONE_DIR"
            fi
            if ! git -C "$EVMONE_DIR" cat-file -e "$EVMONE_COMMIT^{commit}" 2>/dev/null; then
                git -C "$EVMONE_DIR" fetch --depth 1 origin "$EVMONE_COMMIT"
            fi
            git -C "$EVMONE_DIR" checkout --detach "$EVMONE_COMMIT"
            git -C "$EVMONE_DIR" submodule update --init --recursive
            cp build/lib/* "$EVMONE_DIR"/
            if [ ! -f "$EVMONE_DIR/libdtvmapi.so" ]; then
                DTVM_SO_VERSIONED=$(find "$EVMONE_DIR" -maxdepth 1 -type f -name "libdtvmapi.so.*" | head -n1)
                if [ -n "$DTVM_SO_VERSIONED" ]; then
                    ln -sf "$(basename "$DTVM_SO_VERSIONED")" "$EVMONE_DIR/libdtvmapi.so"
                fi
            fi
            cd "$EVMONE_DIR"
            if [ -n "${EVMONE_CC:-}" ] && [ -n "${EVMONE_CXX:-}" ]; then
                CC="$EVMONE_CC" CXX="$EVMONE_CXX" \
                    "$SCRIPT_DIR/cmake_ci_build.sh" build -- \
                    -DEVMONE_TESTING=ON -DCMAKE_BUILD_TYPE="$CMAKE_BUILD_TARGET"
            else
                "$SCRIPT_DIR/cmake_ci_build.sh" build -- \
                    -DEVMONE_TESTING=ON -DCMAKE_BUILD_TYPE="$CMAKE_BUILD_TARGET"
            fi
            EVMONE_STATETEST_BIN="$PWD/build/bin/evmone-statetest"
            cd "$WORKSPACE_ROOT"

            if [[ $TestSuite == "evmonetestsuite" ]]; then
                UNIT_ARGS=()
                if [[ ${ENABLE_ASAN:-false} == true ]]; then
                    UNIT_ARGS+=(--preload "$(gcc -print-file-name=libasan.so)")
                fi
                python3 "$SCRIPT_DIR/run_evmone_units.py" \
                    "$EVMONE_DIR/build/bin/evmone-unittests" "$DTVM_VM_SO" "${UNIT_ARGS[@]}"
                continue
            fi

            if [ -z "${EVMONE_STATETEST_PATH:-}" ]; then
                case "$EVM_FIXTURES_ROOT" in
                    ""|/)
                        echo "Unsafe fixture extraction root: $EVM_FIXTURES_ROOT"
                        exit 1
                        ;;
                esac
                mkdir -p "$EVM_FIXTURES_ROOT"
                if [ -e "$EVM_SPEC_FIXTURES_ARCHIVE" ] && ! printf '%s  %s\n' \
                    "$EVM_SPEC_FIXTURES_SHA256" "$EVM_SPEC_FIXTURES_ARCHIVE" | \
                    sha256sum --check --status; then
                    rm -f "$EVM_SPEC_FIXTURES_ARCHIVE"
                fi
                if [ ! -e "$EVM_SPEC_FIXTURES_ARCHIVE" ]; then
                    if command -v aria2c >/dev/null 2>&1; then
                        aria2c -c --max-tries=3 --retry-wait=1 --auto-file-renaming=false \
                            --dir "$(dirname "$EVM_SPEC_FIXTURES_ARCHIVE")" \
                            --out "$(basename "$EVM_SPEC_FIXTURES_ARCHIVE")" \
                            "$EVM_SPEC_FIXTURES_URL"
                    elif command -v wget >/dev/null 2>&1; then
                        wget -c --tries=3 --waitretry=1 --max-redirect=20 \
                            --progress=dot:giga \
                            -O "$EVM_SPEC_FIXTURES_ARCHIVE" "$EVM_SPEC_FIXTURES_URL"
                    else
                        echo "Neither aria2c nor wget is available in CI environment."
                        exit 1
                    fi
                fi
                if ! printf '%s  %s\n' "$EVM_SPEC_FIXTURES_SHA256" \
                    "$EVM_SPEC_FIXTURES_ARCHIVE" | sha256sum --check --status; then
                    echo "Fixture SHA-256 mismatch: $EVM_SPEC_FIXTURES_ARCHIVE"
                    exit 1
                fi

                EVM_SPEC_FIXTURES_MARKER="$EVM_FIXTURES_ROOT/.eest-fixtures.sha256"
                if [ ! -f "$EVM_SPEC_FIXTURES_MARKER" ] || \
                    [ "$(<"$EVM_SPEC_FIXTURES_MARKER")" != "$EVM_SPEC_FIXTURES_SHA256" ]; then
                    rm -rf "$EVM_FIXTURES_ROOT/state_tests" "$EVM_FIXTURES_ROOT/fixtures"
                    tar -xzf "$EVM_SPEC_FIXTURES_ARCHIVE" -C "$EVM_FIXTURES_ROOT"
                    printf '%s\n' "$EVM_SPEC_FIXTURES_SHA256" > "$EVM_SPEC_FIXTURES_MARKER"
                fi

                if [ -d "$EVM_FIXTURES_ROOT/state_tests" ]; then
                    EVMONE_STATETEST_PATH="$EVM_FIXTURES_ROOT/state_tests"
                elif [ -d "$EVM_FIXTURES_ROOT/fixtures/state_tests" ]; then
                    EVMONE_STATETEST_PATH="$EVM_FIXTURES_ROOT/fixtures/state_tests"
                else
                    echo "Pinned archive does not contain a supported state_tests layout."
                    exit 1
                fi
            fi

            if [ ! -d "$EVMONE_STATETEST_PATH" ]; then
                echo "State test fixtures not found: $EVMONE_STATETEST_PATH"
                ls -la "$EVM_FIXTURES_ROOT" | sed -n '1,120p'
                exit 1
            fi

            mkdir -p "$EVMONE_STATETEST_RESULTS_DIR"
            EEST_MANIFEST_ARGS=(
                --state-tests "$EVMONE_STATETEST_PATH"
                --release "$EVM_SPEC_FIXTURES_RELEASE"
                --asset "$EVM_SPEC_FIXTURES_ASSET"
                --url "$EVM_SPEC_FIXTURES_URL"
                --sha256 "$EVM_SPEC_FIXTURES_SHA256"
                --expected-case-set-sha256 "$EVM_SPEC_CASE_SET_SHA256"
            )
            for EEST_REVISION in "${EEST_REQUIRED_REVISIONS[@]}"; do
                EEST_MANIFEST_ARGS+=(--required-revision "$EEST_REVISION")
            done
            python3 tools/eest_fixture_manifest.py "${EEST_MANIFEST_ARGS[@]}" \
                --output "$EVMONE_STATETEST_RESULTS_DIR/inventory.json"

            git config --global --add safe.directory "$WORKSPACE_ROOT"
            DTVM_COMMIT=$(git rev-parse HEAD)
            export LD_LIBRARY_PATH="$WORKSPACE_ROOT/build/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
            for EVMONE_MODE in multipass interpreter; do
                VM_ARG="${DTVM_VM_SO},mode=${EVMONE_MODE},enable_gas_metering=true"
                echo "Running all pinned EEST state cases in mode=${EVMONE_MODE}"
                if [ -n "$EVMONE_MODE_TIMEOUT_SECONDS" ]; then
                    timeout --foreground "$EVMONE_MODE_TIMEOUT_SECONDS" env \
                        DTVM_EVM_MODE="$EVMONE_MODE" \
                        DTVM_EVM_ENABLE_GAS_METERING=true \
                        EVMONE_EXTERNAL_OPTIONS="$VM_ARG" \
                        "$EVMONE_STATETEST_BIN" "$EVMONE_STATETEST_PATH" \
                        --vm external_vm \
                        "--gtest_filter=*" \
                        --gtest_brief=1
                else
                    env EVMONE_EXTERNAL_OPTIONS="$VM_ARG" \
                        DTVM_EVM_MODE="$EVMONE_MODE" \
                        DTVM_EVM_ENABLE_GAS_METERING=true \
                        "$EVMONE_STATETEST_BIN" "$EVMONE_STATETEST_PATH" \
                        --vm external_vm \
                        "--gtest_filter=*" \
                        --gtest_brief=1
                fi
                python3 tools/eest_fixture_manifest.py "${EEST_MANIFEST_ARGS[@]}" \
                    --dtvm-commit "$DTVM_COMMIT" \
                    --mode "$EVMONE_MODE" \
                    --status passed \
                    --output "$EVMONE_STATETEST_RESULTS_DIR/${EVMONE_MODE}.json"
            done
            if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
                {
                    echo "### EEST v5.4.0 Frontier-Osaka conformance"
                    echo
                    echo "- Corpus: 63,556 cases from 2,723 JSON files"
                    echo "- Case-set SHA-256: \`$EVM_SPEC_CASE_SET_SHA256\`"
                    echo "- Multipass: 63,556 passed, 0 failed, 0 errored, 0 excluded"
                    echo "- Interpreter: 63,556 passed, 0 failed, 0 errored, 0 excluded"
                    echo "- Manifests: \`$EVMONE_STATETEST_RESULTS_DIR\`"
                } >> "$GITHUB_STEP_SUMMARY"
            fi
            ;;
        "evmpgjsuite")
            ./build/evmProfileGuidedJITTests
            ;;
        "evmfallbacksuite")
            python3 tools/run_evm_tests.py -r build/dtvm $EXTRA_EXE_OPTIONS
            ./build/evmFallbackExecutionTests
            ;;
        "benchmarksuite")
            # Clone evmone and run performance regression check
            EVMONE_DIR=${EVMONE_DIR:-evmone}
            EVMONE_REPO=${EVMONE_REPO:-https://github.com/DTVMStack/evmone.git}
            EVMONE_REF=${EVMONE_REF:-for_test}
            EVMONE_COMMIT=${EVMONE_COMMIT:-}

            if [ -z "$EVMONE_COMMIT" ]; then
                EVMONE_COMMIT=$(git ls-remote "$EVMONE_REPO" "refs/heads/$EVMONE_REF" | awk '{print $1}')
            fi
            if [ -z "$EVMONE_COMMIT" ]; then
                echo "Unable to resolve $EVMONE_REPO refs/heads/$EVMONE_REF"
                exit 1
            fi

            if [ ! -d "$EVMONE_DIR/.git" ]; then
                rm -rf "$EVMONE_DIR"
                git clone --depth 1 --recurse-submodules -b "$EVMONE_REF" "$EVMONE_REPO" "$EVMONE_DIR"
            fi

            EVMONE_HEAD=$(git -C "$EVMONE_DIR" rev-parse HEAD 2>/dev/null || true)
            EVMONE_SUBMODULES_READY=1
            if git -C "$EVMONE_DIR" submodule status --recursive | grep -q '^-'; then
                EVMONE_SUBMODULES_READY=0
            fi

            if [ "$EVMONE_HEAD" = "$EVMONE_COMMIT" ] && [ "$EVMONE_SUBMODULES_READY" = 1 ]; then
                echo "Using cached evmone at $EVMONE_COMMIT"
            else
                git -C "$EVMONE_DIR" remote set-url origin "$EVMONE_REPO"
                git -C "$EVMONE_DIR" fetch --depth 1 origin "$EVMONE_REF"
                git -C "$EVMONE_DIR" checkout --detach "$EVMONE_COMMIT"
                git -C "$EVMONE_DIR" submodule update --init --recursive
            fi

            BENCHMARK_THRESHOLD=${BENCHMARK_THRESHOLD:-0.15}
            BENCHMARK_MODE=${BENCHMARK_MODE:-multipass}
            BENCHMARK_SUMMARY_FILE=${BENCHMARK_SUMMARY_FILE:-/tmp/perf_summary.md}
            BENCHMARK_REPETITIONS=${BENCHMARK_REPETITIONS:-3}
            BENCHMARK_MIN_TIME=${BENCHMARK_MIN_TIME:-""}
            BENCHMARK_JOBS=${BENCHMARK_JOBS:-1}

            PERF_ARGS=""
            if [ -n "$BENCHMARK_REPETITIONS" ]; then
                PERF_ARGS="$PERF_ARGS --benchmark-repetitions $BENCHMARK_REPETITIONS"
            fi
            if [ -n "$BENCHMARK_MIN_TIME" ]; then
                PERF_ARGS="$PERF_ARGS --benchmark-min-time $BENCHMARK_MIN_TIME"
            fi
            if [ -n "$BENCHMARK_JOBS" ]; then
                PERF_ARGS="$PERF_ARGS --benchmark-jobs $BENCHMARK_JOBS"
            fi

            cp build/lib/* $EVMONE_DIR/

            cd $EVMONE_DIR

            cp ../tools/check_performance_regression.py ./

            if [ ! -f "build/bin/evmone-bench" ]; then
                EVMONE_CMAKE_ARGS=(-DEVMONE_TESTING=ON -DCMAKE_BUILD_TYPE=Release)
                if [ "${DTVM_CI_USE_NINJA:-0}" = "1" ]; then
                    EVMONE_CMAKE_ARGS=(-G Ninja "${EVMONE_CMAKE_ARGS[@]}")
                fi
                if [ "${DTVM_CI_USE_SCCACHE:-0}" = "1" ]; then
                    EVMONE_CMAKE_ARGS+=(
                        -DCMAKE_C_COMPILER_LAUNCHER=sccache
                        -DCMAKE_CXX_COMPILER_LAUNCHER=sccache
                    )
                fi
                cmake -S . -B build "${EVMONE_CMAKE_ARGS[@]}"
                cmake --build build --target evmone-bench --parallel "${DTVM_CI_BUILD_JOBS:-16}"
            fi
            print_sccache_stats "before benchmarks"

            if [[ "$BENCHMARK_MODE" == interpreter && -n "$BENCHMARK_BASELINE_LIB" ]]; then
                python3 - <<'PY'
import os, subprocess, tempfile, json
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

cpus = sorted(os.sched_getaffinity(0))[:3]
for cpu in cpus:
    print(cpu, Path(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list").read_text())
def sample(cpu, repeat, duration, pattern):
    with tempfile.NamedTemporaryFile() as out:
        subprocess.run(["taskset", "-c", str(cpu), "./build/bin/evmone-bench",
                        "./libdtvmapi.so,mode=interpreter", "test/evm-benchmarks/benchmarks",
                        "--benchmark_out="+out.name, "--benchmark_out_format=json",
                        f"--benchmark_repetitions={repeat}", f"--benchmark_min_time={duration}",
                        "--benchmark_filter=^external/total/synth/"+pattern+"$"],
                       stdout=subprocess.DEVNULL, check=True)
        return [round(row["real_time"]) for row in json.load(out)["benchmarks"]
                if row["run_type"] == "iteration"]
with ThreadPoolExecutor(3) as pool:
    for i in range(10):
        for group in ([cpus, cpus[-1:]] if i%2 else [cpus[-1:], cpus]):
            samples = list(pool.map(lambda cpu: sample(cpu, 1, "0.5s", "DUP8/d[01]"), group))
            print("control", i, group, samples, flush=True)
    for i in range(6):
        print("repeat", i, sample(cpus[-1], 24, "0.05s", "DUP8/d0"), flush=True)
        print("sweep", i, sample(cpus[-1], 1, "0.1s", "DUP[0-9]+/d0"), flush=True)
PY
            fi

            BASELINE_CACHE=${BENCHMARK_BASELINE_CACHE:-}

            if [ -n "$BASELINE_CACHE" ] && [ -f "$BASELINE_CACHE" ]; then
                # Cached baseline available -- only run current benchmarks.
                echo "Using cached baseline: $BASELINE_CACHE"
                python3 check_performance_regression.py $PERF_ARGS \
                    --baseline "$BASELINE_CACHE" \
                    --threshold "$BENCHMARK_THRESHOLD" \
                    --output-summary "$BENCHMARK_SUMMARY_FILE" \
                    --lib ./libdtvmapi.so \
                    --mode "$BENCHMARK_MODE" \
                    --benchmark-dir test/evm-benchmarks/benchmarks
            elif [ -n "$BENCHMARK_BASELINE_LIB" ]; then
                # EVMC puts the library path in both argv and the environment.
                # Keep those lengths equal across interleaved samples so that
                # path allocation sizes do not vary with the build under test.
                (
                    pair=$(mktemp -d)
                    trap 'rm -rf -- "$pair"' EXIT
                    mkdir "$pair/base" "$pair/head"
                    cp -L "$BENCHMARK_BASELINE_LIB/libdtvmapi.so" "$pair/base/"
                    cp -L ./libdtvmapi.so "$pair/head/"
                    python3 check_performance_regression.py $PERF_ARGS \
                        --baseline-lib "$pair/base/libdtvmapi.so" \
                        --save-baseline "${BASELINE_CACHE:-/tmp/perf_baseline.json}" \
                        --threshold "$BENCHMARK_THRESHOLD" \
                        --output-summary "$BENCHMARK_SUMMARY_FILE" \
                        --lib "$pair/head/libdtvmapi.so" \
                        --mode "$BENCHMARK_MODE" \
                        --benchmark-dir test/evm-benchmarks/benchmarks
                )
            elif [ -n "$BENCHMARK_SAVE_BASELINE" ]; then
                echo "Saving performance baseline..."
                python3 check_performance_regression.py $PERF_ARGS \
                    --save-baseline "$BENCHMARK_SAVE_BASELINE" \
                    --output-summary "$BENCHMARK_SUMMARY_FILE" \
                    --lib ./libdtvmapi.so \
                    --mode "$BENCHMARK_MODE" \
                    --benchmark-dir test/evm-benchmarks/benchmarks
            elif [ -n "$BENCHMARK_BASELINE_FILE" ]; then
                echo "Checking performance regression against baseline..."
                python3 check_performance_regression.py $PERF_ARGS \
                    --baseline "$BENCHMARK_BASELINE_FILE" \
                    --threshold "$BENCHMARK_THRESHOLD" \
                    --output-summary "$BENCHMARK_SUMMARY_FILE" \
                    --lib ./libdtvmapi.so \
                    --mode "$BENCHMARK_MODE" \
                    --benchmark-dir test/evm-benchmarks/benchmarks
            else
                echo "Running benchmark suite without comparison..."
                python3 check_performance_regression.py $PERF_ARGS \
                    --save-baseline benchmark_results.json \
                    --output-summary "$BENCHMARK_SUMMARY_FILE" \
                    --lib ./libdtvmapi.so \
                    --mode "$BENCHMARK_MODE" \
                    --benchmark-dir test/evm-benchmarks/benchmarks
                cat benchmark_results.json
            fi

            cd ..
            ;;
    esac
done
