# Compilation

Recommended compilation environment is as follows:

- GCC >= 9.4.0
- CMake >= 3.16.3
- Ninja >= 1.10.0
- Python >= 3.8.10
- WABT >= 1.0.10
- llvm 15 (only for multipass JIT)

For Linux ARM64 or Apple Silicon, go to [Native ARM64 MultiPass](#native-arm64-multipass)
instead of using the x64 image or LLVM archive below.

## Docker image

The fastest way to set up the compilation environment is to use a Docker image or build it based on docker/Dockerfile.

```
docker pull dtvmdev1/dtvm-dev-x64:main
```

## Build dependency cache

DTVM uses CMake `FetchContent` to pull up to 8 external dependencies
declared in `third_party/AddDeps.cmake` (`CLI11`, `intx`, `boost`,
`rapidjson` are unconditional; `spdlog` is on unless `ZEN_ENABLE_SGX=ON`;
`asmjit` is on with `ZEN_ENABLE_SINGLEPASS_JIT=ON`; `googletest` and
`yaml-cpp` are on with `ZEN_ENABLE_SPEC_TEST=ON`). On a clean build
these are downloaded fresh, which is the main source of CI / cold-build
flakiness when an upstream host is slow or returns 504.

To share the populated sources across builds (worktrees, repeated clean
builds, multiple machines mounting the same home dir), export
`FETCHCONTENT_BASE_DIR` before invoking cmake:

```sh
# Add to ~/.zshrc or ~/.bashrc:
export FETCHCONTENT_BASE_DIR="$HOME/.cache/cmake-fetchcontent"
mkdir -p "$FETCHCONTENT_BASE_DIR"
```

The top-level `CMakeLists.txt` honors this env var when no
`-DFETCHCONTENT_BASE_DIR=…` is passed on the cmake command line. After
the first successful configure, subsequent clean builds re-use the
populated sources without re-downloading.

To opt out (use the default `build/_deps/` per-build dir): `unset
FETCHCONTENT_BASE_DIR`.

**Note for SGX local builds**: if you build with `ZEN_ENABLE_SGX=ON`,
use a separate cache directory (e.g.,
`~/.cache/cmake-fetchcontent-sgx`) — asmjit gets a `PATCH_COMMAND`
applied to its sources under SGX, and mixing patched and unpatched
sources in one cache causes silent breakage. No current CI job builds
with SGX, so the workflow-level cache (`/github/home/.fetchcontent`,
keyed on `hashFiles('third_party/AddDeps.cmake')`) does not need to
distinguish SGX state. Revisit the cache key composition when SGX is
added to CI.

## Interpreter

The default Wasm build includes both the interpreter and SinglePass.
Select the interpreter explicitly with `dtvm --mode interpreter`.

```sh
cmake -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
```

Supported additional CMake parameters:

> `ZEN_ENABLE_ASAN`: Enable memory leak detection, disabled by default
> `ZEN_ENABLE_SPEC_TEST`: Enable support for spec test suite, disabled by default

## Singlepass JIT

To compile singlepass JIT, enable the CMake parameter `ZEN_ENABLE_SINGLEPASS_JIT`. Reference compilation commands:

```sh
cmake -B build -DCMAKE_BUILD_TYPE=Debug -DZEN_ENABLE_SINGLEPASS_JIT=ON
cmake --build build
```

Supported additional CMake parameters:

> `ZEN_ENABLE_ASAN`: Enable memory leak detection, disabled by default
> `ZEN_ENABLE_JIT_BOUND_CHECK`: When enabled, singlepass JIT adds boundary check code for linear memory access during compilation, enabled by default
> `ZEN_ENABLE_JIT_LOGGING`: When enabled, singlepass JIT outputs asmjit logs, enabled by default in Debug mode, disabled in other modes
> `ZEN_ENABLE_SPEC_TEST`: Enable support for spec test suite, disabled by default

## Multipass JIT

MultiPass requires LLVM 15. The following example is for Linux x86-64:

```sh
wget <path-of-clang+llvm-15.0.0-x86_64-linux-gnu-rhel-8.4.tar.xz-in-github>
tar -xvf clang+llvm-15.0.0-x86_64-linux-gnu-rhel-8.4.tar.xz
export LLVM_DIR=/opt/clang+llvm-15.0.0-x86_64-linux-gnu-rhel-8.4/lib/cmake/llvm
export LLVM_SYS_150_PREFIX=/opt/clang+llvm-15.0.0-x86_64-linux-gnu-rhel-8.4
```

After compiling LLVM, use the following command to compile multipass JIT. The `ZEN_ENABLE_MULTIPASS_JIT` parameter enables multipass JIT compilation, and `LLVM_DIR` specifies the CMake module directory of the compiled LLVM:

```sh
cmake -B build -DCMAKE_BUILD_TYPE=Debug -DZEN_ENABLE_MULTIPASS_JIT=ON -DLLVM_DIR=<llvm-project-upstream path>/build/lib/cmake/llvm
cmake --build build
```

> If the compiled LLVM is installed in the `/usr/lib` directory, you can omit the `LLVM_DIR` parameter, and CMake will automatically find the LLVM CMake module directory

<br/>

Supported additional CMake parameters:

> `ZEN_ENABLE_ASAN`: Enable memory leak detection, disabled by default
> `ZEN_ENABLE_JIT_LOGGING`: When enabled, multipass JIT outputs IR and assembly during compilation, enabled by default in Debug mode, disabled in other modes
> `ZEN_ENABLE_SPEC_TEST`: Enable support for spec test suite, disabled by default

### Native ARM64 MultiPass

The [native workflow](../.github/workflows/dtvm_jit_arm64.yml) checks a
Release build with both Wasm and EVM on Ubuntu 24.04 ARM64 and macOS 26
Apple Silicon. Use a native Bash shell, not Rosetta. Start in the repository
root with Git, CMake, a C++17 compiler and a fresh `build` directory.
Run the common setup, **one** platform block and the self-check in the same shell.

```bash
set -euo pipefail
case "$(uname -m)" in
  aarch64|arm64) ;;
  *) echo "Expected a native ARM64 shell" >&2; exit 1 ;;
esac
git submodule update --init
```

**Ubuntu 24.04 ARM64**

```bash
sudo apt-get update
sudo apt-get install -y llvm-15-dev libffi-dev libncurses-dev libxml2-dev libzstd-dev zlib1g-dev ninja-build wabt
export LLVM_DIR="$(llvm-config-15 --cmakedir)"
```

**macOS 26 on Apple Silicon** (Xcode command line tools and Homebrew).
Keep the extracted LLVM installation while using this build.

```bash
brew install ninja wabt
archive=clang+llvm-15.0.7-arm64-apple-darwin22.0
llvm_root="$(mktemp -d)"
(
  cd "$llvm_root"
  curl --fail --location --retry 3 -o llvm.tar.xz \
    https://github.com/llvm/llvm-project/releases/download/llvmorg-15.0.7/clang%2Bllvm-15.0.7-arm64-apple-darwin22.0.tar.xz
  echo '867c6afd41158c132ef05a8f1ddaecf476a26b91c85def8e124414f9a9ba188d  llvm.tar.xz' | shasum -a 256 -c -
  tar -xf llvm.tar.xz
)
export LLVM_DIR="$llvm_root/$archive/lib/cmake/llvm"
```

**Build and self-check (both platforms).** EVM requires disabling SinglePass,
which defaults to ON. ARM64 MultiPass uses explicit trap checks even if
CPU exceptions are requested. Build `nativeJitChecks` explicitly: it requires
both MultiPass and EVM and is not part of the default build target.

```bash
cmake -S . -B build -G Ninja \
  -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
  -DCMAKE_BUILD_TYPE=Release \
  -DLLVM_DIR="$LLVM_DIR" \
  -DZEN_ENABLE_SINGLEPASS_JIT=OFF \
  -DZEN_ENABLE_MULTIPASS_JIT=ON \
  -DZEN_ENABLE_CPU_EXCEPTION=OFF \
  -DZEN_ENABLE_EVM=ON
cmake --build build --target nativeJitChecks --parallel 3
file build/nativeJitChecks | grep -E 'ARM aarch64|arm64'
for fixture in fib_iter_onefn lazy_entry_seeds bucket_memory_grow native_abi; do
  wat2wasm "tests/wast/multipass/$fixture.wat" -o "build/$fixture.wasm"
done
for run in 1 2; do
  ./build/nativeJitChecks build | tee "build/result-$run"
done
diff -u build/result-1 build/result-2
```

Both processes must exit successfully and `diff` must print nothing. Expect
`interpreter`, `multipass` and `lazy` sections. Wasm checks include calls,
memory growth and recovery from an out-of-bounds trap. The Cancun EVM
case reports `EVM carry, gas=91` and `EVM out of gas at 90` in the first
two sections. The MultiPass case rejects interpreter fallback; the lazy
section is Wasm only.

This checks repeatability on one host, not cross-architecture equivalence
or performance. It does not validate every build target or JIT permissions
inside a signed macOS app with Hardened Runtime.

## Testing Spec Cases

**You must enable the CMake parameter `ZEN_ENABLE_SPEC_TEST` during compilation to run tests**

```sh
cd build

ctest --verbose

# or

./build/specUnitTests 0

./build/specUnitTests 1

./build/specUnitTests 2
```

0, 1, 2 represent interpreter, singlepass, and multipass modes respectively

## Testing a Single Test

When testing a single test, specify the test case name as a parameter (excluding the `.wast` suffix)

```sh
./build/specUnitTests i32 0

./build/specUnitTests i32 1

./build/specUnitTests i32 2
```

> A more standard command is `./build/specUnitTests mvp/i32 0`

## Testing Custom Wast Cases

When testing custom wast cases, it is recommended to create a custom directory under `tests/spec`, then place custom cases in that directory. Assuming the relative path of the custom case is `tests/spec/my/demo.wast`, then execute:

```sh
./build/specUnitTests my/demo <0/1/2>
```

## Testing MIR Cases

### lit Command Installation

```sh
pip install lit
```

### Testing

Execute the test script:

```sh
cd tests/mir && ./test_mir.sh
```

Manual testing:

```sh
lit tests/mir/add.ir --no-indirectly-run-check

# or

lit tests/mir/add.ir tests/mir/sub.ir --no-indirectly-run-check
```

## Running Wasm Files

```sh
dtvm -f add i32.wasm --args "2" "3"

dtvm i32.wasm --repl
webassembly>add 1 1
0x2:i32

dtvm --dir . -f add i32.wasm --args "3" "1"
0x4:i32

dtvm --mode interpreter i32.wasm

dtvm --mode singlepass i32.wasm

dtvm --mode multipass i32.wasm
```

-f      Specify the function name to test
--args  Specify parameters, preferably quoted with ""
--repl  Enter REPL mode
--dir   Specify directory
--mode  Specify mode to run, currently supported modes include: interpreter / singlepass / multipass
