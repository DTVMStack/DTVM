#!/usr/bin/env python3
"""Same-source Embench-IoT subset with the upstream benchmark verifiers."""

import subprocess
import urllib.request

from polybench import run_suite, sha

REVISION = "09c2ed8c3b7008c95d08b038de4a3f6dc103ed70"
BASE = f"https://raw.githubusercontent.com/embench/embench-iot/{REVISION}"
HEADERS = {
    "support.h": "3c0862b8279c8d01951b2c8a180f04bd996431c2fb63ffb91773e38895f25e53",
    "beebsc.h": "e584f3ef1e39238e44e7242e21fdfa2e77589f4e03f4632476e9f01cb212fb07",
}
SCALE = 20
CASES = {
    "statemate": ("libstatemate.c", "389c4bae5caba79a6f9139e02bf5e61c92921a756ec01200d2d2f16dc1c4ccf5"),
    "nsichneu": ("libnsichneu.c", "7d15a238b045f23d5206406fe0d5a15bd4050cf0ccd7e4c3dc49fb71429e2081"),
    "depthconv": ("depthconv.c", "a6aadf6e0741922d4b32b8a7821cbea64f9eae00ca8cb8603b1586ec49c94bad"),
    "xgboost": ("testbench.c", "f357fe4b10ef55a4414dc9973092369c0ca7f8fab2ba7c17af4e9aaa952c3c57"),
}
XGBOOST_FILES = {
    "xgboost.c": "f8bfdbe790a59387d7970cda4d01851708d75895b2042fcbfea4eeb4fcb907ac",
    "xgboost.h": "ccc41929ab9aea88311390c1181da4fda36cf68806477fedd32de5f2aa71bd52",
}
DRIVER = """
#include "support.h"
#include <string.h>

void *memset(void *ptr, int c, size_t n) {
    unsigned char *p = ptr;
    for (size_t i = 0; i < n; ++i)
        p[i] = (unsigned char)c;
    return ptr;
}

int run(void) {
    initialise_benchmark();
    int result = benchmark();
    if (verify_benchmark(result) != 1)
        return 0;
#ifdef CHECK_PREDICTIONS
    // Return the exact number of correct predictions for cross-engine checks.
    return result;
#else
    return 1;
#endif
}

#ifndef __wasm__
#include <stdio.h>
int main(void) {
    printf("%d\\n", run());
    return 0;
}
#endif
"""


def fetch(folder, directory, name, expected):
    path = folder / name
    if not path.exists():
        with urllib.request.urlopen(f"{BASE}/{directory}/{name}", timeout=30) as src:
            path.write_bytes(src.read())
    if sha(path) != expected:
        raise ValueError(f"SHA-256 mismatch for {path}")
    return path


def build(folder, case, clang):
    filename, digest = CASES[case]
    source = fetch(folder, f"src/{case}", filename, digest)
    headers = [fetch(folder, "support", name, checksum) for name, checksum in HEADERS.items()]
    sources = [source]
    flags = [f"-DGLOBAL_SCALE_FACTOR={SCALE}"]
    if case == "xgboost":
        for name, checksum in XGBOOST_FILES.items():
            path = fetch(folder, "src/xgboost", name, checksum)
            (headers if name.endswith(".h") else sources).append(path)
        flags.append("-DCHECK_PREDICTIONS")
    # Use the same freestanding memset in both builds. No Wasm sysroot required.
    strings = folder / "string.h"
    strings.write_text("#include <stddef.h>\nvoid *memset(void *, int, size_t);\n")
    driver = folder / "embench-driver.c"
    driver.write_text(DRIVER)
    native = folder / f"{case}.native"
    wasm = folder / f"{case}.wasm"
    common = [clang, "-O3", "-ffp-contract=off", "-ffreestanding", *flags,
              "-I", str(folder), *map(str, sources), str(driver)]
    jobs = [common + ["-o", str(native)],
            common + ["--target=wasm32", "-nostdlib", "-Wl,--no-entry",
                      "-Wl,--export=run", "-o", str(wasm)]]
    for job in jobs:
        subprocess.run(job, check=True)
    files = [*sources, driver, strings, native, wasm, *headers]
    return native, wasm, {"build": jobs, "sha256": {p.name: sha(p) for p in files}}


if __name__ == "__main__":
    # The upstream XGBoost verifier checks a loose threshold. Also require
    # exactly 126 correct predictions per pass on these 128 pinned samples.
    run_suite(__doc__, BASE, CASES, build,
              defaults=["statemate", "nsichneu", "depthconv"],
              required_results={"statemate": 1, "nsichneu": 1, "depthconv": 1,
                                "xgboost": 126 * SCALE})
