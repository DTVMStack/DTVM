#!/usr/bin/env python3
# Copyright (C) 2026 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Run pinned evmone tests and require each selected external-VM case to pass."""

import argparse
from collections import Counter
import os
from pathlib import Path
import subprocess
import tempfile
import xml.etree.ElementTree as ET


LISTS = Path(__file__).resolve().parents[1] / "tests" / "evmone_unittests"


def run(binary, library, mode, preload):
    source = LISTS / f"EVMOne{mode.capitalize()}UnitTestsRunList.txt"
    # GoogleTest applies a filter once even when the list repeats a name.
    names = sorted(set(source.read_text().splitlines()))
    if not names or not all(n.endswith("/external_vm") for n in names):
        raise ValueError(f"Expected explicit external VM cases in {source}")
    env = dict(os.environ, EVMONE_EXTERNAL_OPTIONS=f"{library},mode={mode}",
               DTVM_EVM_MODE=mode)
    if preload:
        env["LD_PRELOAD"] = preload
    with tempfile.TemporaryDirectory() as tmp:
        result = Path(tmp) / "units.xml"
        subprocess.run([binary, "--gtest_filter=" + ":".join(names),
                        f"--gtest_output=xml:{result}"], env=env, check=True)
        passed = Counter(
            f'{case.get("classname")}.{case.get("name")}'
            for case in ET.parse(result).iter("testcase")
            if case.get("status") == "run" and case.get("result") == "completed"
            and case.find("failure") is None
        )
    expected = Counter(names)
    if passed != expected:
        raise ValueError(f"{mode}: missing {expected - passed}, extra {passed - expected}")
    print(f"{mode}: verified {len(names)} evmone unit tests", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("library", type=Path)
    parser.add_argument("--preload")
    args = parser.parse_args()
    for engine in ("interpreter", "multipass"):
        run(args.binary, args.library.absolute(), engine, args.preload)
