#!/usr/bin/env python3
# Copyright (C) 2026 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Audit the x86 CI contract independently of CMake's generated test list."""

import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[1] / "tests" / "wast" / "dwasm"


def required_cases(guarded):
    local = sorted(p.stem for p in ROOT.glob("*.wast"))
    core = (ROOT / "core.txt").read_text().splitlines()
    if not local or not core or len(set(core)) != len(core):
        raise ValueError("Empty dWasm corpus or duplicate core case")
    modes = {"interpreter": ["--mode", "interpreter"]}
    for engine, args in {
        "singlepass": ["--mode", "singlepass"],
        "eager": ["--mode", "multipass", "--disable-multipass-multithread"],
        "lazy": ["--mode", "multipass", "--enable-multipass-lazy",
                 "--num-multipass-threads", "2"],
    }.items():
        modes[engine + ".software"] = ["--disable-wasm-memory-map", *args]
        if guarded:
            modes[engine + ".guarded"] = args

    for category, units in (("dwasm", local), ("core", core)):
        for unit in units:
            for mode, args in modes.items():
                yield f"dwasm.{mode}.{category}.{unit}", [
                    "--category", category, *args, unit
                ]
    if guarded:
        yield "dwasm.grow_host_failure", ["--mode", "interpreter"]


def verify(build, guarded, report):
    required = dict(required_cases(guarded))
    plan = json.loads(subprocess.check_output([
        "ctest", "--test-dir", str(build), "--show-only=json-v1"
    ]))
    seen = Counter()
    for test in plan["tests"]:
        name = test["name"]
        if not name.startswith("dwasm."):
            continue
        command = test.get("command", [])
        if (not command or Path(command[0]).name != "specUnitTests"
                or command[1:] != required.get(name)):
            raise ValueError(f"{name}: unexpected test command {command}")
        seen[name] += 1
    if seen != Counter(required.keys()):
        raise ValueError(f"Missing or duplicate registrations: {Counter(required.keys()) - seen}, "
                         f"{seen - Counter(required.keys())}")

    passed = Counter()
    for case in ET.parse(report).iter("testcase"):
        if case.get("name") in required and case.get("status") == "run" and not any(
            case.find(tag) is not None for tag in ("failure", "error", "skipped")
        ):
            passed[case.get("name")] += 1
    if passed != seen:
        raise ValueError(f"Missing or duplicate passes: {seen - passed}, {passed - seen}")
    print(f"Verified {len(seen)} dWasm tests against source, CTest commands and JUnit")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("cpu_exceptions", choices=["ON", "OFF"])
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    verify(args.build, args.cpu_exceptions == "ON", args.report)
