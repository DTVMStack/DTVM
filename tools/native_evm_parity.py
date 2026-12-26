#!/usr/bin/env python3
"""Validate native EVM GoogleTest reports and emit comparable per-case JSON."""
import argparse
import collections
import json
from pathlib import Path
from xml.etree import ElementTree


def read_cases(report):
    cases = {}
    for case in ElementTree.parse(report).iter("testcase"):
        name = case.attrib["classname"] + "." + case.attrib["name"]
        if (name in cases or case.get("result") != "completed"
                or case.find("failure") is not None):
            raise ValueError(f"{report}: duplicate, skipped or failed: {name}")
        cases[name] = {p.attrib["name"]: p.attrib["value"]
                       for p in case.findall("properties/property")}
    if not cases:
        raise ValueError(f"empty report: {report}")
    return cases


def differential(report):
    cases = read_cases(report)
    if len(cases) < 79:
        raise ValueError(f"incomplete differential suite: {len(cases)}")
    for name, props in cases.items():
        # A test may run a matrix of inputs or extra interpreter gas probes.
        for engine in ("interp_", "jit_"):
            if not any(key.startswith(engine) for key in props):
                raise ValueError(f"{name}: missing {engine} execution")
    return cases


def state(report, multipass):
    cases = read_cases(report)
    coverage = collections.Counter()
    for name, props in cases.items():
        calls = int(props["calls"])
        jit = int(props.pop("jit"))
        if calls <= 0 or jit != (calls if multipass else 0):
            raise ValueError(f"{name}: unexpected dispatch: {jit}/{calls} JIT")
        for key in ("evmc", "gas", "charged", "output", "root", "logs"):
            if key not in props:
                raise ValueError(f"{name}: missing {key}")
        coverage[props["fork"]] += 1
    expected = dict.fromkeys(
        ("Frontier", "Homestead", "Byzantium", "ConstantinopleFix", "Istanbul"), 168
    )
    expected.update(dict.fromkeys(
        ("Berlin", "London", "Paris", "Shanghai", "Cancun", "Prague"), 214
    ))
    if coverage != expected:
        raise ValueError(f"{report}: unexpected opcode coverage: {coverage}")
    print(report, dict(coverage))
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    directory = parser.parse_args().directory
    diff = differential(directory / "differential.xml")
    interp = state(directory / "interpreter.xml", False)
    multi = state(directory / "multipass.xml", True)
    for name in sorted(interp.keys() | multi.keys()):
        if interp.get(name) != multi.get(name):
            raise ValueError(f"state mismatch: {name}: {interp.get(name)} != {multi.get(name)}")
    with (directory / "results.json").open("w") as out:
        json.dump({"differential": diff, "state": multi}, out, sort_keys=True, indent=2)


if __name__ == "__main__":
    main()
