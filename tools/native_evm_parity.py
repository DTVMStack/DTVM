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


def state(directory):
    interp = read_cases(directory / "interpreter.xml")
    multi = read_cases(directory / "multipass.xml")
    coverage = collections.Counter()
    dispatch = collections.Counter()
    for name in sorted(interp.keys() | multi.keys()):
        reference = interp[name]
        props = multi[name]
        calls = int(props.get("calls", 0))
        jit = int(props.pop("jit", 0))
        if int(reference.pop("jit", 0)) or reference != props:
            raise ValueError(f"state mismatch: {name}: {reference} != {props}")
        coverage[props["fork"]] += 1
        if "calls" not in props:
            path = "transaction-validation"
        else:
            for key in ("evmc", "gas", "charged", "output", "root", "logs"):
                if key not in props:
                    raise ValueError(f"{name}: missing {key}")
            if not calls:
                path = "host-only"
            elif jit == calls:
                path = "jit"
            elif "_shanghai_eip3860_initcode_" in name:
                path = "initcode-fallback"
            else:
                raise ValueError(f"{name}: unexpected dispatch: {jit}/{calls} JIT")
        props.update(path=path, jit=jit)
        dispatch[path] += 1

    expected = {
        "Frontier": 170, "Homestead": 171, "Byzantium": 210,
        "ConstantinopleFix": 214, "Istanbul": 355, "Berlin": 842,
        "London": 1094, "Paris": 1154, "Shanghai": 1329,
        "Cancun": 1798, "Prague": 214,
    }
    print("Revisions:", dict(coverage), "MultiPass dispatch:", dict(dispatch))
    if coverage != expected:
        raise ValueError("unexpected state coverage")
    if dispatch != {"jit": 6023, "initcode-fallback": 52,
                    "host-only": 101, "transaction-validation": 1375}:
        raise ValueError("unexpected MultiPass dispatch counts")
    return multi


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    directory = parser.parse_args().directory
    diff = differential(directory / "differential.xml")
    multi = state(directory)
    with (directory / "results.json").open("w") as out:
        json.dump({"differential": diff, "state": multi}, out, sort_keys=True, indent=2)


if __name__ == "__main__":
    main()
