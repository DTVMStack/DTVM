# Copyright (C) 2027 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from wasm_conformance import compare as matrix  # noqa: E402


def proc(status, stdout="", stderr=""):
    return dict(status=status, stdout=stdout, stderr=stderr)


class ComparisonTests(unittest.TestCase):
    def test_typed_bits(self):
        case = matrix.Case("integer", bits=64)
        self.assertEqual(matrix.result(case, proc(0, "-1\n"), oracle=True),
                         matrix.result(case, proc(0, "0xffffffffffffffff:i64\n")))
        self.assertIsNone(matrix.result(case, proc(0, "0xffffffff:i32")))

    def test_load_failure_is_not_a_trap(self):
        case = matrix.Case("memory", trap=True)
        failure = proc(1, "failed to load module: out of bounds memory access")
        self.assertFalse(matrix.result(case, failure))
        self.assertTrue(matrix.rejected(failure, False))
        for status in ("timeout", -11, 0):
            self.assertFalse(matrix.rejected(proc(status, failure["stdout"]), True))

    def test_explicit_override_policy(self):
        denied = proc(1, stderr="cannot enable community features with a strict Wasm profile")
        self.assertTrue(matrix.rejected(denied, True))
        self.assertFalse(matrix.rejected(denied, False))
        self.assertFalse(matrix.rejected(proc(1, stderr="unknown option"), True))

    @patch("builtins.print")
    def test_command_requires_valid_reference_and_both_repetitions(self, _print):
        case = matrix.Case("cmd", "command")
        ok = proc(0, "hello\n", "hello\n")
        bad = proc(0, "hello\n")
        for runs, expected in (([ok, ok, ok], True), ([ok, ok, bad], False),
                               ([proc(1), proc(1), proc(1)], False)):
            with patch.object(matrix, "run", side_effect=runs + [proc(1)] * 6):
                row = matrix.compare(case, Path(__file__), Path("."), Path("."))
                self.assertEqual(row["checks"]["embedding"]["ok"], expected)
