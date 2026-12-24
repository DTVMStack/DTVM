# Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import json
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import check_performance_regression as perf  # noqa: E402


class BenchmarkTimeTests(unittest.TestCase):
    def test_iterations_normalize_each_time_unit(self):
        rows = [
            {
                "name": "case",
                "run_type": "iteration",
                "real_time": real,
                "cpu_time": cpu,
                "time_unit": unit,
            }
            for unit, real, cpu in [
                ("ns", 100_000, 80_000),
                ("us", 100, 80),
                ("ms", 0.1, 0.08),
                ("s", 0.0001, 0.00008),
            ]
        ]
        rows.append(
            {"name": "case", "run_type": "iteration", "real_time": 100_000, "cpu_time": 80_000}
        )
        results = perf.parse_benchmark_json(json.dumps({"benchmarks": rows}))
        expected = perf.BenchmarkResult("case", 100_000, 80_000, 1)
        self.assertEqual(results, [expected] * len(rows))

    def test_microsecond_medians_trigger_regression_after_baseline_round_trip(self):
        def medians(time_us):
            rows = [
                {
                    "name": f"case{i}_median",
                    "run_type": "aggregate",
                    "aggregate_name": "median",
                    "time_unit": "us",
                    "real_time": time_us,
                    "cpu_time": time_us,
                }
                for i in range(5)
            ]
            return perf.parse_benchmark_json(json.dumps({"benchmarks": rows}))

        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "baseline.json")
            perf.save_baseline(medians(100), path)
            baseline = perf.load_baseline(path)

        current = medians(150)
        failed, comparisons = perf.compare_benchmarks(current, baseline, 0.25)
        self.assertTrue(failed)
        ns_baseline = [
            perf.BenchmarkResult(f"case{i}", 100_000, 100_000, 1) for i in range(5)
        ]
        self.assertEqual(baseline, ns_baseline)
        self.assertEqual(comparisons[0]["time_change"], 0.5)
        self.assertEqual(comparisons[0]["cpu_change"], 0.5)

    def test_unsupported_time_unit_is_not_treated_as_nanoseconds(self):
        row = {"name": "case", "run_type": "iteration", "time_unit": "min"}
        with self.assertRaisesRegex(ValueError, "min"):
            perf.parse_benchmark_json(json.dumps({"benchmarks": [row]}))
