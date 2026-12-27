# Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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


class InterleavedBenchmarkTests(unittest.TestCase):
    @patch.object(perf, "available_cpus", return_value=[2, 4, 6])
    @patch.object(perf, "list_benchmark_names")
    @patch.object(perf, "sample_dup_round")
    @patch.object(perf, "parse_benchmark_json_file")
    @patch.object(perf.subprocess, "Popen")
    def test_isolation_preserves_other_shards(self, popen, parse, sample, listing, cpus):
        names = ["external/total/synth/" + case for case in ("DUP8/d0", "DUP8/d1", "SWAP1/s0")]
        listing.return_value = names
        rows = [perf.BenchmarkResult(n, 10000, 10000, 1) for n in names]
        sample.return_value = rows[:1]
        parse.side_effect = [[rows[1]], [rows[2]]]
        popen.return_value.wait.return_value = 0
        with patch.object(perf.shutil, "which", return_value="/usr/bin/taskset"):
            results = perf.run_benchmark("A", "interpreter", "bench", repetitions=1,
                                         benchmark_jobs=3, interleaved=True)
        self.assertEqual(results, rows)
        sample.assert_called_once_with("A", "interpreter", "bench", names[:1], [], 2)
        cmds = [c.args[0] for c in popen.call_args_list]
        self.assertEqual([cmd[2] for cmd in cmds], ["4", "6"])
        self.assertEqual([cmd[-1] for cmd in cmds],
                         ["--benchmark_filter=" + perf.exact_filter([n]) for n in names[1:]])

    @patch.object(perf, "available_cpus", return_value=[2, 4, 6])
    @patch.object(perf, "list_benchmark_names")
    @patch.object(perf, "run_benchmark_shard")
    def test_bimodal_dup_samples_and_sustained_regression(self, run, listing, cpus):
        names = [f"external/total/synth/DUP{i}/d0" for i in range(4, 9)]
        listing.return_value = names
        # A and B start in opposite modes, with the same underlying mix.
        def sample(lib, mode, directory, pattern, args, repetitions, duration, cpu):
            self.assertEqual((cpu, repetitions, duration), (2, 1, "0.05s"))
            self.assertEqual(pattern, perf.exact_filter(names))
            slow = (run.call_count % 2 == 0) == (lib == "A")
            t = 3500000 if slow else 1400000
            return [perf.BenchmarkResult(n, t, t * (factor if lib == "B" else 1), 10)
                    for n in names]

        run.side_effect = sample
        for factor, fails in [(1, False), (1.30, True)]:
            base, head = perf.run_interleaved(
                "A", "B", 5, mode="interpreter", benchmark_dir="bench", benchmark_jobs=3
            )
            self.assertEqual([r.name for r in base], names)
            self.assertEqual(base[0].time_ns, 2450000)
            self.assertEqual(base[0].iterations, 1000)
            self.assertEqual(perf.compare_benchmarks(head, base, 0.25)[0], fails)

    @patch.object(perf, "run_benchmark_shard")
    def test_invalid_subsample_cannot_be_averaged_away(self, run):
        rows = self.rows(100000)
        for invalid in [rows[:-1], rows[:-1] + rows[:1], self.rows(0)]:
            run.side_effect = [rows, invalid]
            with self.assertRaises(ValueError):
                perf.sample_dup_round("A", "interpreter", "bench", [r.name for r in rows], [], 0)

    @patch.dict("os.environ", {"BENCHMARK_REPETITIONS": "5"})
    def test_single_round_overrides_google_benchmark_environment(self):
        cmd = perf.build_benchmark_cmd(
            "./libdtvmapi.so", "interpreter", "bench", "out.json", ".*", 1, None, [], None
        )
        self.assertIn("--benchmark_repetitions=1", cmd)
        self.assertNotIn("--benchmark_report_aggregates_only=true", cmd)

    @staticmethod
    def rows(time_ns):
        return [
            perf.BenchmarkResult(f"case{i}", time_ns + i, time_ns + i, 1)
            for i in range(5)
        ]

    @patch.object(perf, "run_benchmark")
    def test_rotates_order_and_keeps_persistent_regressions(self, run):
        # AB BA AB. One slow baseline and one fast PR sample must not mask
        # a sustained slowdown. Result order may differ between shards.
        run.side_effect = [
            self.rows(100000), self.rows(150000)[::-1],
            self.rows(90000), self.rows(200000),
            self.rows(100000), self.rows(150000),
        ]
        base, current = perf.run_interleaved("A", "B", 3)
        self.assertEqual([c.kwargs["lib_path"] for c in run.call_args_list], list("ABBAAB"))
        self.assertTrue(all(c.kwargs["repetitions"] == 1 for c in run.call_args_list))
        self.assertEqual(base[0].time_ns, 100000)
        self.assertEqual(current[0].cpu_time_ns, 150000)
        self.assertTrue(perf.compare_benchmarks(current, base, 0.25)[0])

    @patch.object(perf, "run_benchmark")
    def test_rejects_incomplete_or_duplicate_samples(self, run):
        rows = self.rows(100000)
        for invalid in ([], rows[:-1], rows + rows[:1], self.rows(0)):
            run.side_effect = [rows, rows, invalid]
            with self.assertRaises(ValueError):
                perf.run_interleaved("A", "B", 2)
