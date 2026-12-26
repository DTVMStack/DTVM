import contextlib
import io
import unittest

from compare import parse, summarize


class ComparisonTests(unittest.TestCase):
    def test_lazy_requires_timed_bodies(self):
        raw = """first_us=250
calls_s=10000
rss_kib=24000
code_bytes=4096
bodies=2
JIT Lazy Precompilation: 1 times, avg 0.030ms, total 0.030ms
JIT Lazy Compilation(Fg): 2 times, avg 0.100ms, total 0.200ms
"""
        row = parse(raw, "swap", "lazy")
        self.assertEqual(row["compile_ms"], 0.03)
        self.assertEqual(row["foreground_ms"], 0.2)
        self.assertEqual(row["ms_per_body"], 0.1)
        for bad in ("bodies=1", "code_bytes=0", "first_us=nan"):
            with self.assertRaises(ValueError):
                parse(raw + bad + "\n", "swap", "lazy")

    def test_regression_direction_and_outliers(self):
        rows = [
            dict(case="merkle", mode="interp", revision=rev,
                 calls_s=speed, first_us=latency, gas=500)
            for rev, speed, latency in [
                ("base", 100, 100), ("candidate", 70, 130),
                ("candidate", 70, 130), ("candidate", 1000, 1),
            ]
        ]
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(len(summarize(rows)), 2)
            rows[0]["gas"] += 1
            with self.assertRaisesRegex(ValueError, "gas"):
                summarize(rows)
