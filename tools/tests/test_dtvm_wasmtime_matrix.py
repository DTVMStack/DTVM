# Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for tools/dtvm_wasmtime_matrix.py (no external Wasmtime required)."""

import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import dtvm_wasmtime_matrix as mtx  # noqa: E402


class DtvmWasmtimeMatrixTests(unittest.TestCase):
    def test_all_eight_dtvm_modes_present_and_mutually_valid(self):
        expected = {
            "interp",
            "singlepass-guard",
            "singlepass-soft",
            "mp-G",
            "mp-G-soft",
            "mp-F",
            "mp-lazy-1t",
            "mp-lazy-2t",
        }
        self.assertEqual(set(mtx.DTVM_MODES.keys()), expected)
        for name, flags in mtx.DTVM_MODES.items():
            # CLI11 excludes combining --disable-multipass-multithread with --num-multipass-threads.
            self.assertFalse(
                "--disable-multipass-multithread" in flags
                and "--num-multipass-threads" in flags,
                msg=f"Mutually exclusive flags in mode {name}: {flags}",
            )

    def test_abba_schedule_two_and_three_targets(self):
        two = [lbl for _, lbl in mtx.build_abba_schedule(["A", "B"], 3)]
        self.assertEqual(two, ["A", "B", "B", "A"] * 3)
        three = [lbl for _, lbl in mtx.build_abba_schedule(["A", "B", "C"], 2)]
        self.assertEqual(three, ["A", "B", "C", "C", "B", "A"] * 2)

    def test_median_iqr_and_paired_bootstrap_ci(self):
        med, iqr = mtx.compute_median_iqr([10.0, 20.0, 30.0, 40.0, 50.0])
        self.assertAlmostEqual(med, 30.0)
        self.assertAlmostEqual(iqr, 20.0)

        # Identical paired arrays yield exact 0% change and [0, 0] CI.
        pct, lo, hi = mtx.paired_ratio_bootstrap_ci([5.0, 6.0, 7.0], [5.0, 6.0, 7.0])
        self.assertAlmostEqual(pct, 0.0)
        self.assertAlmostEqual(lo, 0.0)
        self.assertAlmostEqual(hi, 0.0)

        # Candidate strictly 20% faster with drift across rounds.
        base = [10.0, 12.0, 14.0, 16.0, 18.0]
        cand = [x * 0.8 for x in base]
        pct2, lo2, hi2 = mtx.paired_ratio_bootstrap_ci(base, cand, bootstrap_iters=1000, seed=7)
        self.assertAlmostEqual(pct2, -0.2, places=6)
        self.assertLessEqual(lo2, pct2)
        self.assertGreaterEqual(hi2, pct2)

        # Single round edge case collapses CI cleanly to point estimate.
        p1, l1, h1 = mtx.paired_ratio_bootstrap_ci([10.0], [15.0])
        self.assertAlmostEqual(p1, 0.5)
        self.assertAlmostEqual(l1, 0.5)
        self.assertAlmostEqual(h1, 0.5)

    def test_detect_wasmtime_cache_disable_modern_and_legacy(self):
        modern = subprocess.CompletedProcess(
            ["wt", "run", "--help"],
            0,
            stdout="  -C, --codegen <KEY=VAL>  Enable cache=y|n\n",
            stderr="",
        )
        legacy = subprocess.CompletedProcess(
            ["wt", "run", "--help"],
            0,
            stdout="  --cache=<CACHE>  Path to cache config or 'n'\n",
            stderr="",
        )
        with mock.patch("subprocess.run", return_value=modern):
            self.assertEqual(mtx.detect_wasmtime_cache_disable_flags("wt"), ["-C", "cache=n"])
        with mock.patch("subprocess.run", return_value=legacy):
            self.assertEqual(mtx.detect_wasmtime_cache_disable_flags("wt"), ["--cache=n"])

    def test_build_command_dtvm_and_wasmtime(self):
        dt = mtx.RuntimeTarget("mp-lazy-2t", "dtvm", "/bin/dtvm", mode="mp-lazy-2t")
        cmd_dt = mtx.build_command(dt, "w.wasm", "fib", ["10"], dtvm_extra_execs=5)
        self.assertEqual(
            cmd_dt,
            [
                "/bin/dtvm",
                "-m",
                "multipass",
                "--enable-multipass-lazy",
                "--num-multipass-threads",
                "2",
                "--num-extra-executions",
                "5",
                "-f",
                "fib",
                "--args",
                "10",
                "w.wasm",
            ],
        )
        wt = mtx.RuntimeTarget(
            "wt-29",
            "wasmtime",
            "/bin/wasmtime",
            cache_disable_flags=("-C", "cache=n"),
        )
        cmd_wt = mtx.build_command(wt, "w.wasm", "fib", ["10"])
        self.assertEqual(
            cmd_wt,
            ["/bin/wasmtime", "run", "-C", "cache=n", "--invoke", "fib", "w.wasm", "10"],
        )

    def test_end_to_end_cli_with_stub_binaries(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            wasm = tmp / "work.wasm"
            wasm.write_bytes(b"\x00asm\x01\x00\x00\x00")
            fake_dtvm = tmp / "dtvm"
            fake_dtvm.write_text(
                "#!/usr/bin/env python3\nimport sys\nprint('0x7:i32')\n",
                encoding="utf-8",
            )
            fake_dtvm.chmod(fake_dtvm.stat().st_mode | stat.S_IXUSR)
            fake_wt = tmp / "wasmtime"
            fake_wt.write_text(
                "#!/usr/bin/env python3\nimport sys\n"
                "if sys.argv[1:] == ['--version']: print('wasmtime-cli 28.0.1'); sys.exit(0)\n"
                "if '--help' in sys.argv: print('  --cache=y|n'); sys.exit(0)\n"
                "assert '--cache=n' in sys.argv\n"
                "print('0x7:i32')\n",
                encoding="utf-8",
            )
            fake_wt.chmod(fake_wt.stat().st_mode | stat.S_IXUSR)

            out_json = tmp / "out.json"
            out_md = tmp / "out.md"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(TOOLS_DIR / "dtvm_wasmtime_matrix.py"),
                    "--dtvm",
                    str(fake_dtvm),
                    "--modes",
                    "interp,mp-G",
                    "--wasmtime",
                    f"wt28={fake_wt}",
                    "--wasm",
                    str(wasm),
                    "--func",
                    "run",
                    "--rounds",
                    "2",
                    "--warmup",
                    "0",
                    "--warm-extra-execs",
                    "2",
                    "--verify-output",
                    "--out-json",
                    str(out_json),
                    "--out-md",
                    str(out_md),
                    "--format",
                    "md",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("wt28", proc.stdout)
            payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(payload["metadata"]["runtime_versions"]["wt28"], "wasmtime-cli 28.0.1")
            self.assertEqual(len(payload["results"]), 6)  # 3 runtimes x 2 phases
            md_text = out_md.read_text(encoding="utf-8")
            self.assertIn("| cold | `wt28` |", md_text)
            self.assertIn("cache=n", json.dumps(payload))

    def test_selftest_flag(self):
        proc = subprocess.run(
            [sys.executable, str(TOOLS_DIR / "dtvm_wasmtime_matrix.py"), "--selftest"],
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertIn("SELFTEST PASS", proc.stdout)


if __name__ == "__main__":
    unittest.main()
