"""Regression tests for case selection and benchmark failure reporting.

Run from the repository root:
    python3 -m unittest discover -s benchmarks/paper/harness -p 'test_*.py'
"""

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import run as harness


class HarnessTests(unittest.TestCase):
    def setUp(self):
        self.catalog = harness.read_json(harness.CATALOG_PATH)
        self.cases = harness.load_cases(self.catalog)

    def select(self, preset, scale, only=None, suites=None):
        return harness.select_cases(
            self.cases, preset, self.catalog, only, scale, suites
        )

    def test_paper_presets_select_paper_iterations(self):
        for preset, iterations in (("fib", "500000000"), ("overflow", "100000000")):
            with self.subTest(preset=preset):
                cases = self.select(preset, "paper")
                self.assertEqual(len(cases), 2)
                self.assertTrue(all(c["id"].endswith("_paper") for c in cases))
                self.assertTrue(all(c["args"][0] == iterations for c in cases))

    def test_dev_and_smoke_presets_keep_dev_iterations(self):
        for preset in ("fib", "overflow"):
            self.assertTrue(all(c["scale"] == "dev" for c in self.select(preset, "dev")))
        smoke = self.select("smoke", "paper")
        self.assertEqual(len(smoke), 5)
        self.assertTrue(all(c.get("scale", "dev") == "dev" for c in smoke))

    def test_explicit_cases_override_scale_but_obey_suite_filter(self):
        cases = self.select("fib", "paper", ["fib_iter_dev"])
        self.assertEqual([c["id"] for c in cases], ["fib_iter_dev"])
        self.assertEqual(self.select("fib", "paper", ["fib_iter_dev"], ["wapm"]), [])

    @staticmethod
    def sample(ok=True, timeout=False):
        return dict(ok=ok, exit=None if timeout else (0 if ok else 1),
                    timeout=timeout, wall_s=0.1,
                    output="success" if ok else "measurement failed")

    def measure(self, samples, warmup=0):
        with patch.object(harness, "time_once", side_effect=samples):
            return harness.run_cell(
                ["fake"], Path("."), None, warmup, len(samples) - warmup,
                1.0, None, False
            )

    def test_partial_failure_is_not_a_successful_cell(self):
        cell = self.measure([self.sample(), self.sample(False), self.sample(False, True)])
        self.assertFalse(cell["ok"])
        self.assertTrue(cell["timeout"])
        self.assertEqual(cell["sample_exits"], [0, 1, None])
        self.assertEqual(cell["failed_samples"], 2)
        self.assertEqual(cell["timed_out_samples"], 1)
        self.assertEqual(cell["samples_s"], [0.1])
        cell.update(bench="atax", fairness="same-wasm", runtime="dtvm", mode="interp")
        self.assertIn("| fail |", harness.markdown_table([cell]))

    def test_failed_output_survives_later_success(self):
        cell = self.measure([self.sample(False), self.sample()])
        self.assertFalse(cell["ok"])
        self.assertIn("measurement failed", cell["output_tail"])

    def test_silent_timeout_does_not_erase_failure_output(self):
        timeout = self.sample(False, True)
        timeout["output"] = ""
        cell = self.measure([self.sample(False), timeout, self.sample()])
        self.assertFalse(cell["ok"])
        self.assertIn("measurement failed", cell["output_tail"])
        self.assertEqual(cell["timed_out_samples"], 1)

    def test_launch_error_is_a_failed_measurement(self):
        for error in (FileNotFoundError("missing loader"), OSError("Exec format error")):
            with self.subTest(error=error):
                with patch.object(harness.subprocess, "run", side_effect=error):
                    cell = harness.run_cell(
                        ["broken"], Path("."), None, 0, 2, 1, None, False
                    )
                self.assertFalse(cell["ok"])
                self.assertFalse(cell["timeout"])
                self.assertEqual(cell["failed_samples"], 2)
                self.assertEqual(cell["sample_exits"], [None, None])
                self.assertIn(str(error), cell["output_tail"])

    def test_real_launch_errors_are_saved_and_next_cell_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            binary = tmp / "broken-dtvm"
            binary.write_text("#!/nonexistent/paper-bench-interpreter\n")
            binary.chmod(0o755)
            out = tmp / "results"
            # This test exercises real launch errors, not Wasm loading.
            # Avoid requiring large LFS payloads in the Python-only CI job.
            bootstrap = (
                f"import sys; sys.path.insert(0, {str(harness.HARNESS_DIR)!r}); "
                "import run as h; h.require_wasm = lambda path: None; "
                "raise SystemExit(h.main())"
            )
            proc = subprocess.run([
                sys.executable, "-c", bootstrap,
                "--cases", "atax", "--runtimes", "dtvm",
                "--dtvm", str(binary), "--dtvm-modes", "interp,singlepass",
                "--cpu", "-1", "--warmup", "0", "--repeats", "1",
                "--out", str(out)
            ], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            result = json.loads((out / "results.json").read_text())
            self.assertEqual(len(result["runs"]), 2)
            for cell in result["runs"]:
                self.assertFalse(cell["ok"])
                self.assertIn("FileNotFoundError", cell["output_tail"])

    def test_all_successful_samples_pass(self):
        cell = self.measure([self.sample(), self.sample(), self.sample()])
        self.assertTrue(cell["ok"])
        self.assertEqual(cell["failed_samples"], 0)
        self.assertFalse(cell["timeout"])

    def test_warmup_failure_prevents_measurement(self):
        cell = self.measure([self.sample(False, True), self.sample()], warmup=1)
        self.assertFalse(cell["ok"])
        self.assertTrue(cell["timeout"])
        self.assertEqual(cell["sample_exits"], [])
        self.assertIn("measurement failed", cell["output_tail"])

    def run_main(self, args, samples=(), wasmtime=None):
        with tempfile.TemporaryDirectory() as out:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                with patch.object(harness, "time_once", side_effect=samples), \
                        patch.object(harness, "require_wasm"), \
                        patch.object(harness, "find_wasmtime", return_value=wasmtime), \
                        patch.object(harness, "find_wasmer", return_value=None), \
                        patch.object(harness, "resolve_dtvm", return_value=Path("/fake/dtvm")):
                    code = harness.main([
                        "--cases", "atax", "--cpu", "-1", "--warmup", "0",
                        "--repeats", "3", "--out", out, *args
                    ])
            filename = "commands.json" if "--dry-run" in args else "results.json"
            return code, json.loads((Path(out) / filename).read_text())

    def test_skipped_only_runs_fail(self):
        for runtime in ("wasmtime", "wasmer"):
            with self.subTest(runtime=runtime):
                code, result = self.run_main(["--runtimes", runtime])
                self.assertEqual(code, 1)
                self.assertFalse(any(r["ok"] for r in result["runs"]))

    def test_missing_optional_runtime_does_not_fail_successful_dtvm(self):
        code, result = self.run_main(
            ["--runtimes", "dtvm,wasmtime", "--dtvm-modes", "interp"],
            [self.sample()] * 3
        )
        self.assertEqual(code, 0)
        self.assertTrue(result["runs"][0]["ok"])
        self.assertTrue(result["runs"][1]["skipped"])

    def test_empty_execution_plan_fails(self):
        code, result = self.run_main([
            "--runtimes", "dtvm", "--dtvm-modes", "interp",
            "--cases", "jacobi-2d"
        ])
        self.assertEqual(code, 1)
        self.assertEqual(result["runs"], [])

    def test_partial_failure_propagates_to_results_and_exit_status(self):
        code, result = self.run_main(
            ["--runtimes", "dtvm", "--dtvm-modes", "interp"],
            [self.sample(), self.sample(False), self.sample(False, True)]
        )
        self.assertEqual(code, 1)
        self.assertEqual(result["runs"][0]["failed_samples"], 2)
        self.assertTrue(result["runs"][0]["timeout"])
        self.assertIn("measurement failed", result["runs"][0]["output_tail"])

    def test_statistics_use_separate_samples_and_commands(self):
        for flags in (["--metric", "both"], ["--metric", "ttfi"], ["--stats"]):
            commands = []

            def sample(cmd, *args):
                commands.append(cmd)
                rec = self.sample()
                if "--enable-statistics" in cmd:
                    rec["wall_s"] = 9.0
                    rec["output"] = "Total compilation time: 12 ms (12345 μs)\n"
                return rec

            with self.subTest(flags=flags):
                code, result = self.run_main(
                    ["--runtimes", "dtvm", "--dtvm-modes", "interp", *flags],
                    sample
                )
                self.assertEqual(code, 0)
                self.assertEqual(len(commands), 6)
                self.assertTrue(all("--enable-statistics" not in c for c in commands[:3]))
                self.assertTrue(all("--enable-statistics" in c for c in commands[3:]))
                cell = result["runs"][0]
                self.assertEqual(cell["samples_s"], [0.1] * 3)
                self.assertEqual(cell["median_s"], 0.1)
                self.assertIsNone(cell["ttfi"]["ttfi_ms"])
                self.assertEqual(cell["ttfi"]["compile_ms"], 12.345)
                self.assertEqual(cell["instrumented"]["median_s"], 9.0)

    def test_compile_time_does_not_become_measured_ttfi(self):
        for unit in ("μ", "µ"):
            metric = harness.parse_ttfi(
                f"Total compilation time: 12 ms (12345 {unit}s)", None
            )
            self.assertEqual(metric["compile_ms"], 12.345)
            self.assertIsNone(metric["ttfi_ms"])
            self.assertEqual(metric["ttfi_unavailable"], "not-measured")

    def test_lazy_estimate_requires_all_stages_and_positive_count(self):
        stages = [
            "Load: 1 times, avg 1.0ms, total 1.2ms",
            "JIT Lazy Precompilation: 1 times, avg 0.4ms, total 0.4ms",
            "Instantiation: 1 times, avg 0.1ms, total 0.1ms",
            "JIT Lazy Compilation(Fg): 2 times, avg 3.0ms, total 6.0ms",
        ]
        def parse(lines):
            return harness.parse_dtvm_stats("ZetaEngine Statistics\n" + "\n".join(lines))
        stats = parse(stages)
        self.assertAlmostEqual(stats["ttfi_est_ms"], 4.7)
        metric = harness.parse_ttfi("", stats)
        self.assertIsNone(metric["ttfi_ms"])
        self.assertAlmostEqual(metric["ttfi_est_ms"], 4.7)
        for i in range(4):
            self.assertNotIn("ttfi_est_ms", parse(stages[:i] + stages[i + 1:]))
        stages[-1] = "JIT Lazy Compilation(Fg): 0 times, avg 0ms, total 0ms"
        self.assertNotIn("ttfi_est_ms", parse(stages))

    def test_missing_metric_samples_do_not_publish_subset_median(self):
        measured = self.sample()
        measured["output"] = "Total compilation time: 12 ms (12345 μs)"
        cell = self.measure([measured, self.sample(), measured])
        self.assertTrue(cell["ok"])
        self.assertIsNone(cell["ttfi"]["compile_ms"])
        self.assertEqual(cell["ttfi"]["metric_samples"]["compile_ms"], 2)
        self.assertEqual(cell["ttfi"]["ttfi_unavailable"], "incomplete-metric-samples")

    def test_missing_wasmtime_is_required_only_when_requested(self):
        with self.assertRaises(SystemExit) as exc:
            self.run_main(["--runtimes", "wasmtime", "--require-wasmtime"])
        self.assertEqual(exc.exception.code, 2)

    def test_aliases_and_canonical_modes(self):
        self.assertEqual(harness.canonicalize_mode(" lazy "), "lazy-F-ST")
        self.assertEqual(harness.canonicalize_mode("multipass"), "multipass-F-ST")
        for mode in harness.DTVM_MODE_FLAGS:
            self.assertEqual(harness.canonicalize_mode(mode), mode)

    def test_instrumented_failure_fails_cell_without_polluting_wall_samples(self):
        code, result = self.run_main(
            ["--runtimes", "dtvm", "--dtvm-modes", "interp", "--metric", "both"],
            [self.sample()] * 3 + [self.sample(False, True)] * 3
        )
        self.assertEqual(code, 1)
        cell = result["runs"][0]
        self.assertFalse(cell["ok"])
        self.assertTrue(cell["wall_ok"])
        self.assertTrue(cell["timeout"])
        self.assertEqual(cell["median_s"], 0.1)
        self.assertEqual(cell["instrumented"]["failed_samples"], 3)
        self.assertIn("measurement failed", cell["output_tail"])

    def test_failed_wall_pass_does_not_start_instrumented_pass(self):
        code, result = self.run_main(
            ["--runtimes", "dtvm", "--dtvm-modes", "interp", "--metric", "both"],
            [self.sample(False)] * 3
        )
        self.assertEqual(code, 1)
        self.assertIsNone(result["runs"][0]["instrumented"])

    def test_both_dry_run_exposes_both_commands(self):
        code, result = self.run_main([
            "--runtimes", "dtvm", "--dtvm-modes", "interp",
            "--metric", "both", "--dry-run"
        ])
        self.assertEqual(code, 0)
        cmd = result["commands"][0]
        self.assertNotIn("--enable-statistics", cmd["command"])
        self.assertIn("--enable-statistics", cmd["instrumented_command"])

    def test_both_keeps_wasmtime_on_one_uninstrumented_pass(self):
        commands = []

        def sample(cmd, *args):
            commands.append(cmd)
            return self.sample()

        code, result = self.run_main(
            ["--runtimes", "dtvm,wasmtime", "--dtvm-modes", "interp",
             "--metric", "both"], sample, Path("/fake/wasmtime")
        )
        self.assertEqual(code, 0)
        self.assertEqual(len(commands), 9)
        self.assertTrue(all(c[0] == "/fake/wasmtime" for c in commands[-3:]))
        self.assertTrue(all("--enable-statistics" not in c for c in commands[-3:]))
        self.assertIsNone(result["runs"][1]["instrumented"])


    def test_explicit_runtime_paths_do_not_fall_back(self):
        for resolver, var in ((harness.resolve_dtvm, "DTVM"),):
            with self.subTest(runtime=var):
                with patch.dict(os.environ, {var: sys.executable}):
                    with contextlib.redirect_stderr(io.StringIO()):
                        with self.assertRaises(SystemExit) as exc:
                            resolver("/nonexistent/paper-bench-runtime")
                    self.assertEqual(exc.exception.code, 2)
                with patch.dict(os.environ, {var: "/nonexistent/paper-bench-runtime"}):
                    self.assertEqual(resolver(sys.executable), Path(sys.executable).resolve())
                    with contextlib.redirect_stderr(io.StringIO()):
                        with self.assertRaises(SystemExit):
                            resolver(None)


    def test_build_script_can_run_outside_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            llvm = tmp / "llvm"
            llvm.mkdir()
            (llvm / "LLVMConfig.cmake").touch()
            fake = tmp / "cmake"
            fake.write_text("#!" + sys.executable + "\n" +
                "import os,sys,json\nfrom pathlib import Path\n" +
                "with open(os.environ['CMAKE_TEST_LOG'], 'a') as f: f.write(json.dumps(sys.argv[1:])+'\\n')\n" +
                "if '--build' in sys.argv:\n" +
                " p=Path(sys.argv[2])/'dtvm';p.parent.mkdir(parents=True,exist_ok=True);p.touch();p.chmod(0o755)\n")
            fake.chmod(0o755)
            env = dict(os.environ, PATH=str(tmp) + os.pathsep + os.environ.get("PATH", ""),
                       LLVM_DIR=str(llvm), BUILD_DIR=str(tmp / "build"),
                       CMAKE_TEST_LOG=str(tmp / "cmake.jsonl"), JOBS="1")
            script = harness.HARNESS_DIR / "build_dtvm.sh"
            proc = subprocess.run(["bash", str(script)], cwd=tmp, env=env,
                                  capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            args = json.loads((tmp / "cmake.jsonl").read_text().splitlines()[0])
            self.assertEqual(args[args.index("-S") + 1], str(harness.REPO_ROOT))

    def test_wasmtime_winch_preview0_and_no_double_dash(self):
        wt45 = Path("/tmp/wasmtime-45.0.0/out/wasmtime")
        wt49 = Path("/tmp/wasmtime-49.0.7/out/wasmtime")
        wt51 = Path("/tmp/wasmtime-51.0.1/out/wasmtime")
        echo = next(c for c in self.cases if c["id"] == "echo")
        sam = next(c for c in self.cases if c["id"] == "sam")
        unrolled = next(c for c in self.cases if c["id"] == "fib_iter_unrolled_dev")

        self.assertEqual(unrolled["function"], "test_fib_iter_unrolled")
        for case in (echo, sam, unrolled):
            for mode in ("cranelift-nocache", "winch-nocache"):
                cmd = harness.wasmtime_cmd(wt51, case, mode=mode)
                self.assertEqual(cmd[1:4], ["run", "-C", "cache=n"])
                if mode == "winch-nocache":
                    self.assertEqual(cmd[4:6], ["-C", "compiler=winch"])
                self.assertNotIn("--", cmd)

        # Synthetic wasi_unstable override works regardless of LFS state.
        echo_unstable = dict(echo, wasi_unstable=True)
        self.assertNotIn("-S", harness.wasmtime_cmd(wt45, echo_unstable))
        self.assertNotIn("-S", harness.wasmtime_cmd(wt49, echo_unstable))
        cmd51 = harness.wasmtime_cmd(wt51, echo_unstable)
        self.assertIn("-S", cmd51)
        self.assertEqual(cmd51[cmd51.index("-S") + 1], "preview0")

    def test_multiple_wasmtime_versions_dry_run(self):
        with tempfile.TemporaryDirectory() as out:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                with patch.object(harness, "find_wasmtime", return_value=None):
                    code = harness.main([
                        "--cases", "echo",
                        "--runtimes", "dtvm,wasmtime",
                        "--dtvm-modes", "singlepass",
                        "--wasmtime-version", "49.0.7,51.0.1",
                        "--wasmtime-modes", "cranelift,winch",
                        "--schedule", "abba",
                        "--dry-run", "--out", out,
                    ])
            self.assertEqual(code, 0)
            payload = json.loads((Path(out) / "commands.json").read_text())
            self.assertEqual(payload["schedule"], "abba")
            rts = [(c["runtime"], c["mode"]) for c in payload["commands"]]
            self.assertEqual(rts, [
                ("dtvm", "singlepass"),
                ("wasmtime-49.0.7", "cranelift-nocache"),
                ("wasmtime-49.0.7", "winch-nocache"),
                ("wasmtime-51.0.1", "cranelift-nocache"),
                ("wasmtime-51.0.1", "winch-nocache"),
            ])
            for entry in payload["commands"]:
                if entry["runtime"].startswith("wasmtime"):
                    self.assertNotIn("--", entry["command"])
                    if harness.wasm_looks_valid(harness.paper_join("benchmarks/wapm/echo.wasm")):
                        if entry["runtime"] == "wasmtime-51.0.1":
                            self.assertIn("preview0", entry["command"])
                        else:
                            self.assertNotIn("preview0", entry["command"])

    def test_interleaved_and_abba_execution_order(self):
        for schedule, expected_order in (
            ("interleaved", ["D", "C", "W", "D", "C", "W", "D", "C", "W"]),
            ("abba", ["D", "C", "W", "W", "C", "D", "D", "C", "W"]),
        ):
            seen = []

            def fake_time(cmd, *args):
                if cmd[0] == "/fake/dtvm":
                    tag = "D"
                    out = "0xcb228:i64\n"
                elif "compiler=winch" in cmd:
                    tag = "W"
                    out = "832040\n"
                else:
                    tag = "C"
                    out = "832040\n"
                seen.append(tag)
                return {
                    "ok": True,
                    "exit": 0,
                    "timeout": False,
                    "wall_s": 0.05,
                    "stdout": out,
                    "stderr": "",
                    "output": out,
                }

            with self.subTest(schedule=schedule):
                with tempfile.TemporaryDirectory() as out:
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                        with patch.object(harness, "time_once", side_effect=fake_time), \
                                patch.object(harness, "require_wasm"), \
                                patch.object(harness, "find_wasmtime", return_value=Path("/fake/wasmtime-51.0.1/out/wasmtime")), \
                                patch.object(harness, "resolve_dtvm", return_value=Path("/fake/dtvm")):
                            code = harness.main([
                                "--cases", "fib_iter_unrolled_dev",
                                "--runtimes", "dtvm,wasmtime",
                                "--dtvm-modes", "multipass-G-ST",
                                "--wasmtime-modes", "cranelift,winch",
                                "--schedule", schedule,
                                "--cpu", "-1", "--warmup", "1", "--repeats", "3",
                                "--out", out,
                            ])
                    self.assertEqual(code, 0)
                    result = json.loads((Path(out) / "results.json").read_text())
                    # First 3 calls are warmup (D, C, W), followed by scheduled rounds.
                    self.assertEqual(seen[:3], ["D", "C", "W"])
                    self.assertEqual(seen[3:], expected_order)
                    self.assertEqual(result["config"]["schedule"], schedule)
                    eq = result["equivalence"]["fib_iter_unrolled_dev"]
                    self.assertEqual(eq["status"], "match")
                    self.assertTrue(eq["match"])

    def test_output_equivalence_mismatch_and_nondeterministic_cases(self):
        def mismatch_sample(cmd, *args):
            out = "1234567890\n" if cmd[0] == "/fake/dtvm" else "-- 1234567890\n"
            return {
                "ok": True, "exit": 0, "timeout": False, "wall_s": 0.01,
                "stdout": out, "stderr": "", "output": out,
            }

        with tempfile.TemporaryDirectory() as out:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                with patch.object(harness, "time_once", side_effect=mismatch_sample), \
                        patch.object(harness, "require_wasm"), \
                        patch.object(harness, "find_wasmtime", return_value=Path("/fake/wasmtime")), \
                        patch.object(harness, "resolve_dtvm", return_value=Path("/fake/dtvm")):
                    code = harness.main([
                        "--cases", "echo", "--runtimes", "dtvm,wasmtime",
                        "--dtvm-modes", "singlepass", "--cpu", "-1",
                        "--warmup", "0", "--repeats", "1", "--out", out,
                    ])
            self.assertEqual(code, 1)
            result = json.loads((Path(out) / "results.json").read_text())
            self.assertEqual(result["equivalence"]["echo"]["status"], "mismatch")
            self.assertFalse(result["equivalence"]["echo"]["match"])

        # fortune has deterministic_output=False: differing stdout still passes when exit codes match.
        counter = {"n": 0}

        def random_fortune(cmd, *args):
            counter["n"] += 1
            out = f"fortune #{counter['n']}\n"
            return {
                "ok": True, "exit": 0, "timeout": False, "wall_s": 0.01,
                "stdout": out, "stderr": "", "output": out,
            }

        with tempfile.TemporaryDirectory() as out:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                with patch.object(harness, "time_once", side_effect=random_fortune), \
                        patch.object(harness, "require_wasm"), \
                        patch.object(harness, "find_wasmtime", return_value=Path("/fake/wasmtime")), \
                        patch.object(harness, "resolve_dtvm", return_value=Path("/fake/dtvm")):
                    code = harness.main([
                        "--cases", "fortune", "--runtimes", "dtvm,wasmtime",
                        "--dtvm-modes", "singlepass", "--cpu", "-1",
                        "--warmup", "0", "--repeats", "2", "--out", out,
                    ])
            self.assertEqual(code, 0)
            result = json.loads((Path(out) / "results.json").read_text())
            self.assertEqual(
                result["equivalence"]["fortune"]["status"],
                "skipped-nondeterministic",
            )
            self.assertTrue(result["equivalence"]["fortune"]["match"])

    def test_sam_expected_exit_one(self):
        def sam_sample(cmd, cwd, stdin, timeout, env=None, expected_exits=(0,)):
            self.assertEqual(tuple(expected_exits), (1,))
            out = "Compiled without SDL support, provide -wav parameter!\n"
            return {
                "ok": 1 in expected_exits, "exit": 1, "timeout": False,
                "wall_s": 0.02, "stdout": out, "stderr": "", "output": out,
            }

        with tempfile.TemporaryDirectory() as out:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                with patch.object(harness, "time_once", side_effect=sam_sample), \
                        patch.object(harness, "require_wasm"), \
                        patch.object(harness, "find_wasmtime", return_value=Path("/fake/wasmtime")), \
                        patch.object(harness, "resolve_dtvm", return_value=Path("/fake/dtvm")):
                    code = harness.main([
                        "--cases", "sam", "--runtimes", "dtvm,wasmtime",
                        "--dtvm-modes", "singlepass", "--cpu", "-1",
                        "--warmup", "0", "--repeats", "1", "--out", out,
                    ])
            self.assertEqual(code, 0)
            result = json.loads((Path(out) / "results.json").read_text())
            self.assertTrue(all(r["ok"] and r["exit"] == 1 for r in result["runs"]))
            self.assertTrue(result["equivalence"]["sam"]["match"])

    def test_fetch_wasmtime_script_help_and_version_arg(self):
        script = harness.HARNESS_DIR / "fetch_wasmtime.sh"
        proc = subprocess.run(
            ["bash", str(script), "--help"], capture_output=True, text=True
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("45.0.0", proc.stdout)
        self.assertIn("51.0.1", proc.stdout)
        syntax = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

    def test_lazy_priv_mode_and_stats_breakdown(self):
        self.assertEqual(harness.canonicalize_mode("lazy-priv"), "lazy-priv")
        self.assertEqual(harness.canonicalize_mode("lazy-private-tiering"), "lazy-priv")
        atax = next(c for c in self.cases if c["id"] == "atax")
        cmd = harness.dtvm_cmd(Path("/fake/dtvm"), atax, "lazy-priv", stats=False)
        self.assertIn("--enable-multipass-lazy", cmd)
        self.assertIn("--enable-lazy-private-tiering", cmd)

        stats_output = (
            "================  [Begin] ZetaEngine Statistics  ================\n"
            "Load:\t\t\t1 times, avg 1.000ms, total 1.000ms, 1.00%\n"
            "JIT Lazy Precompilation:\t1 times, avg 0.500ms, total 0.500ms, 0.50%\n"
            "JIT Lazy Compilation(Fg):\t2 times, avg 2.000ms, total 4.000ms, 4.00%\n"
            "Instantiation:\t\t1 times, avg 0.200ms, total 0.200ms, 0.20%\n"
            "Execution:\t\t1 times, avg 94.300ms, total 94.300ms, 94.30%\n"
            "Total:\t\t100.000ms\n"
            "=================  [End] ZetaEngine Statistics =================\n"
        )

        def sample(cmd, *args):
            rec = self.sample()
            if "--enable-statistics" in cmd:
                rec["output"] = stats_output
            return rec

        code, result = self.run_main(
            ["--runtimes", "dtvm", "--dtvm-modes", "lazy-priv", "--stats-breakdown"],
            sample,
        )
        self.assertEqual(code, 0)
        self.assertTrue(result["config"]["stats_breakdown"])
        cell = result["runs"][0]
        self.assertEqual(cell["mode"], "lazy-priv")
        self.assertIsNotNone(cell["stats_breakdown"])
        self.assertEqual(cell["stats_breakdown"]["load_ms"], 1.0)
        self.assertEqual(cell["stats_breakdown"]["compile_ms"], 4.5)
        self.assertEqual(cell["stats_breakdown"]["instantiation_ms"], 0.2)
        self.assertEqual(cell["stats_breakdown"]["exec_ms"], 94.3)
        self.assertIn("stats_breakdown", result)
        self.assertEqual(len(result["stats_breakdown"]), 1)

    def test_ci_wasm_perf_abba_and_regression_detection(self):
        import ci_wasm_perf

        seen = []

        def fake_time(cmd, cwd, stdin, timeout, env, expected_exits=(0,)):
            tag = "B" if cmd[0] == "/fake/base" else "C"
            seen.append(tag)
            wall = 0.010 if tag == "B" else 0.0105
            return {
                "ok": True,
                "exit": 0,
                "timeout": False,
                "wall_s": wall,
                "stdout": "1234567890\n",
                "stderr": "",
                "output": "1234567890\n",
            }

        echo_case = next(c for c in self.cases if c["id"] == "echo")
        with patch.object(harness, "time_once", side_effect=fake_time), \
                patch.object(harness, "require_wasm"):
            rep = ci_wasm_perf.compare_abba_binaries(
                Path("/fake/base"), Path("/fake/cand"), [echo_case],
                ["multipass-G-MT"], warmup=1, repeats=2, timeout=5.0,
                cpu=None, threshold=0.15, min_diff_ms=2.0,
            )
        self.assertTrue(rep["ok"])
        # Warmup: B, C; Round 1: B, C, C, B; Round 2: B, C, C, B
        self.assertEqual(seen, ["B", "C", "B", "C", "C", "B", "B", "C", "C", "B"])

        # Regression exceeding both threshold and min_diff_ms must fail
        def slow_cand(cmd, cwd, stdin, timeout, env, expected_exits=(0,)):
            tag = "B" if cmd[0] == "/fake/base" else "C"
            return {
                "ok": True, "exit": 0, "timeout": False,
                "wall_s": 0.020 if tag == "B" else 0.040,
                "stdout": "1234567890\n", "stderr": "", "output": "1234567890\n",
            }

        with patch.object(harness, "time_once", side_effect=slow_cand), \
                patch.object(harness, "require_wasm"):
            rep_reg = ci_wasm_perf.compare_abba_binaries(
                Path("/fake/base"), Path("/fake/cand"), [echo_case],
                ["multipass-G-MT"], warmup=0, repeats=1, timeout=5.0,
                cpu=None, threshold=0.15, min_diff_ms=2.0,
            )
        self.assertFalse(rep_reg["ok"])
        self.assertEqual(rep_reg["rows"][0]["status"], "REGRESSED")

    def test_polybench_fast_preset_covers_extended_kernels(self):
        cases = self.select("polybench_fast", "dev")
        ids = {c["id"] for c in cases}
        for required in ("2mm", "3mm", "gesummv", "jacobi-2d", "mvt", "floyd-warshall", "syrk"):
            self.assertIn(required, ids)
        for c in cases:
            self.assertTrue(harness.paper_join(c["wasm"]).is_file(), c["wasm"])

    def test_ci_wasm_perf_preset_dry_run(self):
        import ci_wasm_perf
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = ci_wasm_perf.main([
                "--base", "/fake/base",
                "--cand", "/fake/cand",
                "--preset", "polybench_fast",
                "--dry-run",
            ])
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("| 2mm |", out)
        self.assertIn("| floyd-warshall |", out)

    def test_compare_runtimes_dry_run_and_skip_missing_wasmtime(self):
        import compare_runtimes
        label, path = compare_runtimes.parse_wasmtime_spec("wt-49=/opt/wt49/wasmtime")
        self.assertEqual(label, "wt-49")
        self.assertEqual(path, Path("/opt/wt49/wasmtime"))
        discovered = compare_runtimes.discover_wasmtime_binaries(None)
        self.assertEqual([d[0] for d in discovered], ["wt-45.0.0", "wt-49.0.7", "wt-51.0.1"])

        cases = self.select("polybench_fast", "dev")[:2]
        rep = compare_runtimes.run_comparison(
            dtvm_bin=Path("/fake/dtvm"),
            dtvm_modes=["singlepass", "multipass-G-MT", "lazy-G-MT", "lazy-priv"],
            wasmtimes=[("wt-49", None), ("wt-51", None)],
            wasmtime_modes=["cranelift-nocache", "winch-nocache"],
            cases=cases,
            warmup=0,
            repeats=1,
            timeout=5.0,
            cpu=None,
            dry_run=True,
        )
        self.assertEqual(rep["schema"], "compare-runtimes-v1")
        self.assertIn("wt-49:cranelift", rep["columns"])
        self.assertIn("wt-51:winch", rep["columns"])
        first = rep["rows"][0]["cells"]
        self.assertEqual(first["dtvm:singlepass"]["status"], "dry-run")
        self.assertEqual(first["wt-49:cranelift"]["status"], "skip")
        md = compare_runtimes.format_markdown(rep)
        self.assertIn("| bench | fairness |", md)
        self.assertIn("skip", md)

    def test_realworld_preset_and_dry_run(self):
        expected = [
            "sha256",
            "keccak256",
            "blake3_compress",
            "u256_mulmod",
            "lz4_roundtrip",
            "json_scanner",
            "coremark_mix",
            "chacha20_stream",
            "fe25519_arith",
        ]
        cases = self.select("realworld", "dev")
        self.assertEqual([c["id"] for c in cases], expected)
        for case in cases:
            self.assertEqual(case["suite"], "realworld")
            self.assertEqual(case["fairness"], "same-wasm")
            self.assertEqual(case["runtimes"], ["dtvm", "wasmtime"])
            self.assertEqual(case["kind"], "reactor")
            self.assertEqual(case["function"], "run")
            self.assertTrue(harness.wasm_looks_valid(harness.paper_join(case["wasm"])), case["wasm"])

        import ci_wasm_perf

        ci_buf = io.StringIO()
        with contextlib.redirect_stdout(ci_buf):
            ci_rc = ci_wasm_perf.main([
                "--base", "/fake/base",
                "--cand", "/fake/cand",
                "--preset", "realworld",
                "--dry-run",
            ])
        self.assertEqual(ci_rc, 0)
        for cid in expected:
            self.assertIn(f"| {cid} |", ci_buf.getvalue())

        with tempfile.TemporaryDirectory() as out:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                with patch.object(harness, "find_wasmtime", return_value=Path("/fake/wasmtime")), \
                        patch.object(harness, "resolve_dtvm", return_value=Path("/fake/dtvm")):
                    code = harness.main([
                        "--preset", "realworld",
                        "--runtimes", "dtvm,wasmtime",
                        "--dtvm-modes", "singlepass,multipass-G-ST",
                        "--dry-run", "--out", out,
                    ])
            self.assertEqual(code, 0)
            payload = json.loads((Path(out) / "commands.json").read_text())
            self.assertEqual(len(payload["commands"]), len(expected) * 3)
            for entry in payload["commands"]:
                if entry["runtime"] == "wasmtime":
                    self.assertIn("--invoke", entry["command"])
                    self.assertNotIn("--", entry["command"])

    def test_wasm2_preset_and_dynamic_run_presets(self):
        self.assertEqual(
            harness.available_presets(self.catalog),
            list(self.catalog["presets"].keys()),
        )
        parser = harness.build_argparser(self.catalog)
        for preset in self.catalog["presets"]:
            self.assertEqual(parser.parse_args(["--preset", preset]).preset, preset)

        cases = self.select("wasm2", "dev")
        self.assertEqual([c["id"] for c in cases], ["wasm2_bulk_ops", "swap_pool_non_dtvm_O2"])
        for case in cases:
            self.assertEqual(case["suite"], "wasm2")
            self.assertEqual(case["fairness"], "same-wasm")
            self.assertEqual(case["runtimes"], ["dtvm", "wasmtime"])
            self.assertEqual(case["kind"], "reactor")
            wasm_path = harness.paper_join(case["wasm"])
            if case["id"] == "swap_pool_non_dtvm_O2":
                # Tracked in Git LFS; CI checks out with lfs: false.
                self.assertTrue(
                    harness.wasm_looks_valid(wasm_path)
                    or harness.is_git_lfs_pointer(wasm_path),
                    case["wasm"],
                )
            else:
                self.assertTrue(harness.wasm_looks_valid(wasm_path), case["wasm"])
        swap = next(c for c in cases if c["id"] == "swap_pool_non_dtvm_O2")
        self.assertEqual(swap["function"], "test_traditional")
        self.assertEqual(swap["args"], ["1000000", "2000000"])
        self.assertTrue(harness.allowed_runtime(swap, "dtvm"))
        self.assertTrue(harness.allowed_runtime(swap, "wasmtime"))

        with tempfile.TemporaryDirectory() as out:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                with patch.object(harness, "find_wasmtime", return_value=Path("/fake/wasmtime")), \
                        patch.object(harness, "resolve_dtvm", return_value=Path("/fake/dtvm")):
                    code = harness.main([
                        "--preset", "wasm2",
                        "--runtimes", "dtvm,wasmtime",
                        "--dtvm-modes", "singlepass,multipass-G-ST",
                        "--dry-run", "--out", out,
                    ])
            self.assertEqual(code, 0)
            payload = json.loads((Path(out) / "commands.json").read_text())
            self.assertEqual(len(payload["commands"]), 2 * 3)


if __name__ == "__main__":
    unittest.main()
