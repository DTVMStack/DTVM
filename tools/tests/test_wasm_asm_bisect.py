#!/usr/bin/env python3
# Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for tools/wasm_asm_bisect.py."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import wasm_asm_bisect as bisect  # noqa: E402


class WasmAsmBisectTests(unittest.TestCase):
    def test_parse_dtvm_statistics_eager_and_lazy(self) -> None:
        eager_text = (
            "================  [Begin] ZetaEngine Statistics  ================\n"
            "Load:\t\t\t1 times, avg 0.500ms, total 0.500ms, 1.00%\n"
            "JIT Compilation:\t\t1 times, avg 4.500ms, total 4.500ms, 9.00%\n"
            "Instantiation:\t\t1 times, avg 0.250ms, total 0.250ms, 0.50%\n"
            "Execution:\t\t1 times, avg 44.750ms, total 44.750ms, 89.50%\n"
            "Total:\t\t50.000ms\n"
            "JIT functions compiled (eager):\t4\n"
            "=================  [End] ZetaEngine Statistics =================\n"
        )
        parsed = bisect.parse_dtvm_statistics(eager_text)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["load_ms"], 0.5)
        self.assertEqual(parsed["compile_ms"], 4.5)
        self.assertEqual(parsed["instantiation_ms"], 0.25)
        self.assertEqual(parsed["exec_ms"], 44.75)
        self.assertEqual(parsed["total_ms"], 50.0)
        self.assertEqual(parsed["jit_functions_eager"], 4)
        self.assertEqual(parsed["exec_pct"], 89.5)

        lazy_text = (
            "ZetaEngine Statistics\n"
            "Load:\t\t\t1 times, avg 0.400ms, total 0.400ms, 2.00%\n"
            "JIT Lazy Precompilation:\t1 times, avg 0.600ms, total 0.600ms, 3.00%\n"
            "JIT Lazy Compilation(Fg):\t2 times, avg 1.000ms, total 2.000ms, 10.00%\n"
            "JIT Lazy Compilation(Bg):\t1 times, avg 0.800ms, total 0.800ms\n"
            "Instantiation:\t\t1 times, avg 0.200ms, total 0.200ms, 1.00%\n"
            "Execution:\t\t1 times, avg 16.800ms, total 16.800ms, 84.00%\n"
            "Total:\t\t20.000ms\n"
            "JIT lazy stubs precompiled:\t5\n"
        )
        lp = bisect.parse_dtvm_statistics(lazy_text)
        self.assertIsNotNone(lp)
        assert lp is not None
        self.assertEqual(lp["compile_ms"], 2.6)
        self.assertEqual(lp["jit_lazy_fg_count"], 2)
        self.assertEqual(lp["jit_lazy_bg_ms"], 0.8)
        self.assertEqual(lp["jit_lazy_stubs_precompiled"], 5)
        self.assertIsNone(bisect.parse_dtvm_statistics("plain output without stats"))

    def test_bootstrap_paired_ci_determinism_and_edge_cases(self) -> None:
        base = [20.0, 21.0, 19.5, 20.5, 20.0]
        cand = [10.0, 10.5, 9.8, 10.2, 10.1]
        r1 = bisect.bootstrap_paired_ci(base, cand, resamples=500, seed=42)
        r2 = bisect.bootstrap_paired_ci(base, cand, resamples=500, seed=42)
        self.assertEqual(r1, r2)
        self.assertAlmostEqual(r1["base_median_ms"], 20.0)
        self.assertAlmostEqual(r1["cand_median_ms"], 10.1)
        self.assertGreater(r1["speedup"], 1.9)
        self.assertLessEqual(r1["speedup_ci95_lo"], r1["speedup"])
        self.assertGreaterEqual(r1["speedup_ci95_hi"], r1["speedup"])

        single = bisect.bootstrap_paired_ci([10.0], [5.0])
        self.assertEqual(single["speedup"], 2.0)
        self.assertEqual(single["speedup_ci95_lo"], 2.0)
        self.assertEqual(single["speedup_ci95_hi"], 2.0)

        empty = bisect.bootstrap_paired_ci([], [])
        self.assertIsNone(empty["speedup"])

    def test_outputs_match_reactor_hex_and_decimal(self) -> None:
        self.assertTrue(bisect.outputs_match("0x000000000000002a:i64\n", "42\n", "reactor"))
        self.assertTrue(bisect.outputs_match("0xffffffffffffffff:i64\n", "-1\n", "reactor"))
        self.assertFalse(bisect.outputs_match("0x1:i64\n", "0x2:i64\n", "reactor"))
        self.assertFalse(bisect.outputs_match("abc", "def", "wasi-main"))

    def test_analyze_wat_loops_nested_and_br_table(self) -> None:
        wat = """
        (module
          (func $helper (param i32) (result i32) (local.get 0))
          (func $hot (param $n i32) (result i32)
            (local $i i32) (local $acc i32)
            (loop $outer
              (loop $inner
                (local.set $acc (i32.add (local.get $acc) (i32.load (local.get $i))))
                (i32.store (local.get $i) (call $helper (local.get $acc)))
                (block $b1 (block $b0 (br_table $b0 $b1 (local.get $i))))
                (local.set $i (i32.add (local.get $i) (i32.const 4)))
                (br_if $inner (i32.lt_u (local.get $i) (local.get $n))))
              (br_if $outer (i32.lt_u (local.get $i) (i32.const 100))))
            (local.get $acc))
        )
        """
        res = bisect.analyze_wat_loops(wat, top_k=5)
        self.assertEqual(res["function_count"], 2)
        self.assertEqual(res["loop_count"], 2)
        inner = next(lp for lp in res["top_loops"] if lp["label"] == "$inner")
        outer = next(lp for lp in res["top_loops"] if lp["label"] == "$outer")
        self.assertEqual(inner["depth"], 2)
        self.assertEqual(inner["loads"], 1)
        self.assertEqual(inner["stores"], 1)
        self.assertEqual(inner["calls"], 1)
        self.assertEqual(inner["br_tables"], 1)
        self.assertIn("br_table-fsm", inner["hints"])
        self.assertIn("call-in-loop", inner["hints"])
        self.assertEqual(outer["nested_loops"], 1)

    def test_analyze_x86_disasm_objdump_and_gdb(self) -> None:
        objdump_txt = """
        0000000000001000 <hot>:
            1000: 48 8b 04 37          mov    rax,QWORD PTR [rdi+rsi*1]
            1004: 48 89 04 17          mov    QWORD PTR [rdi+rdx*1],rax
            1008: ff d1                call   rcx
            100a: 48 83 c6 08          add    rsi,0x8
            100e: 48 39 ce             cmp    rsi,rcx
            1011: 72 ed                jb     1000
            1013: c3                   ret
        """
        res = bisect.analyze_x86_disasm(objdump_txt)
        self.assertEqual(res["loop_count"], 1)
        lp = res["top_loops"][0]
        self.assertEqual(lp["start_addr"], "0x1000")
        self.assertEqual(lp["end_addr"], "0x1011")
        self.assertEqual(lp["code_bytes"], 19)
        self.assertEqual(lp["loads"], 1)
        self.assertEqual(lp["stores"], 1)
        self.assertEqual(lp["calls"], 1)
        self.assertEqual(lp["indirect_branches"], 1)
        self.assertIn("high-mem-traffic", lp["hints"])
        self.assertIn("call-in-loop", lp["hints"])

        gdb_txt = """
        0x7ffff7000020: mov    %rax,(%rdi)
        0x7ffff7000023: mov    (%rsi),%rbx
        0x7ffff7000026: add    $0x8,%rsi
        0x7ffff700002a: cmp    %rdx,%rsi
        0x7ffff700002d: jne    0x7ffff7000020
        0x7ffff700002f: ret
        """
        gres = bisect.analyze_x86_disasm(gdb_txt)
        self.assertEqual(gres["loop_count"], 1)
        glp = gres["top_loops"][0]
        self.assertEqual(glp["loads"], 1)
        self.assertEqual(glp["stores"], 1)
        self.assertEqual(glp["code_bytes"], 15)

    def test_dry_run_cli_and_json_md_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "rep.json"
            out_md = Path(tmp) / "rep.md"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = bisect.main(
                    [
                        "--dtvm",
                        "/fake/dtvm",
                        "--wasm",
                        "/fake/sample.wasm",
                        "--function",
                        "run",
                        "--args",
                        "10",
                        "--modes",
                        "singlepass,multipass-G,lazy-G-MT",
                        "--dry-run",
                        "--out-json",
                        str(out_json),
                        "--out-md",
                        str(out_md),
                    ]
                )
            self.assertEqual(rc, 0)
            payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(payload["schema"], bisect.SCHEMA_VERSION)
            variants = payload["cases"][0]["variants"]
            names = [v["name"] for v in variants]
            self.assertIn("singlepass", names)
            self.assertIn("multipass-G", names)
            self.assertIn("lazy-G-MT+no-osr", names)
            self.assertTrue(all(v["status"] == "dry-run" for v in variants))
            self.assertIn("# Wasm & JIT Bisect Report", out_md.read_text(encoding="utf-8"))

    def test_unsupported_flag_skipped_and_mismatch_exits_nonzero(self) -> None:
        def fake_run(cmd, cwd, stdin, timeout):
            mode_tag = "sp" if "singlepass" in cmd else "mp"
            stdout = "0x1:i64\n" if mode_tag == "sp" else "0x2:i64\n"
            return {"ok": True, "exit": 0, "wall_ms": 5.0, "stdout": stdout, "stderr": "", "output": stdout}

        with tempfile.TemporaryDirectory() as tmp:
            fake_dtvm = Path(tmp) / "dtvm"
            fake_dtvm.write_text("#!/bin/sh\n", encoding="utf-8")
            out_json = Path(tmp) / "rep.json"
            with patch.object(bisect, "probe_supported_flags", return_value={"--enable-statistics", "--disable-wasm-memory-map"}), \
                    patch.object(bisect, "run_once", side_effect=fake_run), \
                    contextlib.redirect_stdout(io.StringIO()):
                rc = bisect.main(
                    [
                        "--dtvm",
                        str(fake_dtvm),
                        "--wasm",
                        str(tmp + "/x.wasm"),
                        "--function",
                        "run",
                        "--modes",
                        "singlepass,multipass-G",
                        "--warmup",
                        "0",
                        "--repeats",
                        "2",
                        "--no-wat",
                        "--out-json",
                        str(out_json),
                    ]
                )
            self.assertEqual(rc, 1)
            rep = json.loads(out_json.read_text(encoding="utf-8"))
            by_name = {v["name"]: v for v in rep["cases"][0]["variants"]}
            self.assertEqual(by_name["multipass-G"]["status"], "mismatch")
            self.assertTrue(by_name["multipass-G+no-avx"]["status"].startswith("skip:unsupported-flag"))

    def test_select_jit_mapping_prefers_anon_rwx_and_skips_offset_col(self) -> None:
        gdb15_maps = """
          Start Addr           End Addr       Size     Offset  Perms  objfile
      0x555555555000     0x555555558000     0x3000     0x1000  r-xp   /usr/bin/dtvm
      0x7ffff7000000     0x7ffff7010000    0x10000        0x0  rw-p
      0x7ffff7100000     0x7ffff7104000     0x4000        0x0  r-xp
      0x7ffff7200000     0x7ffff7202000     0x2000        0x0  rwxp
      0x7ffff7ff0000     0x7ffff7ff2000     0x2000        0x0  r-xp   [vdso]
        """
        self.assertEqual(bisect.select_jit_mapping(gdb15_maps), (0x7FFFF7200000, 0x7FFFF7202000))
        no_rwx = gdb15_maps.replace("rwxp", "rw-p")
        self.assertEqual(bisect.select_jit_mapping(no_rwx), (0x7FFFF7100000, 0x7FFFF7104000))

    def test_compare_binaries_dry_run_and_abba_schedule(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "cmp.json"
            out_md = Path(tmp) / "cmp.md"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = bisect.main(
                    [
                        "--compare-binaries",
                        "/fake/base",
                        "/fake/cand",
                        "--wasm",
                        "/fake/sample.wasm",
                        "--function",
                        "run",
                        "--args",
                        "10",
                        "--modes",
                        "singlepass,multipass-G",
                        "--warmup",
                        "1",
                        "--repeats",
                        "2",
                        "--cpu",
                        "0",
                        "--dry-run",
                        "--out-json",
                        str(out_json),
                        "--out-md",
                        str(out_md),
                    ]
                )
            self.assertEqual(rc, 0)
            rep = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(rep["schema"], bisect.COMPARE_SCHEMA_VERSION)
            self.assertEqual(rep["schedule"], "abba")
            self.assertEqual(rep["rounds"], 2)
            self.assertEqual(rep["samples_per_binary"], 4)
            self.assertEqual(len(rep["rows"]), 2)
            self.assertIn("--enable-statistics", rep["rows"][0]["base_stats_cmd"])
            self.assertIn("--enable-statistics", rep["rows"][0]["cand_stats_cmd"])
            md = out_md.read_text(encoding="utf-8")
            self.assertIn("# Binary ABBA Comparison Report", md)
            self.assertIn("## Stage Breakdown Delta", md)

            base_bin = Path(tmp) / "base_dtvm"
            cand_bin = Path(tmp) / "cand_dtvm"
            base_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            cand_bin.write_text("#!/bin/sh\n", encoding="utf-8")

            calls = []

            def fake_run(cmd, cwd, stdin, timeout):
                is_cand = str(cand_bin) in cmd
                is_stats = "--enable-statistics" in cmd
                calls.append(("cand" if is_cand else "base", is_stats))
                if is_stats:
                    if is_cand:
                        txt = (
                            "ZetaEngine Statistics\n"
                            "Load:\t1 times, avg 0.500ms, total 0.500ms, 1.0%\n"
                            "JIT Compilation:\t1 times, avg 2.000ms, total 2.000ms, 10.0%\n"
                            "Instantiation:\t1 times, avg 0.200ms, total 0.200ms, 1.0%\n"
                            "Execution:\t1 times, avg 15.000ms, total 15.000ms, 88.0%\n"
                            "Total:\t17.700ms\n"
                        )
                    else:
                        txt = (
                            "ZetaEngine Statistics\n"
                            "Load:\t1 times, avg 0.500ms, total 0.500ms, 1.0%\n"
                            "JIT Compilation:\t1 times, avg 2.500ms, total 2.500ms, 10.0%\n"
                            "Instantiation:\t1 times, avg 0.200ms, total 0.200ms, 1.0%\n"
                            "Execution:\t1 times, avg 20.000ms, total 20.000ms, 88.0%\n"
                            "Total:\t23.200ms\n"
                        )
                    return {"ok": True, "exit": 0, "wall_ms": 99.0, "stdout": "0x2a:i64\n", "stderr": txt, "output": txt}
                return {
                    "ok": True,
                    "exit": 0,
                    "wall_ms": 15.0 if is_cand else 20.0,
                    "stdout": "0x2a:i64\n",
                    "stderr": "",
                    "output": "0x2a:i64\n",
                }

            with patch.object(bisect, "run_once", side_effect=fake_run), \
                    contextlib.redirect_stdout(io.StringIO()):
                rc = bisect.main(
                    [
                        "--compare-binaries",
                        str(base_bin),
                        str(cand_bin),
                        "--wasm",
                        str(tmp + "/x.wasm"),
                        "--function",
                        "run",
                        "--modes",
                        "multipass-G",
                        "--warmup",
                        "1",
                        "--repeats",
                        "2",
                        "--cpu",
                        "-1",
                        "--out-json",
                        str(out_json),
                    ]
                )
            self.assertEqual(rc, 0)
            # 1 warmup (A, B), 2 ABBA rounds (A, B, B, A, A, B, B, A), then 1 stats pair (A, B)
            self.assertEqual(
                calls,
                [
                    ("base", False), ("cand", False),
                    ("base", False), ("cand", False), ("cand", False), ("base", False),
                    ("base", False), ("cand", False), ("cand", False), ("base", False),
                    ("base", True), ("cand", True),
                ],
            )
            rep = json.loads(out_json.read_text(encoding="utf-8"))
            row = rep["rows"][0]
            self.assertEqual(row["status"], "ok")
            self.assertTrue(row["match"])
            self.assertEqual(row["ci"]["base_median_ms"], 20.0)
            self.assertEqual(row["ci"]["cand_median_ms"], 15.0)
            self.assertAlmostEqual(row["ci"]["delta_pct"], -25.0)
            self.assertEqual(row["stage_deltas"]["exec_ms"]["diff_ms"], -5.0)
            self.assertEqual(row["stage_deltas"]["compile_ms"]["diff_ms"], -0.5)

    def test_compare_binaries_bit_exact_mismatch_and_expected_exit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_bin = Path(tmp) / "base_dtvm"
            cand_bin = Path(tmp) / "cand_dtvm"
            base_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            cand_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            out_json = Path(tmp) / "mismatch.json"

            # Same numeric value but different formatting must fail bit-exact check.
            def fake_mismatch(cmd, cwd, stdin, timeout):
                out = "0x2a:i64\n" if str(base_bin) in cmd else "42\n"
                return {"ok": True, "exit": 0, "wall_ms": 10.0, "stdout": out, "stderr": "", "output": out}

            with patch.object(bisect, "run_once", side_effect=fake_mismatch), \
                    contextlib.redirect_stdout(io.StringIO()):
                rc = bisect.main(
                    [
                        "--compare-binaries",
                        str(base_bin),
                        str(cand_bin),
                        "--wasm",
                        str(tmp + "/x.wasm"),
                        "--function",
                        "run",
                        "--modes",
                        "singlepass",
                        "--warmup",
                        "0",
                        "--repeats",
                        "1",
                        "--cpu",
                        "-1",
                        "--out-json",
                        str(out_json),
                    ]
                )
            self.assertEqual(rc, 1)
            rep = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(rep["rows"][0]["status"], "mismatch")
            self.assertFalse(rep["rows"][0]["match"])

            # Verify expected_exit=1 and deterministic_output=False pass cleanly.
            case = {
                "id": "sam-like",
                "wasm_path": Path(tmp) / "sam.wasm",
                "kind": "wasi-main",
                "function": None,
                "args": [],
                "cwd": Path(tmp),
                "stdin": None,
                "dirs": [],
                "expected_exit": 1,
                "deterministic_output": False,
            }
            seq = {"i": 0}

            def fake_nondet(cmd, cwd, stdin, timeout):
                seq["i"] += 1
                out = f"run-{seq['i']}\n"
                return {"ok": False, "exit": 1, "wall_ms": 4.0, "stdout": out, "stderr": "", "output": out}

            with patch.object(bisect, "run_once", side_effect=fake_nondet):
                res = bisect.compare_binaries_abba(
                    base_bin, cand_bin, [case], ["singlepass"], [], 1, 1, 5.0, 100, 7, -1
                )
            self.assertEqual(res["rows"][0]["status"], "ok")


if __name__ == "__main__":
    unittest.main()
