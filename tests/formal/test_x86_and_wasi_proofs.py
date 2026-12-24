# Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for tests/formal/verify_x86_and_wasi_proofs.py."""

import json
from pathlib import Path
import subprocess
import sys
import unittest

FORMAL_DIR = Path(__file__).resolve().parent
if str(FORMAL_DIR) not in sys.path:
    sys.path.insert(0, str(FORMAL_DIR))

import verify_x86_and_wasi_proofs as vp  # noqa: E402


class X86AndWasiProofTests(unittest.TestCase):
    def test_all_proofs_pass_and_stay_fast(self):
        results = vp.run_all_proofs()
        self.assertEqual(len(results), 5)
        for r in results:
            self.assertTrue(r.passed, msg=f"Proof failed: {r.name}")
            self.assertGreater(r.cases_checked, 0)
            self.assertIn("exact-bv-model", r.backend)

    def test_disp32_edge_boundaries(self):
        self.assertEqual(vp.try_fold_const_index_into_disp(True, 3, 4, 48), (1, 60))
        self.assertIsNone(vp.try_fold_const_index_into_disp(True, 1, 4, vp.INT32_MAX))
        self.assertEqual(
            vp.try_fold_const_index_into_disp(False, -1, 4, vp.INT32_MIN + 4),
            (1, vp.INT32_MIN),
        )
        self.assertIsNone(vp.try_fold_const_index_into_disp(False, -1, 4, vp.INT32_MIN))

    def test_softmem_static_min_size_boundaries(self):
        self.assertTrue(vp._can_elim_static_softmem(1, 1, 1, False, 65532, 4))
        self.assertFalse(vp._can_elim_static_softmem(1, 1, 1, False, 65533, 4))
        self.assertFalse(vp._can_elim_static_softmem(0, 1, 1, False, 0, 1))
        self.assertFalse(vp._can_elim_static_softmem(1, 1, 1, True, 0, 1))

    def test_memory_4gib_and_dwasm_cap(self):
        self.assertEqual(vp._instantiate_memory(65536, 65536, 0), (False, "MmapFailed", None))
        ok, _, st = vp._instantiate_memory(1, 512, vp.DWASM_MAX_MEMORY_PAGES)
        self.assertTrue(ok)
        self.assertEqual(st.max_pages, 256)
        ret, st2 = vp._grow_memory(st, 255, oom=True)
        self.assertEqual(ret, -1)
        self.assertEqual(st2, st)

    def test_flag_overflow_and_wasi_saturation(self):
        zf, sf, of, cf = vp._cmp_flags(0x80, 1, 8)
        self.assertEqual((zf, sf, of, cf), (0, 0, 1, 0))
        self.assertTrue(vp._eval_cc("L", (zf, sf, of, cf)))
        self.assertEqual(vp._convert_timespec_sat(vp.UINT64_MAX // vp.NS_PER_SEC, 0), vp.UINT64_MAX)
        self.assertEqual(vp._poll_timeout_ms((vp.INT32_MAX + 1) * vp.NS_PER_MS), -1)
        self.assertEqual(vp._poll_timeout_ms(5 * vp.NS_PER_MS + 999_999), 5)

    def test_cli_json_output(self):
        proc = subprocess.run(
            [sys.executable, str(FORMAL_DIR / "verify_x86_and_wasi_proofs.py"), "--json"],
            check=True,
            capture_output=True,
            text=True,
        )
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["passed"])
        self.assertEqual(len(payload["proofs"]), 5)
        self.assertLess(payload["elapsed_ms"], 5000.0)


if __name__ == "__main__":
    unittest.main()
