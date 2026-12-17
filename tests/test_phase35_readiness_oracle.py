#!/opt/homebrew/bin/python3 -I
"""
Behavioral Verification Suite for Phase 3.5 — Deterministic Readiness Oracle (`F74`):
1. `verify_genesis_completeness` (`readiness/verify_genesis.py`) across `governance/REQUIREMENTS_LOCK.json`
2. `ast_anti_stub_violations` (`readiness/verifier.py`) rejecting `NotImplementedError`, stub markers, and hollow functions
3. `ReadinessOracle.verify_all(run_tests=False)` verifying 100% file, non-symlink, AST, and symbol resolution across all 30 atomic requirements
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from readiness.verifier import ReadinessOracle, ast_anti_stub_violations
from readiness.verify_genesis import verify_genesis_completeness


class TestPhase35ReadinessOracle(unittest.TestCase):
    def test_01_genesis_completeness_verifier_locks_full_v23_plan(self) -> None:
        rep = verify_genesis_completeness(ROOT)
        self.assertTrue(rep["genesis_complete"], f"Genesis incomplete: {rep['errors']}")
        self.assertEqual(rep["surfaces_count"], 22)
        self.assertEqual(rep["paradoxes_count"], 10)
        self.assertEqual(rep["weight_classes_count"], 24)
        self.assertGreaterEqual(rep["dual_mode_adapters_count"], 10)
        self.assertEqual(rep["falsification_vectors_count"], 75)
        self.assertEqual(rep["audit_findings_count"], 24)
        self.assertGreaterEqual(rep["atomic_requirements_count"], 30)

    def test_02_ast_anti_stub_detector_catches_stubs_and_hollow_functions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_py = Path(tmp) / "stubbed.py"
            bad_py.write_text(
                "import builtins\n"
                "def unbuilt():\n    raise NotImplementedError('later')\n\n"
                "def unbuilt_bare():\n    raise NotImplemented\n\n"
                "def unbuilt_attr():\n    raise builtins.NotImplementedError('attr')\n\n"
                "def hollow():\n    '''doc only'''\n    pass\n\n"
                "def multi_pass():\n    pass\n    pass\n\n"
                "class HollowService:\n    '''stub class'''\n    ...\n",
                encoding="utf-8",
            )
            violations = ast_anti_stub_violations(bad_py)
            joined = " ".join(violations)
            self.assertEqual(joined.count("RAISES_NOT_IMPLEMENTED_ERROR"), 3)
            self.assertIn("HOLLOW_PASS_FUNCTION:hollow", joined)
            self.assertIn("HOLLOW_PASS_FUNCTION:multi_pass", joined)
            self.assertIn("HOLLOW_CLASS:HollowService", joined)

    def test_04_genesis_verifier_detects_missing_locked_files_on_disk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "governance").mkdir(parents=True)
            (ws / "governance" / "REQUIREMENTS_LOCK.json").write_bytes(
                (ROOT / "governance" / "REQUIREMENTS_LOCK.json").read_bytes()
            )
            rep_strict = verify_genesis_completeness(ws, check_files_exist=True)
            self.assertFalse(rep_strict["genesis_complete"])
            self.assertTrue(any(e.startswith("MISSING_LOCKED_FILE:") for e in rep_strict["errors"]))

    def test_03_readiness_oracle_verifies_all_30_requirements_structural_and_symbols(self) -> None:
        # Use run_tests=False inside unittest to avoid recursive self-invocation while verifying 100% of files, ASTs & symbols
        rep = ReadinessOracle(ROOT).verify_all(run_tests=False)
        self.assertTrue(rep["all_verified"], f"Incomplete requirements: {[r for r in rep['requirements_status'] if r['issues']]}")
        self.assertEqual(rep["completion_percent"], 100.0)
        self.assertEqual(rep["verified_count"], rep["total_count"])


if __name__ == "__main__":
    unittest.main()
