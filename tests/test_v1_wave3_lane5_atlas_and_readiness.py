"""V1 Wave 3 Lane 5: Atlas Wave-3 GA refresh, dedicated `index.html` Hub (no longer an Atlas copy), 55/55 readiness lock, 12/12 oracles.

Epistemic gate: the Atlas calls Wave-3 "in this tree" only while all five `tests/test_v1_wave3_lane*.py` suites are on disk (asserted
below). `ORACLE_12` validates each sibling Wave-3 artifact only when it is on disk; the negative cases prove a present-but-wrong one
fails closed. Next-Wave lanes 1-4 are not in this tree, so their copy must keep saying "not yet verified".
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from readiness.verifier import ReadinessOracle  # noqa: E402
from readiness.verify_genesis import verify_genesis_completeness  # noqa: E402
from standards.acceptance_oracles import v1_oracles  # noqa: E402
from standards.acceptance_oracles.oracle_runner import run_all_acceptance_oracles  # noqa: E402

inferred_anger_or_yelling: bool = False

ATLAS = ROOT / "apps/architecture_atlas"
ATLAS_HTML = ATLAS / "CompliAhead_Architecture_and_Roadmap_Atlas.html"
INDEX_HTML = ATLAS / "index.html"
HUB_CSS = ATLAS / "atlas_hub.css"
ATLAS_JS = ATLAS / "architecture_atlas.js"
LOCK = ROOT / "governance/REQUIREMENTS_LOCK.json"
NODE = shutil.which("node") or ("/opt/homebrew/bin/node" if Path("/opt/homebrew/bin/node").exists() else None)
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; "
       "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
WAVE3_NEEDLES = (
    "mcp/compliahead_mcp_server.py", "compliahead_*", "-only PyPI console script", "diff_sha256", "id-kp-documentSigning",
    "PassKit", "TTY/pipe portability", "apply_win32_protected_locks.py", "./compliahead updater-manifest --build", "SLSA provenance isolation",
    "Homebrew Cask &amp; Winget v1.6.0", "PrivacyInfo.xcprivacy", "RGB-1024", "ITMS-91053", "ITMS-90717", "network_security_config.xml",
    "aapt2", "OPC Marketplace", "icon32.png", "ray lint",
)
WAVE3_SUITES = ("lane1_ceremony_pki_and_win32", "lane2_release_updater_and_pkg", "lane3_mobile_watch_store_assets",
                "lane4_extensions_and_preflight", "lane5_atlas_and_readiness")


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _regular_single_link(path: Path) -> bool:
    return path.is_file() and not path.is_symlink() and os.lstat(path).st_nlink == 1


class TestAtlasWave3Refresh(unittest.TestCase):
    def test_index_is_a_dedicated_hub_not_a_copy_of_the_atlas(self) -> None:
        for path in (ATLAS_HTML, INDEX_HTML, ATLAS_JS, HUB_CSS):
            with self.subTest(path=path.name):
                self.assertTrue(_regular_single_link(path))
        self.assertNotEqual(_sha256(INDEX_HTML), _sha256(ATLAS_HTML))
        hub = INDEX_HTML.read_text(encoding="utf-8")
        self.assertIn('<link rel="stylesheet" href="atlas_hub.css">', hub)
        self.assertIn('href="CompliAhead_Architecture_and_Roadmap_Atlas.html"', hub)
        self.assertNotIn("<script", hub.lower())

    def test_strict_csp_and_conformity_banner(self) -> None:
        html = ATLAS_HTML.read_text(encoding="utf-8")
        self.assertEqual(html.count('http-equiv="Content-Security-Policy"'), 1)
        self.assertIn(f'content="{CSP}"', html)
        self.assertIn("Conformity: NOT CLAIMED", html)
        self.assertIn('<script src="architecture_atlas.js"></script>', html)
        self.assertNotIn("<style", html.lower())
        self.assertNotIn("http" + "://www.w3.org", html)

    def test_wave3_ga_copy_in_html_and_js(self) -> None:
        html, js = ATLAS_HTML.read_text(encoding="utf-8"), ATLAS_JS.read_text(encoding="utf-8")
        self.assertIn("WAVE 3 GA Refresh", html)
        self.assertIn("WAVE 3 GA (in this tree, checked by tests/test_v1_wave3_lane*.py and ORACLE_12)", js)
        self.assertIn("WAVE 3 IN-REPO PREFLIGHT (in this tree)", js)
        self.assertIn("&lt;Asset&gt;", html)
        self.assertIn("<Asset>", js)
        self.assertEqual([f"lane{i}" for i in range(1, 6)], [p.name.split("_")[3] for p in sorted((ROOT / "tests").glob("test_v1_wave3_lane*.py"))])
        for text in (html, js):  # Wave-3 is in this tree (suites above); Next-Wave lanes 1-4 are not, so their copy stays unverified
            self.assertIn("not yet verified in this tree", text)
            self.assertIn("tests/test_v1_nw_lane1..4_*.py", text)
            self.assertNotIn("verified in the merged tree", text)
            self.assertNotIn("Wave-3 GA (lands at merge", text)
            self.assertNotIn("WAVE 3 GA (lands at merge", text)
        for needle in WAVE3_NEEDLES:
            with self.subTest(needle=needle):
                self.assertTrue(needle in html, "html")
                self.assertTrue(needle.replace("&amp;", "&") in js, "js")

    def test_js_has_no_dynamic_evaluation_or_markup_sinks(self) -> None:
        js = ATLAS_JS.read_text(encoding="utf-8")
        for banned in ("inner" + "HTML", "outer" + "HTML", ".ex" + "ec(", "ev" + "al(", "new " + "Function", "document.write", "fetch(", "http" + "://"):
            with self.subTest(banned=banned):
                self.assertNotIn(banned, js)

    def test_node_check_passes(self) -> None:
        self.assertIsNotNone(NODE, "node is required: a skipped syntax check would be a vacuous pass")
        proc = subprocess.run([NODE, "--check", str(ATLAS_JS)], capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)


class TestReadinessLockAndOracles(unittest.TestCase):
    def test_lock_holds_55_requirements_and_req55_documents_wave3(self) -> None:
        reqs = {r["req_id"]: r for r in json.loads(LOCK.read_text(encoding="utf-8"))["requirements"]}
        self.assertEqual(sorted(reqs), [f"REQ-{i:02d}" for i in range(1, 56)])
        self.assertIn("Wave-2 + Wave-3 GA Readiness Lock", reqs["REQ-55"]["description"])
        for rel in ("apps/architecture_atlas/index.html", "apps/architecture_atlas/atlas_hub.css", "tests/test_v1_nw_lane5_atlas_hub_cleanroom_and_oracles.py"):
            self.assertIn(rel, reqs["REQ-55"]["required_files"])
        for req in reqs.values():
            for rel in req["required_files"]:
                with self.subTest(req=req["req_id"], rel=rel):
                    self.assertTrue(_regular_single_link(ROOT / rel), rel)

    def test_genesis_and_readiness_report_55_of_55(self) -> None:
        genesis = verify_genesis_completeness(ROOT)
        self.assertIs(genesis["genesis_complete"], True, genesis["errors"])
        rep = ReadinessOracle(ROOT).verify_all(run_tests=False)
        self.assertEqual((rep["total_count"], rep["verified_count"]), (55, 55), [r for r in rep["requirements_status"] if r["issues"]])
        self.assertTrue(rep["all_verified"], rep["directory_sweep"])

    def test_twelve_of_twelve_oracles_on_root_with_zero_residue(self) -> None:
        def snapshot() -> dict[str, tuple[int, int]]:
            return {fp.relative_to(ROOT).as_posix(): (st.st_size, st.st_mtime_ns) for fp in ROOT.rglob("*")
                    if "__pycache__" not in fp.parts and (st := os.lstat(fp))}

        before = snapshot()
        ora = run_all_acceptance_oracles(ROOT)
        self.assertTrue(ora["all_passed"], [r for r in ora["results"] if not r["passed"]])
        self.assertEqual((ora["oracles_executed"], ora["positive_assertions"], ora["negative_falsifications"]), (12, 12, 12))
        after = snapshot()
        self.assertEqual(sorted(set(before) ^ set(after)), [])
        self.assertEqual([k for k in before if before[k] != after[k]], [])

    @staticmethod
    def _lane4_allowlist_run(extra_test: str) -> unittest.TestResult:
        """Run lane 4's own allowlist test against the real lock with one extra test path bound to REQ-51."""
        from tests import test_v1_wave2_lane4_readiness_and_oracles as lane4  # noqa: PLC0415
        reqs = lane4._lock_reqs()
        reqs["REQ-51"] = {**reqs["REQ-51"], "required_files": [*reqs["REQ-51"]["required_files"], extra_test]}
        result = unittest.TestResult()
        with mock.patch.object(lane4, "_lock_reqs", lambda: reqs):
            lane4.TestRequirementsLockV1Wave2("test_new_entries_reference_only_seq45_or_lane4_paths").run(result)
        return result

    def test_lane4_allowlist_admits_exactly_the_five_wave3_suites(self) -> None:
        for suite in WAVE3_SUITES:
            with self.subTest(suite=suite):
                self.assertTrue(self._lane4_allowlist_run(f"tests/test_v1_wave3_{suite}.py").wasSuccessful())
        unlisted = self._lane4_allowlist_run("tests/test_v1_wave3_lane9_unlisted.py")
        self.assertEqual((len(unlisted.failures), len(unlisted.errors)), (1, 0))  # control: the allowlist still refuses


class TestWave3ArtifactGateFailsClosed(unittest.TestCase):
    """`_wave3_artifacts_ok` over a minimal tempdir root: control passes, then each single defect fails closed."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ws = Path(tmp.name)
        (self.ws / "apps/architecture_atlas").mkdir(parents=True)
        (self.ws / "tests").mkdir()
        for src in (ATLAS_HTML, INDEX_HTML, HUB_CSS):
            shutil.copyfile(src, self.ws / "apps/architecture_atlas" / src.name)

    def _write(self, rel: str, raw: bytes) -> Path:
        fp = self.ws / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_bytes(raw)
        return fp

    def test_control_then_index_reverted_to_an_atlas_copy_fails(self) -> None:
        self.assertTrue(v1_oracles._wave3_artifacts_ok(self.ws))
        shutil.copyfile(ATLAS_HTML, self.ws / "apps/architecture_atlas/index.html")
        self.assertFalse(v1_oracles._wave3_artifacts_ok(self.ws))

    def test_valid_sibling_artifacts_pass(self) -> None:
        self._write("mcp/compliahead_mcp_server.py", b'TOOLS = ("compliahead_scan",)\n')
        self._write("patches/apply_win32_protected_locks.py", b'PLATFORM = "win32"\n')
        self._write("apps/verification/ios_companion/PrivacyInfo.xcprivacy",
                    b'<?xml version="1.0"?><plist version="1.0"><dict><key>NSPrivacyTracking</key><false/></dict></plist>')
        icon16 = (ROOT / "platforms/browser_extension/icons/icon16.png").read_bytes()
        self._write("platforms/browser_extension/icons/icon32.png", icon16[:16] + (32).to_bytes(4, "big") * 2 + icon16[24:])
        self._write("tests/test_v1_wave3_lane1_ceremony_pki_and_win32.py", b"import unittest\n")
        self.assertTrue(v1_oracles._wave3_artifacts_ok(self.ws))

    def test_each_present_but_wrong_sibling_fails_closed(self) -> None:
        icon16 = (ROOT / "platforms/browser_extension/icons/icon16.png").read_bytes()
        cases = (
            ("mcp/compliahead_mcp_server.py", b'TOOLS = ("nomos_scan",)\n'),
            ("scripts/apply_win32_protected_locks.py", b"PLATFORM = 'posix'\n"),
            ("apps/verification/watchos/PrivacyInfo.xcprivacy", b"<plist><dict><key>Other</key><true/></dict></plist>"),
            ("platforms/browser_extension/icons/icon32.png", icon16),
            ("tests/test_v1_wave3_lane2_release_updater_and_pkg.py", b""),
        )
        for rel, raw in cases:
            with self.subTest(rel=rel):
                fp = self._write(rel, raw)
                self.assertFalse(v1_oracles._wave3_artifacts_ok(self.ws))
                fp.unlink()
                self.assertTrue(v1_oracles._wave3_artifacts_ok(self.ws))

    def test_non_utf8_directory_and_dangling_link_siblings_fail_closed_without_raising(self) -> None:
        fp = self._write("mcp/compliahead_mcp_server.py", b"\xff\xfe\x00")
        self.assertFalse(v1_oracles._wave3_artifacts_ok(self.ws))
        fp.unlink()
        (self.ws / "patches/apply_win32_protected_locks.py").mkdir(parents=True)
        self.assertFalse(v1_oracles._wave3_artifacts_ok(self.ws))
        (self.ws / "patches/apply_win32_protected_locks.py").rmdir()
        os.symlink(self.ws / "missing.xcprivacy", self._dir("apps/verification/watchos") / "PrivacyInfo.xcprivacy")
        self.assertFalse(v1_oracles._wave3_artifacts_ok(self.ws))

    def _dir(self, rel: str) -> Path:
        (self.ws / rel).mkdir(parents=True, exist_ok=True)
        return self.ws / rel

    def test_symlinked_or_hardlinked_sibling_fails_closed(self) -> None:
        target = self._write("outside/server.py", b'TOOLS = ("compliahead_scan",)\n')
        link = self.ws / "mcp/compliahead_mcp_server.py"
        link.parent.mkdir(parents=True)
        os.symlink(target, link)
        self.assertFalse(v1_oracles._wave3_artifacts_ok(self.ws))
        link.unlink()
        os.link(target, link)
        self.assertFalse(v1_oracles._wave3_artifacts_ok(self.ws))


if __name__ == "__main__":
    unittest.main()
