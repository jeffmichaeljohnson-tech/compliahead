"""V1 Wave 7: Desktop signing/notarization hardening (`INT-W6-03`, `RR6-07`, `RR6-08`, `RR6-10`).
Conformity: NOT CLAIMED. Tests run on local scratch fixtures with mocked command runners."""

from __future__ import annotations

import io
import json
import os
import plistlib
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import category_b_desktop_notarize as notar  # noqa: E402
from scripts import execute_signing_plan as esp  # noqa: E402
from scripts import signing_plan_workspace as spw  # noqa: E402

inferred_anger_or_yelling: bool = False
CS = "/usr/bin/codesign"


class TestWave7SigningAndNotarizeHardening(unittest.TestCase):
    def setUp(self) -> None:
        self.ws = os.path.realpath(self.enterContext(tempfile.TemporaryDirectory(prefix="w7_sign_")))
        self.dist = Path(self.ws, "release-dist")
        self.dist.mkdir(mode=0o700)
        os.chmod(self.dist, 0o700)
        self.root = Path(self.dist, "build")
        self.root.mkdir(mode=0o700)
        os.chmod(self.root, 0o700)
        self.enterContext(mock.patch.object(esp, "ARTIFACT_PARENT", self.dist))

    def _run_esp(self, plan_doc: dict, mode: str = "--dry-run", reader=None, runner=None) -> tuple[int, dict]:
        plan_path = Path(self.ws, "plan.json")
        plan_path.write_text(json.dumps(plan_doc), encoding="utf-8")
        buf = io.StringIO()
        rc = esp.run(["--plan-json", str(plan_path), mode], tty_reader=reader, runner=runner, stream=buf)
        return rc, json.loads(buf.getvalue())

    def test_int_w6_03_and_rr6_07_executable_plan_round_trips_into_executor(self) -> None:
        app = self.root / "CompliAhead Studio.app"
        (app / "Contents/MacOS").mkdir(parents=True)
        (app / "Contents/MacOS/studio").write_bytes(b"\xcf\xfa\xed\xfe" + bytes(60))
        (app / "Contents/Info.plist").write_bytes(plistlib.dumps({"CFBundleExecutable": "studio"}))
        ent = self.root / "entitlements.plist"
        ent.write_text("<plist/>", encoding="utf-8")
        dmg = self.root / "CompliAhead.dmg"

        plan = notar.build_executable_signing_plan(
            self.root, app, "Developer ID Application: Example (ABCDE12345)", ent, "compliahead-notary", dmg_out=dmg
        )
        self.assertEqual(plan["artifact_root"], str(self.root))
        self.assertTrue(all(s["argv"][0].startswith("/usr/bin/") for s in plan["steps"]))

        rc, out = self._run_esp(plan)
        self.assertEqual((rc, out.get("ok"), out.get("steps_validated")), (0, True, len(plan["steps"])), out)

        with self.assertRaisesRegex(ValueError, "TARGET_OUTSIDE_ARTIFACT_ROOT"):
            notar.build_executable_signing_plan(self.root, Path(self.ws, "Outside.app"), "ID", ent, "prof")
        with self.assertRaisesRegex(ValueError, "INVALID_APP_OR_SIGNING_IDENTITY"):
            notar.build_executable_signing_plan(self.root, app, "-", ent, "prof")

        buf = io.StringIO()
        with mock.patch.object(sys, "stdout", buf):
            cli_rc = notar.main([
                "plan-exec", "--artifact-root", str(self.root), "--app", str(app),
                "--identity", "Developer ID Application: Example", "--entitlements", str(ent),
                "--notary-profile", "compliahead-notary",
            ])
        self.assertEqual(cli_rc, 0)
        cli_doc = json.loads(buf.getvalue())
        rc2, out2 = self._run_esp(cli_doc)
        self.assertEqual((rc2, out2.get("ok")), (0, True), out2)

    def test_rr6_08_requires_0700_root_and_rechecks_paths_before_each_step(self) -> None:
        app = self.root / "App.zip"
        app.write_bytes(b"zip")
        good_doc = {"artifact_root": str(self.root), "steps": [{"argv": [CS, "--verify", str(app)]}]}

        if os.name == "posix":
            os.chmod(self.root, 0o755)
            rc_wide, out_wide = self._run_esp(good_doc)
            self.assertEqual((rc_wide, out_wide.get("ok")), (2, False))
            self.assertIn("ARTIFACT_ROOT_NOT_OWNER_ONLY_0700", out_wide["error"])
            os.chmod(self.root, 0o700)

        target2 = self.root / "App2.zip"
        target2.write_bytes(b"zip2")
        evil = Path(self.ws, "evil.zip")
        evil.write_bytes(b"evil")
        two_step = {
            "artifact_root": str(self.root),
            "steps": [{"argv": [CS, "--verify", str(app)]}, {"argv": [CS, "--verify", str(target2)]}],
        }
        token = self._run_esp(two_step)[1]["confirmation_token"]

        calls: list[list[str]] = []

        def mutating_runner(argv, **_kw):
            calls.append(argv)
            if len(calls) == 1:
                target2.unlink()
                target2.symlink_to(evil)
            return SimpleNamespace(returncode=0)

        rc_toctou, out_toctou = self._run_esp(two_step, "--apply", lambda _: token, runner=mutating_runner)
        self.assertEqual((rc_toctou, out_toctou.get("ok"), len(calls)), (2, False, 1), out_toctou)
        self.assertIn("PRE_EXEC_CHECK_FAILED", out_toctou["error"])

    def test_rr6_10_python_argv_inputs_containment_and_case_variants(self) -> None:
        script = esp.REPO_ROOT / "scripts/execute_signing_plan.py"
        inside_file = self.root / "InsideFile.txt"
        inside_file.write_text("ok", encoding="utf-8")
        outside_file = Path(self.ws, "outside.txt")
        outside_file.write_text("no", encoding="utf-8")

        with mock.patch.object(esp, "ALLOWED_PY_SCRIPTS", frozenset({"scripts/execute_signing_plan.py"})):
            rc_help, _ = self._run_esp({"artifact_root": str(self.root), "steps": [{"argv": [esp.PYTHON_BIN, "-I", str(script), "--help"]}]})
            self.assertEqual(rc_help, 0)
            rc_in, _ = self._run_esp({"artifact_root": str(self.root), "steps": [{"argv": [esp.PYTHON_BIN, "-I", str(script), str(inside_file)]}]})
            self.assertEqual(rc_in, 0)
            for bad_arg in (str(outside_file), "../escape.txt", str(self.root / "insidefile.txt")):
                rc_bad, out_bad = self._run_esp({"artifact_root": str(self.root), "steps": [{"argv": [esp.PYTHON_BIN, "-I", str(script), bad_arg]}]})
                self.assertEqual((rc_bad, out_bad.get("ok")), (2, False), bad_arg)
                self.assertTrue("PYTHON_ARG_PATH_INVALID" in out_bad["error"] or "ARGV_PATH_IS_SYMLINK" in out_bad["error"], out_bad["error"])

        # inputs outside artifact_root or case-variant refused
        rc_inp_out, out_inp_out = self._run_esp({
            "artifact_root": str(self.root),
            "steps": [{"argv": [CS, "--verify", str(inside_file)], "inputs": [str(outside_file)]}],
        })
        self.assertEqual((rc_inp_out, out_inp_out.get("ok")), (2, False))
        self.assertIn("INPUT_OUTSIDE_ARTIFACT_ROOT", out_inp_out["error"])

        # case-variant artifact_root and argv path refused on case-insensitive APFS
        rc_case_root, out_case_root = self._run_esp({
            "artifact_root": str(self.dist / "BUILD"),
            "steps": [{"argv": [CS, "--verify", str(self.dist / "BUILD" / "InsideFile.txt")]}],
        })
        self.assertEqual((rc_case_root, out_case_root.get("ok")), (2, False))
        self.assertIn("CASE_VARIANT_REFUSED", out_case_root["error"])

        rc_case_arg, out_case_arg = self._run_esp({
            "artifact_root": str(self.root),
            "steps": [{"argv": [CS, "--verify", str(self.root / "insidefile.txt")]}],
        })
        self.assertEqual((rc_case_arg, out_case_arg.get("ok")), (2, False))
        self.assertIn("ARGV_PATH_IS_SYMLINK", out_case_arg["error"])

    def test_wave7_modified_files_respect_380_loc_cap(self) -> None:
        for rel in (
            "scripts/signing_plan_workspace.py",
            "scripts/execute_signing_plan.py",
            "scripts/category_b_desktop_notarize.py",
            "tests/test_v1_wave2_lane2_desktop_and_companions.py",
            "tests/test_v1_w6_lane4_autopilot_guard_and_signing_exec.py",
            "tests/test_v1_w7_signing_and_notarize_hardening.py",
        ):
            loc = len((ROOT / rel).read_text(encoding="utf-8").splitlines())
            self.assertLessEqual(loc, 380, f"{rel} has {loc} LOC (>380)")


if __name__ == "__main__":
    unittest.main()
