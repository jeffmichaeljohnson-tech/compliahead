"""V1 Wave 6 fix round RR6-07 / RR6-09: `scripts/execute_signing_plan.py` workspace rules (`scripts/signing_plan_workspace.py`).

RR6-07: `artifact_root` could be any link-free directory, such as HOME or `/Users`, so every path under it passed the
containment rule. Now it must realpath to a directory at or under the workspace's `release-dist/`, and the `--apply`
prompt shows the resolved root. RR6-09: HOME and TMPDIR came from the caller; now each `--apply` run makes its own
owner-only scratch directory under the fixed `/tmp`, points HOME and TMPDIR inside it, and removes it afterwards.
Conformity: NOT CLAIMED.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts import execute_signing_plan as esp  # noqa: E402

inferred_anger_or_yelling: bool = False

CS = "/usr/bin/codesign"


class _Workspace(unittest.TestCase):
    def setUp(self) -> None:
        self.ws = os.path.realpath(self.enterContext(tempfile.TemporaryDirectory(prefix="w6_rr607_ws_")))
        self.dist = os.path.join(self.ws, "release-dist")
        self.root = os.path.join(self.dist, "build")
        os.makedirs(self.root, mode=0o700); os.chmod(self.dist, 0o700); os.chmod(self.root, 0o700)
        self.enterContext(mock.patch.object(esp, "ARTIFACT_PARENT", Path(self.dist)))
        self.runner = mock.MagicMock(return_value=SimpleNamespace(returncode=0))

    def _call(self, root: Any, mode: str = "--dry-run", reader: Any = None) -> tuple[int, dict[str, Any]]:
        target = os.path.join(root, "App.zip") if isinstance(root, str) and root.startswith("/") else os.path.join(self.root, "App.zip")
        plan = Path(self.ws, "plan.json")
        plan.write_text(json.dumps({"artifact_root": root, "steps": [{"argv": [CS, "--verify", target]}]}), encoding="utf-8")
        buf = io.StringIO()
        rc = esp.run(["--plan-json", str(plan), mode], tty_reader=reader, runner=self.runner, stream=buf)
        return rc, json.loads(buf.getvalue())

    def _apply(self) -> tuple[int, dict[str, Any]]:
        token = self._call(self.root)[1]["confirmation_token"]
        return self._call(self.root, "--apply", lambda _: token)


class TestArtifactRootUnderReleaseDist(_Workspace):  # RR6-07
    def test_release_dist_and_its_subdirectories_pass(self) -> None:  # positive controls
        for root in (self.dist, self.root):
            rc, out = self._call(root)
            self.assertEqual((rc, out["ok"], out["mode"]), (0, True, "DRY_RUN"), root)

    def test_real_parent_is_the_executor_workspace_release_dist(self) -> None:
        spec = importlib.util.spec_from_file_location("_esp_unpatched", esp.__file__)  # a fresh copy, outside this test's patch
        assert spec is not None and spec.loader is not None
        fresh = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fresh)
        self.assertEqual(fresh.ARTIFACT_PARENT, Path(esp.__file__).resolve().parents[1] / "release-dist")

    def test_workspace_its_control_dirs_home_and_system_roots_are_refused(self) -> None:
        for name in (".nomos42_data", ".git", "governance", "release-dist-other"):
            os.mkdir(os.path.join(self.ws, name))
        outside = os.path.realpath(self.enterContext(tempfile.TemporaryDirectory(prefix="w6_rr607_out_")))
        refused = [self.ws, *(os.path.join(self.ws, n) for n in (".nomos42_data", ".git", "governance", "release-dist-other")), outside,
                   os.path.realpath(os.path.expanduser("~")), "/Users", "/private", "/System/Volumes/Data", "/"]
        for root in refused:
            rc, out = self._call(root)
            self.assertEqual((rc, out["ok"]), (2, False), root)
            self.assertIn("PLAN_ARTIFACT_ROOT_INVALID", out["error"], root)
        self.runner.assert_not_called()

    def test_symlinks_into_or_out_of_release_dist_are_refused(self) -> None:
        outside = os.path.realpath(self.enterContext(tempfile.TemporaryDirectory(prefix="w6_rr607_out_")))
        os.symlink(outside, os.path.join(self.dist, "escape"))
        rc, out = self._call(os.path.join(self.dist, "escape"))
        self.assertIn("NOT_NORMALISED_OR_HAS_SYMLINK_COMPONENT", out["error"])
        os.symlink(outside, os.path.join(self.ws, "dist_link"))
        with mock.patch.object(esp, "ARTIFACT_PARENT", Path(self.ws, "dist_link")):  # release-dist itself a symlink
            rc, out = self._call(outside)
        self.assertEqual(rc, 2)
        self.assertIn("RELEASE_DIST_HAS_SYMLINK_COMPONENT", out["error"])
        self.runner.assert_not_called()

    def test_system_and_home_roots_are_refused_even_without_containment(self) -> None:  # the defence-in-depth list
        for root in (os.path.realpath(os.path.expanduser("~")), "/Users", "/private", "/tmp", "/private/tmp", "/"):
            if os.path.isdir(root) and os.path.realpath(root) == root:
                with self.assertRaisesRegex(ValueError, "SYSTEM_OR_HOME_DIRECTORY"):
                    esp._ws.resolve_artifact_root(root, Path("/"))
        self.assertEqual(esp._ws.resolve_artifact_root(self.root, Path(self.dist)), self.root)  # positive control

    def test_apply_prompt_shows_the_resolved_root_before_the_token(self) -> None:
        seen: list[str] = []
        token = self._call(self.root)[1]["confirmation_token"]

        def reader(prompt: str) -> str:
            seen.append(prompt)
            return token

        rc, _ = self._call(self.root, "--apply", reader)
        self.assertEqual(rc, 0)
        self.assertIn(f"artifact_root {json.dumps(self.root)}", seen[0])
        self.assertLess(seen[0].index(json.dumps(self.root)), seen[0].index(token))


class TestStepEnvironmentNotFromCaller(_Workspace):  # RR6-09
    def test_home_and_tmpdir_sit_in_a_fresh_owner_only_scratch_that_is_removed(self) -> None:
        leak = os.path.realpath(self.enterContext(tempfile.TemporaryDirectory(prefix="w6_rr609_leak_")))
        seen: list[dict[str, Any]] = []

        def record(argv: list[str], **kw: Any) -> SimpleNamespace:
            env = kw["env"]
            seen.append({"env": env, "modes": [stat.S_IMODE(os.stat(env[k]).st_mode) for k in ("HOME", "TMPDIR")],
                         "scratch_mode": stat.S_IMODE(os.stat(os.path.dirname(env["HOME"])).st_mode)})
            return SimpleNamespace(returncode=0)

        self.runner.side_effect = record
        with mock.patch.dict(os.environ, {"HOME": leak + "/home", "TMPDIR": leak + "/tmp"}):
            for _ in range(2):
                self.assertEqual(self._apply()[0], 0)
        scratch_parent = os.path.realpath(esp._ws.SCRATCH_PARENT)
        scratches = []
        for item in seen:
            env = item["env"]
            self.assertEqual(set(env), {"PATH", "HOME", "TMPDIR"})
            scratch = os.path.dirname(env["HOME"])
            self.assertEqual((env["HOME"], env["TMPDIR"]), (os.path.join(scratch, "home"), os.path.join(scratch, "tmp")))
            self.assertTrue(os.path.basename(scratch).startswith("compliahead_sign_") and os.path.dirname(scratch) == scratch_parent)
            self.assertFalse(env["HOME"].startswith(leak) or env["TMPDIR"].startswith(leak))
            if sys.platform != "win32": self.assertEqual((item["modes"], item["scratch_mode"]), ([0o700, 0o700], 0o700))
            self.assertFalse(os.path.lexists(scratch))  # removed after the run
            scratches.append(scratch)
        self.assertEqual(len(set(scratches)), 2)  # a fresh directory per run

    def test_scratch_is_removed_when_a_step_fails_or_cannot_launch(self) -> None:
        made: list[str] = []
        real_make = esp._ws.make_scratch

        def tracking_make() -> str:
            made.append(real_make())
            return made[-1]

        with mock.patch.object(esp._ws, "make_scratch", tracking_make):
            for effect in (SimpleNamespace(returncode=5), FileNotFoundError(2, "absent")):
                self.runner.side_effect = [effect]
                rc, out = self._apply()
                self.assertEqual((rc, out["ok"]), (1, False))
        self.assertEqual(len(made), 2)
        self.assertFalse(any(os.path.lexists(m) for m in made))

    def test_no_scratch_directory_refuses_before_any_step(self) -> None:
        with mock.patch.object(esp._ws, "SCRATCH_PARENT", os.path.join(self.ws, "missing")):
            rc, out = self._apply()
        self.assertEqual((rc, out["error"], out["steps_executed"]), (2, "STEP_SCRATCH_DIRECTORY_UNAVAILABLE_REFUSED", 0))
        self.runner.assert_not_called()


if __name__ == "__main__":
    unittest.main()
