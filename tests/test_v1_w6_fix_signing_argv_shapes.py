"""V1 Wave 6 fix batch: `scripts/execute_signing_plan.py` argv shapes (INT-W6-01) and the RR6-01..04 re-review fixes.

INT-W6-01: `/usr/bin/xcrun` was allowlisted by program path alone, so `xcrun sh -c ...` passed `--dry-run`.
RR6-01: path arguments could name any file (`~/.zshrc`, `/etc/hosts`, `~/.ssh/...`); now they must sit inside `artifact_root`.
RR6-02: a symlinked parent or a relative path to a link passed. RR6-03: steps inherited DEVELOPER_DIR / DYLD_* / PYTHON*.
RR6-04: TAB, ESC and bidi controls passed although the docstring said "control-free". Conformity: NOT CLAIMED.
The RR6-04 test characters are built with chr() so this source file holds no raw control or bidi character.
"""

from __future__ import annotations

import io
import json
import os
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

CS, XC, PS = "/usr/bin/codesign", "/usr/bin/xcrun", "/usr/bin/productsign"
# TAB, ESC, DEL, two C1 controls, LRE, RLO, LRI, PDI, zero-width space, line separator
REFUSED_CODEPOINTS = (0x09, 0x1B, 0x7F, 0x85, 0x9B, 0x202A, 0x202E, 0x2066, 0x2069, 0x200B, 0x2028)


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = os.path.realpath(self._tmp.name)  # macOS temp dirs sit under the /var -> /private/var link
        self.root = os.path.join(self.base, "release-dist", "build")  # RR6-07: roots sit under the workspace's release-dist
        os.makedirs(self.root, mode=0o700); os.chmod(self.root, 0o700)
        self.enterContext(mock.patch.object(esp, "ARTIFACT_PARENT", Path(self.base, "release-dist")))
        self.app = os.path.join(self.root, "CompliAhead.app")
        self.runner = mock.MagicMock(return_value=SimpleNamespace(returncode=0))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _call(self, steps: list[list[str]], mode: str = "--dry-run", reader: Any = None, root: Any = None) -> tuple[int, dict[str, Any]]:
        plan = Path(self.base, "plan.json")
        plan.write_text(json.dumps({"artifact_root": self.root if root is None else root, "steps": [{"argv": a} for a in steps]}), encoding="utf-8")
        buf = io.StringIO()
        rc = esp.run(["--plan-json", str(plan), mode], tty_reader=reader, runner=self.runner, stream=buf)
        return rc, json.loads(buf.getvalue())

    def _refused(self, argv: list[str], needle: str, root: Any = None) -> None:
        rc, out = self._call([argv], root=root)
        self.assertEqual((rc, out.get("ok")), (2, False), argv)
        self.assertIn(needle, out["error"], argv)

    def _allowed_shapes(self) -> list[list[str]]:
        r = self.root
        return [
            [CS, "--force", "--timestamp", "--options", "runtime", "--sign", "Developer ID Application: X", os.path.join(self.app, "Contents", "MacOS", "helper")],
            [CS, "--force", "--timestamp", "--options", "runtime", "--sign", "Developer ID Application: X", "--entitlements", os.path.join(r, "app.plist"), self.app],
            [CS, "--force", "--sign", "Developer ID Application", "--timestamp", os.path.join(r, "CompliAhead.dmg")],
            [CS, "--verify", "--deep", "--strict", "--verbose=2", self.app],
            [CS, "--verify", self.app],
            [XC, "notarytool", "submit", self.app + ".zip", "--keychain-profile", "compliahead-notary", "--wait"],
            [XC, "notarytool", "submit", os.path.join(r, "CompliAhead.dmg"), "--keychain-profile", "compliahead-notary"],
            [XC, "stapler", "staple", self.app],
            [XC, "stapler", "validate", os.path.join(r, "CompliAhead.dmg")],
            [PS, "--sign", "Developer ID Installer: X", "--timestamp", os.path.join(r, "in.pkg"), os.path.join(r, "out.pkg")],
        ]


class TestSigningArgvShapes(_Base):
    def test_each_allowed_shape_passes_dry_run(self) -> None:  # positive control per shape
        for argv in self._allowed_shapes():
            rc, out = self._call([argv])
            self.assertEqual((rc, out.get("ok"), out.get("steps_validated")), (0, True, 1), argv)
        self.runner.assert_not_called()

    def test_xcrun_other_tools_and_options_are_refused(self) -> None:
        a = self.app
        cases = (
            [XC, "sh", "-c", "id -u"], [XC, "python3", "-c", "print(42)"], [XC, "--find", "sh"], [XC, "--run", "sh"],
            [XC, "-r", "sh"], [XC, "--sdk", "macosx", "notarytool", "submit", a, "--keychain-profile", "p"],
            [XC, "notarytool", "history"], [XC, "notarytool", "submit", a], [XC, "stapler", "staple"],
            [XC, "stapler", "staple", a, a], [XC, "--version"], [XC],
            [XC, "notarytool", "submit", a, "--key", os.path.join(self.root, "AuthKey.p8"), "--keychain-profile", "p"],
        )
        for argv in cases:
            for mode in ("--dry-run", "--apply"):
                rc, out = self._call([argv], mode, lambda _: "x")
                self.assertEqual((rc, out.get("ok")), (2, False), argv)
                self.assertIn("ARGV_SHAPE_NOT_ALLOWED", out["error"], argv)
        self.runner.assert_not_called()

    def test_codesign_and_productsign_unknown_or_misused_flags_are_refused(self) -> None:
        a, r = self.app, self.root
        cases = (
            [CS, "--remove-signature", a], [CS, "--force", "--timestamp", "--sign", "X", "--deep", a],
            [CS, "--force", "--timestamp", "--sign", "-", a], [CS, "--timestamp", "--options", "library", "--sign", "X", a],
            [CS, "--force", "--sign", "X", a], [CS, "--verify", "--verify", a], [CS, "--verify", a, a],
            [CS, "--sign", "X", "--timestamp", "--", a], [CS, "--force", "--timestamp", "--sign"], [CS, a],
            [PS, "--sign", "X", os.path.join(r, "in.pkg")], [PS, "--keychain", "k", "--sign", "X", os.path.join(r, "in.pkg"), os.path.join(r, "out.pkg")],
        )
        for argv in cases:
            self._refused(argv, "ARGV_SHAPE_NOT_ALLOWED")
        self._refused(["/usr/bin/spctl", "--assess", a], "BINARY_NOT_ALLOWLISTED")  # unknown tools stay refused by path

    def test_one_bad_step_refuses_the_whole_plan(self) -> None:
        good = self._allowed_shapes()[4]
        rc, out = self._call([good, [XC, "sh", "-c", "true"], good], "--apply", lambda _: "x")
        self.assertEqual((rc, out["steps_executed"]), (2, 0))
        self.assertIn("STEP_1_ARGV_SHAPE_NOT_ALLOWED", out["error"])
        self.runner.assert_not_called()

    def test_apply_prompt_shows_every_full_argv_before_the_token(self) -> None:
        steps = self._allowed_shapes()[3:6]
        token = self._call(steps)[1]["confirmation_token"]
        prompts: list[str] = []

        def reader(prompt: str) -> str:
            prompts.append(prompt)
            return token

        rc, out = self._call(steps, "--apply", reader)
        self.assertEqual((rc, out["steps_executed"], len(prompts)), (0, 3, 1))
        for i, argv in enumerate(steps):
            self.assertIn(f"[{i}] {json.dumps(argv)}", prompts[0])
        self.assertLess(max(prompts[0].index(json.dumps(a)) for a in steps), prompts[0].index(token))
        self.assertEqual(self.runner.call_count, 3)


class TestPathsStayInsideArtifactRoot(_Base):  # RR6-01
    def test_paths_outside_relative_or_dotdot_are_refused(self) -> None:
        b, r, a = self.base, self.root, self.app  # link-free stand-ins for ~/.zshrc, /etc/hosts, ~/.ssh/id_ed25519 (outside the root)
        outside = (
            [CS, "--force", "--timestamp", "--sign", "X", os.path.join(b, "home", ".zshrc")],
            [CS, "--force", "--timestamp", "--sign", "X", "--entitlements", os.path.join(b, "etc", "hosts"), a],
            [PS, "--sign", "X", os.path.join(r, "in.pkg"), os.path.join(b, "home", ".zprofile")],
            [XC, "notarytool", "submit", os.path.join(b, "home", ".ssh", "id_ed25519"), "--keychain-profile", "p"],
            [XC, "stapler", "staple", os.path.join(b, "elsewhere.app")], [CS, "--verify", r], [CS, "--verify", r + "_sibling" + os.sep + "App.app"],
        )
        for argv in outside:
            self._refused(argv, "ARGV_PATH_OUTSIDE_ARTIFACT_ROOT")
        for argv in ([XC, "stapler", "staple", "../../x.app"], [XC, "stapler", "staple", "build/CompliAhead.app"],
                     [CS, "--force", "--timestamp", "--sign", "X", "../../../../Users/x/bin/tool"],
                     [CS, "--force", "--timestamp", "--sign", "X", "--entitlements", "app.plist", a]):
            self._refused(argv, "ARGV_PATH_NOT_ABSOLUTE_NORMALISED")
        for path in (r + "/../build/CompliAhead.app", r + "/./CompliAhead.app", r + "//CompliAhead.app"):
            self._refused([XC, "stapler", "staple", path], "ARGV_PATH_")

    def test_keychain_profile_is_a_bare_name_not_a_path(self) -> None:
        for name in (os.path.join(self.root, "creds"), "a/b", "..", ".hidden", "x" * 65):
            self._refused([XC, "notarytool", "submit", self.app + ".zip", "--keychain-profile", name], "ARGV_SHAPE_NOT_ALLOWED")

    def test_artifact_root_must_be_a_real_absolute_directory(self) -> None:
        good = self._allowed_shapes()[4]
        link = os.path.join(self.base, "root_link")
        os.symlink(self.root, link)
        for root in (None, "", "/", "build", self.root + "/", self.root + "/missing", link, 7):
            plan = Path(self.base, "plan.json")
            doc = {"steps": [{"argv": good}]} if root is None else {"artifact_root": root, "steps": [{"argv": good}]}
            plan.write_text(json.dumps(doc), encoding="utf-8")
            buf = io.StringIO()
            self.assertEqual(esp.run(["--plan-json", str(plan)], runner=self.runner, stream=buf), 2, root)
            self.assertIn("PLAN_ARTIFACT_ROOT_INVALID", json.loads(buf.getvalue())["error"], root)


class TestNoSymlinkAlongAnyPath(_Base):  # RR6-02
    def test_symlinked_parent_final_or_root_component_is_refused(self) -> None:
        real_dir = os.path.join(self.root, "real")
        os.mkdir(real_dir)
        Path(real_dir, "App.zip").write_bytes(b"x")
        os.symlink(real_dir, os.path.join(self.root, "linkdir"))
        os.symlink(os.path.join(real_dir, "App.zip"), os.path.join(self.root, "link.zip"))
        for path in (os.path.join(self.root, "linkdir", "App.zip"), os.path.join(self.root, "linkdir", "new.pkg"), os.path.join(self.root, "link.zip")):
            self._refused([XC, "stapler", "staple", path], "ARGV_PATH_IS_SYMLINK")
        self.assertEqual(self._call([[XC, "stapler", "staple", os.path.join(real_dir, "App.zip")]])[0], 0)  # positive control
        plan = Path(self.base, "p2.json")  # an input reached through a symlinked parent directory
        plan.write_text(json.dumps({"artifact_root": self.root, "steps": [{"argv": [CS, "--verify", self.app], "inputs": [os.path.join(self.root, "linkdir", "App.zip")]}]}))
        buf = io.StringIO()
        esp.run(["--plan-json", str(plan)], runner=self.runner, stream=buf)
        self.assertIn("INPUT_PATH_HAS_SYMLINK_COMPONENT", json.loads(buf.getvalue())["error"])


class TestMinimalEnvironment(_Base):  # RR6-03
    def test_steps_run_with_only_path_home_and_tmpdir(self) -> None:
        steps = [self._allowed_shapes()[4]]
        token = self._call(steps)[1]["confirmation_token"]
        leaked = {"DEVELOPER_DIR": "/nonexistent", "TOOLCHAINS": "x", "CODESIGN_ALLOCATE": "/tmp/a", "DYLD_INSERT_LIBRARIES": "/tmp/l.dylib",
                  "PYTHONPATH": "/tmp", "SECRET_TOKEN": "s"}
        with mock.patch.dict(os.environ, leaked):
            rc, out = self._call(steps, "--apply", lambda _: token)
        self.assertEqual((rc, out["steps_executed"]), (0, 1))
        env = self.runner.call_args.kwargs.get("env")
        self.assertIsInstance(env, dict)
        self.assertEqual(set(env), {"PATH", "HOME", "TMPDIR"})
        self.assertEqual(env["PATH"], "/usr/bin:/bin")
        self.assertTrue(os.path.isabs(env["HOME"]) and os.path.isabs(env["TMPDIR"]))  # values: tests/test_v1_w6_fix_signing_workspace.py


class TestControlAndFormatCharacters(_Base):  # RR6-04
    def test_control_and_bidi_characters_are_refused_in_any_argument(self) -> None:
        for cp in REFUSED_CODEPOINTS:
            ch = chr(cp)
            self._refused([CS, "--force", "--timestamp", "--sign", f"Developer{ch}ID", self.app], "ARGV_CONTROL_OR_FORMAT_CHARACTER")
            self._refused([XC, "stapler", "staple", self.root + f"/A{ch}.app"], "ARGV_CONTROL_OR_FORMAT_CHARACTER")
        accented = "Developer ID Application: Zo" + chr(0xEB) + " " + chr(0x141) + " (AB12)"
        self.assertEqual(self._call([[CS, "--force", "--timestamp", "--sign", accented, self.app]])[0], 0)  # positive control


if __name__ == "__main__":
    unittest.main()
