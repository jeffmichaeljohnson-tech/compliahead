"""Regression checks for explicit CLI scope, session identity and confirmation."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap.questionnaire_apply import apply_answers, require_unconfigured
from bootstrap.questionnaire_wizard import cli_run_questionnaire, run_cli_questionnaire

inferred_anger_or_yelling: bool = False


class QuestionnaireReview(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.dict(os.environ, {"COMPLIAHEAD_DISABLE_OS_REGISTER": "1",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_ALLOW_PROTOCOL": "file"}))
        self.out = self.enterContext(redirect_stdout(StringIO()))
        self.err = self.enterContext(redirect_stderr(StringIO()))

    def save_scope(self, folders):
        profile = self.root / ".nomos42_data" / "autopilot" / "autopilot_state.json"
        profile.parent.mkdir(parents=True, exist_ok=True)
        profile.write_text(json.dumps({"watch_scope": "workspace_only",
                                      "onboarding_profile": {"selected_folders": folders}}))

    def test_preview_obeys_saved_scope(self):
        (self.root / "project").mkdir()
        (self.root / "project" / "entry.py").write_text("x = 1")
        (self.root / "outside.py").write_text("x = 2")
        (self.root / "outside.mp4").write_bytes(b"")
        self.save_scope(["project"])
        with patch("sys.stdin.isatty", return_value=False):
            self.assertEqual(cli_run_questionnaire(self.root), 0)
        result = json.loads(self.out.getvalue())["questionnaire"]
        self.assertEqual(result["project_mode"], "GREENFIELD")
        self.assertEqual(result["actor_role"], "deployer")
        self.assertFalse(result["covenant_accepted"])
        self.assertFalse(result["accessibility_neutrality"]["all_caps_input_detected"])

    def test_missing_folders_or_repeated_setup_stop_before_scanning(self):
        (self.root / ".git").mkdir()
        for selection in ([], ["missing"]):
            self.save_scope(selection)
            with patch("bootstrap.repo_recon.scan_target_project") as scan, patch("sys.stdin.isatty", return_value=True):
                self.assertEqual(cli_run_questionnaire(self.root), 2)
                self.assertEqual(cli_run_questionnaire(self.root, apply=True), 2)
                scan.assert_not_called()

    def test_fresh_workspace_guard_also_works_without_git(self):
        require_unconfigured(self.root)
        for name in ("governance", ".nomos42_data", ".compliahead_data"):
            with self.subTest(name=name):
                path = self.root / name
                path.mkdir()
                with self.assertRaisesRegex(ValueError, "existing governance"):
                    require_unconfigured(self.root)
                path.rmdir()

    def test_flags_cannot_mistake_false_text_for_true(self):
        for key in ("commercial_publishing", "brand_trademark_clearance_verified"):
            with self.assertRaisesRegex(ValueError, key):
                run_cli_questionnaire({}, answers_override={key: "false"})

    def apply(self, email="qa@example.invalid", on_confirm=None):
        replies = iter(["eu", "balanced", "solo", "code_agents", "Fixture", email, "APPLY"])

        def ask(prompt):
            if on_confirm and "APPLY" in prompt:
                on_confirm()
            return next(replies)

        return apply_answers(self.root, run_cli_questionnaire({}, {"covenant_confirmation": "I ACCEPT"}), ask)

    @unittest.skipUnless(shutil.which("git"), "requires Git")
    def test_recheck_setup_after_confirmation(self):
        subprocess.run(["git", "init", "--template=", "-q", self.root], check=True)
        with self.assertRaisesRegex(ValueError, "existing governance"):
            self.apply(on_confirm=lambda: self.save_scope(["private"]))
        self.assertFalse((self.root / "governance").exists())
        self.assertFalse((self.root / ".git/hooks/pre-push").exists())

    @unittest.skipUnless(shutil.which("git"), "requires Git")
    def test_switched_project_is_not_initialized(self):
        subprocess.run(["git", "init", "--template=", "-q", self.root], check=True)

        def replace_git():
            (self.root / ".git").rename(self.root / "prior")
            subprocess.run(["git", "init", "--template=", "-q", self.root], check=True)

        with self.assertRaisesRegex(ValueError, "project changed"):
            self.apply(on_confirm=replace_git)
        self.assertFalse((self.root / ".nomos42_data").exists())

    @unittest.skipUnless(shutil.which("git"), "requires Git")
    def test_invalid_identity_does_not_save_state(self):
        subprocess.run(["git", "init", "--template=", "-q", self.root], check=True)
        for email in ("@", "test@", "a@b@c", "qa @example.invalid"):
            with self.assertRaisesRegex(ValueError, "email"):
                self.apply(email)
            self.assertFalse((self.root / ".nomos42_data").exists())
