"""Fresh-project setup, ordinary Git staging, and saved CLI preferences."""
from contextlib import redirect_stdout
import io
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
from bootstrap.cli_main import main
from bootstrap.questionnaire_wizard import run_cli_questionnaire
from bootstrap.questionnaire_apply import apply_answers
from bootstrap.local_metadata import exclude_local_metadata

inferred_anger_or_yelling: bool = False


def answers(commercial="no", confirm="I ACCEPT"):
    values = iter(["Brownfield", "creator", "builder", "gdpr_iso_27701", "general_software",
                   "git_push", "founder_default", commercial, confirm])
    return run_cli_questionnaire({}, input_fn=lambda _: next(values))


class SettingsWalkthrough(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.dict(os.environ, {"COMPLIAHEAD_DISABLE_OS_REGISTER": "1",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_ALLOW_PROTOCOL": "file"}))

    def git(self, *args):
        return subprocess.check_output(["git", "-C", self.root, *args], text=True)

    def test_questionnaire_choices_and_explicit_confirmation(self):
        self.assertFalse(answers()["commercial_publishing"])
        self.assertTrue(answers("yes")["commercial_publishing"])
        with self.assertRaises(ValueError):
            answers("perhaps")
        with self.assertRaises(PermissionError):
            answers(confirm="")
        with self.assertRaises(ValueError):
            run_cli_questionnaire({}, input_fn=lambda _: "invalid")

    def test_legacy_bootstrap_must_not_replace_an_existing_setup(self):
        from bootstrap.project_installer import cli_bootstrap_project
        from contextlib import redirect_stderr
        folder = self.root / ".nomos42_data"
        folder.mkdir()
        old = os.umask(0o077)
        try:
            with redirect_stderr(io.StringIO()):
                self.assertEqual(cli_bootstrap_project(str(self.root)), 2)
        finally:
            os.umask(old)
        self.assertEqual(list(folder.iterdir()), [])
        self.assertFalse((self.root / "governance").exists())

    @unittest.skipUnless(shutil.which("git"), "requires Git")
    def test_first_draft_keeps_private_data_out_of_git(self):
        from apps.command_center.autopilot_detail_routes import merge_and_save_onboarding_draft
        self.git("init", "-q", "--template=")
        merge_and_save_onboarding_draft(self.root, {"draft_tier": "builder"})
        self.assertTrue((self.root / ".nomos42_data/autopilot/onboarding_state.json").exists())
        self.git("add", ".")
        self.assertEqual(self.git("ls-files"), "")

    def test_keep_existing_metadata_rules(self):
        folder = self.root / ".nomos42_data"
        folder.mkdir()
        path = folder / ".gitignore"
        path.write_text("custom\n")
        with self.assertRaises(PermissionError):
            exclude_local_metadata(self.root)
        self.assertEqual(path.read_text(), "custom\n")

    def call(self, *args):
        buf = io.StringIO()
        old = os.umask(0o077)
        try:
            with redirect_stdout(buf):
                self.assertEqual(main(["autopilot", *args, "--workspace", str(self.root)]), 0)
        finally:
            os.umask(old)
        return json.loads(buf.getvalue())

    @unittest.skipUnless(shutil.which("git"), "requires Git")
    def test_saved_answers_and_staging(self):
        self.git("init", "-q", "--template=")
        (self.root / "LICENSE").write_text("CC-BY-NC-4.0\n")
        inputs = ["eu", "balanced", "solo", "code_agents", "Fixture", "qa@example.invalid"]
        def apply(choice):
            replies = iter(inputs + [choice])
            with redirect_stdout(io.StringIO()):
                return apply_answers(self.root, answers(), lambda _: next(replies))
        with self.assertRaises(ValueError):
            apply("cancel")
        self.assertFalse((self.root / ".nomos42_data").exists())
        self.assertTrue(apply("APPLY")["git_push_allowed"])
        with self.assertRaises(ValueError):
            apply("APPLY")
        signed = json.loads((self.root / "governance/HUMAN_AI_COMPLIANCE_COVENANT.json").read_text())
        expected = answers()
        for field in ("project_mode", "actor_role", "compliance_tier", "regulatory_tracks",
                      "regional_industry_packs", "publishing_surfaces", "commercial_publishing"):
            self.assertEqual(signed[field], expected[field])
        self.git("add", ".")
        self.assertEqual(self.git("ls-files", "--", ".nomos42_data"), "")
        self.assertIn("LICENSE", self.git("ls-files"))
        status = self.call("status")
        total = status["total_cpu_cores"]
        half = max(1, total // 2)
        self.assertEqual(status["allocated_cpu_cores"], half)
        for options, expected in (([], half), (["--cpu-mode", "all_cores"], total), ([], half)):
            scan = self.call("run-once", *options)
            self.assertEqual(scan["cpu_thread_budget"], expected)
            self.assertEqual(scan["cpu_mode"], "all_cores" if options else "balanced")
            self.assertIn(scan["cpu_threads_used"], (1, 2) if options else (1,))
            self.assertEqual(scan["regions"], ["eu"])
            self.assertFalse(scan["auto_stage_fixes"])
        installed = self.call("install", "--dry-os")["service"]
        self.assertEqual(installed["cpu_mode"], "balanced")
        self.assertFalse(installed["os_registration_confirmed"])

    def test_install_does_not_expand_the_saved_folders(self):
        from apps.autopilot.os_service import persist_autopilot_state
        (self.root / "notes").mkdir()
        (self.root / "notes/inside.py").write_text("x=1\n")
        (self.root / "outside.py").write_text("x=2\n")
        persist_autopilot_state(self.root, dict(cpu_mode="balanced", watch_scope="workspace_only",
                                onboarding_profile={"selected_folders": ["notes"], "regions": ["eu"]}))
        result = self.call("install", "--dry-os")
        self.assertEqual(result["service"]["watch_scope"], "workspace_only")
        self.assertEqual(result["binder"]["scan_evidence"]["files_seen"], 1)
        self.assertEqual(result["binder"]["scan_scope"]["selected_folders"], ["notes/"])
