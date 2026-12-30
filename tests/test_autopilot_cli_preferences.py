"""Reopen saved choices through both Autopilot entry points without registering a service."""
from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apps.autopilot.os_service import cli_run_autopilot, persist_autopilot_state
from bootstrap.cli_main import build_parser

inferred_anger_or_yelling: bool = False


class AutopilotPreferences(unittest.TestCase):
    def setUp(self):
        self.ws = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.dict(os.environ, {"COMPLIAHEAD_DISABLE_OS_REGISTER": "1"}))
        (self.ws / "notes").mkdir()
        (self.ws / "notes" / "selected.py").write_text("x=1\n")
        (self.ws / "outside.py").write_text("x=2\n")
        self.state = self.ws / ".nomos42_data/autopilot/autopilot_state.json"

    def save(self, **overrides):
        params = dict(cpu_mode="balanced", watch_scope="workspace_only",
                      cloud_scopes=["github_readonly_pr"],
                      onboarding_profile=dict(selected_folders=["notes"], regions=["eu"], auto_stage_fixes=False))
        persist_autopilot_state(self.ws, {**params, **overrides})
        return self.state.read_bytes()

    def cli(self, *args, expected=0, direct=False):
        argv = [*args, "--workspace", str(self.ws)]
        with redirect_stdout(out := StringIO()):
            if direct:
                code = cli_run_autopilot(argv)
            else:
                parsed = build_parser().parse_args(["autopilot", *argv])
                code = parsed.func(parsed)
        self.assertEqual(code, expected, out.getvalue()[:240])
        return json.loads(out.getvalue())

    def test_scope_request_never_silently_reads_more_files(self):
        for action in ("run-once", "binder"):
            denied = self.cli(action, "--watch-scope", "workspace_only", expected=2)
            self.assertEqual(denied["error"], "SCAN_SCOPE_CHANGED")
        self.assertFalse(self.state.exists())
        self.assertFalse((self.state.parent / "organizer_summary.json").exists())
        before = self.save()
        for direct in (False, True):
            denied = self.cli("run-once", "--watch-scope", "all_files", expected=2, direct=direct)
            self.assertEqual(denied["error"], "SCAN_SCOPE_CHANGED")
        self.assertEqual(self.state.read_bytes(), before)

    def test_reinstallation_preserves_cloud_choices_and_does_not_expand_folders(self):
        self.save()
        out = self.cli("install", "--dry-os")
        self.assertFalse(out["service"]["os_registration_confirmed"])
        self.assertEqual(out["service"]["cloud_scopes"], ["github_readonly_pr"])
        self.assertEqual(out["binder"]["scan_evidence"]["files_seen"], 1)
        status = self.cli("status", direct=True)
        self.assertEqual(status["cloud_scopes"], ["github_readonly_pr"])
        self.assertEqual(status["watched_roots"], [str(self.ws / "notes")])
        for action in ("binder", "run-once"):
            summary = self.cli(action)
            self.assertEqual(summary["cpu_thread_budget"], status["allocated_cpu_cores"])
            self.assertEqual(summary["cpu_threads_used"], 1)
            self.assertEqual(summary["regions"], ["eu"])
            self.assertEqual(summary["scan_evidence"]["files_seen"], 1)
            self.assertFalse(summary["auto_stage_fixes"])

    def test_missing_folder_before_install_does_not_overwrite_settings(self):
        before = self.save()
        (self.ws / "notes").rename(self.ws / "moved")
        for args in (("install", "--dry-os"), ("run-once",)):
            denied = self.cli(*args, expected=2)
            self.assertEqual(denied["error"], "FOLDER_UNAVAILABLE")
        self.assertFalse((self.state.parent / "services").exists())
        self.assertEqual(self.state.read_bytes(), before)

    def test_corrupt_settings_cannot_be_promoted_to_install_defaults(self):
        self.save()
        for raw in ("{", "[]", '{"watch_scope":"all_files","cpu_mode":"invalid"}',
                    '{"watch_scope":"all_files","onboarding_profile":{"auto_stage_fixes":"false"}}'):
            self.state.write_text(raw)
            for args in (("install", "--dry-os"), ("run-once",)):
                denied = self.cli(*args, expected=2)
                self.assertEqual(denied["error"], "INVALID_AUTOPILOT_SETTINGS")
                self.assertEqual(self.state.read_text(), raw)
        self.assertFalse((self.state.parent / "services").exists())

    def test_simulation_does_not_replace_or_stop_a_recorded_login_item(self):
        before = self.save(installed=True, os_registration_mode="MACOS_LAUNCHAGENT_LOADED")
        for action in ("install", "uninstall"):
            denied = self.cli(action, "--dry-os", expected=2)
            self.assertEqual(denied["error"], "REVIEW_EXISTING_LOGIN_ITEM")
            self.assertEqual(self.state.read_bytes(), before)

    def test_daemon_inherits_manual_settings_without_overriding_explicit_flags(self):
        self.save()
        with patch("apps.autopilot.background_status.run_daemon", return_value=0) as run:
            self.assertEqual(cli_run_autopilot(["daemon", "--workspace", str(self.ws)]), 0)
            args = run.call_args.args[-1]
            self.assertEqual((args.cpu_mode, args.watch_scope), ("balanced", "workspace_only"))
            self.assertEqual(cli_run_autopilot(["daemon", "--workspace", str(self.ws), "--cpu-mode", "all_cores"]), 0)
            self.assertEqual(run.call_args.args[-1].cpu_mode, "all_cores")
