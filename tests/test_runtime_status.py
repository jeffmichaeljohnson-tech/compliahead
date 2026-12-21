"""Read-only installation, worker and publication checks."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot.os_service import persist_autopilot_state
from bootstrap import runtime_status as runtime
from platforms.codex_plugin.scripts.hook_runner import run_hook_event


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def test_untrusted_project_metadata_does_not_change_install_version(self):
        tokens = self.root / "governance/brand_tokens.json"
        tokens.parent.mkdir()
        tokens.write_text('{"version":"19.0.0"}')
        self.assertEqual(runtime.installation(self.root), ("outdated", "19.0.0"))
        report = runtime.runtime_report(self.root)
        self.assertEqual((report["runtime"], report["version"]), ("available", runtime.VERSION))
        self.assertEqual((report["scope"], report["worker"], report["editor"]), ("unset", "unobserved", "unverified"))
        self.assertFalse((self.root / ".nomos42_data").exists())
        for value, state in [("99.1.0", "mismatch"), (runtime.VERSION, "incomplete"),
                             ("not a version", "unknown"), (True, "unknown")]:
            tokens.write_text(json.dumps({"version": value}))
            self.assertEqual(runtime.installation(self.root)[0], state)
        tokens.write_text("{")
        self.assertEqual(runtime.installation(self.root), ("unknown", None))

    def test_registration_does_not_mean_a_worker_is_running(self):
        state = dict(installed=True, os_registration_mode="MACOS_LAUNCHAGENT_LOADED",
                     watch_scope="workspace_only", onboarding_profile=dict(selected_folders=["sample"]))
        persist_autopilot_state(self.root, state)
        report = runtime.runtime_report(self.root)
        self.assertTrue(report["registration_recorded"])
        self.assertEqual((report["worker"], report["scope"]), ("unobserved", "unset"))
        (self.root / "sample").mkdir()
        self.assertEqual(runtime.runtime_report(self.root)["scope"], "selected")
        self.assertNotIn("sample", json.dumps(runtime.runtime_report(self.root)))
        path = self.root / ".nomos42_data/autopilot/autopilot_state.json"
        path.write_text("{")
        self.assertEqual(runtime.runtime_report(self.root)["scope"], "unset")

    def test_worker_requires_a_fresh_heartbeat_and_scan(self):
        worker = dict(worker_running=True, last_heartbeat_epoch=98, last_successful_scan_epoch=93)
        for change, expected in [({}, "running"), (dict(last_error="private"), "error"),
                                 (dict(last_heartbeat_epoch=0), "starting"), (dict(last_heartbeat_epoch=39), "stale"),
                                 (dict(last_heartbeat_epoch=101), "stale"), (dict(last_successful_scan_epoch=None), "waiting")]:
            self.assertEqual(runtime.worker_state(worker | change, 100), expected)

    def test_pre_tool_holds_on_mismatch_and_check_error(self):
        payload = {"tool_name": "Bash", "tool_input": {"command": "youtube-upload sample.wav"}}
        for status in ["outdated", "unknown", "incomplete", "available"]:
            with patch.object(runtime, "installation", return_value=(status, "22.0.0")):
                code, result = run_hook_event("pre-tool", payload, self.root)
                self.assertEqual((code, result["continue"]), (2, False))
                self.assertFalse(run_hook_event("stop", {}, self.root)[1]["binder_synced"])
        with patch.object(runtime, "installation", side_effect=OSError("private")):
            code, result = run_hook_event("pre-tool", payload, self.root)
            self.assertEqual(code, 2)
            self.assertNotIn("private", str(result))
