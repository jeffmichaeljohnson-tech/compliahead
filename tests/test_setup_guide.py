"""Setup navigation uses local evidence without initiating scans or connecting accounts."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot.binder_organizer import AutopilotOrganizer
from apps.autopilot.os_service import persist_autopilot_state
from apps.command_center.server import CommandCenterStudio
from bootstrap.runtime_status import VERSION


class GuideTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.studio = CommandCenterStudio(self.root)
        self.studio.connections.source = Mock(side_effect=AssertionError("Unexpected discovery"))
        self.headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                        "Content-Type": "application/json", "X-CompliAhead-CSRF": self.studio.csrf_token}

    def read(self, expected=200, **headers):
        with patch.object(AutopilotOrganizer, "build_full_audit_binder", side_effect=AssertionError("Unexpected scan")):
            code, hdr, raw = self.studio.dispatch_request("POST", "/api/runtime-status", self.headers | headers,
                                                          b'{"action":"guide"}')
        self.assertEqual(code, expected)
        if code == 200:
            self.assertEqual(hdr["Cache-Control"], "no-store")
        self.assertNotIn(str(self.root).encode(), raw)
        self.assertNotIn(b"private", raw)
        self.studio.connections.source.assert_not_called()
        return json.loads(raw)

    def test_setup_is_explicit_local_and_read_only(self):
        before = set(self.root.rglob("*"))
        self.read(403, **{"X-CompliAhead-CSRF": ""})
        self.read(403, **{"Sec-Fetch-Site": "cross-site"})
        guide = self.read()
        self.assertEqual((guide["next_step"], guide["destinations"], guide["sessions"]), ("scope", 0, 0))
        self.assertEqual(set(self.root.rglob("*")), before)
        for key in ("upgrade", "repair"):
            self.assertIn("--no-index --no-deps", guide["setup"][key])
        self.assertNotIn("--yes", guide["setup"]["remove"])
        page = self.studio.dispatch_request("GET", "/studio", self.headers, b"")[2].decode()
        self.assertIn('id="open-setup-guide"', page)
        if os.name != "nt":
            self.assertIn("\n".join(guide["setup"]["steps"]), page)
            self.assertIn(guide["setup"]["launch"] + " ui --port 8432", page)
        for suffix in ("css", "js"):
            path = "/static/setup_guide." + suffix
            self.assertEqual(self.studio.dispatch_request("GET", path, self.headers, b"")[0], 200)

    def test_kit_guidance_uses_launcher_even_when_one_marker_is_missing(self):
        prefix = self.root / ".compliahead-runtime"
        prefix.mkdir()
        with patch("sys.prefix", str(prefix)):
            self.assertIn("--force-reinstall", self.read()["setup"]["repair"])
            for file in (prefix / "creator-kit.json", self.root / "setup_compliahead.py"):
                file.write_bytes(b"sample")
                guide = self.read()["setup"]
                self.assertTrue(guide["creator_kit"])
                self.assertIn("Repair installation", guide["repair"])
                self.assertIn("separately", guide["upgrade"])
                self.assertNotIn("pip ", json.dumps(guide))
                file.rename(file.with_suffix(".saved"))

    def test_only_matching_saved_scans_count(self):
        persist_autopilot_state(self.root, dict(watch_scope="all_files", installed=False))
        self.assertEqual(self.read()["next_step"], "scan")
        AutopilotOrganizer.from_saved_state(self.root).build_full_audit_binder()
        guide = self.read()
        self.assertEqual((guide["scope"], guide["scan"], guide["next_step"]), ("project", "recorded", "review"))
        for name in ("private-a", "private-b"):
            (self.root / name).mkdir()
            persist_autopilot_state(self.root, dict(watch_scope="workspace_only", installed=False,
                                                   onboarding_profile=dict(selected_folders=[name])))
            self.assertEqual(self.read()["next_step"], "scan")
            AutopilotOrganizer.from_saved_state(self.root).build_full_audit_binder()
            self.assertEqual(self.read()["scan"], "selected")

    def test_first_launch_opens_setup_without_changing_the_dashboard(self):
        from apps.command_center.http_transport import _start_path, cli_launch_command_center
        module = "apps.command_center.http_transport."
        with patch(module + "create_command_center_http_server", return_value=(Mock(), self.studio)), \
                patch(module + "_start_parent_pipe_watcher"), patch(module + "webbrowser.open") as browser, \
                patch(module + "os.umask"), patch("sys.stdout"):
            cli_launch_command_center(["--open-browser", "--port", "8432", "--workspace", str(self.root)])
            browser.assert_called_once_with("http://localhost:8432/onboarding")
        self.assertEqual(self.read()["scope"], "unset")
        persist_autopilot_state(self.root, dict(watch_scope="all_files", installed=False))
        self.assertEqual(_start_path(self.root), "/")
        persist_autopilot_state(self.root, dict(watch_scope="workspace_only", installed=False,
                                               onboarding_profile=dict(selected_folders=["creative"])))
        self.assertEqual(_start_path(self.root), "/onboarding")
        (self.root / "creative").mkdir()
        self.assertEqual(_start_path(self.root), "/")

    def test_incomplete_install_and_unreadable_records(self):
        with patch("bootstrap.runtime_status.installation", return_value=("incomplete", VERSION)):
            self.assertEqual(self.read()["next_step"], "runtime")
        persist_autopilot_state(self.root, dict(watch_scope="all_files", installed=False))
        with patch.object(self.studio.connections, "selections", side_effect=OSError("private")), \
                patch.object(AutopilotOrganizer, "cached_summary", side_effect=OSError("private")):
            guide = self.read()
            self.assertEqual((guide["destinations"], guide["scan"], guide["next_step"]), (None, "unknown", "scan"))
        with patch("bootstrap.setup_guide.runtime_report", side_effect=OSError("private")):
            self.read(503)
