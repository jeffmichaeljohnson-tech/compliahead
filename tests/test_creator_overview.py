"""Local first scan and saved evidence, with synthetic destinations only."""
from dataclasses import replace
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.autopilot.binder_organizer import AutopilotOrganizer
from apps.autopilot.workspace_scope import load_saved_autopilot_settings
from apps.command_center.server import CommandCenterStudio
from bootstrap.creator_connections import Access
from bootstrap.creator_overview import _youtube


class CreatorOverviewTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.host = Mock(local_only=True, simulated=True, monitor_host_id="sample-host",
                         monitor_project="sample", monitor_actor="creator")
        self.studio = CommandCenterStudio(self.root, account_source=self.host)
        self.scope = dict(mode="workspace_only", selected_folders=["site/"], regions=["us"])
        (self.root / "site").mkdir()
        (self.root / "site" / "source.py").write_text("sample = True")
        (self.root / "other.py").write_text("other = True")

    def call(self, path, data=None, expected=200, csrf=True):
        headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430", "Content-Type": "application/json"}
        if csrf:
            headers["X-CompliAhead-CSRF"] = self.studio.csrf_token
        code, hdr, raw = self.studio.dispatch_request(
            "GET" if data is None else "POST", "/api/" + path, headers,
            b"" if data is None else json.dumps(data).encode())
        self.assertEqual(code, expected)
        if path == "runtime-status" and expected == 200:
            self.assertEqual(hdr["Cache-Control"], "no-store")
            self.assertNotIn(str(self.root).encode(), raw)
            self.assertNotIn(b"sample-channel", raw)
            self.assertNotIn(b"sample-host", raw)
        return json.loads(raw)

    def overview(self, **kwargs):
        with patch.object(AutopilotOrganizer, "build_full_audit_binder", side_effect=AssertionError):
            return self.call("runtime-status", {"action": "overview"}, **kwargs)

    def scan(self, expected=200, **kwargs):
        return self.call("autopilot/scan-now", dict(cpu_mode="balanced", first_scope=self.scope, **kwargs), expected)

    def test_passive_summary_requires_studio_and_does_not_create_files(self):
        before = set(self.root.rglob("*"))
        self.overview(expected=403, csrf=False)
        self.call("runtime-status", dict(action="overview", start=True), 400)
        report = self.overview()
        self.assertEqual(report["next_step"], "scope")
        self.assertEqual(report["youtube"]["status"], "unconfigured")
        self.assertTrue(report["release_check_required"])
        self.assertEqual(set(self.root.rglob("*")), before)
        self.host.assert_not_called()

    def test_selected_first_scan_and_reopen(self):
        self.assertTrue(self.call("autopilot/status")["can_start_scan"])
        result = self.scan()
        self.assertEqual(result["organizer"]["status"], "PARTIAL")
        self.assertFalse(result["worker"]["worker_running"])
        self.studio = CommandCenterStudio(self.root)
        status = self.call("autopilot/status")
        self.assertFalse(status["can_start_scan"])
        self.assertFalse(status["service"].get("installed"))
        self.assertFalse(status["service"]["onboarding_profile"]["always_on"])
        self.assertEqual(self.overview()["scan"], "selected")
        self.scope.update(mode="all_files", selected_folders=[])
        self.scan(409)
        settings = load_saved_autopilot_settings(self.root)
        self.assertEqual(settings["selected_folders"], ["site/"])
        self.assertEqual(settings["regions"], ["us"])
        self.assertEqual(settings["cpu_mode"], "balanced")

    def test_invalid_selection_never_defaults_to_all_files(self):
        original = self.scope
        for delta in (dict(mode="all_files"), dict(mode="other"), dict(regions=[]), dict(regions=[{}]),
                      dict(selected_folders=[]), dict(selected_folders=["missing"]), dict(selected_folders=[".."]),
                      dict(selected_folders=["site/", ""]), dict(always_on=True), dict(selected_folders=["other.py"])):
            with self.subTest(delta=delta):
                self.scope = original | delta
                self.scan(400)
        self.scope = original
        self.scan(400, expected_scope={})
        self.assertFalse(load_saved_autopilot_settings(self.root)["configured"])
        self.scope.update(mode="all_files", selected_folders=[])
        self.assertEqual(self.scan()["organizer"]["status"], "SCAN_COMPLETE")
        self.assertEqual(self.overview()["scan"], "recorded")

    def test_disk_check_keeps_scope_and_returns_a_retryable_error(self):
        with patch.object(AutopilotOrganizer, "build_full_audit_binder",
                          side_effect=RuntimeError("RF-SYS-04_DISK_CIRCUIT_BREAKER: sample")):
            self.assertEqual(self.scan(503), {"error": "INSUFFICIENT_DISK_SPACE"})
        self.assertEqual(self.overview()["scan"], "waiting")
        self.assertEqual(load_saved_autopilot_settings(self.root)["selected_folders"], ["site/"])

    def test_observed_access_is_scoped_and_time_limited(self):
        key = ("threads", "sample-channel")
        access = Access(*key, "sample", "creator", "rev", int(time.time()) + 60, "read")
        self.host.return_value = (access,)
        registry = self.studio.connections
        registry.select(*key, enabled=True)
        monitor = registry.background
        def read():
            return self.overview()["destinations"]
        self.assertEqual(read()["platforms"][0]["states"], {"unchecked": 1})
        self.host.assert_not_called()
        monitor.start(authorized=True, revision=monitor.view()["revision"])
        self.host.reset_mock()
        data = read()
        self.assertEqual(data["source"], "simulated")
        self.assertEqual(data["platforms"][0]["states"], {"read_only": 1})
        with patch("bootstrap.destination_monitor.time.time", return_value=access.expires + 1):
            self.assertEqual(read()["platforms"][0]["states"], {"expired": 1})
        with patch("bootstrap.destination_monitor.time.time", return_value=access.expires + 100):
            stale = read()
            self.assertEqual(stale["status"], "stale")
            self.assertEqual(stale["platforms"][0]["states"], {"unchecked": 1})
        self.host.assert_not_called()
        self.host.return_value = (replace(access, permission="revoked"),)
        monitor.refresh()
        self.assertEqual(read()["platforms"][0]["states"], {"revoked": 1})
        self.host.monitor_actor = "different"
        self.assertEqual(read()["platforms"][0]["states"], {"unchecked": 1})

    def test_changing_context_returns_unknown(self):
        selections = self.studio.connections.selections
        from bootstrap import policy_review
        summary = policy_review.agent_summary
        def change_selection(root):
            self.studio.connections.select("threads", "sample-channel", enabled=True)
            return summary(root)
        self.assertFalse(selections())
        with patch.object(policy_review, "agent_summary", side_effect=change_selection):
            self.overview(expected=503)

    def test_cached_video_observation_cannot_outlive_check(self):
        from bootstrap.creator_connections import YouTubeSignIn
        session = YouTubeSignIn(8430, "sample.apps.googleusercontent.com")
        with patch.object(session, "coverage", return_value=dict(status="live", checked_at=int(time.time()) - 901)):
            self.assertEqual(_youtube(session, {("youtube_studio", "sample-channel")}),
                             dict(status="stale", selected=1))

    def test_channel_source_and_expiry_are_observed_without_reconnecting(self):
        from bootstrap.youtube_monitor import ChannelResponse
        from tests.test_youtube_monitor import YouTubeMonitorTests
        case = YouTubeMonitorTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.epoch = int(time.time()) - 30
        case.sign_in()
        self.studio.youtube = case.auth
        self.studio.connections.select("youtube_studio", "sample-channel", enabled=True)
        case.api.reset_mock()
        self.assertEqual(self.overview()["youtube"]["status"], "simulated")
        case.api.assert_not_called()
        case.api.return_value = ChannelResponse(items=[{"id": "sample-channel"}])
        case.advance(30)
        case.auth.check_access(frozenset({"sample-channel"}))
        report = self.overview()["youtube"]
        self.assertEqual((report["status"], report["matched"], report["selected"]), ("live", 1, 1))
        case.advance(3600)
        self.assertEqual(self.overview()["youtube"]["status"], "expired")
        self.assertEqual(case.api.call_count, 1)

    def test_stale_sign_in_worker_precedes_launch_guidance(self):
        self.scan()
        from bootstrap.setup_guide import guide
        setup = guide(self.root, self.studio.connections)
        with patch("bootstrap.creator_overview.guide", return_value=setup | {"background": "stale"}):
            self.assertEqual(self.overview()["next_step"], "worker")
