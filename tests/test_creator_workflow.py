"""Exercise the local grouped workflow with synthetic clients and no network."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.command_center.server import CommandCenterStudio
from bootstrap import monitor_settings
from bootstrap.youtube_monitor import ChannelResponse
from tests import test_live_monitor, test_youtube_monitor


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("socket.socket.connect", side_effect=AssertionError("Unexpected connection")))
        self.enterContext(patch("socket.getaddrinfo", side_effect=AssertionError("Unexpected DNS")))
        self.fixture = test_live_monitor.LiveTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.root = self.fixture.root
        self.studio = CommandCenterStudio(self.root)
        self.site = self.fixture.site
        self.registry = self.studio.connections

    def call(self, data, expected=200, csrf=True):
        headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                   "Content-Type": "application/json"}
        if csrf:
            headers["X-CompliAhead-CSRF"] = self.studio.csrf_token
        code, hdr, raw = self.studio.dispatch_request("POST", "/api/runtime-status", headers, json.dumps(data).encode())
        self.assertEqual(code, expected)
        if code == 200:
            self.assertEqual(hdr["Cache-Control"], "no-store")
        for private in (str(self.root), "creator.example", "first-channel", "secret detail"):
            self.assertNotIn(private.encode(), raw)
        return json.loads(raw)

    def plan(self):
        return self.call(dict(action="overview"))["workflow"]

    def run_checks(self, plan, expected=200):
        return self.call(dict(action="check_sources", revision=plan["revision"]), expected)

    def website(self):
        self.fixture.enroll()
        self.fixture.action("site_check")
        self.site.reset_mock()
        self.fixture.clock.return_value += 40

    def channel(self, *, monitor=True):
        case = test_youtube_monitor.YouTubeMonitorTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.epoch = self.fixture.clock.return_value - 40
        case.sign_in(monitor=monitor)
        case.advance(40)
        case.api.reset_mock()
        case.api.return_value = {"items": [{"id": "first-channel"}]}
        self.registry.select("youtube_studio", "first-channel", enabled=True)
        self.studio.youtube = case.auth
        return case

    def test_saved_only_and_pending_site_cannot_start_monitoring(self):
        self.fixture.enroll()
        case = self.channel(monitor=False)
        data = self.plan()
        self.assertTrue(data["website_pending"])
        self.assertEqual(data["targets"], [])
        self.run_checks(data, 409)
        self.site.assert_not_called()
        case.api.assert_not_called()

    def test_both_sources_are_read_only_and_do_not_repeat_immediately(self):
        self.website()
        case = self.channel()
        data = self.plan()
        self.assertEqual(data["targets"], ["youtube", "website"])
        case.api.assert_not_called()
        self.site.assert_not_called()
        result = self.run_checks(data)
        self.assertTrue(result["release_check_required"])
        self.assertEqual(result["results"]["youtube"],
                         dict(matched=1, selected=1, source="simulated", status="responded"))
        self.assertEqual(result["results"]["website"], {"status": "current"})
        self.run_checks(data, 409)
        refreshed = self.plan()
        self.assertEqual(result["revision"], refreshed["revision"])
        repeat = self.run_checks(refreshed)
        self.assertEqual([row["status"] for row in repeat["results"].values()], ["cooldown", "cooldown"])
        self.assertEqual((case.api.call_count, self.site.call_count), (1, 1))

    def test_invalid_request_and_selection_change_do_not_call_sources(self):
        self.website()
        case = self.channel()
        data = self.plan()
        payload = dict(action="check_sources", revision=data["revision"])
        self.call(payload, 403, csrf=False)
        self.call(payload | {"origin": "https://other.example"}, 400)
        self.call(payload | {"authorized": True}, 400)
        self.registry.select("youtube_studio", "another", enabled=True)
        self.run_checks(data, 409)
        self.site.assert_not_called()
        case.api.assert_not_called()

    def test_revoked_session_before_click_rejects_group(self):
        self.website()
        case = self.channel()
        data = self.plan()
        case.auth.clear()
        self.run_checks(data, 409)
        self.assertEqual(self.plan()["targets"], ["website"])
        case.api.assert_not_called()
        self.site.assert_not_called()

    def test_channel_error_does_not_hide_website_check(self):
        self.website()
        case = self.channel()
        case.api.side_effect = TimeoutError("secret detail")
        rows = self.run_checks(self.plan())["results"]
        self.assertEqual(rows["youtube"]["source"], "unavailable")
        self.assertEqual(rows["website"]["status"], "current")

    def test_website_error_and_missing_channel_are_separate(self):
        self.website()
        case = self.channel()
        case.api.return_value = ChannelResponse(items=[{"id": "another"}])
        self.site.side_effect = OSError("secret detail")
        rows = self.run_checks(self.plan())["results"]
        self.assertEqual(rows["website"]["status"], "unavailable")
        self.assertEqual(rows["youtube"], dict(matched=0, selected=1, source="youtube_api", status="missing"))

    def test_changed_selection_during_channel_check_stops_website_request(self):
        self.website()
        case = self.channel()
        def change(*args, **kwargs):
            self.registry.select("website", self.fixture.origin, enabled=False)
            return {"items": []}
        case.api.side_effect = change
        self.run_checks(self.plan(), 409)
        self.site.assert_not_called()

    def test_disabled_site_never_resumes_on_refresh(self):
        self.website()
        data = self.plan()
        self.fixture.action("site_stop")
        self.run_checks(data, 409)
        self.assertFalse(self.plan()["website_verified"])
        self.assertEqual(monitor_settings.load(self.root)["site"]["status"], "off")
        self.site.assert_not_called()

    def test_expired_session_never_reuses_prior_observation(self):
        self.website()
        case = self.channel()
        data = self.plan()
        case.advance(3600)
        self.run_checks(data, 409)
        case.api.assert_not_called()
        self.assertEqual(self.plan()["targets"], ["website"])

    def test_channel_expiring_while_website_responds_discards_group(self):
        self.website()
        case = self.channel()
        hashes = self.site.return_value
        def expire(*args):
            case.advance(3600)
            return hashes
        self.site.side_effect = expire
        self.run_checks(self.plan(), 409)
        self.assertEqual(self.plan()["targets"], ["website"])
