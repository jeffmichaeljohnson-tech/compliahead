"""Studio loopback monitoring routes, using only synthetic providers."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.command_center.server import CommandCenterStudio
from bootstrap.creator_connections import YouTubeSignIn
from bootstrap.youtube_monitor import NOTICE_REVISION


class MonitorRoutes(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.studio = CommandCenterStudio(self.root)
        self.headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                        "X-CompliAhead-CSRF": self.studio.csrf_token}
        self.enable = dict(action="federal_enable", revision=None, authorized=True)

    def request(self, data=None, expected=200, **headers):
        method = "GET" if data is None else "POST"
        status, _, raw = self.studio.dispatch_request(method, "/api/live-monitor", self.headers | headers,
                                                       json.dumps(data).encode() if data is not None else b"")
        self.assertEqual(status, expected)
        return json.loads(raw)

    def test_origin_and_csrf(self):
        self.request(self.enable, 403, **{"X-CompliAhead-CSRF": ""})
        self.request(self.enable, 403, Origin="https://other.example")
        self.request(None, 403, **{"Sec-Fetch-Site": "cross-site"})
        self.request(self.enable | dict(status="current"), 400)
        self.request(self.enable | dict(authorized=1), 403)
        self.assertIsNone(self.request()["revision"])

    def test_public_feed_passive_status_and_stale_actions(self):
        with patch("bootstrap.federal_register.fetch_ftc_rules", side_effect=OSError("synthetic failure")) as feed:
            revision = self.request(self.enable)["revision"]
            self.request(self.enable, 409)
            self.assertEqual(self.request()["federal"]["status"], "pending")
            feed.assert_not_called()
            state = self.request(dict(action="federal_check", revision=revision))
            self.assertEqual(state["federal"]["status"], "unavailable")
            self.assertNotIn("synthetic failure", str(state))
            self.request(dict(action="federal_stop", revision=revision), 409)
            self.assertFalse(self.request(dict(action="federal_stop", revision=state["revision"]))["federal"]["enabled"])

    def test_youtube_only_explicit_and_session_scoped(self):
        start = dict(action="youtube_start", revision=None, authorized=True,
                     privacy_accepted=True, notice_revision=NOTICE_REVISION)
        self.request(start, 403)
        self.studio.youtube = YouTubeSignIn(8430, "sample.apps.googleusercontent.com")
        self.request(dict(action="youtube_start", revision=None, authorized=True), 403)
        self.request(start | dict(privacy_accepted=1), 403)
        self.request(start | dict(privacy_accepted=False), 403)
        self.request(start | dict(notice_revision="old"), 403)
        self.request(start | dict(authorized=1), 403)
        self.request(start | dict(authorized=False), 403)
        self.assertEqual(self.request()["youtube"]["status"], "off")
        with patch("bootstrap.creator_connections._google_json") as api:
            self.assertTrue(self.request(start)["url"].startswith("https://accounts.google.com/"))
            self.assertEqual(self.request()["youtube"]["status"], "pending")
            self.assertEqual(self.request(dict(action="youtube_stop", revision=None))["youtube"]["status"], "off")
            self.request(dict(action="youtube_start", revision=None, authorized=True), 403)
            api.assert_not_called()

    def test_static_contract(self):
        for path, marker in (("/studio", b'id="live-monitor"'), ("/static/live_monitor.js", b"/api/live-monitor"),
                             ("/static/live_monitor.css", b"#live-monitor")):
            code, _, body = self.studio.dispatch_request("GET", path, self.headers)
            self.assertEqual(code, 200)
            self.assertIn(marker, body)
