"""Check website preparation through the existing loopback Studio API."""
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from apps.command_center.server import CommandCenterStudio
from bootstrap import monitor_settings
from test_website_setup import SetupProject


@unittest.skipUnless(os.name == "posix", "Directory descriptor setup requires POSIX")
class ReviewRoutes(SetupProject, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.studio = CommandCenterStudio(self.root)
        self.headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                        "X-CompliAhead-CSRF": self.studio.csrf_token}

    def post(self, body, expected=200, **headers):
        code, _, raw = self.studio.dispatch_request("POST", "/api/live-monitor", self.headers | headers,
                                                     json.dumps(body).encode())
        self.assertEqual(code, expected)
        return json.loads(raw)

    def test_prepare_and_undo_use_fresh_exact_requests(self):
        body = self.request("site_prepare")
        self.post(body, 403, **{"X-CompliAhead-CSRF": ""})
        self.post(body, 403, Origin="https://other.example")
        for extra in (dict(path="other.json"), dict(site_id="0"*32), dict(authorized=True), dict(force=True)):
            self.post(body | extra, 400)
        self.post(body | dict(setup_revision="expired"), 409)
        self.assertFalse(self.target.exists())
        self.assertEqual(self.initial["actions"][0]["code"], "PREPARE_SITE")
        result = self.post(body)
        self.assertEqual(result["actions"][0]["code"], "VERIFY_SITE")
        self.post(body, 409)
        self.assertTrue(self.target.exists())
        self.post(self.request("site_undo", result))
        self.assertFalse(self.target.exists())

    def test_download_is_minimal_and_does_not_edit_the_site(self):
        saved = monitor_settings.load(self.root)
        manifest = self.post(self.request("site_download"))["manifest"]
        self.assertEqual(set(manifest), {"version", "site_id", "terms_sha256", "privacy_sha256"})
        self.assertEqual(monitor_settings.load(self.root), saved)
        self.assertFalse(self.target.exists())
        self.assertNotIn(self.origin, str(manifest))

    def test_lease_denial_precedes_directory_creation(self):
        with patch("bootstrap.website_setup._permission", side_effect=lambda *a, verify=False: not verify):
            self.post(self.request("site_prepare"), 403)
        self.assertFalse(self.target.parent.exists())

    def test_frontend_loaded_before_monitor(self):
        def get(path):
            status, _, raw = self.studio.dispatch_request("GET", path, self.headers)
            self.assertEqual(status, 200)
            return raw
        index = get("/studio")
        self.assertLess(index.index(b"/static/review_actions.js"), index.index(b"/static/live_monitor.js"))
        self.assertIn(b"site_prepare", get("/static/review_actions.js"))
        self.assertIn(b"#live-monitor-review", get("/static/review_actions.css"))
