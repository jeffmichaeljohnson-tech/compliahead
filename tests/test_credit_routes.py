"""Local Studio previews accept only fingerprints and do not publish or modify metadata."""
from pathlib import Path
import sys
import json
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from apps.command_center.server import CommandCenterStudio
from test_credit_monitor import CreditProject


class CreditRouteTests(CreditProject, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.account_source = Mock(side_effect=AssertionError)
        self.studio = CommandCenterStudio(self.root, account_source=self.account_source)
        self.headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                        "X-CompliAhead-CSRF": self.studio.csrf_token}
        self.connections.select(*self.channel, enabled=True)
        self.library.record(self.entry)

    def request(self, body=None, expected=200, **headers):
        code, _, raw = self.studio.dispatch_request("GET" if body is None else "POST", "/api/media-credits",
                                                    self.headers | headers, b"" if body is None else json.dumps(body).encode())
        self.assertEqual(code, expected)
        return json.loads(raw)

    def test_exact_matches_only_and_no_account_lookup(self):
        initial = self.library.index()
        self.assertEqual(self.request()["mode"], "library")
        result = self.request({"digests": [self.entry.asset_sha256]})
        self.assertEqual(result["mode"], "selection")
        self.assertEqual(result["rows"][0]["credits"], ["Sample score"])
        self.assertNotIn(self.entry.asset_sha256, str(result))
        missing = self.request({"digests": [self.entry.asset_sha256, "b"*64]})
        self.assertFalse(missing["rows"][0]["credits"])
        self.assertEqual(self.library.index(), initial)
        self.account_source.assert_not_called()

    def test_csrf_and_untrusted_fields(self):
        valid = {"digests": [self.entry.asset_sha256]}
        self.request(valid, 403, **{"X-CompliAhead-CSRF": ""})
        self.request(valid, 403, Origin="https://other.example")
        self.request(None, 403, **{"Sec-Fetch-Site": "cross-site"})
        for body in ({}, {"digests": []}, {"digests": self.entry.asset_sha256}, {"digests": [1]},
                     {"digests": [self.entry.asset_sha256]*2}, {"digests": [f"{i:064x}" for i in range(33)]},
                     valid | {"credit": "edited"}, valid | {"action": "publish"}, valid | {"account": "other"}):
            self.request(body, 400)

    def test_panel_resources(self):
        for path, text in (("/studio", b'id="credit-review"'), ("/static/credit_review.js", b"/api/media-credits"),
                           ("/static/credit_review.css", b"#credit-review")):
            status, _, raw = self.studio.dispatch_request("GET", path, self.headers)
            self.assertEqual(status, 200)
            self.assertIn(text, raw)
