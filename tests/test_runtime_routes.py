"""Local Studio status responses with synthetic workspace settings."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.command_center.server import CommandCenterStudio


class RuntimeRoutesTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.studio = CommandCenterStudio(self.root)
        self.headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430"}

    def get(self, path="/api/runtime-status", **headers):
        return self.studio.dispatch_request("GET", path, self.headers | headers, b"")

    def test_scoped_status_and_static_assets(self):
        code, headers, body = self.get()
        self.assertEqual((code, headers["Cache-Control"]), (200, "no-store"))
        self.assertEqual(json.loads(body)["runtime"], "available")
        self.assertNotIn(str(self.root).encode(), body)
        self.assertEqual(self.get(**{"Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertEqual(self.studio.dispatch_request("POST", "/api/runtime-status", self.headers, b"{}")[0], 403)
        self.assertIn(b'id="runtime-status"', self.get("/studio")[2])
        for extension in ("js", "css"):
            self.assertEqual(self.get("/static/runtime_status." + extension)[0], 200)

    def test_error_does_not_reuse_success_or_return_local_details(self):
        self.assertEqual(self.get()[0], 200)
        with patch("bootstrap.runtime_status.runtime_report", side_effect=OSError("private")):
            code, _, body = self.get()
            self.assertEqual(code, 503)
            self.assertNotIn(b"private", body)
        self.assertEqual(self.get()[0], 200)

    def test_file_preview_has_setup_before_session_controls(self):
        page = self.get("/studio")[2].decode()
        self.assertIn('COMPLIAHEAD_ROOT="$PWD" compliahead ui --port 8432 --open-browser', page)
        positions = [page.index(text) for text in ('id="studio-start"', 'id="studio-session" hidden',
                     'id="runtime-status"', 'src="/static/runtime_status.js"', 'src="/static/onboarding.js')]
        self.assertEqual(positions, sorted(positions))
        self.assertEqual(page.count('src="/static/runtime_status.js"'), 1)
