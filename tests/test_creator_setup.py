"""Exercise the protected editor setup actions against temporary settings only."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.command_center.server import CommandCenterStudio


class CreatorSetupTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.project, self.home = root / "sample", root / "home"
        self.project.mkdir()
        self.home.mkdir(mode=0o700)
        self.config = self.home / ".cursor/mcp.json"
        self.config.parent.mkdir(mode=0o700)
        self.original = b'{"mcpServers": {}, "setting": "synthetic-only"}\n'
        self.config.write_bytes(self.original)
        self.config.chmod(0o600)
        self.enterContext(patch.dict(os.environ, HOME=str(self.home), USERPROFILE=str(self.home)))
        self.studio = CommandCenterStudio(self.project)
        self.headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                        "Content-Type": "application/json", "X-CompliAhead-CSRF": self.studio.csrf_token}

    def post(self, data, status=200, **extra):
        code, hdrs, result = self.studio.dispatch_request("POST", "/api/runtime-status",
                                                          self.headers | extra, json.dumps(data).encode())
        self.assertEqual(code, status)
        for sensitive in (self.home, self.project, "synthetic-only"):
            self.assertNotIn(str(sensitive).encode(), result)
        if status == 200:
            self.assertEqual(hdrs["Cache-Control"], "no-store")
        return json.loads(result)

    def cursor(self):
        data = self.post({"action": "editors"})
        return next(e for e in data["editors"] if e["editor"] == "cursor")

    def test_explicit_only_and_static_ui(self):
        self.post({"action":"editors"}, 403, **{"X-CompliAhead-CSRF":""})
        self.post({"action":"editors"}, 403, Origin="https://example.com")
        self.post({"action":"editors", "path":"other"}, 400)
        self.assertTrue(self.cursor()["detected"])
        self.assertEqual(self.config.read_bytes(), self.original)
        for route in ("/static/creator_setup.js", "/static/creator_setup.css", "/studio"):
            code, _, body = self.studio.dispatch_request("GET", route, self.headers, b"")
            self.assertEqual(code, 200)
            self.assertTrue(body)

    @unittest.skipUnless(os.name == "posix", "POSIX user settings")
    def test_save_and_undo(self):
        row = self.cursor()
        command = dict(action="connect", editor="cursor", revision=row["revision"], confirmed=True)
        for changes in (dict(confirmed=False), dict(confirmed=1), dict(path="other"),
                        dict(editor="grok"), dict(revision="bad")):
            self.post(command | changes, 400)
        self.post(command, 403, **{"X-CompliAhead-CSRF":""})
        self.assertEqual(self.original, self.config.read_bytes())
        self.assertEqual(self.post(command)["status"], "configured")
        saved = json.loads(self.config.read_bytes())["mcpServers"]["compliahead"]
        self.assertEqual(saved["env"]["COMPLIAHEAD_ROOT"], str(self.project))
        self.post(command, 409)
        undo = self.cursor()
        self.assertEqual(undo["action"], "disconnect")
        self.assertEqual(self.post(command | dict(action="disconnect", revision=undo["revision"]))["status"], "removed")
        self.assertEqual(self.original, self.config.read_bytes())

    @unittest.skipUnless(os.name == "posix", "POSIX user settings")
    def test_concurrent_changes_are_preserved(self):
        revision = self.cursor()["revision"]
        other = self.original + b"  "
        self.config.write_bytes(other)
        self.post(dict(action="connect", editor="cursor", revision=revision, confirmed=True), 409)
        self.assertEqual(self.config.read_bytes(), other)
