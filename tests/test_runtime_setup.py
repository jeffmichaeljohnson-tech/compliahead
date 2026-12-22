"""A setup request produces local settings only for a matching installation."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.command_center.server import CommandCenterStudio
from bootstrap.runtime_setup import HOSTS, VERSION, connection_settings, installation_steps


class SetupTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.root = root / "Demo project"
        self.root.mkdir()
        self.studio = CommandCenterStudio(self.root)
        self.headers = {"Host": "localhost:8430", "Origin": "http://localhost:8430",
                        "Content-Type": "application/json", "X-CompliAhead-CSRF": self.studio.csrf_token}

    def post(self, data, **headers):
        code, hdr, raw = self.studio.dispatch_request("POST", "/api/runtime-status", self.headers | headers,
                                                       json.dumps(data).encode())
        if code == 200:
            self.assertEqual(hdr["Cache-Control"], "no-store")
        return code, json.loads(raw)

    def test_settings_only_on_explicit_request(self):
        for host in HOSTS:
            code, response = self.post({"editor": host})
            self.assertEqual(code, 200)
            entry = response["entry"]
            self.assertEqual(entry["env"], {"COMPLIAHEAD_ROOT": str(self.root), "COMPLIAHEAD_BRIDGE_NAME": host})
            self.assertEqual(entry["command"], sys.executable)
            self.assertEqual(entry["args"][0], "-I")
            self.assertNotIn(str(self.root), str(entry["args"]))
        self.assertEqual(self.post({"editor":"codex"}, **{"X-CompliAhead-CSRF":""})[0], 403)
        for data in ({}, {"editor":"unsupported"}, {"editor":[]}, {"editor":"codex","path":"test"}):
            self.assertEqual(self.post(data)[0], 400)
        with patch("bootstrap.runtime_setup.installation", return_value=("incomplete", VERSION)):
            self.assertEqual(self.post({"editor":"codex"})[0], 400)

    def test_paths_are_data_and_wheel_install_is_offline(self):
        for part in ("$HOME", "project\nname", "%USER%", "${workspaceFolder}"):
            path = self.root / part
            with patch("bootstrap.runtime_setup.installation", return_value=("available", VERSION)), \
                    self.assertRaisesRegex(ValueError, "without variable expansion"):
                connection_settings(path, "codex")
        setup = installation_steps()
        self.assertIn(VERSION, setup["wheel"])
        self.assertIn("--no-index --no-deps", setup["steps"][1])
        self.assertTrue(all("https:" not in line for line in setup["steps"]))
