"""Exercise the staged launcher contract with real local Studio responses. No sockets required."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apps.command_center.server import CommandCenterStudio
from scripts import check_desktop_launch as launch

inferred_anger_or_yelling: bool = False


class DesktopLaunchReview(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.project = folder / "Fixture workspace"
        self.project.mkdir(mode=0o700)
        self.studio = CommandCenterStudio(self.project)
        self.ready = {"status": "LISTENING", "launch_nonce": self.studio.launch_nonce}

    def response(self, port, route):
        status, _, body = self.studio.dispatch_request("GET", route, {"Host": f"localhost:{port}"})
        self.assertEqual(status, 200)
        return json.loads(body)

    def test_real_fresh_status_and_project_identity(self):
        with patch.object(launch, "_read_json", side_effect=self.response):
            launch.probe(8430, self.ready, self.project)
            with self.assertRaisesRegex(RuntimeError, "different project"):
                launch.probe(8430, self.ready, self.project.parent / "other" / self.project.name)
        self.assertFalse((self.project / "governance").exists())

    def test_refuses_missing_or_active_initial_state(self):
        status = self.response(8430, "/api/autopilot/status")
        for altered in (None, [], {}, dict(status, host=None), dict(status, project_name="Other"),
                        dict(status, worker={}), dict(status, worker={"worker_running": True}),
                        dict(status, can_start_scan=False)):
            with self.assertRaises(RuntimeError):
                launch.check_fresh_project(self.project, altered)

    def test_metadata_must_be_confirmed_before_project_check(self):
        for metadata in ([], None, {"csrf_token": " ", "rp_id": "localhost", "launch_nonce": self.studio.launch_nonce}):
            with patch.object(launch, "_read_json", return_value=metadata) as fetch:
                with self.assertRaises(RuntimeError):
                    launch.probe(8430, self.ready, self.project)
            fetch.assert_called_once_with(8430, "/api/bootstrap-meta")
