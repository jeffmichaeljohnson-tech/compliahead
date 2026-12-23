import json
import os
import subprocess
import sys
import unittest
from unittest.mock import patch
from dataclasses import FrozenInstanceError
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from readiness.launch_fixture import CASES, create, projects


class LaunchFixtureTests(unittest.TestCase):
    def test_launch_identity_and_assets(self):
        launch = create()
        self.assertEqual(UUID(hex=launch.run_id).version, 4)
        self.assertNotEqual(launch.run_id, create().run_id)
        self.assertNotEqual(launch.primary.id, launch.unrelated.id)
        self.assertNotEqual(launch.website_account, launch.video_account)
        for address in (launch.website_account, launch.video_account, launch.signup_recipient):
            self.assertTrue(address.endswith("@fixture.invalid"))
        self.assertEqual(launch.primary.photo_name, launch.unrelated.photo_name)
        self.assertNotEqual(launch.primary.photo_bytes, launch.unrelated.photo_bytes)
        self.assertEqual(launch.signup_fields, ("email",))
        self.assertEqual(len(set(launch.video_edits)), 2)
        self.assertEqual(launch.replacement_audio.license_id, "fixture-only-replacement")
        self.assertTrue(launch.replacement_audio.data.startswith(b".snd"))
        with self.assertRaises(FrozenInstanceError):
            launch.run_id = "changed"

    def test_real_files_in_separate_disposable_folders(self):
        with projects() as (launch, main, other):
            manifest = json.loads((main / "launch.json").read_text())
            self.assertEqual(manifest["project"], launch.primary.id)
            self.assertEqual(manifest["recipient"], launch.signup_recipient)
            self.assertEqual(manifest["video"], launch.video_account)
            self.assertEqual(manifest["website"], launch.website_account)
            self.assertNotIn(launch.unrelated.id, str(manifest))
            self.assertNotEqual((main / "cover.ppm").read_bytes(), (other / "cover.ppm").read_bytes())
            self.assertEqual(main.parent, other.parent)
            self.assertIn("form-action 'none'", (main / "index.html").read_text())
            edits = [(main / file).read_bytes() for file in manifest["edits"]]
            self.assertNotEqual(edits[0], edits[1])
            self.assertTrue(all(data.count(b"FRAME\n") == 2 for data in edits))
            self.assertEqual((main / manifest["replacement"]["file"]).read_bytes(), launch.replacement_audio.data)
        self.assertFalse(main.exists() or other.exists())

    def test_route_expectations(self):
        self.assertEqual(
            [(case.operation, case.website_count, case.video_count) for case in CASES],
            [
                ("allowed_a", 1, 1), ("held_b", 0, 0), ("allowed_c", 1, 1),
                ("preview", 0, 0), ("unknown", 0, 0),
                ("website_only", 1, 0), ("video_only", 0, 1),
            ],
        )

    def test_studio_environment_isolates_home_and_preserves_system_paths(self):
        from readiness import launch_fixture
        with projects() as (_, main, other):
            home = main.parent / "home"
            parent = dict(SYSTEMROOT=str(other), WINDIR=str(other), USERPROFILE=str(other),
                          TMP=str(other), TEMP=str(other), UNRELATED_SETTING="ignored")
            with patch.dict(os.environ, parent):
                env = launch_fixture._studio_environment(home, main)
            for key in ("HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP"):
                self.assertEqual(env[key], str(home))
            self.assertEqual(env["COMPLIAHEAD_ROOT"], str(main))
            self.assertEqual(env["PATH"], os.defpath)
            self.assertEqual(env["SYSTEMROOT"], parent["SYSTEMROOT"])
            self.assertEqual(env["WINDIR"], parent["WINDIR"])
            self.assertNotIn("UNRELATED_SETTING", env)

    def test_actual_studio_entry_points_and_shutdown(self):
        command = [sys.executable, "-I", "-B", str(ROOT / "readiness/launch_fixture.py")]
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True) as proc:
            try:
                line = proc.stdout.readline()
                self.assertTrue(line, "Sample studio exited before serving")
                ready = json.loads(line)
                self.assertEqual(set(ready), {"url", "run", "ui_sha256"})
                self.assertEqual(UUID(hex=ready["run"]).version, 4)
                self.assertRegex(ready["ui_sha256"], "^[a-f0-9]{64}$")
                url = urlsplit(ready["url"])
                self.assertEqual(url.hostname, "localhost")
                for route, filename in (("/", "os_layer.html"), ("/studio", "index.html"),
                                        ("/onboarding", "index.html")):
                    client = HTTPConnection("127.0.0.1", url.port, timeout=4)
                    try:
                        client.request("GET", route, headers={"Host": f"localhost:{url.port}"})
                        reply = client.getresponse()
                        self.assertEqual(reply.status, 200)
                        self.assertEqual(reply.read(), (ROOT / "apps/command_center/static" / filename).read_bytes())
                    finally:
                        client.close()
            finally:
                proc.stdin.close()
                proc.wait(timeout=10)
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout.read(), "")
