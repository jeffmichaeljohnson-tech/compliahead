"""Check observations from isolated local bridge processes and simulated messages."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from bootstrap.editor_status import EditorSession, HOSTS, STATUS, VERSION, observations, _directory


@unittest.skipUnless(os.name == "posix", "Session locks require POSIX")
class EditorTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.project = self.base / "demo"
        self.project.mkdir()
        self.other = self.base / "other"
        self.other.mkdir()
        self.enterContext(patch.object(tempfile, "tempdir", str(self.base)))

    def test_actual_project_bridges_require_readiness_and_disconnect(self):
        for host in HOSTS:
            script = ROOT / "platforms" / (host + "_plugin") / "scripts/run_mcp_bridge.py"
            env = dict(HOME=str(self.base), PATH=os.defpath, TMPDIR=str(self.base),
                       COMPLIAHEAD_ROOT=str(self.project))
            with self.subTest(host=host), subprocess.Popen(
                [sys.executable, "-I", "-B", str(script)], cwd=self.project, env=env, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            ) as proc:
                def send(method, **params):
                    proc.stdin.write(json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)) + "\n")
                    proc.stdin.flush()
                    reply = json.loads(proc.stdout.readline())
                    self.assertIn("result", reply)
                    return reply["result"]

                try:
                    send("initialize", clientInfo={"name": "sample", "version": "1"})
                    send("ping")
                    self.assertEqual(observations(self.project)[host], "unobserved")
                    send("tools/list")
                    send("ping")
                    self.assertEqual(observations(self.project)[host], "listed")
                    reply = send("tools/call", name=STATUS, arguments={})
                    self.assertIs(reply["isError"], False)
                    send("ping")
                    self.assertEqual(observations(self.project), dict.fromkeys(HOSTS, "unobserved") | {host: "responded"})
                    self.assertEqual(observations(self.other), dict.fromkeys(HOSTS, "unobserved"))
                finally:
                    proc.stdin.close()
                    proc.wait(timeout=15)
                self.assertEqual(proc.returncode, 0)
                self.assertEqual(observations(self.project)[host], "unobserved")
                self.assertFalse(any(self.project.iterdir()))

    def test_incomplete_sequence_errors_and_unlocked_markers(self):
        folder = _directory(self.project, True)
        stale = folder / "codex-responded-abcde123"
        stale.touch(mode=0o600)
        session = EditorSession(self.project, "codex")
        self.addCleanup(session.close)
        call = dict(method="tools/call", params={"name": STATUS})
        session.observe(call, {"result": {"isError": False}})
        self.assertEqual(observations(self.project)["codex"], "unobserved")
        session.observe(dict(method="initialize"), dict(result={"serverInfo": {"version": VERSION}}))
        session.observe(dict(method="tools/list"), dict(result={"tools": [{"name": STATUS}]}))
        session.observe(call, dict(error={"code": -32601}))
        self.assertEqual(observations(self.project)["codex"], "unavailable")
        session.observe(dict(method="initialize"), dict(error={"code": -32000}))
        self.assertEqual(observations(self.project)["codex"], "unobserved")
        stale.write_text("unexpected")
        self.assertEqual(observations(self.project)["codex"], "unknown")
